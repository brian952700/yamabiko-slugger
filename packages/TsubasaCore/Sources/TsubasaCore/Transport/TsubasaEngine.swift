import Foundation
import os

/// Pure Swift `tsubasa-stealth` VPN Tunnel Engine designed for Apple `NEPacketTunnelProvider`.
///
/// Features:
/// - 1-RTT X25519+PSK authenticated session (`CryptoKit`), zero ML-KEM burst
/// - QUIC / DTLS / TLS / Random AES-256-CTR obfuscation (`CommonCrypto`)
/// - Multi-path UDP (up to 16 tracks) + zero-drop make-before-break port hopping
/// - GF(256) Random Linear FEC + HARQ NACK + `FECDATAR` piggybacking + Reorder buffer
/// - `auto` mode with 6s UDP timeout -> seamless TCP/TLS fallback (strict SNI CA validation)
/// - Apple NE lifecycle hooks: `handleNetworkPathChange()`, `handleSleep()`, `handleWake()`
/// - Fixed-cap 120-line circular ring logger + `os.Logger`, split telemetry vs logs IPC
public final class TsubasaEngine: @unchecked Sendable {
    public static let engineVersion = "3.0.0-swift"

    /// Maximum idle lifetime of a 0-stream `StreamConn` shard before lazily rotating its token on the next `openStream`
    /// (stays safely below Go server's `streamIdle = 120s` while keeping background timers at 0 Hz `.distantFuture`).
    private static let streamShardMaxIdleSeconds: Double = 110.0

    /// Random spread (±30%) applied to each NAT keepalive beat to prevent periodic wire timing signatures.
    private static let keepaliveJitterSpread: Double = 0.30

    /// Seconds of data silence before shifting the 25ms fast timer to 0 Hz (`.distantFuture`)
    /// and pausing background port-hopping so iOS/macOS CPUs and 5G radios can deep-sleep.
    /// Kept above `PathSet.busyForSeconds` (2s) and `onFailoverTick`'s active TX window (5s).
    private static let idleQuietSeconds: Double = 5.5

    /// Maximum per-path pinned `StreamConn` shards (matches default 4 multi-path UDP tracks).
    private static let maxStreamShards: Int = 4

    /// Cooldown between active-traffic UDP recovery probes while running on TCP/TLS in `auto` mode.
    private static let udpRecoveryIntervalSeconds: Double = 120.0

    /// Maximum age of real application data required to trigger a TCP/TLS -> UDP recovery probe
    /// (ensures strictly 0 packets / 0 sockets when idle).
    private static let udpRecoveryActiveWindowSeconds: Double = 30.0

    private struct StreamShard {
        let path: UInt8
        let token: UInt32
        let conn: StreamConn
    }

    private enum ActiveTransport {
        case none
        case udp(UDPMultiPath)
        case stream(TCPTLSStream)

        var name: String {
            switch self {
            case .none: return "none"
            case .udp: return "udp"
            case .stream: return "tcp/tls"
            }
        }
    }

    private struct CoreState {
        var running: Bool = false
        var sleeping: Bool = false
        var config: TunnelConfig?
        var endpoint: ServerEndpoint?
        var psk: Data?
        var obfuscator: Obfuscator?
        var hopRange: (lo: UInt16, hi: UInt16)?
        var hopIntervalSec: Double = 120.0
        var keepaliveSec: Double = 15.0

        var transport: ActiveTransport = .none
        var link: TsubasaLink?
        var reorder: ReorderBuffer?
        var calibrator: SizeWindowCalibrator?
        var streamShards: [UInt8: StreamShard] = [:]
        var streamByToken: [UInt32: StreamConn] = [:]
        var reservedStreamTokens: Set<UInt32> = []
        var streamRRNext: Int = 0
        var streamOpeningCount: Int = 0
        var streamServer: String = ""
        var tcpBridge: LocalTCPBridge?
        var haveCalib: Bool = false
        var calibWin: DropWindow = DropWindow()
        var calibMaxWire: Int = 1360
        var startedAt: Date = Date()
        var lastRX: ContinuousClock.Instant = .now
        var lastProgressRX: ContinuousClock.Instant = .now
        var lastTX: ContinuousClock.Instant?
        var txUnansweredSince: ContinuousClock.Instant?
        var lastHS: ContinuousClock.Instant = .now
        var allDeadSince: ContinuousClock.Instant?
        var consecutiveDeadUDPs: Int = 0
        var reconnecting: Bool = false
        var pendingPathChange: Bool = false
        var pathGeneration: UInt64 = 0
        var announcedHARQLinkID: UInt32 = 0

        var bytesUp: UInt64 = 0
        var bytesDown: UInt64 = 0
        var streamRTTMs: Double = 0
        var udpSessionBytesDown: UInt64 = 0
        var udpCanaryLinkID: UInt32 = 0
        var udpCanaryTargetNum: UInt64 = 0
        var udpCanaryVerified: Bool = false
        var lastUDPProbeAt: ContinuousClock.Instant = .now
        var udpRecoveryProbing: Bool = false
        var lastKeepaliveProbeAt: ContinuousClock.Instant? = nil

        // Adaptive 2-timer scheduler (all driven on `controlQueue`):
        // - `fastTimer`: 25ms when actively carrying traffic, disarmed (`.distantFuture`, 0 Hz) when idle.
        // - `keepaliveTimer`: coarse NAT-pinhole keepalive (25s on iOS / 20s on macOS) with 2s coalescing leeway.
        var fastTimer: DispatchSourceTimer?
        var fastTimerSuspended: Bool = false
        var keepaliveTimer: DispatchSourceTimer?
        var lastDataActivity: ContinuousClock.Instant = .now
        var lastFecAdaptData: ContinuousClock.Instant?
        var fastTickCount: Int = 0
        var fecAdaptRounds: Int = 0
        var fecLastR: Int = 0
        var fecLogLinkID: UInt32 = 0
        var fecLogGens: UInt64 = 0
        var fecLogSources: UInt64 = 0
        var fecLogRepairs: UInt64 = 0
        var lastPathsDesc: String = ""
    }

    /// Concrete nominal box wrapping the delivery closure.
    /// IMPORTANT: Never store a bare function/closure type directly as the generic `State`
    /// of `OSAllocatedUnfairLock<((...) -> Void)?>`, because Swift's `withLock { $0 }` inout
    /// writeback wraps bare generic closures in nested reabstraction thunks on every read,
    /// causing a SIGBUS stack overflow after ~3,300 deliveries on 512 KiB GCD worker stacks!
    private struct DeliverBox: Sendable {
        var callback: (@Sendable ([Data]) -> Void)?
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: CoreState())
    private let reorderLock = OSAllocatedUnfairLock<ReorderBuffer?>(initialState: nil)
    private let ioQueue = DispatchQueue(label: "com.theslugger.yamabiko.io", qos: .userInitiated)
    private let controlQueue = DispatchQueue(label: "com.theslugger.yamabiko.ctrl", qos: .utility)
    private let reconnectQueue = DispatchQueue(label: "com.theslugger.yamabiko.reconnect", qos: .utility)
    private let logger = RingLogger(capacity: RingLogger.defaultCapacity)
    private let deliverLock = OSAllocatedUnfairLock(initialState: DeliverBox())

    public init() {}

    // MARK: - Public Lifecycle API

    public func start(
        config rawConfig: TunnelConfig,
        deliverPackets: @escaping @Sendable ([Data]) -> Void
    ) throws {
        stop()

        let cfg = normalized(rawConfig)
        guard let endpoint = ServerEndpoint.parse(cfg.server) else {
            throw TsubasaEngineError.invalidConfig("服务器地址无效: \(cfg.server)")
        }
        guard let psk = ConfigParsers.decodeHex(cfg.pskHex), psk.count == TsubasaCrypto.pskSize else {
            throw TsubasaEngineError.invalidConfig("psk_hex 必须为 32 字节十六进制字符串")
        }
        let hopRange = try ConfigParsers.parsePortRange(cfg.portHop)
        let hopInterval = ConfigParsers.parseDurationSeconds(cfg.portHopInterval, defaultSeconds: 120.0)
        let rawKeepaliveSec = ConfigParsers.parseDurationSeconds(cfg.keepalive, defaultSeconds: 15.0)
        // Floor default keepalive to >=25s on both iOS and macOS so even with -30% jitter
        // (25 * 0.70 = 17.5s), post-burst 8s idle windows stay 100% silent (tx=0, rx=0) while
        // keeping cellular/Wi-Fi NAT pinholes alive well below the server's 120s reaper.
        let keepaliveSec = rawKeepaliveSec > 0 ? max(25.0, rawKeepaliveSec) : 0
        let obf: Obfuscator? = cfg.obfsEnabled
            ? Obfuscator(psk: psk, mode: ObfsMode(fromWireName: cfg.obfsPrefix))
            : nil

        deliverLock.withLock { $0.callback = deliverPackets }
        stateLock.withLock { st in
            st.config = cfg
            st.endpoint = endpoint
            st.psk = psk
            st.obfuscator = obf
            st.hopRange = hopRange
            st.hopIntervalSec = hopInterval
            st.keepaliveSec = keepaliveSec
            st.running = true
            st.sleeping = false
            st.bytesUp = 0
            st.bytesDown = 0
            st.streamRTTMs = 0
            st.udpSessionBytesDown = 0
            st.udpCanaryLinkID = 0
            st.udpCanaryTargetNum = 0
            st.udpCanaryVerified = false
            st.lastUDPProbeAt = .now
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            st.streamRRNext = 0
            st.streamOpeningCount = 0
            st.startedAt = Date()
            st.lastRX = .now
            st.lastProgressRX = .now
            st.lastDataActivity = .now
            st.lastFecAdaptData = nil
            st.lastTX = nil
            st.txUnansweredSince = nil
            st.lastHS = .now
            st.allDeadSince = nil
            st.consecutiveDeadUDPs = 0
            st.haveCalib = false
            st.calibWin = DropWindow()
            st.calibMaxWire = cfg.maxWire
            st.reconnecting = false
            st.announcedHARQLinkID = 0
            st.fastTimerSuspended = false
            st.fastTickCount = 0
        }

        let mode = cfg.transport.lowercased()
        logger.log("--- connecting \(cfg.server) (transport=\(mode) obfs=\(cfg.obfsPrefix) hop=\(cfg.portHop) paths=\(cfg.paths) mtu=\(cfg.tunMTU) engine=swift) ---")

        do {
            switch mode {
            case "tcp":
                try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
            case "udp":
                try establishUDP(
                    endpoint: endpoint,
                    psk: psk,
                    cfg: cfg,
                    obf: obf,
                    hopRange: hopRange,
                    hopInterval: hopInterval,
                    timeoutSeconds: 6.0
                )
            default: // "auto": try UDP for 6s, then transparently fall back to TCP/TLS
                do {
                    try establishUDP(
                        endpoint: endpoint,
                        psk: psk,
                        cfg: cfg,
                        obf: obf,
                        hopRange: hopRange,
                        hopInterval: hopInterval,
                        timeoutSeconds: 6.0
                    )
                } catch {
                    if isStopped() { throw error }
                    logger.log("auto -> UDP failed (\(error.localizedDescription)), falling back to TCP/TLS")
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                }
            }
            installTimers()
        } catch {
            stop()
            throw error
        }
    }

    public func stop() {
        let (oldTransport, fastTimer, kaTimer, oldCalib, oldStreamConns, oldBridge) = stateLock.withLock { st -> (ActiveTransport, DispatchSourceTimer?, DispatchSourceTimer?, SizeWindowCalibrator?, [StreamConn], LocalTCPBridge?) in
            st.running = false
            st.sleeping = false
            st.reconnecting = false
            st.udpRecoveryProbing = false
            st.fastTimerSuspended = false
            let tr = st.transport
            let ft = st.fastTimer
            let kt = st.keepaliveTimer
            let cal = st.calibrator
            let scs = Array(st.streamShards.values.map(\.conn))
            let br = st.tcpBridge
            st.transport = .none
            st.link = nil
            st.calibrator = nil
            st.streamShards.removeAll()
            st.streamByToken.removeAll()
            st.reservedStreamTokens.removeAll()
            st.streamRRNext = 0
            st.streamOpeningCount = 0
            st.streamServer = ""
            st.tcpBridge = nil
            st.fastTimer = nil
            st.keepaliveTimer = nil
            return (tr, ft, kt, cal, scs, br)
        }
        oldBridge?.stop()
        for sc in oldStreamConns { sc.close() }
        oldCalib?.stop()
        reorderLock.withLock { $0 = nil }
        deliverLock.withLock { $0.callback = nil }
        fastTimer?.cancel()
        kaTimer?.cancel()
        switch oldTransport {
        case .udp(let w): w.close()
        case .stream(let s): s.close()
        case .none: break
        }
    }

    /// Reports whether the active UDP session negotiated `CapStream` (BBR + Tail-FEC reliable streams).
    public var streamsAvailable: Bool {
        stateLock.withLock { st in
            guard st.running, case .udp = st.transport, let link = st.link else { return false }
            return link.hasCapability(TsubasaCrypto.capStream)
        }
    }

    /// Opens a reliable BBR + Tail-FEC stream directly to `addr` (`"host:port"`).
    /// Returns immediately (1-RTT: `OPEN` rides in the first data packet).
    ///
    /// Multi-path sharding:
    /// - A lone first flow (zero currently open streams) always uses shard 0 so unused shards
    ///   are never allocated and idle overhead stays strictly 0 Hz.
    /// - Concurrent flows round-robin across live (non-dead) path shards `0..<min(4, pathCount)`
    ///   so each flow stays pinned to one UDP 5-tuple (zero cross-path reordering) while 4-flow
    ///   speedtests aggregate across all 4 independent 5-tuples.
    public func openStream(addr: String) throws -> TsubasaStream {
        let snap = stateLock.withLock { st -> (link: TsubasaLink, shardCount: Int, shards: [StreamShard])? in
            guard st.running, case .udp(let wire) = st.transport, let link = st.link,
                  link.hasCapability(TsubasaCrypto.capStream) else {
                return nil
            }
            let count = max(1, min(Self.maxStreamShards, wire.pathCount))
            return (link, count, Array(st.streamShards.values))
        }
        guard let snap else {
            throw StreamError.unavailable
        }

        // Compute alive paths and open stream count outside stateLock to avoid nested locks.
        let pathStats = snap.link.pathsSnapshot()
        var deadSet = Set<UInt8>()
        for ps in pathStats where ps.dead {
            deadSet.insert(ps.id)
        }
        var alivePaths: [UInt8] = []
        alivePaths.reserveCapacity(snap.shardCount)
        for i in 0..<snap.shardCount {
            let pid = UInt8(i)
            if !deadSet.contains(pid) {
                alivePaths.append(pid)
            }
        }
        if alivePaths.isEmpty {
            alivePaths = (0..<snap.shardCount).map { UInt8($0) }
        }

        var totalOpenStreams = 0
        for shard in snap.shards where !shard.conn.isClosed {
            totalOpenStreams += shard.conn.openStreamCount
        }

        let candidatePaths = alivePaths
        let openStreamTotal = totalOpenStreams
        let chosenPath: UInt8? = stateLock.withLock { st in
            guard st.running, case .udp = st.transport else { return nil }
            if openStreamTotal == 0 && st.streamOpeningCount == 0 {
                st.streamRRNext = 0
            }
            let idx = st.streamRRNext % candidatePaths.count
            st.streamRRNext &+= 1
            st.streamOpeningCount += 1
            return candidatePaths[idx]
        }
        guard let path = chosenPath else {
            throw StreamError.unavailable
        }
        defer {
            stateLock.withLock { st in
                if st.streamOpeningCount > 0 {
                    st.streamOpeningCount -= 1
                }
            }
        }

        guard let conn = ensureStreamConn(forPath: path) else {
            throw StreamError.unavailable
        }
        do {
            return try conn.open(addr: addr)
        } catch StreamError.closed {
            // Handle the rare race where an idle shard closed right between lookup and open().
            guard let fresh = ensureStreamConn(forPath: path) else {
                throw StreamError.unavailable
            }
            return try fresh.open(addr: addr)
        }
    }

    public func streamStats() -> StreamStats? {
        let conns = stateLock.withLock { Array($0.streamShards.values.map(\.conn)) }
        return aggregatedStreamStats(from: conns)
    }

    private func aggregatedStreamStats(from conns: [StreamConn]) -> StreamStats? {
        var liveStats: [StreamStats] = []
        liveStats.reserveCapacity(conns.count)
        for c in conns where !c.isClosed {
            liveStats.append(c.stats)
        }
        guard !liveStats.isEmpty else { return nil }
        if liveStats.count == 1 { return liveStats[0] }

        var agg = StreamStats()
        var srttSum = 0.0
        var srttCount = 0
        var activeSrttSum = 0.0
        var activeSrttCount = 0
        var lossSum = 0.0
        var lossCount = 0

        for s in liveStats {
            agg.bandwidthBps += s.bandwidthBps
            agg.cwnd += s.cwnd
            agg.inflight += s.inflight
            agg.streams += s.streams
            agg.tailRepairs &+= s.tailRepairs
            agg.tailRebuilt &+= s.tailRebuilt
            agg.repairs &+= s.repairs
            agg.repairedStripes &+= s.repairedStripes
            agg.rebuilt &+= s.rebuilt
            agg.stripes &+= s.stripes
            agg.stripePackets &+= s.stripePackets
            agg.repairsIn &+= s.repairsIn
            agg.repairsLate &+= s.repairsLate
            agg.repairsOver &+= s.repairsOver
            agg.lost &+= s.lost
            agg.ptos &+= s.ptos
            agg.spurious &+= s.spurious
            agg.sentBytes &+= s.sentBytes
            agg.sentPackets &+= s.sentPackets
            agg.lostBytes &+= s.lostBytes
            agg.deliveredBytes &+= s.deliveredBytes
            agg.packetTurns &+= s.packetTurns
            agg.timerTurns &+= s.timerTurns
            agg.signalTurns &+= s.signalTurns
            agg.flushes &+= s.flushes
            agg.pacingRateBps += s.pacingRateBps
            if s.minRttMs > 0 && (agg.minRttMs == 0 || s.minRttMs < agg.minRttMs) {
                agg.minRttMs = s.minRttMs
            }
            if s.srttMs > 0 {
                srttSum += s.srttMs
                srttCount += 1
                if s.streams > 0 {
                    activeSrttSum += s.srttMs
                    activeSrttCount += 1
                }
            }
            if s.lossRate >= 0 {
                lossSum += s.lossRate
                lossCount += 1
            }
        }
        if activeSrttCount > 0 {
            agg.srttMs = activeSrttSum / Double(activeSrttCount)
        } else if srttCount > 0 {
            agg.srttMs = srttSum / Double(srttCount)
        }
        agg.lossRate = lossCount > 0 ? (lossSum / Double(lossCount)) : -1
        return agg
    }

    private func allocateUniqueStreamToken() -> UInt32 {
        stateLock.withLock { st in
            var rawToken = UInt32.random(in: 1...UInt32.max)
            while rawToken == 0 || st.streamByToken[rawToken] != nil || st.reservedStreamTokens.contains(rawToken) {
                rawToken = rawToken &+ 1
                if rawToken == 0 { rawToken = 1 }
            }
            st.reservedStreamTokens.insert(rawToken)
            return rawToken
        }
    }

    private func ensureStreamConn(forPath path: UInt8) -> StreamConn? {
        // Fast path: check existing shard without nesting StreamConn.sharedLock inside stateLock.
        let fast = stateLock.withLock { st -> (running: Bool, link: TsubasaLink?, server: String?, cur: StreamShard?) in
            guard st.running, case .udp = st.transport, let link = st.link,
                  link.hasCapability(TsubasaCrypto.capStream),
                  let server = st.config?.server else {
                return (false, nil, nil, nil)
            }
            return (true, link, server, st.streamServer == server ? st.streamShards[path] : nil)
        }
        guard fast.running, let link = fast.link, let server = fast.server else { return nil }
        if let cur = fast.cur, !cur.conn.isClosed {
            if !(cur.conn.openStreamCount == 0 && cur.conn.idleDurationSeconds > Self.streamShardMaxIdleSeconds) {
                return cur.conn
            }
        }

        // Compute link sizing parameters outside stateLock to avoid nested lock acquisition.
        let initRTT = link.minRTTSeconds()
        let initMSS = link.maxStreamPayload()
        let token = allocateUniqueStreamToken()
        let candidate = StreamConn(config: StreamConfig(
            send: { [weak self] pkt in
                self?.sendStreamPacket(path: path, token: token, pkt: pkt) ?? false
            },
            sendBatch: { [weak self] pkts in
                self?.sendStreamBatch(path: path, token: token, pkts: pkts) ?? false
            },
            maxPacket: { [weak self] in
                self?.maxStreamPacket() ?? 0
            },
            arrived: { [weak link] in
                link?.arrived() ?? (0, 0)
            },
            initialRTTSeconds: initRTT > 0 ? initRTT : 0.250,
            initialMSS: initMSS > 0 ? initMSS : 1200,
            tailRepair: true,
            idleTimeoutSeconds: 0.0,
            log: { [weak self] msg in
                self?.logger.log(msg)
            }
        ))

        let result: (conn: StreamConn?, toClose: [StreamConn]) = stateLock.withLock { st in
            st.reservedStreamTokens.remove(token)
            guard st.running, case .udp = st.transport, let curLink = st.link,
                  curLink.hasCapability(TsubasaCrypto.capStream),
                  st.config?.server == server else {
                return (nil, [candidate])
            }
            var staleConns: [StreamConn] = []
            if st.streamServer != server {
                staleConns.append(contentsOf: st.streamShards.values.map(\.conn))
                st.streamShards.removeAll()
                st.streamByToken.removeAll()
                st.streamServer = server
            } else if let existing = st.streamShards[path], existing.conn !== fast.cur?.conn {
                // Another thread installed a fresh shard for this path while we constructed `candidate`.
                return (existing.conn, [candidate])
            } else if let replaced = st.streamShards[path] {
                st.streamByToken.removeValue(forKey: replaced.token)
                staleConns.append(replaced.conn)
            }
            let shard = StreamShard(path: path, token: token, conn: candidate)
            st.streamShards[path] = shard
            st.streamByToken[token] = candidate
            st.streamServer = server
            return (candidate, staleConns)
        }
        for old in result.toClose {
            old.close()
        }
        return result.conn
    }

    private func maxStreamPacket() -> Int {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, case .udp = st.transport else { return nil }
            return st.link
        }
        return link?.maxStreamPayload() ?? 0
    }

    private func sendStreamPacket(path: UInt8, token: UInt32, pkt: Data) -> Bool {
        let now: ContinuousClock.Instant = .now
        let (link, transport, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, UDPMultiPath?) in
            guard st.running, case .udp = st.transport, let l = st.link else { return (nil, .none, nil) }
            if st.txUnansweredSince == nil || (st.lastTX != nil && durationSeconds(now - st.lastTX!) >= 5.0) {
                st.txUnansweredSince = now
            }
            st.lastTX = now
            st.lastDataActivity = now
            st.bytesUp &+= UInt64(pkt.count)
            let wakeWire = Self.wakeFastTimerLocked(&st, resumePortHop: true)
            return (l, st.transport, wakeWire)
        }
        wireToWake?.setIdle(false)
        guard let link, case .udp(let wire) = transport else { return false }
        guard let sealed = try? link.encodeStreamOn(path: path, token: token, packet: pkt) else { return false }
        return wire.send(sealed)
    }

    private func sendStreamBatch(path: UInt8, token: UInt32, pkts: [Data]) -> Bool {
        guard !pkts.isEmpty else { return true }
        var totalPayloadBytes: UInt64 = 0
        for p in pkts {
            totalPayloadBytes &+= UInt64(p.count)
        }
        let payloadBytes = totalPayloadBytes
        let now: ContinuousClock.Instant = .now
        let (link, transport, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, UDPMultiPath?) in
            guard st.running, case .udp = st.transport, let l = st.link else { return (nil, .none, nil) }
            if st.txUnansweredSince == nil || (st.lastTX != nil && durationSeconds(now - st.lastTX!) >= 5.0) {
                st.txUnansweredSince = now
            }
            st.lastTX = now
            st.lastDataActivity = now
            st.bytesUp &+= payloadBytes
            let wakeWire = Self.wakeFastTimerLocked(&st, resumePortHop: true)
            return (l, st.transport, wakeWire)
        }
        wireToWake?.setIdle(false)
        guard let link, case .udp(let wire) = transport else { return false }
        let sealed = link.encodeStreamBatchOn(path: path, token: token, packets: pkts)
        guard !sealed.isEmpty else { return false }
        return wire.sendBatch(sealed)
    }

    /// Feeds a burst of IPv4 packets read from `NEPacketTunnelFlow.readPackets`.
    public func pushPackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        let (bridge, streamsAvail) = stateLock.withLock { st -> (LocalTCPBridge?, Bool) in
            guard st.running else { return (nil, false) }
            let avail: Bool
            if case .udp = st.transport, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                avail = true
            } else {
                avail = false
            }
            return (st.tcpBridge, avail)
        }

        // In UDP+Streams mode, intercept new & active TCP flows into `LocalTCPBridge` -> `TsubasaStream` (BBR + Tail-FEC),
        // while UDP/DNS/ICMP (and any pre-existing non-bridge TCP flows) continue over the 4-path GF(256) FEC tunnel.
        let forward: [Data]
        if let bridge {
            forward = bridge.interceptOutbound(packets, allowNewStreams: streamsAvail)
            if forward.isEmpty { return }
        } else {
            forward = packets
        }

        let now: ContinuousClock.Instant = .now
        let (link, transport, isRunning, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, Bool, UDPMultiPath?) in
            guard st.running else { return (nil, .none, false, nil) }
            if st.txUnansweredSince == nil || (st.lastTX != nil && durationSeconds(now - st.lastTX!) >= 5.0) {
                st.txUnansweredSince = now
            }
            st.lastTX = now
            st.lastDataActivity = now
            let wakeWire = Self.wakeFastTimerLocked(&st, resumePortHop: true)
            return (st.link, st.transport, true, wakeWire)
        }
        wireToWake?.setIdle(false)
        guard isRunning, let link else { return }

        var totalBytes: UInt64 = 0
        if case .stream(let s) = transport {
            var batch: [Data] = []
            batch.reserveCapacity(forward.count)
            for pkt in forward {
                guard !pkt.isEmpty, pkt.count <= 4096, (pkt[pkt.startIndex] >> 4) == 4 else { continue }
                totalBytes &+= UInt64(pkt.count)
                guard let wires = try? link.encode(pkt) else { continue }
                batch.append(contentsOf: wires)
            }
            if !batch.isEmpty {
                s.sendBatch(batch)
            }
        } else {
            for pkt in forward {
                guard !pkt.isEmpty, pkt.count <= 4096, (pkt[pkt.startIndex] >> 4) == 4 else { continue }
                totalBytes &+= UInt64(pkt.count)
                guard let wires = try? link.encode(pkt) else { continue }
                for w in wires {
                    sendWire(w, over: transport)
                }
            }
        }
        if totalBytes > 0 {
            let upDelta = totalBytes
            stateLock.withLock { $0.bytesUp &+= upDelta }
        }
    }

    /// Network path transition hook (Wi-Fi <-> 5G / Hotspot / Ethernet):
    /// seamlessly re-handshakes make-before-break without dropping the VPN interface.
    /// If a reconnect is already in flight on the old dead interface, bumps `pathGeneration`
    /// and flags `pendingPathChange` so the new interface is dialed immediately without waiting.
    public func handleNetworkPathChange() {
        let shouldStart = stateLock.withLock { st -> Bool in
            guard st.running && !st.sleeping else { return false }
            st.pathGeneration &+= 1
            if st.reconnecting {
                st.pendingPathChange = true
                return false
            }
            return true
        }
        guard shouldStart else {
            logger.log("network path changed during reconnect -> interrupting stale attempt")
            return
        }
        logger.log("network path changed -> make-before-break reconnect")
        triggerReconnect(reason: "network path transition", preferStream: false, settleMs: 250)
    }

    /// Apple NE `sleep(completionHandler:)` hook: pauses periodic timers, port hopping, and calibration to preserve battery.
    public func handleSleep() {
        let (fastTimer, kaTimer, transport, calibrator) = stateLock.withLock { st -> (DispatchSourceTimer?, DispatchSourceTimer?, ActiveTransport, SizeWindowCalibrator?) in
            guard st.running, !st.sleeping else { return (nil, nil, .none, nil) }
            st.sleeping = true
            st.fastTimerSuspended = false
            let ft = st.fastTimer
            let kt = st.keepaliveTimer
            st.fastTimer = nil
            st.keepaliveTimer = nil
            return (ft, kt, st.transport, st.calibrator)
        }
        fastTimer?.cancel()
        kaTimer?.cancel()
        calibrator?.setPaused(true)
        if case .udp(let wire) = transport {
            wire.setSleeping(true)
        }
        logger.log("device entering sleep -> paused background timers, port-hop & calibration")
    }

    /// Apple NE `wake()` hook: resumes timers, port hopping, and sends an immediate keepalive probe.
    public func handleWake() {
        let (resumed, link, transport, calibrator) = stateLock.withLock { st -> (Bool, TsubasaLink?, ActiveTransport, SizeWindowCalibrator?) in
            guard st.running, st.sleeping else { return (false, nil, .none, nil) }
            st.sleeping = false
            let now: ContinuousClock.Instant = .now
            st.lastRX = now
            st.lastProgressRX = now
            st.txUnansweredSince = nil
            st.lastDataActivity = now
            st.allDeadSince = nil
            return (true, st.link, st.transport, st.calibrator)
        }
        guard resumed else { return }
        calibrator?.setPaused(false)
        if case .udp(let wire) = transport {
            wire.setSleeping(false)
            wire.setIdle(false)
        }
        logger.log("device woke -> resuming timers")
        installTimers()
        if let link {
            sendWire(link.keepalive(), over: transport)
        }
    }

    // MARK: - Split Telemetry & Logs Snapshots

    public func telemetrySnapshot() -> TelemetrySnapshot {
        let logMeta = logger.meta()
        let headroom = currentProcessMemoryHeadroomMB()

        let snap = stateLock.withLock { st -> (Bool, String, String, Int, TsubasaLink?, UInt64, UInt64, [StreamConn], Double) in
            let up = st.running ? max(0, Int(Date().timeIntervalSince(st.startedAt))) : 0
            let trName: String
            if case .udp = st.transport, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                trName = "udp+bbr"
            } else {
                trName = st.transport.name
            }
            return (st.running, st.config?.name ?? "", trName, up, st.link, st.bytesUp, st.bytesDown, Array(st.streamShards.values.map(\.conn)), st.streamRTTMs)
        }
        guard snap.0, let link = snap.4 else {
            return TelemetrySnapshot(
                running: false,
                active: "",
                transport: "",
                uptimeSeconds: 0,
                engineVersion: Self.engineVersion,
                memoryHeadroomMB: headroom,
                stats: TunnelStatsSnapshot(),
                paths: [],
                logSeq: logMeta.seq,
                logCount: logMeta.count,
                logCap: logMeta.cap
            )
        }

        let (del, rec) = link.deliveryStats()
        let rep = link.repairStats()
        let sStats = aggregatedStreamStats(from: snap.7)
        let linkRttMs = link.lastRTTSeconds() * 1000.0
        let linkMinRttMs = link.minRTTSeconds() * 1000.0
        let linkBwMbps = link.btlBwBytesPerSec() * 8.0 / 1_000_000.0
        let streamBwMbps = (sStats?.bandwidthBps ?? 0) * 8.0 / 1_000_000.0
        let rttMs = linkRttMs > 0 ? linkRttMs : ((sStats?.srttMs ?? 0) > 0 ? (sStats?.srttMs ?? 0) : snap.8)
        let minRttMs = linkMinRttMs > 0 ? linkMinRttMs : ((sStats?.minRttMs ?? 0) > 0 ? (sStats?.minRttMs ?? 0) : snap.8)
        let btlBwMbps = max(linkBwMbps, streamBwMbps)
        let linkLossPct = link.inboundLoss() * 100.0
        let streamLossPct = (sStats?.lossRate ?? -1) >= 0 ? (sStats!.lossRate * 100.0) : 0.0
        let lossPct = linkLossPct > 0 ? linkLossPct : streamLossPct
        let stats = TunnelStatsSnapshot(
            rttMs: rttMs,
            minRttMs: minRttMs,
            btlBwMbps: btlBwMbps,
            lossPct: lossPct,
            maxWire: link.currentParams().maxWire,
            delivered: del,
            recovered: rec &+ (sStats?.tailRebuilt ?? 0),
            bytesUp: snap.5,
            bytesDown: snap.6,
            harqNacks: link.nackCount(),
            harqAnswered: rep.answered
        )
        return TelemetrySnapshot(
            running: true,
            active: snap.1,
            transport: snap.2,
            uptimeSeconds: snap.3,
            engineVersion: Self.engineVersion,
            memoryHeadroomMB: headroom,
            stats: stats,
            paths: link.pathsSnapshot(),
            logSeq: logMeta.seq,
            logCount: logMeta.count,
            logCap: logMeta.cap
        )
    }

    public func logsSnapshot() -> LogsSnapshot {
        logger.snapshot()
    }

    // MARK: - Connection Establishment (UDP & Stream)

    private func establishUDP(
        endpoint: ServerEndpoint,
        psk: Data,
        cfg: TunnelConfig,
        obf: Obfuscator?,
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopInterval: Double,
        timeoutSeconds: Double,
        cancelCheck: (@Sendable () -> Bool)? = nil
    ) throws {
        let effectiveCancel: @Sendable () -> Bool = cancelCheck ?? { [weak self] in self?.isStopped() ?? true }
        let (session, wire, rttMs) = try UDPMultiPath.dialAndHandshake(
            endpoint: endpoint,
            psk: psk,
            paths: cfg.paths,
            obfuscator: obf,
            hopRange: hopRange,
            hopIntervalSeconds: hopInterval,
            timeoutSeconds: timeoutSeconds,
            isCancelled: effectiveCancel,
            ioQueue: ioQueue,
            logger: logger,
            onDatagramBatch: { [weak self] batch in
                self?.handleInboundDatagramBatch(batch, isStream: false)
            }
        )

        let (savedWin, savedMaxWire) = stateLock.withLock { st -> (DropWindow, Int) in
            st.haveCalib ? (st.calibWin, st.calibMaxWire) : (DropWindow(), cfg.maxWire)
        }
        let link = try TsubasaLink(session: session, win: savedWin, maxWire: savedMaxWire, policy: .auto)
        if cfg.fecEnabled {
            link.enableFEC(maxGen: cfg.fecGen, redundancy: cfg.fecMin)
            if cfg.fecHARQ {
                link.enableHARQ(HARQConfig())
            }
        }
        if obf != nil {
            link.enableObfs(overhead: Obfuscator.overhead)
        }
        if wire.pathCount > 1 {
            link.openPaths(wire.pathCount)
        }
        // Always enable ACKs so RTT/minRTT/path loss metrics populate even on single-path.
        link.enableAcks()

        let needReorder = cfg.reorder || wire.pathCount > 1
        let rb: ReorderBuffer? = needReorder ? {
            let b = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
            b.acceptLate(.seconds(1))
            return b
        }() : nil

        let calibrator = SizeWindowCalibrator(
            settings: SizeWindowCalibrator.Settings(maxWire: cfg.maxWire),
            sendReq: { [weak self] gen, specs in
                self?.sendCalibrationProbeReq(gen: gen, specs: specs) ?? false
            },
            onResult: { [weak self] win, maxWire in
                self?.applyCalibration(win: win, maxWire: maxWire)
            },
            shouldRunPeriodic: { [weak self] in
                self?.isActiveForPeriodicWork() ?? false
            },
            log: { [weak self] msg in
                self?.logger.log(msg)
            }
        )

        let hasStreams = link.hasCapability(TsubasaCrypto.capStream)
        let vdnsIP = cfg.isRuleMode ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: cfg.tunAddr)) ?? 0) : 0
        let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101

        let (oldTransport, oldCalib, shardsToCheck, streamsToClose) = stateLock.withLock { st -> (ActiveTransport, SizeWindowCalibrator?, [StreamShard], [StreamConn]) in
            let old = st.transport
            let prevCal = st.calibrator
            let now: ContinuousClock.Instant = .now
            let isAuto = cfg.transport.lowercased() == "auto"
            st.transport = .udp(wire)
            st.link = link
            st.calibrator = calibrator
            st.streamRTTMs = 0
            st.lastHS = now
            st.lastRX = now
            st.lastProgressRX = now
            st.txUnansweredSince = nil
            st.lastDataActivity = now
            st.lastFecAdaptData = nil
            st.allDeadSince = nil
            st.announcedHARQLinkID = 0
            st.fastTickCount = 0
            st.udpSessionBytesDown = 0
            st.udpCanaryLinkID = link.id
            st.udpCanaryTargetNum = isAuto ? 4 : 0
            st.udpCanaryVerified = !isAuto
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)

            if hasStreams && st.tcpBridge == nil {
                st.tcpBridge = LocalTCPBridge(
                    tunMTU: cfg.tunMTU,
                    virtualDNSIP: vdnsIP,
                    remoteDNSIP: remoteDNSIP,
                    openStream: { [weak self] addr in
                        guard let self else { throw StreamError.closed }
                        return try self.openStream(addr: addr)
                    },
                    deliverToTUN: { [weak self] pkts in
                        self?.deliverFromBridge(pkts)
                    }
                )
            }

            var toCheck: [StreamShard] = []
            var toClose: [StreamConn] = []
            if !st.streamShards.isEmpty {
                if hasStreams && st.streamServer == cfg.server {
                    toCheck = Array(st.streamShards.values)
                } else {
                    toClose = Array(st.streamShards.values.map(\.conn))
                    st.streamShards.removeAll()
                    st.streamByToken.removeAll()
                    st.streamRRNext = 0
                    st.streamServer = ""
                }
            }
            return (old, prevCal, toCheck, toClose)
        }
        oldCalib?.stop()
        for sc in streamsToClose { sc.close() }
        var closedShards: [StreamShard] = []
        var liveShards: [StreamConn] = []
        for shard in shardsToCheck {
            if shard.conn.isClosed {
                closedShards.append(shard)
            } else {
                liveShards.append(shard.conn)
            }
        }
        if !closedShards.isEmpty {
            let prune = closedShards
            stateLock.withLock { st in
                for shard in prune {
                    if st.streamShards[shard.path]?.token == shard.token {
                        st.streamShards.removeValue(forKey: shard.path)
                    }
                    if st.streamByToken[shard.token] === shard.conn {
                        st.streamByToken.removeValue(forKey: shard.token)
                    }
                }
            }
        }
        reorderLock.withLock { $0 = rb }

        // Make-before-break: drain old UDP sockets for 2s before closing.
        retireOldTransport(oldTransport)
        logger.log("UDP connected session=\(link.id) rtt=\(rttMs)ms paths=\(wire.pathCount) obfs=\(cfg.obfsPrefix) maxWire=\(savedMaxWire) streams=\(hasStreams ? "rc.3-stripes" : "off")")
        if !hasStreams {
            if link.peerAnnounced(TsubasaCrypto.capOldStream) {
                logger.log("server announces legacy rc.2 streams (CapOldStream) without rc.3 CapStream -> gracefully falling back to direct multi-path IP-over-UDP packet mode")
            } else {
                logger.log("server does not announce rc.3 CapStream -> gracefully running in direct multi-path IP-over-UDP packet mode")
            }
        }

        // CRITICAL for 4G/5G cellular MTU: immediately push SHAPECFG(win, maxWire=1360) so the
        // server lowers its egress ceiling from default 1452B (1480B IP) to 1360B (1388B IP) on RTT #1!
        wire.send(link.encodeShapeCfg(win: savedWin, maxWire: savedMaxWire))

        // Immediately announce HARQ capability if enabled (`FecCfgKeep` before inbound symbols arrive).
        var path0SentCount = 2 // 1 (handshake) + 1 (SHAPECFG)
        if cfg.fecEnabled && cfg.fecHARQ {
            wire.send(link.encodeFecKeep(least: cfg.fecMin, wide: false))
            stateLock.withLock { $0.announcedHARQLinkID = link.id }
            path0SentCount += 1
        }

        // Rebind all surviving StreamConn shard tokens to the new UDP session immediately!
        for sc in liveShards {
            sc.ping()
        }

        // In `auto` mode, run a post-handshake survival canary on path 0:
        // campus/CERNET stateful DPI firewalls allow UDP packets #1..#5 (so handshake passes!)
        // and permanently blackhole the 5-tuple starting at packet #6. Sending tiny probes +
        // explicit PROBEREQ(gen:0, size:64, count:2) at packet #6, +1000ms, and +1700ms cleanly
        // separates real 5-packet UDP blackholes from high burst-loss international links (e.g. Tokyo).
        if cfg.transport.lowercased() == "auto" {
            startUDPCanary(link: link, wire: wire, initialPath0Sent: path0SentCount, rttMs: rttMs)
        }

        // Start in-band size-window self-calibration (delayed 2s, discoverMTU=false).
        calibrator.start()
    }

    private func startUDPCanary(link: TsubasaLink, wire: UDPMultiPath, initialPath0Sent: Int, rttMs: Int) {
        let linkID = link.id
        let neededProbes = max(5, 8 - initialPath0Sent)
        let targetOrdinal = max(1, 6 - initialPath0Sent) // the exact 6th UDP datagram on path 0

        // Handshake = UDP pkt #1, sendNum[0] = 0..3 = pkts #2..#5, sendNum[0] = 4 = pkt #6.
        // Set target synchronously so early path-0 ACKs arriving before +240ms are never missed.
        stateLock.withLock { st in
            if st.udpCanaryLinkID == linkID && st.udpCanaryTargetNum == 0 {
                st.udpCanaryTargetNum = 4
            }
        }

        // Dedicated gen = 0 never collides with SizeWindowCalibrator (which starts at gen = 1).
        let canarySpecs = [ProbeSpec(size: 64, count: 2)]

        for i in 1...neededProbes {
            let delayMs = i * 80
            let sendProbeReq = (i == targetOrdinal)
            controlQueue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) { [weak self] in
                guard let self else { return }
                let stillActive = self.stateLock.withLock { st -> Bool in
                    st.running && !st.sleeping && st.udpCanaryLinkID == linkID && !st.udpCanaryVerified
                }
                guard stillActive else { return }
                if sendProbeReq, let req = try? link.encodeProbeReq(gen: 0, specs: canarySpecs) {
                    // Always send PROBEREQ at packet #6 regardless of singlePath/multiPath:
                    // servers immediately answer PROBEREQ with 2 PROBE frames even before acksOn
                    // activates or when a periodic ACK is lost in downlink burst loss.
                    wire.send(req)
                } else {
                    let (pkt, _) = link.keepaliveOn(path: 0)
                    wire.send(pkt)
                }
            }
        }

        // Two extra PROBEREQ retries at +1000ms and +1700ms so high burst-loss links
        // (e.g. 20-35% downlink burst loss on cellular/international routes) never false-fail.
        for retryDelayMs in [1000, 1700] {
            controlQueue.asyncAfter(deadline: .now() + .milliseconds(retryDelayMs)) { [weak self] in
                guard let self else { return }
                let stillActive = self.stateLock.withLock { st -> Bool in
                    st.running && !st.sleeping && st.udpCanaryLinkID == linkID && !st.udpCanaryVerified
                }
                guard stillActive else { return }
                if let req = try? link.encodeProbeReq(gen: 0, specs: canarySpecs) {
                    wire.send(req)
                } else {
                    let (pkt, _) = link.keepaliveOn(path: 0)
                    wire.send(pkt)
                }
            }
        }

        let deadlineSec = max(3.5, min(5.0, (Double(rttMs) / 1000.0) * 8.0))
        controlQueue.asyncAfter(deadline: .now() + deadlineSec) { [weak self] in
            guard let self else { return }
            let action: Bool? = self.stateLock.withLock { st -> Bool? in
                guard st.running && !st.sleeping && !st.reconnecting else { return nil }
                guard st.udpCanaryLinkID == linkID else { return nil }
                guard !st.udpCanaryVerified else { return nil }
                guard st.udpSessionBytesDown < 8192 else {
                    st.udpCanaryVerified = true
                    st.consecutiveDeadUDPs = 0
                    return nil
                }
                st.consecutiveDeadUDPs += 1
                return st.consecutiveDeadUDPs >= 2
            }
            if let escalateToStream = action {
                if escalateToStream {
                    self.logger.log(String(format: "UDP post-handshake blackholed (pkt >= 6 unacked after %.1fs, repeat) -> auto-switching to TCP/TLS", deadlineSec))
                    self.triggerReconnect(reason: "UDP blackholed after handshake", preferStream: true)
                } else {
                    self.logger.log(String(format: "UDP canary unacked after %.1fs -> retrying UDP on fresh port before TCP/TLS", deadlineSec))
                    self.triggerReconnect(reason: "UDP canary unacked (retry UDP)", preferStream: false)
                }
            }
        }
    }

    private func sendCalibrationProbeReq(gen: UInt32, specs: [ProbeSpec]) -> Bool {
        let (link, transport, running) = stateLock.withLock { ($0.link, $0.transport, $0.running) }
        guard running, let link, case .udp(let wire) = transport else { return false }
        guard let pkt = try? link.encodeProbeReq(gen: gen, specs: specs) else { return false }
        return wire.send(pkt)
    }

    private func applyCalibration(win: DropWindow, maxWire: Int) {
        let (link, transport) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport) in
            st.haveCalib = true
            st.calibWin = win
            st.calibMaxWire = maxWire
            return (st.link, st.transport)
        }
        guard let link else { return }
        try? link.setWindow(win, maxWire: maxWire)
        if case .udp(let wire) = transport {
            wire.send(link.encodeShapeCfg(win: win, maxWire: maxWire))
        }
        logger.log("calibrated: shaping wire [\(win.lo),\(win.hi)] maxWire=\(maxWire)")
    }

    private func establishStream(endpoint: ServerEndpoint, psk: Data, cfg: TunnelConfig) throws {
        let (session, stream, rttMs) = try TCPTLSStream.dialAndHandshake(
            endpoint: endpoint,
            psk: psk,
            sni: cfg.tcpSNI,
            insecure: cfg.tcpInsecure,
            queue: ioQueue,
            onMessages: { [weak self] msgs in
                self?.handleInboundDatagramBatch(msgs, isStream: true)
            },
            onDisconnect: { [weak self] reason in
                self?.logger.log("TCP/TLS disconnected (\(reason))")
                self?.triggerReconnect(reason: reason)
            }
        )

        // Stream is reliable & ordered: no FEC, no drop-window padding, max wire = 65507.
        let link = try TsubasaLink(session: session, win: DropWindow(), maxWire: SizingParams.maxUDPPayload, policy: .auto)

        let (oldTransport, oldCalib, oldStreamConns, oldBridge) = stateLock.withLock { st -> (ActiveTransport, SizeWindowCalibrator?, [StreamConn], LocalTCPBridge?) in
            let old = st.transport
            let prevCal = st.calibrator
            let scs = Array(st.streamShards.values.map(\.conn))
            let br = st.tcpBridge
            let now: ContinuousClock.Instant = .now
            st.transport = .stream(stream)
            st.link = link
            st.calibrator = nil
            st.streamShards.removeAll()
            st.streamByToken.removeAll()
            st.reservedStreamTokens.removeAll()
            st.streamRRNext = 0
            st.streamServer = ""
            st.tcpBridge = nil
            st.streamRTTMs = Double(rttMs)
            st.udpCanaryLinkID = 0
            st.udpCanaryVerified = true
            st.lastUDPProbeAt = now
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            st.lastHS = now
            st.lastRX = now
            st.lastProgressRX = now
            st.txUnansweredSince = nil
            st.allDeadSince = nil
            st.consecutiveDeadUDPs = 0
            return (old, prevCal, scs, br)
        }
        oldBridge?.stop()
        for sc in oldStreamConns { sc.close() }
        oldCalib?.stop()
        reorderLock.withLock { $0 = nil }
        retireOldTransport(oldTransport)

        stream.startPulse(queue: controlQueue) { [weak link] in
            link?.keepalive() ?? Data()
        }
        // Stream mode runs its own 5s pulse timer; disarm the 25ms UDP fastTimer so it stays at 0 Hz.
        stateLock.withLock { st in
            if case .stream = st.transport, !st.fastTimerSuspended {
                st.fastTimerSuspended = true
                st.fastTimer?.schedule(deadline: .distantFuture)
            }
        }
        logger.log("TCP/TLS connected session=\(link.id) rtt=\(rttMs)ms sni=\(cfg.tcpSNI.isEmpty ? "auto" : cfg.tcpSNI)")
    }

    private func retireOldTransport(_ old: ActiveTransport) {
        switch old {
        case .none:
            break
        case .udp(let oldWire):
            ioQueue.asyncAfter(deadline: .now() + 2.0) {
                oldWire.close()
            }
        case .stream(let oldStream):
            oldStream.close()
        }
    }

    // MARK: - Inbound Packet Handling (Batched for High-Throughput & Minimal Lock/Syscall Overhead)

    private func handleInboundDatagramBatch(_ batch: [Data], isStream: Bool) {
        let (link, transport, running, calibrator, activeStreams) = stateLock.withLock {
            ($0.link, $0.transport, $0.running, $0.calibrator, $0.streamByToken)
        }
        guard running, let link, !batch.isEmpty else { return }

        let now: ContinuousClock.Instant = .now
        var anyDecoded = false
        var sawRealProgress = false
        var sawData = false
        var sawStreamKA = false
        var sawUDPKeepalive = false
        var sawStreamFrame = false
        var sawProbe = false
        var sawOtherPathAck = false
        var maxPath0AckNum: UInt64 = 0
        var streamBytesDown: UInt64 = 0
        var firstStreamToken: UInt32 = 0
        var firstStreamConn: StreamConn?
        var firstStreamPackets: [Data] = []
        var extraStreamPackets: [UInt32: (conn: StreamConn, packets: [Data])]?
        var toDeliver: [Data] = []
        toDeliver.reserveCapacity(batch.count)
        var orderedPayloads: [(seq: UInt32, payload: Data)] = []
        if !isStream {
            orderedPayloads.reserveCapacity(batch.count)
        }

        for wire in batch {
            guard let events = try? link.decode(wire) else {
                continue
            }
            anyDecoded = true

            for ev in events {
                switch ev {
                case .data(let payload, let seq, let ordered):
                    sawRealProgress = true
                    sawData = true
                    if !isStream && ordered {
                        orderedPayloads.append((seq: seq, payload: payload))
                    } else {
                        toDeliver.append(payload)
                    }

                case .stream(let token, let data):
                    sawRealProgress = true
                    sawData = true
                    sawStreamFrame = true
                    if let sc = activeStreams[token] {
                        streamBytesDown &+= UInt64(data.count)
                        if firstStreamConn == nil {
                            firstStreamToken = token
                            firstStreamConn = sc
                            firstStreamPackets.append(data)
                        } else if token == firstStreamToken {
                            firstStreamPackets.append(data)
                        } else {
                            if extraStreamPackets == nil {
                                extraStreamPackets = [:]
                            }
                            if var entry = extraStreamPackets![token] {
                                entry.packets.append(data)
                                extraStreamPackets![token] = entry
                            } else {
                                extraStreamPackets![token] = (conn: sc, packets: [data])
                            }
                        }
                    }

                case .fecCfg(let redundancy, let lossPPM):
                    // Note: server emits periodic FECCFG timers even when uplink is dead,
                    // so FECCFG alone does NOT count as bidirectional `sawRealProgress`.
                    link.setRedundancy(redundancy)
                    link.setEgressLoss(ppm: lossPPM)

                case .nack(let entries):
                    sawRealProgress = true
                    for w in link.answerNack(entries) {
                        sendWire(w, over: transport)
                    }

                case .probeReq(let gen, let specs):
                    sawRealProgress = true
                    for sp in specs {
                        for _ in 0..<Int(sp.count) {
                            if let w = link.encodeProbe(gen: gen, targetWire: Int(sp.size)) {
                                sendWire(w, over: transport)
                            }
                        }
                    }

                case .shapeCfg(let win, let maxWire):
                    sawRealProgress = true
                    try? link.setWindow(win, maxWire: maxWire)

                case .ack(let path, let num):
                    // Server explicitly acknowledged our uplink packet(s) -> uplink is alive.
                    sawRealProgress = true
                    if path == 0 {
                        if num > maxPath0AckNum {
                            maxPath0AckNum = num
                        }
                    } else {
                        sawOtherPathAck = true
                    }

                case .keepalive:
                    // Unsolicited 1/s server dead-path keepalives do NOT count as uplink progress,
                    // whereas an rc.3 keepalive echo arriving right after our own keepalive probe
                    // (post-canary verification) confirms bidirectional liveness.
                    if isStream {
                        sawStreamKA = true
                    } else {
                        sawUDPKeepalive = true
                    }

                case .probe(let gen, let size):
                    sawRealProgress = true
                    sawProbe = true
                    calibrator?.onProbe(gen: gen, size: size)
                }
            }
        }

        guard anyDecoded else { return }
        let progress = sawRealProgress
        let gotData = sawData
        let gotUDPKeepalive = sawUDPKeepalive
        let gotStreamFrame = sawStreamFrame
        let gotProbe = sawProbe
        let gotOtherPathAck = sawOtherPathAck
        let streamDownDelta = streamBytesDown
        let path0Ack = maxPath0AckNum
        let curLinkID = link.id
        let needsFastAck = !isStream && link.hasOwedAcks()
        let wireToWake: UDPMultiPath? = stateLock.withLock { st in
            st.lastRX = now
            if streamDownDelta > 0 {
                st.bytesDown &+= streamDownDelta
                st.udpSessionBytesDown &+= streamDownDelta
                if st.udpSessionBytesDown >= 8192 {
                    st.udpCanaryVerified = true
                    st.consecutiveDeadUDPs = 0
                }
            }
            if st.udpCanaryLinkID == curLinkID && !st.udpCanaryVerified {
                if gotProbe || gotOtherPathAck || gotStreamFrame || (path0Ack > 0 && st.udpCanaryTargetNum > 0 && path0Ack >= st.udpCanaryTargetNum) {
                    st.udpCanaryVerified = true
                    st.consecutiveDeadUDPs = 0
                }
            }
            var echoProgress = false
            if gotUDPKeepalive,
               st.udpCanaryVerified,
               let probeAt = st.lastKeepaliveProbeAt,
               durationSeconds(now - probeAt) <= 2.5
            {
                st.lastKeepaliveProbeAt = nil
                echoProgress = true
            }
            if progress || echoProgress {
                st.lastProgressRX = now
                st.txUnansweredSince = nil
                st.allDeadSince = nil
            }
            if gotData {
                st.consecutiveDeadUDPs = 0
                st.lastDataActivity = now
                return Self.wakeFastTimerLocked(&st, resumePortHop: true)
            }
            if needsFastAck {
                // Wake fastTimer briefly (without resetting idle timer) so the owed ACK flushes
                // and fastTimer immediately returns to 0 Hz sleep.
                _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)
            }
            return nil
        }
        wireToWake?.setIdle(false)

        if let sc = firstStreamConn, !firstStreamPackets.isEmpty {
            sc.receiveBatch(firstStreamPackets)
        }
        if let extra = extraStreamPackets {
            for entry in extra.values where !entry.packets.isEmpty {
                entry.conn.receiveBatch(entry.packets)
            }
        }

        if isStream, case .stream(let s) = transport {
            s.noteAuthenticated(sawKeepalive: sawStreamKA)
        }

        if !orderedPayloads.isEmpty {
            let finalOrdered = orderedPayloads
            let ready: [Data] = reorderLock.withLock { rb in
                guard let rb else { return finalOrdered.map(\.payload) }
                var list: [Data] = []
                list.reserveCapacity(finalOrdered.count)
                for item in finalOrdered {
                    list.append(contentsOf: rb.push(seq: item.seq, payload: item.payload, now: now))
                }
                list.append(contentsOf: rb.flush(now: now))
                return list
            }
            toDeliver.append(contentsOf: ready)
        }

        if !toDeliver.isEmpty {
            deliverDown(toDeliver)
        }
    }

    private func deliverDown(_ packets: [Data]) {
        var valid: [Data] = []
        valid.reserveCapacity(packets.count)
        var bytes: UInt64 = 0
        for p in packets {
            guard !p.isEmpty, p.count <= 4096, (p[p.startIndex] >> 4) == 4 else { continue }
            valid.append(p)
            bytes &+= UInt64(p.count)
        }
        guard !valid.isEmpty else { return }
        let downDelta = bytes
        stateLock.withLock { st in
            st.bytesDown &+= downDelta
            st.udpSessionBytesDown &+= downDelta
            if st.udpSessionBytesDown >= 8192 {
                st.udpCanaryVerified = true
                st.consecutiveDeadUDPs = 0
            }
        }
        if let cb = deliverLock.withLock({ $0.callback }) {
            cb(valid)
        }
    }

    /// Delivers synthetic TCP segments from `LocalTCPBridge` to TUN without double-counting `bytesDown`
    /// (stream payload bytes are already tallied on inbound `.stream` frames).
    private func deliverFromBridge(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        if let cb = deliverLock.withLock({ $0.callback }) {
            cb(packets)
        }
    }

    private func sendWire(_ wire: Data, over transport: ActiveTransport) {
        switch transport {
        case .udp(let w):
            w.send(wire)
        case .stream(let s):
            s.send(wire, priority: false)
        case .none:
            break
        }
    }

    // MARK: - Adaptive 2-Gear Protocol Timers (Active 25ms / Idle 0 Hz)

    /// Re-arms `fastTimer` under `stateLock` so disarm (`.distantFuture`) and re-arm are strictly ordered.
    /// Returns the `UDPMultiPath` transport if port-hopping should also be resumed outside the lock.
    private static func wakeFastTimerLocked(_ st: inout CoreState, resumePortHop: Bool) -> UDPMultiPath? {
        guard st.running && !st.sleeping else { return nil }
        guard case .udp(let wire) = st.transport else { return nil }
        guard st.fastTimerSuspended else { return nil }
        st.fastTimerSuspended = false
        st.fastTickCount = 0
        st.fastTimer?.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25), leeway: .milliseconds(5))
        return resumePortHop ? wire : nil
    }

    private func isActiveForPeriodicWork() -> Bool {
        let now: ContinuousClock.Instant = .now
        return stateLock.withLock { st in
            st.running && !st.sleeping && !st.fastTimerSuspended && durationSeconds(now - st.lastDataActivity) < 30.0
        }
    }

    private static func nextJitteredKeepaliveMs(baseSeconds: Double) -> Int {
        let factor = Double.random(in: (1.0 - keepaliveJitterSpread)...(1.0 + keepaliveJitterSpread))
        return max(1000, Int((baseSeconds * factor * 1000.0).rounded()))
    }

    private func installTimers() {
        let (cfg, keepaliveSec) = stateLock.withLock { ($0.config, $0.keepaliveSec) }
        guard cfg != nil else { return }

        // 1. Consolidated adaptive fast timer:
        //    - Active gear: 25ms repeating (FEC flush, HARQ NACK, reorder hold, path probes, ACKs, FEC adapt, failover).
        //    - Idle gear: disarmed to `.distantFuture` (0 Hz CPU wakeups) once data is quiet >= 5.5s & queues are drained.
        let fast = DispatchSource.makeTimerSource(queue: controlQueue)
        fast.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25), leeway: .milliseconds(5))
        fast.setEventHandler { [weak self] in
            self?.onConsolidatedFastTick()
        }

        // 2. Coarse jittered keepalive timer (±30% random spread per beat, 2s coalescing leeway).
        let ka: DispatchSourceTimer? = keepaliveSec > 0 ? {
            let t = DispatchSource.makeTimerSource(queue: controlQueue)
            let ms = Self.nextJitteredKeepaliveMs(baseSeconds: keepaliveSec)
            t.schedule(deadline: .now() + .milliseconds(ms), leeway: .seconds(2))
            t.setEventHandler { [weak self] in
                self?.onKeepaliveTick()
            }
            return t
        }() : nil

        let (installed, oldFast, oldKA) = stateLock.withLock { st -> (Bool, DispatchSourceTimer?, DispatchSourceTimer?) in
            guard st.running && !st.sleeping else { return (false, nil, nil) }
            let pf = st.fastTimer
            let pk = st.keepaliveTimer
            st.fastTimer = fast
            st.fastTimerSuspended = false
            st.keepaliveTimer = ka
            st.fastTickCount = 0
            return (true, pf, pk)
        }
        oldFast?.cancel()
        oldKA?.cancel()
        if installed {
            fast.resume()
            ka?.resume()
        } else {
            fast.cancel()
            ka?.cancel()
        }
    }

    private func onConsolidatedFastTick() {
        let now: ContinuousClock.Instant = .now
        let snap = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, TunnelConfig?, UInt32, Int, ContinuousClock.Instant, ContinuousClock.Instant) in
            st.fastTickCount &+= 1
            return (st.link, st.transport, st.config, st.announcedHARQLinkID, st.fastTickCount, st.lastDataActivity, st.lastHS)
        }
        let (link, transport, cfg, announcedID, tick, lastData, lastHS) = snap
        guard let link, let cfg, case .udp(let wire) = transport else {
            stateLock.withLock { st in
                if !st.fastTimerSuspended {
                    st.fastTimerSuspended = true
                    st.fastTimer?.schedule(deadline: .distantFuture)
                }
            }
            return
        }

        // 1. FEC flush + initial HARQ announce + HARQ NACK scan (25ms)
        if cfg.fecEnabled {
            for w in link.flush() {
                wire.send(w)
            }
            if cfg.fecHARQ && announcedID != link.id {
                wire.send(link.encodeFecKeep(least: cfg.fecMin, wide: false))
                stateLock.withLock { $0.announcedHARQLinkID = link.id }
            }
            for w in link.nackScan() {
                wire.send(w)
            }
        }

        // 2. Reorder buffer hold-window flush (25ms -> 40ms hold)
        let (flushed, reorderPending): ([Data], Int) = reorderLock.withLock { rb in
            guard let rb else { return ([], 0) }
            let out = rb.flush(now: now)
            return (out, rb.pendingCount)
        }
        if !flushed.isEmpty {
            deliverDown(flushed)
        }

        // 3. Multi-path probes (active/initial only; idle & dead probes suppressed when !busy)
        for w in link.pathProbes() {
            wire.send(w)
        }

        // 4. ACKs every 10 ticks (~250ms), or immediately if woken specifically to flush an idle ACK.
        let dataAge = durationSeconds(now - lastData)
        let hsAge = durationSeconds(now - lastHS)
        let idleAckFlush = dataAge >= Self.idleQuietSeconds && link.hasOwedAcks()
        if (tick % 10 == 0 || idleAckFlush) && link.hasReceived() {
            for w in link.encodeAcks() {
                wire.send(w)
            }
        }

        // 5. Failover watchdog every 40 ticks (~1.0s)
        if tick % 40 == 0 {
            onFailoverTick()
        }

        // 6. Adaptive FEC feedback every 80 ticks (~2.0s) — skipped when idle & unchanged
        if cfg.fecEnabled && tick % 80 == 0 {
            onFECAdaptTick(link: link, wire: wire, cfg: cfg, dataAge: dataAge, lastData: lastData)
        }

        // 7. Log path summary every 400 ticks (~10s) when changed
        if link.isMultipath && tick % 400 == 0 {
            let paths = link.pathsSnapshot()
            let desc = paths.map { p -> String in
                let star = p.active ? "*" : ""
                if p.dead { return "\(p.id)\(star) dead" }
                if let loss = p.loss {
                    return String(format: "%d%@ %.1f%% %dms", p.id, star, loss * 100.0, p.rttMs)
                }
                return "\(p.id)\(star) measuring"
            }.joined(separator: " | ")
            let changed = stateLock.withLock { st -> Bool in
                if st.lastPathsDesc == desc { return false }
                st.lastPathsDesc = desc
                return true
            }
            if changed {
                logger.log("paths: \(desc)")
            }
        }

        // 8. Auto-shift to 0 Hz IDLE gear once traffic has been quiet >= 5.5s and all queues are drained.
        if dataAge >= Self.idleQuietSeconds
            && hsAge >= Self.idleQuietSeconds
            && reorderPending == 0
            && !link.hasPendingFastWork()
            && (!cfg.fecEnabled || !cfg.fecHARQ || announcedID == link.id)
        {
            let idleWire: UDPMultiPath? = stateLock.withLock { st in
                guard st.running && !st.sleeping && !st.fastTimerSuspended else { return nil }
                // Re-verify under lock that no packet arrived concurrently during this tick,
                // and keep the failover watchdog awake while outbound TX is still unanswered.
                let checkNow: ContinuousClock.Instant = .now
                let freshAge = durationSeconds(checkNow - st.lastDataActivity)
                guard freshAge >= Self.idleQuietSeconds else { return nil }
                if st.txUnansweredSince != nil, let tx = st.lastTX, durationSeconds(checkNow - tx) < 10.0 {
                    return nil
                }
                st.txUnansweredSince = nil
                st.fastTimerSuspended = true
                st.fastTimer?.schedule(deadline: .distantFuture)
                if case .udp(let w) = st.transport {
                    return w
                }
                return nil
            }
            idleWire?.setIdle(true)
        }
    }

    private func onFECAdaptTick(
        link: TsubasaLink,
        wire: UDPMultiPath,
        cfg: TunnelConfig,
        dataAge: Double,
        lastData: ContinuousClock.Instant
    ) {
        let (loss, symbols) = link.inboundLossSample()
        let peerK = Int(link.peerGenerationSize() + 0.5)
        let k = peerK >= 1 ? min(peerK, FECConstants.maxGenK) : cfg.fecGen
        // CRITICAL iOS 5G guard:
        // - Tiny startup samples (< 8 symbols, e.g. 1 lost pkt = 100%): hold at minR (1) to avoid 5x burst amplification.
        // - Medium warmup (8..<32 symbols): skip Wilson-upper inflation and cap at min(2, fecMax).
        // - Steady state (>= 32 symbols): full Wilson-upper adaptive FEC up to fecMax (4).
        let r: Int
        if symbols < 8 {
            r = cfg.fecMin
        } else if symbols < 32 {
            r = FECMath.repairsFor(p: loss, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: min(2, cfg.fecMax))
        } else {
            let p = FECMath.wilsonUpper(p: loss, n: symbols, z: 1.645)
            r = FECMath.repairsFor(p: p, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: cfg.fecMax)
        }

        // Skip redundant FECCFG when idle and neither redundancy nor data activity changed.
        let shouldSend: Bool = stateLock.withLock { st in
            if dataAge >= 5.0 && st.fecLastR == r && st.lastFecAdaptData == lastData {
                return false
            }
            st.lastFecAdaptData = lastData
            return true
        }
        guard shouldSend else { return }

        if symbols >= 64 && loss == 0 {
            wire.send(link.encodeFecRest(redundancy: cfg.fecMin))
        } else {
            wire.send(link.encodeFecCfg(redundancy: r, lossPPM: Int(loss * 1_000_000.0)))
        }

        // Log when requested redundancy changes or every 10th round (~20s)
        let logLine: String? = stateLock.withLock { st in
            st.fecAdaptRounds += 1
            if r == st.fecLastR && st.fecAdaptRounds < 10 {
                return nil
            }
            st.fecLastR = r
            st.fecAdaptRounds = 0
            if st.fecLogLinkID != link.id {
                st.fecLogLinkID = link.id
                st.fecLogGens = 0
                st.fecLogSources = 0
                st.fecLogRepairs = 0
            }
            let rep = link.repairStats()
            let ds = rep.sources &- st.fecLogSources
            let dr = rep.repairs &- st.fecLogRepairs
            st.fecLogGens = rep.gens
            st.fecLogSources = rep.sources
            st.fecLogRepairs = rep.repairs
            let overhead = ds > 0 ? (100.0 * Double(dr) / Double(ds)) : 0.0
            let nacks = link.nackCount()
            return String(
                format: "fec: inbound %.2f%% (%d syms, ~%d/gen) -> ask %d/gen | egress overhead %.1f%% (peer asks %d) | harq: %llu nacks, %llu ans",
                loss * 100.0, symbols, k, r, overhead, rep.redundancy, nacks, rep.answered
            )
        }
        if let logLine {
            logger.log(logLine)
        }
    }

    private func onKeepaliveTick() {
        let now: ContinuousClock.Instant = .now
        enum KeepaliveAction {
            case none
            case sendUDPKeepalive(TsubasaLink, UDPMultiPath)
            case probeUDPRecovery(endpoint: ServerEndpoint, psk: Data, obf: Obfuscator?, hopRange: (UInt16, UInt16)?, pathGen: UInt64)
        }

        let action: KeepaliveAction = stateLock.withLock { st in
            guard st.running && !st.sleeping else { return .none }
            if st.keepaliveSec > 0, let kaTimer = st.keepaliveTimer {
                let targetSec = st.keepaliveSec * Double.random(
                    in: (1.0 - Self.keepaliveJitterSpread)...(1.0 + Self.keepaliveJitterSpread)
                )
                let quietAge = durationSeconds(now - st.lastDataActivity)
                let minQuiet = st.keepaliveSec * (1.0 - Self.keepaliveJitterSpread)
                if quietAge < minQuiet {
                    // Traffic ran recently: defer next beat until a full jittered interval after `lastDataActivity`
                    // so post-burst 8s idle windows never emit premature keepalives.
                    let remMs = max(1000, Int(((targetSec - quietAge) * 1000.0).rounded()))
                    kaTimer.schedule(deadline: .now() + .milliseconds(remMs), leeway: .seconds(2))
                } else {
                    let nextMs = max(1000, Int((targetSec * 1000.0).rounded()))
                    kaTimer.schedule(deadline: .now() + .milliseconds(nextMs), leeway: .seconds(2))
                }
            }
            switch st.transport {
            case .udp(let wire):
                guard let link = st.link else { return .none }
                // Active data traffic already keeps NAT mappings & server session alive; skip redundant keepalive.
                if st.keepaliveSec > 0 && durationSeconds(now - st.lastDataActivity) < st.keepaliveSec * (1.0 - Self.keepaliveJitterSpread) {
                    return .none
                }
                st.lastKeepaliveProbeAt = now
                return .sendUDPKeepalive(link, wire)

            case .stream:
                // Zero-extra-idle-power TCP/TLS -> UDP+BBR auto-recovery:
                // Piggybacks on the existing coarse keepalive timer (no extra timers) and fires ONLY
                // when `auto` mode has seen real application traffic within the last 30s and at least
                // 120s have elapsed since the previous probe (strictly 0 packets when idle).
                guard let cfg = st.config, cfg.transport.lowercased() == "auto",
                      !st.reconnecting, !st.udpRecoveryProbing,
                      let ep = st.endpoint, let psk = st.psk else {
                    return .none
                }
                guard durationSeconds(now - st.lastDataActivity) < Self.udpRecoveryActiveWindowSeconds else {
                    return .none
                }
                guard durationSeconds(now - st.lastUDPProbeAt) >= Self.udpRecoveryIntervalSeconds else {
                    return .none
                }
                st.udpRecoveryProbing = true
                st.lastUDPProbeAt = now
                return .probeUDPRecovery(
                    endpoint: ep,
                    psk: psk,
                    obf: st.obfuscator,
                    hopRange: st.hopRange,
                    pathGen: st.pathGeneration
                )

            case .none:
                return .none
            }
        }

        switch action {
        case .none:
            break
        case .sendUDPKeepalive(let link, let wire):
            wire.send(link.keepalive())
        case .probeUDPRecovery(let endpoint, let psk, let obf, let hopRange, let pathGen):
            reconnectQueue.async { [weak self] in
                guard let self else { return }
                let stillEligible: @Sendable () -> Bool = { [weak self] in
                    guard let self else { return false }
                    return self.stateLock.withLock { st in
                        guard st.running && !st.sleeping && !st.reconnecting else { return false }
                        guard case .stream = st.transport else { return false }
                        return st.pathGeneration == pathGen
                    }
                }
                defer {
                    self.stateLock.withLock { $0.udpRecoveryProbing = false }
                }
                guard stillEligible() else { return }
                let ok = UDPMultiPath.probeUDPConnectivity(
                    endpoint: endpoint,
                    psk: psk,
                    obfuscator: obf,
                    hopRange: hopRange,
                    timeoutSeconds: 3.5,
                    isCancelled: { !stillEligible() }
                )
                if ok && stillEligible() {
                    self.logger.log("UDP recovery probe succeeded -> switching back from TCP/TLS to UDP+BBR")
                    self.triggerReconnect(reason: "UDP recovery from TCP/TLS", preferStream: false)
                }
            }
        }
    }

    private func onFailoverTick() {
        let now: ContinuousClock.Instant = .now
        let (action, halfTimeoutKeepalive): ((reason: String, escalateStream: Bool)?, (TsubasaLink, UDPMultiPath)?) = stateLock.withLock { st in
            guard st.running && !st.sleeping && !st.reconnecting else { return (nil, nil) }
            guard case .udp(let wire) = st.transport, let link = st.link, let cfg = st.config else { return (nil, nil) }
            guard let tx = st.lastTX else { return (nil, nil) }

            let txAge = durationSeconds(now - tx)
            guard txAge < 5.0 else {
                st.allDeadSince = nil
                st.txUnansweredSince = nil
                return (nil, nil)
            }

            // Condition 1: no real bidirectional progress (data/ACK/probe/NACK/keepalive-echo) while actively sending.
            // Measure strictly from `txUnansweredSince` (not wall-clock `lastProgressRX`) so waking from
            // idle >5.5s never misclassifies idle silence as a dead uplink before the first RTT returns.
            let hsAge = durationSeconds(now - st.lastHS)
            let isStartupWindow = hsAge < 25.0 && st.udpSessionBytesDown < 16384
            let silentLimit = isStartupWindow ? 6.0 : 8.0
            let deadLimit = isStartupWindow ? 3.5 : 4.0

            var triggerReason: String?
            var probeToSend: (TsubasaLink, UDPMultiPath)? = nil
            if let unansweredSince = st.txUnansweredSince {
                let unansweredSec = durationSeconds(now - unansweredSince)
                if unansweredSec >= silentLimit * 0.45 && st.udpCanaryVerified && st.lastKeepaliveProbeAt == nil {
                    st.lastKeepaliveProbeAt = now
                    probeToSend = (link, wire)
                }
                if unansweredSec > silentLimit {
                    triggerReason = String(format: "UDP uplink silent %.1fs (ignoring keepalives)", unansweredSec)
                }
            }

            // Condition 2: all multi-path tracks reported dead continuously while actively sending.
            if link.isMultipath && link.allPathsDead() {
                if st.allDeadSince == nil {
                    st.allDeadSince = now
                }
                if let since = st.allDeadSince, durationSeconds(now - since) >= deadLimit, triggerReason == nil {
                    triggerReason = String(format: "all UDP tracks dead >= %.1fs", deadLimit)
                }
            } else {
                st.allDeadSince = nil
            }

            guard let reason = triggerReason else { return (nil, probeToSend) }

            if hsAge > 30.0 {
                st.consecutiveDeadUDPs = 1
            } else {
                st.consecutiveDeadUDPs += 1
            }
            st.allDeadSince = nil
            st.txUnansweredSince = nil

            let isAuto = cfg.transport.lowercased() == "auto"
            let escalate = isAuto && st.consecutiveDeadUDPs >= 2
            return ((reason, escalate), nil)
        }

        if let (link, wire) = halfTimeoutKeepalive, action == nil {
            wire.send(link.keepalive())
        }
        if let action {
            if action.escalateStream {
                logger.log("\(action.reason) (repeat in auto mode) -> escalating to TCP/TLS")
                triggerReconnect(reason: action.reason, preferStream: true)
            } else {
                logger.log("\(action.reason) -> make-before-break UDP reconnect")
                triggerReconnect(reason: action.reason, preferStream: false)
            }
        }
    }

    private func triggerReconnect(reason: String, preferStream: Bool = false, settleMs: Int = 0) {
        let snapshot = stateLock.withLock { st -> (TunnelConfig, ServerEndpoint, Data, Obfuscator?, (UInt16, UInt16)?, Double, UInt64)? in
            guard st.running && !st.reconnecting else { return nil }
            guard let cfg = st.config, let ep = st.endpoint, let psk = st.psk else { return nil }
            st.reconnecting = true
            st.pendingPathChange = false
            return (cfg, ep, psk, st.obfuscator, st.hopRange, st.hopIntervalSec, st.pathGeneration)
        }
        guard let (cfg, ep, psk, obf, hopRange, hopInterval, initialGen) = snapshot else { return }

        reconnectQueue.async { [weak self] in
            guard let self else { return }
            defer {
                self.stateLock.withLock {
                    $0.reconnecting = false
                    $0.pendingPathChange = false
                }
            }
            if settleMs > 0 {
                Thread.sleep(forTimeInterval: Double(settleMs) / 1000.0)
            }
            var curGen = initialGen
            var backoffMs = 200
            let mode = cfg.transport.lowercased()
            var tryStreamFirst = preferStream && mode == "auto"
            var udpConsecutiveFails = 0

            while !self.isStopped() {
                // Consume any newer network path transition that arrived while dialing.
                let latestGen = self.stateLock.withLock { st -> UInt64 in
                    st.pendingPathChange = false
                    return st.pathGeneration
                }
                if latestGen != curGen {
                    curGen = latestGen
                    backoffMs = 200
                    udpConsecutiveFails = 0
                    tryStreamFirst = false
                    Thread.sleep(forTimeInterval: 0.25)
                }

                let attemptGen = curGen
                let cancelledForAttempt: @Sendable () -> Bool = { [weak self] in
                    guard let self else { return true }
                    return self.stateLock.withLock { !$0.running || $0.pathGeneration != attemptGen }
                }

                do {
                    switch mode {
                    case "tcp":
                        try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                    case "udp":
                        try self.establishUDP(
                            endpoint: ep, psk: psk, cfg: cfg, obf: obf,
                            hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                            cancelCheck: cancelledForAttempt
                        )
                    default:
                        if tryStreamFirst {
                            do {
                                try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                            } catch {
                                if self.isStopped() { return }
                                self.logger.log("reconnect: TCP/TLS escalation failed (\(error.localizedDescription)), retrying UDP")
                                tryStreamFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, obf: obf,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else {
                            do {
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, obf: obf,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            } catch {
                                if self.isStopped() { return }
                                if cancelledForAttempt() { continue }
                                udpConsecutiveFails += 1
                                // During Wi-Fi <-> 5G handoff, give UDP a second quick attempt before falling back to TCP/TLS.
                                if udpConsecutiveFails >= 2 {
                                    self.logger.log("reconnect: UDP failed (\(error.localizedDescription)), trying TCP/TLS")
                                    try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                                } else {
                                    throw error
                                }
                            }
                        }
                    }

                    // If another path change happened right as handshake completed, loop once more on the newest path.
                    let needsAnotherPass = self.stateLock.withLock { $0.pendingPathChange || $0.pathGeneration != attemptGen }
                    if needsAnotherPass {
                        self.logger.log("path changed during handshake -> refreshing on newest interface")
                        continue
                    }
                    self.logger.log("reconnected (\(reason))")
                    return
                } catch {
                    if self.isStopped() { return }
                    if cancelledForAttempt() {
                        backoffMs = 200
                        continue
                    }
                    self.logger.log("reconnect retry failed: \(error.localizedDescription)")
                    // Sleep in 100ms slices so an incoming path change wakes the loop immediately.
                    var remaining = backoffMs
                    while remaining > 0 && !self.isStopped() && !cancelledForAttempt() {
                        let step = min(100, remaining)
                        Thread.sleep(forTimeInterval: Double(step) / 1000.0)
                        remaining -= step
                    }
                    backoffMs = min(backoffMs * 2, 2000)
                }
            }
        }
    }

    private func isStopped() -> Bool {
        stateLock.withLock { !$0.running }
    }

    private func normalized(_ raw: TunnelConfig) -> TunnelConfig {
        var c = raw
        c.server = c.server.trimmingCharacters(in: .whitespacesAndNewlines)
        c.name = c.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if c.name.isEmpty { c.name = c.server }
        if c.paths < 1 || c.paths > TsubasaCrypto.maxPaths { c.paths = 4 }
        if c.fecGen <= 0 { c.fecGen = 16 }
        if c.fecMin <= 0 { c.fecMin = 1 }
        if c.fecMax <= 0 || c.fecMax > c.fecGen { c.fecMax = min(4, c.fecGen) }
        if c.fecTarget <= 0 { c.fecTarget = 0.001 }
        if c.obfsPrefix.isEmpty { c.obfsPrefix = "quic" }
        if c.transport.isEmpty { c.transport = "auto" }
        if c.maxWire <= 0 { c.maxWire = 1360 }
        return c
    }
}

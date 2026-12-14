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
    public static let engineVersion = "2.0.0-swift"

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
        var startedAt: Date = Date()
        var lastRX: ContinuousClock.Instant = .now
        var lastTX: ContinuousClock.Instant?
        var lastHS: ContinuousClock.Instant = .now
        var reconnecting: Bool = false
        var announcedHARQLinkID: UInt32 = 0

        var bytesUp: UInt64 = 0
        var bytesDown: UInt64 = 0

        // Timers (all driven on `timerQueue`)
        var timers: [DispatchSourceTimer] = []
        var ackTickCount: Int = 0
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
        let keepaliveSec = ConfigParsers.parseDurationSeconds(cfg.keepalive, defaultSeconds: 15.0)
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
            st.startedAt = Date()
            st.lastRX = .now
            st.lastTX = nil
            st.lastHS = .now
            st.reconnecting = false
            st.announcedHARQLinkID = 0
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
        let (oldTransport, timers) = stateLock.withLock { st -> (ActiveTransport, [DispatchSourceTimer]) in
            st.running = false
            st.sleeping = false
            st.reconnecting = false
            let tr = st.transport
            let tm = st.timers
            st.transport = .none
            st.link = nil
            st.timers.removeAll()
            return (tr, tm)
        }
        reorderLock.withLock { $0 = nil }
        deliverLock.withLock { $0.callback = nil }
        for t in timers { t.cancel() }
        switch oldTransport {
        case .udp(let w): w.close()
        case .stream(let s): s.close()
        case .none: break
        }
    }

    /// Feeds a burst of IPv4 packets read from `NEPacketTunnelFlow.readPackets`.
    public func pushPackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        let (link, transport, isRunning) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, Bool) in
            guard st.running else { return (nil, .none, false) }
            st.lastTX = .now
            return (st.link, st.transport, true)
        }
        guard isRunning, let link else { return }

        var totalBytes: UInt64 = 0
        for pkt in packets {
            guard !pkt.isEmpty, pkt.count <= 4096, (pkt[pkt.startIndex] >> 4) == 4 else { continue }
            totalBytes &+= UInt64(pkt.count)
            guard let wires = try? link.encode(pkt) else { continue }
            for w in wires {
                sendWire(w, over: transport)
            }
        }
        if totalBytes > 0 {
            let upDelta = totalBytes
            stateLock.withLock { $0.bytesUp &+= upDelta }
        }
    }

    /// Apple NE `defaultPath` KVO hook: seamlessly re-handshakes make-before-break when
    /// switching between Wi-Fi and 5G/Cellular without dropping the VPN tunnel interface!
    public func handleNetworkPathChange() {
        let shouldReconnect = stateLock.withLock { st -> Bool in
            guard st.running && !st.sleeping && !st.reconnecting else { return false }
            // Debounce rapid path oscillations within 1.5s of last handshake.
            return durationSeconds(.now - st.lastHS) >= 1.5
        }
        guard shouldReconnect else { return }
        logger.log("network path changed -> make-before-break reconnect")
        triggerReconnect(reason: "network path transition")
    }

    /// Apple NE `sleep(completionHandler:)` hook: pauses periodic timers to preserve battery.
    public func handleSleep() {
        let timers = stateLock.withLock { st -> [DispatchSourceTimer] in
            guard st.running, !st.sleeping else { return [] }
            st.sleeping = true
            let tm = st.timers
            st.timers.removeAll()
            return tm
        }
        for t in timers { t.cancel() }
        logger.log("device entering sleep -> paused background timers")
    }

    /// Apple NE `wake()` hook: resumes timers and sends an immediate keepalive probe.
    public func handleWake() {
        let (resumed, link, transport) = stateLock.withLock { st -> (Bool, TsubasaLink?, ActiveTransport) in
            guard st.running, st.sleeping else { return (false, nil, .none) }
            st.sleeping = false
            st.lastRX = .now
            return (true, st.link, st.transport)
        }
        guard resumed else { return }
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

        let snap = stateLock.withLock { st -> (Bool, String, String, Int, TsubasaLink?, UInt64, UInt64) in
            let up = st.running ? max(0, Int(Date().timeIntervalSince(st.startedAt))) : 0
            return (st.running, st.config?.name ?? "", st.transport.name, up, st.link, st.bytesUp, st.bytesDown)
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
        let stats = TunnelStatsSnapshot(
            rttMs: link.lastRTTSeconds() * 1000.0,
            minRttMs: link.minRTTSeconds() * 1000.0,
            btlBwMbps: link.btlBwBytesPerSec() * 8.0 / 1_000_000.0,
            lossPct: link.inboundLoss() * 100.0,
            maxWire: link.currentParams().maxWire,
            delivered: del,
            recovered: rec,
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
        timeoutSeconds: Double
    ) throws {
        let (session, wire, rttMs) = try UDPMultiPath.dialAndHandshake(
            endpoint: endpoint,
            psk: psk,
            paths: cfg.paths,
            obfuscator: obf,
            hopRange: hopRange,
            hopIntervalSeconds: hopInterval,
            timeoutSeconds: timeoutSeconds,
            isCancelled: { [weak self] in self?.isStopped() ?? true },
            ioQueue: ioQueue,
            logger: logger,
            onDatagramBatch: { [weak self] batch in
                self?.handleInboundDatagramBatch(batch, isStream: false)
            }
        )

        let link = try TsubasaLink(session: session, win: DropWindow(), maxWire: cfg.maxWire, policy: .auto)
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

        let oldTransport = stateLock.withLock { st -> ActiveTransport in
            let old = st.transport
            st.transport = .udp(wire)
            st.link = link
            st.lastHS = .now
            st.lastRX = .now
            st.announcedHARQLinkID = 0
            return old
        }
        reorderLock.withLock { $0 = rb }

        // Make-before-break: drain old UDP sockets for 2s before closing.
        retireOldTransport(oldTransport)
        logger.log("UDP connected session=\(link.id) rtt=\(rttMs)ms paths=\(wire.pathCount) obfs=\(cfg.obfsPrefix)")

        // Immediately announce HARQ capability if enabled.
        if cfg.fecEnabled && cfg.fecHARQ {
            wire.send(link.encodeFecCfg(redundancy: cfg.fecMin, lossPPM: 0))
            stateLock.withLock { $0.announcedHARQLinkID = link.id }
        }
    }

    private func establishStream(endpoint: ServerEndpoint, psk: Data, cfg: TunnelConfig) throws {
        let (session, stream) = try TCPTLSStream.dialAndHandshake(
            endpoint: endpoint,
            psk: psk,
            sni: cfg.tcpSNI,
            insecure: cfg.tcpInsecure,
            queue: ioQueue,
            onMessage: { [weak self] msg in
                self?.handleInboundDatagramBatch([msg], isStream: true)
            },
            onDisconnect: { [weak self] reason in
                self?.logger.log("TCP/TLS disconnected (\(reason))")
                self?.triggerReconnect(reason: reason)
            }
        )

        // Stream is reliable & ordered: no FEC, no drop-window padding, max wire = 65507.
        let link = try TsubasaLink(session: session, win: DropWindow(), maxWire: SizingParams.maxUDPPayload, policy: .auto)

        let oldTransport = stateLock.withLock { st -> ActiveTransport in
            let old = st.transport
            st.transport = .stream(stream)
            st.link = link
            st.lastHS = .now
            st.lastRX = .now
            return old
        }
        reorderLock.withLock { $0 = nil }
        retireOldTransport(oldTransport)

        stream.startPulse { [weak link] in
            link?.keepalive() ?? Data()
        }
        logger.log("TCP/TLS connected session=\(link.id) sni=\(cfg.tcpSNI.isEmpty ? "none" : cfg.tcpSNI)")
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
        let (link, transport, running) = stateLock.withLock { ($0.link, $0.transport, $0.running) }
        guard running, let link, !batch.isEmpty else { return }

        let now: ContinuousClock.Instant = .now
        var anyDecoded = false
        var sawStreamKA = false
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
                    if !isStream && ordered {
                        orderedPayloads.append((seq: seq, payload: payload))
                    } else {
                        toDeliver.append(payload)
                    }

                case .fecCfg(let redundancy, let lossPPM):
                    link.setRedundancy(redundancy)
                    link.setEgressLoss(ppm: lossPPM)

                case .nack(let entries):
                    for w in link.answerNack(entries) {
                        sendWire(w, over: transport)
                    }

                case .probeReq(let gen, let specs):
                    for sp in specs {
                        for _ in 0..<Int(sp.count) {
                            if let w = link.encodeProbe(gen: gen, targetWire: Int(sp.size)) {
                                sendWire(w, over: transport)
                            }
                        }
                    }

                case .shapeCfg(let win, let maxWire):
                    try? link.setWindow(win, maxWire: maxWire)

                case .keepalive:
                    if isStream { sawStreamKA = true }

                case .probe:
                    break
                }
            }
        }

        guard anyDecoded else { return }
        stateLock.withLock { $0.lastRX = now }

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
        stateLock.withLock { $0.bytesDown &+= downDelta }
        if let cb = deliverLock.withLock({ $0.callback }) {
            cb(valid)
        }
    }

    private func sendWire(_ wire: Data, over transport: ActiveTransport) {
        switch transport {
        case .udp(let w):
            w.send(wire)
        case .stream(let s):
            s.send(wire)
        case .none:
            break
        }
    }

    // MARK: - Protocol Timers

    private func installTimers() {
        let (cfg, keepaliveSec) = stateLock.withLock { ($0.config, $0.keepaliveSec) }
        guard let cfg else { return }
        var created: [DispatchSourceTimer] = []

        // 1. FEC flush (25ms) + HARQ NACK scan + Reorder buffer hold flush (40ms)
        if cfg.fecEnabled || cfg.reorder || cfg.paths > 1 {
            let t = DispatchSource.makeTimerSource(queue: controlQueue)
            t.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25), leeway: .milliseconds(5))
            t.setEventHandler { [weak self] in
                self?.onFastTick()
            }
            created.append(t)
        }

        // 2. FEC adapt (2s) with sampleN < 32 Wilson-upper guard & MaxRedundancy = cfg.fecMax (4)
        if cfg.fecEnabled {
            let t = DispatchSource.makeTimerSource(queue: controlQueue)
            t.schedule(deadline: .now() + .seconds(2), repeating: .seconds(2), leeway: .milliseconds(100))
            t.setEventHandler { [weak self] in
                self?.onFECAdaptTick()
            }
            created.append(t)
        }

        // 3. Path probes (25ms tick) & ACKs (every 250ms = 10 ticks)
        let ackTimer = DispatchSource.makeTimerSource(queue: controlQueue)
        ackTimer.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25), leeway: .milliseconds(5))
        ackTimer.setEventHandler { [weak self] in
            self?.onAckAndProbeTick()
        }
        created.append(ackTimer)

        // 4. Keepalive timer
        if keepaliveSec > 0 {
            let ka = DispatchSource.makeTimerSource(queue: controlQueue)
            let ms = max(1000, Int(keepaliveSec * 1000))
            ka.schedule(deadline: .now() + .milliseconds(ms), repeating: .milliseconds(ms), leeway: .milliseconds(500))
            ka.setEventHandler { [weak self] in
                self?.onKeepaliveTick()
            }
            created.append(ka)
        }

        // 5. Failover / silent-path watchdog (1s tick, 5s threshold while actively sending)
        let watch = DispatchSource.makeTimerSource(queue: controlQueue)
        watch.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(200))
        watch.setEventHandler { [weak self] in
            self?.onFailoverTick()
        }
        created.append(watch)

        let newTimers = created
        let installed = stateLock.withLock { st -> Bool in
            guard st.running && !st.sleeping else { return false }
            for old in st.timers { old.cancel() }
            st.timers = newTimers
            return true
        }
        if installed {
            for t in created { t.resume() }
        } else {
            for t in created { t.cancel() }
        }
    }

    private func onFastTick() {
        let (link, transport, cfg, announcedID) = stateLock.withLock {
            ($0.link, $0.transport, $0.config, $0.announcedHARQLinkID)
        }
        guard let link, let cfg, case .udp(let wire) = transport else { return }

        if cfg.fecEnabled {
            for w in link.flush() {
                wire.send(w)
            }
            if cfg.fecHARQ && announcedID != link.id {
                wire.send(link.encodeFecCfg(redundancy: cfg.fecMin, lossPPM: 0))
                stateLock.withLock { $0.announcedHARQLinkID = link.id }
            }
            for w in link.nackScan() {
                wire.send(w)
            }
        }

        let flushed: [Data] = reorderLock.withLock { rb in
            rb?.flush(now: .now) ?? []
        }
        if !flushed.isEmpty {
            deliverDown(flushed)
        }
    }

    private func onFECAdaptTick() {
        let (link, transport, cfg) = stateLock.withLock { ($0.link, $0.transport, $0.config) }
        guard let link, let cfg, case .udp(let wire) = transport else { return }

        let (loss, symbols) = link.inboundLossSample()
        let peerK = Int(link.peerGenerationSize() + 0.5)
        let k = peerK >= 1 ? min(peerK, FECConstants.maxGenK) : cfg.fecGen
        // CRITICAL iOS 5G guard: skip Wilson-upper explosion on tiny startup samples (< 32 symbols).
        let p = symbols >= 32 ? FECMath.wilsonUpper(p: loss, n: symbols, z: 1.645) : loss
        let r = FECMath.repairsFor(p: p, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: cfg.fecMax)

        wire.send(link.encodeFecCfg(redundancy: r, lossPPM: Int(loss * 1_000_000.0)))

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

    private func onAckAndProbeTick() {
        let (link, transport, tick) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, Int) in
            st.ackTickCount &+= 1
            return (st.link, st.transport, st.ackTickCount)
        }
        guard let link, case .udp(let wire) = transport else { return }

        for w in link.pathProbes() {
            wire.send(w)
        }
        // Send ACKs every 10 ticks (~250ms) when anything has arrived.
        if tick % 10 == 0 && link.hasReceived() {
            for w in link.encodeAcks() {
                wire.send(w)
            }
        }
        // Log path summary every ~10s when changed.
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
    }

    private func onKeepaliveTick() {
        let (link, transport) = stateLock.withLock { ($0.link, $0.transport) }
        guard let link, case .udp(let wire) = transport else { return }
        wire.send(link.keepalive())
    }

    private func onFailoverTick() {
        let shouldReconnect = stateLock.withLock { st -> Bool in
            guard st.running && !st.sleeping && !st.reconnecting else { return false }
            guard case .udp = st.transport else { return false }
            guard let tx = st.lastTX else { return false }
            let now: ContinuousClock.Instant = .now
            let rxSilent = durationSeconds(now - st.lastRX)
            let txAge = durationSeconds(now - tx)
            return rxSilent > 8.0 && txAge < 5.0
        }
        if shouldReconnect {
            logger.log("UDP path silent > 8s while actively sending -> reconnecting")
            triggerReconnect(reason: "silent path")
        }
    }

    private func triggerReconnect(reason: String) {
        let snapshot = stateLock.withLock { st -> (TunnelConfig, ServerEndpoint, Data, Obfuscator?, (UInt16, UInt16)?, Double)? in
            guard st.running && !st.reconnecting else { return nil }
            guard let cfg = st.config, let ep = st.endpoint, let psk = st.psk else { return nil }
            st.reconnecting = true
            return (cfg, ep, psk, st.obfuscator, st.hopRange, st.hopIntervalSec)
        }
        guard let (cfg, ep, psk, obf, hopRange, hopInterval) = snapshot else { return }

        reconnectQueue.async { [weak self] in
            guard let self else { return }
            defer {
                self.stateLock.withLock { $0.reconnecting = false }
            }
            var backoffMs = 250
            let mode = cfg.transport.lowercased()
            while !self.isStopped() {
                do {
                    switch mode {
                    case "tcp":
                        try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                    case "udp":
                        try self.establishUDP(
                            endpoint: ep, psk: psk, cfg: cfg, obf: obf,
                            hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 5.0
                        )
                    default:
                        do {
                            try self.establishUDP(
                                endpoint: ep, psk: psk, cfg: cfg, obf: obf,
                                hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 5.0
                            )
                        } catch {
                            if self.isStopped() { return }
                            self.logger.log("reconnect: UDP failed (\(error.localizedDescription)), trying TCP/TLS")
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                        }
                    }
                    self.logger.log("reconnected (\(reason))")
                    return
                } catch {
                    if self.isStopped() { return }
                    self.logger.log("reconnect retry failed: \(error.localizedDescription)")
                    Thread.sleep(forTimeInterval: Double(backoffMs) / 1000.0)
                    backoffMs = min(backoffMs * 2, 5000)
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

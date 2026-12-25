// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Pluggable Fake-TCP wire backend implemented by privileged desktop daemons
/// (e.g. macOS root `YamabikoDaemon` using XNU `SOCK_RAW` + `/dev/bpf*` + `pfctl`).
public protocol FakeTCPWireBackend: AnyObject, Sendable {
    var shaperOverhead: Int { get }
    @discardableResult func send(_ sealed: Data) -> Bool
    @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool
    func close()
}

/// Factory closure registered by a privileged host daemon to establish a Fake-TCP wire.
public typealias FakeTCPDialer = @Sendable (
    _ endpoint: ServerEndpoint,
    _ psk: Data,
    _ look: String,
    _ lookName: String,
    _ obfsEnabled: Bool,
    _ obfsPrefix: String,
    _ pqEnabled: Bool,
    _ timeoutSeconds: Double,
    _ isCancelled: @escaping @Sendable () -> Bool,
    _ ioQueue: DispatchQueue,
    _ logger: RingLogger,
    _ makeLink: @escaping (TsubasaSession, Int) throws -> TsubasaLink,
    _ onDatagramBatch: @escaping @Sendable ([Data]) -> Void,
    _ onDisconnect: @escaping @Sendable (String) -> Void
) throws -> (link: TsubasaLink, wire: any FakeTCPWireBackend, rttMs: Int)

/// Pure Swift `tsubasa-stealth` VPN Tunnel Engine designed for Apple `NEPacketTunnelProvider` & macOS daemon.
///
/// Features:
/// - Post-Quantum ML-KEM-768 (`CapPQ`) two-step upgrade AND 1-RTT Chrome 158 QUIC/TLS hybrid mimicry (`-look quic` / `-look tls`)
/// - Legacy QUIC / DTLS / TLS / Random AES-256-CTR obfuscation (`CommonCrypto`)
/// - Multi-path UDP (up to 16 tracks) + zero-drop make-before-break port hopping + `PathJoin`
/// - Wire Protocol v2 trailing TLV fields (`FieldAddrs4/6`, `FieldPlace`) + GF(256) Random Linear FEC + HARQ NACK + Reorder buffer
/// - Optional Fake-TCP (`faketcp` / `faketcp-auto` with `AutoWireStateMachine`) via privileged macOS root XNU backend,
///   with graceful TCP/TLS fallback on non-root macOS & sandboxed iOS
/// - Apple NE lifecycle hooks: `handleNetworkPathChange()`, `handleSleep()`, `handleWake()`
/// - Fixed-cap 120-line circular ring logger + `os.Logger`, split telemetry vs logs IPC
public final class TsubasaEngine: @unchecked Sendable {
    public static let engineVersion = "3.3.0-swift"

    /// Maximum idle lifetime of a 0-stream `StreamConn` before lazily rotating its token on the next `openStream`
    /// (stays safely below Go server's `streamIdle = 120s` while keeping background timers at 0 Hz `.distantFuture`).
    private static let streamConnMaxIdleSeconds: Double = 110.0

    /// Random spread (±30%) applied to each NAT keepalive beat to prevent periodic wire timing signatures.
    private static let keepaliveJitterSpread: Double = 0.30

    /// Seconds of data silence before shifting the 25ms fast timer to 0 Hz (`.distantFuture`)
    /// and pausing background port-hopping so iOS/macOS CPUs and 5G radios can deep-sleep.
    /// Kept above `PathSet.busyForSeconds` (2s) and `onFailoverTick`'s active TX window (5s).
    private static let idleQuietSeconds: Double = 5.5

    /// Cooldown between active-traffic UDP recovery probes while running on TCP/TLS in `auto` mode.
    private static let udpRecoveryIntervalSeconds: Double = 120.0

    /// Maximum age of real application data required to trigger a TCP/TLS -> UDP recovery probe
    /// (ensures strictly 0 packets / 0 sockets when idle).
    private static let udpRecoveryActiveWindowSeconds: Double = 30.0

    /// Matches upstream `third_party/tsubasa/relay/warn.go` (`FakeTCPWarning`):
    /// returns a non-nil warning when Fake-TCP flows to a non-loopback address would open with
    /// non-TLS/random-looking bytes that censors are known to RST.
    public static func fakeTCPWarning(
        transport: String,
        obfsEnabled: Bool,
        obfsPrefix: String,
        look: String,
        serverAddr: String
    ) -> String? {
        let mode = transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard mode == "faketcp" || mode == "faketcp-auto" else { return nil }
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let prefixLower = obfsPrefix.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard obfsEnabled, prefixLower != "tls", lookLower.isEmpty, !isLoopbackAddress(serverAddr) else {
            return nil
        }
        return "warning: fake-TCP flows to \(serverAddr) would open with bytes that look random, and a censor is known to block a TCP flow whose first data does, letting through those that begin as TLS or HTTP do. Give both ends a look (look = \"tls\" in yamabiko; -look quic on tsubasa-tun and tsubasa-client, which under TCP headers opens as TLS), or at least the TLS prefix (-obfs-prefix tls, obfs.prefix = \"tls\")."
    }

    private static func isLoopbackAddress(_ addr: String) -> Bool {
        var host = addr.trimmingCharacters(in: .whitespacesAndNewlines)
        if let ep = ServerEndpoint.parse(host) {
            host = ep.host
        }
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        if host.lowercased() == "localhost" {
            return true
        }
        var addr4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &addr4) == 1 }) {
            let ip = UInt32(bigEndian: addr4.s_addr)
            return (ip >> 24) == 127
        }
        var addr6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &addr6) == 1 }) {
            return withUnsafeBytes(of: &addr6) { raw in
                guard raw.count == 16 else { return false }
                for i in 0..<15 where raw[i] != 0 { return false }
                return raw[15] == 1
            }
        }
        return false
    }

    /// Race-free one-shot gate binding a specific `FakeTCPWireBackend` instance's `onDisconnect`
    /// callback to `TsubasaEngine`: ignores disconnects from retired make-before-break transports
    /// and preserves any RST that arrived during the install boundary before `arm()`.
    private final class FakeTCPDisconnectGate: @unchecked Sendable {
        private struct State {
            var armed: Bool = false
            var retired: Bool = false
            var pendingReason: String? = nil
        }
        private let lock = OSAllocatedUnfairLock(initialState: State())

        /// Returns `true` if the caller should immediately forward `reason` to `TsubasaEngine`.
        func signal(_ reason: String) -> Bool {
            lock.withLock { st in
                if st.retired { return false }
                if !st.armed {
                    if st.pendingReason == nil {
                        st.pendingReason = reason
                    }
                    return false
                }
                st.retired = true
                return true
            }
        }

        /// Arms this gate once installed as the active transport; returns any buffered early disconnect reason.
        func arm() -> String? {
            lock.withLock { st in
                if st.retired { return nil }
                st.armed = true
                if let pending = st.pendingReason {
                    st.pendingReason = nil
                    st.retired = true
                    return pending
                }
                return nil
            }
        }

        func retire() {
            lock.withLock { st in
                st.retired = true
                st.pendingReason = nil
            }
        }
    }

    private struct ActiveStreamConn {
        let token: UInt32
        let conn: StreamConn
        let server: String
    }

    private enum ActiveTransport {
        case none
        case udp(UDPMultiPath)
        case faketcp(any FakeTCPWireBackend)
        case stream(TCPTLSStream)

        var name: String {
            switch self {
            case .none: return "none"
            case .udp: return "udp"
            case .faketcp: return "faketcp"
            case .stream: return "tcp/tls"
            }
        }

        var isDatagram: Bool {
            switch self {
            case .udp, .faketcp: return true
            case .none, .stream: return false
            }
        }
    }

    private struct CoreState {
        var running: Bool = false
        var sleeping: Bool = false
        var config: TunnelConfig?
        var endpoint: ServerEndpoint?
        var psk: Data?
        var shaper: (any WireShaper)?
        var hopRange: (lo: UInt16, hi: UInt16)?
        var hopIntervalSec: Double = 120.0
        var keepaliveSec: Double = 15.0
        var autoWire: AutoWireStateMachine?
        var autoWireProbeUp: Bool = false
        var autoWireProbing: Bool = false

        var transport: ActiveTransport = .none
        var link: TsubasaLink?
        var reorder: ReorderBuffer?
        var calibrator: SizeWindowCalibrator?
        var activeStream: ActiveStreamConn?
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
        var consecutiveFakeTCPResets: Int = 0
        var fakeTCPResetBackoffMs: Int = 0
        var fakeTCPDisconnectGate: FakeTCPDisconnectGate? = nil
        var pendingFakeTCPDisconnectReason: String? = nil
        var failoverSilentLimitOverride: Double? = nil
        var reconnecting: Bool = false
        var pendingPathChange: Bool = false
        var pathGeneration: UInt64 = 0
        var announcedHARQLinkID: UInt32 = 0

        var bytesUp: UInt64 = 0
        var bytesDown: UInt64 = 0
        var streamRTTMs: Double = 0
        var streamLate: UInt64 = 0
        var streamAnswers: UInt64 = 0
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

    private struct FakeTCPDialerBox: Sendable {
        var dialer: FakeTCPDialer?
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: CoreState())
    private let reorderLock = OSAllocatedUnfairLock<ReorderBuffer?>(initialState: nil)
    private let ioQueue = DispatchQueue(label: "com.theslugger.yamabiko.io", qos: .userInitiated)
    private let controlQueue = DispatchQueue(label: "com.theslugger.yamabiko.ctrl", qos: .utility)
    private let reconnectQueue = DispatchQueue(label: "com.theslugger.yamabiko.reconnect", qos: .utility)
    private let logger = RingLogger(capacity: RingLogger.defaultCapacity)
    private let deliverLock = OSAllocatedUnfairLock(initialState: DeliverBox())
    private let fakeTCPDialerLock = OSAllocatedUnfairLock(initialState: FakeTCPDialerBox())
    private let fallbackStreamPath = PathEstimator()

    /// Test hook allowing automated verification suites (`TsubasaCoreTests` / `TsubasaVerify`) to
    /// exercise the real `onFailoverTick()` keepalive probe and make-before-break reconnect path
    /// without sleeping 6-8s. Leave unset (`nil`) in production.
    public func setFailoverSilentLimitForTesting(_ seconds: Double?) {
        stateLock.withLock { $0.failoverSilentLimitOverride = seconds }
    }

    public init(fakeTCPDialer: FakeTCPDialer? = nil) {
        self.fakeTCPDialerLock.withLock { $0.dialer = fakeTCPDialer }
    }

    public func setFakeTCPDialer(_ dialer: FakeTCPDialer?) {
        fakeTCPDialerLock.withLock { $0.dialer = dialer }
    }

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
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let rawHopInterval = cfg.portHopInterval.trimmingCharacters(in: .whitespacesAndNewlines)
        // v312.25: port-hop defaults to 15m (900s) under `-look`, and `"0"` explicitly disables hopping.
        let hopInterval: Double
        if rawHopInterval == "0" || rawHopInterval == "0s" || rawHopInterval == "0m" {
            hopInterval = 0
        } else if rawHopInterval.isEmpty && !lookLower.isEmpty {
            hopInterval = 900.0
        } else {
            hopInterval = ConfigParsers.parseDurationSeconds(rawHopInterval, defaultSeconds: 120.0)
        }
        let rawKeepaliveSec = ConfigParsers.parseDurationSeconds(cfg.keepalive, defaultSeconds: 15.0)
        // Floor default keepalive to >=25s on both iOS and macOS so even with -30% jitter
        // (25 * 0.70 = 17.5s), post-burst 8s idle windows stay 100% silent (tx=0, rx=0) while
        // keeping cellular/Wi-Fi NAT pinholes alive well below the server's 120s reaper.
        let keepaliveSec = rawKeepaliveSec > 0 ? max(25.0, rawKeepaliveSec) : 0
        let shaper: (any WireShaper)?
        if lookLower == "quic" {
            shaper = MimicDataShaper(psk: psk, isClient: true)
        } else if lookLower == "tls" {
            shaper = nil
        } else if cfg.obfsEnabled {
            shaper = Obfuscator(psk: psk, mode: ObfsMode(fromWireName: cfg.obfsPrefix))
        } else {
            shaper = nil
        }

        let hasFakeTCPBackend = fakeTCPDialerLock.withLock { $0.dialer != nil }
        let mode = cfg.transport.lowercased()

        deliverLock.withLock { $0.callback = deliverPackets }
        stateLock.withLock { st in
            st.config = cfg
            st.endpoint = endpoint
            st.psk = psk
            st.shaper = shaper
            st.hopRange = hopRange
            st.hopIntervalSec = hopInterval
            st.keepaliveSec = keepaliveSec
            st.autoWire = (mode == "faketcp-auto" && hasFakeTCPBackend) ? AutoWireStateMachine() : nil
            st.autoWireProbeUp = false
            st.autoWireProbing = false
            st.running = true
            st.sleeping = false
            st.bytesUp = 0
            st.bytesDown = 0
            st.streamRTTMs = 0
            st.streamLate = 0
            st.streamAnswers = 0
            st.udpSessionBytesDown = 0
            st.udpCanaryLinkID = 0
            st.udpCanaryTargetNum = 0
            st.udpCanaryVerified = false
            st.lastUDPProbeAt = .now
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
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
            st.consecutiveFakeTCPResets = 0
            st.fakeTCPResetBackoffMs = 0
            st.fakeTCPDisconnectGate?.retire()
            st.fakeTCPDisconnectGate = nil
            st.pendingFakeTCPDisconnectReason = nil
            st.haveCalib = false
            st.calibWin = DropWindow()
            st.calibMaxWire = cfg.maxWire
            st.reconnecting = false
            st.announcedHARQLinkID = 0
            st.fastTimerSuspended = false
            st.fastTickCount = 0
        }

        let obfsDesc = lookLower.isEmpty ? (cfg.obfsEnabled ? cfg.obfsPrefix : "off") : "look=\(lookLower)(\(cfg.lookName.isEmpty ? cfg.tcpSNI : cfg.lookName))"
        logger.log("--- connecting \(cfg.server) (transport=\(mode) \(obfsDesc) pq=\(cfg.pqEnabled ? "on" : "off") hop=\(cfg.portHop) paths=\(cfg.paths) mtu=\(cfg.tunMTU) engine=swift) ---")
        let fakePort: UInt16 = (cfg.fakeTCPPort > 0 && cfg.fakeTCPPort <= 65535)
            ? UInt16(cfg.fakeTCPPort)
            : endpoint.port
        if let warn = Self.fakeTCPWarning(
            transport: mode,
            obfsEnabled: cfg.obfsEnabled,
            obfsPrefix: cfg.obfsPrefix,
            look: lookLower,
            serverAddr: "\(endpoint.host):\(fakePort)"
        ) {
            logger.log(warn)
        }

        do {
            switch mode {
            case "tcp":
                try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
            case "udp":
                if lookLower == "tls" {
                    logger.log("look=tls is TCP-only -> connecting via TCP TLS mimicry")
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                } else {
                    try establishUDP(
                        endpoint: endpoint,
                        psk: psk,
                        cfg: cfg,
                        shaper: shaper,
                        hopRange: hopRange,
                        hopInterval: hopInterval,
                        timeoutSeconds: 6.0
                    )
                }
            case "faketcp":
                if hasFakeTCPBackend {
                    try establishFakeTCP(endpoint: endpoint, psk: psk, cfg: cfg, timeoutSeconds: 6.0)
                } else {
                    logger.log("Fake-TCP requires macOS root daemon (euid==0); falling back to TCP/TLS")
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                }
            case "faketcp-auto":
                if !hasFakeTCPBackend {
                    logger.log("faketcp-auto: Fake-TCP backend unavailable (non-root or iOS sandbox); falling back to UDP/TCP-TLS auto")
                }
                do {
                    try establishUDP(
                        endpoint: endpoint,
                        psk: psk,
                        cfg: cfg,
                        shaper: shaper,
                        hopRange: hopRange,
                        hopInterval: hopInterval,
                        timeoutSeconds: 6.0
                    )
                } catch let cryptoErr as TsubasaCryptoError {
                    if case .unsupportedVersion = cryptoErr { throw cryptoErr }
                    if isStopped() { throw cryptoErr }
                    if hasFakeTCPBackend {
                        logger.log("faketcp-auto -> UDP failed (\(cryptoErr.localizedDescription)), switching to Fake-TCP")
                        try establishFakeTCP(endpoint: endpoint, psk: psk, cfg: cfg, timeoutSeconds: 6.0)
                    } else {
                        logger.log("faketcp-auto -> UDP failed (\(cryptoErr.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                    }
                } catch {
                    if isStopped() { throw error }
                    if hasFakeTCPBackend {
                        logger.log("faketcp-auto -> UDP failed (\(error.localizedDescription)), switching to Fake-TCP")
                        try establishFakeTCP(endpoint: endpoint, psk: psk, cfg: cfg, timeoutSeconds: 6.0)
                    } else {
                        logger.log("faketcp-auto -> UDP failed (\(error.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                    }
                }
            default: // "auto": try UDP for 6s (unless look=tls), then transparently fall back to TCP/TLS
                if lookLower == "tls" {
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                } else {
                    do {
                        try establishUDP(
                            endpoint: endpoint,
                            psk: psk,
                            cfg: cfg,
                            shaper: shaper,
                            hopRange: hopRange,
                            hopInterval: hopInterval,
                            timeoutSeconds: 6.0
                        )
                    } catch let cryptoErr as TsubasaCryptoError {
                        if case .unsupportedVersion = cryptoErr {
                            throw cryptoErr
                        }
                        if isStopped() { throw cryptoErr }
                        logger.log("auto -> UDP failed (\(cryptoErr.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                    } catch {
                        if isStopped() { throw error }
                        logger.log("auto -> UDP failed (\(error.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg)
                    }
                }
            }
            installTimers()
        } catch {
            stop()
            throw error
        }
    }

    public func stop() {
        let (oldTransport, fastTimer, kaTimer, oldCalib, oldStreamConn, oldBridge, oldFakeGate) = stateLock.withLock { st -> (ActiveTransport, DispatchSourceTimer?, DispatchSourceTimer?, SizeWindowCalibrator?, StreamConn?, LocalTCPBridge?, FakeTCPDisconnectGate?) in
            st.running = false
            st.sleeping = false
            st.reconnecting = false
            st.udpRecoveryProbing = false
            st.fastTimerSuspended = false
            let tr = st.transport
            let ft = st.fastTimer
            let kt = st.keepaliveTimer
            let cal = st.calibrator
            let sc = st.activeStream?.conn
            let br = st.tcpBridge
            let fg = st.fakeTCPDisconnectGate
            st.transport = .none
            st.link = nil
            st.calibrator = nil
            st.activeStream = nil
            st.tcpBridge = nil
            st.fakeTCPDisconnectGate = nil
            st.pendingFakeTCPDisconnectReason = nil
            st.fastTimer = nil
            st.keepaliveTimer = nil
            return (tr, ft, kt, cal, sc, br, fg)
        }
        oldFakeGate?.retire()
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCalib?.stop()
        reorderLock.withLock { $0 = nil }
        deliverLock.withLock { $0.callback = nil }
        fastTimer?.cancel()
        kaTimer?.cancel()
        switch oldTransport {
        case .udp(let w): w.close()
        case .faketcp(let w): w.close()
        case .stream(let s): s.close()
        case .none: break
        }
    }

    /// Updates routing policy (`"rule"` vs `"global"`) live without restarting the tunnel,
    /// keeping `LocalTCPBridge.virtualDNSIP` (for TCP:53 fallback) in sync across live toggles and reconnects.
    public func setRoutingPolicy(_ policy: String) {
        let isRule = policy.lowercased() != "global"
        let normalized = isRule ? "rule" : "global"
        let (bridge, vdnsIP) = stateLock.withLock { st -> (LocalTCPBridge?, UInt32) in
            st.config?.routingPolicy = normalized
            let tunAddr = st.config?.tunAddr ?? "10.9.0.42/24"
            let ip = isRule ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
            return (st.tcpBridge, ip)
        }
        bridge?.setVirtualDNSIP(vdnsIP)
    }

    /// Reports whether the active datagram session negotiated `CapStream` (BBR + Tail-FEC reliable streams).
    public var streamsAvailable: Bool {
        stateLock.withLock { st in
            guard st.running, st.transport.isDatagram, let link = st.link else { return false }
            return link.hasCapability(TsubasaCrypto.capStream)
        }
    }

    /// Reports whether the active tunnel session is protected by post-quantum ML-KEM-768 keys (phase 1).
    public var isPQSecured: Bool {
        stateLock.withLock { st in
            guard st.running, let link = st.link else { return false }
            return link.isSecured
        }
    }

    /// Reports whether the active tunnel session negotiated `Cap312` (8B short headers & short frames).
    public var isCap312Active: Bool {
        stateLock.withLock { st in
            guard st.running, let link = st.link else { return false }
            return link.hasCapability(TsubasaCrypto.cap312)
        }
    }

    /// Reports whether the active QUIC look session negotiated `CapBack` (browser-lifecycle 0-RTT resume).
    public var isCapBackActive: Bool {
        stateLock.withLock { st in
            guard st.running, case .udp(let wire) = st.transport else { return false }
            return wire.isCapBackActive
        }
    }

    /// Returns the active session ID if connected, or `nil`.
    public var activeSessionID: UInt32? {
        stateLock.withLock { st in
            guard st.running, let link = st.link else { return nil }
            return link.session.id
        }
    }

    /// Forces any active `CapBack` QUIC browser flows into retired state so the next packet resumes
    /// with a returning ClientHello + 0-RTT `0xD0` early-data packet (for live interop verification).
    public func forceRetireCapBackFlowsForTesting() {
        let udpWire: UDPMultiPath? = stateLock.withLock { st in
            if case .udp(let w) = st.transport { return w }
            return nil
        }
        udpWire?.forceRetireFlowsForTesting()
    }

    /// Reports whether the consolidated 25ms fast timer is currently disarmed (0 Hz idle state).
    public var isFastTimerDisarmed: Bool {
        stateLock.withLock { $0.fastTimerSuspended }
    }

    /// Opens a reliable BBR + stripe-FEC stream directly to `addr` (`"host:port"`),
    /// matching upstream `AFK-in-RL/tsubasa` `relay/streams.go` (`Client.OpenStream`):
    /// one `StreamConn` per tunnel session, steered onto `pickSteady()` by `PathSet`.
    public func openStream(addr: String) throws -> TsubasaStream {
        guard let conn = ensureStreamConn() else {
            throw StreamError.unavailable
        }
        do {
            return try conn.open(addr: addr)
        } catch StreamError.closed {
            guard let fresh = ensureStreamConn() else {
                throw StreamError.unavailable
            }
            return try fresh.open(addr: addr)
        }
    }

    public func streamStats() -> StreamStats? {
        let conn = stateLock.withLock { $0.activeStream?.conn }
        guard let conn, !conn.isClosed else { return nil }
        return conn.stats
    }

    private func ensureStreamConn() -> StreamConn? {
        let fast = stateLock.withLock { st -> (running: Bool, link: TsubasaLink?, server: String?, cur: ActiveStreamConn?) in
            guard st.running, st.transport.isDatagram, let link = st.link,
                  link.hasCapability(TsubasaCrypto.capStream),
                  let server = st.config?.server else {
                return (false, nil, nil, nil)
            }
            return (true, link, server, st.activeStream?.server == server ? st.activeStream : nil)
        }
        guard fast.running, let link = fast.link, let server = fast.server else { return nil }
        if let cur = fast.cur, !cur.conn.isClosed {
            if !(cur.conn.openStreamCount == 0 && cur.conn.idleDurationSeconds > Self.streamConnMaxIdleSeconds) {
                return cur.conn
            }
        }

        let rawRTT = link.minRTTSeconds() > 0 ? link.minRTTSeconds() : link.handshakeRTTSeconds()
        let initRTT = rawRTT > 0 ? min(max(rawRTT, 0.020), 0.300) : 0.250
        let initMSS = link.maxStreamPayload()
        var token = UInt32.random(in: 1...UInt32.max)
        if let prev = fast.cur, token == prev.token {
            token = token &+ 1
            if token == 0 { token = 1 }
        }
        let assignedToken = token
        let candidate = StreamConn(config: StreamConfig(
            send: { [weak self] pkt, filler in
                self?.sendStreamPacket(token: assignedToken, pkt: pkt, filler: filler) ?? false
            },
            sendBatch: { [weak self] pkts, fillers in
                self?.sendStreamBatch(token: assignedToken, pkts: pkts, fillers: fillers) ?? false
            },
            sendOnPath: { [weak self] path, pkt, filler in
                self?.sendStreamPacket(on: path, token: assignedToken, pkt: pkt, filler: filler) ?? false
            },
            sendBatchOnPath: { [weak self] path, pkts, fillers in
                self?.sendStreamBatch(on: path, token: assignedToken, pkts: pkts, fillers: fillers) ?? false
            },
            overhead: link.streamOverhead(),
            path: { [weak self] in
                self?.currentStreamPath() ?? PathEstimator()
            },
            paths: { [weak self] in
                self?.currentStreamPaths() ?? []
            },
            reads310: { [weak self] in
                self?.currentStreamCap(TsubasaCrypto.cap310) ?? false
            },
            reads312: { [weak self] in
                self?.currentStreamCap(TsubasaCrypto.cap312) ?? false
            },
            reporting: { [weak self] again in
                self?.reportStreamNow(again: again)
            },
            maxPacket: { [weak self] in
                self?.maxStreamPacket(token: assignedToken) ?? 0
            },
            initialRTTSeconds: initRTT,
            initialMSS: initMSS > 0 ? initMSS : 1200,
            tailRepair: true,
            idleTimeoutSeconds: 0.0,
            log: { [weak self] msg in
                self?.logger.log(msg)
            }
        ))

        let result: (conn: StreamConn?, toClose: StreamConn?, installedLink: TsubasaLink?) = stateLock.withLock { st in
            guard st.running, st.transport.isDatagram, let curLink = st.link,
                  curLink.hasCapability(TsubasaCrypto.capStream),
                  st.config?.server == server else {
                return (nil, candidate, nil)
            }
            if let existing = st.activeStream, existing.server == server, existing.conn !== fast.cur?.conn, !existing.conn.isClosed {
                return (existing.conn, candidate, nil)
            }
            let replaced = st.activeStream?.conn
            st.activeStream = ActiveStreamConn(token: assignedToken, conn: candidate, server: server)
            return (candidate, replaced, curLink)
        }
        if let installedLink = result.installedLink, let installedConn = result.conn {
            installedLink.onReport { [weak installedConn] in
                installedConn?.wake()
            }
        }
        result.toClose?.close()
        return result.conn
    }

    private func currentStreamPath() -> PathEstimator {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, st.transport.isDatagram else { return nil }
            return st.link
        }
        return link?.steadyEstimator() ?? fallbackStreamPath
    }

    private func currentStreamPaths() -> [(id: UInt8, account: PathEstimator)] {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, st.transport.isDatagram else { return nil }
            return st.link
        }
        guard let link else { return [] }
        let (ids, _) = link.streamPaths()
        return ids.map { ($0, link.estimator(on: $0)) }
    }

    private func currentStreamCap(_ cap: UInt64) -> Bool {
        stateLock.withLock { st in
            guard st.running, st.transport.isDatagram, let l = st.link else { return false }
            return l.hasCapability(cap)
        }
    }

    private func reportStreamNow(again: Bool) {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, st.transport.isDatagram else { return nil }
            return st.link
        }
        link?.reportNow(again: again)
    }

    private func maxStreamPacket(token: UInt32 = 0) -> Int {
        let (link, behindHello) = stateLock.withLock { st -> (TsubasaLink?, Bool) in
            guard st.running, st.transport.isDatagram else { return (nil, false) }
            let behind: Bool
            if case .udp(let wire) = st.transport {
                behind = wire.isBehindHello
            } else {
                behind = false
            }
            return (st.link, behind)
        }
        guard let link else { return 0 }
        let raw = link.maxStreamPayload(token: token)
        return behindHello ? max(0, raw - MimicDataShaper.earlyOverhead) : raw
    }

    private func sendStreamPacket(on path: UInt8? = nil, token: UInt32, pkt: Data, filler: Bool) -> Bool {
        let now: ContinuousClock.Instant = .now
        let (link, transport, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, UDPMultiPath?) in
            guard st.running, st.transport.isDatagram, let l = st.link else { return (nil, .none, nil) }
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
        guard let link else { return false }
        let sealed: Data?
        if let path {
            sealed = try? link.encodeStream(on: path, token: token, packet: pkt, filler: filler)
        } else {
            sealed = try? link.encodeStream(token: token, packet: pkt, filler: filler)
        }
        guard let sealed else { return false }
        return sendWireBool(sealed, over: transport)
    }

    private func sendStreamBatch(on path: UInt8? = nil, token: UInt32, pkts: [Data], fillers: [Bool]) -> Bool {
        guard !pkts.isEmpty else { return true }
        var totalPayloadBytes: UInt64 = 0
        for p in pkts {
            totalPayloadBytes &+= UInt64(p.count)
        }
        let payloadBytes = totalPayloadBytes
        let now: ContinuousClock.Instant = .now
        let (link, transport, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, UDPMultiPath?) in
            guard st.running, st.transport.isDatagram, let l = st.link else { return (nil, .none, nil) }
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
        guard let link else { return false }
        let sealed: [Data]
        if let path {
            sealed = link.encodeStreamBatch(on: path, token: token, packets: pkts, fillers: fillers)
        } else {
            sealed = link.encodeStreamBatch(token: token, packets: pkts, fillers: fillers)
        }
        guard !sealed.isEmpty else { return false }
        switch transport {
        case .udp(let wire): return wire.sendBatch(sealed)
        case .faketcp(let wire): return wire.sendBatch(sealed)
        default: return false
        }
    }

    /// Feeds a burst of IPv4 packets read from `NEPacketTunnelFlow.readPackets`.
    public func pushPackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        let (bridge, streamsAvail) = stateLock.withLock { st -> (LocalTCPBridge?, Bool) in
            guard st.running else { return (nil, false) }
            let avail: Bool
            if st.transport.isDatagram, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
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

        let snap = stateLock.withLock { st -> (Bool, String, String, Int, TsubasaLink?, UInt64, UInt64, StreamConn?, Double) in
            let up = st.running ? max(0, Int(Date().timeIntervalSince(st.startedAt))) : 0
            let trName: String
            if case .udp = st.transport, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                trName = "udp+bbr"
            } else if case .faketcp = st.transport, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                trName = "faketcp+bbr"
            } else {
                trName = st.transport.name
            }
            return (st.running, st.config?.name ?? "", trName, up, st.link, st.bytesUp, st.bytesDown, st.activeStream?.conn, st.streamRTTMs)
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
        let sStats: StreamStats? = (snap.7.map { $0.isClosed ? nil : $0.stats }) ?? nil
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
            logCap: logMeta.cap,
            pqSecured: link.isSecured
        )
    }

    public func logsSnapshot() -> LogsSnapshot {
        logger.snapshot()
    }

    // MARK: - Connection Establishment (UDP, Fake-TCP & Stream)

    private func establishUDP(
        endpoint: ServerEndpoint,
        psk: Data,
        cfg: TunnelConfig,
        shaper: (any WireShaper)?,
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopInterval: Double,
        timeoutSeconds: Double,
        cancelCheck: (@Sendable () -> Bool)? = nil
    ) throws {
        let effectiveCancel: @Sendable () -> Bool = cancelCheck ?? { [weak self] in self?.isStopped() ?? true }
        let (savedWin, savedMaxWire) = stateLock.withLock { st -> (DropWindow, Int) in
            st.haveCalib ? (st.calibWin, st.calibMaxWire) : (DropWindow(), cfg.maxWire)
        }
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? cfg.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        let extraEndpoints = cfg.also.compactMap { ServerEndpoint.parse($0) }

        let (link, wire, rttMs) = try UDPMultiPath.dialAndHandshake(
            endpoint: endpoint,
            extraEndpoints: extraEndpoints,
            psk: psk,
            paths: cfg.paths,
            shaper: shaper,
            look: lookLower,
            lookName: effectiveLookName,
            pqEnabled: cfg.pqEnabled,
            allowCapBack: true,
            hopRange: hopRange,
            hopIntervalSeconds: hopInterval,
            timeoutSeconds: timeoutSeconds,
            isCancelled: effectiveCancel,
            ioQueue: ioQueue,
            logger: logger,
            makeLink: { session, hsRttMs, activeObfsOverhead in
                let l = try TsubasaLink(session: session, win: savedWin, maxWire: savedMaxWire, policy: .auto)
                l.setHandshakeRTT(Double(hsRttMs) / 1000.0)
                if cfg.fecEnabled {
                    l.enableFEC(maxGen: cfg.fecGen, redundancy: cfg.fecMin)
                    if cfg.fecHARQ {
                        l.enableHARQ(HARQConfig())
                    }
                }
                if activeObfsOverhead > 0 {
                    l.setObfsOverhead(activeObfsOverhead)
                }
                return l
            },
            onSessionGone: { [weak self] in
                self?.logger.log("CapBack: server forgot resting session (fieldHere=0) -> reconnecting")
                self?.triggerReconnect(reason: "server forgot resting session", preferStream: false)
            },
            onPathBackKeepalive: { [weak self] path in
                guard let self else { return nil }
                let l = self.stateLock.withLock { $0.link }
                return l?.keepaliveOn(path: path).wire
            },
            onDatagramBatch: { [weak self] batch in
                self?.handleInboundDatagramBatch(batch, isStream: false)
            }
        )

        if wire.pathCount > 1 {
            link.openPaths(wire.pathCount)
            if !extraEndpoints.isEmpty {
                let carryVal = PathSet.carryFew | min(wire.pathCount, PathSet.carryCountMask)
                _ = link.sayCarry(carryVal)
            }
        }
        // Always declare Wire v2 FieldEvery(250ms) so unified PathEstimator & PathSet track RTT/loss/delivery.
        link.wantReports(0.250)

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
        let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101

        let (oldTransport, oldPrevLink, oldCalib, survivingStream, streamToClose, oldFakeGate) = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, StreamConn?, FakeTCPDisconnectGate?) in
            let isRule = st.config?.isRuleMode ?? cfg.isRuleMode
            let tunAddr = st.config?.tunAddr ?? cfg.tunAddr
            let vdnsIP = isRule ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
            let old = st.transport
            let prevLink: TsubasaLink? = st.link
            let prevCal = st.calibrator
            let prevFakeGate = st.fakeTCPDisconnectGate
            let now: ContinuousClock.Instant = .now
            let isAuto = cfg.transport.lowercased() == "auto"
            st.transport = .udp(wire)
            st.link = link
            st.calibrator = calibrator
            st.fakeTCPDisconnectGate = nil
            st.pendingFakeTCPDisconnectReason = nil
            st.consecutiveFakeTCPResets = 0
            st.fakeTCPResetBackoffMs = 0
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

            if hasStreams {
                if let existingBridge = st.tcpBridge {
                    existingBridge.setVirtualDNSIP(vdnsIP)
                } else {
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
            }

            var keep: ActiveStreamConn? = nil
            var drop: StreamConn? = nil
            if let existing = st.activeStream {
                if hasStreams && existing.server == cfg.server {
                    keep = existing
                } else {
                    drop = existing.conn
                    st.activeStream = nil
                }
            }
            return (old, prevLink, prevCal, keep, drop, prevFakeGate)
        }
        oldFakeGate?.retire()
        if let prevLink = oldPrevLink {
            link.inheritRate(from: prevLink)
            _ = link.sayInPlaceOf(prevLink)
        }
        if !cfg.tunAddr.isEmpty {
            _ = link.sayAddrs([cfg.tunAddr])
        }
        oldCalib?.stop()
        streamToClose?.close()
        var liveStream: StreamConn? = nil
        if let surviving = survivingStream {
            if surviving.conn.isClosed {
                stateLock.withLock { st in
                    if st.activeStream?.token == surviving.token {
                        st.activeStream = nil
                    }
                }
            } else {
                liveStream = surviving.conn
                let sc = surviving.conn
                link.onReport { [weak sc] in
                    sc?.wake()
                }
            }
        }
        reorderLock.withLock { $0 = rb }

        // Make-before-break: drain old UDP sockets for 2s before closing.
        retireOldTransport(oldTransport)
        let obfsTag = lookLower.isEmpty ? (cfg.obfsEnabled ? cfg.obfsPrefix : "off") : "look:\(lookLower)"
        let cap312Tag = link.hasCapability(TsubasaCrypto.cap312) ? "312" : "310"
        let capBackTag = wire.isCapBackActive ? "+back" : ""
        logger.log("UDP connected session=\(link.id) rtt=\(rttMs)ms paths=\(wire.pathCount) proto=\(cap312Tag)\(capBackTag) obfs=\(obfsTag) pq=\(link.isSecured ? "mlkem768" : "off") maxWire=\(savedMaxWire) streams=\(hasStreams ? "v2-stripes" : "off")")
        if !hasStreams {
            logger.log("server does not announce Wire v2 CapStream -> gracefully running in direct multi-path IP-over-UDP packet mode")
        }

        // CRITICAL for 4G/5G cellular MTU: immediately push FieldShape(win, maxWire=1360) + FieldAddrs4 + FieldPlace!
        var path0SentCount = 1 // handshake
        if let shapeWire = link.encodeShapeCfg(win: savedWin, maxWire: savedMaxWire) {
            wire.send(shapeWire)
            path0SentCount += 1
        }

        // Immediately announce HARQ capability if enabled (`FecCfgKeep` before inbound symbols arrive).
        if cfg.fecEnabled && cfg.fecHARQ {
            if let harqWire = link.encodeFecKeep(least: cfg.fecMin, wide: false) {
                wire.send(harqWire)
                path0SentCount += 1
            }
            stateLock.withLock { $0.announcedHARQLinkID = link.id }
        }
        if let declWire = link.tellOn(path: 0) {
            wire.send(declWire)
            path0SentCount += 1
        }

        // Rebind surviving StreamConn token to the new UDP session immediately!
        liveStream?.ping()

        if cfg.transport.lowercased() == "auto" {
            startUDPCanary(link: link, wire: wire, initialPath0Sent: path0SentCount, rttMs: rttMs)
        }

        calibrator.start()
    }

    private func establishFakeTCP(
        endpoint: ServerEndpoint,
        psk: Data,
        cfg: TunnelConfig,
        timeoutSeconds: Double,
        cancelCheck: (@Sendable () -> Bool)? = nil
    ) throws {
        guard let dialer = fakeTCPDialerLock.withLock({ $0.dialer }) else {
            throw FakeTCPError.unsupported("Fake-TCP backend not registered")
        }
        let effectiveCancel: @Sendable () -> Bool = cancelCheck ?? { [weak self] in self?.isStopped() ?? true }
        let targetPort: UInt16 = (cfg.fakeTCPPort > 0 && cfg.fakeTCPPort <= 65535)
            ? UInt16(cfg.fakeTCPPort)
            : endpoint.port
        let fakeEndpoint = ServerEndpoint(host: endpoint.host, port: targetPort)
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? cfg.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        // Fake-TCP adds 40B IP+TCP vs 28B IP+UDP (+12B).
        let baseMaxWire = max(576, cfg.maxWire - 12)
        let disconnectGate = FakeTCPDisconnectGate()
        let (link, wire, rttMs) = try dialer(
            fakeEndpoint,
            psk,
            lookLower,
            effectiveLookName,
            cfg.obfsEnabled,
            cfg.obfsPrefix,
            cfg.pqEnabled,
            timeoutSeconds,
            effectiveCancel,
            ioQueue,
            logger,
            { session, hsRttMs in
                let l = try TsubasaLink(session: session, win: DropWindow(), maxWire: baseMaxWire, policy: .auto)
                l.setHandshakeRTT(Double(hsRttMs) / 1000.0)
                if cfg.fecEnabled {
                    l.enableFEC(maxGen: cfg.fecGen, redundancy: cfg.fecMin)
                    if cfg.fecHARQ {
                        l.enableHARQ(HARQConfig())
                    }
                }
                return l
            },
            { [weak self] batch in
                self?.handleInboundDatagramBatch(batch, isStream: false)
            },
            { [weak self] reason in
                guard disconnectGate.signal(reason) else { return }
                self?.handleFakeTCPDisconnect(reason: reason)
            }
        )

        if wire.shaperOverhead > 0 {
            link.enableObfs(overhead: wire.shaperOverhead)
        }
        link.wantReports(0.250)

        let rb: ReorderBuffer? = cfg.reorder ? {
            let b = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
            b.acceptLate(.seconds(1))
            return b
        }() : nil

        let hasStreams = link.hasCapability(TsubasaCrypto.capStream)
        let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101

        let (oldTransport, oldPrevLink, oldCalib, survivingStream, streamToClose, oldFakeGate) = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, StreamConn?, FakeTCPDisconnectGate?) in
            let isRule = st.config?.isRuleMode ?? cfg.isRuleMode
            let tunAddr = st.config?.tunAddr ?? cfg.tunAddr
            let vdnsIP = isRule ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
            let old = st.transport
            let prevLink = st.link
            let prevCal = st.calibrator
            let prevFakeGate = st.fakeTCPDisconnectGate
            let now: ContinuousClock.Instant = .now
            st.transport = .faketcp(wire)
            st.link = link
            st.calibrator = nil
            st.fakeTCPDisconnectGate = disconnectGate
            st.pendingFakeTCPDisconnectReason = nil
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
            st.udpCanaryLinkID = 0
            st.udpCanaryVerified = true
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)

            if hasStreams {
                if let existingBridge = st.tcpBridge {
                    existingBridge.setVirtualDNSIP(vdnsIP)
                } else {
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
            }

            var keep: ActiveStreamConn? = nil
            var drop: StreamConn? = nil
            if let existing = st.activeStream {
                if hasStreams && existing.server == cfg.server {
                    keep = existing
                } else {
                    drop = existing.conn
                    st.activeStream = nil
                }
            }
            return (old, prevLink, prevCal, keep, drop, prevFakeGate)
        }
        oldFakeGate?.retire()
        if let prevLink = oldPrevLink {
            link.inheritRate(from: prevLink)
            _ = link.sayInPlaceOf(prevLink)
        }
        if !cfg.tunAddr.isEmpty {
            _ = link.sayAddrs([cfg.tunAddr])
        }
        oldCalib?.stop()
        streamToClose?.close()
        var liveStream: StreamConn? = nil
        if let surviving = survivingStream, !surviving.conn.isClosed {
            liveStream = surviving.conn
            let sc = surviving.conn
            link.onReport { [weak sc] in sc?.wake() }
        }
        reorderLock.withLock { $0 = rb }
        retireOldTransport(oldTransport)

        logger.log("Fake-TCP connected endpoint=\(fakeEndpoint.host):\(fakeEndpoint.port) session=\(link.id) rtt=\(rttMs)ms pq=\(link.isSecured ? "mlkem768" : "off") maxWire=\(baseMaxWire) streams=\(hasStreams ? "v2-stripes" : "off")")
        if let shapeWire = link.encodeShapeCfg(win: DropWindow(), maxWire: baseMaxWire) {
            wire.send(shapeWire)
        }
        if cfg.fecEnabled && cfg.fecHARQ {
            if let harqWire = link.encodeFecKeep(least: cfg.fecMin, wide: false) {
                wire.send(harqWire)
            }
            stateLock.withLock { $0.announcedHARQLinkID = link.id }
        }
        if let declWire = link.tellOn(path: 0) {
            wire.send(declWire)
        }
        liveStream?.ping()

        // Arm the disconnect gate AFTER install; if an RST arrived during the handoff window, dispatch immediately.
        if let earlyReason = disconnectGate.arm() {
            ioQueue.async { [weak self] in
                self?.handleFakeTCPDisconnect(reason: earlyReason)
            }
        }
    }

    private func handleFakeTCPDisconnect(reason: String) {
        let decision = stateLock.withLock { st -> (waitMs: Int, resets: Int, escalateStream: Bool)? in
            guard st.running && !st.sleeping else { return nil }
            if st.reconnecting {
                if st.pendingFakeTCPDisconnectReason == nil {
                    st.pendingFakeTCPDisconnectReason = reason
                }
                return nil
            }
            guard let cfg = st.config else { return nil }
            st.consecutiveFakeTCPResets += 1
            let nextBackoff = st.fakeTCPResetBackoffMs == 0 ? 250 : min(st.fakeTCPResetBackoffMs * 2, 2000)
            st.fakeTCPResetBackoffMs = nextBackoff
            st.allDeadSince = nil
            st.txUnansweredSince = nil
            st.lastKeepaliveProbeAt = nil

            let isAutoFakeTCP = cfg.transport.lowercased() == "faketcp-auto"
            let escalate = isAutoFakeTCP && st.consecutiveFakeTCPResets >= 2
            if escalate, let aw = st.autoWire, aw.isFakeTCP {
                aw.switchFailed()
            }
            return (nextBackoff, st.consecutiveFakeTCPResets, escalate)
        }
        guard let decision else { return }

        if decision.escalateStream {
            logger.log("Fake-TCP disconnected (\(reason), consecutive=\(decision.resets) in faketcp-auto) -> falling back to TCP/TLS in \(decision.waitMs)ms")
            triggerReconnect(reason: reason, preferStream: true, settleMs: decision.waitMs, preferFakeTCP: false)
        } else {
            logger.log("Fake-TCP disconnected (\(reason), consecutive=\(decision.resets)) -> make-before-break Fake-TCP reconnect in \(decision.waitMs)ms")
            triggerReconnect(reason: reason, preferStream: false, settleMs: decision.waitMs, preferFakeTCP: true)
        }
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
        if case .udp(let wire) = transport, let w = link.encodeShapeCfg(win: win, maxWire: maxWire) {
            wire.send(w)
        }
        logger.log("calibrated: shaping wire [\(win.lo),\(win.hi)] maxWire=\(maxWire)")
    }

    private func establishStream(endpoint: ServerEndpoint, psk: Data, cfg: TunnelConfig) throws {
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? cfg.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        let (link, stream, rttMs) = try TCPTLSStream.dialAndHandshake(
            endpoint: endpoint,
            psk: psk,
            sni: cfg.tcpSNI,
            insecure: cfg.tcpInsecure,
            look: lookLower,
            lookName: effectiveLookName,
            pqEnabled: cfg.pqEnabled,
            queue: ioQueue,
            makeLink: { session, hsRttMs in
                // Stream is reliable & ordered: no FEC, no drop-window padding, max wire = 65507.
                let l = try TsubasaLink(session: session, win: DropWindow(), maxWire: SizingParams.maxUDPPayload, policy: .auto)
                l.setHandshakeRTT(Double(hsRttMs) / 1000.0)
                l.setLossless(waitMostSeconds: 5.0)
                return l
            },
            onMessages: { [weak self] msgs in
                self?.handleInboundDatagramBatch(msgs, isStream: true)
            },
            onDisconnect: { [weak self] reason in
                self?.handleStreamDisconnect(reason: reason)
            }
        )

        link.wantReports(0.250)

        let (oldTransport, oldPrevLink, oldCalib, oldStreamConn, oldBridge, prevLate, prevAnswers, oldFakeGate) = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, StreamConn?, LocalTCPBridge?, UInt64, UInt64, FakeTCPDisconnectGate?) in
            let old = st.transport
            let prevLink = st.link
            if case .stream = old, let prevL = st.link {
                let (l, a) = prevL.lateness()
                st.streamLate = l
                st.streamAnswers = a
            }
            let prevCal = st.calibrator
            let sc = st.activeStream?.conn
            let br = st.tcpBridge
            let prevFakeGate = st.fakeTCPDisconnectGate
            let now: ContinuousClock.Instant = .now
            st.transport = .stream(stream)
            st.link = link
            st.calibrator = nil
            st.activeStream = nil
            st.tcpBridge = nil
            st.fakeTCPDisconnectGate = nil
            st.pendingFakeTCPDisconnectReason = nil
            st.consecutiveFakeTCPResets = 0
            st.fakeTCPResetBackoffMs = 0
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
            return (old, prevLink, prevCal, sc, br, st.streamLate, st.streamAnswers, prevFakeGate)
        }
        oldFakeGate?.retire()
        if let prevLink = oldPrevLink {
            _ = link.sayInPlaceOf(prevLink)
        }
        if !cfg.tunAddr.isEmpty {
            _ = link.sayAddrs([cfg.tunAddr])
        }
        link.seedLateness(late: prevLate, answers: prevAnswers)
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCalib?.stop()
        reorderLock.withLock { $0 = nil }
        retireOldTransport(oldTransport)

        stream.startPulse(queue: controlQueue, link: link, beatSeconds: 5.0)
        // Stream mode runs its own Wire v2 streamPulse; disarm the 25ms UDP fastTimer so it stays at 0 Hz.
        stateLock.withLock { st in
            if case .stream = st.transport, !st.fastTimerSuspended {
                st.fastTimerSuspended = true
                st.fastTimer?.schedule(deadline: .distantFuture)
            }
        }
        let tlsMode = lookLower.isEmpty ? "sni=\(cfg.tcpSNI.isEmpty ? "auto" : cfg.tcpSNI)" : "look=tls(\(effectiveLookName))"
        logger.log("TCP/TLS connected session=\(link.id) rtt=\(rttMs)ms \(tlsMode) pq=\(link.isSecured ? "mlkem768" : "off")")
    }

    private func handleStreamDisconnect(reason: String) {
        let sessionAge: Double = stateLock.withLock { st in
            if case .stream(let s) = st.transport {
                if let l = st.link {
                    let (late, answers) = l.lateness()
                    st.streamLate = late
                    st.streamAnswers = answers
                }
                return s.sessionAgeSeconds
            }
            return 0
        }
        logger.log("TCP/TLS disconnected (\(reason))")
        // Match Go relay/stream.go supervise: reconnect immediately if session lived >= 200ms,
        // else wait 200ms before dialing to avoid hot-looping a rejecting server.
        let waitMs = sessionAge >= 0.200 ? 0 : 200
        triggerReconnect(reason: reason, settleMs: waitMs)
    }

    private func retireOldTransport(_ old: ActiveTransport) {
        switch old {
        case .none:
            break
        case .udp(let oldWire):
            ioQueue.asyncAfter(deadline: .now() + 2.0) {
                oldWire.close()
            }
        case .faketcp(let oldWire):
            ioQueue.asyncAfter(deadline: .now() + 2.0) {
                oldWire.close()
            }
        case .stream(let oldStream):
            oldStream.close()
        }
    }

    // MARK: - Inbound Packet Handling (Batched for High-Throughput & Minimal Lock/Syscall Overhead)

    private func handleInboundDatagramBatch(_ batch: [Data], isStream: Bool) {
        let (link, transport, running, calibrator, activeStream) = stateLock.withLock {
            ($0.link, $0.transport, $0.running, $0.calibrator, $0.activeStream)
        }
        guard running, let link, !batch.isEmpty else { return }

        let now: ContinuousClock.Instant = .now
        var anyDecoded = false
        var sawRealProgress = false
        var sawData = false
        var sawStreamAnswer = false
        var sawUDPKeepalive = false
        var sawStreamFrame = false
        var sawProbe = false
        var sawOtherPathAck = false
        var answerMask: UInt32 = 0
        var maxPath0AckNum: UInt64 = 0
        var streamBytesDown: UInt64 = 0
        var streamPackets: [Data] = []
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
                    if let active = activeStream, active.token == token {
                        streamBytesDown &+= UInt64(data.count)
                        streamPackets.append(data)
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
                    // whereas a keepalive reply arriving right after our own keepalive probe
                    // (post-canary verification) confirms bidirectional liveness.
                    if !isStream {
                        sawUDPKeepalive = true
                    }

                case .answer(let path):
                    if isStream {
                        sawStreamAnswer = true
                    } else if Int(path) < TsubasaCrypto.maxPaths {
                        answerMask |= (UInt32(1) << UInt32(path))
                    }

                case .reply(let replies):
                    for w in replies {
                        sendWire(w, over: transport)
                    }

                case .carry, .ports, .addrs, .place, .hops:
                    break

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
        let needsFastFlush = !isStream && (link.isDue || link.isAsking)
        let wireToWake: UDPMultiPath? = stateLock.withLock { st in
            st.lastRX = now
            if streamDownDelta > 0 {
                st.bytesDown &+= streamDownDelta
                st.udpSessionBytesDown &+= streamDownDelta
                if st.udpSessionBytesDown >= 8192 {
                    st.udpCanaryVerified = true
                    st.consecutiveDeadUDPs = 0
                    st.consecutiveFakeTCPResets = 0
                    st.fakeTCPResetBackoffMs = 0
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
                if durationSeconds(now - st.lastHS) >= 15.0 {
                    st.consecutiveFakeTCPResets = 0
                    st.fakeTCPResetBackoffMs = 0
                }
                st.lastDataActivity = now
                return Self.wakeFastTimerLocked(&st, resumePortHop: true)
            }
            if needsFastFlush {
                // Wake fastTimer briefly (without resetting idle timer) so owed reports/answers flush
                // and fastTimer immediately returns to 0 Hz sleep.
                _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)
            }
            return nil
        }
        wireToWake?.setIdle(false)

        if let active = activeStream, !streamPackets.isEmpty {
            active.conn.receiveBatch(streamPackets, path: link.lastStreamReceivePath())
        }

        // Answer EventAnswer immediately:
        // - UDP: flush tellOn(path) right after streamPackets (piggybacking already clears owed if a stream packet went out).
        // - TCP/TLS: wake streamPulse asynchronously on controlQueue (NEVER write synchronously inside readLoop!).
        if isStream, case .stream(let s) = transport {
            s.heard(events: sawStreamAnswer ? [.answer(path: 0)] : [])
        } else if !isStream && answerMask != 0 && transport.isDatagram {
            var mask = answerMask
            while mask != 0 {
                let p = UInt8(mask.trailingZeroBitCount)
                mask &= mask &- 1
                if let w = link.tellOn(path: p) {
                    sendWire(w, over: transport)
                }
            }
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
                st.consecutiveFakeTCPResets = 0
                st.fakeTCPResetBackoffMs = 0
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
        _ = sendWireBool(wire, over: transport)
    }

    @discardableResult
    private func sendWireBool(_ wire: Data, over transport: ActiveTransport) -> Bool {
        switch transport {
        case .udp(let w):
            return w.send(wire)
        case .faketcp(let w):
            return w.send(wire)
        case .stream(let s):
            s.send(wire, priority: false)
            return true
        case .none:
            return false
        }
    }

    // MARK: - Adaptive 2-Gear Protocol Timers (Active 25ms / Idle 0 Hz)

    /// Re-arms `fastTimer` under `stateLock` so disarm (`.distantFuture`) and re-arm are strictly ordered.
    /// Returns the `UDPMultiPath` transport if port-hopping should also be resumed outside the lock.
    private static func wakeFastTimerLocked(_ st: inout CoreState, resumePortHop: Bool) -> UDPMultiPath? {
        guard st.running && !st.sleeping else { return nil }
        guard st.transport.isDatagram else { return nil }
        guard st.fastTimerSuspended else { return nil }
        st.fastTimerSuspended = false
        st.fastTickCount = 0
        st.fastTimer?.schedule(deadline: .now() + .milliseconds(25), repeating: .milliseconds(25), leeway: .milliseconds(5))
        if resumePortHop, case .udp(let wire) = st.transport {
            return wire
        }
        return nil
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
        guard let link, let cfg, transport.isDatagram else {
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
                sendWire(w, over: transport)
            }
            if cfg.fecHARQ && announcedID != link.id {
                if let w = link.encodeFecKeep(least: cfg.fecMin, wide: false) {
                    sendWire(w, over: transport)
                }
                stateLock.withLock { $0.announcedHARQLinkID = link.id }
            }
            for w in link.nackScan() {
                sendWire(w, over: transport)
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
            sendWire(w, over: transport)
        }

        // 4. Wire v2 trailing TLV reports, declaration retries, & passive length-drop PROBE round 0
        let dataAge = durationSeconds(now - lastData)
        let hsAge = durationSeconds(now - lastHS)
        if link.hasCapability(TsubasaCrypto.cap312) {
            let vanished = link.popVanishedLength()
            if vanished > 0, let probe = link.encodeProbe(gen: 0, targetWire: vanished) {
                sendWire(probe, over: transport)
            }
        }
        if link.isDue {
            for w in link.tell() {
                sendWire(w, over: transport)
            }
        }

        // 5. Failover watchdog every 40 ticks (~1.0s)
        if tick % 40 == 0 {
            onFailoverTick()
        }

        // 6. Adaptive FEC feedback + faketcp-auto AutoWire step every 80 ticks (~2.0s)
        if tick % 80 == 0 {
            if cfg.fecEnabled {
                onFECAdaptTick(link: link, transport: transport, cfg: cfg, dataAge: dataAge, lastData: lastData)
            }
            onAutoWireTick(link: link)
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

    private func onAutoWireTick(link: TsubasaLink) {
        let act: AutoWireStateMachine.Action = stateLock.withLock { st in
            guard st.running, !st.sleeping, !st.reconnecting, let aw = st.autoWire else { return .none }
            let totalBytes = st.bytesUp &+ st.bytesDown
            let streamBytes: UInt64
            if let sc = st.activeStream?.conn, !sc.isClosed {
                let ss = sc.stats
                streamBytes = ss.sentBytes &+ ss.deliveredBytes
            } else {
                streamBytes = 0
            }
            let rtt = link.minRTTSeconds() > 0 ? link.minRTTSeconds() : link.lastRTTSeconds()
            let lossy = link.inboundLoss() >= 0.02
            let silent = link.isSilent
            let input = AutoWireStateMachine.Input(
                bytes: totalBytes,
                streams: streamBytes,
                rttSeconds: rtt,
                lossy: lossy,
                silent: silent,
                back: false,
                probeUp: st.autoWireProbeUp
            )
            let a = aw.step(input)
            if a == .startProbe {
                st.autoWireProbeUp = true // root backend available; dial attempt verifies connectivity directly
            } else if a == .stopProbe {
                st.autoWireProbeUp = false
            }
            return a
        }
        switch act {
        case .toFakeTCP:
            logger.log("faketcp-auto: AutoWire switching to Fake-TCP")
            triggerReconnect(reason: "faketcp-auto switch to Fake-TCP", preferStream: false, preferFakeTCP: true)
        case .toUDP:
            logger.log("faketcp-auto: AutoWire returning to UDP")
            triggerReconnect(reason: "faketcp-auto return to UDP", preferStream: false, preferFakeTCP: false)
        case .none, .startProbe, .stopProbe:
            break
        }
    }

    private func onFECAdaptTick(
        link: TsubasaLink,
        transport: ActiveTransport,
        cfg: TunnelConfig,
        dataAge: Double,
        lastData: ContinuousClock.Instant
    ) {
        let (loss, symbols) = link.inboundLossSample()
        let peerK = Int(link.peerGenerationSize() + 0.5)
        let k = peerK >= 1 ? min(peerK, FECConstants.maxGenK) : cfg.fecGen
        let r: Int
        if symbols < 8 {
            r = cfg.fecMin
        } else if symbols < 32 {
            r = FECMath.repairsFor(p: loss, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: min(2, cfg.fecMax))
        } else {
            let p = FECMath.wilsonUpper(p: loss, n: symbols, z: 1.645)
            r = FECMath.repairsFor(p: p, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: cfg.fecMax)
        }

        let shouldSend: Bool = stateLock.withLock { st in
            if dataAge >= 5.0 && st.fecLastR == r && st.lastFecAdaptData == lastData {
                return false
            }
            st.lastFecAdaptData = lastData
            return true
        }
        guard shouldSend else { return }

        if symbols >= 64 && loss == 0 {
            if let w = link.encodeFecRest(redundancy: cfg.fecMin) {
                sendWire(w, over: transport)
            }
        } else {
            if let w = link.encodeFecCfg(redundancy: r, lossPPM: Int(loss * 1_000_000.0)) {
                sendWire(w, over: transport)
            }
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
            case sendDatagramKeepalive(TsubasaLink, ActiveTransport)
            case probeUDPRecovery(endpoint: ServerEndpoint, psk: Data, shaper: (any WireShaper)?, look: String, lookName: String, hopRange: (UInt16, UInt16)?, pathGen: UInt64)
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
                // CapBack (bit 12) QUIC browser lifecycle:
                // - When active streams are open (or recent datagram traffic < 120s), emit a keepalive at 27s (`flowSays`).
                // - When 0 streams are open and idle (`mayRest`), suppress keepalives completely so the browser flow
                //   naturally retires at 29s (`flowOver`) with 0 Hz idle traffic; the next send resumes 0-RTT!
                if wire.isCapBackActive && link.hasCapability(TsubasaCrypto.capStream) {
                    let openStreams = st.activeStream?.conn.openStreamCount ?? 0
                    if openStreams == 0 {
                        return .none
                    }
                    if durationSeconds(now - st.lastDataActivity) < UDPMultiPath.defaultFlowSaysSeconds * 0.90 {
                        return .none
                    }
                    st.lastKeepaliveProbeAt = now
                    _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)
                    return .sendDatagramKeepalive(link, st.transport)
                }
                if st.keepaliveSec > 0 && durationSeconds(now - st.lastDataActivity) < st.keepaliveSec * (1.0 - Self.keepaliveJitterSpread) {
                    return .none
                }
                st.lastKeepaliveProbeAt = now
                _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)
                return .sendDatagramKeepalive(link, st.transport)

            case .faketcp:
                guard let link = st.link else { return .none }
                if st.keepaliveSec > 0 && durationSeconds(now - st.lastDataActivity) < st.keepaliveSec * (1.0 - Self.keepaliveJitterSpread) {
                    return .none
                }
                st.lastKeepaliveProbeAt = now
                _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)
                return .sendDatagramKeepalive(link, st.transport)

            case .stream:
                guard let cfg = st.config, cfg.transport.lowercased() == "auto",
                      cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "tls",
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
                let lookName = cfg.lookName.isEmpty ? cfg.tcpSNI : cfg.lookName
                return .probeUDPRecovery(
                    endpoint: ep,
                    psk: psk,
                    shaper: st.shaper,
                    look: cfg.look,
                    lookName: lookName,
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
        case .sendDatagramKeepalive(let link, let transport):
            sendWire(link.keepalive(), over: transport)
        case .probeUDPRecovery(let endpoint, let psk, let shaper, let look, let lookName, let hopRange, let pathGen):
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
                    shaper: shaper,
                    look: look,
                    lookName: lookName,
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
        let (action, halfTimeoutKeepalive): (
            (reason: String, escalateStream: Bool, preferFakeTCP: Bool, settleMs: Int)?,
            (TsubasaLink, ActiveTransport)?
        ) = stateLock.withLock { st in
            guard st.running && !st.sleeping && !st.reconnecting else { return (nil, nil) }
            guard st.transport.isDatagram, let link = st.link, let cfg = st.config else { return (nil, nil) }
            guard let tx = st.lastTX else { return (nil, nil) }

            let isFakeTCP: Bool
            if case .faketcp = st.transport {
                isFakeTCP = true
            } else {
                isFakeTCP = false
            }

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
            let silentLimit = st.failoverSilentLimitOverride ?? (isStartupWindow ? 6.0 : 8.0)
            let deadLimit = isStartupWindow ? 3.5 : 4.0

            var triggerReason: String?
            var probeToSend: (TsubasaLink, ActiveTransport)? = nil
            if let unansweredSince = st.txUnansweredSince {
                let unansweredSec = durationSeconds(now - unansweredSince)
                if unansweredSec >= silentLimit * 0.45 && st.udpCanaryVerified && st.lastKeepaliveProbeAt == nil {
                    st.lastKeepaliveProbeAt = now
                    probeToSend = (link, st.transport)
                }
                if unansweredSec > silentLimit {
                    let label = isFakeTCP ? "Fake-TCP" : "UDP"
                    triggerReason = String(format: "%@ uplink silent %.1fs (ignoring keepalives)", label, unansweredSec)
                }
            }

            // Condition 2: all multi-path tracks reported dead continuously while actively sending.
            if !isFakeTCP && link.isMultipath && link.allPathsDead() {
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

            st.allDeadSince = nil
            st.txUnansweredSince = nil
            st.lastKeepaliveProbeAt = nil

            if isFakeTCP {
                if hsAge > 30.0 && st.udpSessionBytesDown >= 8192 {
                    st.consecutiveFakeTCPResets = 1
                    st.fakeTCPResetBackoffMs = 250
                } else {
                    st.consecutiveFakeTCPResets += 1
                    st.fakeTCPResetBackoffMs = st.fakeTCPResetBackoffMs == 0 ? 250 : min(st.fakeTCPResetBackoffMs * 2, 2000)
                }
                let isFakeTCPAuto = cfg.transport.lowercased() == "faketcp-auto"
                let escalate = isFakeTCPAuto && st.consecutiveFakeTCPResets >= 2
                if escalate, let aw = st.autoWire, aw.isFakeTCP {
                    aw.switchFailed()
                }
                return ((reason, escalate, !escalate, 0), nil)
            } else {
                if hsAge > 30.0 {
                    st.consecutiveDeadUDPs = 1
                } else {
                    st.consecutiveDeadUDPs += 1
                }
                let isAuto = cfg.transport.lowercased() == "auto"
                let escalate = isAuto && st.consecutiveDeadUDPs >= 2
                return ((reason, escalate, false, 0), nil)
            }
        }

        if let (link, transport) = halfTimeoutKeepalive, action == nil {
            sendWire(link.keepalive(), over: transport)
        }
        if let action {
            if action.escalateStream {
                logger.log("\(action.reason) (repeat in auto mode) -> escalating to TCP/TLS")
                triggerReconnect(reason: action.reason, preferStream: true, settleMs: action.settleMs, preferFakeTCP: false)
            } else if action.preferFakeTCP {
                logger.log("\(action.reason) -> make-before-break Fake-TCP reconnect")
                triggerReconnect(reason: action.reason, preferStream: false, settleMs: action.settleMs, preferFakeTCP: true)
            } else {
                logger.log("\(action.reason) -> make-before-break UDP reconnect")
                triggerReconnect(reason: action.reason, preferStream: false, settleMs: action.settleMs, preferFakeTCP: false)
            }
        }
    }

    private func triggerReconnect(
        reason: String,
        preferStream: Bool = false,
        settleMs: Int = 0,
        preferFakeTCP: Bool = false
    ) {
        let snapshot = stateLock.withLock { st -> (TunnelConfig, ServerEndpoint, Data, (any WireShaper)?, (UInt16, UInt16)?, Double, UInt64)? in
            guard st.running && !st.reconnecting else { return nil }
            guard let cfg = st.config, let ep = st.endpoint, let psk = st.psk else { return nil }
            st.reconnecting = true
            st.pendingPathChange = false
            return (cfg, ep, psk, st.shaper, st.hopRange, st.hopIntervalSec, st.pathGeneration)
        }
        guard let (cfg, ep, psk, shaper, hopRange, hopInterval, initialGen) = snapshot else { return }

        reconnectQueue.async { [weak self] in
            guard let self else { return }
            defer {
                let pendingFakeTCPReason: String? = self.stateLock.withLock { st in
                    st.reconnecting = false
                    st.pendingPathChange = false
                    let r = st.pendingFakeTCPDisconnectReason
                    st.pendingFakeTCPDisconnectReason = nil
                    return (st.running && !st.sleeping) ? r : nil
                }
                if let pendingFakeTCPReason {
                    self.ioQueue.async { [weak self] in
                        self?.handleFakeTCPDisconnect(reason: pendingFakeTCPReason)
                    }
                }
            }
            if settleMs > 0 {
                Thread.sleep(forTimeInterval: Double(settleMs) / 1000.0)
            }
            var curGen = initialGen
            var backoffMs = 200
            let mode = cfg.transport.lowercased()
            let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let hasFakeTCP = self.fakeTCPDialerLock.withLock { $0.dialer != nil }
            var tryStreamFirst = preferStream && (mode == "auto" || mode == "faketcp-auto")
            var tryFakeTCPFirst = preferFakeTCP && hasFakeTCP
            var udpConsecutiveFails = 0

            while !self.isStopped() {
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
                        if lookLower == "tls" {
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                        } else {
                            try self.establishUDP(
                                endpoint: ep, psk: psk, cfg: cfg, shaper: shaper,
                                hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                cancelCheck: cancelledForAttempt
                            )
                        }
                    case "faketcp":
                        if hasFakeTCP {
                            try self.establishFakeTCP(endpoint: ep, psk: psk, cfg: cfg, timeoutSeconds: 3.5, cancelCheck: cancelledForAttempt)
                        } else {
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                        }
                    case "faketcp-auto":
                        if tryStreamFirst {
                            do {
                                try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                            } catch {
                                if self.isStopped() { return }
                                self.logger.log("reconnect: faketcp-auto TCP/TLS fallback failed (\(error.localizedDescription)), retrying UDP")
                                tryStreamFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else if tryFakeTCPFirst {
                            do {
                                try self.establishFakeTCP(endpoint: ep, psk: psk, cfg: cfg, timeoutSeconds: 3.5, cancelCheck: cancelledForAttempt)
                            } catch {
                                if self.isStopped() { return }
                                self.stateLock.withLock { $0.autoWire?.switchFailed() }
                                tryFakeTCPFirst = false
                                do {
                                    try self.establishUDP(
                                        endpoint: ep, psk: psk, cfg: cfg, shaper: shaper,
                                        hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                        cancelCheck: cancelledForAttempt
                                    )
                                } catch {
                                    if self.isStopped() { return }
                                    if cancelledForAttempt() { continue }
                                    try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                                }
                            }
                        } else {
                            do {
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            } catch {
                                if self.isStopped() { return }
                                if cancelledForAttempt() { continue }
                                if hasFakeTCP {
                                    do {
                                        try self.establishFakeTCP(endpoint: ep, psk: psk, cfg: cfg, timeoutSeconds: 3.5, cancelCheck: cancelledForAttempt)
                                    } catch {
                                        if self.isStopped() { return }
                                        if cancelledForAttempt() { continue }
                                        try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                                    }
                                } else {
                                    try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                                }
                            }
                        }
                    default:
                        if lookLower == "tls" {
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                        } else if tryStreamFirst {
                            do {
                                try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                            } catch {
                                if self.isStopped() { return }
                                self.logger.log("reconnect: TCP/TLS escalation failed (\(error.localizedDescription)), retrying UDP")
                                tryStreamFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else {
                            do {
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            } catch {
                                if self.isStopped() { return }
                                if cancelledForAttempt() { continue }
                                udpConsecutiveFails += 1
                                if udpConsecutiveFails >= 2 {
                                    self.logger.log("reconnect: UDP failed (\(error.localizedDescription)), trying TCP/TLS")
                                    try self.establishStream(endpoint: ep, psk: psk, cfg: cfg)
                                } else {
                                    throw error
                                }
                            }
                        }
                    }

                    let needsAnotherPass = self.stateLock.withLock { $0.pendingPathChange || $0.pathGeneration != attemptGen }
                    if needsAnotherPass {
                        self.logger.log("path changed during handshake -> refreshing on newest interface")
                        continue
                    }
                    self.logger.log("reconnected (\(reason))")
                    return
                } catch let cryptoErr as TsubasaCryptoError {
                    if case .unsupportedVersion = cryptoErr {
                        self.logger.log("reconnect aborted: \(cryptoErr.localizedDescription)")
                        return
                    }
                    if self.isStopped() { return }
                    if cancelledForAttempt() {
                        backoffMs = 200
                        continue
                    }
                    self.logger.log("reconnect retry failed: \(cryptoErr.localizedDescription)")
                    var remaining = backoffMs
                    while remaining > 0 && !self.isStopped() && !cancelledForAttempt() {
                        let step = min(100, remaining)
                        Thread.sleep(forTimeInterval: Double(step) / 1000.0)
                        remaining -= step
                    }
                    backoffMs = min(backoffMs * 2, 2000)
                } catch {
                    if self.isStopped() { return }
                    if cancelledForAttempt() {
                        backoffMs = 200
                        continue
                    }
                    self.logger.log("reconnect retry failed: \(error.localizedDescription)")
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
        if c.fecMin < 0 { c.fecMin = 0 }
        if c.fecMax <= 0 || c.fecMax > c.fecGen { c.fecMax = min(4, c.fecGen) }
        if c.fecTarget <= 0 { c.fecTarget = 0.001 }
        if c.obfsPrefix.isEmpty { c.obfsPrefix = "quic" }
        if c.transport.isEmpty { c.transport = "auto" }
        if c.maxWire <= 0 { c.maxWire = 1360 }
        return c
    }
}

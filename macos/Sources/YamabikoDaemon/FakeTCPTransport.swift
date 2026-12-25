import Darwin
import Foundation
import os
import TsubasaCore

/// macOS XNU privileged Fake-TCP wire backend (`SOCK_RAW` + `IP_HDRINCL` TX,
/// kernel-filtered `/dev/bpf*` RX, and ref-counted `pfctl -E`/`-X` anchor RST drop).
///
/// Strictly gated on `geteuid() == 0`. Non-root macOS Proxy Mode and sandboxed iOS
/// receive `nil` from `makeDialerIfRoot()`, triggering graceful TCP/TLS fallback in `TsubasaEngine`.
final class FakeTCPTransport: FakeTCPWireBackend, @unchecked Sendable {
    // Verified Darwin <net/bpf.h> ioctl constants (arm64 / x86_64 macOS SDK)
    private static let biocSBLen: UInt = 0xC004_4266
    private static let biocGBLen: UInt = 0x4004_4266
    private static let biocSetF: UInt = 0x8010_4267
    private static let biocGDLT: UInt = 0x4004_426A
    private static let biocSetIf: UInt = 0x8020_426C
    private static let biocImmediate: UInt = 0x8004_4270
    private static let biocSeeSent: UInt = 0x8004_4277

    private static let dltNull: UInt32 = 0
    private static let dltEN10MB: UInt32 = 1
    private static let dltRaw: UInt32 = 12
    private static let dltLoop: UInt32 = 108

    private static let bpfLdW: UInt16 = 0x0020
    private static let bpfLdH: UInt16 = 0x0028
    private static let bpfLdB: UInt16 = 0x0030
    private static let bpfLdHInd: UInt16 = 0x0048
    private static let bpfLdxBMsh: UInt16 = 0x00B1
    private static let bpfAluAndK: UInt16 = 0x0054
    private static let bpfJmpJeqK: UInt16 = 0x0015
    private static let bpfRetK: UInt16 = 0x0006

    /// Ref-counted macOS `pf` anchor + token guard. NEVER flushes the main `pf` ruleset.
    private struct PFLease: Sendable {
        let id: UUID
        let localPort: UInt16
        let remoteIPStr: String
        let remotePort: UInt16

        var ruleLine: String {
            "block drop out quick proto tcp from any port \(localPort) to \(remoteIPStr) port \(remotePort) flags R/R"
        }
    }

    private struct ActiveRegistry {
        var transports: [ObjectIdentifier: FakeTCPTransport] = [:]
        var pfLeases: [UUID: PFLease] = [:]
        var pfActiveAnchor: String = "com.yamabiko.faketcp"
        var pfEnableToken: String? = nil
        var pfLogger: RingLogger? = nil
        var pfWatchdogTimer: DispatchSourceTimer? = nil
        var pfBurstGeneration: UInt64 = 0
    }
    private static let registryLock = OSAllocatedUnfairLock(initialState: ActiveRegistry())
    private static let pfQueue = DispatchQueue(label: "com.yamabiko.daemon.faketcp.pf", qos: .utility)

    /// Returns a `FakeTCPDialer` ONLY when running as root (`geteuid() == 0`).
    static func makeDialerIfRoot() -> FakeTCPDialer? {
        guard geteuid() == 0 else { return nil }
        return { endpoint, psk, look, lookName, obfsEnabled, obfsPrefix, pqEnabled, timeoutSeconds, isCancelled, ioQueue, logger, makeLink, onDatagramBatch, onDisconnect in
            try FakeTCPTransport.dialAndHandshake(
                endpoint: endpoint,
                psk: psk,
                look: look,
                lookName: lookName,
                obfsEnabled: obfsEnabled,
                obfsPrefix: obfsPrefix,
                pqEnabled: pqEnabled,
                timeoutSeconds: timeoutSeconds,
                isCancelled: isCancelled,
                ioQueue: ioQueue,
                logger: logger,
                makeLink: makeLink,
                onDatagramBatch: onDatagramBatch,
                onDisconnect: onDisconnect
            )
        }
    }

    /// Verifies that PF is enabled, our anchor is attached, and all active Fake-TCP RST-drop rules
    /// are still present; immediately re-arms them if externally flushed (e.g. by Sangfor aTrust).
    @discardableResult
    static func ensurePFRSTDropArmed(trigger: String = "manual", logger: RingLogger? = nil) -> Bool {
        pfQueue.sync {
            rearmPFRSTDropIfNeededOnPFQueue(trigger: trigger, loggerOverride: logger)
        }
    }

    /// Schedules a short post-TUN PF verification burst (`+300ms, +800ms, +1500ms, +2500ms, +4000ms`)
    /// right after `UTUNDevice.setGlobalTUN(...)` mutates DNS, ONLY while at least one Fake-TCP
    /// transport is active (strictly zero dispatches / zero timers when idle or on UDP/TCP).
    static func schedulePostTUNPFRearmBurst() {
        let gen: UInt64? = registryLock.withLock { reg in
            guard !reg.pfLeases.isEmpty else { return nil }
            reg.pfBurstGeneration &+= 1
            return reg.pfBurstGeneration
        }
        guard let gen else { return }

        for delayMs in [300, 800, 1500, 2500, 4000] {
            pfQueue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) {
                let stillValid = registryLock.withLock { reg in
                    reg.pfBurstGeneration == gen && !reg.pfLeases.isEmpty
                }
                guard stillValid else { return }
                _ = rearmPFRSTDropIfNeededOnPFQueue(trigger: "post-tun+\(delayMs)ms", loggerOverride: nil)
            }
        }
    }

    /// Cleanly tears down all active Fake-TCP transports and `pf` anchor leases
    /// (called on `DaemonController.disconnect()` and `SIGINT`/`SIGTERM`).
    static func cleanupAllActive() {
        let transports = registryLock.withLock { reg -> [FakeTCPTransport] in
            Array(reg.transports.values)
        }
        for t in transports {
            t.close()
        }
        pfQueue.sync {
            let (anchor, token, timer, hadLeases) = registryLock.withLock { reg -> (String, String?, DispatchSourceTimer?, Bool) in
                let a = reg.pfActiveAnchor
                let tok = reg.pfEnableToken
                let tmr = reg.pfWatchdogTimer
                let had = !reg.pfLeases.isEmpty
                reg.transports.removeAll()
                reg.pfLeases.removeAll()
                reg.pfEnableToken = nil
                reg.pfLogger = nil
                reg.pfWatchdogTimer = nil
                reg.pfBurstGeneration &+= 1
                return (a, tok, tmr, had)
            }
            timer?.cancel()
            if hadLeases || token != nil {
                _ = runPF(["-a", anchor, "-F", "rules"], stdin: nil)
                if let token, !token.isEmpty {
                    _ = runPF(["-X", token], stdin: nil)
                }
            }
        }
    }

    // MARK: - Instance Properties

    var shaperOverhead: Int {
        shaperLock.withLock { $0.shaper?.overhead ?? 0 }
    }

    private struct ShaperState {
        var shaper: (any WireShaper)?
        var joined: Bool = false
    }
    private let shaperLock: OSAllocatedUnfairLock<ShaperState>

    private let rawFD: Int32
    private let bpfFD: Int32
    private let wakeReadFD: Int32
    private let wakeWriteFD: Int32
    private let bpfBufLen: Int
    private let dlt: UInt32
    private let localPort: UInt16
    private let remoteStr: String
    private let remotePort: UInt16
    private let remoteSockAddr: sockaddr_in
    private let endpoint: FakeTCPEndpoint
    private let ioQueue: DispatchQueue
    private let logger: RingLogger
    private let pfLeaseID: UUID?

    private struct DeliveryState {
        var closed: Bool = false
        var disconnectFired: Bool = false
        var handshakeMode: Bool = true
        var handshakeInbox: [Data] = []
        var onDatagramBatch: (@Sendable ([Data]) -> Void)?
        var onDisconnect: (@Sendable (String) -> Void)?
    }
    private let deliveryLock = OSAllocatedUnfairLock(initialState: DeliveryState())
    private let handshakeSem = DispatchSemaphore(value: 0)

    private init(
        rawFD: Int32,
        bpfFD: Int32,
        wakeReadFD: Int32,
        wakeWriteFD: Int32,
        bpfBufLen: Int,
        dlt: UInt32,
        localPort: UInt16,
        remoteStr: String,
        remotePort: UInt16,
        remoteSockAddr: sockaddr_in,
        endpoint: FakeTCPEndpoint,
        shaper: (any WireShaper)?,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        pfLeaseID: UUID?,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) {
        self.rawFD = rawFD
        self.bpfFD = bpfFD
        self.wakeReadFD = wakeReadFD
        self.wakeWriteFD = wakeWriteFD
        self.bpfBufLen = bpfBufLen
        self.dlt = dlt
        self.localPort = localPort
        self.remoteStr = remoteStr
        self.remotePort = remotePort
        self.remoteSockAddr = remoteSockAddr
        self.endpoint = endpoint
        self.shaperLock = OSAllocatedUnfairLock(initialState: ShaperState(shaper: shaper, joined: false))
        self.ioQueue = ioQueue
        self.logger = logger
        self.pfLeaseID = pfLeaseID
        self.deliveryLock.withLock { st in
            st.onDatagramBatch = onDatagramBatch
            st.onDisconnect = onDisconnect
        }

        Self.registryLock.withLock { reg in
            reg.transports[ObjectIdentifier(self)] = self
        }
    }

    // MARK: - FakeTCPWireBackend

    @discardableResult
    func send(_ sealed: Data) -> Bool {
        if deliveryLock.withLock({ $0.closed }) { return false }
        let activeShaper = shaperLock.withLock { $0.shaper }
        let wire = activeShaper?.wrap(sealed) ?? sealed
        guard wire.count <= FakeTCPConstants.maxPayload else { return false }
        guard let pkt = endpoint.seal(wire) else {
            if endpoint.isClosed {
                handlePeerReset(reason: "Fake-TCP reset (RST)")
            }
            return false
        }
        return sendRawIPv4(pkt)
    }

    @discardableResult
    func sendBatch(_ sealedBatch: [Data]) -> Bool {
        if deliveryLock.withLock({ $0.closed }) { return false }
        guard !sealedBatch.isEmpty else { return true }
        let (activeShaper, joined) = shaperLock.withLock { ($0.shaper, $0.joined) }
        var wires: [Data] = []
        wires.reserveCapacity(sealedBatch.count)
        for sealed in sealedBatch {
            let wire = activeShaper?.wrap(sealed) ?? sealed
            if wire.count <= FakeTCPConstants.maxPayload {
                wires.append(wire)
            }
        }
        guard !wires.isEmpty else { return true }
        let pkts = endpoint.sealBatch(wires, joined: joined)
        if pkts.isEmpty {
            if endpoint.isClosed {
                handlePeerReset(reason: "Fake-TCP reset (RST)")
            }
            return false
        }
        var ok = true
        for pkt in pkts {
            if !sendRawIPv4(pkt) {
                ok = false
                if deliveryLock.withLock({ $0.closed }) { break }
            }
        }
        return ok
    }

    /// Upgrades the active shaper to `Cap312` short-header mode and enables TLS-record
    /// PSH-elision / RX uncoalescing when the negotiated session supports `Cap312`.
    private func upgradeForSession(_ session: TsubasaSession) {
        guard session.hasCapability(TsubasaCrypto.cap312) else { return }
        shaperLock.withLock { st in
            if let rec = st.shaper as? FakeTCPRecordShaper {
                st.shaper = rec.short()
                st.joined = true
            } else if let obfs = st.shaper as? Obfuscator, obfs.supportsCap312 {
                let shortObfs = obfs.short()
                st.shaper = shortObfs
                st.joined = (obfs.mode == .tls)
            }
        }
    }

    func close() {
        let shouldClose = deliveryLock.withLock { st -> Bool in
            if st.closed { return false }
            st.closed = true
            st.disconnectFired = true // Intentional close MUST NEVER fire onDisconnect
            st.onDatagramBatch = nil
            st.onDisconnect = nil
            st.handshakeInbox.removeAll()
            return true
        }
        guard shouldClose else { return }

        teardownTransportResources(sendRST: true, syncPFRelease: true)
    }

    private func handlePeerReset(reason: String) {
        enum ResetAction {
            case ignore
            case abortHandshake
            case disconnect((@Sendable (String) -> Void)?)
        }
        let action: ResetAction = deliveryLock.withLock { st in
            if st.closed || st.disconnectFired { return .ignore }
            if st.handshakeMode {
                st.disconnectFired = true
                return .abortHandshake
            }
            st.closed = true
            st.disconnectFired = true
            let cb = st.onDisconnect
            st.onDatagramBatch = nil
            st.onDisconnect = nil
            st.handshakeInbox.removeAll()
            return .disconnect(cb)
        }

        switch action {
        case .ignore:
            return
        case .abortHandshake:
            logger.log("Fake-TCP peer/path reset (RST) during handshake localPort=\(localPort) -> \(remoteStr):\(remotePort)")
            handshakeSem.signal()
        case .disconnect(let cb):
            logger.log("Fake-TCP peer/path reset (RST) localPort=\(localPort) -> \(remoteStr):\(remotePort) (\(reason))")
            teardownTransportResources(sendRST: false, syncPFRelease: false)
            if let cb {
                ioQueue.async { cb(reason) }
            }
        }
    }

    private func teardownTransportResources(sendRST: Bool, syncPFRelease: Bool) {
        Self.registryLock.withLock { reg in
            _ = reg.transports.removeValue(forKey: ObjectIdentifier(self))
        }

        if sendRST, let rst = endpoint.reset() {
            _ = sendRawIPv4(rst)
        }
        var byte: UInt8 = 1
        _ = Darwin.write(wakeWriteFD, &byte, 1)
        handshakeSem.signal()

        Darwin.close(rawFD)
        Darwin.close(wakeWriteFD)

        if let leaseID = pfLeaseID {
            Self.releasePFLease(id: leaseID, synchronous: syncPFRelease)
        }
    }

    // MARK: - Dial & Handshake

    private static func dialAndHandshake(
        endpoint serverEndpoint: ServerEndpoint,
        psk: Data,
        look: String,
        lookName: String,
        obfsEnabled: Bool,
        obfsPrefix: String,
        pqEnabled: Bool,
        timeoutSeconds: Double,
        isCancelled: @escaping @Sendable () -> Bool,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        makeLink: (TsubasaSession, Int) throws -> TsubasaLink,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void,
        onDisconnect: @escaping @Sendable (String) -> Void
    ) throws -> (link: TsubasaLink, wire: FakeTCPTransport, rttMs: Int) {
        guard geteuid() == 0 else {
            throw FakeTCPError.unsupported("Fake-TCP requires root privileges on macOS")
        }

        let remoteIP = try resolveIPv4(host: serverEndpoint.host)
        let remoteStr = formatIPv4(remoteIP)
        let remotePort = serverEndpoint.port
        let localIP = try discoverLocalEgressIPv4(remoteIP: remoteIP, remotePort: remotePort)
        let ifaceName = try discoverInterfaceName(for: localIP)
        let localPort: UInt16 = 0x8000 | UInt16.random(in: 0...0x7FFF)

        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let useSegLook = !lookLower.isEmpty
        let effectiveLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? serverEndpoint.host
            : lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        let isn: UInt32 = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: useSegLook)

        // Ensure PF RST-drop anchor & rules are freshly armed before dialing this ephemeral port.
        _ = ensurePFRSTDropArmed(trigger: "pre-dial", logger: logger)
        let pfLeaseID = try installPFRSTDrop(localPort: localPort, remoteIP: remoteIP, remotePort: remotePort, logger: logger)

        var rawFD: Int32 = -1
        var bpfFD: Int32 = -1
        var wakeFDs: [Int32] = [-1, -1]
        var succeeded = false
        defer {
            if !succeeded {
                if rawFD >= 0 { Darwin.close(rawFD) }
                if bpfFD >= 0 { Darwin.close(bpfFD) }
                if wakeFDs[0] >= 0 { Darwin.close(wakeFDs[0]) }
                if wakeFDs[1] >= 0 { Darwin.close(wakeFDs[1]) }
                releasePFLease(id: pfLeaseID, synchronous: true)
            }
        }

        // 1. Open SOCK_RAW / IPPROTO_TCP with IP_HDRINCL for XNU TX.
        rawFD = Darwin.socket(AF_INET, SOCK_RAW, IPPROTO_TCP)
        guard rawFD >= 0 else {
            throw FakeTCPError.unsupported("socket(SOCK_RAW, IPPROTO_TCP) failed (errno=\(errno))")
        }
        var one: Int32 = 1
        guard Darwin.setsockopt(rawFD, IPPROTO_IP, IP_HDRINCL, &one, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw FakeTCPError.unsupported("setsockopt(IP_HDRINCL) failed (errno=\(errno))")
        }
        var sndBuf: Int32 = 1024 * 1024
        _ = Darwin.setsockopt(rawFD, SOL_SOCKET, SO_SNDBUF, &sndBuf, socklen_t(MemoryLayout<Int32>.size))

        // 2. Open /dev/bpf* + bind interface + kernel BPF filter for RX.
        let (openedBPF, bpfBufLen, dlt) = try openAndConfigureBPF(
            ifaceName: ifaceName,
            localIP: localIP,
            localPort: localPort,
            remoteIP: remoteIP,
            remotePort: remotePort
        )
        bpfFD = openedBPF

        guard Darwin.pipe(&wakeFDs) == 0 else {
            throw FakeTCPError.unsupported("pipe() failed (errno=\(errno))")
        }

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = remotePort.bigEndian
        sin.sin_addr = in_addr(s_addr: remoteIP.bigEndian)

        let ep = FakeTCPEndpoint(
            localIP: ipv4Tuple(localIP),
            localPort: localPort,
            remoteIP: ipv4Tuple(remoteIP),
            remotePort: remotePort,
            isn: isn,
            isServer: false
        )

        let shaper: (any WireShaper)?
        if useSegLook {
            shaper = FakeTCPRecordShaper(psk: psk)
        } else if obfsEnabled {
            shaper = Obfuscator(psk: psk, mode: ObfsMode(fromWireName: obfsPrefix))
        } else {
            shaper = nil
        }

        let transport = FakeTCPTransport(
            rawFD: rawFD,
            bpfFD: bpfFD,
            wakeReadFD: wakeFDs[0],
            wakeWriteFD: wakeFDs[1],
            bpfBufLen: bpfBufLen,
            dlt: dlt,
            localPort: localPort,
            remoteStr: remoteStr,
            remotePort: remotePort,
            remoteSockAddr: sin,
            endpoint: ep,
            shaper: shaper,
            ioQueue: ioQueue,
            logger: logger,
            pfLeaseID: pfLeaseID,
            onDatagramBatch: onDatagramBatch,
            onDisconnect: onDisconnect
        )
        succeeded = true

        // Launch BPF read loop on a dedicated detached thread (poll on [bpfFD, wakeReadFD]).
        transport.startBPFReader()

        do {
            let deadline = ContinuousClock.now + .milliseconds(Int64(max(1.0, timeoutSeconds) * 1000.0))

            // 3. Complete 3-way Fake-TCP handshake (SYN every 300ms until SYN+ACK -> ACK).
            while ContinuousClock.now < deadline && !isCancelled() && !ep.isClosed {
                if let syn = ep.open() {
                    _ = transport.sendRawIPv4(syn)
                }
                let stepEnd = min(deadline, ContinuousClock.now + .milliseconds(300))
                while ContinuousClock.now < stepEnd && !isCancelled() {
                    if ep.isEstablished || ep.isClosed { break }
                    Thread.sleep(forTimeInterval: 0.005)
                }
                if ep.isEstablished || ep.isClosed { break }
            }
            if ep.isClosed {
                throw FakeTCPError.unsupported("Fake-TCP reset (RST) during handshake")
            }
            guard ep.isEstablished else {
                throw FakeTCPError.unsupported("handshake timed out (path may block TCP)")
            }

            // 4. Perform Tsubasa session handshake over the established Fake-TCP wire.
            let session: TsubasaSession
            let rttMs: Int
            if useSegLook {
                (session, rttMs) = try transport.performTLSSegmentsHandshake(
                    psk: psk,
                    serverName: effectiveLookName,
                    deadline: deadline,
                    isCancelled: isCancelled
                )
            } else {
                (session, rttMs) = try transport.performStandardHandshake(
                    psk: psk,
                    pqEnabled: pqEnabled,
                    shaper: shaper,
                    deadline: deadline,
                    isCancelled: isCancelled
                )
            }

            let link = try makeLink(session, rttMs)
            transport.upgradeForSession(session)
            let activeShaper = transport.shaperLock.withLock { $0.shaper }
            link.setObfsOverhead(activeShaper?.overhead ?? 0)
            if link.isPQPending {
                try transport.performPQUpgrade(
                    link: link,
                    shaper: activeShaper,
                    rttMs: rttMs,
                    isCancelled: isCancelled
                )
            }

            // 5. Switch BPF reader from handshake queue to steady-state datagram delivery.
            guard transport.activateSteadyStateDelivery() else {
                throw FakeTCPError.unsupported("Fake-TCP reset (RST) during handshake")
            }
            return (link, transport, rttMs)
        } catch {
            transport.close()
            throw error
        }
    }

    // MARK: - Handshake Protocols over Fake-TCP

    private func sendPlainSegment(_ payload: Data) -> Bool {
        guard payload.count <= FakeTCPConstants.maxPayload else { return false }
        guard let pkt = endpoint.seal(payload) else { return false }
        return sendRawIPv4(pkt)
    }

    private func waitHandshakeSegment(until deadline: ContinuousClock.Instant) -> Data? {
        while true {
            if let next = deliveryLock.withLock({ st -> Data? in
                guard !st.handshakeInbox.isEmpty else { return nil }
                return st.handshakeInbox.removeFirst()
            }) {
                return next
            }
            if deliveryLock.withLock({ $0.closed }) || endpoint.isClosed { return nil }
            let now: ContinuousClock.Instant = .now
            if now >= deadline { return nil }
            let rem = deadline - now
            let ms = max(1, Int((Double(rem.components.seconds) + Double(rem.components.attoseconds) * 1e-18) * 1000.0))
            _ = handshakeSem.wait(timeout: .now() + .milliseconds(min(ms, 200)))
        }
    }

    private func performTLSSegmentsHandshake(
        psk: Data,
        serverName: String,
        deadline: ContinuousClock.Instant,
        isCancelled: () -> Bool
    ) throws -> (TsubasaSession, Int) {
        let (client, helloSegs) = try TLSSegClient.start(psk: psk, serverName: serverName)
        let t0: ContinuousClock.Instant = .now
        for s in helloSegs { _ = sendPlainSegment(s) }

        var waitMs: Int64 = 300
        var nextResend = t0 + .milliseconds(waitMs)
        while ContinuousClock.now < deadline && !isCancelled() && !endpoint.isClosed {
            let stepLimit = min(deadline, nextResend)
            if let seg = waitHandshakeSegment(until: stepLimit) {
                if let sess = try client.receive(seg) {
                    let rttMs = max(1, Int(Self.secondsBetween(t0, .now) * 1000.0))
                    _ = sendPlainSegment(client.finished())
                    return (sess, rttMs)
                }
            } else if endpoint.isClosed {
                throw FakeTCPError.unsupported("Fake-TCP reset (RST) during TLS segment handshake")
            } else if ContinuousClock.now >= nextResend && ContinuousClock.now < deadline {
                for s in client.helloSegments { _ = sendPlainSegment(s) }
                waitMs = min(waitMs * 2, 2400)
                nextResend = ContinuousClock.now + .milliseconds(waitMs)
            }
        }
        if endpoint.isClosed {
            throw FakeTCPError.unsupported("Fake-TCP reset (RST) during TLS segment handshake")
        }
        throw FakeTCPError.unsupported("TLS segment handshake timed out")
    }

    private func performStandardHandshake(
        psk: Data,
        pqEnabled: Bool,
        shaper: (any WireShaper)?,
        deadline: ContinuousClock.Instant,
        isCancelled: () -> Bool
    ) throws -> (TsubasaSession, Int) {
        var caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram | TsubasaCrypto.cap310
        if pqEnabled {
            caps |= TsubasaCrypto.capPQ
        }
        // Only negotiate Cap312 when obfs is off or uses plain/tls (`obfs.Short` compatible);
        // withhold Cap312 for legacy obfs=quic/dtls so v312.25 servers use legacy obfs seamlessly.
        let canCap312: Bool
        if let obfs = shaper as? Obfuscator {
            canCap312 = obfs.supportsCap312
        } else {
            canCap312 = true
        }
        if canCap312 {
            caps |= TsubasaCrypto.cap312
        }
        let initiator = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initiator.makeHello()
        let wireHello = shaper?.wrap(hello) ?? hello
        let t0: ContinuousClock.Instant = .now
        _ = sendPlainSegment(wireHello)

        var nextResend = t0 + .milliseconds(400)
        while ContinuousClock.now < deadline && !isCancelled() && !endpoint.isClosed {
            let stepLimit = min(deadline, nextResend)
            if let rawSeg = waitHandshakeSegment(until: stepLimit) {
                let inner: Data
                if let shp = shaper {
                    guard let u = try? shp.unwrap(rawSeg) else { continue }
                    inner = u
                } else {
                    inner = rawSeg
                }
                do {
                    let sess = try initiator.finish(response: inner)
                    let rttMs = max(1, Int(Self.secondsBetween(t0, .now) * 1000.0))
                    return (sess, rttMs)
                } catch TsubasaCryptoError.unsupportedVersion(let lo, let hi) {
                    throw TsubasaCryptoError.unsupportedVersion(peerMin: lo, peerMax: hi)
                } catch {
                    continue
                }
            } else if endpoint.isClosed {
                throw FakeTCPError.unsupported("Fake-TCP reset (RST) during handshake")
            } else if ContinuousClock.now >= nextResend && ContinuousClock.now < deadline {
                _ = sendPlainSegment(wireHello)
                nextResend = ContinuousClock.now + .milliseconds(400)
            }
        }
        if endpoint.isClosed {
            throw FakeTCPError.unsupported("Fake-TCP reset (RST) during handshake")
        }
        throw FakeTCPError.unsupported("Fake-TCP handshake timed out")
    }

    private func performPQUpgrade(
        link: TsubasaLink,
        shaper: (any WireShaper)?,
        rttMs: Int,
        isCancelled: () -> Bool
    ) throws {
        let initial = try link.pqInitiate()
        for pkt in initial {
            _ = sendPlainSegment(shaper?.wrap(pkt) ?? pkt)
        }
        let deadline = ContinuousClock.now + .milliseconds(Int64(TsubasaLink.pqTimeoutSeconds * 1000.0))
        var waitSec = max(0.05, min(2.0, Double(max(rttMs, 10)) / 1000.0 * 1.5))
        var nextTick = ContinuousClock.now + .milliseconds(Int64(waitSec * 1000.0))

        while link.isPQPending && ContinuousClock.now < deadline && !isCancelled() && !endpoint.isClosed {
            let stepLimit = min(deadline, nextTick)
            if let rawSeg = waitHandshakeSegment(until: stepLimit) {
                let inner: Data
                if let shp = shaper {
                    guard let u = try? shp.unwrap(rawSeg) else { continue }
                    inner = u
                } else {
                    inner = rawSeg
                }
                if let events = try? link.decode(inner) {
                    for ev in events {
                        if case .reply(let frames) = ev {
                            for f in frames {
                                _ = sendPlainSegment(shaper?.wrap(f) ?? f)
                            }
                        }
                    }
                }
            } else if endpoint.isClosed {
                throw FakeTCPError.unsupported("Fake-TCP reset (RST) during PQ upgrade")
            } else if ContinuousClock.now >= nextTick && link.isPQPending {
                let more = link.pqTick()
                for f in more {
                    _ = sendPlainSegment(shaper?.wrap(f) ?? f)
                }
                waitSec = min(waitSec * 1.5, 2.0)
                nextTick = ContinuousClock.now + .milliseconds(Int64(waitSec * 1000.0))
            }
        }
        if endpoint.isClosed {
            throw FakeTCPError.unsupported("Fake-TCP reset (RST) during PQ upgrade")
        }
        if let err = link.pqError() {
            throw err
        }
        if link.isPQPending {
            throw FakeTCPError.unsupported("Fake-TCP PQ upgrade timed out")
        }
    }

    private func activateSteadyStateDelivery() -> Bool {
        let (ok, pending, cb) = deliveryLock.withLock { st -> (Bool, [Data], (@Sendable ([Data]) -> Void)?) in
            if st.closed || endpoint.isClosed {
                return (false, [], nil)
            }
            st.handshakeMode = false
            let leftovers = st.handshakeInbox
            st.handshakeInbox.removeAll()
            return (true, leftovers, st.onDatagramBatch)
        }
        guard ok else { return false }
        guard !pending.isEmpty, let cb else { return true }
        var unwrapped: [Data] = []
        unwrapped.reserveCapacity(pending.count)
        let (activeShaper, joined) = shaperLock.withLock { ($0.shaper, $0.joined) }
        for seg in pending {
            let pieces = joined ? FakeTCPWire.cutCoalesced(seg) : [seg]
            for piece in pieces {
                if let shp = activeShaper {
                    if let inner = try? shp.unwrap(piece) { unwrapped.append(inner) }
                } else {
                    unwrapped.append(piece)
                }
            }
        }
        if !unwrapped.isEmpty {
            let batch = unwrapped
            ioQueue.async { cb(batch) }
        }
        return true
    }

    // MARK: - XNU Raw IPv4 TX & BPF RX Loop

    @discardableResult
    private func sendRawIPv4(_ networkOrderIPv4: Data) -> Bool {
        guard networkOrderIPv4.count >= 20 else { return false }
        var pkt = Array(networkOrderIPv4)
        // CRITICAL XNU quirk: BSD rip_output expects ip_len (bytes 2..3) and ip_off (bytes 6..7)
        // in HOST byte order when IP_HDRINCL is enabled!
        let ipLen = (UInt16(pkt[2]) << 8) | UInt16(pkt[3])
        let ipOff = (UInt16(pkt[6]) << 8) | UInt16(pkt[7])
        withUnsafeBytes(of: ipLen) { raw in
            pkt[2] = raw[0]
            pkt[3] = raw[1]
        }
        withUnsafeBytes(of: ipOff) { raw in
            pkt[6] = raw[0]
            pkt[7] = raw[1]
        }

        var dst = remoteSockAddr
        let sent = pkt.withUnsafeBytes { raw in
            withUnsafePointer(to: &dst) { sinPtr in
                sinPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.sendto(rawFD, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        return sent >= 0
    }

    private func startBPFReader() {
        _ = spawnDetachedThread(stackSize: 256 * 1024) { [weak self] in
            self?.runBPFReadLoop()
        }
    }

    private func runBPFReadLoop() {
        defer {
            Darwin.close(bpfFD)
            Darwin.close(wakeReadFD)
        }
        var buf = [UInt8](repeating: 0, count: max(bpfBufLen, 65536))
        let l2Len: Int
        switch dlt {
        case Self.dltEN10MB: l2Len = 14
        case Self.dltNull, Self.dltLoop: l2Len = 4
        default: l2Len = 0
        }

        var fds = [
            pollfd(fd: bpfFD, events: Int16(POLLIN), revents: 0),
            pollfd(fd: wakeReadFD, events: Int16(POLLIN), revents: 0),
        ]

        while !deliveryLock.withLock({ $0.closed }) {
            fds[0].revents = 0
            fds[1].revents = 0
            let prc = Darwin.poll(&fds, 2, 500)
            if prc < 0 {
                if errno == EINTR { continue }
                break
            }
            if prc == 0 { continue }
            if (fds[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                break
            }
            if (fds[0].revents & Int16(POLLIN)) == 0 {
                continue
            }

            let n = buf.withUnsafeMutableBytes { raw in
                Darwin.read(bpfFD, raw.baseAddress, raw.count)
            }
            if n <= 0 {
                let err = errno
                if n < 0 && (err == EINTR || err == EAGAIN) { continue }
                handlePeerReset(reason: "Fake-TCP BPF read closed (errno=\(err))")
                break
            }

            var peerReset = false
            autoreleasepool {
                var offset = 0
                var steadyBatch: [Data] = []
                var hsDelivered = false
                let hdrStructSize = MemoryLayout<bpf_hdr>.size

                while offset + hdrStructSize <= n {
                    let hdr = buf.withUnsafeBytes { raw -> bpf_hdr in
                        raw.loadUnaligned(fromByteOffset: offset, as: bpf_hdr.self)
                    }
                    let hdrLen = Int(hdr.bh_hdrlen)
                    let capLen = Int(hdr.bh_caplen)
                    let pktStart = offset + hdrLen
                    let pktEnd = pktStart + capLen
                    if hdrLen == 0 || pktEnd > n {
                        break
                    }
                    if capLen >= l2Len + 40 {
                        let ipStart = pktStart + l2Len
                        let ipBytes = Data(buf[ipStart..<pktEnd])
                        let (toSend, delivered) = endpoint.onPacket(ipBytes)
                        for ctrl in toSend {
                            _ = sendRawIPv4(ctrl)
                        }
                        if endpoint.isClosed {
                            peerReset = true
                            handlePeerReset(reason: "Fake-TCP reset (RST)")
                            break
                        }
                        if !delivered.isEmpty {
                            let isHS = deliveryLock.withLock { st -> Bool in
                                if st.handshakeMode {
                                    st.handshakeInbox.append(contentsOf: delivered)
                                    return true
                                }
                                return false
                            }
                            if isHS {
                                hsDelivered = true
                            } else {
                                let (activeShaper, joined) = shaperLock.withLock { ($0.shaper, $0.joined) }
                                for d in delivered {
                                    let pieces = joined ? FakeTCPWire.cutCoalesced(d) : [d]
                                    for piece in pieces {
                                        if let shp = activeShaper {
                                            if let inner = try? shp.unwrap(piece) {
                                                steadyBatch.append(inner)
                                            }
                                        } else {
                                            steadyBatch.append(piece)
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // BPF_WORDALIGN: 4-byte alignment on Darwin
                    let step = (hdrLen + capLen + 3) & ~3
                    if step <= 0 { break }
                    offset += step
                }

                if hsDelivered {
                    handshakeSem.signal()
                }
                if !steadyBatch.isEmpty && !peerReset {
                    let cb = deliveryLock.withLock { $0.closed ? nil : $0.onDatagramBatch }
                    if let cb {
                        let batch = steadyBatch
                        ioQueue.async { cb(batch) }
                    }
                }
            }
            if peerReset { break }
        }
    }

    // MARK: - BPF Device & Kernel Filter Setup

    private static func openAndConfigureBPF(
        ifaceName: String,
        localIP: UInt32,
        localPort: UInt16,
        remoteIP: UInt32,
        remotePort: UInt16
    ) throws -> (fd: Int32, bufLen: Int, dlt: UInt32) {
        var fd: Int32 = -1
        for i in 0..<256 {
            let path = "/dev/bpf\(i)"
            let candidate = Darwin.open(path, O_RDWR | O_CLOEXEC)
            if candidate >= 0 {
                fd = candidate
                break
            }
            if errno == EBUSY { continue }
            if errno == ENOENT { break }
        }
        guard fd >= 0 else {
            throw FakeTCPError.unsupported("failed to open /dev/bpf* (errno=\(errno))")
        }
        var ok = false
        defer { if !ok { Darwin.close(fd) } }

        var reqBufLen: UInt32 = 131_072
        if Darwin.ioctl(fd, biocSBLen, &reqBufLen) != 0 {
            reqBufLen = 32_768
            _ = Darwin.ioctl(fd, biocSBLen, &reqBufLen)
        }
        var actualBufLen: UInt32 = reqBufLen
        _ = Darwin.ioctl(fd, biocGBLen, &actualBufLen)

        var ifr = ifreq()
        withUnsafeMutableBytes(of: &ifr.ifr_name) { dst in
            let utf8 = Array(ifaceName.utf8)
            for i in 0..<min(utf8.count, dst.count - 1) {
                dst[i] = utf8[i]
            }
        }
        guard Darwin.ioctl(fd, biocSetIf, &ifr) == 0 else {
            throw FakeTCPError.unsupported("BIOCSETIF(\(ifaceName)) failed (errno=\(errno))")
        }

        var immediate: UInt32 = 1
        _ = Darwin.ioctl(fd, biocImmediate, &immediate)
        var seeSent: UInt32 = 0
        _ = Darwin.ioctl(fd, biocSeeSent, &seeSent)

        var dlt: UInt32 = dltEN10MB
        guard Darwin.ioctl(fd, biocGDLT, &dlt) == 0 else {
            throw FakeTCPError.unsupported("BIOCGDLT failed (errno=\(errno))")
        }

        var insns = buildBPFFilter(
            dlt: dlt,
            localIP: localIP,
            localPort: localPort,
            remoteIP: remoteIP,
            remotePort: remotePort
        )
        let setResult = insns.withUnsafeMutableBufferPointer { buf -> Int32 in
            var prog = bpf_program(bf_len: UInt32(buf.count), bf_insns: buf.baseAddress)
            return Darwin.ioctl(fd, biocSetF, &prog)
        }
        guard setResult == 0 else {
            throw FakeTCPError.unsupported("BIOCSETF failed (errno=\(errno))")
        }

        ok = true
        return (fd, Int(actualBufLen), dlt)
    }

    private static func buildBPFFilter(
        dlt: UInt32,
        localIP: UInt32,
        localPort: UInt16,
        remoteIP: UInt32,
        remotePort: UInt16
    ) -> [bpf_insn] {
        let l2: UInt32
        let checkEther: Bool
        switch dlt {
        case dltEN10MB:
            l2 = 14
            checkEther = true
        case dltNull, dltLoop:
            l2 = 4
            checkEther = false
        default:
            l2 = 0
            checkEther = false
        }

        // Compute exact drop instruction index so every jf jumps cleanly to RET 0.
        let prefixCount = checkEther ? 2 : 0
        let dropIdx = prefixCount + 15
        func jf(at idx: Int) -> UInt8 {
            UInt8(dropIdx - idx - 1)
        }

        var out: [bpf_insn] = []
        out.reserveCapacity(dropIdx + 1)

        if checkEther {
            out.append(bpf_insn(code: bpfLdH, jt: 0, jf: 0, k: 12))
            out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: 0x0800))
        }
        // IPv4 version == 4
        out.append(bpf_insn(code: bpfLdB, jt: 0, jf: 0, k: l2))
        out.append(bpf_insn(code: bpfAluAndK, jt: 0, jf: 0, k: 0xF0))
        out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: 0x40))
        // IP protocol == TCP (6)
        out.append(bpf_insn(code: bpfLdB, jt: 0, jf: 0, k: l2 + 9))
        out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: 6))
        // srcIP == remoteIP (BPF loads big-endian uint32 into accumulator -> matches host-order UInt32)
        out.append(bpf_insn(code: bpfLdW, jt: 0, jf: 0, k: l2 + 12))
        out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: remoteIP))
        // dstIP == localIP
        out.append(bpf_insn(code: bpfLdW, jt: 0, jf: 0, k: l2 + 16))
        out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: localIP))
        // X = IP header length = 4 * (ip[l2] & 0x0F)
        out.append(bpf_insn(code: bpfLdxBMsh, jt: 0, jf: 0, k: l2))
        // tcp srcPort == remotePort
        out.append(bpf_insn(code: bpfLdHInd, jt: 0, jf: 0, k: l2))
        out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: UInt32(remotePort)))
        // tcp dstPort == localPort
        out.append(bpf_insn(code: bpfLdHInd, jt: 0, jf: 0, k: l2 + 2))
        out.append(bpf_insn(code: bpfJmpJeqK, jt: 0, jf: jf(at: out.count), k: UInt32(localPort)))
        // Accept full packet
        out.append(bpf_insn(code: bpfRetK, jt: 0, jf: 0, k: 65535))
        // Drop
        out.append(bpf_insn(code: bpfRetK, jt: 0, jf: 0, k: 0))

        return out
    }

    // MARK: - Ref-Counted macOS PF Anchor RST Drop (NEVER flushes main ruleset)

    private static func installPFRSTDrop(
        localPort: UInt16,
        remoteIP: UInt32,
        remotePort: UInt16,
        logger: RingLogger
    ) throws -> UUID {
        let remoteStr = formatIPv4(remoteIP)
        let lease = PFLease(
            id: UUID(),
            localPort: localPort,
            remoteIPStr: remoteStr,
            remotePort: remotePort
        )
        return try pfQueue.sync {
            let (allLeases, prevToken) = registryLock.withLock { reg -> ([PFLease], String?) in
                reg.pfLeases[lease.id] = lease
                reg.pfLogger = logger
                return (Array(reg.pfLeases.values), reg.pfEnableToken)
            }

            let info = runPF(["-s", "info"], stdin: nil)
            let pfWasEnabled = (info.code == 0) && info.out.contains("Status: Enabled")
            let sr = runPF(["-sr"], stdin: nil)
            let useAppleAnchor = sr.out.contains("anchor \"com.apple/*\"")
            let anchorRefPresent = useAppleAnchor || sr.out.contains("anchor \"com.yamabiko.faketcp\"")
            let anchor = attachAnchorIfNeeded(srOut: sr.out, logger: logger)

            let combinedRules = allLeases.map(\.ruleLine).joined(separator: "\n") + "\n"
            let load = runPF(["-a", anchor, "-f", "-"], stdin: combinedRules)
            guard load.code == 0 else {
                _ = registryLock.withLock { $0.pfLeases.removeValue(forKey: lease.id) }
                throw FakeTCPError.unsupported("pfctl -a \(anchor) failed: \(load.err.trimmingCharacters(in: .whitespacesAndNewlines))")
            }

            // Acquire Apple ref-counted PF enable token (`pfctl -E`) if we don't hold one or PF/anchor was externally flushed.
            var activeToken = prevToken
            if !pfWasEnabled || !anchorRefPresent || activeToken == nil {
                let enable = runPF(["-E"], stdin: nil)
                if let tok = parsePFToken(enable.err) ?? parsePFToken(enable.out) {
                    activeToken = tok
                }
            }

            let finalToken = activeToken
            registryLock.withLock { reg in
                reg.pfActiveAnchor = anchor
                reg.pfEnableToken = finalToken
            }
            ensurePFWatchdogRunningOnPFQueue()
            logger.log("Fake-TCP pf RST-drop armed on anchor=\(anchor) localPort=\(localPort) -> \(remoteStr):\(remotePort)")
            return lease.id
        }
    }

    /// Checks whether PF is enabled, our anchor is attached in the main filter ruleset, and every
    /// active Fake-TCP lease's RST-drop rule is present inside our anchor; immediately re-arms
    /// without flushing unrelated rules if externally wiped (e.g. Sangfor `aTrustXtunnel`).
    @discardableResult
    private static func rearmPFRSTDropIfNeededOnPFQueue(trigger: String, loggerOverride: RingLogger?) -> Bool {
        let (leases, storedLogger, prevToken) = registryLock.withLock { reg -> ([PFLease], RingLogger?, String?) in
            (Array(reg.pfLeases.values), reg.pfLogger, reg.pfEnableToken)
        }
        guard !leases.isEmpty else { return false }
        let log = loggerOverride ?? storedLogger

        let info = runPF(["-s", "info"], stdin: nil)
        let pfEnabled = (info.code == 0) && info.out.contains("Status: Enabled")
        let sr = runPF(["-sr"], stdin: nil)
        let useAppleAnchor = sr.out.contains("anchor \"com.apple/*\"")
        let expectedAnchor = useAppleAnchor ? "com.apple/yamabiko.faketcp" : "com.yamabiko.faketcp"
        let anchorRefPresent = useAppleAnchor || sr.out.contains("anchor \"com.yamabiko.faketcp\"")

        let anchorSR = runPF(["-a", expectedAnchor, "-sr"], stdin: nil)
        let allRulesPresent = (anchorSR.code == 0) && leases.allSatisfy { lease in
            pfRulesContain(
                output: anchorSR.out,
                localPort: lease.localPort,
                remoteIP: lease.remoteIPStr,
                remotePort: lease.remotePort
            )
        }

        if pfEnabled && anchorRefPresent && allRulesPresent {
            return false
        }

        let anchor = attachAnchorIfNeeded(srOut: sr.out, logger: log)
        let combinedRules = leases.map(\.ruleLine).joined(separator: "\n") + "\n"
        let load = runPF(["-a", anchor, "-f", "-"], stdin: combinedRules)
        if load.code != 0 {
            log?.log("Fake-TCP pf RST-drop re-arm failed (trigger=\(trigger)): \(load.err.trimmingCharacters(in: .whitespacesAndNewlines))")
            return false
        }

        // Re-acquire PF enable token whenever PF was disabled or the main ruleset was externally flushed.
        var newToken = prevToken
        if !pfEnabled || !anchorRefPresent || newToken == nil {
            let enable = runPF(["-E"], stdin: nil)
            if let tok = parsePFToken(enable.err) ?? parsePFToken(enable.out) {
                newToken = tok
            }
        }
        let finalToken = newToken
        registryLock.withLock { reg in
            reg.pfActiveAnchor = anchor
            reg.pfEnableToken = finalToken
        }
        log?.log("Fake-TCP pf RST-drop re-armed after external flush (trigger=\(trigger) pfWasEnabled=\(pfEnabled) anchorPresent=\(anchorRefPresent) rulesPresent=\(allRulesPresent) anchor=\(anchor) rules=\(leases.count))")
        return true
    }

    private static func attachAnchorIfNeeded(srOut: String, logger: RingLogger?) -> String {
        if srOut.contains("anchor \"com.apple/*\"") {
            return "com.apple/yamabiko.faketcp"
        }
        let anchor = "com.yamabiko.faketcp"
        if !srOut.contains("anchor \"com.yamabiko.faketcp\"") {
            // Append anchor reference using `-R` (filter rules only, preserving all existing rules verbatim; NEVER flushes main ruleset!).
            var updatedFilterRules = srOut.trimmingCharacters(in: .whitespacesAndNewlines)
            if !updatedFilterRules.isEmpty { updatedFilterRules += "\n" }
            updatedFilterRules += "anchor \"com.yamabiko.faketcp\"\n"
            let attach = runPF(["-R", "-f", "-"], stdin: updatedFilterRules)
            if attach.code != 0 {
                logger?.log("pfctl -R anchor attach warning: \(attach.err.trimmingCharacters(in: .whitespacesAndNewlines))")
            }
        }
        return anchor
    }

    /// Starts the 2s PF anti-flush watchdog strictly while at least one Fake-TCP lease is active.
    private static func ensurePFWatchdogRunningOnPFQueue() {
        let needsStart = registryLock.withLock { reg -> Bool in
            !reg.pfLeases.isEmpty && reg.pfWatchdogTimer == nil
        }
        guard needsStart else { return }

        let timer = DispatchSource.makeTimerSource(queue: pfQueue)
        timer.schedule(deadline: .now() + .seconds(2), repeating: .seconds(2), leeway: .milliseconds(250))
        timer.setEventHandler {
            let hasActive = registryLock.withLock { !$0.pfLeases.isEmpty }
            guard hasActive else {
                let stale = registryLock.withLock { reg -> DispatchSourceTimer? in
                    let t = reg.pfWatchdogTimer
                    reg.pfWatchdogTimer = nil
                    return t
                }
                stale?.cancel()
                return
            }
            _ = rearmPFRSTDropIfNeededOnPFQueue(trigger: "watchdog", loggerOverride: nil)
        }
        let installed = registryLock.withLock { reg -> Bool in
            guard !reg.pfLeases.isEmpty, reg.pfWatchdogTimer == nil else { return false }
            reg.pfWatchdogTimer = timer
            return true
        }
        if installed {
            timer.resume()
        } else {
            timer.cancel()
        }
    }

    private static func releasePFLease(id: UUID, synchronous: Bool) {
        let work = {
            let (remaining, anchor, tokenToRelease, timerToCancel) = registryLock.withLock { reg -> ([PFLease], String, String?, DispatchSourceTimer?) in
                _ = reg.pfLeases.removeValue(forKey: id)
                let rem = Array(reg.pfLeases.values)
                let a = reg.pfActiveAnchor
                if rem.isEmpty {
                    let tok = reg.pfEnableToken
                    let tmr = reg.pfWatchdogTimer
                    reg.pfEnableToken = nil
                    reg.pfWatchdogTimer = nil
                    reg.pfLogger = nil
                    reg.pfBurstGeneration &+= 1
                    return ([], a, tok, tmr)
                }
                return (rem, a, nil, nil)
            }
            timerToCancel?.cancel()

            if !remaining.isEmpty {
                // Keep remaining make-before-break Fake-TCP leases armed; never flush another live session's rule!
                let combinedRules = remaining.map(\.ruleLine).joined(separator: "\n") + "\n"
                _ = runPF(["-a", anchor, "-f", "-"], stdin: combinedRules)
            } else {
                // Last Fake-TCP transport closed: flush ONLY our anchor and release our PF enable token (0 Hz idle!).
                _ = runPF(["-a", anchor, "-F", "rules"], stdin: nil)
                if let token = tokenToRelease, !token.isEmpty {
                    _ = runPF(["-X", token], stdin: nil)
                }
            }
        }
        if synchronous {
            pfQueue.sync(execute: work)
        } else {
            pfQueue.async(execute: work)
        }
    }

    private static func pfRulesContain(output: String, localPort: UInt16, remoteIP: String, remotePort: UInt16) -> Bool {
        let localNeedleEq = "from any port = \(localPort) "
        let localNeedleRaw = "from any port \(localPort) "
        let remoteNeedleEq = "to \(remoteIP) port = \(remotePort) "
        let remoteNeedleRaw = "to \(remoteIP) port \(remotePort) "
        for line in output.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("block drop out"),
                  trimmed.contains("proto tcp"),
                  trimmed.contains("flags R/R"),
                  (trimmed.contains(localNeedleEq) || trimmed.contains(localNeedleRaw)),
                  (trimmed.contains(remoteNeedleEq) || trimmed.contains(remoteNeedleRaw)) else {
                continue
            }
            return true
        }
        return false
    }

    private static func parsePFToken(_ text: String) -> String? {
        for line in text.components(separatedBy: .newlines) {
            if let range = line.range(of: "Token :") {
                let tok = line[range.upperBound...].trimmingCharacters(in: .whitespacesAndNewlines)
                if !tok.isEmpty && tok.unicodeScalars.allSatisfy({ $0.value >= 48 && $0.value <= 57 }) {
                    return tok
                }
            }
        }
        return nil
    }

    private static func runPF(_ args: [String], stdin: String?) -> (code: Int32, out: String, err: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/sbin/pfctl")
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        let inPipe: Pipe?
        if let stdin {
            let p = Pipe()
            proc.standardInput = p
            inPipe = p
            p.fileHandleForWriting.write(Data(stdin.utf8))
            try? p.fileHandleForWriting.close()
        } else {
            inPipe = nil
        }
        do {
            try proc.run()
        } catch {
            _ = inPipe
            return (-1, "", error.localizedDescription)
        }
        proc.waitUntilExit()
        let outStr = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return (proc.terminationStatus, outStr, errStr)
    }

    // MARK: - IPv4 & Interface Discovery Helpers

    private static func resolveIPv4(host: String) throws -> UInt32 {
        var addr = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) {
            return UInt32(bigEndian: addr.s_addr)
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = host.withCString { Darwin.getaddrinfo($0, nil, &hints, &res) }
        guard rc == 0, let first = res else {
            throw FakeTCPError.unsupported("cannot resolve IPv4 address for \(host)")
        }
        defer { Darwin.freeaddrinfo(first) }
        guard let sa = first.pointee.ai_addr else {
            throw FakeTCPError.unsupported("empty IPv4 result for \(host)")
        }
        let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
        return UInt32(bigEndian: sin.sin_addr.s_addr)
    }

    private static func discoverLocalEgressIPv4(remoteIP: UInt32, remotePort: UInt16) throws -> UInt32 {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else {
            throw FakeTCPError.unsupported("UDP route probe socket failed")
        }
        defer { Darwin.close(fd) }
        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dst.sin_family = sa_family_t(AF_INET)
        dst.sin_port = remotePort.bigEndian
        dst.sin_addr = in_addr(s_addr: remoteIP.bigEndian)
        let rc = withUnsafePointer(to: &dst) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            throw FakeTCPError.unsupported("route lookup to \(formatIPv4(remoteIP)) failed (errno=\(errno))")
        }
        var local = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let grc = withUnsafeMutablePointer(to: &local) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(fd, sa, &len)
            }
        }
        guard grc == 0 else {
            throw FakeTCPError.unsupported("getsockname failed (errno=\(errno))")
        }
        return UInt32(bigEndian: local.sin_addr.s_addr)
    }

    private static func discoverInterfaceName(for localIP: UInt32) throws -> String {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifap) == 0, let head = ifap else {
            throw FakeTCPError.unsupported("getifaddrs failed")
        }
        defer { Darwin.freeifaddrs(head) }

        var cur: UnsafeMutablePointer<ifaddrs>? = head
        while let node = cur {
            if let sa = node.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET) {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                if UInt32(bigEndian: sin.sin_addr.s_addr) == localIP {
                    return String(cString: node.pointee.ifa_name)
                }
            }
            cur = node.pointee.ifa_next
        }
        throw FakeTCPError.unsupported("no interface owns local IP \(formatIPv4(localIP))")
    }

    private static func ipv4Tuple(_ ip: UInt32) -> (UInt8, UInt8, UInt8, UInt8) {
        (
            UInt8((ip >> 24) & 0xFF),
            UInt8((ip >> 16) & 0xFF),
            UInt8((ip >> 8) & 0xFF),
            UInt8(ip & 0xFF)
        )
    }

    private static func formatIPv4(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }

    private static func secondsBetween(_ start: ContinuousClock.Instant, _ end: ContinuousClock.Instant) -> Double {
        let d = end - start
        return Double(d.components.seconds) + Double(d.components.attoseconds) * 1e-18
    }
}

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
        let anchor: String
        let token: String?
    }

    private struct ActiveRegistry {
        var transports: [ObjectIdentifier: FakeTCPTransport] = [:]
        var pfLeases: [UUID: PFLease] = [:]
    }
    private static let registryLock = OSAllocatedUnfairLock(initialState: ActiveRegistry())

    /// Returns a `FakeTCPDialer` ONLY when running as root (`geteuid() == 0`).
    static func makeDialerIfRoot() -> FakeTCPDialer? {
        guard geteuid() == 0 else { return nil }
        return { endpoint, psk, look, lookName, obfsEnabled, obfsPrefix, pqEnabled, timeoutSeconds, isCancelled, ioQueue, logger, makeLink, onDatagramBatch in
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
                onDatagramBatch: onDatagramBatch
            )
        }
    }

    /// Cleanly tears down all active Fake-TCP transports and `pf` anchor leases
    /// (called on `DaemonController.disconnect()` and `SIGINT`/`SIGTERM`).
    static func cleanupAllActive() {
        let (transports, orphanLeases) = registryLock.withLock { reg -> ([FakeTCPTransport], [PFLease]) in
            let ts = Array(reg.transports.values)
            let leases = Array(reg.pfLeases.values)
            reg.transports.removeAll()
            reg.pfLeases.removeAll()
            return (ts, leases)
        }
        for t in transports {
            t.close()
        }
        for lease in orphanLeases {
            releasePFLease(lease)
        }
    }

    // MARK: - Instance Properties

    let shaperOverhead: Int

    private let rawFD: Int32
    private let bpfFD: Int32
    private let wakeReadFD: Int32
    private let wakeWriteFD: Int32
    private let bpfBufLen: Int
    private let dlt: UInt32
    private let remoteSockAddr: sockaddr_in
    private let endpoint: FakeTCPEndpoint
    private let shaper: (any WireShaper)?
    private let ioQueue: DispatchQueue
    private let pfLease: PFLease?

    private struct DeliveryState {
        var closed: Bool = false
        var handshakeMode: Bool = true
        var handshakeInbox: [Data] = []
        var onDatagramBatch: (@Sendable ([Data]) -> Void)?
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
        remoteSockAddr: sockaddr_in,
        endpoint: FakeTCPEndpoint,
        shaper: (any WireShaper)?,
        ioQueue: DispatchQueue,
        pfLease: PFLease?,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.rawFD = rawFD
        self.bpfFD = bpfFD
        self.wakeReadFD = wakeReadFD
        self.wakeWriteFD = wakeWriteFD
        self.bpfBufLen = bpfBufLen
        self.dlt = dlt
        self.remoteSockAddr = remoteSockAddr
        self.endpoint = endpoint
        self.shaper = shaper
        self.shaperOverhead = shaper?.overhead ?? 0
        self.ioQueue = ioQueue
        self.pfLease = pfLease
        self.deliveryLock.withLock { $0.onDatagramBatch = onDatagramBatch }

        Self.registryLock.withLock { reg in
            reg.transports[ObjectIdentifier(self)] = self
        }
    }

    // MARK: - FakeTCPWireBackend

    @discardableResult
    func send(_ sealed: Data) -> Bool {
        if deliveryLock.withLock({ $0.closed }) { return false }
        let wire = shaper?.wrap(sealed) ?? sealed
        guard wire.count <= FakeTCPConstants.maxPayload else { return false }
        guard let pkt = endpoint.seal(wire) else { return false }
        return sendRawIPv4(pkt)
    }

    @discardableResult
    func sendBatch(_ sealedBatch: [Data]) -> Bool {
        if deliveryLock.withLock({ $0.closed }) { return false }
        var ok = true
        for sealed in sealedBatch {
            if !send(sealed) { ok = false }
        }
        return ok
    }

    func close() {
        let shouldClose = deliveryLock.withLock { st -> Bool in
            if st.closed { return false }
            st.closed = true
            st.onDatagramBatch = nil
            st.handshakeInbox.removeAll()
            return true
        }
        guard shouldClose else { return }

        let leaseToRelease: PFLease? = Self.registryLock.withLock { reg in
            reg.transports.removeValue(forKey: ObjectIdentifier(self))
            if let lease = self.pfLease {
                return reg.pfLeases.removeValue(forKey: lease.id)
            }
            return nil
        }

        if let rst = endpoint.reset() {
            _ = sendRawIPv4(rst)
        }
        var byte: UInt8 = 1
        _ = Darwin.write(wakeWriteFD, &byte, 1)
        handshakeSem.signal()

        Darwin.close(rawFD)
        Darwin.close(wakeWriteFD)

        if let lease = leaseToRelease {
            Self.releasePFLease(lease)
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
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) throws -> (link: TsubasaLink, wire: FakeTCPTransport, rttMs: Int) {
        guard geteuid() == 0 else {
            throw FakeTCPError.unsupported("Fake-TCP requires root privileges on macOS")
        }

        let remoteIP = try resolveIPv4(host: serverEndpoint.host)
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

        let pfLease = try installPFRSTDrop(localPort: localPort, remoteIP: remoteIP, remotePort: remotePort, logger: logger)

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
                let popped = registryLock.withLock { $0.pfLeases.removeValue(forKey: pfLease.id) }
                if let popped {
                    releasePFLease(popped)
                }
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
            remoteSockAddr: sin,
            endpoint: ep,
            shaper: shaper,
            ioQueue: ioQueue,
            pfLease: pfLease,
            onDatagramBatch: onDatagramBatch
        )
        succeeded = true

        // Launch BPF read loop on a dedicated detached thread (poll on [bpfFD, wakeReadFD]).
        transport.startBPFReader()

        do {
            let deadline = ContinuousClock.now + .milliseconds(Int64(max(1.0, timeoutSeconds) * 1000.0))

            // 3. Complete 3-way Fake-TCP handshake (SYN every 300ms until SYN+ACK -> ACK).
            while ContinuousClock.now < deadline && !isCancelled() {
                if let syn = ep.open() {
                    _ = transport.sendRawIPv4(syn)
                }
                let stepEnd = min(deadline, ContinuousClock.now + .milliseconds(300))
                while ContinuousClock.now < stepEnd && !isCancelled() {
                    if ep.isEstablished { break }
                    Thread.sleep(forTimeInterval: 0.005)
                }
                if ep.isEstablished { break }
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
            if link.isPQPending {
                try transport.performPQUpgrade(
                    link: link,
                    shaper: shaper,
                    rttMs: rttMs,
                    isCancelled: isCancelled
                )
            }

            // 5. Switch BPF reader from handshake queue to steady-state datagram delivery.
            transport.activateSteadyStateDelivery()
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
            if deliveryLock.withLock({ $0.closed }) { return nil }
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
        while ContinuousClock.now < deadline && !isCancelled() {
            let stepLimit = min(deadline, nextResend)
            if let seg = waitHandshakeSegment(until: stepLimit) {
                if let sess = try client.receive(seg) {
                    let rttMs = max(1, Int(Self.secondsBetween(t0, .now) * 1000.0))
                    _ = sendPlainSegment(client.finished())
                    return (sess, rttMs)
                }
            } else if ContinuousClock.now >= nextResend && ContinuousClock.now < deadline {
                for s in client.helloSegments { _ = sendPlainSegment(s) }
                waitMs = min(waitMs * 2, 2400)
                nextResend = ContinuousClock.now + .milliseconds(waitMs)
            }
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
        var caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        if pqEnabled {
            caps |= TsubasaCrypto.capPQ
        }
        let initiator = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initiator.makeHello()
        let wireHello = shaper?.wrap(hello) ?? hello
        let t0: ContinuousClock.Instant = .now
        _ = sendPlainSegment(wireHello)

        var nextResend = t0 + .milliseconds(400)
        while ContinuousClock.now < deadline && !isCancelled() {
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
            } else if ContinuousClock.now >= nextResend && ContinuousClock.now < deadline {
                _ = sendPlainSegment(wireHello)
                nextResend = ContinuousClock.now + .milliseconds(400)
            }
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

        while link.isPQPending && ContinuousClock.now < deadline && !isCancelled() {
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
            } else if ContinuousClock.now >= nextTick && link.isPQPending {
                let more = link.pqTick()
                for f in more {
                    _ = sendPlainSegment(shaper?.wrap(f) ?? f)
                }
                waitSec = min(waitSec * 1.5, 2.0)
                nextTick = ContinuousClock.now + .milliseconds(Int64(waitSec * 1000.0))
            }
        }
        if let err = link.pqError() {
            throw err
        }
        if link.isPQPending {
            throw FakeTCPError.unsupported("Fake-TCP PQ upgrade timed out")
        }
    }

    private func activateSteadyStateDelivery() {
        let (pending, cb) = deliveryLock.withLock { st -> ([Data], (@Sendable ([Data]) -> Void)?) in
            st.handshakeMode = false
            let leftovers = st.handshakeInbox
            st.handshakeInbox.removeAll()
            return (leftovers, st.onDatagramBatch)
        }
        guard !pending.isEmpty, let cb else { return }
        var unwrapped: [Data] = []
        unwrapped.reserveCapacity(pending.count)
        for seg in pending {
            if let shp = shaper {
                if let inner = try? shp.unwrap(seg) { unwrapped.append(inner) }
            } else {
                unwrapped.append(seg)
            }
        }
        if !unwrapped.isEmpty {
            let batch = unwrapped
            ioQueue.async { cb(batch) }
        }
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
                if n < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                break
            }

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
                                for d in delivered {
                                    if let shp = shaper {
                                        if let inner = try? shp.unwrap(d) {
                                            steadyBatch.append(inner)
                                        }
                                    } else {
                                        steadyBatch.append(d)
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
                if !steadyBatch.isEmpty {
                    let cb = deliveryLock.withLock { $0.closed ? nil : $0.onDatagramBatch }
                    if let cb {
                        let batch = steadyBatch
                        ioQueue.async { cb(batch) }
                    }
                }
            }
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
    ) throws -> PFLease {
        let remoteStr = formatIPv4(remoteIP)
        // Determine whether `anchor "com.apple/*"` is active in current PF filter rules;
        // if so, nest under `com.apple/yamabiko.faketcp` with zero main-ruleset modification.
        let sr = runPF(["-sr"], stdin: nil)
        let anchor: String
        if sr.out.contains("anchor \"com.apple/*\"") {
            anchor = "com.apple/yamabiko.faketcp"
        } else {
            anchor = "com.yamabiko.faketcp"
            if !sr.out.contains("anchor \"com.yamabiko.faketcp\"") {
                // Append anchor reference using `-R` (filter rules only, preserving all existing rules verbatim; NEVER flushes main ruleset!).
                var updatedFilterRules = sr.out.trimmingCharacters(in: .whitespacesAndNewlines)
                if !updatedFilterRules.isEmpty { updatedFilterRules += "\n" }
                updatedFilterRules += "anchor \"com.yamabiko.faketcp\"\n"
                let attach = runPF(["-R", "-f", "-"], stdin: updatedFilterRules)
                if attach.code != 0 {
                    logger.log("pfctl -R anchor attach warning: \(attach.err.trimmingCharacters(in: .whitespacesAndNewlines))")
                }
            }
        }

        let rule = "block drop out quick proto tcp from any port \(localPort) to \(remoteStr) port \(remotePort) flags R/R\n"
        let load = runPF(["-a", anchor, "-f", "-"], stdin: rule)
        guard load.code == 0 else {
            throw FakeTCPError.unsupported("pfctl -a \(anchor) failed: \(load.err.trimmingCharacters(in: .whitespacesAndNewlines))")
        }

        // Acquire Apple ref-counted PF enable token (`pfctl -E`), paired with `pfctl -X <token>` on teardown.
        let enable = runPF(["-E"], stdin: nil)
        let token = parsePFToken(enable.err) ?? parsePFToken(enable.out)
        let lease = PFLease(id: UUID(), anchor: anchor, token: token)
        registryLock.withLock { $0.pfLeases[lease.id] = lease }
        logger.log("Fake-TCP pf RST-drop armed on anchor=\(anchor) localPort=\(localPort) -> \(remoteStr):\(remotePort)")
        return lease
    }

    private static func releasePFLease(_ lease: PFLease) {
        // Flush ONLY our anchor's rules — NEVER flush the main PF ruleset!
        _ = runPF(["-a", lease.anchor, "-F", "rules"], stdin: nil)
        if let token = lease.token, !token.isEmpty {
            _ = runPF(["-X", token], stdin: nil)
        }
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

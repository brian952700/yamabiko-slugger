import Darwin
import Foundation
import os

/// Resolved socket address supporting both IPv4 and IPv6 (including iOS NAT64 synthesis).
struct ResolvedAddress: Sendable {
    var storage: sockaddr_storage
    var length: socklen_t
    var family: Int32

    static func resolve(host: String, port: UInt16) throws -> ResolvedAddress {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP

        var res: UnsafeMutablePointer<addrinfo>?
        let portStr = String(port)
        let rc = getaddrinfo(host, portStr, &hints, &res)
        guard rc == 0, let first = res else {
            let errMsg = String(cString: gai_strerror(rc))
            throw TsubasaEngineError.dnsFailed("\(host):\(port) (\(errMsg))")
        }
        defer { freeaddrinfo(res) }

        // Prefer IPv4 if available; fall back to IPv6 (NAT64 on IPv6-only cellular).
        var chosen = first
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let c = cur {
            if c.pointee.ai_family == AF_INET {
                chosen = c
                break
            }
            cur = c.pointee.ai_next
        }

        var storage = sockaddr_storage()
        let len = Int(chosen.pointee.ai_addrlen)
        guard len <= MemoryLayout<sockaddr_storage>.size else {
            throw TsubasaEngineError.dnsFailed("address length overflow")
        }
        memcpy(&storage, chosen.pointee.ai_addr, len)
        return ResolvedAddress(storage: storage, length: socklen_t(len), family: chosen.pointee.ai_family)
    }

    func withPort(_ newPort: UInt16) -> ResolvedAddress {
        var copy = self
        withUnsafeMutablePointer(to: &copy.storage) { ptr in
            if copy.family == AF_INET {
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    sin.pointee.sin_port = newPort.bigEndian
                }
            } else if copy.family == AF_INET6 {
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    sin6.pointee.sin6_port = newPort.bigEndian
                }
            }
        }
        return copy
    }
}

/// Single connected non-blocking POSIX UDP socket with stepped Darwin buffer tuning
/// and GCD `DispatchSourceRead` event-driven draining.
final class UDPSocketSlot: @unchecked Sendable {
    let fd: Int32
    let port: UInt16
    private let source: DispatchSourceRead
    private let stateLock = OSAllocatedUnfairLock(initialState: false) // closed/retired flag

    /// Opens a non-blocking connected UDP socket (without attaching a DispatchSource yet,
    /// suitable for synchronous 1-RTT handshake via `poll()`).
    static func dialRaw(to addr: ResolvedAddress) throws -> Int32 {
        let fd = Darwin.socket(addr.family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw TsubasaEngineError.socketFailed("socket(): errno=\(errno)")
        }
        var nosigpipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))

        // Platform-tuned UDP socket buffer sizing (kernel mbuf budget, NOT userspace Jetsam RSS):
        // Single steady StreamConn path carries 100% of TCP speedtest traffic, so give iOS up to
        // 2 MiB to absorb 120-200 Mbps BBR Startup/ProbeBW bursts without kernel socket drops.
        #if os(iOS)
        let bufLadder = [2 << 20, 1 << 20, 512 << 10]
        #else
        let bufLadder = [4 << 20, 2 << 20, 1 << 20, 512 << 10]
        #endif
        for sz in bufLadder {
            var val = Int32(sz)
            if setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                break
            }
        }
        for sz in bufLadder {
            var val = Int32(sz)
            if setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, socklen_t(MemoryLayout<Int32>.size)) == 0 {
                break
            }
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }

        var storage = addr.storage
        let rc = withUnsafePointer(to: &storage) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, addr.length)
            }
        }
        guard rc == 0 else {
            let e = errno
            Darwin.close(fd)
            throw TsubasaEngineError.socketFailed("connect(): errno=\(e)")
        }
        return fd
    }

    init(
        fd: Int32,
        port: UInt16,
        queue: DispatchQueue,
        obfuscator: Obfuscator?,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.fd = fd
        self.port = port
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        self.source = src

        // Pre-allocated receive buffer owned by this DispatchSource's serial queue:
        // zero heap allocations per kernel wakeup when draining bursts!
        final class RecvBufBox: @unchecked Sendable {
            var bytes = [UInt8](repeating: 0, count: 4096)
        }
        let recvBox = RecvBufBox()
        src.setEventHandler { [weak self] in
            guard let self else { return }
            autoreleasepool {
                var batch: [Data] = []
                batch.reserveCapacity(64)
                // Drain immediately-queued datagrams in one wakeup (up to 128 per batch)
                // and forward them as a single batch so downstream StreamConn + LocalTCPBridge
                // + NEPacketTunnelFlow writes execute 1 batched transition instead of 128.
                for _ in 0..<128 {
                    let n = recvBox.bytes.withUnsafeMutableBytes { raw in
                        Darwin.recv(self.fd, raw.baseAddress, raw.count, 0)
                    }
                    if n <= 0 {
                        break
                    }
                    let rawPkt = Data(bytes: recvBox.bytes, count: n)
                    if let obf = obfuscator {
                        if let inner = try? obf.unwrap(rawPkt) {
                            batch.append(inner)
                        }
                    } else {
                        batch.append(rawPkt)
                    }
                }
                if !batch.isEmpty {
                    onDatagramBatch(batch)
                }
            }
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        src.resume()
    }

    @discardableResult
    func send(_ sealed: Data, obfuscator: Obfuscator?) -> Bool {
        let isClosed = stateLock.withLock { $0 }
        if isClosed { return false }
        let wire = obfuscator?.wrap(sealed) ?? sealed
        let sent = wire.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        if sent < 0 {
            let e = errno
            // On iOS 5G/cellular, transient ENOBUFS/EAGAIN simply means the egress ring
            // is momentarily full — drop this datagram cleanly without tearing down the tunnel.
            if e == ENOBUFS || e == EAGAIN || e == EWOULDBLOCK {
                return true
            }
            return false
        }
        return true
    }

    func close() {
        let alreadyClosed = stateLock.withLock { closed -> Bool in
            if closed { return true }
            closed = true
            return false
        }
        if !alreadyClosed {
            source.cancel()
        }
    }
}

/// Multi-path UDP wire with zero-drop make-before-break background port hopping,
/// matching `tsubasa/relay/multiwire.go`.
final class UDPMultiPath: @unchecked Sendable {
    private let baseAddr: ResolvedAddress
    private let basePort: UInt16
    private let hopRange: (lo: UInt16, hi: UInt16)?
    private let hopIntervalSeconds: Double
    private let obfuscator: Obfuscator?
    private let ioQueue: DispatchQueue
    private let onDatagramBatch: @Sendable ([Data]) -> Void
    private let logger: RingLogger

    private struct State {
        var slots: [UDPSocketSlot]
        var draining: [UDPSocketSlot] = []
        var closed: Bool = false
        var idle: Bool = false
        var sleeping: Bool = false
        var lastHopAt: ContinuousClock.Instant = .now
        var hopTimer: DispatchSourceTimer?
        var nextHopPath: Int = 0
    }
    private let stateLock: OSAllocatedUnfairLock<State>

    /// Performs the 1-RTT UDP handshake with exponential retransmission (250ms, 500ms, 1s, 2s)
    /// and returns the established `TsubasaSession` + connected `UDPMultiPath` ready for data.
    static func dialAndHandshake(
        endpoint: ServerEndpoint,
        psk: Data,
        paths: Int,
        obfuscator: Obfuscator?,
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopIntervalSeconds: Double,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) throws -> (session: TsubasaSession, wire: UDPMultiPath, rttMs: Int) {
        let baseAddr = try ResolvedAddress.resolve(host: endpoint.host, port: endpoint.port)
        let firstPort = hopRange.map { randomPort(lo: $0.lo, hi: $0.hi) } ?? endpoint.port
        let firstFD = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(firstPort))

        do {
            let (session, rttMs) = try performHandshake(
                fd: firstFD,
                psk: psk,
                obfuscator: obfuscator,
                timeoutSeconds: timeoutSeconds,
                isCancelled: isCancelled
            )

            let firstSlot = UDPSocketSlot(
                fd: firstFD,
                port: firstPort,
                queue: ioQueue,
                obfuscator: obfuscator,
                onDatagramBatch: onDatagramBatch
            )
            var slots: [UDPSocketSlot] = [firstSlot]

            let nPaths = max(1, min(paths, TsubasaCrypto.maxPaths))
            if nPaths > 1 {
                for _ in 1..<nPaths {
                    let p = hopRange.map { randomPort(lo: $0.lo, hi: $0.hi) } ?? endpoint.port
                    do {
                        let fd = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(p))
                        slots.append(UDPSocketSlot(
                            fd: fd,
                            port: p,
                            queue: ioQueue,
                            obfuscator: obfuscator,
                            onDatagramBatch: onDatagramBatch
                        ))
                    } catch {
                        // Best-effort extra paths; continue with what opened
                        break
                    }
                }
            }

            let wire = UDPMultiPath(
                baseAddr: baseAddr,
                basePort: endpoint.port,
                slots: slots,
                hopRange: hopRange,
                hopIntervalSeconds: hopIntervalSeconds,
                obfuscator: obfuscator,
                ioQueue: ioQueue,
                logger: logger,
                onDatagramBatch: onDatagramBatch
            )
            return (session, wire, rttMs)
        } catch {
            Darwin.close(firstFD)
            throw error
        }
    }

    private static func performHandshake(
        fd: Int32,
        psk: Data,
        obfuscator: Obfuscator?,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) throws -> (TsubasaSession, Int) {
        let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
        var retryWaitMs = 250
        var attempts: [(initiator: TsubasaInitiator, sentAt: ContinuousClock.Instant)] = []
        var recvBuf = [UInt8](repeating: 0, count: 2048)

        while ContinuousClock.now < deadline {
            if isCancelled() { throw TsubasaEngineError.cancelled }

            let initiator = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream)
            let hello = try initiator.makeHello()
            let wireHello = obfuscator?.wrap(hello) ?? hello
            let sendRes = wireHello.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress, raw.count, 0)
            }
            if sendRes < 0 {
                let e = errno
                if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS {
                    throw TsubasaEngineError.handshakeFailed("UDP send failed (errno=\(e))")
                }
            }
            let sentAt: ContinuousClock.Instant = .now
            attempts.append((initiator, sentAt))

            let nextRetry = min(deadline, sentAt + .milliseconds(retryWaitMs))
            retryWaitMs = min(retryWaitMs * 2, 2000)

            while ContinuousClock.now < nextRetry {
                if isCancelled() { throw TsubasaEngineError.cancelled }
                let remMs = max(1, min(50, Int(durationSeconds(nextRetry - .now) * 1000)))
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let ready = Darwin.poll(&pfd, 1, Int32(remMs))
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw TsubasaEngineError.handshakeFailed("poll errno=\(errno)")
                }
                if ready == 0 { continue }

                let n = recvBuf.withUnsafeMutableBytes { raw in
                    Darwin.recv(fd, raw.baseAddress, raw.count, 0)
                }
                if n <= 0 { continue }

                let rawResp = Data(bytes: recvBuf, count: n)
                let resp: Data
                if let obf = obfuscator {
                    guard let unwrapped = try? obf.unwrap(rawResp) else { continue }
                    resp = unwrapped
                } else {
                    resp = rawResp
                }

                for attempt in attempts.reversed() {
                    do {
                        let sess = try attempt.initiator.finish(response: resp)
                        let rttMs = max(1, Int((durationSeconds(.now - attempt.sentAt) * 1000.0).rounded()))
                        return (sess, rttMs)
                    } catch TsubasaCryptoError.authFailed, TsubasaCryptoError.shortPacket {
                        continue
                    } catch {
                        throw TsubasaEngineError.handshakeFailed(error.localizedDescription)
                    }
                }
            }
        }
        throw TsubasaEngineError.handshakeTimeout
    }

    private init(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        slots: [UDPSocketSlot],
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopIntervalSeconds: Double,
        obfuscator: Obfuscator?,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.baseAddr = baseAddr
        self.basePort = basePort
        self.hopRange = hopRange
        self.hopIntervalSeconds = hopIntervalSeconds
        self.obfuscator = obfuscator
        self.ioQueue = ioQueue
        self.logger = logger
        self.onDatagramBatch = onDatagramBatch
        self.stateLock = OSAllocatedUnfairLock(initialState: State(slots: slots))

        if hopRange != nil && hopIntervalSeconds > 0 {
            scheduleNextHop()
        }
    }

    var pathCount: Int {
        stateLock.withLock { $0.slots.count }
    }

    /// Writes a sealed data packet to the path indicated in its header (`p[4] & 0x7f`).
    @discardableResult
    func send(_ sealed: Data) -> Bool {
        let slot: UDPSocketSlot? = stateLock.withLock { st in
            guard !st.closed, !st.slots.isEmpty else { return nil }
            var path = 0
            if sealed.count >= 12 {
                let base = sealed.startIndex
                if (sealed[base] | sealed[base + 1] | sealed[base + 2] | sealed[base + 3]) != 0 {
                    let p = Int(sealed[base + 4] & 0x7F)
                    if p < st.slots.count {
                        path = p
                    }
                }
            }
            return st.slots[path]
        }
        guard let slot else { return false }
        return slot.send(sealed, obfuscator: obfuscator)
    }

    func close() {
        let (slots, draining, timer) = stateLock.withLock { st -> ([UDPSocketSlot], [UDPSocketSlot], DispatchSourceTimer?) in
            st.closed = true
            let s = st.slots
            let d = st.draining
            let t = st.hopTimer
            st.slots.removeAll()
            st.draining.removeAll()
            st.hopTimer = nil
            return (s, d, t)
        }
        timer?.cancel()
        for s in slots { s.close() }
        for d in draining { d.close() }
    }

    // MARK: - Zero-Drop Make-Before-Break Port Hopping

    func setIdle(_ idle: Bool) {
        let action: (cancel: DispatchSourceTimer?, needSchedule: Bool) = stateLock.withLock { st in
            guard !st.closed, st.idle != idle else { return (nil, false) }
            st.idle = idle
            if st.idle || st.sleeping {
                let t = st.hopTimer
                st.hopTimer = nil
                return (t, false)
            }
            return (nil, st.hopTimer == nil && hopRange != nil && hopIntervalSeconds > 0)
        }
        action.cancel?.cancel()
        if action.needSchedule {
            scheduleNextHop()
        }
    }

    func setSleeping(_ sleeping: Bool) {
        let action: (cancel: DispatchSourceTimer?, needSchedule: Bool) = stateLock.withLock { st in
            guard !st.closed, st.sleeping != sleeping else { return (nil, false) }
            st.sleeping = sleeping
            if st.idle || st.sleeping {
                let t = st.hopTimer
                st.hopTimer = nil
                return (t, false)
            }
            return (nil, st.hopTimer == nil && hopRange != nil && hopIntervalSeconds > 0)
        }
        action.cancel?.cancel()
        if action.needSchedule {
            scheduleNextHop()
        }
    }

    private func scheduleNextHop() {
        guard let range = hopRange else { return }
        let jitter = Double.random(in: 0.75...1.25)
        let targetInterval = max(5.0, hopIntervalSeconds * jitter)
        let elapsed = stateLock.withLock { durationSeconds(.now - $0.lastHopAt) }
        let waitSec = max(5.0, targetInterval - min(elapsed, targetInterval - 5.0))

        let timer = DispatchSource.makeTimerSource(queue: ioQueue)
        timer.schedule(deadline: .now() + waitSec, leeway: .seconds(2))
        timer.setEventHandler { [weak self] in
            self?.performHop(range: range)
        }
        let installed = stateLock.withLock { st -> Bool in
            guard !st.closed && !st.idle && !st.sleeping else { return false }
            st.hopTimer?.cancel()
            st.hopTimer = timer
            return true
        }
        if installed {
            timer.resume()
        } else {
            timer.cancel()
        }
    }

    private func performHop(range: (lo: UInt16, hi: UInt16)) {
        let shouldSkip = stateLock.withLock { $0.closed || $0.idle || $0.sleeping }
        guard !shouldSkip else { return }

        let newPort = Self.randomPort(lo: range.lo, hi: range.hi)
        if let fd = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(newPort)) {
            let newSlot = UDPSocketSlot(
                fd: fd,
                port: newPort,
                queue: ioQueue,
                obfuscator: obfuscator,
                onDatagramBatch: onDatagramBatch
            )
            let swapped: (old: UDPSocketSlot, idx: Int)? = stateLock.withLock { st in
                guard !st.closed, !st.slots.isEmpty else { return nil }
                let idx = st.nextHopPath % st.slots.count
                st.nextHopPath &+= 1
                st.lastHopAt = .now
                let old = st.slots[idx]
                st.slots[idx] = newSlot
                st.draining.append(old)
                return (old, idx)
            }
            if let swapped {
                logger.log("port-hop: path \(swapped.idx) -> :\(newPort)")
                // Drain in-flight replies on old socket for 2s before closing.
                ioQueue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                    swapped.old.close()
                    self?.stateLock.withLock { st in
                        st.draining.removeAll { $0 === swapped.old }
                    }
                }
            } else {
                newSlot.close()
                return
            }
        }
        scheduleNextHop()
    }

    static func randomPort(lo: UInt16, hi: UInt16) -> UInt16 {
        guard hi > lo else { return lo }
        return UInt16.random(in: lo...hi)
    }
}

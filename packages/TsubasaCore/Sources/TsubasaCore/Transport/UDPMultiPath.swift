// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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
    private let stateLock = OSAllocatedUnfairLock(initialState: false)

    static func dialRaw(to addr: ResolvedAddress) throws -> Int32 {
        let fd = Darwin.socket(addr.family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw TsubasaEngineError.socketFailed("socket(): errno=\(errno)")
        }
        var nosigpipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))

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
        shaper: (any WireShaper)?,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.fd = fd
        self.port = port
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        self.source = src

        final class RecvBufBox: @unchecked Sendable {
            var bytes = [UInt8](repeating: 0, count: 4096)
        }
        let recvBox = RecvBufBox()
        src.setEventHandler { [weak self] in
            guard let self else { return }
            autoreleasepool {
                var batch: [Data] = []
                batch.reserveCapacity(64)
                for _ in 0..<128 {
                    let n = recvBox.bytes.withUnsafeMutableBytes { raw in
                        Darwin.recv(self.fd, raw.baseAddress, raw.count, 0)
                    }
                    if n <= 0 {
                        break
                    }
                    let rawPkt = Data(bytes: recvBox.bytes, count: n)
                    if let shp = shaper {
                        if let inner = try? shp.unwrap(rawPkt) {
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
    func send(_ sealed: Data, shaper: (any WireShaper)?) -> Bool {
        let isClosed = stateLock.withLock { $0 }
        if isClosed { return false }
        let wire = shaper?.wrap(sealed) ?? sealed
        let sent = wire.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        if sent < 0 {
            let e = errno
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

/// Multi-path UDP wire with CapPQ two-step upgrade, `-look quic` 1-RTT Chrome 158 mimicry
/// (+ `PathJoin` on extra paths & port-hops), and zero-drop make-before-break background port hopping.
final class UDPMultiPath: @unchecked Sendable {
    private let baseAddr: ResolvedAddress
    private let basePort: UInt16
    private let psk: Data
    private let sessionID: UInt32
    private let look: String
    private let lookName: String
    private let hopRange: (lo: UInt16, hi: UInt16)?
    private let hopIntervalSeconds: Double
    private let shaper: (any WireShaper)?
    private let ioQueue: DispatchQueue
    private let hopQueue = DispatchQueue(label: "com.theslugger.yamabiko.udp.hop", qos: .utility)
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

    /// Performs the path-0 handshake (either `-look quic` Chrome 158 1-RTT hybrid ML-KEM-768
    /// OR standard 1-RTT X25519+PSK followed by synchronous two-step `CapPQ` upgrade),
    /// then opens paths `1..N` (with parallel `PathJoin` handshakes under `-look quic`).
    static func dialAndHandshake(
        endpoint: ServerEndpoint,
        psk: Data,
        paths: Int,
        shaper: (any WireShaper)?,
        look: String = "",
        lookName: String = "",
        pqEnabled: Bool = true,
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopIntervalSeconds: Double,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        makeLink: (TsubasaSession, Int) throws -> TsubasaLink,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) throws -> (link: TsubasaLink, wire: UDPMultiPath, rttMs: Int) {
        let baseAddr = try ResolvedAddress.resolve(host: endpoint.host, port: endpoint.port)
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? endpoint.host
            : lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        let session: TsubasaSession
        let firstFD: Int32
        let firstPort: UInt16
        let rttMs: Int

        if lookLower == "quic" {
            (session, firstFD, firstPort, rttMs) = try performMimicHandshake(
                baseAddr: baseAddr,
                basePort: endpoint.port,
                psk: psk,
                serverName: effectiveLookName,
                hopRange: hopRange,
                timeoutSeconds: timeoutSeconds,
                isCancelled: isCancelled
            )
        } else {
            (session, firstFD, firstPort, rttMs) = try performHandshake(
                baseAddr: baseAddr,
                basePort: endpoint.port,
                psk: psk,
                pqEnabled: pqEnabled,
                shaper: shaper,
                hopRange: hopRange,
                timeoutSeconds: timeoutSeconds,
                isCancelled: isCancelled
            )
        }

        let link: TsubasaLink
        do {
            link = try makeLink(session, rttMs)
            // Two-step CapPQ upgrade on path-0 BEFORE attaching DispatchSourceRead or opening paths 1..N.
            if link.isPQPending {
                try performPQUpgrade(
                    fd: firstFD,
                    shaper: shaper,
                    link: link,
                    rttMs: rttMs,
                    isCancelled: isCancelled
                )
            }
        } catch {
            Darwin.close(firstFD)
            throw error
        }

        let firstSlot = UDPSocketSlot(
            fd: firstFD,
            port: firstPort,
            queue: ioQueue,
            shaper: shaper,
            onDatagramBatch: onDatagramBatch
        )
        var slots: [UDPSocketSlot] = [firstSlot]

        let nPaths = max(1, min(paths, TsubasaCrypto.maxPaths))
        if nPaths > 1 {
            var extraFDs: [(fd: Int32, port: UInt16, pathIdx: UInt8)] = []
            for pIdx in 1..<nPaths {
                let p = hopRange.map { randomPort(lo: $0.lo, hi: $0.hi) } ?? endpoint.port
                do {
                    let fd = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(p))
                    extraFDs.append((fd, p, UInt8(pIdx)))
                } catch {
                    break
                }
            }

            // Under `-look quic`, open every further path with a bounded parallel PathJoin handshake
            // so the path's 5-tuple begins with a Chrome QUIC Initial before sending short-header data.
            if lookLower == "quic" && !extraFDs.isEmpty {
                let pathTimeout = min(max(2.0 * (Double(rttMs) / 1000.0) + 0.300, 0.400), 1.500)
                performParallelPathJoin(
                    sockets: extraFDs,
                    psk: psk,
                    sid: session.id,
                    serverName: effectiveLookName,
                    timeoutSeconds: pathTimeout,
                    isCancelled: isCancelled
                )
            }

            for entry in extraFDs {
                slots.append(UDPSocketSlot(
                    fd: entry.fd,
                    port: entry.port,
                    queue: ioQueue,
                    shaper: shaper,
                    onDatagramBatch: onDatagramBatch
                ))
            }
        }

        let wire = UDPMultiPath(
            baseAddr: baseAddr,
            basePort: endpoint.port,
            psk: psk,
            sessionID: session.id,
            look: lookLower,
            lookName: effectiveLookName,
            slots: slots,
            hopRange: hopRange,
            hopIntervalSeconds: hopIntervalSeconds,
            shaper: shaper,
            ioQueue: ioQueue,
            logger: logger,
            onDatagramBatch: onDatagramBatch
        )
        return (link, wire, rttMs)
    }

    /// Synchronous path-0 two-step post-quantum KEM upgrade (`third_party/tsubasa/relay/pq.go`).
    static func performPQUpgrade(
        fd: Int32,
        shaper: (any WireShaper)?,
        link: TsubasaLink,
        rttMs: Int,
        isCancelled: @Sendable () -> Bool
    ) throws {
        let first = try link.pqInitiate()
        guard link.isPQPending else { return }

        func sendAll(_ pkts: [Data]) throws {
            for w in pkts {
                let wire = shaper?.wrap(w) ?? w
                let rc = wire.withUnsafeBytes { raw in
                    Darwin.send(fd, raw.baseAddress, raw.count, 0)
                }
                if rc < 0 {
                    let e = errno
                    if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS {
                        throw TsubasaEngineError.handshakeFailed("PQ UDP send failed (errno=\(e))")
                    }
                }
            }
        }

        try sendAll(first)
        let waitSec = TsubasaLink.pqWaitSeconds(rttSeconds: Double(rttMs) / 1000.0)
        let waitDur = Duration.milliseconds(max(60, Int((waitSec * 1000.0).rounded())))
        let end = ContinuousClock.now + .milliseconds(Int(TsubasaLink.pqTimeoutSeconds * 1000.0))
        var next = ContinuousClock.now + waitDur
        var recvBuf = [UInt8](repeating: 0, count: 4096)

        while link.isPQPending {
            if isCancelled() { throw TsubasaEngineError.cancelled }
            if let err = link.pqError() {
                throw TsubasaEngineError.handshakeFailed("post-quantum exchange: \(err.localizedDescription)")
            }
            let now: ContinuousClock.Instant = .now
            if now >= end {
                throw TsubasaEngineError.handshakeFailed("post-quantum exchange: no answer in time")
            }
            if now >= next {
                try sendAll(link.pqTick())
                next = now + waitDur
            }
            let until = min(next, end)
            let remMs = max(1, min(50, Int((durationSeconds(until - .now) * 1000.0).rounded())))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, Int32(remMs))
            if ready < 0 {
                if errno == EINTR { continue }
                throw TsubasaEngineError.handshakeFailed("PQ poll errno=\(errno)")
            }
            if ready == 0 { continue }

            let n = recvBuf.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n <= 0 { continue }
            let rawResp = Data(bytes: recvBuf, count: n)
            let inner: Data
            if let shp = shaper {
                guard let unwrapped = try? shp.unwrap(rawResp) else { continue }
                inner = unwrapped
            } else {
                inner = rawResp
            }
            if let evs = try? link.decode(inner) {
                for ev in evs {
                    if case .reply(let replies) = ev {
                        try sendAll(replies)
                    }
                }
            }
        }
    }

    /// Lightweight one-shot UDP connectivity + post-handshake survival probe for TCP/TLS -> UDP auto-recovery.
    static func probeUDPConnectivity(
        endpoint: ServerEndpoint,
        psk: Data,
        shaper: (any WireShaper)?,
        look: String = "",
        lookName: String = "",
        hopRange: (lo: UInt16, hi: UInt16)?,
        timeoutSeconds: Double = 3.5,
        isCancelled: @Sendable () -> Bool
    ) -> Bool {
        if isCancelled() { return false }
        let overallDeadline = ContinuousClock.now + .milliseconds(max(500, Int(timeoutSeconds * 1000)))
        guard let baseAddr = try? ResolvedAddress.resolve(host: endpoint.host, port: endpoint.port) else {
            return false
        }
        let hsTimeout = min(2.0, max(0.8, timeoutSeconds * 0.55))
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? endpoint.host
            : lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        let session: TsubasaSession
        let fd: Int32
        if lookLower == "quic" {
            guard let res = try? performMimicHandshake(
                baseAddr: baseAddr,
                basePort: endpoint.port,
                psk: psk,
                serverName: effectiveLookName,
                hopRange: hopRange,
                timeoutSeconds: hsTimeout,
                isCancelled: isCancelled
            ) else { return false }
            session = res.session
            fd = res.fd
        } else {
            guard let res = try? performHandshake(
                baseAddr: baseAddr,
                basePort: endpoint.port,
                psk: psk,
                pqEnabled: false,
                shaper: shaper,
                hopRange: hopRange,
                timeoutSeconds: hsTimeout,
                isCancelled: isCancelled
            ) else { return false }
            session = res.session
            fd = res.fd
        }
        defer { Darwin.close(fd) }

        func sendSealed(_ plain: Data) -> Bool {
            let sealed = session.seal(path: 0, plaintext: plain)
            let wire = shaper?.wrap(sealed) ?? sealed
            let rc = wire.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress, raw.count, 0)
            }
            if rc < 0 {
                let e = errno
                return e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS
            }
            return true
        }

        let kaPlain = FrameCodec.buildKeepalive(padTo: 1)
        for _ in 0..<4 {
            if isCancelled() || ContinuousClock.now >= overallDeadline { return false }
            if !sendSealed(kaPlain) { return false }
            Thread.sleep(forTimeInterval: 0.025)
        }

        guard let probeReqPlain = try? FrameCodec.buildProbeReq(gen: 0, specs: [ProbeSpec(size: 64, count: 2)]) else {
            return false
        }

        let retryOffsetsMs = [0, 500, 1000]
        let probeStart: ContinuousClock.Instant = .now
        var nextSendIdx = 0
        var recvBuf = [UInt8](repeating: 0, count: 2048)

        while ContinuousClock.now < overallDeadline {
            if isCancelled() { return false }
            let now: ContinuousClock.Instant = .now
            while nextSendIdx < retryOffsetsMs.count {
                let dueAt = probeStart + .milliseconds(retryOffsetsMs[nextSendIdx])
                if now >= dueAt {
                    if !sendSealed(probeReqPlain) { return false }
                    nextSendIdx += 1
                } else {
                    break
                }
            }

            var waitUntil = overallDeadline
            if nextSendIdx < retryOffsetsMs.count {
                waitUntil = min(waitUntil, probeStart + .milliseconds(retryOffsetsMs[nextSendIdx]))
            }
            let remMs = max(1, min(50, Int(durationSeconds(waitUntil - .now) * 1000)))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, Int32(remMs))
            if ready < 0 {
                if errno == EINTR { continue }
                return false
            }
            if ready == 0 { continue }

            let n = recvBuf.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress, raw.count, 0)
            }
            if n <= 0 { continue }

            let rawResp = Data(bytes: recvBuf, count: n)
            let inner: Data
            if let shp = shaper {
                guard let unwrapped = try? shp.unwrap(rawResp) else { continue }
                inner = unwrapped
            } else {
                inner = rawResp
            }
            guard let (plain, _) = try? session.openPacket(inner),
                  let (body, _, _) = try? FrameCodec.splitFields(plain),
                  let parsed = try? FrameCodec.parse(body) else {
                continue
            }
            if parsed.type == .probe {
                return true
            }
        }
        return false
    }

    // MARK: - Chrome 158 QUIC 1-RTT Hybrid Mimic Handshake

    private static func performMimicHandshake(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        psk: Data,
        serverName: String,
        hopRange: (lo: UInt16, hi: UInt16)?,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) throws -> (session: TsubasaSession, fd: Int32, port: UInt16, rttMs: Int) {
        let firstPort = hopRange.map { randomPort(lo: $0.lo, hi: $0.hi) } ?? basePort
        let firstFD = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(firstPort))

        let (firstHS, firstFlight) = try MimicClientHandshake.start(
            psk: psk,
            serverName: serverName,
            caps: TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        )
        struct SockAttempt {
            let fd: Int32
            let port: UInt16
            let hs: MimicClientHandshake
            var lastSentAt: ContinuousClock.Instant
        }
        var sockets: [SockAttempt] = [SockAttempt(fd: firstFD, port: firstPort, hs: firstHS, lastSentAt: .now)]
        var handedOff = false
        defer {
            if !handedOff {
                for s in sockets { Darwin.close(s.fd) }
            }
        }

        func sendRaw(_ fd: Int32, _ datagrams: [Data]) throws {
            for d in datagrams {
                let rc = d.withUnsafeBytes { raw in
                    Darwin.send(fd, raw.baseAddress, raw.count, 0)
                }
                if rc < 0 {
                    let e = errno
                    if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS {
                        throw TsubasaEngineError.handshakeFailed("mimic UDP send failed (errno=\(e))")
                    }
                }
            }
        }

        let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
        let retryScheduleMs = [300, 600, 1200, 2400]
        var attemptIdx = 0
        var activeSockIdx = 0
        var recvBuf = [UInt8](repeating: 0, count: 4096)

        while ContinuousClock.now < deadline {
            if isCancelled() { throw TsubasaEngineError.cancelled }

            let flightToSend: [Data]
            if attemptIdx == 0 {
                flightToSend = firstFlight
            } else if attemptIdx == 3, let range = hopRange, range.hi > range.lo {
                let curPort = sockets[activeSockIdx].port
                var freshPort = randomPort(lo: range.lo, hi: range.hi)
                if freshPort == curPort {
                    freshPort = (curPort < range.hi) ? (curPort + 1) : range.lo
                }
                if let freshFD = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(freshPort)),
                   let (freshHS, freshFlight) = try? MimicClientHandshake.start(
                       psk: psk,
                       serverName: serverName,
                       caps: TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
                   ) {
                    sockets.append(SockAttempt(fd: freshFD, port: freshPort, hs: freshHS, lastSentAt: .now))
                    activeSockIdx = sockets.count - 1
                    flightToSend = freshFlight
                } else {
                    flightToSend = try sockets[activeSockIdx].hs.resend()
                }
            } else {
                flightToSend = try sockets[activeSockIdx].hs.resend()
            }

            try sendRaw(sockets[activeSockIdx].fd, flightToSend)
            let sentAt: ContinuousClock.Instant = .now
            sockets[activeSockIdx].lastSentAt = sentAt

            let waitMs = retryScheduleMs[min(attemptIdx, retryScheduleMs.count - 1)]
            attemptIdx += 1
            let nextRetry = min(deadline, sentAt + .milliseconds(waitMs))

            while ContinuousClock.now < nextRetry {
                if isCancelled() { throw TsubasaEngineError.cancelled }
                let remMs = max(1, min(50, Int(durationSeconds(nextRetry - .now) * 1000)))
                var pfds = sockets.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
                let ready = Darwin.poll(&pfds, nfds_t(pfds.count), Int32(remMs))
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw TsubasaEngineError.handshakeFailed("mimic poll errno=\(errno)")
                }
                if ready == 0 { continue }

                for idx in 0..<pfds.count {
                    let rev = pfds[idx].revents
                    if (rev & Int16(POLLIN | POLLERR | POLLHUP)) == 0 { continue }
                    let n = recvBuf.withUnsafeMutableBytes { raw in
                        Darwin.recv(sockets[idx].fd, raw.baseAddress, raw.count, 0)
                    }
                    if n <= 0 { continue }
                    let rawResp = Data(bytes: recvBuf, count: n)
                    do {
                        if let sess = try sockets[idx].hs.receive(rawResp) {
                            let rttMs = max(1, Int((durationSeconds(.now - sockets[idx].lastSentAt) * 1000.0).rounded()))
                            if let second = try? sockets[idx].hs.secondFlight(), !second.isEmpty {
                                try? sendRaw(sockets[idx].fd, second)
                            }
                            let winner = sockets[idx]
                            for (otherIdx, other) in sockets.enumerated() where otherIdx != idx {
                                Darwin.close(other.fd)
                            }
                            handedOff = true
                            return (sess, winner.fd, winner.port, rttMs)
                        }
                    } catch let verErr as TsubasaCryptoError {
                        if case .unsupportedVersion = verErr {
                            throw verErr
                        }
                        throw TsubasaEngineError.handshakeFailed(verErr.localizedDescription)
                    } catch {
                        throw TsubasaEngineError.handshakeFailed(error.localizedDescription)
                    }
                }
            }
        }
        throw TsubasaEngineError.handshakeTimeout
    }

    /// Runs parallel bounded `PathJoin` mimic handshakes on extra multi-path sockets.
    private static func performParallelPathJoin(
        sockets: [(fd: Int32, port: UInt16, pathIdx: UInt8)],
        psk: Data,
        sid: UInt32,
        serverName: String,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) {
        struct Entry {
            let fd: Int32
            let hs: MimicClientHandshake
            var done: Bool = false
        }
        var entries: [Entry] = []
        entries.reserveCapacity(sockets.count)
        for s in sockets {
            if let (hs, flight) = try? MimicClientHandshake.start(
                psk: psk,
                serverName: serverName,
                caps: TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram,
                pathJoin: PathJoin(sid: sid, path: s.pathIdx)
            ) {
                for d in flight {
                    _ = d.withUnsafeBytes { Darwin.send(s.fd, $0.baseAddress, $0.count, 0) }
                }
                entries.append(Entry(fd: s.fd, hs: hs))
            }
        }
        guard !entries.isEmpty else { return }

        let deadline = ContinuousClock.now + .milliseconds(max(100, Int((timeoutSeconds * 1000.0).rounded())))
        var recvBuf = [UInt8](repeating: 0, count: 4096)

        while ContinuousClock.now < deadline {
            if isCancelled() { return }
            let pending = entries.indices.filter { !entries[$0].done }
            if pending.isEmpty { return }
            let remMs = max(1, min(40, Int(durationSeconds(deadline - .now) * 1000)))
            var pfds = pending.map { pollfd(fd: entries[$0].fd, events: Int16(POLLIN), revents: 0) }
            let ready = Darwin.poll(&pfds, nfds_t(pfds.count), Int32(remMs))
            if ready <= 0 { continue }
            for (pi, entryIdx) in pending.enumerated() {
                if (pfds[pi].revents & Int16(POLLIN)) == 0 { continue }
                let n = recvBuf.withUnsafeMutableBytes { Darwin.recv(entries[entryIdx].fd, $0.baseAddress, $0.count, 0) }
                if n <= 0 { continue }
                let raw = Data(bytes: recvBuf, count: n)
                if let _ = try? entries[entryIdx].hs.receive(raw) {
                    if let second = try? entries[entryIdx].hs.secondFlight() {
                        for d in second {
                            _ = d.withUnsafeBytes { Darwin.send(entries[entryIdx].fd, $0.baseAddress, $0.count, 0) }
                        }
                    }
                    entries[entryIdx].done = true
                }
            }
        }
    }

    // MARK: - Standard 1-RTT X25519 + PSK Handshake

    private static func performHandshake(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        psk: Data,
        pqEnabled: Bool,
        shaper: (any WireShaper)?,
        hopRange: (lo: UInt16, hi: UInt16)?,
        timeoutSeconds: Double,
        isCancelled: @Sendable () -> Bool
    ) throws -> (session: TsubasaSession, fd: Int32, port: UInt16, rttMs: Int) {
        let firstPort = hopRange.map { randomPort(lo: $0.lo, hi: $0.hi) } ?? basePort
        let firstFD = try UDPSocketSlot.dialRaw(to: baseAddr.withPort(firstPort))

        var sockets: [(fd: Int32, port: UInt16)] = [(firstFD, firstPort)]
        var handedOff = false
        defer {
            if !handedOff {
                for s in sockets {
                    Darwin.close(s.fd)
                }
            }
        }

        let announcedCaps: UInt64 = (pqEnabled ? TsubasaCrypto.capPQ : 0)
            | TsubasaCrypto.capStream
            | TsubasaCrypto.capDatagram

        let deadline = ContinuousClock.now + .milliseconds(Int(timeoutSeconds * 1000))
        let retryScheduleMs = [200, 300, 500, 800, 1200]
        var attemptIdx = 0
        var activeSockIdx = 0
        var attempts: [(initiator: TsubasaInitiator, sentAt: ContinuousClock.Instant)] = []
        var recvBuf = [UInt8](repeating: 0, count: 2048)

        while ContinuousClock.now < deadline {
            if isCancelled() { throw TsubasaEngineError.cancelled }

            if attemptIdx == 3, let range = hopRange, range.hi > range.lo {
                let currentPort = sockets[activeSockIdx].port
                var freshPort = randomPort(lo: range.lo, hi: range.hi)
                if freshPort == currentPort {
                    freshPort = (currentPort < range.hi) ? (currentPort + 1) : range.lo
                }
                if let freshFD = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(freshPort)) {
                    sockets.append((freshFD, freshPort))
                    activeSockIdx = sockets.count - 1
                }
            }

            let initiator = try TsubasaInitiator(psk: psk, caps: announcedCaps)
            let hello = try initiator.makeHello()
            let wireHello = shaper?.wrap(hello) ?? hello
            let sendFD = sockets[activeSockIdx].fd
            let sendRes = wireHello.withUnsafeBytes { raw in
                Darwin.send(sendFD, raw.baseAddress, raw.count, 0)
            }
            if sendRes < 0 {
                let e = errno
                if e != EAGAIN && e != EWOULDBLOCK && e != ENOBUFS {
                    throw TsubasaEngineError.handshakeFailed("UDP send failed (errno=\(e))")
                }
            }
            let sentAt: ContinuousClock.Instant = .now
            attempts.append((initiator, sentAt))

            let waitMs = retryScheduleMs[min(attemptIdx, retryScheduleMs.count - 1)]
            attemptIdx += 1
            let nextRetry = min(deadline, sentAt + .milliseconds(waitMs))

            while ContinuousClock.now < nextRetry {
                if isCancelled() { throw TsubasaEngineError.cancelled }
                let remMs = max(1, min(50, Int(durationSeconds(nextRetry - .now) * 1000)))
                var pfds = sockets.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
                let ready = Darwin.poll(&pfds, nfds_t(pfds.count), Int32(remMs))
                if ready < 0 {
                    if errno == EINTR { continue }
                    throw TsubasaEngineError.handshakeFailed("poll errno=\(errno)")
                }
                if ready == 0 { continue }

                for idx in 0..<pfds.count {
                    let rev = pfds[idx].revents
                    if (rev & Int16(POLLIN | POLLERR | POLLHUP)) == 0 { continue }

                    let n = recvBuf.withUnsafeMutableBytes { raw in
                        Darwin.recv(sockets[idx].fd, raw.baseAddress, raw.count, 0)
                    }
                    if n <= 0 { continue }

                    let rawResp = Data(bytes: recvBuf, count: n)
                    let resp: Data
                    if let shp = shaper {
                        guard let unwrapped = try? shp.unwrap(rawResp) else { continue }
                        resp = unwrapped
                    } else {
                        resp = rawResp
                    }

                    for attempt in attempts.reversed() {
                        do {
                            let sess = try attempt.initiator.finish(response: resp)
                            let rttMs = max(1, Int((durationSeconds(.now - attempt.sentAt) * 1000.0).rounded()))
                            let winner = sockets[idx]
                            for (otherIdx, other) in sockets.enumerated() where otherIdx != idx {
                                Darwin.close(other.fd)
                            }
                            handedOff = true
                            return (sess, winner.fd, winner.port, rttMs)
                        } catch TsubasaCryptoError.authFailed, TsubasaCryptoError.shortPacket {
                            continue
                        } catch let verErr as TsubasaCryptoError {
                            if case .unsupportedVersion = verErr {
                                throw verErr
                            }
                            throw TsubasaEngineError.handshakeFailed(verErr.localizedDescription)
                        } catch {
                            throw TsubasaEngineError.handshakeFailed(error.localizedDescription)
                        }
                    }
                }
            }
        }
        throw TsubasaEngineError.handshakeTimeout
    }

    private init(
        baseAddr: ResolvedAddress,
        basePort: UInt16,
        psk: Data,
        sessionID: UInt32,
        look: String,
        lookName: String,
        slots: [UDPSocketSlot],
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopIntervalSeconds: Double,
        shaper: (any WireShaper)?,
        ioQueue: DispatchQueue,
        logger: RingLogger,
        onDatagramBatch: @escaping @Sendable ([Data]) -> Void
    ) {
        self.baseAddr = baseAddr
        self.basePort = basePort
        self.psk = psk
        self.sessionID = sessionID
        self.look = look
        self.lookName = lookName
        self.hopRange = hopRange
        self.hopIntervalSeconds = hopIntervalSeconds
        self.shaper = shaper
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
        return slot.send(sealed, shaper: shaper)
    }

    @discardableResult
    func sendBatch(_ sealedBatch: [Data]) -> Bool {
        guard !sealedBatch.isEmpty else { return true }
        let slots: [UDPSocketSlot] = stateLock.withLock { st in
            guard !st.closed else { return [] }
            return st.slots
        }
        guard !slots.isEmpty else { return false }
        var allOK = true
        for sealed in sealedBatch {
            var path = 0
            if sealed.count >= 12 {
                let base = sealed.startIndex
                if (sealed[base] | sealed[base + 1] | sealed[base + 2] | sealed[base + 3]) != 0 {
                    let p = Int(sealed[base + 4] & 0x7F)
                    if p < slots.count {
                        path = p
                    }
                }
            }
            if !slots[path].send(sealed, shaper: shaper) {
                allOK = false
            }
        }
        return allOK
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
        let (shouldSkip, targetIdx) = stateLock.withLock { st -> (Bool, Int) in
            if st.closed || st.idle || st.sleeping || st.slots.isEmpty {
                return (true, 0)
            }
            return (false, st.nextHopPath % st.slots.count)
        }
        guard !shouldSkip else { return }

        let newPort = Self.randomPort(lo: range.lo, hi: range.hi)
        if look == "quic" {
            // Run bounded PathJoin off ioQueue so we never stall data I/O on active sockets.
            hopQueue.async { [weak self] in
                guard let self else { return }
                let stillOpen = self.stateLock.withLock { !$0.closed && !$0.idle && !$0.sleeping }
                guard stillOpen else { return }
                if let fd = try? UDPSocketSlot.dialRaw(to: self.baseAddr.withPort(newPort)) {
                    Self.performParallelPathJoin(
                        sockets: [(fd, newPort, UInt8(targetIdx))],
                        psk: self.psk,
                        sid: self.sessionID,
                        serverName: self.lookName,
                        timeoutSeconds: 0.75,
                        isCancelled: { [weak self] in
                            self?.stateLock.withLock { $0.closed } ?? true
                        }
                    )
                    self.installHoppedFD(fd, newPort: newPort)
                }
                self.ioQueue.async { [weak self] in
                    self?.scheduleNextHop()
                }
            }
            return
        }

        if let fd = try? UDPSocketSlot.dialRaw(to: baseAddr.withPort(newPort)) {
            installHoppedFD(fd, newPort: newPort)
        }
        scheduleNextHop()
    }

    private func installHoppedFD(_ fd: Int32, newPort: UInt16) {
        let newSlot = UDPSocketSlot(
            fd: fd,
            port: newPort,
            queue: ioQueue,
            shaper: shaper,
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
            ioQueue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                swapped.old.close()
                self?.stateLock.withLock { st in
                    st.draining.removeAll { $0 === swapped.old }
                }
            }
        } else {
            newSlot.close()
        }
    }

    static func randomPort(lo: UInt16, hi: UInt16) -> UInt16 {
        guard hi > lo else { return lo }
        return UInt16.random(in: lo...hi)
    }
}

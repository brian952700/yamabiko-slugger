import Darwin
import Foundation
import os
import TsubasaCore

/// Pure Swift mixed SOCKS5 + HTTP CONNECT proxy server whose outbound TCP sockets
/// are either routed directly (loopback/LAN or Rule Mode direct matches) or explicitly
/// bound to `utun` via `IP_BOUND_IF`, leveraging Apple's native XNU kernel TCP/IP stack.
final class LocalProxyServer: @unchecked Sendable {
    struct TargetBinding: Sendable {
        let ifIndex: UInt32
        let bindIP: String
        let dnsServers: [String]
        var ruleMode: Bool
        var strictPrivacyDNS: Bool = false
        let streamsAvailable: @Sendable () -> Bool
        let openStream: @Sendable (String) throws -> TsubasaStream
    }

    private enum OutboundConn {
        case fd(Int32)
        case stream(TsubasaStream)

        func close() {
            switch self {
            case .fd(let fd): Darwin.close(fd)
            case .stream(let s): s.close()
            }
        }
    }

    private let resolver = TunnelDNSResolver()
    private let acceptQueue = DispatchQueue(label: "com.yamabiko.proxy.accept", qos: .userInteractive)
    private static let maxConcurrentConnections = 1024

    private final class SessionToken: @unchecked Sendable {
        let stopped = OSAllocatedUnfairLock(initialState: false)
        var isStopped: Bool { stopped.withLock { $0 } }
        func markStopped() { stopped.withLock { $0 = true } }
    }

    private struct State {
        var listeners: [(fd: Int32, source: DispatchSourceRead)] = []
        var binding: TargetBinding?
        var session: SessionToken?
        var activeConnections: Int = 0
    }
    private let stateLock = OSAllocatedUnfairLock(initialState: State())

    func start(ports: [UInt16], binding: TargetBinding) throws {
        stop()
        resolver.clearCache()

        var opened: [(Int32, DispatchSourceRead)] = []
        let uniquePorts = Array(Set(ports)).sorted()
        do {
            for port in uniquePorts where port > 0 {
                let fd = try listenLoopback(port: port)
                let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
                src.setEventHandler { [weak self] in
                    while true {
                        var addr = sockaddr_in()
                        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                        let clientFD = withUnsafeMutablePointer(to: &addr) { ptr in
                            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                Darwin.accept(fd, sa, &len)
                            }
                        }
                        if clientFD < 0 { break }
                        self?.handleAccepted(clientFD)
                    }
                }
                src.setCancelHandler {
                    Darwin.close(fd)
                }
                opened.append((fd, src))
            }
        } catch {
            for (fd, _) in opened { Darwin.close(fd) }
            throw error
        }

        let finalOpened = opened
        let token = SessionToken()
        stateLock.withLock { st in
            st.listeners = finalOpened
            st.binding = binding
            st.session = token
        }
        for (_, src) in finalOpened {
            src.resume()
        }
    }

    func stop() {
        let (listeners, oldSession) = stateLock.withLock { st -> ([(Int32, DispatchSourceRead)], SessionToken?) in
            let l = st.listeners
            let s = st.session
            st.listeners.removeAll()
            st.binding = nil
            st.session = nil
            return (l, s)
        }
        oldSession?.markStopped()
        for (_, src) in listeners {
            src.cancel()
        }
        resolver.clearCache()
    }

    func setRuleMode(_ enabled: Bool) {
        stateLock.withLock { st in
            st.binding?.ruleMode = enabled
        }
        resolver.clearCache()
    }

    private func listenLoopback(port: UInt16) throws -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            throw NSError(domain: "Proxy", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &addr.sin_addr) }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0, Darwin.listen(fd, 512) == 0 else {
            let e = errno
            Darwin.close(fd)
            throw NSError(domain: "Proxy", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "监听 127.0.0.1:\(port) 失败 (errno=\(e))"])
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        return fd
    }

    private func handleAccepted(_ clientFD: Int32) {
        var one: Int32 = 1
        setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(clientFD, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(clientFD, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))

        // Ensure blocking mode with sensible handshake & send timeouts on client socket
        let flags = fcntl(clientFD, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(clientFD, F_SETFL, flags & ~O_NONBLOCK) }
        var rcvTV = timeval(tv_sec: 15, tv_usec: 0)
        var sndTV = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &rcvTV, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))

        let acquired: (TargetBinding, SessionToken)? = stateLock.withLock { st in
            guard let b = st.binding, let s = st.session, !s.isStopped else { return nil }
            guard st.activeConnections < Self.maxConcurrentConnections else { return nil }
            st.activeConnections += 1
            return (b, s)
        }
        guard let (binding, session) = acquired else {
            Darwin.close(clientFD)
            return
        }

        // CRITICAL: Run blocking per-connection socket splicing on a detached POSIX pthread
        // completely OUTSIDE libdispatch's 64-thread root pool so high-concurrency speed tests
        // can NEVER starve `utunQueue`, `ioQueue`, `timerQueue`, or `ControlHTTPServer`!
        let spawned = spawnDetachedThread(stackSize: 256 * 1024) { [weak self] in
            defer {
                Darwin.close(clientFD)
                self?.stateLock.withLock { $0.activeConnections = max(0, $0.activeConnections - 1) }
            }
            guard let self, !session.isStopped else { return }

            var firstByte: UInt8 = 0
            let peek = Darwin.recv(clientFD, &firstByte, 1, MSG_PEEK)
            guard peek == 1 else { return }

            if firstByte == 0x05 {
                self.handleSOCKS5(clientFD: clientFD, binding: binding, session: session)
            } else {
                self.handleHTTP(clientFD: clientFD, binding: binding, session: session)
            }
        }
        if !spawned {
            Darwin.close(clientFD)
            stateLock.withLock { $0.activeConnections = max(0, $0.activeConnections - 1) }
        }
    }

    // MARK: - RFC 1928 SOCKS5 (CONNECT + Remote DNS)

    private func handleSOCKS5(clientFD: Int32, binding: TargetBinding, session: SessionToken) {
        guard let greeting = readExact(clientFD, count: 2), greeting[0] == 0x05 else { return }
        let nMethods = Int(greeting[1])
        guard nMethods > 0, readExact(clientFD, count: nMethods) != nil else { return }
        // Accept NO AUTH (0x00)
        guard writeAll(clientFD, bytes: [0x05, 0x00]) else { return }

        guard let reqHdr = readExact(clientFD, count: 4), reqHdr[0] == 0x05 else { return }
        let cmd = reqHdr[1]
        let atyp = reqHdr[3]
        guard cmd == 0x01 else { // CONNECT only
            _ = writeAll(clientFD, bytes: [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            return
        }

        enum ResolvedTarget {
            case ipv4(in_addr, direct: Bool)
            case ipv6Direct(in6_addr)
            case remoteStream(String)
        }

        let useStreams = binding.streamsAvailable()
        let target: ResolvedTarget
        switch atyp {
        case 0x01: // IPv4
            guard let ipBytes = readExact(clientFD, count: 4) else { return }
            let raw = (UInt32(ipBytes[0]) << 24) | (UInt32(ipBytes[1]) << 16)
                | (UInt32(ipBytes[2]) << 8) | UInt32(ipBytes[3])
            let addr = in_addr(s_addr: raw.bigEndian)
            let direct = TunnelDNSResolver.isLocalOrPrivateIPv4(addr)
                || (binding.ruleMode && SplitRules.shared.isDirectPublicIPv4(raw))
            if !direct && useStreams {
                let ipStr = "\(ipBytes[0]).\(ipBytes[1]).\(ipBytes[2]).\(ipBytes[3])"
                target = .remoteStream(ipStr)
            } else {
                target = .ipv4(addr, direct: direct)
            }
        case 0x03: // DomainName
            guard let lenByte = readExact(clientFD, count: 1),
                  let domainBytes = readExact(clientFD, count: Int(lenByte[0])),
                  let host = String(bytes: domainBytes, encoding: .utf8) else { return }
            if useStreams {
                if let directIP = resolver.tryResolveDirectForStream(host: host, ruleMode: binding.ruleMode, strictPrivacyDNS: binding.strictPrivacyDNS) {
                    target = .ipv4(directIP, direct: true)
                } else {
                    target = .remoteStream(host)
                }
            } else {
                guard let resolved = resolver.resolveWithPolicy(
                    host: host,
                    ifIndex: binding.ifIndex,
                    bindIP: binding.bindIP,
                    dnsServers: binding.dnsServers,
                    ruleMode: binding.ruleMode,
                    strictPrivacyDNS: binding.strictPrivacyDNS
                ) else {
                    _ = writeAll(clientFD, bytes: [0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    return
                }
                target = .ipv4(resolved.ip, direct: resolved.direct)
            }
        case 0x04: // IPv6 (allow direct loopback/LAN; over Streams let server dial IPv6 too)
            guard let ip6Bytes = readExact(clientFD, count: 16) else { return }
            var addr6 = in6_addr()
            withUnsafeMutableBytes(of: &addr6) { dst in
                for i in 0..<16 { dst[i] = ip6Bytes[i] }
            }
            if TunnelDNSResolver.isLocalOrPrivateIPv6(addr6) {
                target = .ipv6Direct(addr6)
            } else if useStreams {
                var cbuf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                var copy = addr6
                if inet_ntop(AF_INET6, &copy, &cbuf, socklen_t(INET6_ADDRSTRLEN)) != nil {
                    target = .remoteStream("[\(String(cString: cbuf))]")
                } else {
                    _ = writeAll(clientFD, bytes: [0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    return
                }
            } else {
                _ = writeAll(clientFD, bytes: [0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                return
            }
        default:
            _ = writeAll(clientFD, bytes: [0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            return
        }

        guard let portBytes = readExact(clientFD, count: 2) else { return }
        let port = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])

        let outbound: OutboundConn?
        switch target {
        case .ipv4(let ip, let direct):
            outbound = dialTCP(target: ip, port: port, binding: binding, forceDirect: direct).map { .fd($0) }
        case .ipv6Direct(let ip6):
            outbound = dialDirectIPv6TCP(target: ip6, port: port).map { .fd($0) }
        case .remoteStream(let host):
            if let s = try? binding.openStream("\(host):\(port)") {
                outbound = .stream(s)
            } else {
                outbound = nil
            }
        }
        guard let outbound else {
            _ = writeAll(clientFD, bytes: [0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            return
        }
        defer { outbound.close() }

        guard writeAll(clientFD, bytes: [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) else { return }
        switch outbound {
        case .fd(let remoteFD):
            spliceBidirectional(clientFD, remoteFD, session: session)
        case .stream(let stream):
            spliceClientAndStream(clientFD, stream, session: session)
        }
    }

    // MARK: - HTTP CONNECT & Plain HTTP Proxy

    private func handleHTTP(clientFD: Int32, binding: TargetBinding, session: SessionToken) {
        guard let headData = readHTTPHeaders(clientFD),
              let headStr = String(data: headData, encoding: .utf8) else { return }
        let lines = headStr.components(separatedBy: "\r\n")
        guard let reqLine = lines.first else { return }
        let parts = reqLine.split(separator: " ")
        guard parts.count >= 3 else { return }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])

        if method == "CONNECT" {
            let (host, port) = splitHostPort(target, defaultPort: 443)
            guard !host.isEmpty,
                  let outbound = dialOutbound(host: host, port: port, binding: binding) else {
                _ = writeAll(clientFD, bytes: Array("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".utf8))
                return
            }
            defer { outbound.close() }
            guard writeAll(clientFD, bytes: Array("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)) else { return }
            switch outbound {
            case .fd(let remoteFD):
                spliceBidirectional(clientFD, remoteFD, session: session)
            case .stream(let stream):
                spliceClientAndStream(clientFD, stream, session: session)
            }
            return
        }

        // Plain HTTP proxy request: e.g. GET http://example.com/path HTTP/1.1
        guard let url = URL(string: target), let host = url.host, !host.isEmpty else {
            _ = writeAll(clientFD, bytes: Array("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".utf8))
            return
        }
        let port = UInt16(url.port ?? 80)
        guard let outbound = dialOutbound(host: host, port: port, binding: binding) else {
            _ = writeAll(clientFD, bytes: Array("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".utf8))
            return
        }
        defer { outbound.close() }

        var path = url.path.isEmpty ? "/" : url.path
        if let q = url.query, !q.isEmpty { path += "?\(q)" }
        var rebuilt = "\(method) \(path) \(parts[2])\r\n"
        for line in lines.dropFirst() where !line.isEmpty {
            if line.lowercased().hasPrefix("proxy-connection:") { continue }
            rebuilt += "\(line)\r\n"
        }
        rebuilt += "\r\n"
        let headerBytes = Array(rebuilt.utf8)
        switch outbound {
        case .fd(let remoteFD):
            guard writeAll(remoteFD, bytes: headerBytes) else { return }
            spliceBidirectional(clientFD, remoteFD, session: session)
        case .stream(let stream):
            do {
                try stream.write(Data(headerBytes))
            } catch {
                return
            }
            spliceClientAndStream(clientFD, stream, session: session)
        }
    }

    // MARK: - Outbound Socket / Direct BBR Stream

    private func dialOutbound(host rawHost: String, port: UInt16, binding: TargetBinding) -> OutboundConn? {
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[] \t\r\n"))
        guard !host.isEmpty else { return nil }
        let useStreams = binding.streamsAvailable()

        var addr6 = in6_addr()
        if host.contains(":"), host.withCString({ inet_pton(AF_INET6, $0, &addr6) == 1 }) {
            if TunnelDNSResolver.isLocalOrPrivateIPv6(addr6) {
                return dialDirectIPv6TCP(target: addr6, port: port).map { .fd($0) }
            }
            if useStreams, let s = try? binding.openStream("[\(host)]:\(port)") {
                return .stream(s)
            }
            return nil
        }

        if useStreams {
            if let directIP = resolver.tryResolveDirectForStream(host: host, ruleMode: binding.ruleMode, strictPrivacyDNS: binding.strictPrivacyDNS) {
                return dialTCP(target: directIP, port: port, binding: binding, forceDirect: true).map { .fd($0) }
            }
            if let s = try? binding.openStream("\(host):\(port)") {
                return .stream(s)
            }
            return nil
        }

        guard let resolved = resolver.resolveWithPolicy(
            host: host,
            ifIndex: binding.ifIndex,
            bindIP: binding.bindIP,
            dnsServers: binding.dnsServers,
            ruleMode: binding.ruleMode,
            strictPrivacyDNS: binding.strictPrivacyDNS
        ) else {
            return nil
        }
        return dialTCP(target: resolved.ip, port: port, binding: binding, forceDirect: resolved.direct).map { .fd($0) }
    }

    private func dialTCP(target: in_addr, port: UInt16, binding: TargetBinding, forceDirect: Bool) -> Int32? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }

        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        var sndTV = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))

        // Direct dial for loopback/LAN targets OR Rule Mode direct matches;
        // otherwise bind strictly to `utun` via `IP_BOUND_IF`.
        if !forceDirect && !TunnelDNSResolver.isLocalOrPrivateIPv4(target) {
            var idx = binding.ifIndex
            guard setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
                Darwin.close(fd)
                return nil
            }

            // Bind source IP to utun's inner IP (e.g. 10.9.0.2)
            var local = sockaddr_in()
            local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            local.sin_family = sa_family_t(AF_INET)
            local.sin_port = 0
            _ = binding.bindIP.withCString { inet_pton(AF_INET, $0, &local.sin_addr) }
            let bRC = withUnsafePointer(to: &local) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard bRC == 0 else {
                Darwin.close(fd)
                return nil
            }
        }

        // Non-blocking connect with 10s poll timeout
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        var remote = sockaddr_in()
        remote.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        remote.sin_family = sa_family_t(AF_INET)
        remote.sin_port = port.bigEndian
        remote.sin_addr = target

        let cRC = withUnsafePointer(to: &remote) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if cRC < 0 {
            if errno != EINPROGRESS {
                Darwin.close(fd)
                return nil
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard Darwin.poll(&pfd, 1, 10_000) > 0 else {
                Darwin.close(fd)
                return nil
            }
            var soErr: Int32 = 0
            var errLen = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &errLen)
            if soErr != 0 {
                Darwin.close(fd)
                return nil
            }
        }

        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) }
        return fd
    }

    private func dialDirectIPv6TCP(target: in6_addr, port: UInt16) -> Int32? {
        let fd = Darwin.socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }

        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
        var sndTV = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        var remote = sockaddr_in6()
        remote.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        remote.sin6_family = sa_family_t(AF_INET6)
        remote.sin6_port = port.bigEndian
        remote.sin6_addr = target

        let cRC = withUnsafePointer(to: &remote) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if cRC < 0 {
            if errno != EINPROGRESS {
                Darwin.close(fd)
                return nil
            }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard Darwin.poll(&pfd, 1, 5_000) > 0 else {
                Darwin.close(fd)
                return nil
            }
            var soErr: Int32 = 0
            var errLen = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &errLen)
            if soErr != 0 {
                Darwin.close(fd)
                return nil
            }
        }

        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) }
        return fd
    }

    // MARK: - High-Speed Bidirectional Splice (Direct BBR Stream <-> Local POSIX Socket)

    private func spliceClientAndStream(_ clientFD: Int32, _ stream: TsubasaStream, session: SessionToken) {
        var zeroTV = timeval(tv_sec: 0, tv_usec: 0)
        var sndTV = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &zeroTV, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))

        let downDone = DispatchSemaphore(value: 0)
        let spawned = spawnDetachedThread(stackSize: 256 * 1024) {
            defer { downDone.signal() }
            while !session.isStopped {
                do {
                    let chunk = try stream.read(maxBytes: 65536, timeoutSeconds: 2.0)
                    if chunk.isEmpty {
                        Darwin.shutdown(clientFD, SHUT_WR)
                        return
                    }
                    let ok = chunk.withUnsafeBytes { raw -> Bool in
                        guard let base = raw.baseAddress else { return true }
                        var sent = 0
                        while sent < raw.count {
                            let n = Darwin.send(clientFD, base.advanced(by: sent), raw.count - sent, 0)
                            if n <= 0 {
                                if n < 0 && errno == EINTR { continue }
                                return false
                            }
                            sent += n
                        }
                        return true
                    }
                    if !ok {
                        stream.reset(code: 4)
                        return
                    }
                } catch StreamError.timeout {
                    continue
                } catch {
                    Darwin.shutdown(clientFD, SHUT_RDWR)
                    return
                }
            }
            stream.close()
            Darwin.shutdown(clientFD, SHUT_RDWR)
        }
        if !spawned {
            stream.close()
            return
        }

        // Upstream loop: clientFD -> TsubasaStream
        var buf = [UInt8](repeating: 0, count: 65536)
        while !session.isStopped {
            var pfd = pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, 2_000)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 { continue }
            if (pfd.revents & Int16(POLLNVAL)) != 0 { break }
            let n = buf.withUnsafeMutableBytes { Darwin.recv(clientFD, $0.baseAddress, $0.count, 0) }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                if n == 0 {
                    stream.closeWrite()
                } else {
                    stream.reset(code: 4)
                }
                break
            }
            do {
                try stream.write(Data(bytes: buf, count: n))
            } catch {
                break
            }
        }
        if session.isStopped {
            stream.close()
        }
        downDone.wait()
    }

    // MARK: - High-Speed Bidirectional Splice

    private func spliceBidirectional(_ fdA: Int32, _ fdB: Int32, session: SessionToken) {
        // Clear handshake read timeout for long-lived connections; enforce 30s send timeout
        var zeroTV = timeval(tv_sec: 0, tv_usec: 0)
        var sndTV = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fdA, SOL_SOCKET, SO_RCVTIMEO, &zeroTV, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fdB, SOL_SOCKET, SO_RCVTIMEO, &zeroTV, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fdA, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fdB, SOL_SOCKET, SO_SNDTIMEO, &sndTV, socklen_t(MemoryLayout<timeval>.size))

        var aOpen = true
        var bOpen = true
        var buf = [UInt8](repeating: 0, count: 65536)
        var lastActivity: ContinuousClock.Instant = .now
        let idleLimit: Duration = .seconds(300)

        while (aOpen || bOpen) && !session.isStopped {
            var pfds = [
                pollfd(fd: aOpen ? fdA : -1, events: Int16(POLLIN), revents: 0),
                pollfd(fd: bOpen ? fdB : -1, events: Int16(POLLIN), revents: 0),
            ]
            // 2s slices so disconnect/stop tears down existing streams promptly
            let ready = Darwin.poll(&pfds, 2, 2_000)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 {
                if ContinuousClock.now - lastActivity >= idleLimit {
                    break
                }
                continue
            }
            if (pfds[0].revents & Int16(POLLNVAL)) != 0 || (pfds[1].revents & Int16(POLLNVAL)) != 0 {
                break
            }

            if aOpen && (pfds[0].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                let n = buf.withUnsafeMutableBytes { Darwin.recv(fdA, $0.baseAddress, $0.count, 0) }
                if n <= 0 {
                    aOpen = false
                    Darwin.shutdown(fdB, SHUT_WR)
                } else {
                    lastActivity = .now
                    if !writeExactPtr(fdB, buf: buf, count: n) { break }
                }
            }

            if bOpen && (pfds[1].revents & Int16(POLLIN | POLLHUP | POLLERR)) != 0 {
                let n = buf.withUnsafeMutableBytes { Darwin.recv(fdB, $0.baseAddress, $0.count, 0) }
                if n <= 0 {
                    bOpen = false
                    Darwin.shutdown(fdA, SHUT_WR)
                } else {
                    lastActivity = .now
                    if !writeExactPtr(fdA, buf: buf, count: n) { break }
                }
            }
        }
    }

    // MARK: - Low-Level Helpers

    private func readExact(_ fd: Int32, count: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: count)
        var got = 0
        while got < count {
            let n = out.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress!.advanced(by: got), count - got, 0)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            got += n
        }
        return out
    }

    private func readHTTPHeaders(_ fd: Int32) -> Data? {
        var data = Data()
        var b: UInt8 = 0
        while data.count < 16384 {
            let n = Darwin.recv(fd, &b, 1, 0)
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            data.append(b)
            if data.count >= 4 {
                let end = data.endIndex
                if data[end - 4] == 13 && data[end - 3] == 10 && data[end - 2] == 13 && data[end - 1] == 10 {
                    return data
                }
            }
        }
        return nil
    }

    private func writeAll(_ fd: Int32, bytes: [UInt8]) -> Bool {
        writeExactPtr(fd, buf: bytes, count: bytes.count)
    }

    private func writeExactPtr(_ fd: Int32, buf: [UInt8], count: Int) -> Bool {
        var sent = 0
        while sent < count {
            let n = buf.withUnsafeBytes { raw in
                Darwin.send(fd, raw.baseAddress!.advanced(by: sent), count - sent, 0)
            }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return false
            }
            sent += n
        }
        return true
    }

    private func splitHostPort(_ s: String, defaultPort: UInt16) -> (String, UInt16) {
        if s.hasPrefix("[") {
            if let close = s.firstIndex(of: "]") {
                let host = String(s[s.index(after: s.startIndex)..<close])
                let rest = s[s.index(after: close)...]
                if rest.hasPrefix(":"), let p = UInt16(rest.dropFirst()) {
                    return (host, p)
                }
                return (host, defaultPort)
            }
        }
        if let colon = s.lastIndex(of: ":"), let p = UInt16(s[s.index(after: colon)...]) {
            return (String(s[..<colon]), p)
        }
        return (s, defaultPort)
    }
}

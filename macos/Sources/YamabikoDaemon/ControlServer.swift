import Darwin
import Foundation
import Network
import os
import TsubasaCore

struct DaemonConnectRequest: Codable {
    var tunnel: TunnelConfig
    var mode: String          // "proxy" | "tun"
    var socksPort: UInt16
    var httpPort: UInt16
}

struct DaemonModeRequest: Codable {
    var mode: String          // "proxy" | "tun"
}

struct DaemonPolicyRequest: Codable {
    var policy: String        // "rule" | "global"
}

struct DaemonRulesRequest: Codable {
    var version: String
    var packedBase64: String
}

struct DaemonStatusResponse: Codable {
    var ok: Bool
    var running: Bool
    var mode: String
    var routingPolicy: String
    var utunName: String
    var socksPort: UInt16
    var httpPort: UInt16
    var version: String
    var telemetry: TelemetrySnapshot
}

/// Coordinates `TsubasaEngine` + `UTUNDevice` + `LocalProxyServer` inside `YamabikoDaemon`.
final class DaemonController: @unchecked Sendable {
    private let engine = TsubasaEngine()
    private let proxy = LocalProxyServer()
    private let utunQueue = DispatchQueue(label: "com.yamabiko.daemon.utun", qos: .userInitiated)
    private let opQueue = DispatchQueue(label: "com.yamabiko.daemon.ops", qos: .userInitiated)
    private let pathQueue = DispatchQueue(label: "com.yamabiko.daemon.path", qos: .utility)

    private struct State {
        var running: Bool = false
        var mode: String = "proxy"
        var routingPolicy: String = "rule"
        var utun: UTUNDevice?
        var dnsInterceptor: PacketDNSInterceptor?
        var pathMonitor: NWPathMonitor?
        var lastPhysicalSignature: String = ""
        var activeServerHost: String = ""
        var activeDNS: [String] = ["1.1.1.1", "8.8.8.8"]
        var socksPort: UInt16 = 1080
        var httpPort: UInt16 = 1081
    }
    private let stateLock = OSAllocatedUnfairLock(initialState: State())

    func connect(_ req: DaemonConnectRequest) throws {
        try opQueue.sync {
            disconnectLocked()

            guard let ep = ServerEndpoint.parse(req.tunnel.server) else {
                throw TsubasaEngineError.invalidConfig("服务器地址格式无效")
            }

            let ruleMode = req.tunnel.isRuleMode
            let wantGlobal = req.mode.lowercased() == "tun"

            let utun = try UTUNDevice(
                tunAddrCIDR: req.tunnel.tunAddr,
                mtu: req.tunnel.tunMTU,
                queue: utunQueue,
                onIPv4Packet: { [weak self] pkts in
                    guard let self else { return }
                    let interceptor = self.stateLock.withLock { $0.dnsInterceptor }
                    let forward = interceptor?.interceptOutbound(pkts) ?? pkts
                    if !forward.isEmpty {
                        self.engine.pushPackets(forward)
                    }
                }
            )

            do {
                let interceptor: PacketDNSInterceptor? = (wantGlobal && ruleMode)
                    ? makeDNSInterceptor(utun: utun, dnsServers: req.tunnel.dns)
                    : nil
                stateLock.withLock { $0.dnsInterceptor = interceptor }

                try engine.start(config: req.tunnel) { [weak self] pkts in
                    let activeInterceptor = self?.stateLock.withLock { $0.dnsInterceptor }
                    let delivered = activeInterceptor?.interceptInbound(pkts) ?? pkts
                    if !delivered.isEmpty {
                        utun.writeIPv4Packets(delivered)
                    }
                }

                let socks = req.socksPort > 0 ? req.socksPort : 1080
                let http = req.httpPort > 0 ? req.httpPort : 1081
                try proxy.start(
                    ports: [socks, http],
                    binding: LocalProxyServer.TargetBinding(
                        ifIndex: utun.ifIndex,
                        bindIP: utun.tunIP,
                        dnsServers: req.tunnel.dns,
                        ruleMode: ruleMode,
                        streamsAvailable: { [weak self] in
                            self?.engine.streamsAvailable ?? false
                        },
                        openStream: { [weak self] addr in
                            guard let self else { throw StreamError.closed }
                            return try self.engine.openStream(addr: addr)
                        }
                    )
                )

                if wantGlobal {
                    try utun.setGlobalTUN(enabled: true, serverHost: ep.host, dnsServers: req.tunnel.dns, ruleMode: ruleMode)
                }

                stateLock.withLock { st in
                    st.running = true
                    st.mode = wantGlobal ? "tun" : "proxy"
                    st.routingPolicy = ruleMode ? "rule" : "global"
                    st.utun = utun
                    st.activeServerHost = ep.host
                    st.activeDNS = req.tunnel.dns
                    st.socksPort = socks
                    st.httpPort = http
                }
                startPathMonitorLocked()
            } catch {
                let oldInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                    let i = st.dnsInterceptor
                    st.dnsInterceptor = nil
                    return i
                }
                oldInt?.stop()
                proxy.stop()
                engine.stop()
                utun.close()
                throw error
            }
        }
    }

    func disconnect() {
        opQueue.sync {
            disconnectLocked()
        }
    }

    private func disconnectLocked() {
        let (utun, oldInt, oldMon) = stateLock.withLock { st -> (UTUNDevice?, PacketDNSInterceptor?, NWPathMonitor?) in
            let u = st.utun
            let i = st.dnsInterceptor
            let m = st.pathMonitor
            st.running = false
            st.utun = nil
            st.dnsInterceptor = nil
            st.pathMonitor = nil
            st.lastPhysicalSignature = ""
            return (u, i, m)
        }
        oldMon?.cancel()
        oldInt?.stop()
        proxy.stop()
        engine.stop()
        utun?.close()
    }

    private func startPathMonitorLocked() {
        let prev = stateLock.withLock { st -> NWPathMonitor? in
            let old = st.pathMonitor
            st.pathMonitor = nil
            st.lastPhysicalSignature = ""
            return old
        }
        prev?.cancel()

        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let physIfaces = path.availableInterfaces
                .filter { $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular }
                .map { "\($0.name):\($0.type)" }
                .joined(separator: ",")
            let sig = "\(path.status)|\(physIfaces)"
            let changed: (Bool, UTUNDevice?, String, [String]) = self.stateLock.withLock { st in
                guard st.running else { return (false, nil, "", []) }
                let prevSig = st.lastPhysicalSignature
                st.lastPhysicalSignature = sig
                let didChange = !prevSig.isEmpty && prevSig != sig && path.status == .satisfied
                return (didChange, st.utun, st.activeServerHost, st.activeDNS)
            }
            guard changed.0 else { return }
            // Refresh TUN physical gateway bypass routes if router changed (e.g. Wi-Fi <-> iPhone Hotspot)
            self.opQueue.async {
                changed.1?.refreshPhysicalGatewayIfNeeded(serverHost: changed.2, dnsServers: changed.3)
                self.engine.handleNetworkPathChange()
            }
        }
        stateLock.withLock { $0.pathMonitor = monitor }
        monitor.start(queue: pathQueue)
    }

    func switchMode(_ modeRaw: String) throws {
        try opQueue.sync {
            let wantGlobal = modeRaw.lowercased() == "tun"
            let (utun, host, dns, policy) = stateLock.withLock { ($0.utun, $0.activeServerHost, $0.activeDNS, $0.routingPolicy) }
            let ruleMode = policy.lowercased() != "global"
            guard let utun else {
                stateLock.withLock { $0.mode = wantGlobal ? "tun" : "proxy" }
                return
            }
            let newInt: PacketDNSInterceptor? = (wantGlobal && ruleMode)
                ? makeDNSInterceptor(utun: utun, dnsServers: dns)
                : nil
            let prevInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                let old = st.dnsInterceptor
                st.dnsInterceptor = newInt
                return old
            }
            prevInt?.stop()
            try utun.setGlobalTUN(enabled: wantGlobal, serverHost: host, dnsServers: dns, ruleMode: ruleMode)
            stateLock.withLock { $0.mode = wantGlobal ? "tun" : "proxy" }
        }
    }

    func switchPolicy(_ policyRaw: String) throws {
        try opQueue.sync {
            let ruleMode = policyRaw.lowercased() != "global"
            let normalized = ruleMode ? "rule" : "global"
            proxy.setRuleMode(ruleMode)

            let (utun, mode, host, dns) = stateLock.withLock { ($0.utun, $0.mode, $0.activeServerHost, $0.activeDNS) }
            guard let utun else {
                stateLock.withLock { $0.routingPolicy = normalized }
                return
            }
            if mode == "tun" {
                let newInt: PacketDNSInterceptor? = ruleMode ? makeDNSInterceptor(utun: utun, dnsServers: dns) : nil
                let prevInt = stateLock.withLock { st -> PacketDNSInterceptor? in
                    let old = st.dnsInterceptor
                    st.dnsInterceptor = newInt
                    return old
                }
                prevInt?.stop()
                try utun.setGlobalTUN(enabled: true, serverHost: host, dnsServers: dns, ruleMode: ruleMode)
            }
            stateLock.withLock { $0.routingPolicy = normalized }
        }
    }

    private func makeDNSInterceptor(utun: UTUNDevice, dnsServers: [String]) -> PacketDNSInterceptor {
        let vdns = SplitRules.virtualDNSIP(for: "\(utun.tunIP)/\(utun.prefixLen)")
        let remoteDNS = dnsServers.first ?? "1.1.1.1"
        return PacketDNSInterceptor(
            virtualDNS: vdns,
            remoteDNS: remoteDNS,
            sendToTunnel: { [weak self] pkt in
                self?.engine.pushPackets([pkt])
            },
            deliverToTUN: { pkts in
                utun.writeIPv4Packets(pkts)
            }
        )
    }

    func status() -> DaemonStatusResponse {
        let snap = stateLock.withLock { st -> (Bool, String, String, String, UInt16, UInt16) in
            (st.running, st.mode, st.routingPolicy, st.utun?.name ?? "", st.socksPort, st.httpPort)
        }
        return DaemonStatusResponse(
            ok: true,
            running: snap.0,
            mode: snap.1,
            routingPolicy: snap.2,
            utunName: snap.3,
            socksPort: snap.4,
            httpPort: snap.5,
            version: TsubasaEngine.engineVersion,
            telemetry: engine.telemetrySnapshot()
        )
    }

    func logs() -> LogsSnapshot {
        engine.logsSnapshot()
    }
}

/// Minimal localhost-only HTTP/JSON control server (127.0.0.1:19301) with zero external deps.
final class ControlHTTPServer: @unchecked Sendable {
    private let controller: DaemonController
    private let port: UInt16
    private let queue = DispatchQueue(label: "com.yamabiko.daemon.http", qos: .userInteractive)
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?

    init(controller: DaemonController, port: UInt16 = 19301) {
        self.controller = controller
        self.port = port
    }

    func start() throws {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else {
            throw NSError(domain: "ControlHTTP", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed"])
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
        guard bindRC == 0, Darwin.listen(fd, 64) == 0 else {
            let e = errno
            Darwin.close(fd)
            throw NSError(domain: "ControlHTTP", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "bind 127.0.0.1:\(port) failed (errno=\(e))"])
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler { [weak self] in
            while true {
                var cAddr = sockaddr_in()
                var cLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                let cfd = withUnsafeMutablePointer(to: &cAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.accept(fd, sa, &cLen)
                    }
                }
                if cfd < 0 { break }
                if !spawnDetachedThread(stackSize: 256 * 1024, body: { [weak self] in
                    self?.handleClient(cfd)
                }) {
                    Darwin.close(cfd)
                }
            }
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        source = src
        src.resume()
    }

    func stop() {
        source?.cancel()
        source = nil
    }

    private func handleClient(_ fd: Int32) {
        defer { Darwin.close(fd) }
        // Clear O_NONBLOCK inherited from the listening socket so multi-segment HTTP POST bodies block cleanly until SO_RCVTIMEO.
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var tv = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        guard let (method, path, body) = readRequest(fd) else { return }

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        switch (method, path) {
        case ("GET", "/healthz"):
            sendJSON(fd, status: 200, body: Data("{\"ok\":true,\"version\":\"\(TsubasaEngine.engineVersion)\"}".utf8))

        case ("GET", "/status"):
            if let data = try? encoder.encode(controller.status()) {
                sendJSON(fd, status: 200, body: data)
            }

        case ("GET", "/logs"):
            if let data = try? encoder.encode(controller.logs()) {
                sendJSON(fd, status: 200, body: data)
            }

        case ("POST", "/connect"):
            do {
                let req = try decoder.decode(DaemonConnectRequest.self, from: body)
                try controller.connect(req)
                if let data = try? encoder.encode(controller.status()) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/disconnect"):
            controller.disconnect()
            sendJSON(fd, status: 200, body: Data("{\"ok\":true}".utf8))

        case ("POST", "/mode"):
            do {
                let req = try decoder.decode(DaemonModeRequest.self, from: body)
                try controller.switchMode(req.mode)
                if let data = try? encoder.encode(controller.status()) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/policy"):
            do {
                let req = try decoder.decode(DaemonPolicyRequest.self, from: body)
                try controller.switchPolicy(req.policy)
                if let data = try? encoder.encode(controller.status()) {
                    sendJSON(fd, status: 200, body: data)
                }
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        case ("POST", "/rules"):
            do {
                let req = try decoder.decode(DaemonRulesRequest.self, from: body)
                guard let applied = SplitRules.shared.applyPackedBase64(req.packedBase64, version: req.version) else {
                    throw TsubasaEngineError.invalidConfig("规则数据校验失败")
                }
                sendJSON(fd, status: 200, body: Data("{\"ok\":true,\"version\":\"\(SplitRules.shared.ruleVersion)\",\"count\":\(applied)}".utf8))
            } catch {
                sendError(fd, status: 400, message: error.localizedDescription)
            }

        default:
            sendError(fd, status: 404, message: "not found")
        }
    }

    private func readRequest(_ fd: Int32) -> (String, String, Data)? {
        var raw = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        var headerEnd: Int?
        var contentLength = 0

        while raw.count < 131072 {
            let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
            if n < 0 {
                if errno == EINTR { continue }
                break
            }
            if n == 0 { break }
            raw.append(contentsOf: buf[0..<n])
            if headerEnd == nil, let range = raw.range(of: Data("\r\n\r\n".utf8)) {
                headerEnd = range.upperBound
                if let hdrStr = String(data: raw[..<range.lowerBound], encoding: .utf8) {
                    for line in hdrStr.components(separatedBy: "\r\n") {
                        if line.lowercased().hasPrefix("content-length:") {
                            let v = line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
                            contentLength = Int(v) ?? 0
                        }
                    }
                }
            }
            if let hEnd = headerEnd, raw.count >= hEnd + contentLength {
                break
            }
        }
        guard let hEnd = headerEnd,
              let hdrStr = String(data: raw[..<(hEnd - 4)], encoding: .utf8),
              let firstLine = hdrStr.components(separatedBy: "\r\n").first else { return nil }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]).uppercased()
        let path = String(parts[1]).split(separator: "?").first.map(String.init) ?? "/"
        let body = Data(raw[hEnd..<min(raw.count, hEnd + contentLength)])
        return (method, path, body)
    }

    private struct ErrorResponse: Encodable {
        let ok: Bool = false
        let error: String
    }

    private func sendError(_ fd: Int32, status: Int, message: String) {
        let body = (try? JSONEncoder().encode(ErrorResponse(error: message)))
            ?? Data("{\"ok\":false,\"error\":\"internal error\"}".utf8)
        sendJSON(fd, status: status, body: body)
    }

    private func sendJSON(_ fd: Int32, status: Int, body: Data) {
        let reason = status == 200 ? "OK" : (status == 400 ? "Bad Request" : "Not Found")
        let header = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(header.utf8)
        payload.append(body)
        payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < payload.count {
                let n = Darwin.send(fd, base.advanced(by: sent), payload.count - sent, 0)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    break
                }
                sent += n
            }
        }
    }
}

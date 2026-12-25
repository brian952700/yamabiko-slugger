import Darwin
import Foundation
import os
import SystemConfiguration
import TsubasaCore

/// Pure Swift macOS `utun` virtual interface & route manager.
///
/// Supports two instant-switchable operating modes on Apple's native XNU kernel TCP/IP stack:
/// 1. **Proxy Mode (一般/代理模式)**: Creates `utunX` with a `-ifscope utunX` scoped default route ONLY.
///    Normal macOS traffic is completely untouched; only sockets explicitly bound via `IP_BOUND_IF`
///    (our local SOCKS5/HTTP proxy & tunnel DNS resolver) route through the tunnel.
/// 2. **Global TUN Mode (全局 TUN 模式)**: Installs split-default routes (`0.0.0.0/1` + `128.0.0.0/1`)
///    into `utunX` with physical-gateway bypasses for the VPS endpoint and LAN subnets.
final class UTUNDevice: @unchecked Sendable {
    private static let utunControlName = "com.apple.net.utun_control"
    private static let sysprotoControl: Int32 = 2
    private static let afSysControl: UInt16 = 2
    private static let utunOptIfname: Int32 = 2
    // CTLIOCGINFO = _IOWR('N', 3, struct ctl_info) = 0xC0644E03
    private static let ctlIOCGInfo: UInt = 0xC064_4E03

    let fd: Int32
    let name: String
    let ifIndex: UInt32
    let tunIP: String
    let tunMask: String
    let tunNetwork: String
    let prefixLen: Int

    private let readSource: DispatchSourceRead
    private let queue: DispatchQueue
    private let refuser6 = Refuser6()
    private let linkOnly: LinkOnlyFilter

    private struct RouteState {
        var closed: Bool = false
        var globalEnabled: Bool = false
        var ruleRoutesEnabled: Bool = false
        var installedRuleCIDRs: [IPv4CIDR] = []
        var physGateway: String?
        var bypassServerIP: String?
        var modifiedNetworkService: String?
        var previousDNS: [String]?
    }
    private let stateLock = OSAllocatedUnfairLock(initialState: RouteState())

    init(
        tunAddrCIDR: String,
        mtu: Int,
        queue: DispatchQueue,
        onIPv4Packet: @escaping @Sendable ([Data]) -> Void
    ) throws {
        guard ControlInputValidator.isValidTunCIDR(tunAddrCIDR) else {
            throw NSError(domain: "UTUN", code: 1, userInfo: [NSLocalizedDescriptionKey: "无效的 TUN 地址配置"])
        }
        let parts = tunAddrCIDR.split(separator: "/")
        let ip = String(parts[0])
        let prefix = Int(parts[1]) ?? 24
        let mask = Self.prefixToMask(prefix)
        let net = Self.networkAddress(ip: ip, mask: mask)
        let peerIP = Self.gatewayPeerIP(network: net, localIP: ip)

        // 1. Open PF_SYSTEM control socket for utun
        let sock = Darwin.socket(PF_SYSTEM, SOCK_DGRAM, Self.sysprotoControl)
        guard sock >= 0 else {
            throw NSError(domain: "UTUN", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket(PF_SYSTEM) failed (errno=\(errno)); root privilege required"])
        }

        var info = ctl_info()
        withUnsafeMutableBytes(of: &info.ctl_name) { dst in
            let bytes = Array(Self.utunControlName.utf8)
            for i in 0..<min(bytes.count, dst.count - 1) {
                dst[i] = bytes[i]
            }
        }
        guard Darwin.ioctl(sock, Self.ctlIOCGInfo, &info) == 0 else {
            let e = errno
            Darwin.close(sock)
            throw NSError(domain: "UTUN", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "ioctl(CTLIOCGINFO) failed (errno=\(e))"])
        }

        var sc = sockaddr_ctl(
            sc_len: UInt8(MemoryLayout<sockaddr_ctl>.size),
            sc_family: UInt8(AF_SYSTEM),
            ss_sysaddr: Self.afSysControl,
            sc_id: info.ctl_id,
            sc_unit: 0, // kernel auto-assigns next free utunN
            sc_reserved: (0, 0, 0, 0, 0)
        )
        let rc = withUnsafePointer(to: &sc) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(sock, sa, socklen_t(MemoryLayout<sockaddr_ctl>.size))
            }
        }
        guard rc == 0 else {
            let e = errno
            Darwin.close(sock)
            throw NSError(domain: "UTUN", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "connect(utun_control) failed (errno=\(e)); root privilege required"])
        }

        var nameBuf = [CChar](repeating: 0, count: 64)
        var nameLen = socklen_t(nameBuf.count)
        guard Darwin.getsockopt(sock, Self.sysprotoControl, Self.utunOptIfname, &nameBuf, &nameLen) == 0 else {
            let e = errno
            Darwin.close(sock)
            throw NSError(domain: "UTUN", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "getsockopt(UTUN_OPT_IFNAME) failed (errno=\(e))"])
        }
        let ifName = String(cString: nameBuf)
        let idx = Darwin.if_nametoindex(ifName)
        guard idx > 0 else {
            Darwin.close(sock)
            throw NSError(domain: "UTUN", code: 2, userInfo: [NSLocalizedDescriptionKey: "if_nametoindex(\(ifName)) returned 0"])
        }

        // Non-blocking fd for DispatchSourceRead burst draining
        let flags = fcntl(sock, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
        }

        self.fd = sock
        self.name = ifName
        self.ifIndex = idx
        self.tunIP = ip
        self.tunMask = mask
        self.tunNetwork = net
        self.prefixLen = prefix
        self.queue = queue
        self.linkOnly = LinkOnlyFilter(tunAddrCIDR: tunAddrCIDR)

        // 2. Configure interface address, MTU, subnet route, and scoped default route for IP_BOUND_IF
        let effMTU = max(1200, min(1500, mtu))
        let cfgStatus = Self.runCmd("/sbin/ifconfig", [ifName, "inet", ip, peerIP, "netmask", mask, "mtu", "\(effMTU)", "up"])
        guard cfgStatus.code == 0 else {
            Darwin.close(sock)
            throw NSError(domain: "UTUN", code: Int(cfgStatus.code), userInfo: [NSLocalizedDescriptionKey: "ifconfig \(ifName) failed: \(cfgStatus.err)"])
        }
        _ = Self.runCmd("/sbin/route", ["-n", "add", "-net", "\(net)/\(prefix)", "-interface", ifName])
        // Scoped default route: ONLY used by sockets explicitly bound via IP_BOUND_IF (Proxy Mode)!
        _ = Self.runCmd("/sbin/route", ["-n", "add", "-net", "default", "-interface", ifName, "-ifscope", ifName])

        // 3. Start event-driven utun reader (strips 4-byte BE AF_INET header)
        let src = DispatchSource.makeReadSource(fileDescriptor: sock, queue: queue)
        self.readSource = src
        final class ReadBufferBox: @unchecked Sendable {
            var bytes = [UInt8](repeating: 0, count: 4096)
        }
        let readBufBox = ReadBufferBox()
        let refuser = self.refuser6
        let linkFilter = self.linkOnly
        src.setEventHandler {
            autoreleasepool {
                var batch: [Data] = []
                batch.reserveCapacity(32)
                for _ in 0..<64 {
                    let n = readBufBox.bytes.withUnsafeMutableBytes { raw in
                        Darwin.read(sock, raw.baseAddress, raw.count)
                    }
                    if n <= 4 { break }
                    guard readBufBox.bytes[0] == 0 && readBufBox.bytes[1] == 0 && readBufBox.bytes[2] == 0 else {
                        continue
                    }
                    let fam = readBufBox.bytes[3]
                    if fam == UInt8(AF_INET) {
                        let pkt = readBufBox.bytes.withUnsafeBytes { raw in
                            Data(bytes: raw.baseAddress!.advanced(by: 4), count: n - 4)
                        }
                        if linkFilter.shouldForwardOutbound(pkt) {
                            batch.append(pkt)
                        }
                    } else if fam == UInt8(AF_INET6) {
                        let pkt = readBufBox.bytes.withUnsafeBytes { raw in
                            Data(bytes: raw.baseAddress!.advanced(by: 4), count: n - 4)
                        }
                        guard linkFilter.shouldForwardOutbound(pkt) else { continue }
                        if let reply = refuser.refuse(pkt) {
                            var hdr6: [UInt8] = [0, 0, 0, UInt8(AF_INET6)]
                            reply.withUnsafeBytes { raw in
                                guard let base = raw.baseAddress else { return }
                                hdr6.withUnsafeMutableBytes { hdrRaw in
                                    var iov = [
                                        iovec(iov_base: hdrRaw.baseAddress, iov_len: 4),
                                        iovec(iov_base: UnsafeMutableRawPointer(mutating: base), iov_len: reply.count),
                                    ]
                                    _ = Darwin.writev(sock, &iov, 2)
                                }
                            }
                        }
                    }
                }
                if !batch.isEmpty {
                    onIPv4Packet(batch)
                }
            }
        }
        src.setCancelHandler {
            Darwin.close(sock)
        }
        src.resume()
    }

    /// Writes decoded IPv4 packets from `TsubasaEngine` into `utun` with 4-byte BE `AF_INET` header.
    func writeIPv4Packets(_ packets: [Data]) {
        let isClosed = stateLock.withLock { $0.closed }
        guard !isClosed else { return }
        var hdr: [UInt8] = [0, 0, 0, UInt8(AF_INET)]
        for pkt in packets {
            guard !pkt.isEmpty, pkt.count <= 4096 else { continue }
            pkt.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                hdr.withUnsafeMutableBytes { hdrRaw in
                    var iov = [
                        iovec(iov_base: hdrRaw.baseAddress, iov_len: 4),
                        iovec(iov_base: UnsafeMutableRawPointer(mutating: base), iov_len: pkt.count),
                    ]
                    _ = Darwin.writev(fd, &iov, 2)
                }
            }
        }
    }

    private static let globalBypassSubnets = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "198.18.0.0/15",
        "224.0.0.0/4",
    ]

    /// Live-switches between Proxy Mode (scoped route only) and Global TUN Mode (system-wide split default routes),
    /// and supports live-toggling Rule Mode (`ruleMode`) bypass routes + Smart-DNS without tearing down `utun`.
    func setGlobalTUN(enabled: Bool, serverHost: String, dnsServers: [String], ruleMode: Bool = true) throws {
        if enabled {
            guard ControlInputValidator.isValidHost(serverHost) else {
                throw NSError(domain: "UTUN", code: 11, userInfo: [NSLocalizedDescriptionKey: "无效的服务器主机名"])
            }
            guard dnsServers.allSatisfy({ ControlInputValidator.isValidIPv4($0) }) else {
                throw NSError(domain: "UTUN", code: 12, userInfo: [NSLocalizedDescriptionKey: "无效的 DNS 服务器地址"])
            }
        }
        let cur = stateLock.withLock { ($0.globalEnabled, $0.ruleRoutesEnabled, $0.physGateway, $0.modifiedNetworkService, $0.installedRuleCIDRs) }
        if enabled == cur.0 {
            if enabled && ruleMode != cur.1, let gw = cur.2 {
                // Live-toggle rule bypass routes & system DNS while staying in TUN mode.
                if ruleMode {
                    let cidrs = SplitRules.shared.bypassCIDRs(maxPrefixLen: 32)
                    Self.applyBulkRoutesViaPFRoute(cidrs: cidrs, gatewayIP: gw, add: true)
                    let vdns = SplitRules.virtualDNSIP(for: "\(tunIP)/\(prefixLen)")
                    if let svc = cur.3 {
                        _ = Self.runCmd("/usr/sbin/networksetup", ["-setdnsservers", svc, vdns])
                    }
                    stateLock.withLock { st in
                        st.ruleRoutesEnabled = true
                        st.installedRuleCIDRs = cidrs
                    }
                } else {
                    if !cur.4.isEmpty {
                        Self.applyBulkRoutesViaPFRoute(cidrs: cur.4, gatewayIP: gw, add: false)
                    }
                    let targetDNS = dnsServers.isEmpty ? ["1.1.1.1", "8.8.8.8"] : dnsServers
                    if let svc = cur.3 {
                        _ = Self.runCmd("/usr/sbin/networksetup", ["-setdnsservers", svc] + targetDNS)
                    }
                    stateLock.withLock { st in
                        st.ruleRoutesEnabled = false
                        st.installedRuleCIDRs = []
                    }
                }
            }
            return
        }

        if enabled {
            let serverIP = Self.resolveIPv4Literal(serverHost)
            guard let gw = Self.detectDefaultGateway() else {
                throw NSError(domain: "UTUN", code: 10, userInfo: [NSLocalizedDescriptionKey: "无法检测当前物理默认网关，无法开启全局 TUN"])
            }
            let primarySvc = Self.primaryNetworkService()
            if let serverIP {
                _ = Self.runCmd("/sbin/route", ["-n", "delete", "-host", serverIP])
                _ = Self.runCmd("/sbin/route", ["-n", "add", "-host", serverIP, gw])
            }
            for lan in Self.globalBypassSubnets {
                _ = Self.runCmd("/sbin/route", ["-n", "add", "-net", lan, gw])
            }
            var ruleCIDRs: [IPv4CIDR] = []
            if ruleMode {
                ruleCIDRs = SplitRules.shared.bypassCIDRs(maxPrefixLen: 32)
                Self.applyBulkRoutesViaPFRoute(cidrs: ruleCIDRs, gatewayIP: gw, add: true)
            }
            // Ensure tunnel virtual subnet stays bound to utunX (more specific /24 overrides 10.0.0.0/8).
            _ = Self.runCmd("/sbin/route", ["-n", "change", "-net", "\(tunNetwork)/\(prefixLen)", "-interface", name])
            _ = Self.runCmd("/sbin/route", ["-n", "add", "-net", "0.0.0.0/1", "-interface", name])
            _ = Self.runCmd("/sbin/route", ["-n", "add", "-net", "128.0.0.0/1", "-interface", name])
            // Sink global IPv6 traffic into utunX so Refuser6 returns instant TCPv6 RST / ICMPv6 Unreachable
            // and macOS Happy Eyeballs falls back to IPv4 in <1 ms instead of leaking or stalling on IPv6.
            _ = Self.runCmd("/sbin/ifconfig", [name, "inet6", "fd00:10:9::2/64", "up"])
            _ = Self.runCmd("/sbin/route", ["-n", "add", "-inet6", "::/1", "-interface", name])
            _ = Self.runCmd("/sbin/route", ["-n", "add", "-inet6", "8000::/1", "-interface", name])

            // Update DNS on primary network service: virtual Smart-DNS in Rule Mode, remote DNS in Global Mode.
            let targetDNS = ruleMode
                ? [SplitRules.virtualDNSIP(for: "\(tunIP)/\(prefixLen)")]
                : (dnsServers.isEmpty ? ["1.1.1.1", "8.8.8.8"] : dnsServers)
            let (svc, prevDNS) = Self.applyTunnelDNS(service: primarySvc, servers: targetDNS)

            let finalRuleCIDRs = ruleCIDRs
            stateLock.withLock { st in
                st.globalEnabled = true
                st.ruleRoutesEnabled = ruleMode
                st.installedRuleCIDRs = finalRuleCIDRs
                st.physGateway = gw
                st.bypassServerIP = serverIP
                st.modifiedNetworkService = svc
                st.previousDNS = prevDNS
            }
        } else {
            teardownGlobalRoutes()
        }
    }

    /// Refreshes physical gateway bypass routes when macOS switches Wi-Fi <-> Hotspot / Ethernet while in TUN mode.
    func refreshPhysicalGatewayIfNeeded(serverHost: String, dnsServers: [String]) {
        let cur = stateLock.withLock { ($0.globalEnabled, $0.ruleRoutesEnabled, $0.physGateway) }
        guard cur.0 else { return }
        guard let newGW = Self.detectDefaultGateway(), !newGW.isEmpty, newGW != cur.2 else { return }
        teardownGlobalRoutes()
        try? setGlobalTUN(enabled: true, serverHost: serverHost, dnsServers: dnsServers, ruleMode: cur.1)
    }

    func close() {
        teardownGlobalRoutes()
        let shouldCancel = stateLock.withLock { st -> Bool in
            if st.closed { return false }
            st.closed = true
            return true
        }
        if shouldCancel {
            _ = Self.runCmd("/sbin/route", ["-n", "delete", "-net", "default", "-interface", name, "-ifscope", name])
            _ = Self.runCmd("/sbin/route", ["-n", "delete", "-net", "\(tunNetwork)/\(prefixLen)", "-interface", name])
            readSource.cancel()
        }
    }

    private func teardownGlobalRoutes() {
        let info = stateLock.withLock { st -> (Bool, String?, String?, String?, [String]?, [IPv4CIDR]) in
            let was = st.globalEnabled
            let gw = st.physGateway
            let sip = st.bypassServerIP
            let svc = st.modifiedNetworkService
            let prev = st.previousDNS
            let ruleCIDRs = st.installedRuleCIDRs
            st.globalEnabled = false
            st.ruleRoutesEnabled = false
            st.installedRuleCIDRs = []
            st.physGateway = nil
            st.bypassServerIP = nil
            st.modifiedNetworkService = nil
            st.previousDNS = nil
            return (was, gw, sip, svc, prev, ruleCIDRs)
        }
        guard info.0 else { return }
        _ = Self.runCmd("/sbin/route", ["-n", "delete", "-net", "0.0.0.0/1", "-interface", name])
        _ = Self.runCmd("/sbin/route", ["-n", "delete", "-net", "128.0.0.0/1", "-interface", name])
        _ = Self.runCmd("/sbin/route", ["-n", "delete", "-inet6", "::/1", "-interface", name])
        _ = Self.runCmd("/sbin/route", ["-n", "delete", "-inet6", "8000::/1", "-interface", name])
        if let gw = info.1 {
            if !info.5.isEmpty {
                Self.applyBulkRoutesViaPFRoute(cidrs: info.5, gatewayIP: gw, add: false)
            }
            for lan in Self.globalBypassSubnets {
                _ = Self.runCmd("/sbin/route", ["-n", "delete", "-net", lan, gw])
            }
        }
        if let sip = info.2 {
            _ = Self.runCmd("/sbin/route", ["-n", "delete", "-host", sip])
        }
        if let svc = info.3 {
            Self.restoreDNS(service: svc, previous: info.4)
        }
    }

    /// Millisecond-fast BSD `PF_ROUTE` bulk route installation/removal (avoids forking `/sbin/route` 4,000+ times).
    private static func applyBulkRoutesViaPFRoute(cidrs: [IPv4CIDR], gatewayIP: String, add: Bool) {
        guard let gwHost = SplitRules.parseIPv4HostOrder(gatewayIP) else { return }
        let sock = Darwin.socket(PF_ROUTE, SOCK_RAW, AF_INET)
        guard sock >= 0 else { return }
        defer { Darwin.close(sock) }

        // Disable kernel loopback echo on this routing socket so bulk writes never stall.
        var off: Int32 = 0
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_USELOOPBACK, &off, socklen_t(MemoryLayout<Int32>.size))

        let hdrSize = MemoryLayout<rt_msghdr>.size
        let saSize = MemoryLayout<sockaddr_in>.size // 16 bytes (already 4-byte aligned on Darwin)
        let totalLen = hdrSize + saSize * 3
        var buf = [UInt8](repeating: 0, count: totalLen)
        let pid = getpid()

        var gw = sockaddr_in()
        gw.sin_len = UInt8(saSize)
        gw.sin_family = sa_family_t(AF_INET)
        gw.sin_addr = in_addr(s_addr: gwHost.bigEndian)

        var seq: Int32 = 1
        for cidr in cidrs {
            var dst = sockaddr_in()
            dst.sin_len = UInt8(saSize)
            dst.sin_family = sa_family_t(AF_INET)
            dst.sin_addr = in_addr(s_addr: cidr.network.bigEndian)

            var mask = sockaddr_in()
            mask.sin_len = UInt8(saSize)
            mask.sin_family = sa_family_t(AF_INET)
            mask.sin_addr = in_addr(s_addr: cidr.mask.bigEndian)

            var hdr = rt_msghdr()
            hdr.rtm_msglen = UInt16(totalLen)
            hdr.rtm_version = UInt8(RTM_VERSION)
            hdr.rtm_type = UInt8(add ? RTM_ADD : RTM_DELETE)
            hdr.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC
            hdr.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK
            hdr.rtm_pid = pid
            hdr.rtm_seq = seq
            seq &+= 1

            buf.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return }
                memcpy(base, &hdr, hdrSize)
                memcpy(base.advanced(by: hdrSize), &dst, saSize)
                memcpy(base.advanced(by: hdrSize + saSize), &gw, saSize)
                memcpy(base.advanced(by: hdrSize + saSize * 2), &mask, saSize)
                _ = Darwin.write(sock, base, totalLen)
            }
        }
    }

    // MARK: - System Routing & Network Helpers

    private static func isPhysicalInterface(_ iface: String) -> Bool {
        let ignored = ["utun", "lo", "gif", "stf", "awdl", "llw", "anpi", "ipsec", "ppp", "bridge"]
        return !iface.isEmpty && !ignored.contains(where: { iface.hasPrefix($0) })
    }

    private static func isIPv4Literal(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    /// Instant, zero-subprocess lookup of the active physical IPv4 gateway, interface, and macOS service name
    /// via `SCDynamicStore`. Immune to both VPN `utun` default routes and 4,500+ CN bypass routes in the routing table.
    private static func queryPhysicalNetworkViaSCDynamicStore() -> (gateway: String, iface: String, serviceName: String?)? {
        guard let store = SCDynamicStoreCreate(nil, "com.yamabiko.daemon" as CFString, nil, nil) else {
            return nil
        }

        var orderedUUIDs: [String] = []
        var seen = Set<String>()
        if let globalSetup = SCDynamicStoreCopyValue(store, "Setup:/Network/Global/IPv4" as CFString) as? [String: Any],
           let order = globalSetup["ServiceOrder"] as? [String] {
            for u in order where seen.insert(u).inserted {
                orderedUUIDs.append(u)
            }
        }
        if let stateKeys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/IPv4" as CFString) as? [String] {
            let prefix = "State:/Network/Service/"
            let suffix = "/IPv4"
            for key in stateKeys where key.hasPrefix(prefix) && key.hasSuffix(suffix) {
                let u = String(key.dropFirst(prefix.count).dropLast(suffix.count))
                if !u.isEmpty, seen.insert(u).inserted {
                    orderedUUIDs.append(u)
                }
            }
        }

        for uuid in orderedUUIDs {
            guard let ipv4 = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(uuid)/IPv4" as CFString) as? [String: Any],
                  let iface = ipv4["InterfaceName"] as? String,
                  let router = ipv4["Router"] as? String,
                  isPhysicalInterface(iface),
                  isIPv4Literal(router) else {
                continue
            }
            let setup = SCDynamicStoreCopyValue(store, "Setup:/Network/Service/\(uuid)" as CFString) as? [String: Any]
            let svcName = setup?["UserDefinedName"] as? String
            return (router, iface, svcName)
        }
        return nil
    }

    /// Finds the underlying physical default IPv4 gateway & interface even when a virtual VPN `utun` holds the top `default` route.
    private static func detectPhysicalDefaultRoute() -> (gateway: String, iface: String)? {
        if let sc = queryPhysicalNetworkViaSCDynamicStore() {
            return (sc.gateway, sc.iface)
        }
        let netstat = runCmd("/usr/sbin/netstat", ["-rn", "-f", "inet"])
        if netstat.code == 0 {
            for line in netstat.out.components(separatedBy: .newlines) {
                let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                if parts.count >= 4, parts[0] == "default" {
                    let gw = String(parts[1])
                    let iface = String(parts[3])
                    if isPhysicalInterface(iface), isIPv4Literal(gw) {
                        return (gw, iface)
                    }
                }
            }
        }
        let res = runCmd("/sbin/route", ["-n", "get", "default"])
        guard res.code == 0 else { return nil }
        var gw: String?
        var iface: String?
        for line in res.out.components(separatedBy: .newlines) {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("gateway:") {
                gw = t.dropFirst("gateway:".count).trimmingCharacters(in: .whitespaces)
            } else if t.hasPrefix("interface:") {
                iface = t.dropFirst("interface:".count).trimmingCharacters(in: .whitespaces)
            }
        }
        if let gw, let iface, !gw.isEmpty, isPhysicalInterface(iface) {
            return (gw, iface)
        }
        return nil
    }

    private static func detectDefaultGateway() -> String? {
        detectPhysicalDefaultRoute()?.gateway
    }

    private static func resolveIPv4Literal(_ host: String) -> String? {
        var addr = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) {
            return host
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        return first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            var ip = sin.pointee.sin_addr
            guard inet_ntop(AF_INET, &ip, &buf, socklen_t(buf.count)) != nil else { return nil }
            return String(cString: buf)
        }
    }

    private static func applyTunnelDNS(service svc: String?, servers: [String]) -> (String?, [String]?) {
        guard let svc else { return (nil, nil) }
        let cur = runCmd("/usr/sbin/networksetup", ["-getdnsservers", svc])
        var prev: [String]? = nil
        if cur.code == 0 {
            let lines = cur.out.components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            if lines.first?.contains("There aren't any DNS Servers") == true {
                prev = []
            } else {
                prev = lines
            }
        }
        _ = runCmd("/usr/sbin/networksetup", ["-setdnsservers", svc] + servers)
        return (svc, prev)
    }

    private static func restoreDNS(service: String, previous: [String]?) {
        if let prev = previous, !prev.isEmpty {
            _ = runCmd("/usr/sbin/networksetup", ["-setdnsservers", service] + prev)
        } else {
            _ = runCmd("/usr/sbin/networksetup", ["-setdnsservers", service, "Empty"])
        }
    }

    private static func primaryNetworkService() -> String? {
        if let svc = queryPhysicalNetworkViaSCDynamicStore()?.serviceName, !svc.isEmpty {
            return svc
        }
        guard let iface = detectPhysicalDefaultRoute()?.iface, !iface.isEmpty else { return nil }
        let order = runCmd("/usr/sbin/networksetup", ["-listnetworkserviceorder"])
        var lastService: String?
        for line in order.out.components(separatedBy: .newlines) {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("(") && !t.contains("Hardware Port:") {
                if let close = t.firstIndex(of: ")") {
                    lastService = String(t[t.index(after: close)...]).trimmingCharacters(in: .whitespaces)
                }
            } else if t.contains("Device: \(iface))") {
                return lastService
            }
        }
        return nil
    }

    private static func prefixToMask(_ prefix: Int) -> String {
        let p = max(0, min(32, prefix))
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    private static func networkAddress(ip: String, mask: String) -> String {
        var ipAddr = in_addr()
        var maskAddr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &ipAddr) == 1 }),
              mask.withCString({ inet_pton(AF_INET, $0, &maskAddr) == 1 }) else {
            return "10.9.0.0"
        }
        let net = UInt32(bigEndian: ipAddr.s_addr) & UInt32(bigEndian: maskAddr.s_addr)
        return "\((net >> 24) & 0xFF).\((net >> 16) & 0xFF).\((net >> 8) & 0xFF).\(net & 0xFF)"
    }

    private static func gatewayPeerIP(network: String, localIP: String) -> String {
        var netAddr = in_addr()
        guard network.withCString({ inet_pton(AF_INET, $0, &netAddr) == 1 }) else { return "10.9.0.1" }
        let base = UInt32(bigEndian: netAddr.s_addr)
        let candidate = base | 1
        let gwStr = "\((candidate >> 24) & 0xFF).\((candidate >> 16) & 0xFF).\((candidate >> 8) & 0xFF).\(candidate & 0xFF)"
        if gwStr != localIP { return gwStr }
        let alt = base | 2
        return "\((alt >> 24) & 0xFF).\((alt >> 16) & 0xFF).\((alt >> 8) & 0xFF).\(alt & 0xFF)"
    }

    @discardableResult
    static func runCmd(_ path: String, _ args: [String]) -> (code: Int32, out: String, err: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
        } catch {
            return (-1, "", error.localizedDescription)
        }
        // Drain stdout and stderr concurrently BEFORE waitUntilExit() so outputs exceeding the
        // 64 KB macOS pipe buffer (e.g., `netstat -rn` with 4,500+ CN bypass routes) never deadlock.
        let outBox = OSAllocatedUnfairLock(initialState: Data())
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            let data = outPipe.fileHandleForReading.readDataToEndOfFile()
            outBox.withLock { $0 = data }
            group.leave()
        }
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        group.wait()
        proc.waitUntilExit()
        let out = String(data: outBox.withLock { $0 }, encoding: .utf8) ?? ""
        let err = String(data: errData, encoding: .utf8) ?? ""
        return (proc.terminationStatus, out, err)
    }
}

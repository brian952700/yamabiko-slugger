import Darwin
import Foundation
import Network
import NetworkExtension
import os
import TsubasaCore

/// Pure Swift `NEPacketTunnelProvider` powered directly by `TsubasaCore`.
/// Zero Go runtime, zero CGO bridging overhead, ~6-10 MiB steady-state RSS
/// (leaving ~40+ MiB Jetsam headroom under iOS's 50 MiB extension ceiling).
public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let maxWriteBatch = 32
    private static let cachedIPv4Protocols: [NSNumber] = Array(repeating: NSNumber(value: AF_INET), count: maxWriteBatch)

    /// Derived dynamically from the extension's signed bundle ID (`<main>.tunnel`) so any
    /// re-signed IPA works across arbitrary Bundle IDs without hardcoded identifiers.
    private static let extensionBundleID = Bundle.main.bundleIdentifier ?? "com.theslugger.yamabiko.tunnel"
    private static let mainBundleID: String = {
        if extensionBundleID.hasSuffix(".tunnel") {
            return String(extensionBundleID.dropLast(".tunnel".count))
        }
        return extensionBundleID
    }()

    private let engine = TsubasaEngine()
    private let refuser6 = Refuser6()
    private let tunnelQueue = DispatchQueue(label: "\(mainBundleID).packet-tunnel", qos: .userInitiated)
    private let logger = Logger(subsystem: extensionBundleID, category: "PacketTunnel")
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    private let stoppingLock = OSAllocatedUnfairLock<Bool>(initialState: false)
    private let dnsInterceptorLock = OSAllocatedUnfairLock<PacketDNSInterceptor?>(initialState: nil)
    private let dataplaneFilterLock = OSAllocatedUnfairLock<(linkOnly: LinkOnlyFilter, allowHTTP3: Bool)>(
        initialState: (LinkOnlyFilter(tunAddrCIDR: "10.9.0.42/24"), false)
    )
    private var pathObservation: NSKeyValueObservation?
    private var nwPathMonitor: NWPathMonitor?
    private var lastNWPathSig: String = ""
    private var lastNEPathSig: String = ""

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let configJSON = proto.providerConfiguration?["config"] as? String,
              let configData = configJSON.data(using: .utf8),
              let config = try? decoder.decode(TunnelConfig.self, from: configData) else {
            completionHandler(makeError(code: 1001, message: "缺少有效的隧道配置"))
            return
        }

        guard let endpoint = ServerEndpoint.parse(config.server) else {
            completionHandler(makeError(code: 1003, message: "服务器地址格式无效"))
            return
        }

        // Apply any cached/updated rule pack passed from the Main App before building routes.
        if let rulesB64 = proto.providerConfiguration?["rules_b64"] as? String, !rulesB64.isEmpty {
            let rulesVer = (proto.providerConfiguration?["rules_ver"] as? String) ?? ""
            _ = SplitRules.shared.applyPackedBase64(rulesB64, version: rulesVer)
        }

        let settings = buildNetworkSettings(config: config, serverHost: endpoint.host)
        logger.info("startTunnel server=\(config.server, privacy: .private) tun=\(config.tunAddr, privacy: .public) mtu=\(config.tunMTU) policy=\(config.routingPolicy, privacy: .public)")

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                completionHandler(error)
                return
            }

            self.stoppingLock.withLock { $0 = false }

            self.tunnelQueue.async {
                do {
                    let prevInt = self.dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
                        let old = cur
                        cur = nil
                        return old
                    }
                    prevInt?.stop()

                    self.dataplaneFilterLock.withLock {
                        $0 = (LinkOnlyFilter(tunAddrCIDR: config.tunAddr), config.allowHTTP3)
                    }

                    if config.isRuleMode {
                        let vdns = SplitRules.virtualDNSIP(for: config.tunAddr)
                        let remoteDNS = config.dns.first ?? "1.1.1.1"
                        let interceptor = PacketDNSInterceptor(
                            virtualDNS: vdns,
                            remoteDNS: remoteDNS,
                            strictPrivacyDNS: config.strictPrivacyDNS,
                            suppressHTTPSSVCB: !config.allowHTTP3,
                            sendToTunnel: { [weak self] pkt in
                                self?.engine.pushPackets([pkt])
                            },
                            deliverToTUN: { [weak self] pkts in
                                self?.writePacketsToFlow(pkts)
                            }
                        )
                        self.dnsInterceptorLock.withLock { $0 = interceptor }
                    }

                    try self.engine.start(config: config) { [weak self] packets in
                        guard let self else { return }
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let delivered = interceptor?.interceptInbound(packets) ?? packets
                        self.writePacketsToFlow(delivered)
                    }
                    self.startObservingDefaultPath()
                    self.startReadingPackets()
                    completionHandler(nil)
                } catch {
                    self.logger.error("engine.start failed: \(error.localizedDescription, privacy: .public)")
                    completionHandler(self.makeError(code: 1002, message: error.localizedDescription))
                }
            }
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("stopTunnel reason=\(reason.rawValue)")
        stoppingLock.withLock { $0 = true }
        let oldInt = dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
            let old = cur
            cur = nil
            return old
        }
        oldInt?.stop()
        pathObservation?.invalidate()
        pathObservation = nil
        nwPathMonitor?.cancel()
        nwPathMonitor = nil
        lastNWPathSig = ""
        lastNEPathSig = ""

        tunnelQueue.async { [weak self] in
            self?.engine.stop()
            completionHandler()
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        tunnelQueue.async { [weak self] in
            self?.engine.handleSleep()
            completionHandler()
        }
    }

    public override func wake() {
        tunnelQueue.async { [weak self] in
            self?.engine.handleWake()
        }
    }

    /// Split lightweight IPC:
    /// - `"status"` (or empty): compact `TelemetrySnapshot` JSON (~400 B, no log array)
    /// - `"logs"`: `LogsSnapshot` JSON (fetched on-demand when Diagnostics Logs is opened)
    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        let cmd = String(data: messageData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased() ?? "status"

        tunnelQueue.async { [weak self] in
            guard let self else {
                completionHandler(nil)
                return
            }
            if cmd == "logs" {
                let data = try? self.encoder.encode(self.engine.logsSnapshot())
                completionHandler(data)
            } else {
                let data = try? self.encoder.encode(self.engine.telemetrySnapshot())
                completionHandler(data)
            }
        }
    }

    // MARK: - Packet I/O (Direct Swift Array — Zero CGO Copy)

    private func startReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let stopping = self.stoppingLock.withLock { $0 }
            guard !stopping else { return }

            autoreleasepool {
                let (linkOnly, allowHTTP3) = self.dataplaneFilterLock.withLock { $0 }
                let refuseHTTP3 = !allowHTTP3 && self.engine.streamsAvailable
                var ipv4: [Data] = []
                var vnReplies4: [Data] = []
                var ipv6Rejects: [Data] = []
                ipv4.reserveCapacity(packets.count)
                for i in 0..<packets.count {
                    let pkt = packets[i]
                    guard linkOnly.shouldForwardOutbound(pkt) else { continue }
                    let proto = protocols[i].int32Value
                    if proto == AF_INET {
                        if refuseHTTP3, let vn = HTTP3Refuser.refuse(pkt) {
                            vnReplies4.append(vn)
                        } else {
                            ipv4.append(pkt)
                        }
                    } else if proto == AF_INET6 {
                        if let reply = self.refuser6.refuse(pkt) {
                            ipv6Rejects.append(reply)
                        }
                    }
                }
                if !vnReplies4.isEmpty {
                    self.writePacketsToFlow(vnReplies4)
                }
                if !ipv6Rejects.isEmpty {
                    let protos = Array(repeating: NSNumber(value: AF_INET6), count: ipv6Rejects.count)
                    self.packetFlow.writePackets(ipv6Rejects, withProtocols: protos)
                }
                if !ipv4.isEmpty {
                    let interceptor = self.dnsInterceptorLock.withLock { $0 }
                    let forward = interceptor?.interceptOutbound(ipv4) ?? ipv4
                    if !forward.isEmpty {
                        self.engine.pushPackets(forward)
                    }
                }
            }
            self.startReadingPackets()
        }
    }

    private func writePacketsToFlow(_ packets: [Data]) {
        let count = packets.count
        guard count > 0 else { return }
        let stopping = stoppingLock.withLock { $0 }
        guard !stopping else { return }

        autoreleasepool {
            if count <= Self.maxWriteBatch {
                let protos = count == Self.maxWriteBatch
                    ? Self.cachedIPv4Protocols
                    : Array(Self.cachedIPv4Protocols.prefix(count))
                packetFlow.writePackets(packets, withProtocols: protos)
            } else {
                var offset = 0
                while offset < count {
                    let end = min(offset + Self.maxWriteBatch, count)
                    let chunk = Array(packets[offset..<end])
                    let n = end - offset
                    let protos = n == Self.maxWriteBatch
                        ? Self.cachedIPv4Protocols
                        : Array(Self.cachedIPv4Protocols.prefix(n))
                    packetFlow.writePackets(chunk, withProtocols: protos)
                    offset = end
                }
            }
        }
    }

    // MARK: - Wi-Fi <-> 5G Network Path Transition Observer

    private func startObservingDefaultPath() {
        // 1. Primary: NWPathMonitor detects exact interface transitions (en0 <-> pdp_ip0, Wi-Fi <-> Wi-Fi, 5G IP handoff).
        nwPathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let ifaces = path.availableInterfaces
                    .filter { $0.type != .other && $0.type != .loopback }
                    .map { "\($0.name):\($0.type)" }
                    .joined(separator: ",")
                let sig = "\(path.status)|\(path.isExpensive)|\(ifaces)"
                let prev = self.lastNWPathSig
                self.lastNWPathSig = sig
                guard !prev.isEmpty, prev != sig, path.status == .satisfied else { return }
                self.logger.info("NWPath changed (\(prev, privacy: .public) -> \(sig, privacy: .public)) -> make-before-break reconnect")
                self.engine.handleNetworkPathChange()
            }
        }
        monitor.start(queue: tunnelQueue)
        nwPathMonitor = monitor

        // 2. Secondary: NEPacketTunnelProvider defaultPath KVO catches edge transitions missed by NWPathMonitor.
        pathObservation?.invalidate()
        if let cur = defaultPath {
            lastNEPathSig = "\(cur.status.rawValue)|\(cur.isExpensive)|\(cur.isConstrained)"
        }
        pathObservation = observe(\.defaultPath, options: [.new]) { [weak self] _, change in
            guard let self, let newPath = change.newValue ?? nil else { return }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let sig = "\(newPath.status.rawValue)|\(newPath.isExpensive)|\(newPath.isConstrained)"
                let prev = self.lastNEPathSig
                self.lastNEPathSig = sig
                guard !prev.isEmpty, prev != sig, newPath.status == .satisfied else { return }
                self.engine.handleNetworkPathChange()
            }
        }
    }

    // MARK: - Virtual Interface & Routing Settings

    private func buildNetworkSettings(config: TunnelConfig, serverHost: String) -> NEPacketTunnelNetworkSettings {
        let parts = config.tunAddr.split(separator: "/")
        let tunIP = parts.first.map(String.init) ?? "10.9.0.42"
        let prefixLen = parts.count == 2 ? (Int(parts[1]) ?? 24) : 24
        let tunMask = prefixToSubnetMask(prefixLen)
        let tunNet = networkAddress(ip: tunIP, mask: tunMask)
        let mtu = (config.tunMTU >= 1200 && config.tunMTU <= 1500) ? config.tunMTU : 1280
        let dnsServers = config.dns.isEmpty ? ["1.1.1.1", "8.8.8.8"] : config.dns

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: serverHost)
        settings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: [tunIP], subnetMasks: [tunMask])
        ipv4.includedRoutes = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: tunNet, subnetMask: tunMask),
        ]

        // Keep loopback, LAN, link-local, and VPS endpoint outside the tunnel to prevent routing loops.
        // Subtract `tunNet/prefixLen` (e.g. 10.9.0.0/24) cleanly out of any containing private block
        // (e.g. 10.0.0.0/8) so iOS `NEIPv4Settings` NEVER has overlapping included & excluded routes
        // on `10.x.x.x` campus/enterprise Wi-Fi networks (which could hijack virtual DNS `10.9.0.254`).
        let tunNetU32 = ipv4HostOrder(tunNet) ?? 0x0A09_0000
        let privateLANs: [(UInt32, Int)] = [
            (0x7F00_0000, 8),  // 127.0.0.0/8
            (0x0A00_0000, 8),  // 10.0.0.0/8
            (0xA9FE_0000, 16), // 169.254.0.0/16
            (0xAC10_0000, 12), // 172.16.0.0/12
            (0xC0A8_0000, 16), // 192.168.0.0/16
            (0xE000_0000, 4),  // 224.0.0.0/4 multicast (linkOnly)
        ]
        var excluded: [NEIPv4Route] = []
        for (lanNet, lanPrefix) in privateLANs {
            for (subNet, subPrefix) in subtractCIDR(baseNet: lanNet, basePrefix: lanPrefix, excludeNet: tunNetU32, excludePrefix: prefixLen) {
                excluded.append(NEIPv4Route(destinationAddress: ipv4String(subNet), subnetMask: prefixToSubnetMask(subPrefix)))
            }
        }
        if isIPv4Literal(serverHost) {
            excluded.append(NEIPv4Route(destinationAddress: serverHost, subnetMask: "255.255.255.255"))
        }
        if config.isRuleMode {
            // Zero-false-positive <= /18 prefix subset (~1,106 routes, 98.2% coverage) stays well within
            // iOS NEPacketTunnelProvider's 50 MiB Jetsam & XPC route ceiling while keeping direct traffic native.
            let bypass = SplitRules.shared.bypassCIDRs(maxPrefixLen: 18)
            excluded.reserveCapacity(excluded.count + bypass.count)
            for cidr in bypass {
                excluded.append(NEIPv4Route(destinationAddress: cidr.addressString, subnetMask: cidr.maskString))
            }
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        // Claim IPv6 default route into utun and answer with instant ICMPv6 Unreachable (<1 ms)
        // so dual-stack Wi-Fi networks with blackholed/filtered IPv6 (e.g. CERNET `2001:da8::`)
        // never leak or stall Happy Eyeballs — matching Shadowrocket/Surge IPv4-tunnel behavior.
        let ipv6 = NEIPv6Settings(addresses: ["fd00:10:9::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        ipv6.excludedRoutes = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
        ]
        settings.ipv6Settings = ipv6

        let activeDNS = config.isRuleMode
            ? [SplitRules.virtualDNSIP(for: config.tunAddr)]
            : dnsServers
        let dns = NEDNSSettings(servers: activeDNS)
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        return settings
    }

    private func prefixToSubnetMask(_ prefix: Int) -> String {
        let p = max(0, min(32, prefix))
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    private func networkAddress(ip: String, mask: String) -> String {
        var ipAddr = in_addr()
        var maskAddr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &ipAddr) == 1 }),
              mask.withCString({ inet_pton(AF_INET, $0, &maskAddr) == 1 }) else {
            return "10.9.0.0"
        }
        let net = UInt32(bigEndian: ipAddr.s_addr) & UInt32(bigEndian: maskAddr.s_addr)
        return "\((net >> 24) & 0xFF).\((net >> 16) & 0xFF).\((net >> 8) & 0xFF).\(net & 0xFF)"
    }

    private func isIPv4Literal(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private func ipv4HostOrder(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    private func ipv4String(_ v: UInt32) -> String {
        "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
    }

    private func subtractCIDR(
        baseNet: UInt32,
        basePrefix: Int,
        excludeNet: UInt32,
        excludePrefix: Int
    ) -> [(net: UInt32, prefix: Int)] {
        let baseMask: UInt32 = basePrefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - basePrefix))
        let normBase = baseNet & baseMask
        guard excludePrefix > basePrefix, excludePrefix <= 32,
              (excludeNet & baseMask) == normBase else {
            return [(normBase, basePrefix)]
        }
        var out: [(UInt32, Int)] = []
        var cur = normBase
        for p in basePrefix..<excludePrefix {
            let bit: UInt32 = 1 << UInt32(31 - p)
            let exclBit = excludeNet & bit
            let sibling = cur | (exclBit == 0 ? bit : 0)
            out.append((sibling, p + 1))
            cur |= exclBit
        }
        return out
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(domain: Self.extensionBundleID, code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

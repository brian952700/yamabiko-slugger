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
    private static let cachedIPv4Protocols: [NSNumber] = Array(repeating: NSNumber(value: AF_INET), count: 128)

    private let engine = TsubasaEngine()
    private let tunnelQueue = DispatchQueue(label: "com.theslugger.yamabiko.packet-tunnel", qos: .userInitiated)
    private let logger = Logger(subsystem: "com.theslugger.yamabiko.tunnel", category: "PacketTunnel")
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    private let stoppingLock = OSAllocatedUnfairLock<Bool>(initialState: false)
    private let dnsInterceptorLock = OSAllocatedUnfairLock<PacketDNSInterceptor?>(initialState: nil)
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
        logger.info("startTunnel server=\(config.server, privacy: .public) tun=\(config.tunAddr, privacy: .public) mtu=\(config.tunMTU) policy=\(config.routingPolicy, privacy: .public)")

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

                    if config.isRuleMode {
                        let vdns = SplitRules.virtualDNSIP(for: config.tunAddr)
                        let remoteDNS = config.dns.first ?? "1.1.1.1"
                        let interceptor = PacketDNSInterceptor(
                            virtualDNS: vdns,
                            remoteDNS: remoteDNS,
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
                var ipv4: [Data] = []
                ipv4.reserveCapacity(packets.count)
                for i in 0..<packets.count {
                    if protocols[i].int32Value == AF_INET {
                        ipv4.append(packets[i])
                    }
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
            if count <= Self.cachedIPv4Protocols.count {
                packetFlow.writePackets(packets, withProtocols: Array(Self.cachedIPv4Protocols.prefix(count)))
            } else {
                let protos = Array(repeating: NSNumber(value: AF_INET), count: count)
                packetFlow.writePackets(packets, withProtocols: protos)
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
        var excluded: [NEIPv4Route] = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
        ]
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

    private func makeError(code: Int, message: String) -> NSError {
        NSError(domain: "com.theslugger.yamabiko.tunnel", code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

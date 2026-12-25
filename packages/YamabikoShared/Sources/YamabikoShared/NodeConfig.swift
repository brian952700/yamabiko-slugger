import Foundation
import TsubasaCore

/// One user-configured exit node. Stored cleanly with zero pre-populated servers or secrets.
public struct NodeConfig: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var name: String
    public var server: String
    public var also: [String]
    public var password: String
    public var tunAddr: String
    public var tunMTU: Int
    public var transport: String
    public var tcpSNI: String
    public var tcpInsecure: Bool
    public var portHop: String
    public var portHopInterval: String
    public var paths: Int
    public var obfsEnabled: Bool
    public var obfsPrefix: String
    public var look: String
    public var lookName: String
    public var pqEnabled: Bool
    public var fakeTCPPort: Int
    public var fecEnabled: Bool
    public var fecGen: Int
    public var fecMin: Int
    public var fecTarget: Double
    public var fecHARQ: Bool
    public var reorder: Bool
    public var keepalive: String
    public var dns: [String]

    enum CodingKeys: String, CodingKey {
        case id, name, server, also, password
        case tunAddr = "tun_addr"
        case tunMTU = "tun_mtu"
        case transport
        case tcpSNI = "tcp_sni"
        case tcpInsecure = "tcp_insecure"
        case portHop = "port_hop"
        case portHopInterval = "port_hop_interval"
        case paths
        case obfsEnabled = "obfs_enabled"
        case obfsPrefix = "obfs_prefix"
        case look
        case lookName = "look_name"
        case pqEnabled = "pq_enabled"
        case fakeTCPPort = "faketcp_port"
        case fecEnabled = "fec_enabled"
        case fecGen = "fec_gen"
        case fecMin = "fec_min"
        case fecTarget = "fec_target"
        case fecHARQ = "fec_harq"
        case reorder, keepalive, dns
    }

    public static func emptyTemplate() -> NodeConfig {
        NodeConfig(
            id: "node-\(Int64(Date().timeIntervalSince1970 * 1_000_000))",
            name: "",
            server: "",
            also: [],
            password: "",
            tunAddr: "",
            tunMTU: 1280,
            transport: "auto",
            tcpSNI: "",
            tcpInsecure: false,
            portHop: "15000-15999",
            portHopInterval: "120s",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            look: "",
            lookName: "",
            pqEnabled: true,
            fakeTCPPort: 0,
            fecEnabled: true,
            fecGen: 16,
            fecMin: 0,
            fecTarget: 0.001,
            fecHARQ: true,
            reorder: true,
            keepalive: "15s",
            dns: ["1.1.1.1", "8.8.8.8"]
        )
    }

    public init(
        id: String,
        name: String,
        server: String,
        also: [String] = [],
        password: String,
        tunAddr: String = "",
        tunMTU: Int = 1280,
        transport: String = "auto",
        tcpSNI: String = "",
        tcpInsecure: Bool = false,
        portHop: String = "15000-15999",
        portHopInterval: String = "120s",
        paths: Int = 4,
        obfsEnabled: Bool = true,
        obfsPrefix: String = "quic",
        look: String = "",
        lookName: String = "",
        pqEnabled: Bool = true,
        fakeTCPPort: Int = 0,
        fecEnabled: Bool = true,
        fecGen: Int = 16,
        fecMin: Int = 0,
        fecTarget: Double = 0.001,
        fecHARQ: Bool = true,
        reorder: Bool = true,
        keepalive: String = "15s",
        dns: [String] = ["1.1.1.1", "8.8.8.8"]
    ) {
        self.id = id
        self.name = name
        self.server = server
        self.also = also
        self.password = password
        self.tunAddr = tunAddr
        self.tunMTU = tunMTU
        self.transport = transport
        self.tcpSNI = tcpSNI
        self.tcpInsecure = tcpInsecure
        self.portHop = portHop
        self.portHopInterval = portHopInterval
        self.paths = paths
        self.obfsEnabled = obfsEnabled
        self.obfsPrefix = obfsPrefix
        self.look = look
        self.lookName = lookName
        self.pqEnabled = pqEnabled
        self.fakeTCPPort = fakeTCPPort
        self.fecEnabled = fecEnabled
        self.fecGen = fecGen
        self.fecMin = fecMin
        self.fecTarget = fecTarget
        self.fecHARQ = fecHARQ
        self.reorder = reorder
        self.keepalive = keepalive
        self.dns = dns
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? "node-\(UUID().uuidString.prefix(8))"
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        also = try c.decodeIfPresent([String].self, forKey: .also) ?? []
        password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        tunAddr = try c.decodeIfPresent(String.self, forKey: .tunAddr) ?? ""
        let mtu = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 1280
        tunMTU = mtu > 0 ? mtu : 1280
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? "auto"
        tcpSNI = try c.decodeIfPresent(String.self, forKey: .tcpSNI) ?? ""
        tcpInsecure = try c.decodeIfPresent(Bool.self, forKey: .tcpInsecure) ?? false
        portHop = try c.decodeIfPresent(String.self, forKey: .portHop) ?? "15000-15999"
        portHopInterval = try c.decodeIfPresent(String.self, forKey: .portHopInterval) ?? "120s"
        let p = try c.decodeIfPresent(Int.self, forKey: .paths) ?? 4
        paths = max(1, min(8, p))
        obfsEnabled = try c.decodeIfPresent(Bool.self, forKey: .obfsEnabled) ?? true
        obfsPrefix = try c.decodeIfPresent(String.self, forKey: .obfsPrefix) ?? "quic"
        look = try c.decodeIfPresent(String.self, forKey: .look) ?? ""
        lookName = try c.decodeIfPresent(String.self, forKey: .lookName) ?? ""
        pqEnabled = try c.decodeIfPresent(Bool.self, forKey: .pqEnabled) ?? true
        fakeTCPPort = try c.decodeIfPresent(Int.self, forKey: .fakeTCPPort) ?? 0
        fecEnabled = try c.decodeIfPresent(Bool.self, forKey: .fecEnabled) ?? true
        fecGen = try c.decodeIfPresent(Int.self, forKey: .fecGen) ?? 16
        fecMin = try c.decodeIfPresent(Int.self, forKey: .fecMin) ?? 0
        fecTarget = try c.decodeIfPresent(Double.self, forKey: .fecTarget) ?? 0.001
        fecHARQ = try c.decodeIfPresent(Bool.self, forKey: .fecHARQ) ?? true
        reorder = try c.decodeIfPresent(Bool.self, forKey: .reorder) ?? true
        keepalive = try c.decodeIfPresent(String.self, forKey: .keepalive) ?? "15s"
        dns = try c.decodeIfPresent([String].self, forKey: .dns) ?? ["1.1.1.1", "8.8.8.8"]
    }

    public var obfsDisplayName: String {
        switch look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "quic": return "QUIC 浏览器拟态 (Chrome)"
        case "tls": return "TLS 浏览器拟态 (Chrome)"
        default: break
        }
        switch obfsPrefix.lowercased() {
        case "quic": return "QUIC 伪装"
        case "dtls": return "DTLS 伪装"
        case "tls": return "TLS 伪装"
        case "none", "plain": return "随机流"
        default: return "QUIC 伪装"
        }
    }

    public var obfsShortName: String {
        switch look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "quic": return "Chrome QUIC"
        case "tls": return "Chrome TLS"
        default: break
        }
        switch obfsPrefix.lowercased() {
        case "quic": return "QUIC"
        case "dtls": return "DTLS"
        case "tls": return "TLS"
        case "none", "plain": return "随机流"
        default: return "QUIC"
        }
    }

    /// Lossless `tsubasa://` share URI interoperable across iOS and macOS Yamabiko clients.
    public var shareURI: String {
        var comps = URLComponents()
        comps.scheme = "tsubasa"
        if let ep = ServerEndpoint.parse(server) {
            comps.host = ep.host
            comps.port = Int(ep.port)
        } else {
            comps.host = server
        }
        if !password.isEmpty {
            comps.user = password
        }
        var items: [URLQueryItem] = []
        let lookTrimmed = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lookNameTrimmed = lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        let sniTrimmed = tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        if !lookTrimmed.isEmpty {
            items.append(URLQueryItem(name: "look", value: lookTrimmed))
        } else if obfsEnabled {
            let p = obfsPrefix.isEmpty ? "quic" : obfsPrefix.lowercased()
            items.append(URLQueryItem(name: "obfs", value: p))
        }
        let trLower = transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trLower == "tcp" || trLower == "udp" || trLower == "faketcp" || trLower == "faketcp-auto" {
            items.append(URLQueryItem(name: "transport", value: trLower))
        }
        if fakeTCPPort > 0 && fakeTCPPort <= 65535 {
            items.append(URLQueryItem(name: "faketcp", value: String(fakeTCPPort)))
        }
        if !pqEnabled {
            items.append(URLQueryItem(name: "pq", value: "0"))
        }
        let hopTrimmed = portHop.trimmingCharacters(in: .whitespacesAndNewlines)
        if !hopTrimmed.isEmpty {
            items.append(URLQueryItem(name: "hop", value: hopTrimmed))
        }
        let effectiveSNI = !lookNameTrimmed.isEmpty ? lookNameTrimmed : sniTrimmed
        if !effectiveSNI.isEmpty {
            items.append(URLQueryItem(name: "sni", value: effectiveSNI))
        }
        let cleanedAlso = also.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        if !cleanedAlso.isEmpty {
            items.append(URLQueryItem(name: "also", value: cleanedAlso.joined(separator: ",")))
        }
        if !items.isEmpty {
            comps.queryItems = items
        }
        if !name.isEmpty {
            comps.fragment = name
        }
        return comps.string ?? "tsubasa://\(server)"
    }

    /// Parses `tsubasa://password@host:port?obfs=quic&hop=15000-15999&sni=example.com#Name`
    /// (plus v3.2.0 `look=quic|tls`, `transport=faketcp|faketcp-auto`, `faketcp=port`, `ip=` alias, `pq=0`)
    /// or `Name=host:port` or `host:port`.
    public static func parseImport(_ raw: String, customName: String = "") throws -> NodeConfig {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else {
            throw NSError(domain: "Yamabiko", code: 1, userInfo: [NSLocalizedDescriptionKey: "请输入 tsubasa:// 节点链接或 主机:端口"])
        }
        var n = NodeConfig.emptyTemplate()

        if s.lowercased().hasPrefix("tsubasa://") {
            guard let comps = URLComponents(string: s),
                  let host = comps.host, !host.isEmpty,
                  let port = comps.port, port > 0 else {
                throw NSError(domain: "Yamabiko", code: 2, userInfo: [NSLocalizedDescriptionKey: "无效的 tsubasa:// 链接，请检查主机与端口"])
            }
            n.server = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            if let user = comps.user {
                if let pw = comps.password {
                    n.password = "\(user):\(pw)"
                } else {
                    n.password = user
                }
            }
            var sawLook = false
            if let q = comps.queryItems {
                for item in q {
                    let k = item.name.lowercased()
                    let v = (item.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    switch k {
                    case "look":
                        let lv = v.lowercased()
                        if lv == "quic" || lv == "tls" {
                            n.look = lv
                            n.obfsEnabled = false
                            sawLook = true
                        } else if !lv.isEmpty {
                            throw NSError(domain: "Yamabiko", code: 4, userInfo: [NSLocalizedDescriptionKey: "不支持的拟态协议 look=\(v)（仅支持 quic 或 tls）"])
                        }
                    case "obfs":
                        if !v.isEmpty && !sawLook {
                            n.obfsEnabled = true
                            n.obfsPrefix = v.lowercased()
                        }
                    case "transport":
                        let tv = v.lowercased()
                        if tv == "auto" || tv == "udp" || tv == "tcp" || tv == "faketcp" || tv == "faketcp-auto" {
                            n.transport = tv
                        }
                    case "faketcp":
                        if let fp = Int(v), fp >= 1, fp <= 65535 {
                            n.fakeTCPPort = fp
                        }
                    case "pq":
                        let pv = v.lowercased()
                        if pv == "0" || pv == "false" || pv == "off" || pv == "no" {
                            n.pqEnabled = false
                        } else if pv == "1" || pv == "true" || pv == "on" || pv == "yes" {
                            n.pqEnabled = true
                        }
                    case "sni", "look_name":
                        if !v.isEmpty {
                            n.tcpSNI = v
                            n.lookName = v
                            n.tcpInsecure = false
                        }
                    case "hop":
                        if v.lowercased() == "none" || v.lowercased() == "off" {
                            n.portHop = ""
                        } else {
                            n.portHop = v
                        }
                    case "tun", "ip":
                        if !v.isEmpty {
                            // Upstream v312.25 `-multi -link` emits a masked network CIDR like
                            // `10.9.0.0/24` (host bits == 0). Never copy `.0/24` verbatim:
                            // leave empty for default `10.9.0.0/24` (uses stable deviceTunAddr),
                            // or pick a valid random host IP within any other masked prefix.
                            if TunAddressHelper.isMaskedIPv4Prefix(v) {
                                if v == "10.9.0.0/24" {
                                    n.tunAddr = ""
                                } else {
                                    n.tunAddr = TunAddressHelper.pickRandomHost(inMaskedPrefix: v)
                                }
                            } else {
                                n.tunAddr = v
                            }
                        }
                    case "also":
                        let extras = v.split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                            .filter { !$0.isEmpty }
                        if !extras.isEmpty {
                            n.also = extras
                        }
                    case "paths":
                        if let p = Int(v), p >= 1, p <= 8 { n.paths = p }
                    default:
                        break
                    }
                }
            }
            if !n.look.isEmpty {
                let cover = !n.lookName.isEmpty ? n.lookName : n.tcpSNI
                guard !cover.isEmpty else {
                    throw NSError(domain: "Yamabiko", code: 5, userInfo: [NSLocalizedDescriptionKey: "启用浏览器拟态（look=\(n.look)）必须提供伪装域名（sni=）"])
                }
                n.lookName = cover
                n.tcpSNI = cover
                n.obfsEnabled = false
            }
            let preferredName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !preferredName.isEmpty {
                n.name = preferredName
            } else if let frag = comps.fragment?.trimmingCharacters(in: .whitespacesAndNewlines), !frag.isEmpty {
                n.name = frag
            } else {
                n.name = host
            }
            return n
        }

        if let eq = s.firstIndex(of: "=") {
            n.name = String(s[..<eq]).trimmingCharacters(in: .whitespacesAndNewlines)
            n.server = String(s[s.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            n.server = s
            let preferredName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
            n.name = preferredName.isEmpty ? (ServerEndpoint.parse(s)?.host ?? s) : preferredName
        }
        guard ServerEndpoint.parse(n.server) != nil else {
            throw NSError(domain: "Yamabiko", code: 3, userInfo: [NSLocalizedDescriptionKey: "格式错误：需要包含 主机:端口"])
        }
        return n
    }

    public func toTunnelConfig(
        pskHex: String,
        deviceTunAddr: String,
        routingPolicy: RoutingPolicy = .rule,
        strictPrivacyDNS: Bool = false,
        allowHTTP3: Bool = false
    ) -> TunnelConfig {
        let rawTun = tunAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        var effectiveTun: String
        if rawTun.isEmpty {
            effectiveTun = deviceTunAddr
        } else if TunAddressHelper.isMaskedIPv4Prefix(rawTun) {
            if TunAddressHelper.isHost(deviceTunAddr, insideSubnet: rawTun) {
                effectiveTun = deviceTunAddr
            } else {
                effectiveTun = TunAddressHelper.pickRandomHost(inMaskedPrefix: rawTun)
            }
        } else {
            effectiveTun = rawTun
        }
        if effectiveTun.isEmpty || TunAddressHelper.isMaskedIPv4Prefix(effectiveTun) {
            effectiveTun = "10.9.0.42/24"
        }
        let effectiveLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanedAlso = also.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        return TunnelConfig(
            name: name.isEmpty ? server : name,
            server: server,
            also: cleanedAlso,
            pskHex: pskHex,
            tunAddr: effectiveTun,
            tunMTU: tunMTU,
            transport: transport,
            tcpSNI: tcpSNI,
            tcpInsecure: tcpInsecure,
            portHop: portHop,
            portHopInterval: portHopInterval,
            paths: paths,
            obfsEnabled: obfsEnabled,
            obfsPrefix: obfsPrefix,
            look: look,
            lookName: effectiveLookName,
            pqEnabled: pqEnabled,
            fakeTCPPort: fakeTCPPort,
            fecEnabled: fecEnabled,
            fecGen: fecGen,
            fecMin: fecMin,
            fecMax: 4,
            fecTarget: fecTarget,
            fecHARQ: fecHARQ,
            reorder: reorder,
            keepalive: keepalive,
            dns: dns,
            maxWire: 1360,
            routingPolicy: routingPolicy.rawValue,
            strictPrivacyDNS: strictPrivacyDNS,
            allowHTTP3: allowHTTP3
        )
    }
}

extension NodeConfig: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { debugDescription }

    public var debugDescription: String {
        let pwState = password.isEmpty ? "<empty>" : "<redacted>"
        let lookState = look.isEmpty ? (obfsEnabled ? obfsPrefix : "off") : "look:\(look)(\(lookName))"
        return "NodeConfig(id: \(id), name: \(name), server: \(server), also: \(also), password: \(pwState), tunAddr: \(tunAddr), tunMTU: \(tunMTU), transport: \(transport), tcpSNI: \(tcpSNI), tcpInsecure: \(tcpInsecure), portHop: \(portHop), paths: \(paths), obfs: \(lookState), pq: \(pqEnabled), fakeTCPPort: \(fakeTCPPort), fecMin: \(fecMin))"
    }
}

public enum RoutingPolicy: String, Codable, CaseIterable, Sendable {
    case rule
    case global

    public var title: String {
        switch self {
        case .rule: return "规则模式"
        case .global: return "全局模式"
        }
    }

    public var subtitle: String {
        switch self {
        case .rule: return "智能分流本地直连与远端隧道流量"
        case .global: return "所有公网流量均经隧道传输"
        }
    }
}

public enum AppearancePreference: String, Codable, CaseIterable, Sendable {
    case system
    case light
    case dark

    public var title: String {
        switch self {
        case .system: return "自动"
        case .light: return "浅色"
        case .dark: return "深色"
        }
    }
}

public struct LookTheme: Codable, Equatable, Sendable {
    public var line: Int = 0
    public var appearance: AppearancePreference = .system
    public var night: Bool?

    public init(line: Int = 0, appearance: AppearancePreference = .system) {
        self.line = line
        self.appearance = appearance
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        line = try c.decodeIfPresent(Int.self, forKey: .line) ?? 0
        if let app = try c.decodeIfPresent(AppearancePreference.self, forKey: .appearance) {
            appearance = app
        } else if let legacyNight = try c.decodeIfPresent(Bool.self, forKey: .night) {
            appearance = legacyNight ? .dark : .light
        } else {
            appearance = .system
        }
        night = nil
    }
}

public struct AppConfig: Codable, Equatable, Sendable {
    public var activeID: String = ""
    public var deviceTunAddr: String = AppConfig.generateDeviceTunAddr()
    public var routingPolicy: RoutingPolicy = .rule
    public var strictPrivacyDNS: Bool = false
    public var allowHTTP3: Bool = false
    public var nodes: [NodeConfig] = []
    public var look: LookTheme = LookTheme()

    enum CodingKeys: String, CodingKey {
        case activeID = "active_id"
        case deviceTunAddr = "device_tun_addr"
        case routingPolicy = "routing_policy"
        case strictPrivacyDNS = "strict_privacy_dns"
        case allowHTTP3 = "allow_http3"
        case nodes
        case look
    }

    public init(
        activeID: String = "",
        deviceTunAddr: String = AppConfig.generateDeviceTunAddr(),
        routingPolicy: RoutingPolicy = .rule,
        strictPrivacyDNS: Bool = false,
        allowHTTP3: Bool = false,
        nodes: [NodeConfig] = [],
        look: LookTheme = LookTheme()
    ) {
        self.activeID = activeID
        self.deviceTunAddr = deviceTunAddr
        self.routingPolicy = routingPolicy
        self.strictPrivacyDNS = strictPrivacyDNS
        self.allowHTTP3 = allowHTTP3
        self.nodes = nodes
        self.look = look
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        activeID = try c.decodeIfPresent(String.self, forKey: .activeID) ?? ""
        deviceTunAddr = try c.decodeIfPresent(String.self, forKey: .deviceTunAddr) ?? AppConfig.generateDeviceTunAddr()
        routingPolicy = try c.decodeIfPresent(RoutingPolicy.self, forKey: .routingPolicy) ?? .rule
        strictPrivacyDNS = try c.decodeIfPresent(Bool.self, forKey: .strictPrivacyDNS) ?? false
        allowHTTP3 = try c.decodeIfPresent(Bool.self, forKey: .allowHTTP3) ?? false
        nodes = try c.decodeIfPresent([NodeConfig].self, forKey: .nodes) ?? []
        look = try c.decodeIfPresent(LookTheme.self, forKey: .look) ?? LookTheme()
    }

    /// Allocates a persistent per-device inner IP in 10.9.0.16–250/24 so multiple
    /// devices sharing one VPS never collide without manual IP setup.
    public static func generateDeviceTunAddr() -> String {
        let host = Int.random(in: 16...250)
        return "10.9.0.\(host)/24"
    }

    public var activeNode: NodeConfig? {
        if let found = nodes.first(where: { $0.id == activeID }) {
            return found
        }
        return nodes.first
    }
}

// MARK: - Scorecard & Swift Charts Throughput Models

public struct ScorecardSample: Sendable {
    public let timestamp: Date
    public let rttMs: Double
    public let minRttMs: Double
    public let lossRatio: Double
    public let delivered: UInt64
    public let recovered: UInt64

    public init(timestamp: Date, rttMs: Double, minRttMs: Double, lossRatio: Double, delivered: UInt64, recovered: UInt64) {
        self.timestamp = timestamp
        self.rttMs = rttMs
        self.minRttMs = minRttMs
        self.lossRatio = lossRatio
        self.delivered = delivered
        self.recovered = recovered
    }
}

public struct ScorecardSummary: Equatable, Sendable {
    public var modeText: String = "未连接"
    public var rawLossPct: Double = 0
    public var maskedPct: Double = 0
    public var residualLossPct: Double = 0
    public var recoveredCount: UInt64 = 0
    public var score: Int = 100
    public var grade: String = "A"
    public var verdict: String = "链路健康"
    public var jitterMs: Double = 0
    public var hasSamples: Bool = false

    public init(
        modeText: String = "未连接",
        rawLossPct: Double = 0,
        maskedPct: Double = 0,
        residualLossPct: Double = 0,
        recoveredCount: UInt64 = 0,
        score: Int = 100,
        grade: String = "A",
        verdict: String = "链路健康",
        jitterMs: Double = 0,
        hasSamples: Bool = false
    ) {
        self.modeText = modeText
        self.rawLossPct = rawLossPct
        self.maskedPct = maskedPct
        self.residualLossPct = residualLossPct
        self.recoveredCount = recoveredCount
        self.score = score
        self.grade = grade
        self.verdict = verdict
        self.jitterMs = jitterMs
        self.hasSamples = hasSamples
    }

    public static func compute(samples: [ScorecardSample]) -> ScorecardSummary {
        guard let first = samples.first, let last = samples.last else {
            return ScorecardSummary()
        }
        let avgLoss = samples.reduce(0.0) { $0 + $1.lossRatio } / Double(samples.count)
        let dDel = last.delivered >= first.delivered ? (last.delivered - first.delivered) : 0
        let dRec = last.recovered >= first.recovered ? (last.recovered - first.recovered) : 0

        let masked: Double
        let modeText: String
        if dDel >= 10 {
            masked = min(1.0, Double(dRec) / Double(dDel))
            modeText = "60s Δ\(Formatters.compactCount(dRec))/\(Formatters.compactCount(dDel))"
        } else if last.delivered > 0 {
            masked = min(1.0, Double(last.recovered) / Double(last.delivered))
            modeText = "累计 \(Formatters.compactCount(last.recovered))/\(Formatters.compactCount(last.delivered))"
        } else {
            masked = 0
            modeText = "采样中…"
        }

        let residual = max(0.0, avgLoss - masked)

        let rtts = samples.map(\.rttMs).filter { $0 > 0 }.sorted()
        let p95 = rtts.isEmpty ? last.rttMs : rtts[min(rtts.count - 1, Int(Double(rtts.count) * 0.95))]
        var winMin = last.minRttMs
        for s in samples where s.minRttMs > 0 && (winMin == 0 || s.minRttMs < winMin) {
            winMin = s.minRttMs
        }

        var scoreDouble = 100.0 - min(60.0, residual * 100.0 * 12.0)
        var jitter = 0.0
        if winMin > 0 && p95 > winMin {
            jitter = p95 - winMin
            scoreDouble -= min(25.0, (jitter / winMin) * 100.0 * 0.5)
        }
        let score = max(0, Int(scoreDouble.rounded()))

        let grade: String
        let verdict: String
        if score >= 90 { grade = "A"; verdict = "链路健康" }
        else if score >= 75 { grade = "B"; verdict = "链路良好" }
        else if score >= 60 { grade = "C"; verdict = "链路可用" }
        else if score >= 40 { grade = "D"; verdict = "链路降级" }
        else { grade = "F"; verdict = "链路较差" }

        return ScorecardSummary(
            modeText: modeText,
            rawLossPct: avgLoss * 100.0,
            maskedPct: masked * 100.0,
            residualLossPct: residual * 100.0,
            recoveredCount: last.recovered,
            score: score,
            grade: grade,
            verdict: verdict,
            jitterMs: jitter,
            hasSamples: true
        )
    }
}

public struct ThroughputPoint: Identifiable, Sendable {
    public let id = UUID()
    public let timestamp: Date
    public let downMbps: Double
    public let upMbps: Double

    public init(timestamp: Date, downMbps: Double, upMbps: Double) {
        self.timestamp = timestamp
        self.downMbps = downMbps
        self.upMbps = upMbps
    }
}

// MARK: - Formatting Helpers

public enum Formatters {
    public static func bytes(_ n: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var v = Double(n)
        var i = 0
        while v >= 1024.0 && i < units.count - 1 {
            v /= 1024.0
            i += 1
        }
        if i == 0 || v >= 100.0 {
            return String(format: "%.0f %@", v, units[i])
        }
        return String(format: "%.1f %@", v, units[i])
    }

    public static func compactCount(_ n: UInt64) -> String {
        if n < 10_000 { return "\(n)" }
        let d = Double(n)
        if d < 1_000_000 {
            return String(format: d >= 100_000 ? "%.0fK" : "%.1fK", d / 1_000.0)
        }
        if d < 1_000_000_000 {
            return String(format: d >= 100_000_000 ? "%.0fM" : "%.2fM", d / 1_000_000.0)
        }
        return String(format: "%.2fB", d / 1_000_000_000.0)
    }

    public static func rtt(_ ms: Double) -> String {
        if ms <= 0 { return "-- ms" }
        if ms >= 10_000 { return String(format: "%.1f s", ms / 1000.0) }
        return "\(Int(ms.rounded())) ms"
    }

    public static func duration(_ sec: Int) -> String {
        if sec <= 0 { return "--" }
        let d = sec / 86400
        let h = (sec % 86400) / 3600
        let m = (sec % 3600) / 60
        let s = sec % 60
        if d > 0 { return "\(d)d \(h)h" }
        if h > 0 { return "\(h)h \(m)m" }
        if m > 0 { return "\(m)m \(s)s" }
        return "\(s)s"
    }

    public static func speedMbps(_ mbps: Double) -> String {
        if mbps < 0.001 { return "0 Kbps" }
        if mbps < 1.0 { return "\(Int((mbps * 1000.0).rounded())) Kbps" }
        if mbps < 10.0 { return String(format: "%.2f Mbps", mbps) }
        if mbps < 100.0 { return String(format: "%.1f Mbps", mbps) }
        return String(format: "%.0f Mbps", mbps)
    }

    public static func niceCeiling(_ peak: Double) -> Double {
        let padded = max(0.1, peak * 1.25)
        let steps: [Double] = [0.1, 0.2, 0.5, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]
        for s in steps where padded <= s {
            return s
        }
        return ceil(padded / 100.0) * 100.0
    }

    public static func axisSpeedLabel(_ mbps: Double) -> String {
        if mbps <= 0.0001 { return "0" }
        if mbps < 1.0 { return "\(Int((mbps * 1000.0).rounded()))K" }
        if mbps < 10.0 { return String(format: "%.1fM", mbps) }
        return "\(Int(mbps.rounded()))M"
    }
}

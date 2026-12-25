// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Configuration serialized from the Main App into `PacketTunnelProvider`.
/// `pskHex` is pre-derived via Argon2id in the Main App so the 50 MiB iOS
/// Network Extension NEVER allocates 64 MiB for key derivation.
public struct TunnelConfig: Codable, Equatable, Sendable {
    public var name: String
    public var server: String
    public var also: [String]           // optional extra server addresses (`also=` multi-addr)
    public var pskHex: String
    public var tunAddr: String
    public var tunMTU: Int
    public var transport: String        // "auto" | "udp" | "tcp" | "faketcp" | "faketcp-auto"
    public var tcpSNI: String
    public var tcpInsecure: Bool
    public var portHop: String
    public var portHopInterval: String
    public var paths: Int
    public var obfsEnabled: Bool
    public var obfsPrefix: String       // "quic" | "dtls" | "tls" | "none"
    public var look: String             // "" | "quic" | "tls"
    public var lookName: String         // cover domain for -look (e.g. "www.cloudflare.com")
    public var pqEnabled: Bool          // post-quantum ML-KEM-768 (CapPQ), default true
    public var fakeTCPPort: Int         // optional separate Fake-TCP server port (0 = reuse server port)
    public var fecEnabled: Bool
    public var fecGen: Int
    public var fecMin: Int
    public var fecMax: Int
    public var fecTarget: Double
    public var fecHARQ: Bool
    public var reorder: Bool
    public var keepalive: String
    public var dns: [String]
    public var maxWire: Int
    public var routingPolicy: String    // "rule" | "global"
    public var strictPrivacyDNS: Bool
    public var allowHTTP3: Bool         // false = refuse UDP:443 QUIC Initials via RFC 9000 VN (noHTTP3)

    public var isRuleMode: Bool {
        routingPolicy.lowercased() != "global"
    }

    enum CodingKeys: String, CodingKey {
        case name
        case server
        case also
        case pskHex = "psk_hex"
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
        case fecMax = "fec_max"
        case fecTarget = "fec_target"
        case fecHARQ = "fec_harq"
        case reorder
        case keepalive
        case dns
        case maxWire = "max_wire"
        case routingPolicy = "routing_policy"
        case strictPrivacyDNS = "strict_privacy_dns"
        case allowHTTP3 = "allow_http3"
    }

    public init(
        name: String = "",
        server: String,
        also: [String] = [],
        pskHex: String,
        tunAddr: String = "10.9.0.42/24",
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
        fecMax: Int = 4,
        fecTarget: Double = 0.001,
        fecHARQ: Bool = true,
        reorder: Bool = true,
        keepalive: String = "15s",
        dns: [String] = ["1.1.1.1", "8.8.8.8"],
        maxWire: Int = 1360,
        routingPolicy: String = "rule",
        strictPrivacyDNS: Bool = false,
        allowHTTP3: Bool = false
    ) {
        self.name = name
        self.server = server
        self.also = also
        self.pskHex = pskHex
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
        self.fecMax = fecMax
        self.fecTarget = fecTarget
        self.fecHARQ = fecHARQ
        self.reorder = reorder
        self.keepalive = keepalive
        self.dns = dns
        self.maxWire = maxWire
        self.routingPolicy = routingPolicy
        self.strictPrivacyDNS = strictPrivacyDNS
        self.allowHTTP3 = allowHTTP3
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        server = try c.decode(String.self, forKey: .server)
        also = try c.decodeIfPresent([String].self, forKey: .also) ?? []
        pskHex = try c.decode(String.self, forKey: .pskHex)
        tunAddr = try c.decodeIfPresent(String.self, forKey: .tunAddr) ?? "10.9.0.42/24"
        tunMTU = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 1280
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? "auto"
        tcpSNI = try c.decodeIfPresent(String.self, forKey: .tcpSNI) ?? ""
        tcpInsecure = try c.decodeIfPresent(Bool.self, forKey: .tcpInsecure) ?? false
        portHop = try c.decodeIfPresent(String.self, forKey: .portHop) ?? ""
        portHopInterval = try c.decodeIfPresent(String.self, forKey: .portHopInterval) ?? "120s"
        paths = try c.decodeIfPresent(Int.self, forKey: .paths) ?? 4
        obfsEnabled = try c.decodeIfPresent(Bool.self, forKey: .obfsEnabled) ?? true
        obfsPrefix = try c.decodeIfPresent(String.self, forKey: .obfsPrefix) ?? "quic"
        look = try c.decodeIfPresent(String.self, forKey: .look) ?? ""
        lookName = try c.decodeIfPresent(String.self, forKey: .lookName) ?? ""
        pqEnabled = try c.decodeIfPresent(Bool.self, forKey: .pqEnabled) ?? true
        fakeTCPPort = try c.decodeIfPresent(Int.self, forKey: .fakeTCPPort) ?? 0
        fecEnabled = try c.decodeIfPresent(Bool.self, forKey: .fecEnabled) ?? true
        fecGen = try c.decodeIfPresent(Int.self, forKey: .fecGen) ?? 16
        fecMin = try c.decodeIfPresent(Int.self, forKey: .fecMin) ?? 0
        fecMax = try c.decodeIfPresent(Int.self, forKey: .fecMax) ?? 4
        fecTarget = try c.decodeIfPresent(Double.self, forKey: .fecTarget) ?? 0.001
        fecHARQ = try c.decodeIfPresent(Bool.self, forKey: .fecHARQ) ?? true
        reorder = try c.decodeIfPresent(Bool.self, forKey: .reorder) ?? true
        keepalive = try c.decodeIfPresent(String.self, forKey: .keepalive) ?? "15s"
        dns = try c.decodeIfPresent([String].self, forKey: .dns) ?? ["1.1.1.1", "8.8.8.8"]
        maxWire = try c.decodeIfPresent(Int.self, forKey: .maxWire) ?? 1360
        routingPolicy = try c.decodeIfPresent(String.self, forKey: .routingPolicy) ?? "rule"
        strictPrivacyDNS = try c.decodeIfPresent(Bool.self, forKey: .strictPrivacyDNS) ?? false
        allowHTTP3 = try c.decodeIfPresent(Bool.self, forKey: .allowHTTP3) ?? false
    }
}

extension TunnelConfig: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { debugDescription }

    public var debugDescription: String {
        let pskState = pskHex.isEmpty ? "<empty>" : "<redacted>"
        return "TunnelConfig(name: \(name), server: \(server), also: \(also), pskHex: \(pskState), tunAddr: \(tunAddr), tunMTU: \(tunMTU), transport: \(transport), tcpSNI: \(tcpSNI), tcpInsecure: \(tcpInsecure), portHop: \(portHop), paths: \(paths), obfs: \(obfsEnabled ? obfsPrefix : "off"), look: \(look.isEmpty ? "off" : "\(look)(\(lookName))"), pq: \(pqEnabled), fakeTCPPort: \(fakeTCPPort), fec: \(fecEnabled)(min=\(fecMin)), routingPolicy: \(routingPolicy), strictPrivacyDNS: \(strictPrivacyDNS), allowHTTP3: \(allowHTTP3))"
    }
}

public struct ServerEndpoint: Equatable, Sendable {
    public let host: String
    public let port: UInt16

    public static func parse(_ raw: String) -> ServerEndpoint? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if s.hasPrefix("[") {
            guard let closeIdx = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<closeIdx])
            let rest = s[s.index(after: closeIdx)...]
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0 else { return nil }
            return ServerEndpoint(host: host, port: port)
        }
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let host = String(s[..<colon])
        let portStr = String(s[s.index(after: colon)...])
        guard !host.isEmpty, let port = UInt16(portStr), port > 0 else { return nil }
        return ServerEndpoint(host: host, port: port)
    }
}

public enum ConfigParsers {
    public static func decodeHex(_ hex: String) -> Data? {
        let s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let byte = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    public static func parsePortRange(_ raw: String) throws -> (lo: UInt16, hi: UInt16)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        let parts = s.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let lo = UInt16(parts[0].trimmingCharacters(in: .whitespaces)),
              let hi = UInt16(parts[1].trimmingCharacters(in: .whitespaces)),
              lo > 0, hi >= lo else {
            throw TsubasaEngineError.invalidConfig("端口跳跃范围格式应为 起始端口-结束端口（如 15000-15999）")
        }
        return (lo, hi)
    }

    public static func parseDurationSeconds(_ raw: String, defaultSeconds: Double) -> Double {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.isEmpty { return defaultSeconds }
        if s.hasSuffix("ms"), let v = Double(s.dropLast(2)) { return v / 1000.0 }
        if s.hasSuffix("s"), let v = Double(s.dropLast()) { return v }
        if s.hasSuffix("m"), let v = Double(s.dropLast()) { return v * 60.0 }
        if let v = Double(s) { return v }
        return defaultSeconds
    }
}

// MARK: - Split Telemetry vs Logs IPC Payloads

public struct TunnelStatsSnapshot: Codable, Equatable, Sendable {
    public var rttMs: Double
    public var minRttMs: Double
    public var btlBwMbps: Double
    public var lossPct: Double
    public var maxWire: Int
    public var delivered: UInt64
    public var recovered: UInt64
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public var harqNacks: UInt64
    public var harqAnswered: UInt64

    enum CodingKeys: String, CodingKey {
        case rttMs = "rtt_ms"
        case minRttMs = "min_rtt_ms"
        case btlBwMbps = "btlbw_mbps"
        case lossPct = "loss_pct"
        case maxWire = "max_wire"
        case delivered
        case recovered
        case bytesUp = "bytes_up"
        case bytesDown = "bytes_down"
        case harqNacks = "harq_nacks"
        case harqAnswered = "harq_answered"
    }

    public init(
        rttMs: Double = 0,
        minRttMs: Double = 0,
        btlBwMbps: Double = 0,
        lossPct: Double = 0,
        maxWire: Int = 0,
        delivered: UInt64 = 0,
        recovered: UInt64 = 0,
        bytesUp: UInt64 = 0,
        bytesDown: UInt64 = 0,
        harqNacks: UInt64 = 0,
        harqAnswered: UInt64 = 0
    ) {
        self.rttMs = rttMs
        self.minRttMs = minRttMs
        self.btlBwMbps = btlBwMbps
        self.lossPct = lossPct
        self.maxWire = maxWire
        self.delivered = delivered
        self.recovered = recovered
        self.bytesUp = bytesUp
        self.bytesDown = bytesDown
        self.harqNacks = harqNacks
        self.harqAnswered = harqAnswered
    }
}

/// Compact telemetry IPC payload (NO logs array!) sent at ~1 Hz while foregrounded.
public struct TelemetrySnapshot: Codable, Equatable, Sendable {
    public var running: Bool
    public var active: String
    public var transport: String
    public var uptimeSeconds: Int
    public var engineVersion: String
    public var memoryHeadroomMB: Double
    public var stats: TunnelStatsSnapshot
    public var paths: [PathStat]
    public var logSeq: UInt64
    public var logCount: Int
    public var logCap: Int
    public var pqSecured: Bool = false

    enum CodingKeys: String, CodingKey {
        case running
        case active
        case transport
        case uptimeSeconds = "uptime_s"
        case engineVersion = "version"
        case memoryHeadroomMB = "mem_headroom_mb"
        case stats
        case paths
        case logSeq = "log_seq"
        case logCount = "log_count"
        case logCap = "log_cap"
        case pqSecured = "pq_secured"
    }

    public init(
        running: Bool,
        active: String,
        transport: String,
        uptimeSeconds: Int,
        engineVersion: String,
        memoryHeadroomMB: Double,
        stats: TunnelStatsSnapshot,
        paths: [PathStat],
        logSeq: UInt64,
        logCount: Int,
        logCap: Int,
        pqSecured: Bool = false
    ) {
        self.running = running
        self.active = active
        self.transport = transport
        self.uptimeSeconds = uptimeSeconds
        self.engineVersion = engineVersion
        self.memoryHeadroomMB = memoryHeadroomMB
        self.stats = stats
        self.paths = paths
        self.logSeq = logSeq
        self.logCount = logCount
        self.logCap = logCap
        self.pqSecured = pqSecured
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        running = try c.decode(Bool.self, forKey: .running)
        active = try c.decode(String.self, forKey: .active)
        transport = try c.decode(String.self, forKey: .transport)
        uptimeSeconds = try c.decode(Int.self, forKey: .uptimeSeconds)
        engineVersion = try c.decode(String.self, forKey: .engineVersion)
        memoryHeadroomMB = try c.decode(Double.self, forKey: .memoryHeadroomMB)
        stats = try c.decode(TunnelStatsSnapshot.self, forKey: .stats)
        paths = try c.decode([PathStat].self, forKey: .paths)
        logSeq = try c.decode(UInt64.self, forKey: .logSeq)
        logCount = try c.decode(Int.self, forKey: .logCount)
        logCap = try c.decode(Int.self, forKey: .logCap)
        pqSecured = try c.decodeIfPresent(Bool.self, forKey: .pqSecured) ?? false
    }
}

/// Separate diagnostics logs IPC payload — fetched on-demand when Settings/Logs is opened.
public struct LogsSnapshot: Codable, Equatable, Sendable {
    public var logs: [String]
    public var logSeq: UInt64
    public var logCap: Int

    enum CodingKeys: String, CodingKey {
        case logs
        case logSeq = "log_seq"
        case logCap = "log_cap"
    }
}

// MARK: - Circular Ring Logger + os.Logger

public final class RingLogger: @unchecked Sendable {
    public static let defaultCapacity = 120
    private static let maxLineLength = 320

    private struct State {
        var buf: [String]
        var head: Int = 0
        var count: Int = 0
        var seq: UInt64 = 0
    }

    public let capacity: Int
    private let lock: OSAllocatedUnfairLock<State>
    private let osLog = Logger(subsystem: "com.theslugger.yamabiko", category: "TsubasaCore")
    private let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    public init(capacity: Int = RingLogger.defaultCapacity) {
        let cap = max(16, capacity)
        self.capacity = cap
        self.lock = OSAllocatedUnfairLock(initialState: State(buf: [String](repeating: "", count: cap)))
    }

    public func log(_ message: String) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        osLog.notice("\(trimmed, privacy: .private)")

        let ts = formatter.string(from: Date())
        var line = "\(ts) \(trimmed)"
        if line.count > Self.maxLineLength {
            line = String(line.prefix(Self.maxLineLength)) + "…"
        }
        let finalLine = line
        lock.withLock { st in
            st.buf[st.head] = finalLine
            st.head = (st.head + 1) % capacity
            if st.count < capacity {
                st.count += 1
            }
            st.seq &+= 1
        }
    }

    public func meta() -> (count: Int, seq: UInt64, cap: Int) {
        lock.withLock { ($0.count, $0.seq, capacity) }
    }

    public func snapshot() -> LogsSnapshot {
        lock.withLock { st in
            var out: [String] = []
            out.reserveCapacity(st.count)
            let start = (st.head - st.count + capacity) % capacity
            for i in 0..<st.count {
                out.append(st.buf[(start + i) % capacity])
            }
            return LogsSnapshot(logs: out, logSeq: st.seq, logCap: capacity)
        }
    }
}

public enum TsubasaEngineError: Error, LocalizedError {
    case invalidConfig(String)
    case dnsFailed(String)
    case socketFailed(String)
    case handshakeTimeout
    case handshakeFailed(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .invalidConfig(let m): return m
        case .dnsFailed(let m): return "DNS 解析失败: \(m)"
        case .socketFailed(let m): return "套接字初始化失败: \(m)"
        case .handshakeTimeout: return "握手超时，服务器无响应"
        case .handshakeFailed(let m): return "握手失败: \(m)"
        case .cancelled: return "连接已取消"
        }
    }
}

/// Available memory headroom before iOS Jetsam terminates the Network Extension (in MB).
/// On macOS returns 0.0 (unconstrained).
public func currentProcessMemoryHeadroomMB() -> Double {
    #if os(iOS)
    let bytes = os_proc_available_memory()
    return Double(bytes) / (1024.0 * 1024.0)
    #else
    return 0
    #endif
}

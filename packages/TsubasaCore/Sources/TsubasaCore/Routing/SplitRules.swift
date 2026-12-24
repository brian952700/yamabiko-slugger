// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

public struct IPv4CIDR: Equatable, Hashable, Sendable {
    public let network: UInt32     // host byte order
    public let prefixLen: UInt8
    public let mask: UInt32        // host byte order
    public let end: UInt32         // inclusive end IP in host byte order

    public init(network: UInt32, prefixLen: UInt8) {
        let p = min(UInt8(32), prefixLen)
        let m: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        let net = network & m
        self.network = net
        self.prefixLen = p
        self.mask = m
        self.end = net | ~m
    }

    public var addressString: String { SplitRules.formatIPv4(network) }
    public var maskString: String { SplitRules.formatIPv4(mask) }
    public var cidrString: String { "\(addressString)/\(prefixLen)" }
}

/// Pure Swift rule-mode IPv4 CIDR (gaoyifan/china-operator-ip, MIT)
/// and direct/proxy domain matcher with hot-reload support, shared by iOS and macOS.
public final class SplitRules: @unchecked Sendable {
    public static let shared = SplitRules()

    public static let domesticDNSServers: [String] = ["223.5.5.5", "119.29.29.29"]
    public static let ruleUpdateURLs: [URL] = [
        URL(string: "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt")!,
        URL(string: "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt")!,
    ]

    /// Canonical 61-domain overseas/proxy suffix list shared across Swift, Kotlin, and Rust.
    /// Matching domains route directly through the encrypted tunnel with zero plaintext
    /// domestic DNS queries and zero probe latency.
    public static let proxyDomainSuffixes: [String] = [
        "anthropic.com",
        "arxiv.org",
        "aws.amazon.com",
        "bbc.co.uk",
        "bbc.com",
        "bloomberg.com",
        "chatgpt.com",
        "claude.ai",
        "cloudflare.com",
        "discord.com",
        "discordapp.com",
        "docker.io",
        "dropbox.com",
        "duckduckgo.com",
        "economist.com",
        "facebook.com",
        "fbcdn.net",
        "figma.com",
        "ft.com",
        "gemini.google.com",
        "github.com",
        "githubusercontent.com",
        "gmail.com",
        "google.com",
        "googleapis.com",
        "googlevideo.com",
        "gstatic.com",
        "huggingface.co",
        "instagram.com",
        "line.me",
        "medium.com",
        "netflix.com",
        "nflxvideo.net",
        "nicovideo.jp",
        "notion.so",
        "npmjs.org",
        "nytimes.com",
        "openai.com",
        "pixiv.net",
        "proton.me",
        "pypi.org",
        "reddit.com",
        "reuters.com",
        "slack.com",
        "spotify.com",
        "stackoverflow.com",
        "supabase.co",
        "t.me",
        "telegram.org",
        "twimg.com",
        "twitch.tv",
        "twitter.com",
        "v2ex.com",
        "vercel.com",
        "whatsapp.net",
        "wikimedia.org",
        "wikipedia.org",
        "wsj.com",
        "x.com",
        "youtu.be",
        "youtube.com",
    ]

    private static let reservedBypassRanges: [(start: UInt32, end: UInt32)] = [
        (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8 (unspecified / default route)
        (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8 (RFC 1918)
        (0x6440_0000, 0x647F_FFFF), // 100.64.0.0/10 (RFC 6598 CGNAT)
        (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8 (loopback)
        (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16 (RFC 3927 link-local)
        (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12 (RFC 1918)
        (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16 (RFC 1918)
        (0xC612_0000, 0xC613_FFFF), // 198.18.0.0/15 (RFC 2544 benchmark / fake-ip)
        (0xE000_0000, 0xFFFF_FFFF), // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
    ]

    private struct TableSnapshot {
        let allCIDRs: [IPv4CIDR]
        let starts: [UInt32]
        let ends: [UInt32]
        let version: String
        let packedBase64: String
    }

    private let tableLock: OSAllocatedUnfairLock<TableSnapshot>
    private let directDomains: Set<String>
    private let proxyDomains: Set<String>

    public var ruleVersion: String { tableLock.withLock { $0.version } }
    public var cidrCount: Int { tableLock.withLock { $0.allCIDRs.count } }
    public var currentPackedBase64: String { tableLock.withLock { $0.packedBase64 } }
    public var allCIDRs: [IPv4CIDR] { tableLock.withLock { $0.allCIDRs } }

    private init() {
        let cidrs = Self.decodePackedBase64(SplitRuleData.packedCIDRsBase64)
            .filter { Self.isValidPublicBypassCIDR($0) }
        let snap = TableSnapshot(
            allCIDRs: cidrs,
            starts: cidrs.map(\.network),
            ends: cidrs.map(\.end),
            version: SplitRuleData.ruleVersion,
            packedBase64: SplitRuleData.packedCIDRsBase64
        )
        self.tableLock = OSAllocatedUnfairLock(initialState: snap)
        self.directDomains = Set(SplitRuleData.directDomainSuffixes.map { $0.lowercased() })
        self.proxyDomains = Set(Self.proxyDomainSuffixes.map { $0.lowercased() })
    }

    /// Returns `true` iff `cidr` is a public routable bypass prefix (`8 <= prefixLen <= 32`)
    /// that does not overlap default routes, RFC 1918, loopback, link-local, CGNAT, benchmark, or multicast/reserved space.
    public static func isValidPublicBypassCIDR(_ cidr: IPv4CIDR) -> Bool {
        guard cidr.prefixLen >= 8 && cidr.prefixLen <= 32 else { return false }
        for range in reservedBypassRanges {
            if cidr.network <= range.end && range.start <= cidr.end {
                return false
            }
        }
        return true
    }

    /// Hot-reloads the IPv4 CIDR table from a verified packed Base64 blob (used on startup cache load & live updates).
    @discardableResult
    public func applyPackedBase64(_ b64: String, version: String) -> Int? {
        let cidrs = Self.decodePackedBase64(b64)
        guard cidrs.count >= 2000 && cidrs.count <= 25000 else { return nil }
        guard cidrs.allSatisfy(Self.isValidPublicBypassCIDR) else { return nil }
        let sorted = cidrs.sorted { $0.network < $1.network }
        let snap = TableSnapshot(
            allCIDRs: sorted,
            starts: sorted.map(\.network),
            ends: sorted.map(\.end),
            version: version.isEmpty ? Self.todayISO() : version,
            packedBase64: b64
        )
        tableLock.withLock { $0 = snap }
        return sorted.count
    }

    /// Parses raw CIDR text (`a.b.c.d/p` per line, ignoring comments and IPv6), rejecting
    /// prefixes < 8, default routes, and RFC 1918/loopback/link-local/CGNAT/reserved ranges,
    /// then packs valid public CIDRs into compact Base64.
    public static func parseAndPackCIDRText(_ text: String) -> (packedBase64: String, count: Int)? {
        var cidrs: [IPv4CIDR] = []
        cidrs.reserveCapacity(4500)
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.contains(":") { continue }
            guard let slash = line.firstIndex(of: "/") else { continue }
            let ipStr = String(line[..<slash])
            let prefStr = String(line[line.index(after: slash)...])
            guard let ip = parseIPv4HostOrder(ipStr), let pref = UInt8(prefStr), pref >= 8 && pref <= 32 else { continue }
            let cidr = IPv4CIDR(network: ip, prefixLen: pref)
            guard isValidPublicBypassCIDR(cidr) else { continue }
            cidrs.append(cidr)
        }
        guard cidrs.count >= 2000 && cidrs.count <= 25000 else { return nil }
        cidrs.sort { $0.network < $1.network }
        var bytes = Data(capacity: cidrs.count * 5)
        for c in cidrs {
            bytes.append(UInt8((c.network >> 24) & 0xFF))
            bytes.append(UInt8((c.network >> 16) & 0xFF))
            bytes.append(UInt8((c.network >> 8) & 0xFF))
            bytes.append(UInt8(c.network & 0xFF))
            bytes.append(c.prefixLen)
        }
        return (bytes.base64EncodedString(), cidrs.count)
    }

    /// Fetches the latest rule text from GitHub Raw / jsDelivr CDN, validates & hot-reloads into `SplitRules.shared`.
    public func refreshFromRemote(using session: URLSession? = nil) async throws -> (version: String, count: Int, packedBase64: String) {
        let sess: URLSession
        if let session {
            sess = session
        } else {
            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = 12
            cfg.timeoutIntervalForResource = 18
            sess = URLSession(configuration: cfg)
        }
        var lastError: Error?
        for url in Self.ruleUpdateURLs {
            do {
                var req = URLRequest(url: url)
                req.setValue("Yamabiko/3.1", forHTTPHeaderField: "User-Agent")
                let (data, resp) = try await sess.data(for: req)
                guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                      let text = String(data: data, encoding: .utf8),
                      let packed = Self.parseAndPackCIDRText(text) else {
                    continue
                }
                let ver = Self.todayISO()
                guard let applied = applyPackedBase64(packed.packedBase64, version: ver) else { continue }
                return (ver, applied, packed.packedBase64)
            } catch {
                lastError = error
            }
        }
        throw lastError ?? NSError(domain: "SplitRules", code: 1, userInfo: [NSLocalizedDescriptionKey: "规则拉取失败，请检查网络"])
    }

    /// O(log n) binary search against all merged IPv4 CIDRs (~50 ns).
    /// Explicitly rejects loopback/private/unspecified/multicast so Smart-DNS never accepts poisoned answers.
    public func isDirectPublicIPv4(_ hostIP: UInt32) -> Bool {
        if Self.isLocalOrPrivateIPv4(hostIP) { return false }
        return tableLock.withLock { st in
            let n = st.starts.count
            if n == 0 { return false }
            var lo = 0
            var hi = n - 1
            while lo <= hi {
                let mid = (lo + hi) >> 1
                if hostIP < st.starts[mid] {
                    if mid == 0 { return false }
                    hi = mid - 1
                } else if hostIP > st.ends[mid] {
                    lo = mid + 1
                } else {
                    return true
                }
            }
            return false
        }
    }

    public func isDirectPublicIPv4(networkOrder addr: in_addr) -> Bool {
        isDirectPublicIPv4(UInt32(bigEndian: addr.s_addr))
    }

    /// Matches exact domain or any parent suffix (e.g. `sub.taobao.com` -> `taobao.com`, `foo.cn` -> `cn`).
    public func isDirectDomain(_ rawHost: String) -> Bool {
        Self.matchesDomainSuffix(rawHost, in: directDomains)
    }

    /// Matches exact domain or any parent suffix in the canonical 61-domain overseas/proxy list
    /// (e.g. `api.openai.com` -> `openai.com`).
    public func matchesProxyDomain(_ rawHost: String) -> Bool {
        Self.matchesDomainSuffix(rawHost, in: proxyDomains)
    }

    private static func matchesDomainSuffix(_ rawHost: String, in set: Set<String>) -> Bool {
        var s = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty else { return false }
        if set.contains(s) { return true }
        var idx = s.startIndex
        while let dot = s[idx...].firstIndex(of: ".") {
            let next = s.index(after: dot)
            if next >= s.endIndex { break }
            let suffix = String(s[next...])
            if set.contains(suffix) { return true }
            idx = next
        }
        return false
    }

    /// Returns zero-false-positive subset of bypass CIDRs with `prefixLen <= maxPrefixLen`,
    /// always guaranteeing domestic DNS resolvers (`223.5.5.5/32`, `119.29.29.29/32`) are bypassed.
    public func bypassCIDRs(maxPrefixLen: UInt8 = 32) -> [IPv4CIDR] {
        let base = tableLock.withLock { $0.allCIDRs }
        var out = maxPrefixLen >= 32 ? base : base.filter { $0.prefixLen <= maxPrefixLen }
        for dns in Self.domesticDNSServers {
            if let ip = Self.parseIPv4HostOrder(dns) {
                let alreadyCovered = out.contains { ip >= $0.network && ip <= $0.end }
                if !alreadyCovered {
                    out.append(IPv4CIDR(network: ip, prefixLen: 32))
                }
            }
        }
        return out
    }

    /// Computes a collision-free virtual DNS IP inside the TUN subnet (e.g. `10.9.0.254`).
    public static func virtualDNSIP(for tunAddrCIDR: String) -> String {
        let parts = tunAddrCIDR.split(separator: "/")
        let localIPStr = parts.first.map(String.init) ?? "10.9.0.42"
        let prefix = parts.count == 2 ? max(8, min(30, Int(parts[1]) ?? 24)) : 24
        guard let localIP = parseIPv4HostOrder(localIPStr) else { return "10.9.0.254" }
        let mask: UInt32 = ~UInt32(0) << UInt32(32 - prefix)
        let net = localIP & mask
        let bcast = net | ~mask
        let candidate = bcast - 1
        if candidate != localIP && candidate != (net | 1) {
            return formatIPv4(candidate)
        }
        return formatIPv4(bcast - 2)
    }

    public static func isLocalOrPrivateIPv4(_ ip: UInt32) -> Bool {
        let a = (ip >> 24) & 0xFF
        let b = (ip >> 16) & 0xFF
        if a == 0 || a == 127 { return true }
        if a == 10 { return true }
        if a == 172 && (b >= 16 && b <= 31) { return true }
        if a == 192 && b == 168 { return true }
        if a == 169 && b == 254 { return true }
        if a == 100 && (b >= 64 && b <= 127) { return true }
        if a == 198 && (b == 18 || b == 19) { return true }
        if a >= 224 { return true }
        return false
    }

    public static func parseIPv4HostOrder(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    public static func formatIPv4(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }

    private static func decodePackedBase64(_ b64: String) -> [IPv4CIDR] {
        guard let raw = Data(base64Encoded: b64) else { return [] }
        let count = raw.count / 5
        var decoded: [IPv4CIDR] = []
        decoded.reserveCapacity(count)
        raw.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<count {
                let off = i * 5
                let ip = (UInt32(base[off]) << 24)
                    | (UInt32(base[off + 1]) << 16)
                    | (UInt32(base[off + 2]) << 8)
                    | UInt32(base[off + 3])
                decoded.append(IPv4CIDR(network: ip, prefixLen: base[off + 4]))
            }
        }
        return decoded
    }

    private static func todayISO() -> String {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd"
        return df.string(from: Date())
    }
}

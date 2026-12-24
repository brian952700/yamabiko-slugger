import Darwin
import Foundation
import os
import TsubasaCore

/// Pure Swift RFC 1035 DNS A-record resolver supporting both Global Mode (strictly via `utun`)
/// and Rule Mode (Smart-DNS: direct domestic lookup for direct domains & verified CN IPs,
/// zero-poisoning tunnel lookup for everything else).
final class TunnelDNSResolver: @unchecked Sendable {
    struct ResolvedRoute: Sendable {
        let ip: in_addr
        let direct: Bool
    }

    private struct CacheKey: Hashable {
        let host: String
        let ruleMode: Bool
        let strictPrivacyDNS: Bool
    }

    private struct CacheEntry {
        let ip: in_addr
        let direct: Bool
        let expiresAt: ContinuousClock.Instant
    }

    private let cacheLock = OSAllocatedUnfairLock<[CacheKey: CacheEntry]>(initialState: [:])

    private struct DirectDecisionEntry {
        let ip: in_addr? // nil means "use remote tunnel stream directly"
        let expiresAt: ContinuousClock.Instant
    }
    private let directCacheLock = OSAllocatedUnfairLock<[CacheKey: DirectDecisionEntry]>(initialState: [:])

    /// Fast Rule/Global routing decision when `TsubasaStream` (server-side DNS) is active.
    /// Returns a direct IPv4 if the host should connect directly on the Mac; returns `nil` if
    /// the proxy should open a `TsubasaStream` directly to `host:port` (0-RTT remote DNS!).
    func tryResolveDirectForStream(host rawHost: String, ruleMode: Bool, strictPrivacyDNS: Bool = false) -> in_addr? {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty else { return nil }

        if host == "localhost" || host.hasSuffix(".localhost") {
            return in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)
        }
        var literal = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &literal) == 1 }) {
            let isDirect = Self.isLocalOrPrivateIPv4(literal)
                || (ruleMode && SplitRules.shared.isDirectPublicIPv4(networkOrder: literal))
            return isDirect ? literal : nil
        }
        if host.hasSuffix(".local") || !host.contains(".") {
            return resolveSystemIPv4(host: host)
        }
        // Global mode: send domain straight to server in 1-RTT OPEN without any local DNS query!
        guard ruleMode else { return nil }

        // Curated overseas/proxy domains: bypass domestic DNS completely (zero plaintext leak, zero 300ms stall!).
        if SplitRules.shared.matchesProxyDomain(host) {
            return nil
        }

        let cKey = CacheKey(host: host, ruleMode: true, strictPrivacyDNS: strictPrivacyDNS)
        let now: ContinuousClock.Instant = .now
        if let cached = directCacheLock.withLock({ $0[cKey] }), cached.expiresAt > now {
            return cached.ip
        }

        if SplitRules.shared.isDirectDomain(host) {
            for domDNS in SplitRules.domesticDNSServers {
                if let (ip, ttl, truncated) = queryADirect(host: host, dnsServer: domDNS, timeoutMs: 800) {
                    if !truncated {
                        storeDirectCache(key: cKey, ip: ip, ttl: ttl, now: now)
                    }
                    return ip
                }
            }
            if let sysIP = resolveSystemIPv4(host: host) {
                storeDirectCache(key: cKey, ip: sysIP, ttl: 60, now: now)
                return sysIP
            }
            return nil
        }

        // Strict Privacy DNS mode: ONLY directDomainSuffixes query domestic DNS;
        // all unknown domains go exclusively through remote TsubasaStream.
        if strictPrivacyDNS {
            return nil
        }

        // Unknown domain in Rule Mode: fast domestic Smart-DNS probe (~15ms).
        // ONLY direct if domestic returns a strict public CN IPv4; otherwise open remote stream immediately!
        if let (domIP, domTTL, truncated) = queryADirect(host: host, dnsServer: SplitRules.domesticDNSServers[0], timeoutMs: 300),
           SplitRules.shared.isDirectPublicIPv4(networkOrder: domIP) {
            if !truncated {
                storeDirectCache(key: cKey, ip: domIP, ttl: domTTL, now: now)
            }
            return domIP
        }
        storeDirectCache(key: cKey, ip: nil, ttl: 120, now: now)
        return nil
    }

    private func storeDirectCache(key: CacheKey, ip: in_addr?, ttl: Int, now: ContinuousClock.Instant) {
        let clampTTL = max(15, min(300, ttl))
        directCacheLock.withLock { map in
            if map.count > 1024 { map.removeAll() }
            map[key] = DirectDecisionEntry(ip: ip, expiresAt: now + .seconds(clampTTL))
        }
    }

    func resolveWithPolicy(
        host rawHost: String,
        ifIndex: UInt32,
        bindIP: String,
        dnsServers: [String],
        ruleMode: Bool,
        strictPrivacyDNS: Bool = false
    ) -> ResolvedRoute? {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty else { return nil }

        // Localhost always resolves to 127.0.0.1 directly.
        if host == "localhost" || host.hasSuffix(".localhost") {
            return ResolvedRoute(ip: in_addr(s_addr: UInt32(0x7F00_0001).bigEndian), direct: true)
        }

        // Direct IPv4 literal?
        var literal = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &literal) == 1 }) {
            let isDirect = Self.isLocalOrPrivateIPv4(literal)
                || (ruleMode && SplitRules.shared.isDirectPublicIPv4(networkOrder: literal))
            return ResolvedRoute(ip: literal, direct: isDirect)
        }

        // mDNS (.local) or unqualified local hostnames: resolve via local OS resolver directly.
        if host.hasSuffix(".local") || !host.contains(".") {
            if let ip = resolveSystemIPv4(host: host) {
                return ResolvedRoute(ip: ip, direct: true)
            }
            return nil
        }

        // Cache hit?
        let cKey = CacheKey(host: host, ruleMode: ruleMode, strictPrivacyDNS: strictPrivacyDNS)
        let now: ContinuousClock.Instant = .now
        if let cached = cacheLock.withLock({ $0[cKey] }), cached.expiresAt > now {
            return ResolvedRoute(ip: cached.ip, direct: cached.direct)
        }

        if ruleMode && !SplitRules.shared.matchesProxyDomain(host) {
            // Fast-path: known direct domain -> query domestic DNS directly on host (zero tunnel RTT).
            if SplitRules.shared.isDirectDomain(host) {
                for domDNS in SplitRules.domesticDNSServers {
                    if let (ip, ttl, truncated) = queryADirect(host: host, dnsServer: domDNS, timeoutMs: 800) {
                        if !truncated {
                            storeCache(key: cKey, ip: ip, direct: true, ttl: ttl, now: now)
                        }
                        return ResolvedRoute(ip: ip, direct: true)
                    }
                }
                if let sysIP = resolveSystemIPv4(host: host) {
                    storeCache(key: cKey, ip: sysIP, direct: true, ttl: 60, now: now)
                    return ResolvedRoute(ip: sysIP, direct: true)
                }
            } else if !strictPrivacyDNS {
                // Unknown domain Smart-DNS: probe domestic DNS first (fast ~15ms);
                // ONLY accept if returned IP is a strict public CN IPv4 (GFW never poisons into CN IP space).
                if let (domIP, domTTL, truncated) = queryADirect(host: host, dnsServer: SplitRules.domesticDNSServers[0], timeoutMs: 350),
                   SplitRules.shared.isDirectPublicIPv4(networkOrder: domIP) {
                    if !truncated {
                        storeCache(key: cKey, ip: domIP, direct: true, ttl: domTTL, now: now)
                    }
                    return ResolvedRoute(ip: domIP, direct: true)
                }
            }
        }

        // Clean unpoisoned lookup via tunnel DNS (`1.1.1.1` / `8.8.8.8` over `utun`).
        let servers = dnsServers.isEmpty ? ["1.1.1.1", "8.8.8.8"] : dnsServers
        for server in servers {
            if let (ip, ttl, truncated) = queryA(host: host, dnsServer: server, ifIndex: ifIndex, bindIP: bindIP) {
                let isDirect = Self.isLocalOrPrivateIPv4(ip)
                    || (ruleMode && SplitRules.shared.isDirectPublicIPv4(networkOrder: ip))
                if !truncated {
                    storeCache(key: cKey, ip: ip, direct: isDirect, ttl: ttl, now: now)
                }
                return ResolvedRoute(ip: ip, direct: isDirect)
            }
        }

        // Fallback for private/corporate intranet domains (only resolvable by local LAN DNS).
        if let localIP = resolveSystemIPv4(host: host), Self.isLocalOrPrivateIPv4(localIP) {
            return ResolvedRoute(ip: localIP, direct: true)
        }
        return nil
    }

    func resolveIPv4(
        host rawHost: String,
        ifIndex: UInt32,
        bindIP: String,
        dnsServers: [String]
    ) -> in_addr? {
        resolveWithPolicy(host: rawHost, ifIndex: ifIndex, bindIP: bindIP, dnsServers: dnsServers, ruleMode: false)?.ip
    }

    private func storeCache(key: CacheKey, ip: in_addr, direct: Bool, ttl: Int, now: ContinuousClock.Instant) {
        let clampTTL = max(15, min(300, ttl))
        cacheLock.withLock { map in
            if map.count > 1024 { map.removeAll() }
            map[key] = CacheEntry(ip: ip, direct: direct, expiresAt: now + .seconds(clampTTL))
        }
    }

    /// Returns `true` for loopback, RFC 1918 LAN, link-local, CGNAT, and multicast addresses
    /// that must connect directly on the host instead of being forced into `utun`.
    static func isLocalOrPrivateIPv4(_ addr: in_addr) -> Bool {
        let ip = UInt32(bigEndian: addr.s_addr)
        let a = (ip >> 24) & 0xFF
        let b = (ip >> 16) & 0xFF
        if a == 127 || a == 0 { return true }                          // 127.0.0.0/8, 0.0.0.0/8
        if a == 10 {
            // Keep the tunnel virtual subnet 10.9.0.0/24 routable via utun if explicitly addressed.
            return !((ip & 0xFFFF_FF00) == 0x0A09_0000)
        }
        if a == 172 && (b >= 16 && b <= 31) { return true }            // 172.16.0.0/12
        if a == 192 && b == 168 { return true }                        // 192.168.0.0/16
        if a == 169 && b == 254 { return true }                        // 169.254.0.0/16
        if a == 100 && (b >= 64 && b <= 127) { return true }           // 100.64.0.0/10
        if a == 198 && (b == 18 || b == 19) { return true }            // 198.18.0.0/15 (benchmark/fake-ip)
        if a >= 224 { return true }                                    // 224.0.0.0/4 multicast + reserved
        return false
    }

    static func isLocalOrPrivateIPv6(_ addr: in6_addr) -> Bool {
        var copy = addr
        return withUnsafeBytes(of: &copy) { raw in
            guard raw.count == 16 else { return false }
            // ::1 loopback
            var isLoopback = true
            for i in 0..<15 where raw[i] != 0 { isLoopback = false; break }
            if isLoopback && raw[15] == 1 { return true }
            // fe80::/10 link-local
            if raw[0] == 0xFE && (raw[1] & 0xC0) == 0x80 { return true }
            // fc00::/7 unique local (ULA)
            if (raw[0] & 0xFE) == 0xFC { return true }
            return false
        }
    }

    private func resolveSystemIPv4(host: String) -> in_addr? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }
        return first.pointee.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            sin.pointee.sin_addr
        }
    }

    func clearCache() {
        cacheLock.withLock { $0.removeAll() }
        directCacheLock.withLock { $0.removeAll() }
    }

    private func queryA(host: String, dnsServer: String, ifIndex: UInt32, bindIP: String) -> (in_addr, Int, Bool)? {
        let txID = UInt16.random(in: 1...UInt16.max)
        guard let query = buildQuery(txID: txID, host: host) else { return nil }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var idx = ifIndex
        guard Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size)) == 0 else {
            return nil
        }

        var local = sockaddr_in()
        local.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        local.sin_family = sa_family_t(AF_INET)
        local.sin_port = 0
        _ = bindIP.withCString { inet_pton(AF_INET, $0, &local.sin_addr) }
        _ = withUnsafePointer(to: &local) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }

        var remote = sockaddr_in()
        remote.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        remote.sin_family = sa_family_t(AF_INET)
        remote.sin_port = UInt16(53).bigEndian
        guard dnsServer.withCString({ inet_pton(AF_INET, $0, &remote.sin_addr) == 1 }) else { return nil }

        let sent = query.withUnsafeBytes { raw in
            withUnsafePointer(to: &remote) { rptr in
                rptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        // Wait up to 2.0s via poll
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard Darwin.poll(&pfd, 1, 2000) > 0 else { return nil }

        var resp = [UInt8](repeating: 0, count: 1024)
        let n = resp.withUnsafeMutableBytes { raw in
            Darwin.recv(fd, raw.baseAddress, raw.count, 0)
        }
        guard n >= 12 else { return nil }
        return parseFirstARecord(resp: Array(resp[0..<n]), expectedTxID: txID)
    }

    /// Direct host UDP DNS query (no `IP_BOUND_IF -> utun`) used for domestic DNS in Rule Mode.
    private func queryADirect(host: String, dnsServer: String, timeoutMs: Int32) -> (in_addr, Int, Bool)? {
        let txID = UInt16.random(in: 1...UInt16.max)
        guard let query = buildQuery(txID: txID, host: host) else { return nil }

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var remote = sockaddr_in()
        remote.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        remote.sin_family = sa_family_t(AF_INET)
        remote.sin_port = UInt16(53).bigEndian
        guard dnsServer.withCString({ inet_pton(AF_INET, $0, &remote.sin_addr) == 1 }) else { return nil }

        let sent = query.withUnsafeBytes { raw in
            withUnsafePointer(to: &remote) { rptr in
                rptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard Darwin.poll(&pfd, 1, timeoutMs) > 0 else { return nil }

        var resp = [UInt8](repeating: 0, count: 1024)
        let n = resp.withUnsafeMutableBytes { raw in
            Darwin.recv(fd, raw.baseAddress, raw.count, 0)
        }
        guard n >= 12 else { return nil }
        return parseFirstARecord(resp: Array(resp[0..<n]), expectedTxID: txID)
    }

    private func buildQuery(txID: UInt16, host: String) -> [UInt8]? {
        var msg: [UInt8] = [
            UInt8(txID >> 8), UInt8(txID & 0xFF),
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ]
        for label in host.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty && bytes.count <= 63 else { return nil }
            msg.append(UInt8(bytes.count))
            msg.append(contentsOf: bytes)
        }
        msg.append(0x00) // root label
        msg.append(contentsOf: [0x00, 0x01]) // QTYPE = A (1)
        msg.append(contentsOf: [0x00, 0x01]) // QCLASS = IN (1)
        return msg
    }

    private func parseFirstARecord(resp: [UInt8], expectedTxID: UInt16) -> (in_addr, Int, Bool)? {
        let tx = (UInt16(resp[0]) << 8) | UInt16(resp[1])
        guard tx == expectedTxID else { return nil }
        let truncated = (resp[2] & 0x02) != 0
        let qdCount = Int((UInt16(resp[4]) << 8) | UInt16(resp[5]))
        let anCount = Int((UInt16(resp[6]) << 8) | UInt16(resp[7]))
        guard anCount > 0 else { return nil }

        var off = 12
        for _ in 0..<qdCount {
            guard let next = skipName(resp, from: off), next + 4 <= resp.count else { return nil }
            off = next + 4
        }

        for _ in 0..<anCount {
            guard let nameEnd = skipName(resp, from: off), nameEnd + 10 <= resp.count else { return nil }
            let rtype = (UInt16(resp[nameEnd]) << 8) | UInt16(resp[nameEnd + 1])
            let rclass = (UInt16(resp[nameEnd + 2]) << 8) | UInt16(resp[nameEnd + 3])
            let ttl = Int((UInt32(resp[nameEnd + 4]) << 24) | (UInt32(resp[nameEnd + 5]) << 16)
                | (UInt32(resp[nameEnd + 6]) << 8) | UInt32(resp[nameEnd + 7]))
            let rdLen = Int((UInt16(resp[nameEnd + 8]) << 8) | UInt16(resp[nameEnd + 9]))
            let rdStart = nameEnd + 10
            guard rdStart + rdLen <= resp.count else { return nil }

            if rtype == 1 && rclass == 1 && rdLen == 4 {
                let raw = (UInt32(resp[rdStart]) << 24)
                    | (UInt32(resp[rdStart + 1]) << 16)
                    | (UInt32(resp[rdStart + 2]) << 8)
                    | UInt32(resp[rdStart + 3])
                return (in_addr(s_addr: raw.bigEndian), ttl, truncated)
            }
            off = rdStart + rdLen
        }
        return nil
    }

    private func skipName(_ msg: [UInt8], from start: Int) -> Int? {
        var i = start
        var jumps = 0
        while i < msg.count {
            let b = msg[i]
            if b == 0 { return i + 1 }
            if (b & 0xC0) == 0xC0 {
                return i + 2 <= msg.count ? i + 2 : nil
            }
            i += 1 + Int(b)
            jumps += 1
            if jumps > 128 { return nil }
        }
        return nil
    }
}

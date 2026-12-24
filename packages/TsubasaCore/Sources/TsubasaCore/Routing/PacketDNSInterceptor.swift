// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Lightweight Layer-3 UDP:53 Smart-DNS interceptor for TUN-based Rule Mode (iOS & macOS Global TUN).
///
/// - Zero impact on non-DNS packets (~5 ns header check).
/// - Curated proxy domains (`SplitRules.matchesProxyDomain`) -> routed straight to in-band encrypted tunnel DNS (`1.1.1.1`)
///   with zero plaintext domestic DNS query and zero dual-race delay.
/// - Known direct domains (`*.cn` + curated direct list) -> direct UDP query to domestic DNS (`223.5.5.5` / `119.29.29.29`).
/// - Unknown `A` domains ->
///   - When `strictPrivacyDNS == true`: routed exclusively through encrypted tunnel DNS (zero plaintext leak).
///   - When `strictPrivacyDNS == false`: concurrent race between domestic DNS and in-band tunnel DNS (`1.1.1.1`):
///     - If domestic DNS replies with strict public CN IPv4s (`SplitRules.isDirectPublicIPv4`), accept immediately (~15 ms) for optimal local CDN.
///     - Otherwise discard domestic reply (preventing DNS poisoning) and deliver clean tunnel DNS response.
/// - `AAAA` (28), and `SVCB` (64) / `HTTPS` (65) when `suppressHTTPSSVCB == true` (default) -> instant empty `NOERROR` reply
///   to avoid dual-stack IPv6 leaks/stalls and keep HTTP traffic on BBR Streams.
public final class PacketDNSInterceptor: @unchecked Sendable {
    private struct CacheKey: Hashable {
        let qname: String
        let qtype: UInt16
    }

    private struct CacheEntry {
        let dnsPayload: Data
        let expiresAt: ContinuousClock.Instant
    }

    private struct PendingKey: Hashable {
        let srcIP: UInt32
        let srcPort: UInt16
        let txID: UInt16
    }

    private final class PendingQuery: @unchecked Sendable {
        let key: PendingKey
        let qname: String
        let qtype: UInt16
        let createdAt: ContinuousClock.Instant = .now
        var resolved: Bool = false
        var domesticFinished: Bool = false
        var bufferedRemoteDNS: Data?

        init(key: PendingKey, qname: String, qtype: UInt16) {
            self.key = key
            self.qname = qname
            self.qtype = qtype
        }
    }

    private struct State {
        var stopped: Bool = false
        var cache: [CacheKey: CacheEntry] = [:]
        var pending: [PendingKey: PendingQuery] = [:]
    }

    private let virtualDNSIP: UInt32
    private let remoteDNSIP: UInt32
    private let domesticDNSIPs: [UInt32]
    public let strictPrivacyDNS: Bool
    public let suppressHTTPSSVCB: Bool
    private let sendToTunnel: @Sendable (Data) -> Void
    private let deliverToTUN: @Sendable ([Data]) -> Void
    private let bindDomesticSocket: (@Sendable (Int32) -> Void)?

    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private let dnsQueue = DispatchQueue(label: "com.yamabiko.smartdns", qos: .userInitiated, attributes: .concurrent)

    public init(
        virtualDNS: String,
        remoteDNS: String = "1.1.1.1",
        domesticDNS: [String] = SplitRules.domesticDNSServers,
        strictPrivacyDNS: Bool = false,
        suppressHTTPSSVCB: Bool = true,
        bindDomesticSocket: (@Sendable (Int32) -> Void)? = nil,
        sendToTunnel: @escaping @Sendable (Data) -> Void,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void
    ) {
        self.virtualDNSIP = SplitRules.parseIPv4HostOrder(virtualDNS) ?? 0x0A09_00FE
        self.remoteDNSIP = SplitRules.parseIPv4HostOrder(remoteDNS) ?? 0x0101_0101
        let parsedDom = domesticDNS.compactMap { SplitRules.parseIPv4HostOrder($0) }
        self.domesticDNSIPs = parsedDom.isEmpty ? [0xDF05_0505, 0x771D_1D1D] : parsedDom
        self.strictPrivacyDNS = strictPrivacyDNS
        self.suppressHTTPSSVCB = suppressHTTPSSVCB
        self.bindDomesticSocket = bindDomesticSocket
        self.sendToTunnel = sendToTunnel
        self.deliverToTUN = deliverToTUN
    }

    public func stop() {
        stateLock.withLock { st in
            st.stopped = true
            st.pending.removeAll()
            st.cache.removeAll()
        }
    }

    /// Inspects outbound IPv4 packets read from TUN.
    /// Intercepts UDP packets destined to `virtualDNSIP:53` and returns remaining packets to send into `TsubasaEngine`.
    public func interceptOutbound(_ packets: [Data]) -> [Data] {
        if stateLock.withLock({ $0.stopped }) { return packets }
        var passthrough: [Data] = []
        passthrough.reserveCapacity(packets.count)

        for pkt in packets {
            if isVirtualDNSQuery(pkt) {
                handleOutboundDNS(pkt)
            } else {
                passthrough.append(pkt)
            }
        }
        return passthrough
    }

    /// Inspects inbound IPv4 packets delivered by `TsubasaEngine` before writing to TUN.
    /// Rewrites matching in-band remote DNS replies (`remoteDNSIP:53` -> `virtualDNSIP:53`) and drops duplicates already answered by domestic Smart-DNS.
    public func interceptInbound(_ packets: [Data]) -> [Data] {
        if stateLock.withLock({ $0.stopped }) { return packets }
        var out: [Data] = []
        out.reserveCapacity(packets.count)

        for pkt in packets {
            if let handled = handleInboundMaybeDNS(pkt) {
                if let rewritten = handled {
                    out.append(rewritten)
                }
            } else {
                out.append(pkt)
            }
        }
        return out
    }

    // MARK: - Outbound DNS Handling

    private func isVirtualDNSQuery(_ pkt: Data) -> Bool {
        guard pkt.count >= 40 else { return false }
        return pkt.withUnsafeBytes { raw -> Bool in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            if (b[0] >> 4) != 4 { return false }
            if b[9] != 17 { return false } // IPPROTO_UDP
            let ihl = Int(b[0] & 0x0F) * 4
            if ihl < 20 || pkt.count < ihl + 20 { return false }
            let dstIP = (UInt32(b[16]) << 24) | (UInt32(b[17]) << 16) | (UInt32(b[18]) << 8) | UInt32(b[19])
            if dstIP != virtualDNSIP { return false }
            let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
            return dstPort == 53
        }
    }

    private func handleOutboundDNS(_ pkt: Data) {
        guard let parsed = parseIPv4UDP(pkt), parsed.payload.count >= 12 else { return }
        let dns = parsed.payload
        let txID = (UInt16(dns[dns.startIndex]) << 8) | UInt16(dns[dns.startIndex + 1])

        guard let question = Self.parseDNSQuestion(dns) else {
            // Unparseable DNS payload: fall back cleanly to in-band tunnel DNS.
            forwardInBandToRemote(srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID, qname: "", qtype: 0, dnsPayload: dns, waitForDomestic: false)
            return
        }

        // Fast synthetic empty NOERROR for AAAA (28), and SVCB (64) / HTTPS (65) when suppressHTTPSSVCB is enabled:
        // - Prevents iOS/macOS Safari & URLSession from following `ipv6hint` records onto blackholed
        //   dual-stack campus/CERNET IPv6 networks (`2001:da8:...`) outside our IPv4 tunnel;
        // - Prevents `alpn=h3` from pushing web traffic onto HTTP/3 UDP/FEC instead of our faster BBR Streams.
        if question.qtype == 28 || (suppressHTTPSSVCB && (question.qtype == 64 || question.qtype == 65)) {
            if let emptyResp = Self.buildEmptyNoErrorResponse(for: dns) {
                let ipPkt = Self.buildIPv4UDP(
                    srcIP: virtualDNSIP, srcPort: 53,
                    dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                    payload: emptyResp
                )
                deliverToTUN([ipPkt])
            }
            return
        }

        // Cache hit?
        let cKey = CacheKey(qname: question.qname, qtype: question.qtype)
        let now: ContinuousClock.Instant = .now
        if let cached = stateLock.withLock({ $0.cache[cKey] }), cached.expiresAt > now {
            var resp = cached.dnsPayload
            if resp.count >= 2 {
                resp[resp.startIndex] = UInt8(txID >> 8)
                resp[resp.startIndex + 1] = UInt8(txID & 0xFF)
            }
            let ipPkt = Self.buildIPv4UDP(
                srcIP: virtualDNSIP, srcPort: 53,
                dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                payload: resp
            )
            deliverToTUN([ipPkt])
            return
        }

        // Fast-path curated overseas/proxy domains: route directly to encrypted tunnel DNS
        // with ZERO plaintext domestic DNS query and ZERO dual-race overhead.
        if SplitRules.shared.matchesProxyDomain(question.qname) {
            forwardInBandToRemote(
                srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                waitForDomestic: false
            )
            return
        }

        let isKnownDirect = SplitRules.shared.isDirectDomain(question.qname)
        let key = PendingKey(srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID)

        if isKnownDirect {
            // Fast-path direct domain: query domestic DNS directly; fall back to tunnel if unreachable.
            dnsQueue.async { [weak self] in
                guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                if let resp = self.queryDomesticDNS(query: dns, timeoutMs: 700) {
                    self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                } else {
                    self.forwardInBandToRemote(
                        srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                        qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                        waitForDomestic: false
                    )
                }
            }
            return
        }

        // Strict Privacy DNS mode: ONLY directDomainSuffixes query domestic DNS;
        // all unknown domains go exclusively through encrypted tunnel DNS.
        if strictPrivacyDNS {
            forwardInBandToRemote(
                srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                waitForDomestic: false
            )
            return
        }

        if question.qtype == 1 {
            // Unknown A query: concurrent Smart-DNS race (domestic direct vs in-band tunnel 1.1.1.1).
            let pq = forwardInBandToRemote(
                srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                waitForDomestic: true
            )
            dnsQueue.async { [weak self] in
                guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                let domResp = self.queryDomesticDNS(query: dns, timeoutMs: 450)
                let acceptDomestic: Bool
                if let domResp {
                    let (rcode, aRecords) = Self.extractARecords(from: domResp)
                    acceptDomestic = (rcode == 0) && !aRecords.isEmpty && aRecords.allSatisfy {
                        SplitRules.shared.isDirectPublicIPv4($0)
                    }
                } else {
                    acceptDomestic = false
                }

                enum Action {
                    case deliverDomestic(Data)
                    case deliverBufferedRemote(Data)
                    case none
                }
                let action: Action = self.stateLock.withLock { st in
                    guard !st.stopped, let cur = st.pending[key], cur === pq else { return .none }
                    if cur.resolved {
                        st.pending.removeValue(forKey: key)
                        return .none
                    }
                    cur.domesticFinished = true
                    if acceptDomestic, let domResp {
                        cur.resolved = true
                        st.pending.removeValue(forKey: key)
                        return .deliverDomestic(domResp)
                    }
                    if let remote = cur.bufferedRemoteDNS {
                        cur.resolved = true
                        cur.bufferedRemoteDNS = nil
                        st.pending.removeValue(forKey: key)
                        return .deliverBufferedRemote(remote)
                    }
                    return .none
                }

                switch action {
                case .deliverDomestic(let resp):
                    self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                case .deliverBufferedRemote(let resp):
                    self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                case .none:
                    break
                }
            }
            return
        }

        // Other query types (TXT, SRV, MX, and HTTPS/SVCB when suppressHTTPSSVCB is false) for non-direct domains -> clean tunnel DNS.
        forwardInBandToRemote(
            srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
            qname: question.qname, qtype: question.qtype, dnsPayload: dns,
            waitForDomestic: false
        )
    }

    @discardableResult
    private func forwardInBandToRemote(
        srcIP: UInt32,
        srcPort: UInt16,
        txID: UInt16,
        qname: String,
        qtype: UInt16,
        dnsPayload: Data,
        waitForDomestic: Bool
    ) -> PendingQuery {
        let key = PendingKey(srcIP: srcIP, srcPort: srcPort, txID: txID)
        let pq = PendingQuery(key: key, qname: qname, qtype: qtype)
        pq.domesticFinished = !waitForDomestic

        stateLock.withLock { st in
            // Prune stale pending entries (> 6s)
            if st.pending.count > 128 {
                let cutoff: ContinuousClock.Instant = .now - .seconds(6)
                st.pending = st.pending.filter { $0.value.createdAt > cutoff }
            }
            st.pending[key] = pq
        }

        let rewritten = Self.buildIPv4UDP(
            srcIP: srcIP, srcPort: srcPort,
            dstIP: remoteDNSIP, dstPort: 53,
            payload: dnsPayload
        )
        sendToTunnel(rewritten)
        return pq
    }

    // MARK: - Inbound Remote DNS Reply Handling

    /// Returns `nil` if packet is NOT a pending remote DNS reply (pass through unchanged).
    /// Returns `.some(nil)` if packet WAS a duplicate remote DNS reply that should be dropped.
    /// Returns `.some(data)` with the rewritten DNS reply (`srcIP = virtualDNSIP`) ready for TUN.
    private func handleInboundMaybeDNS(_ pkt: Data) -> Data?? {
        guard pkt.count >= 40 else { return nil }
        let isRemoteReply = pkt.withUnsafeBytes { raw -> Bool in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            if (b[0] >> 4) != 4 || b[9] != 17 { return false }
            let ihl = Int(b[0] & 0x0F) * 4
            if ihl < 20 || pkt.count < ihl + 20 { return false }
            let srcIP = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
            if srcIP != remoteDNSIP { return false }
            let srcPort = (UInt16(b[ihl]) << 8) | UInt16(b[ihl + 1])
            return srcPort == 53
        }
        guard isRemoteReply, let parsed = parseIPv4UDP(pkt), parsed.payload.count >= 12 else { return nil }
        let dns = parsed.payload
        let txID = (UInt16(dns[dns.startIndex]) << 8) | UInt16(dns[dns.startIndex + 1])
        let key = PendingKey(srcIP: parsed.dstIP, srcPort: parsed.dstPort, txID: txID)

        enum Decision {
            case notOurs
            case dropDuplicate
            case deliverNow(qname: String, qtype: UInt16)
            case deferBriefly(PendingQuery)
        }

        let dec: Decision = stateLock.withLock { st in
            guard let pq = st.pending[key] else { return .notOurs }
            if pq.resolved {
                st.pending.removeValue(forKey: key)
                return .dropDuplicate
            }
            if pq.domesticFinished {
                pq.resolved = true
                st.pending.removeValue(forKey: key)
                return .deliverNow(qname: pq.qname, qtype: pq.qtype)
            }
            // Rare case: tunnel answered before domestic DNS -> hold briefly (60ms) so fast domestic CN IP can win.
            pq.bufferedRemoteDNS = dns
            return .deferBriefly(pq)
        }

        switch dec {
        case .notOurs:
            return nil
        case .dropDuplicate:
            return .some(nil)
        case .deliverNow(let qname, let qtype):
            if !qname.isEmpty {
                cacheResponse(qname: qname, qtype: qtype, resp: dns)
            }
            let rewritten = Self.buildIPv4UDP(
                srcIP: virtualDNSIP, srcPort: 53,
                dstIP: parsed.dstIP, dstPort: parsed.dstPort,
                payload: dns
            )
            return .some(rewritten)
        case .deferBriefly(let pq):
            dnsQueue.asyncAfter(deadline: .now() + .milliseconds(60)) { [weak self] in
                guard let self else { return }
                let toSend: (Data, String, UInt16)? = self.stateLock.withLock { st in
                    guard !st.stopped, let cur = st.pending[key], cur === pq, !cur.resolved, let buf = cur.bufferedRemoteDNS else {
                        return nil
                    }
                    cur.resolved = true
                    cur.bufferedRemoteDNS = nil
                    st.pending.removeValue(forKey: key)
                    return (buf, cur.qname, cur.qtype)
                }
                if let (resp, qname, qtype) = toSend {
                    if !qname.isEmpty {
                        self.cacheResponse(qname: qname, qtype: qtype, resp: resp)
                    }
                    let rewritten = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.dstIP, dstPort: parsed.dstPort,
                        payload: resp
                    )
                    self.deliverToTUN([rewritten])
                }
            }
            return .some(nil)
        }
    }

    // MARK: - Direct Domestic UDP DNS Query

    private func queryDomesticDNS(query: Data, timeoutMs: Int32) -> Data? {
        for ipHost in domesticDNSIPs {
            if let resp = queryUDPOnce(query: query, serverHostOrder: ipHost, timeoutMs: timeoutMs) {
                return resp
            }
        }
        return nil
    }

    private func queryUDPOnce(query: Data, serverHostOrder: UInt32, timeoutMs: Int32) -> Data? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        bindDomesticSocket?(fd)

        var remote = sockaddr_in()
        remote.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        remote.sin_family = sa_family_t(AF_INET)
        remote.sin_port = UInt16(53).bigEndian
        remote.sin_addr = in_addr(s_addr: serverHostOrder.bigEndian)

        let sent = query.withUnsafeBytes { raw in
            withUnsafePointer(to: &remote) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.sendto(fd, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        guard Darwin.poll(&pfd, 1, timeoutMs) > 0 else { return nil }

        var buf = [UInt8](repeating: 0, count: 1232)
        let n = buf.withUnsafeMutableBytes { raw in
            Darwin.recv(fd, raw.baseAddress, raw.count, 0)
        }
        guard n >= 12 else { return nil }
        // Verify TXID matches request
        guard buf[0] == query[query.startIndex] && buf[1] == query[query.startIndex + 1] else { return nil }
        return Data(bytes: buf, count: n)
    }

    private func cacheResponse(qname: String, qtype: UInt16, resp: Data) {
        // Never cache truncated UDP responses (TC=1, bit 1 of byte 2); clients retry over TCP:53.
        guard resp.count >= 12, (resp[resp.startIndex + 2] & 0x02) == 0 else { return }
        let (rcode, _) = Self.extractARecords(from: resp)
        guard rcode == 0 else { return }
        let ttl = max(30, min(300, Self.extractMinTTL(from: resp)))
        let key = CacheKey(qname: qname, qtype: qtype)
        let exp: ContinuousClock.Instant = .now + .seconds(ttl)
        stateLock.withLock { st in
            if st.cache.count >= 512 { st.cache.removeAll() }
            st.cache[key] = CacheEntry(dnsPayload: resp, expiresAt: exp)
        }
    }

    // MARK: - RFC 1035 DNS Parsing & Synthetic Replies

    public static func parseDNSQuestion(_ dns: Data) -> (qname: String, qtype: UInt16)? {
        let bytes = [UInt8](dns)
        guard bytes.count >= 17 else { return nil }
        let qdCount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdCount >= 1 else { return nil }
        var idx = 12
        var labels: [String] = []
        while idx < bytes.count {
            let len = Int(bytes[idx])
            if len == 0 {
                idx += 1
                break
            }
            if (len & 0xC0) != 0 { return nil } // unexpected compression in question
            idx += 1
            guard idx + len <= bytes.count else { return nil }
            if let s = String(bytes: bytes[idx..<(idx + len)], encoding: .utf8) {
                labels.append(s.lowercased())
            }
            idx += len
            if labels.count > 64 { return nil }
        }
        guard idx + 4 <= bytes.count else { return nil }
        let qtype = (UInt16(bytes[idx]) << 8) | UInt16(bytes[idx + 1])
        return (labels.joined(separator: "."), qtype)
    }

    public static func extractARecords(from dns: Data) -> (rcode: Int, ips: [UInt32]) {
        let b = [UInt8](dns)
        guard b.count >= 12 else { return (-1, []) }
        let rcode = Int(b[3] & 0x0F)
        let qdCount = Int((UInt16(b[4]) << 8) | UInt16(b[5]))
        let anCount = Int((UInt16(b[6]) << 8) | UInt16(b[7]))
        var off = 12
        for _ in 0..<qdCount {
            guard let next = skipDNSName(b, from: off), next + 4 <= b.count else { return (rcode, []) }
            off = next + 4
        }
        var ips: [UInt32] = []
        for _ in 0..<anCount {
            guard let nameEnd = skipDNSName(b, from: off), nameEnd + 10 <= b.count else { break }
            let rtype = (UInt16(b[nameEnd]) << 8) | UInt16(b[nameEnd + 1])
            let rclass = (UInt16(b[nameEnd + 2]) << 8) | UInt16(b[nameEnd + 3])
            let rdLen = Int((UInt16(b[nameEnd + 8]) << 8) | UInt16(b[nameEnd + 9]))
            let rdStart = nameEnd + 10
            guard rdStart + rdLen <= b.count else { break }
            if rtype == 1 && rclass == 1 && rdLen == 4 {
                let ip = (UInt32(b[rdStart]) << 24)
                    | (UInt32(b[rdStart + 1]) << 16)
                    | (UInt32(b[rdStart + 2]) << 8)
                    | UInt32(b[rdStart + 3])
                ips.append(ip)
            }
            off = rdStart + rdLen
        }
        return (rcode, ips)
    }

    private static func extractMinTTL(from dns: Data) -> Int {
        let b = [UInt8](dns)
        guard b.count >= 12 else { return 60 }
        let qdCount = Int((UInt16(b[4]) << 8) | UInt16(b[5]))
        let anCount = Int((UInt16(b[6]) << 8) | UInt16(b[7]))
        var off = 12
        for _ in 0..<qdCount {
            guard let next = skipDNSName(b, from: off), next + 4 <= b.count else { return 60 }
            off = next + 4
        }
        var minTTL = 120
        var found = false
        for _ in 0..<anCount {
            guard let nameEnd = skipDNSName(b, from: off), nameEnd + 10 <= b.count else { break }
            let ttl = Int((UInt32(b[nameEnd + 4]) << 24)
                | (UInt32(b[nameEnd + 5]) << 16)
                | (UInt32(b[nameEnd + 6]) << 8)
                | UInt32(b[nameEnd + 7]))
            let rdLen = Int((UInt16(b[nameEnd + 8]) << 8) | UInt16(b[nameEnd + 9]))
            if !found || ttl < minTTL {
                minTTL = ttl
                found = true
            }
            off = nameEnd + 10 + rdLen
        }
        return found ? minTTL : 60
    }

    private static func skipDNSName(_ b: [UInt8], from start: Int) -> Int? {
        var i = start
        var jumps = 0
        while i < b.count {
            let len = Int(b[i])
            if len == 0 { return i + 1 }
            if (len & 0xC0) == 0xC0 {
                return i + 2 <= b.count ? i + 2 : nil
            }
            i += 1 + len
            jumps += 1
            if jumps > 128 { return nil }
        }
        return nil
    }

    /// Builds a valid RFC 1035 empty NOERROR response (ANCOUNT = 0) copying the request's question section.
    private static func buildEmptyNoErrorResponse(for req: Data) -> Data? {
        let b = [UInt8](req)
        guard b.count >= 17 else { return nil }
        guard let qEnd = skipDNSName(b, from: 12), qEnd + 4 <= b.count else { return nil }
        let questionEnd = qEnd + 4
        var resp = [UInt8](repeating: 0, count: questionEnd)
        resp[0] = b[0]
        resp[1] = b[1]
        resp[2] = 0x81 // QR=1, RD=1
        resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0x00
        resp[5] = 0x01 // QDCOUNT=1
        // ANCOUNT/NSCOUNT/ARCOUNT = 0
        for i in 12..<questionEnd {
            resp[i] = b[i]
        }
        return Data(resp)
    }

    // MARK: - IPv4 + UDP Packet Codec

    private struct ParsedUDP {
        let srcIP: UInt32
        let srcPort: UInt16
        let dstIP: UInt32
        let dstPort: UInt16
        let payload: Data
    }

    private func parseIPv4UDP(_ pkt: Data) -> ParsedUDP? {
        guard pkt.count >= 28 else { return nil }
        return pkt.withUnsafeBytes { raw -> ParsedUDP? in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let ihl = Int(b[0] & 0x0F) * 4
            guard ihl >= 20, pkt.count >= ihl + 8 else { return nil }
            let udpLen = Int((UInt16(b[ihl + 4]) << 8) | UInt16(b[ihl + 5]))
            guard udpLen >= 8, ihl + udpLen <= pkt.count else { return nil }
            let srcIP = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
            let dstIP = (UInt32(b[16]) << 24) | (UInt32(b[17]) << 16) | (UInt32(b[18]) << 8) | UInt32(b[19])
            let srcPort = (UInt16(b[ihl]) << 8) | UInt16(b[ihl + 1])
            let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
            let payload = Data(bytes: b.advanced(by: ihl + 8), count: udpLen - 8)
            return ParsedUDP(srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort, payload: payload)
        }
    }

    public static func buildIPv4UDP(
        srcIP: UInt32,
        srcPort: UInt16,
        dstIP: UInt32,
        dstPort: UInt16,
        payload: Data
    ) -> Data {
        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen
        var buf = [UInt8](repeating: 0, count: totalLen)

        // IPv4 Header (20 bytes)
        buf[0] = 0x45
        buf[1] = 0x00
        buf[2] = UInt8((totalLen >> 8) & 0xFF)
        buf[3] = UInt8(totalLen & 0xFF)
        let id = UInt16.random(in: 1...UInt16.max)
        buf[4] = UInt8(id >> 8)
        buf[5] = UInt8(id & 0xFF)
        buf[6] = 0x00
        buf[7] = 0x00
        buf[8] = 64 // TTL
        buf[9] = 17 // UDP
        buf[12] = UInt8((srcIP >> 24) & 0xFF)
        buf[13] = UInt8((srcIP >> 16) & 0xFF)
        buf[14] = UInt8((srcIP >> 8) & 0xFF)
        buf[15] = UInt8(srcIP & 0xFF)
        buf[16] = UInt8((dstIP >> 24) & 0xFF)
        buf[17] = UInt8((dstIP >> 16) & 0xFF)
        buf[18] = UInt8((dstIP >> 8) & 0xFF)
        buf[19] = UInt8(dstIP & 0xFF)

        let ipCsum = onesComplementChecksum(buf, offset: 0, length: 20, initialSum: 0)
        buf[10] = UInt8(ipCsum >> 8)
        buf[11] = UInt8(ipCsum & 0xFF)

        // UDP Header (8 bytes)
        buf[20] = UInt8(srcPort >> 8)
        buf[21] = UInt8(srcPort & 0xFF)
        buf[22] = UInt8(dstPort >> 8)
        buf[23] = UInt8(dstPort & 0xFF)
        buf[24] = UInt8((udpLen >> 8) & 0xFF)
        buf[25] = UInt8(udpLen & 0xFF)
        if !payload.isEmpty {
            payload.copyBytes(to: &buf[28], count: payload.count)
        }

        // UDP Pseudo-header + UDP segment checksum
        var pseudo: UInt32 = 0
        pseudo += (srcIP >> 16) & 0xFFFF
        pseudo += srcIP & 0xFFFF
        pseudo += (dstIP >> 16) & 0xFFFF
        pseudo += dstIP & 0xFFFF
        pseudo += 17 // protocol
        pseudo += UInt32(udpLen)
        let udpCsum = onesComplementChecksum(buf, offset: 20, length: udpLen, initialSum: pseudo)
        let finalUDP = udpCsum == 0 ? 0xFFFF : udpCsum
        buf[26] = UInt8(finalUDP >> 8)
        buf[27] = UInt8(finalUDP & 0xFF)

        return Data(buf)
    }

    private static func onesComplementChecksum(_ buf: [UInt8], offset: Int, length: Int, initialSum: UInt32) -> UInt16 {
        var sum = initialSum
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum += (UInt32(buf[i]) << 8) | UInt32(buf[i + 1])
            i += 2
        }
        if i < end {
            sum += UInt32(buf[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }
}

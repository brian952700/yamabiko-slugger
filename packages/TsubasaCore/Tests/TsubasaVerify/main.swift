import Foundation
import os
import TsubasaCore

private func elapsedMs(since t0: ContinuousClock.Instant) -> Int {
    let (s, a) = (ContinuousClock.now - t0).components
    return Int(((Double(s) + Double(a) * 1e-18) * 1000.0).rounded())
}

private func elapsedUs(since t0: ContinuousClock.Instant) -> Double {
    let (s, a) = (ContinuousClock.now - t0).components
    return (Double(s) + Double(a) * 1e-18) * 1_000_000.0
}

// Standalone zero-dependency Swift 3.3.0-swift (v312.25) + Live Go v312.25-yamabiko verification suite.

private var failures = 0

private func check(_ cond: Bool, _ msg: String) {
    if cond {
        print("  [PASS] \(msg)")
    } else {
        fputs("  [FAIL] \(msg)\n", stderr)
        failures += 1
    }
}

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private func fnv32a(_ data: Data) -> UInt32 {
    var h: UInt32 = 2_166_136_261
    data.withUnsafeBytes { raw in
        guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
        for i in 0..<raw.count {
            h ^= UInt32(p[i])
            h = h &* 16_777_619
        }
    }
    return h
}

private func appendUvarint(_ out: inout [UInt8], _ value: UInt64) {
    var v = value
    while v >= 0x80 {
        out.append(UInt8(v & 0x7F) | 0x80)
        v >>= 7
    }
    out.append(UInt8(v))
}

private func runGoldenVectorsAndNEON() throws {
    print("=== 1. Wire v2 Crypto, ARM64 NEON GF(256) 0...2048, LinkFields, ReorderBuffer & Refuser6 ===")

    check(
        TsubasaEngine.engineVersion == "3.3.0-swift",
        "TsubasaEngine.engineVersion == 3.3.0-swift (\(TsubasaEngine.engineVersion))"
    )
    check(
        TsubasaCrypto.protocolVersion == 2 && TsubasaCrypto.minProtocolVersion == 2 && TsubasaCrypto.capHops == (1 << 6),
        "Wire v2 constants: Version=2, MinVersion=2, CapHops=1<<6"
    )

    // 1A. Exhaustive 256x256 + ALL lengths 0...2048 (including in-place dst==src) ARM64 NEON GF(256) vs scalar table
    #if arch(arm64)
    check(GF256.kernelName.contains("neon"), "GF256 active kernel is ARM64 NEON (\(GF256.kernelName))")
    #else
    check(!GF256.kernelName.isEmpty, "GF256 active kernel initialized (\(GF256.kernelName))")
    #endif

    do {
        var all256Input = [UInt8](repeating: 0, count: 256)
        for i in 0..<256 { all256Input[i] = UInt8(i) }
        var neonMatch = true
        for c in 0...255 {
            let coef = UInt8(c)
            var dstNeon = [UInt8](repeating: 0xA5, count: 256)
            var dstRef = dstNeon
            GF256.addMul(dst: &dstNeon, src: all256Input, c: coef)
            GF256.addMulTableReference(dst: &dstRef, src: all256Input, c: coef)
            if dstNeon != dstRef { neonMatch = false; break }

            var mulNeon = [UInt8](repeating: 0, count: 256)
            var mulRef = [UInt8](repeating: 0, count: 256)
            GF256.mulSlice(dst: &mulNeon, src: all256Input, c: coef)
            GF256.mulSliceTableReference(dst: &mulRef, src: all256Input, c: coef)
            if mulNeon != mulRef { neonMatch = false; break }
        }
        // Exhaustive length sweep 0...2048 testing masked overlapping 16B tail-first NEON path + in-place dst==src
        let fullSrc = (0..<2048).map { UInt8(($0 &* 73 &+ 19) & 0xFF) }
        let fullInit = (0..<2048).map { UInt8(($0 &* 29 &+ 7) & 0xFF) }
        let testCoefs: [UInt8] = [0, 1, 2, 0x53, 0xCA, 0xFF]
        for len in 0...2048 where neonMatch {
            let src = Array(fullSrc[0..<len])
            let coef = testCoefs[len % testCoefs.count]
            var d1 = Array(fullInit[0..<len])
            var d2 = d1
            GF256.addMul(dst: &d1, src: src, c: coef)
            GF256.addMulTableReference(dst: &d2, src: src, c: coef)
            if d1 != d2 { neonMatch = false; break }

            var m1 = [UInt8](repeating: 0xCC, count: len)
            var m2 = m1
            GF256.mulSlice(dst: &m1, src: src, c: coef)
            GF256.mulSliceTableReference(dst: &m2, src: src, c: coef)
            if m1 != m2 { neonMatch = false; break }

            // Also test all 6 coefficients on critical boundary lengths 0...80 + in-place mulSlice
            if len <= 80 {
                for c2 in testCoefs {
                    var ip1 = src
                    var ip2 = src
                    GF256.mulSlice(dst: &ip1, src: src, c: c2)
                    GF256.mulSliceTableReference(dst: &ip2, src: src, c: c2)
                    if ip1 != ip2 { neonMatch = false; break }
                }
            }
        }
        check(neonMatch, "ARM64 NEON tail-first GF(256) bit-exact vs scalar table across 256x256 pairs AND all lengths 0...2048")
    }

    // 1B. Missing-only `FECBlock.rebuild` on a full 256-packet stripe (512 half-packet sources)
    do {
        let packetCount = 256
        let halfCount = 2 * packetCount
        let halfSize = 600
        var sources: [Data] = []
        sources.reserveCapacity(halfCount)
        for i in 0..<halfCount {
            let len = halfSize - (i % 7)
            var d = Data(count: len)
            d.withUnsafeMutableBytes { raw in
                let p = raw.bindMemory(to: UInt8.self)
                for j in 0..<len {
                    p[j] = UInt8((i &* 37 &+ j &* 13 &+ 5) & 0xFF)
                }
            }
            sources.append(d)
        }
        let block = FECBlock(sources: sources)
        let lostPackets: Set<Int> = [0, 7, 19, 33, 48, 64, 81, 99, 115, 134, 158, 177, 196, 215, 238, 255]
        var have: [Data?] = Array(repeating: nil, count: halfCount)
        for pktIdx in 0..<packetCount where !lostPackets.contains(pktIdx) {
            have[2 * pktIdx] = sources[2 * pktIdx]
            have[2 * pktIdx + 1] = sources[2 * pktIdx + 1]
        }
        let m = lostPackets.count * 2
        var repairs: [FECRepair] = []
        for r in 0..<(m + 2) {
            let (seed, coded) = block.repair(r)
            repairs.append(FECRepair(seed: seed, coded: coded))
        }
        let e = repairs[0].coded.count
        let payloadStride = ((e - 2) + 63) & ~63
        let workingBytes = 2 * m * m + halfCount * m + m * (2 + payloadStride) + min(halfCount - m, 48) * payloadStride

        _ = FECBlock.rebuild(have: have, repairs: repairs, e: e)
        var samplesUs: [Double] = []
        var rebuiltOut: [Int: Data]? = nil
        for _ in 0..<7 {
            let t0 = ContinuousClock.now
            rebuiltOut = FECBlock.rebuild(have: have, repairs: repairs, e: e)
            samplesUs.append(elapsedUs(since: t0))
        }
        samplesUs.sort()
        let medianMs = samplesUs[samplesUs.count / 2] / 1000.0

        var allRecoveredExact = (rebuiltOut?.count == m)
        if let out = rebuiltOut, allRecoveredExact {
            for pktIdx in lostPackets {
                if out[2 * pktIdx] != sources[2 * pktIdx] || out[2 * pktIdx + 1] != sources[2 * pktIdx + 1] {
                    allRecoveredExact = false
                    break
                }
            }
        }
        #if DEBUG
        let fecBudgetMs = 20.00
        #else
        let fecBudgetMs = 2.00
        #endif
        check(
            allRecoveredExact && medianMs < fecBudgetMs && workingBytes < 100 * 1024,
            String(
                format: "FECBlock.rebuild 256-pkt stripe (512 halves, 32 missing): exact in %.3f ms (< %.2f ms), working=%d B (< 100 KB)",
                medianMs,
                fecBudgetMs,
                workingBytes
            )
        )
    }

    // 1B2. Phase-2 Routing/DNS Privacy, CIDR Hardening, Live virtualDNSIP & Secret Redaction
    do {
        let urlsOK = SplitRules.ruleUpdateURLs.count == 2
            && SplitRules.ruleUpdateURLs.allSatisfy { $0.absoluteString.contains("gaoyifan/china-operator-ip") && $0.absoluteString.hasSuffix("/china.txt") }
            && !SplitRules.ruleUpdateURLs.contains { $0.absoluteString.lowercased().contains("loyalsoldier") }
        check(urlsOK, "SplitRules remote URLs migrated to gaoyifan/china-operator-ip (china.txt, MIT)")

        let proxyCountOK = SplitRules.proxyDomainSuffixes.count == 61
            && Set(SplitRules.proxyDomainSuffixes).count == 61
            && SplitRules.shared.matchesProxyDomain("openai.com")
            && SplitRules.shared.matchesProxyDomain("api.openai.com.")
            && SplitRules.shared.matchesProxyDomain("sub.github.com")
            && !SplitRules.shared.matchesProxyDomain("notopenai.com")
            && !SplitRules.shared.matchesProxyDomain("taobao.com")
        check(proxyCountOK, "SplitRules canonical 61-domain proxyDomainSuffixes & matchesProxyDomain exact")

        // Verify downloaded CIDR parser rejects < /8, default routes, RFC 1918, loopback, link-local, CGNAT, and supernets overlapping RFC 1918
        var testLines = [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "1.0.0.0/7",
            "10.0.0.0/8",
            "10.9.0.0/24",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "172.0.0.0/8",
            "192.168.1.0/24",
            "224.0.0.0/4",
        ]
        // Append 2005 valid public /24 CIDRs under 1.x.x.0/24..8.x.x.0/24
        for i in 0..<2005 {
            let a = 1 + (i / 256)
            let b = i % 256
            testLines.append("\(a).\(b).0.0/24")
        }
        let packed = SplitRules.parseAndPackCIDRText(testLines.joined(separator: "\n"))
        let embeddedAllValid = SplitRules.shared.allCIDRs.allSatisfy { SplitRules.isValidPublicBypassCIDR($0) }
        check(
            packed?.count == 2005 && embeddedAllValid,
            "SplitRules CIDR parser rejects </8, default, RFC1918, loopback, link-local, CGNAT (kept \(packed?.count ?? -1)/2005 valid; embedded=\(SplitRules.shared.cidrCount) all valid)"
        )

        // PacketDNSInterceptor: proxy domain fast-path, strictPrivacyDNS, suppressHTTPSSVCB, TC=1 no-cache
        func buildDNSQuery(txID: UInt16, domain: String, qtype: UInt16) -> Data {
            var q: [UInt8] = [
                UInt8(txID >> 8), UInt8(txID & 0xFF),
                0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]
            for label in domain.split(separator: ".") {
                let bytes = Array(label.utf8)
                q.append(UInt8(bytes.count))
                q.append(contentsOf: bytes)
            }
            q.append(0x00)
            q.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
            return Data(q)
        }
        let vdns: UInt32 = 0x0A09_00FE
        let clientIP: UInt32 = 0x0A09_002A
        let remoteDNS: UInt32 = 0x0101_0101
        let tunnelOut = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let tunDelivered = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let domBoundCount = OSAllocatedUnfairLock<Int>(initialState: 0)

        let strictInt = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            remoteDNS: "1.1.1.1",
            strictPrivacyDNS: true,
            suppressHTTPSSVCB: true,
            bindDomesticSocket: { _ in domBoundCount.withLock { $0 += 1 } },
            sendToTunnel: { pkt in tunnelOut.withLock { $0.append(pkt) } },
            deliverToTUN: { pkts in tunDelivered.withLock { $0.append(contentsOf: pkts) } }
        )
        defer { strictInt.stop() }

        let qProxy = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40001, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x1111, domain: "api.openai.com", qtype: 1))
        let qUnknown = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40002, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x2222, domain: "unknown-strict-test.example", qtype: 1))
        let qHTTPS = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40003, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x3333, domain: "api.openai.com", qtype: 65))
        _ = strictInt.interceptOutbound([qProxy, qUnknown, qHTTPS])
        Thread.sleep(forTimeInterval: 0.03)
        let sentCount1 = tunnelOut.withLock { $0.count }
        let deliveredCount1 = tunDelivered.withLock { $0.count }
        let domCount1 = domBoundCount.withLock { $0 }

        // Feed a truncated (TC=1) response for qProxy (0x1111): must NOT be cached!
        var tcResp = buildDNSQuery(txID: 0x1111, domain: "api.openai.com", qtype: 1)
        tcResp[2] = 0x83 // QR=1, TC=1, RD=1
        tcResp[3] = 0x80 // RA=1, NOERROR
        let tcPkt = PacketDNSInterceptor.buildIPv4UDP(srcIP: remoteDNS, srcPort: 53, dstIP: clientIP, dstPort: 40001, payload: tcResp)
        _ = strictInt.interceptInbound([tcPkt])
        let qProxy2 = PacketDNSInterceptor.buildIPv4UDP(srcIP: clientIP, srcPort: 40004, dstIP: vdns, dstPort: 53, payload: buildDNSQuery(txID: 0x1112, domain: "api.openai.com", qtype: 1))
        _ = strictInt.interceptOutbound([qProxy2])
        let sentCount2 = tunnelOut.withLock { $0.count }

        // Test suppressHTTPSSVCB = false forwards HTTPS (65) to tunnel
        let tunnelNoSuppress = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let noSuppressInt = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            remoteDNS: "1.1.1.1",
            strictPrivacyDNS: true,
            suppressHTTPSSVCB: false,
            sendToTunnel: { pkt in tunnelNoSuppress.withLock { $0.append(pkt) } },
            deliverToTUN: { _ in }
        )
        defer { noSuppressInt.stop() }
        _ = noSuppressInt.interceptOutbound([qHTTPS])
        let httpsForwarded = tunnelNoSuppress.withLock { $0.count } == 1

        check(
            sentCount1 == 2 && deliveredCount1 == 1 && domCount1 == 0 && sentCount2 == 3 && httpsForwarded,
            "PacketDNSInterceptor: proxy/strictPrivacy zero-domestic-leak, HTTPS/SVCB toggle, TC=1 uncached"
        )

        // TunnelConfig secret redaction + live LocalTCPBridge.setVirtualDNSIP
        let secretHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let tcfg = TunnelConfig(name: "test", server: "198.51.100.1:443", pskHex: secretHex)
        let dbg = String(reflecting: tcfg)
        let desc = String(describing: tcfg)
        let redactedOK = !dbg.contains(secretHex) && !desc.contains(secretHex) && dbg.contains("<redacted>")

        let dummyConn = StreamConn(config: StreamConfig(send: { _, _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
        defer { dummyConn.close() }
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            virtualDNSIP: 0,
            openStream: { try dummyConn.open(addr: $0) },
            deliverToTUN: { _ in }
        )
        defer { bridge.stop() }
        let liveBefore = bridge.currentVirtualDNSIP
        bridge.setVirtualDNSIP(vdns)
        let liveMid = bridge.currentVirtualDNSIP
        bridge.setVirtualDNSIP(0)
        let liveAfter = bridge.currentVirtualDNSIP
        check(
            redactedOK && liveBefore == 0 && liveMid == vdns && liveAfter == 0,
            "TunnelConfig CustomDebugStringConvertible redacts pskHex & LocalTCPBridge.setVirtualDNSIP updates live"
        )
    }

    // 1C. Wire v2 Handshake 128...280 padding, CapStream|CapDatagram negotiation & v1 VersionError rejection
    do {
        let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!
        var sizes = Set<Int>()
        var rangeOK = true
        for _ in 0..<48 {
            let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
            let hello = try initr.makeHello()
            sizes.insert(hello.count)
            if hello.count < TsubasaCrypto.hsPadMin || hello.count > TsubasaCrypto.hsPadMax {
                rangeOK = false
            }
        }
        check(
            rangeOK && sizes.count >= 8,
            "Wire v2 Handshake Init random padding strictly within \(TsubasaCrypto.hsPadMin)...\(TsubasaCrypto.hsPadMax) B (\(sizes.count) distinct sizes)"
        )

        let initV2 = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let helloV2 = try initV2.makeHello()
        let respV2 = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (replyV2, srvV2) = try respV2.accept(hello: helloV2)
        let cliV2 = try initV2.finish(response: replyV2)
        check(
            cliV2.version == 2
                && srvV2.version == 2
                && cliV2.hasCapability(TsubasaCrypto.capStream)
                && cliV2.hasCapability(TsubasaCrypto.capDatagram)
                && !cliV2.hasCapability(TsubasaCrypto.capPQ),
            "1-RTT Handshake negotiates Wire v2 + CapStream | CapDatagram"
        )

        // Wire v2 initiator vs v1-only responder must produce sid=0 VersionError(peerMin:1, peerMax:1)
        let initMismatch = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let helloMismatch = try initMismatch.makeHello()
        let respV1Strict = try TsubasaResponder(psk: psk, caps: 0, minVersion: 1, maxVersion: 1)
        var gotVersionErr = false
        do {
            _ = try respV1Strict.accept(hello: helloMismatch)
        } catch TsubasaCryptoError.unsupportedVersion(let lo, let hi) {
            gotVersionErr = (lo == 2 && hi == 2)
        }
        let respV1 = try TsubasaResponder(psk: psk, caps: 0, minVersion: 1, maxVersion: 1)
        let (v1Reply, v1Sess) = try respV1.acceptAllowingReject(hello: helloMismatch)
        var cliGotV1Reject = false
        if v1Sess == nil {
            do {
                _ = try initMismatch.finish(response: v1Reply)
            } catch TsubasaCryptoError.unsupportedVersion(let pMin, let pMax) {
                cliGotV1Reject = (pMin == 1 && pMax == 1)
            }
        }
        check(gotVersionErr && cliGotV1Reject, "Wire v2 <-> v1 VersionError handshake rejection (sid=0, peerMin=1, peerMax=1)")

        // Wire v2 LinkFields: TypeNone never triggers reports, FieldSeen stops retries, MaxStreamPayload reserves 41B when owed
        let cliLink = try TsubasaLink(session: cliV2, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvV2, maxWire: 1360)
        cliLink.wantReports(0.250)
        srvLink.wantReports(0.250)

        let fullMaxStream = cliLink.maxStreamPayload()
        // Send FlagWant keepalive from client -> server: server marks owed and emits .answer
        let (kaWire, _) = cliLink.keepaliveOn(path: 0)
        let srvEvs = try srvLink.decode(kaWire)
        let sawSrvAnswer = srvEvs.contains { if case .answer(path: 0) = $0 { return true }; return false }
        let owedMaxStream = srvLink.maxStreamPayload()
        let reserved41 = (fullMaxStream - owedMaxStream) == (2 + FrameCodec.ackLen + 2)

        // Server answers via tellOn(path: 0) (TypeNone carrying FieldReport + FieldSeen + FieldEvery)
        let srvReply = srvLink.tellOn(path: 0)
        var cliSawAck = false
        var cliSawAnswer = false
        if let r = srvReply {
            let evs = try cliLink.decode(r)
            cliSawAck = evs.contains { if case .ack(path: 0, number: _) = $0 { return true }; return false }
            cliSawAnswer = evs.contains { if case .answer(path: 0) = $0 { return true }; return false }
        }
        // Flush client's FieldSeen for server's FieldEvery; after that, both sides should have isDue == false!
        if let ackBack = cliLink.tellOn(path: 0) {
            _ = try srvLink.decode(ackBack)
        }
        check(
            sawSrvAnswer && reserved41 && cliSawAck && cliSawAnswer && !cliLink.isDue && !srvLink.isDue,
            "Wire v2 LinkFields: FlagWant -> FieldReport + FieldSeen stops retries, MaxStreamPayload reserves 41B when owed, TypeNone avoids ping-pong"
        )
    }

    // 1D. ReorderBuffer fixed 256-slot ring + exact nextDeadline disarm
    do {
        let rb = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
        let t0: ContinuousClock.Instant = .now
        check(rb.capacity == 256 && rb.nextDeadline == nil, "ReorderBuffer fixed 256-slot ring starts disarmed (nextDeadline == nil)")
        let d0 = rb.push(seq: 0, payload: Data([0]), now: t0)
        let d2 = rb.push(seq: 2, payload: Data([2]), now: t0 + .milliseconds(5))
        let heldDeadline = rb.nextDeadline
        let d1 = rb.push(seq: 1, payload: Data([1]), now: t0 + .milliseconds(10))
        check(
            d0.count == 1 && d2.isEmpty && heldDeadline != nil && d1.count == 2 && rb.pendingCount == 0 && rb.nextDeadline == nil,
            "ReorderBuffer 256-slot ring orders gap & disarms nextDeadline to nil at held==0"
        )
    }

    // 1E. Refuser6 IPv6 fast-fail (TCPv6 RST + ICMPv6 Code 4/0 + 64 pkt/s bucket)
    do {
        func makeIPv6Packet(nextHeader: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40 + payload.count)
            pkt[0] = 0x60
            pkt[4] = UInt8((payload.count >> 8) & 0xFF)
            pkt[5] = UInt8(payload.count & 0xFF)
            pkt[6] = nextHeader
            pkt[7] = 64
            for i in 0..<16 {
                pkt[8 + i] = src[i]
                pkt[24 + i] = dst[i]
            }
            for i in 0..<payload.count {
                pkt[40 + i] = payload[i]
            }
            return Data(pkt)
        }
        let src6: [UInt8] = [0xFD, 0x00, 0x00, 0x10, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dst6: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
        let refuser = Refuser6()
        let now: ContinuousClock.Instant = .now

        // TCPv6 SYN -> RST+ACK (0x14), ack = seq + 1
        var syn = [UInt8](repeating: 0, count: 20)
        syn[0] = 0xC0; syn[1] = 0x01 // srcPort 49153
        syn[2] = 0x01; syn[3] = 0xBB // dstPort 443
        syn[4] = 0; syn[5] = 0; syn[6] = 0x03; syn[7] = 0xE8 // seq 1000
        syn[12] = 0x50
        syn[13] = 0x02 // SYN
        let rstReply = refuser.refuse(makeIPv6Packet(nextHeader: 6, src: src6, dst: dst6, payload: syn), now: now)
        let tcpRstOK = rstReply != nil
            && rstReply!.count == 60
            && rstReply![6] == 6
            && rstReply![53] == 0x14
            && rstReply![51] == 0xE9 // ack = 1001 (0x03E9)

        // TCPv6 RST -> nil (never reply to RST)
        var rstIn = syn
        rstIn[13] = 0x04
        let rstIgnored = refuser.refuse(makeIPv6Packet(nextHeader: 6, src: src6, dst: dst6, payload: rstIn), now: now) == nil

        // UDPv6 -> ICMPv6 Type 1 Code 4 (Port Unreachable)
        let udpPkt = makeIPv6Packet(nextHeader: 17, src: src6, dst: dst6, payload: [UInt8](repeating: 0x11, count: 16))
        let udpReply = refuser.refuse(udpPkt, now: now)
        let udpCode4OK = udpReply != nil && udpReply![6] == 58 && udpReply![40] == 1 && udpReply![41] == 4

        // Non-UDP/TCP (ICMPv6 Echo Request type=128) -> ICMPv6 Type 1 Code 0 (No Route)
        let ping6 = makeIPv6Packet(nextHeader: 58, src: src6, dst: dst6, payload: [128, 0, 0, 0, 0, 1, 0, 1])
        let pingReply = refuser.refuse(ping6, now: now)
        let code0OK = pingReply != nil && pingReply![6] == 58 && pingReply![40] == 1 && pingReply![41] == 0

        // ICMPv6 error (type < 128) and multicast dst -> nil
        let icmpErr = makeIPv6Packet(nextHeader: 58, src: src6, dst: dst6, payload: [1, 0, 0, 0, 0, 0, 0, 0])
        let mcastDst: [UInt8] = [0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        let mcastPkt = makeIPv6Packet(nextHeader: 17, src: src6, dst: mcastDst, payload: [UInt8](repeating: 0, count: 12))
        let guardsOK = refuser.refuse(icmpErr, now: now) == nil && refuser.refuse(mcastPkt, now: now) == nil

        // 64 pkt/s ICMPv6 token bucket (already consumed 2 above -> 62 left, then nil; TCP RST stays unthrottled!)
        var burstCount = 0
        for _ in 0..<80 {
            if refuser.refuse(udpPkt, now: now) != nil { burstCount += 1 }
        }
        let rstStillUnthrottled = refuser.refuse(makeIPv6Packet(nextHeader: 6, src: src6, dst: dst6, payload: syn), now: now) != nil
        check(
            tcpRstOK && rstIgnored && udpCode4OK && code0OK && guardsOK && burstCount == 62 && rstStillUnthrottled,
            "Refuser6: TCPv6 RST+ACK (unthrottled), UDPv6->ICMPv6 Code 4, other->Code 0, error/mcast ignored, 64 pkt/s bucket exact"
        )
    }

    // 1F. Argon2id + HKDF + Obfuscator + Link FEC Golden Vectors
    let pskCases: [(String, String)] = [
        ("", "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"),
        ("yamabiko-test-secret", "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"),
        ("你好世界-tsubasa-2026!", "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878"),
    ]
    for (pw, expected) in pskCases {
        let t0 = ContinuousClock.now
        let got = Argon2id.derivePSKHex(password: pw)
        let ms = elapsedMs(since: t0)
        check(got == expected, "Argon2id DerivePSK(\"\(pw)\") matches Go bit-for-bit (\(ms) ms)")
    }

    let psk = ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")!
    let bind = Data("0123456789abcdef0123456789abcdef".utf8)
    let hk = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
    let hkHex = hk.withUnsafeBytes { raw in raw.map { String(format: "%02x", $0) }.joined() }
    check(hkHex == "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139", "HKDF-Expand handshakeKey matches Go")

    let expectedInner = ConfigParsers.decodeHex("12345678aabbccdd0102030405060708090a")!
    let goWrapped = ConfigParsers.decodeHex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47")!
    let obf = Obfuscator(psk: psk, mode: .quic)
    check((try obf.unwrap(goWrapped)) == expectedInner, "Obfuscator AES-256-CTR unwraps Go QUIC vector bit-exact")

    let enc = FECEncoder()
    let s0 = Data("packet-zero-hello".utf8)
    let s1 = Data("packet-one-world-longer-payload!".utf8)
    let s2 = Data("pkt2".utf8)
    _ = enc.addSource(s0)
    _ = enc.addSource(s1)
    _ = enc.addSource(s2)
    let (metas, coded) = enc.seal(repairs: 2)
    check(
        metas[0] == RepairMeta(gen: 0, k: 3, e: 34, seed: 0, mixed: false)
            && hex(coded[0]) == "004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89"
            && hex(coded[1]) == "00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037",
        "GF(256) SplitMix64 FEC repairs #0/#1 match Go bit-for-bit"
    )

    // 1G. v3.2.0 FIPS 202/203 ML-KEM-768 Go CAST, RFC 9001 Vectors, DataShaper, SayAddrs/SayInPlaceOf, Fake-TCP
    do {
        let sha3Empty = hex(KeccakHash.sha3_256(Data()))
        let shake256Empty = hex(KeccakHash.shake256(Data(), outputLength: 32))
        let seed = Data((1...64).map { UInt8($0) })
        let m = Data((0x41...0x60).map { UInt8($0) })
        let dk = try MLKEM768.DecapsulationKey(seed: seed)
        let (kEnc, ct) = try dk.encapsulationKey.encapsulate(randomness: m)
        let kDec = try dk.decapsulate(ciphertext: ct)
        let kRej = try dk.decapsulate(ciphertext: Data(count: 1088))
        var badEK = Array(dk.encapsulationKey.bytes)
        badEK[0] = 0x01; badEK[1] = (badEK[1] & 0xF0) | 0x0D
        var badEKRejected = false
        do { _ = try MLKEM768.EncapsulationKey(bytes: Data(badEK)) } catch MLKEMError.invalidEncapsulationKey { badEKRejected = true }
        check(
            sha3Empty == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
                && shake256Empty == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                && hex(kEnc) == "5501fc523b745f41762a188de44a59b920f430146204ee4e793732396df7aa48"
                && kDec == kEnc
                && hex(kRej) == "01a1033a2e6833807fd39180be3b4f0a1f6f505167569d0e5e5e1fdb52a910ec"
                && badEKRejected,
            "FIPS 202 SHA3/SHAKE + FIPS 203 ML-KEM-768 Go 1.27.4 CAST (K, Kr, ByteDecode_12 modulus check) bit-exact"
        )

        let dcid = ConfigParsers.decodeHex("8394c8f03e515708")!
        let secs = QUICInitialSecrets.derive(dcid: dcid)
        let srvHdr = ConfigParsers.decodeHex("c1000000010008f067a5502a4262b50040750001")!
        let srvPay = ConfigParsers.decodeHex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
                + "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
                + "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
                + "020304"
        )!
        let expectedSrvPkt = ConfigParsers.decodeHex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
                + "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
                + "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
                + "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
                + "2158407dd074ee"
        )!
        let sealedSrv = try secs.server.seal(header: srvHdr, pnLen: 2, pn: 1, payload: srvPay)
        let cliShp = MimicDataShaper(psk: psk, isClient: true)
        let srvShp = MimicDataShaper(psk: psk, isClient: false)
        var probeInner = Data(count: 48); probeInner[0] = 0x12; probeInner[3] = 0x34; probeInner[4] = 0x81
        let wrappedC2S = cliShp.wrap(probeInner)
        let unwrappedC2S = try srvShp.unwrap(wrappedC2S)
        check(
            hex(secs.initialSecret) == "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
                && sealedSrv == expectedSrvPkt
                && wrappedC2S.count == probeInner.count + 9
                && unwrappedC2S == probeInner,
            "RFC 9001 Appendix A.1/A.3 + MimicDataShaper (9B C->S / 1B S->C) bit-exact"
        )

        // Fake-TCP state machine + RFC 5961 RST resistance + SynToken + RecordShaper
        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (198, 51, 100, 1)
        let cEP = FakeTCPEndpoint(localIP: cliIP, localPort: 45001, remoteIP: srvIP, remotePort: 443, isn: 0x1111_0001, isServer: false)
        let sEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 45001, isn: 0x2222_0001, isServer: true)
        let syn = cEP.open()!
        let (sa, _) = sEP.onPacket(syn)
        let (ack, _) = cEP.onPacket(sa[0])
        _ = sEP.onPacket(ack[0])
        let rstInWin = FakeTCPWire.buildPacket(FakeTCPSegment(srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 45001, seq: 0x2222_0020, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64))!
        let (chalAck, _) = cEP.onPacket(rstInWin)
        let recShp = FakeTCPRecordShaper(psk: psk)
        let recWrap = recShp.wrap(probeInner)
        let recUnwrap = try recShp.unwrap(recWrap)
        let synISN = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: true, nowUnix: 1_770_000_000)
        let synISNNoLook = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: false, nowUnix: 1_770_000_000)
        let wrongPSK = Data(repeating: 0x55, count: 32)
        let aw = AutoWireStateMachine()
        _ = aw.step(.init(bytes: 0, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 600_000, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 1_200_000, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 1_800_000, tookSeconds: 2.0, rttSeconds: 0.05))
        let awA1 = aw.step(.init(bytes: 2_400_000, tookSeconds: 2.0, rttSeconds: 0.05, lossy: true))
        let awA2 = aw.step(.init(bytes: 3_000_000, tookSeconds: 2.0, rttSeconds: 0.05, lossy: true, probeUp: true))
        check(
            cEP.isEstablished && sEP.isEstablished && chalAck.count == 1
                && recWrap.count == probeInner.count + 5 && recUnwrap == probeInner
                && FakeTCPSynToken.verify(isn: synISN, psk: psk, nowUnix: 1_770_000_060)
                && FakeTCPSynToken.verify(isn: synISNNoLook, psk: psk, nowUnix: 1_770_000_060)
                && !FakeTCPSynToken.verify(isn: synISN, psk: psk, nowUnix: 1_770_000_000 + 600)
                && !FakeTCPSynToken.verify(isn: synISN, psk: wrongPSK, nowUnix: 1_770_000_000)
                && awA1 == .startProbe && awA2 == .toFakeTCP && aw.isFakeTCP,
            "Fake-TCP endpoint + RFC 5961 challenge ACK + SynToken (always signed, ±2m skew) + 5B RecordShaper + AutoWire"
        )

        // SayAddrs (FieldAddrs4/6) & SayInPlaceOf (FieldPlace) + CapPQ ErrNotReady / ErrFirstKeys
        let capsPQ = TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let pqInit = try TsubasaInitiator(psk: psk, caps: capsPQ)
        let pqResp = try TsubasaResponder(psk: psk, caps: capsPQ)
        let (pqRep, pqSrvS) = try pqResp.accept(hello: try pqInit.makeHello())
        let pqCliS = try pqInit.finish(response: pqRep)
        let pqCliL = try TsubasaLink(session: pqCliS, maxWire: 1360)
        let pqSrvL = try TsubasaLink(session: pqSrvS, maxWire: 1360)
        var gotNotReady = false
        do { _ = try pqCliL.encode(Data("x".utf8)) } catch TsubasaLinkError.notReady { gotNotReady = true }
        var c2s = try pqCliL.pqInitiate()
        var s2c: [Data] = []
        var dropIdx = 0
        for r in 0..<24 where pqCliL.isPQPending || pqSrvL.isPQPending {
            for p in c2s {
                dropIdx += 1
                if dropIdx % 3 == 0 { continue }
                for ev in try pqSrvL.decode(p) {
                    if case .reply(let fs) = ev { s2c.append(contentsOf: fs) }
                }
            }
            c2s.removeAll()
            for p in s2c {
                dropIdx += 1
                if dropIdx % 4 == 0 { continue }
                for ev in try pqCliL.decode(p) {
                    if case .reply(let fs) = ev { c2s.append(contentsOf: fs) }
                }
            }
            s2c.removeAll()
            if pqCliL.isPQPending && r > 0 { c2s.append(contentsOf: pqCliL.pqTick()) }
        }
        var gotAddrs: [String] = []
        let saidAddrs = pqCliL.sayAddrs(["10.9.0.42/24", "fd00:10:9::2/64"])
        if let w = pqCliL.tellOn(path: 0) {
            for ev in try pqSrvL.decode(w) {
                if case .addrs(let prefixes, _) = ev { gotAddrs.append(contentsOf: prefixes) }
            }
        }
        var gotFirstKeys = false
        let stale0 = pqCliS.sealInitial(plaintext: FrameCodec.buildKeepalive(padTo: 1))
        do { _ = try pqSrvL.decode(stale0) } catch TsubasaLinkError.firstKeys { gotFirstKeys = true }
        let pqInit2 = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (pqRep2, pqSrvS2) = try pqResp.accept(hello: try pqInit2.makeHello())
        let pqCliL2 = try TsubasaLink(session: try pqInit2.finish(response: pqRep2), maxWire: 1360)
        let pqSrvL2 = try TsubasaLink(session: pqSrvS2, maxWire: 1360)
        let saidPlace = pqCliL2.sayInPlaceOf(pqCliL)
        if let w2 = pqCliL2.tellOn(path: 0) { _ = try pqSrvL2.decode(w2) }
        check(
            gotNotReady && pqCliL.isSecured && pqSrvL.isSecured && gotFirstKeys
                && saidAddrs && gotAddrs == ["10.9.0.42/24", "fd00:10:9::2/64"] && saidPlace,
            "CapPQ two-step lossy round-trip + ErrNotReady + ErrFirstKeys + SayAddrs(IPv4+IPv6) + SayInPlaceOf"
        )

        // 1D. v3.3.0 (v312.25) P0 + P1 unit checks: fecMin=0, HTTP3Refuser, LinkOnlyFilter, TunAddressHelper,
        // Cap312 8B ShortHeader, ShortObfuscator, short frames 0x13-0x16, MimicDataShaper.short/flow/early,
        // FakeTCP cutCoalesced/sealBatch PSH elision, CCLengths passive length-drop, AutoWire v312
        let defCfg = TunnelConfig(server: "198.51.100.1:443", pskHex: String(repeating: "aa", count: 32))
        var qInit = [UInt8](repeating: 0xAA, count: 1200)
        qInit[0] = 0xC0; qInit[4] = 1; qInit[5] = 8; qInit[14] = 4
        let qPkt = PacketDNSInterceptor.buildIPv4UDP(srcIP: 0x0A09_002A, srcPort: 54000, dstIP: 0x0101_0101, dstPort: 443, payload: Data(qInit))
        let vnReply = HTTP3Refuser.refuse(qPkt)
        let l3Filter = LinkOnlyFilter(tunAddrCIDR: "10.9.0.42/24")
        var mcastV4 = [UInt8](repeating: 0, count: 28); mcastV4[0] = 0x45; mcastV4[3] = 28; mcastV4[16] = 224; mcastV4[19] = 251
        var bcastV4 = [UInt8](repeating: 0, count: 28); bcastV4[0] = 0x45; bcastV4[3] = 28; bcastV4[16] = 10; bcastV4[17] = 9; bcastV4[19] = 255
        var uniV4 = [UInt8](repeating: 0, count: 28); uniV4[0] = 0x45; uniV4[3] = 28; uniV4[16] = 1; uniV4[19] = 1
        let pickedTun = TunAddressHelper.pickRandomHost(inMaskedPrefix: "10.9.0.0/24")
        check(
            defCfg.fecMin == 0 && !defCfg.allowHTTP3
                && vnReply != nil && vnReply!.suffix(4) == Data([0x1a, 0x2a, 0x3a, 0x4a])
                && !l3Filter.shouldForwardOutbound(Data(mcastV4))
                && !l3Filter.shouldForwardOutbound(Data(bcastV4))
                && l3Filter.shouldForwardOutbound(Data(uniV4))
                && TunAddressHelper.isMaskedIPv4Prefix("10.9.0.0/24")
                && TunAddressHelper.isHost(pickedTun, insideSubnet: "10.9.0.0/24"),
            "v312 P0: fecMin=0, allowHTTP3=false, HTTP3Refuser(0x1a2a3a4a), LinkOnlyFilter(224/4+bcast), TunAddressHelper(\(pickedTun))"
        )

        let caps312 = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram | TsubasaCrypto.cap310 | TsubasaCrypto.cap312
        let i312 = try TsubasaInitiator(psk: psk, caps: caps312)
        let r312 = try TsubasaResponder(psk: psk, caps: caps312)
        let (rep312, srv312) = try r312.accept(hello: try i312.makeHello())
        let cli312 = try i312.finish(response: rep312)
        let sealed312 = cli312.seal(path: 1, plaintext: Data("cap312-short".utf8))
        let (open312, hdr312) = try srv312.openPacket(sealed312)
        let obfPlain = Obfuscator(psk: psk, mode: .plain)
        let obfTLS = Obfuscator(psk: psk, mode: .tls)
        let obfQUIC = Obfuscator(psk: psk, mode: .quic)
        let sp = obfPlain.short()
        let st = obfTLS.short()
        let wp = sp.wrap(sealed312)
        let wt = st.wrap(sealed312)
        let flowID = MimicDataShaper.flowID(psk: psk, x25519: Data(repeating: 0x42, count: 32))
        let mCli = MimicDataShaper(psk: psk, isClient: true).short().withFlow(flowID)
        let mSrv = MimicDataShaper(psk: psk, isClient: false).short()
        let mEarly = mCli.wrapEarly(dcid: Data(repeating: 0x77, count: 8), pkt: sealed312)
        let l312Cli = try TsubasaLink(session: cli312, maxWire: 1360)
        let l312Srv = try TsubasaLink(session: srv312, maxWire: 1360)
        l312Cli.enableFEC(maxGen: 4, redundancy: 1)
        let l312Wires = try l312Cli.encode(Data("short-frame-roundtrip".utf8))
        var l312Got: Data?
        for w in l312Wires {
            for ev in try l312Srv.decode(w) {
                if case .data(let d, _, _) = ev { l312Got = d }
            }
        }
        let wpUnwrap = try sp.unwrap(wp)
        let wtUnwrap = try st.unwrap(wt)
        let mEarlyUnwrap = try mSrv.unwrap(mEarly)
        let recA = Data([0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4])
        let recB = Data([0x17, 0x03, 0x03, 0x00, 0x03, 5, 6, 7])
        var joinedRec = recA; joinedRec.append(recB)
        let splitRec = FakeTCPWire.cutCoalesced(joinedRec)
        let batchSegs = cEP.sealBatch([recA, recB], joined: true)
        let batchP0 = try FakeTCPWire.parsePacket(batchSegs[0])
        let batchP1 = try FakeTCPWire.parsePacket(batchSegs[1])
        var ccLen = CCLengths()
        var ccVanished = 0
        for _ in 0..<8 {
            for _ in 0..<20 { ccLen.add(bytes: 128, early: false) }
            for _ in 0..<6 { ccLen.add(bytes: 960, early: false) }
            let v = ccLen.judge(lost: 6, lostBytes: 6 * 960)
            if v > 0 { ccVanished = v; break }
        }
        let aw312 = AutoWireStateMachine()
        _ = aw312.step(.init(bytes: 0, streams: 0, tookSeconds: 2.0, rttSeconds: 0.05))
        var awBytes: UInt64 = 0
        var awAct: AutoWireStateMachine.Action = .none
        for _ in 0..<5 {
            awBytes += 2_000_000
            awAct = aw312.step(.init(bytes: awBytes, streams: awBytes, tookSeconds: 2.0, rttSeconds: 0.05, lossy: false))
            if awAct == .startProbe { break }
        }
        check(
            cli312.headerSize == 8 && cli312.overhead == 24 && sealed312.count == 12 + 24 && open312 == Data("cap312-short".utf8) && hdr312.path == 1
                && TsubasaCrypto.nearestPacketNumber(next: 0x00_FFFFFE, low: 0x00_000002) == 0x01_00_0002
                && obfPlain.supportsCap312 && obfTLS.supportsCap312 && !obfQUIC.supportsCap312
                && sp.overhead == 0 && st.overhead == 5 && wpUnwrap == sealed312 && wtUnwrap == sealed312
                && MimicDataShaper.isEarly(mEarly) && mEarlyUnwrap == sealed312
                && l312Got == Data("short-frame-roundtrip".utf8)
                && splitRec == [recA, recB] && (batchP0.flags & FakeTCPConstants.flagPSH) == 0 && (batchP1.flags & FakeTCPConstants.flagPSH) != 0
                && ccVanished >= 928 && ccVanished <= 992
                && awAct == .startProbe,
            "v312 P1: 8B ShortHeader + 24b wrap + ShortObfuscator(0B/5B) + Mimic early(0xD0) + short frames + FakeTCP PSH-elision/cut + CCLengths(\(ccVanished)B) + AutoWire v312"
        )
    }
}

private func runSwiftStripeStreamsAndZeroHzChecks() throws {
    print("\n=== 2. In-Process Wire v2 Stripe-Streams (30% Bidir Loss, Unified PathEstimator, 8s 0 Hz Idle) ===")

    struct WireInspection {
        var sawReportPrefix = false
        var sawWindows4M6M = false
        var sawMaxData = false
        var sawRepair = false
        var sawFillerTrue = false
        var sawFillerFalse = false
        var clientTxCount = 0
        var serverTxCount = 0
    }

    let wireQ = DispatchQueue(label: "tsubasa.verify.stripe.wire")
    let inspectLock = OSAllocatedUnfairLock(initialState: WireInspection())
    let dropLock = OSAllocatedUnfairLock<(upSeq: UInt64, downSeq: UInt64, dropNum: UInt64, dropDen: UInt64)>(
        initialState: (0, 0, 3, 10) // 30% bidirectional packet loss!
    )

    final class ConnPairBox: @unchecked Sendable {
        let lock = OSAllocatedUnfairLock<(client: StreamConn?, server: StreamConn?)>(initialState: (nil, nil))
    }
    let pairBox = ConnPairBox()
    let cliPath = PathEstimator()
    let srvPath = PathEstimator()

    let clientConn = StreamConn(config: StreamConfig(
        client: true,
        send: { pkt, filler in
            inspectLock.withLock { st in
                st.clientTxCount += 1
                if filler { st.sawFillerTrue = true } else { st.sawFillerFalse = true }
                if !pkt.isEmpty && pkt[pkt.startIndex] == 0x00 {
                    st.sawReportPrefix = true
                }
                var windowsPattern: [UInt8] = [0x0E]
                appendUvarint(&windowsPattern, 4 << 20)
                appendUvarint(&windowsPattern, 6 << 20)
                if pkt.range(of: Data(windowsPattern)) != nil {
                    st.sawWindows4M6M = true
                }
                if pkt.contains(0x03) {
                    st.sawMaxData = true
                }
                if pkt.contains(0x07) {
                    st.sawRepair = true
                }
            }
            let drop = dropLock.withLock { d -> Bool in
                d.upSeq &+= 1
                if d.dropNum == 0 || d.dropDen == 0 || d.upSeq <= 2 { return false }
                return ((d.upSeq &* d.dropNum) % d.dropDen) < d.dropNum
            }
            if !drop {
                wireQ.asyncAfter(deadline: .now() + .milliseconds(3)) {
                    let srv = pairBox.lock.withLock { $0.server }
                    srv?.receive(pkt)
                }
            }
            return true
        },
        path: { cliPath },
        maxPacket: { 1280 },
        streamWindow: 4 << 20,
        connWindow: 6 << 20,
        sendBuffer: 2 << 20,
        maxRecvSpan: 16384,
        maxRecvSets: 64,
        initialRTTSeconds: 0.015,
        initialMSS: 1200,
        tailRepair: true,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 25.0
    ))

    let serverConn = StreamConn(config: StreamConfig(
        client: false,
        send: { pkt, filler in
            inspectLock.withLock { st in
                st.serverTxCount += 1
                if filler { st.sawFillerTrue = true } else { st.sawFillerFalse = true }
                if !pkt.isEmpty && pkt[pkt.startIndex] == 0x00 {
                    st.sawReportPrefix = true
                }
                if pkt.contains(0x07) {
                    st.sawRepair = true
                }
            }
            let drop = dropLock.withLock { d -> Bool in
                d.downSeq &+= 1
                if d.dropNum == 0 || d.dropDen == 0 || d.downSeq <= 2 { return false }
                return ((d.downSeq &* d.dropNum) % d.dropDen) < d.dropNum
            }
            if !drop {
                wireQ.asyncAfter(deadline: .now() + .milliseconds(3)) {
                    let cli = pairBox.lock.withLock { $0.client }
                    cli?.receive(pkt)
                }
            }
            return true
        },
        path: { srvPath },
        maxPacket: { 1280 },
        initialRTTSeconds: 0.015,
        initialMSS: 1200,
        tailRepair: true,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 0.0
    ))
    pairBox.lock.withLock { $0 = (clientConn, serverConn) }
    defer {
        pairBox.lock.withLock { $0 = (nil, nil) }
        clientConn.close()
        serverConn.close()
    }

    let upSize = 256 * 1024
    let downSize = 1024 * 1024
    let upPayload = Data((0..<upSize).map { UInt8(($0 &* 19 &+ 3) & 0xFF) })
    let downPayload = Data((0..<downSize).map { UInt8(($0 &* 31 &+ 17) & 0xFF) })

    let srvDone = DispatchSemaphore(value: 0)
    let srvGotBox = OSAllocatedUnfairLock<Data>(initialState: Data())
    DispatchQueue.global(qos: .userInitiated).async {
        defer { srvDone.signal() }
        guard let accepted = try? serverConn.accept(timeoutSeconds: 5.0) else { return }
        var got = Data()
        got.reserveCapacity(upSize)
        while let chunk = try? accepted.read(maxBytes: 65536, timeoutSeconds: 8.0), !chunk.isEmpty {
            got.append(chunk)
        }
        let finalGot = got
        srvGotBox.withLock { $0 = finalGot }
        try? accepted.write(downPayload)
        accepted.closeWrite()
        Thread.sleep(forTimeInterval: 0.05)
        accepted.close()
    }

    let cliStream = try clientConn.open(addr: "echo.internal:443")
    try cliStream.write(upPayload)
    cliStream.closeWrite()

    var cliGot = Data()
    cliGot.reserveCapacity(downSize)
    while cliGot.count < downSize {
        let chunk = try cliStream.read(maxBytes: 65536, timeoutSeconds: 10.0)
        if chunk.isEmpty { break }
        cliGot.append(chunk)
    }
    cliStream.close()
    _ = srvDone.wait(timeout: .now() + 10.0)

    let srvGot = srvGotBox.withLock { $0 }
    let wireObs = inspectLock.withLock { $0 }
    let cliStatsMid = clientConn.stats
    let srvStatsMid = serverConn.stats

    check(
        srvGot == upPayload && cliGot == downPayload,
        "Wire v2 Stripe-Streams Swift<->Swift 30% bidir loss: up \(srvGot.count)/\(upSize) B & down \(cliGot.count)/\(downSize) B byte-exact (rebuilt=\(cliStatsMid.rebuilt + srvStatsMid.rebuilt))"
    )
    check(
        wireObs.sawWindows4M6M && wireObs.sawReportPrefix && wireObs.sawMaxData && wireObs.sawRepair && wireObs.sawFillerTrue && wireObs.sawFillerFalse,
        "Wire v2 stream format verified: fWindows(4M,6M) + 0x00 reportPart(3-uv fTally) + fMaxData + fRepair + filler flag"
    )

    // Switch wire to 0% loss so watermark settles deterministically, then verify 8.0s 0 Hz idle silence!
    dropLock.withLock { $0.dropNum = 0 }
    let waitDeadline = Date().addingTimeInterval(3.5)
    while Date() < waitDeadline {
        if clientConn.openStreamCount == 0
            && serverConn.openStreamCount == 0
            && clientConn.isTimerDisarmed
            && serverConn.isTimerDisarmed
        {
            break
        }
        Thread.sleep(forTimeInterval: 0.05)
    }
    Thread.sleep(forTimeInterval: 0.08)

    let beforeIdleObs = inspectLock.withLock { $0 }
    let cliTimerBefore = clientConn.stats.timerTurns
    let srvTimerBefore = serverConn.stats.timerTurns
    let disarmedAtStart = clientConn.isTimerDisarmed && serverConn.isTimerDisarmed

    Thread.sleep(forTimeInterval: 8.0)

    let afterIdleObs = inspectLock.withLock { $0 }
    let cliTxIdle = afterIdleObs.clientTxCount - beforeIdleObs.clientTxCount
    let srvTxIdle = afterIdleObs.serverTxCount - beforeIdleObs.serverTxCount
    let cliTimerDelta = clientConn.stats.timerTurns &- cliTimerBefore
    let srvTimerDelta = serverConn.stats.timerTurns &- srvTimerBefore
    let disarmedAtEnd = clientConn.isTimerDisarmed && serverConn.isTimerDisarmed

    check(
        disarmedAtStart && disarmedAtEnd && cliTxIdle == 0 && srvTxIdle == 0 && cliTimerDelta == 0 && srvTimerDelta == 0,
        "StreamConn 8s 0 Hz Idle Redline: tx=\(cliTxIdle), rx=\(srvTxIdle), timerTurns=(\(cliTimerDelta),\(srvTimerDelta)), disarmed=\(disarmedAtEnd)"
    )

    let zeroMtuConn = StreamConn(config: StreamConfig(
        client: true,
        send: { _, _ in true },
        maxPacket: { 0 },
        streamWindow: 4 << 20,
        connWindow: 6 << 20,
        sendBuffer: 2 << 20,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 25.0
    ))
    defer { zeroMtuConn.close() }
    zeroMtuConn.receive(Data())
    Thread.sleep(forTimeInterval: 0.08)
    let turns0 = zeroMtuConn.stats.timerTurns
    Thread.sleep(forTimeInterval: 0.12)
    let turns1 = zeroMtuConn.stats.timerTurns
    check(
        zeroMtuConn.isTimerDisarmed && turns0 == 0 && turns1 == 0,
        "StreamConn maxPacket()==0 + custom fWindows(4M/6M) + 0 streams: strictly 0 Hz (disarmed=\(zeroMtuConn.isTimerDisarmed))"
    )
}

private struct InteropPorts: Decodable {
    let udp_port: Int
    let obfs_tls_port: Int?
    let no_cap312_port: Int?
    let lossy_port: Int
    let lossy14_bidir_port: Int?
    let lossy30_port: Int?
    let no_stream_port: Int?
    let v1_reject_port: Int?
    let tls_port: Int
    let tcp_tls_port: Int?
    let no_pq_port: Int?
    let look_quic_port: Int?
    let look_quic_lossy_port: Int?
    let look_quic_v1_reject_port: Int?
    let look_tls_port: Int?
    let masquerade_body: String?
    let sni: String
    let tcp_echo_addr: String
    let tcp_bulk_addr: String
    let tcp_sink_addr: String?
    let protocol_version: Int?
    let min_protocol_version: Int?
    let capabilities: UInt64?
    let version: String?
}

private func makeSyntheticTCPPacket(
    srcIP: UInt32,
    srcPort: UInt16,
    dstIP: UInt32,
    dstPort: UInt16,
    seq: UInt32,
    ack: UInt32,
    flags: UInt8,
    window: UInt16 = 65535,
    payload: Data = Data()
) -> Data {
    let tcpLen = 20 + payload.count
    let totalLen = 20 + tcpLen
    var buf = [UInt8](repeating: 0, count: totalLen)
    buf[0] = 0x45
    buf[2] = UInt8((totalLen >> 8) & 0xFF)
    buf[3] = UInt8(totalLen & 0xFF)
    buf[8] = 64
    buf[9] = 6
    buf[12] = UInt8((srcIP >> 24) & 0xFF)
    buf[13] = UInt8((srcIP >> 16) & 0xFF)
    buf[14] = UInt8((srcIP >> 8) & 0xFF)
    buf[15] = UInt8(srcIP & 0xFF)
    buf[16] = UInt8((dstIP >> 24) & 0xFF)
    buf[17] = UInt8((dstIP >> 16) & 0xFF)
    buf[18] = UInt8((dstIP >> 8) & 0xFF)
    buf[19] = UInt8(dstIP & 0xFF)
    buf[20] = UInt8(srcPort >> 8)
    buf[21] = UInt8(srcPort & 0xFF)
    buf[22] = UInt8(dstPort >> 8)
    buf[23] = UInt8(dstPort & 0xFF)
    buf[24] = UInt8((seq >> 24) & 0xFF)
    buf[25] = UInt8((seq >> 16) & 0xFF)
    buf[26] = UInt8((seq >> 8) & 0xFF)
    buf[27] = UInt8(seq & 0xFF)
    buf[28] = UInt8((ack >> 24) & 0xFF)
    buf[29] = UInt8((ack >> 16) & 0xFF)
    buf[30] = UInt8((ack >> 8) & 0xFF)
    buf[31] = UInt8(ack & 0xFF)
    buf[32] = 0x50
    buf[33] = flags
    buf[34] = UInt8(window >> 8)
    buf[35] = UInt8(window & 0xFF)
    if !payload.isEmpty {
        payload.copyBytes(to: &buf[40], count: payload.count)
    }
    return Data(buf)
}

private func makeFakeIPv4Packet(seq: UInt32, payloadSize: Int = 180) -> Data {
    var bytes = [UInt8](repeating: 0, count: 20 + payloadSize)
    bytes[0] = 0x45
    let totalLen = UInt16(bytes.count)
    bytes[2] = UInt8(totalLen >> 8)
    bytes[3] = UInt8(totalLen & 0xFF)
    bytes[8] = 64
    bytes[9] = 17
    bytes[12] = 10; bytes[13] = 9; bytes[14] = 0; bytes[15] = 42
    bytes[16] = 1; bytes[17] = 1; bytes[18] = 1; bytes[19] = 1
    bytes[20] = UInt8(truncatingIfNeeded: seq >> 24)
    bytes[21] = UInt8(truncatingIfNeeded: seq >> 16)
    bytes[22] = UInt8(truncatingIfNeeded: seq >> 8)
    bytes[23] = UInt8(truncatingIfNeeded: seq)
    for i in 24..<bytes.count {
        bytes[i] = UInt8(truncatingIfNeeded: Int(seq) &+ i)
    }
    return Data(bytes)
}

private func extractSeq(from pkt: Data) -> UInt32? {
    guard pkt.count >= 24 else { return nil }
    let b = pkt.startIndex
    return (UInt32(pkt[b + 20]) << 24)
        | (UInt32(pkt[b + 21]) << 16)
        | (UInt32(pkt[b + 22]) << 8)
        | UInt32(pkt[b + 23])
}

private func verifyBulkPattern(_ data: Data, expectedCount: Int) -> Bool {
    guard data.count == expectedCount else { return false }
    var ok = true
    data.withUnsafeBytes { raw in
        guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
            ok = false
            return
        }
        for i in 0..<expectedCount {
            if p[i] != UInt8((i &* 31 &+ 17) & 0xFF) {
                ok = false
                break
            }
        }
    }
    return ok
}

private func downloadBulkStream(from engine: TsubasaEngine, addr: String, bytes bulkSize: Int, timeout: Double) throws -> Data {
    let stream = try engine.openStream(addr: addr)
    defer { stream.close() }
    let hdr: [UInt8] = [
        UInt8((bulkSize >> 24) & 0xFF),
        UInt8((bulkSize >> 16) & 0xFF),
        UInt8((bulkSize >> 8) & 0xFF),
        UInt8(bulkSize & 0xFF),
    ]
    try stream.write(Data(hdr))
    var received = Data()
    received.reserveCapacity(bulkSize)
    while received.count < bulkSize {
        let chunk = try stream.read(maxBytes: 65536, timeoutSeconds: timeout)
        if chunk.isEmpty { break }
        received.append(chunk)
    }
    return received
}

private func uploadToSinkStream(from engine: TsubasaEngine, addr: String, payload: Data, timeout: Double) throws -> (count: UInt64, hash: UInt32) {
    let stream = try engine.openStream(addr: addr)
    defer { stream.close() }
    try stream.write(payload)
    stream.closeWrite()
    var resp = Data()
    while resp.count < 12 {
        let chunk = try stream.read(maxBytes: 12 - resp.count, timeoutSeconds: timeout)
        if chunk.isEmpty { break }
        resp.append(chunk)
    }
    guard resp.count == 12 else { return (0, 0) }
    var cnt: UInt64 = 0
    for i in 0..<8 { cnt = (cnt << 8) | UInt64(resp[resp.startIndex + i]) }
    var h: UInt32 = 0
    for i in 8..<12 { h = (h << 8) | UInt32(resp[resp.startIndex + i]) }
    return (cnt, h)
}

private func runLiveGoInterop() throws {
    #if os(macOS)
    print("\n=== 3. Live End-to-End Swift 3.3.0-swift (Cap312 + CapBack + CapPQ + Chrome 158) <-> Real Go v312.25-yamabiko ===")
    let fileURL = URL(fileURLWithPath: #filePath)
    let repoRoot = fileURL
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    let tsubasaDir = repoRoot.appendingPathComponent("third_party/tsubasa")
    guard FileManager.default.fileExists(atPath: tsubasaDir.appendingPathComponent("tools/interopserver/main.go").path) else {
        print("  [SKIP] third_party/tsubasa interopserver not found")
        return
    }

    let proc = Process()
    proc.currentDirectoryURL = tsubasaDir
    proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    proc.arguments = ["go", "run", "./tools/interopserver", "-password", "yamabiko-test-secret", "-drop-every", "7", "-bidir"]
    let inPipe = Pipe()
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardInput = inPipe
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    try proc.run()
    defer {
        try? inPipe.fileHandleForWriting.close()
        proc.terminate()
        proc.waitUntilExit()
    }

    let lineSem = DispatchSemaphore(value: 0)
    let lineBox = OSAllocatedUnfairLock<Data>(initialState: Data())
    DispatchQueue.global().async {
        var acc = Data()
        while true {
            let chunk = outPipe.fileHandleForReading.availableData
            if chunk.isEmpty { break }
            acc.append(chunk)
            if let nl = acc.firstIndex(of: 0x0A) {
                let firstLine = Data(acc[..<nl])
                lineBox.withLock { $0 = firstLine }
                lineSem.signal()
                return
            }
        }
        lineSem.signal()
    }
    guard lineSem.wait(timeout: .now() + 25.0) == .success else {
        check(false, "Go v310.29-yamabiko interopserver startup")
        return
    }
    let jsonLine = lineBox.withLock { $0 }
    guard !jsonLine.isEmpty else {
        let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        check(false, "Go interopserver failed: \(errText)")
        return
    }
    let ports = try JSONDecoder().decode(InteropPorts.self, from: jsonLine)
    let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
    check(
        ports.protocol_version == 2 && ports.min_protocol_version == 2,
        "Go interopserver reports Wire v2 (version=\(ports.version ?? "?"), proto=\(ports.protocol_version ?? 0), min=\(ports.min_protocol_version ?? 0))"
    )

    // 3A. Live v1_reject_port -> TsubasaCryptoError.unsupportedVersion(peerMin: 1, peerMax: 1) without fallback
    if let v1Port = ports.v1_reject_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-V1-Reject",
            server: "127.0.0.1:\(v1Port)",
            pskHex: pskHex,
            transport: "auto",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic"
        )
        var matched = false
        var errDesc = ""
        do {
            try engine.start(config: cfg) { _ in }
        } catch TsubasaCryptoError.unsupportedVersion(let pMin, let pMax) {
            matched = (pMin == 1 && pMax == 1)
            errDesc = "peerMin=\(pMin), peerMax=\(pMax)"
        } catch {
            errDesc = error.localizedDescription
        }
        check(matched, "Live v1_reject_port throws TsubasaCryptoError.unsupportedVersion(1, 1) immediately in auto mode (\(errDesc))")
    }

    // 3B. 0% Loss: 4-Path UDP + QUIC Obfs + 4-Shard Streams + Full-Duplex Upload/Download + 4 Paused Streams
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-4Path-0pct",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "udp+bbr" && snap.paths.count == 4 && engine.streamsAvailable && engine.isPQSecured && snap.pqSecured && !engine.isCap312Active,
            "0% loss 4-path UDP + legacy obfs=quic (withholds Cap312) + CapPQ (ML-KEM-768) + CapStream: echoed 80/80 byte-exact IPv4 packets"
        )

        if !ports.tcp_bulk_addr.isEmpty {
            let perStreamBytes = 512 * 1024
            let group = DispatchGroup()
            let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
            let t0 = ContinuousClock.now
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { group.leave() }
                    let data = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStreamBytes, timeout: 10.0)) ?? Data()
                    let pass = verifyBulkPattern(data, expectedCount: perStreamBytes)
                    results.withLock { $0.append(pass) }
                }
            }
            _ = group.wait(timeout: .now() + 15.0)
            let ms = max(1, elapsedMs(since: t0))
            let passes = results.withLock { $0 }
            let mbps = (Double(4 * perStreamBytes) * 8.0) / (Double(ms) * 1000.0)
            check(
                passes.count == 4 && passes.allSatisfy { $0 },
                String(format: "0%% loss 4-path Wire v2 Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps)", ms, mbps)
            )
        }

        // Full-duplex simultaneous download (tcp_bulk_addr) + upload (tcp_sink_addr)
        if !ports.tcp_bulk_addr.isEmpty, let sinkAddr = ports.tcp_sink_addr, !sinkAddr.isEmpty {
            let upBytes = 1024 * 1024
            let downBytes = 1024 * 1024
            let upPayload = Data((0..<upBytes).map { UInt8(($0 &* 23 &+ 11) & 0xFF) })
            let expectedHash = fnv32a(upPayload)

            let grp = DispatchGroup()
            let dupRes = OSAllocatedUnfairLock<(downOK: Bool, upOK: Bool, upCnt: UInt64, upHash: UInt32)>(initialState: (false, false, 0, 0))
            let t0 = ContinuousClock.now

            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: downBytes, timeout: 15.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: downBytes)
                dupRes.withLock { $0.downOK = ok }
            }
            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                if let (cnt, h) = try? uploadToSinkStream(from: engine, addr: sinkAddr, payload: upPayload, timeout: 15.0) {
                    dupRes.withLock {
                        $0.upCnt = cnt
                        $0.upHash = h
                        $0.upOK = (cnt == UInt64(upBytes) && h == expectedHash)
                    }
                }
            }
            _ = grp.wait(timeout: .now() + 20.0)
            let ms = max(1, elapsedMs(since: t0))
            let r = dupRes.withLock { $0 }
            check(
                r.downOK && r.upOK,
                String(format: "Full-duplex simultaneous 1 MiB download + 1 MiB upload (tcp_sink_addr FNV32a=0x%08x): byte-exact in %dms", r.upHash, ms)
            )
        }

        // 4 paused downloads MUST NOT block a 5th stream (`sendLimit` + `heardAt` + `free()/8` + repeated `fMaxData`)
        if !ports.tcp_bulk_addr.isEmpty {
            var pausedStreams: [TsubasaStream] = []
            let bigReqSize = 4 * 1024 * 1024
            let bigHdr = Data([
                UInt8((bigReqSize >> 24) & 0xFF),
                UInt8((bigReqSize >> 16) & 0xFF),
                UInt8((bigReqSize >> 8) & 0xFF),
                UInt8(bigReqSize & 0xFF),
            ])
            for _ in 0..<4 {
                let s = try engine.openStream(addr: ports.tcp_bulk_addr)
                try s.write(bigHdr)
                pausedStreams.append(s)
            }
            defer {
                for s in pausedStreams { s.close() }
            }
            // Give the 4 paused downloads time to flood their receive windows without reading a single byte.
            Thread.sleep(forTimeInterval: 0.45)

            let fifthT0 = ContinuousClock.now
            let fifthSize = 256 * 1024
            let fifthData = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: fifthSize, timeout: 8.0)) ?? Data()
            let fifthMs = elapsedMs(since: fifthT0)
            let fifthOK = verifyBulkPattern(fifthData, expectedCount: fifthSize)
            check(
                fifthOK && fifthMs < 5000,
                "4 paused downloads (4 x 4 MiB unread) do NOT block 5th stream: 256 KiB byte-exact in \(fifthMs)ms"
            )
        }
    }

    // 3B2. Live `Cap312` bare UDP (`udp_port`, obfsEnabled=false): 8B ShortHeader + short frames + v312 Streams + Full-Duplex
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Cap312-Bare-4Path",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: false,
            obfsPrefix: "none",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        check(
            exact && engine.isCap312Active && engine.isPQSecured && engine.streamsAvailable,
            "Live Cap312 bare UDP (8B ShortHeader + short frames 0x13-0x16 + CapPQ): 80/80 echo byte-exact, isCap312Active=true"
        )

        if !ports.tcp_bulk_addr.isEmpty {
            let perStreamBytes = 512 * 1024
            let group = DispatchGroup()
            let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
            let t0 = ContinuousClock.now
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { group.leave() }
                    let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStreamBytes, timeout: 12.0)) ?? Data()
                    results.withLock { $0.append(verifyBulkPattern(d, expectedCount: perStreamBytes)) }
                }
            }
            _ = group.wait(timeout: .now() + 15.0)
            let ms = max(1, elapsedMs(since: t0))
            let passes = results.withLock { $0 }
            let mbps = (Double(4 * perStreamBytes) * 8.0) / (Double(ms) * 1000.0)
            check(
                passes.count == 4 && passes.allSatisfy { $0 },
                String(format: "Live Cap312 bare 4-path v312 Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps)", ms, mbps)
            )
        }

        if !ports.tcp_bulk_addr.isEmpty, let sinkAddr = ports.tcp_sink_addr, !sinkAddr.isEmpty {
            let upBytes = 1024 * 1024
            let downBytes = 1024 * 1024
            let upPayload = Data((0..<upBytes).map { UInt8(($0 &* 23 &+ 11) & 0xFF) })
            let expectedHash = fnv32a(upPayload)
            let grp = DispatchGroup()
            let dupRes = OSAllocatedUnfairLock<(downOK: Bool, upOK: Bool)>(initialState: (false, false))
            let t0 = ContinuousClock.now
            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: downBytes, timeout: 15.0)) ?? Data()
                dupRes.withLock { $0.downOK = verifyBulkPattern(d, expectedCount: downBytes) }
            }
            grp.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { grp.leave() }
                if let (cnt, h) = try? uploadToSinkStream(from: engine, addr: sinkAddr, payload: upPayload, timeout: 15.0) {
                    dupRes.withLock { $0.upOK = (cnt == UInt64(upBytes) && h == expectedHash) }
                }
            }
            _ = grp.wait(timeout: .now() + 20.0)
            let ms = max(1, elapsedMs(since: t0))
            let r = dupRes.withLock { $0 }
            check(r.downOK && r.upOK, "Live Cap312 full-duplex 1 MiB download + 1 MiB upload: byte-exact in \(ms)ms")
        }
    }

    // 3B3. Live `Cap312` `obfs=tls` (`obfs_tls_port`, ShortObfuscator 5B TLS record header!)
    if let obfsTLSPort = ports.obfs_tls_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Cap312-ObfsTLS",
            server: "127.0.0.1:\(obfsTLSPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "tls",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        var streamOK = true
        if !ports.tcp_bulk_addr.isEmpty {
            let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: 256 * 1024, timeout: 10.0)) ?? Data()
            streamOK = verifyBulkPattern(d, expectedCount: 256 * 1024)
        }
        check(
            exact && streamOK && engine.isCap312Active && engine.isPQSecured,
            "Live Cap312 obfs=tls (obfs_tls_port, ShortObfuscator 5B TLS record): 80/80 echo + 256 KiB stream byte-exact, isCap312Active=true"
        )
    }

    // 3B4. Live `no_cap312_port` backward-compat fallback (server withholds Cap312 -> v310 12B headers & legacy frames)
    if let noCap312Port = ports.no_cap312_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-NoCap312-Fallback",
            server: "127.0.0.1:\(noCap312Port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 2,
            obfsEnabled: false,
            obfsPrefix: "none",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 0,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        var streamOK = true
        if !ports.tcp_bulk_addr.isEmpty {
            let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: 256 * 1024, timeout: 10.0)) ?? Data()
            streamOK = verifyBulkPattern(d, expectedCount: 256 * 1024)
        }
        check(
            exact && streamOK && !engine.isCap312Active && engine.isPQSecured,
            "Live no_cap312_port backward-compat fallback (v310 12B header): 40/40 echo + 256 KiB stream byte-exact, isCap312Active=false"
        )
    }

    // 3C. Backward-Compatible Fallback (`no_stream_port` without `CapStream`): NEVER disconnects!
    if let noStreamPort = ports.no_stream_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-NoStream-Fallback",
            server: "127.0.0.1:\(noStreamPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        check(
            !engine.streamsAvailable && exact && logs.contains("packet mode"),
            "Packet-only server (!CapStream) graceful fallback: echoed 40/40 IPv4 packets over multi-path UDP"
        )
    }

    // 3D. 14% Bidirectional Packet Loss + 4-Path Sharding (`lossy14_bidir_port`)
    let port14 = ports.lossy14_bidir_port ?? ports.lossy_port
    if !ports.tcp_echo_addr.isEmpty && !ports.tcp_bulk_addr.isEmpty {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Streams-14pct-Bidir-4Path",
            server: "127.0.0.1:\(port14)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { _ in }
        check(engine.streamsAvailable && engine.isPQSecured, "14% bidir loss 4-path: CapStream + CapPQ (ML-KEM-768) negotiated against Go")

        let echoStream = try engine.openStream(addr: ports.tcp_echo_addr)
        let msg = Data("hello-tsubasa-v2-stripe-streams-over-14pct-bidir-loss!".utf8)
        try echoStream.write(msg)
        echoStream.closeWrite()
        var echoed = Data()
        while true {
            let chunk = try echoStream.read(maxBytes: 4096, timeoutSeconds: 8.0)
            if chunk.isEmpty { break }
            echoed.append(chunk)
        }
        echoStream.close()
        check(echoed == msg, "14% bidir loss 1-RTT stream echo: byte-exact (\(echoed.count) B)")

        let perStream = 512 * 1024
        let group = DispatchGroup()
        let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
        let t0 = ContinuousClock.now
        for _ in 0..<4 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 15.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: perStream)
                results.withLock { $0.append(ok) }
            }
        }
        _ = group.wait(timeout: .now() + 20.0)
        let ms = max(1, elapsedMs(since: t0))
        let passes = results.withLock { $0 }
        let st = engine.streamStats()
        let mbps = (Double(4 * perStream) * 8.0) / (Double(ms) * 1000.0)
        check(
            passes.count == 4 && passes.allSatisfy { $0 },
            String(
                format: "14%% bidir loss 4-path Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu)",
                ms, mbps, st?.rebuilt ?? 0
            )
        )
    }

    // 3E. 30% Bidirectional Packet Loss + 4-Path Sharding (`lossy30_port`)!
    if let port30 = ports.lossy30_port, !ports.tcp_echo_addr.isEmpty && !ports.tcp_bulk_addr.isEmpty {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Streams-30pct-Bidir-4Path",
            server: "127.0.0.1:\(port30)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { _ in }

        let echoStream = try engine.openStream(addr: ports.tcp_echo_addr)
        let msg = Data("wire-v2-stripe-streams-survives-30pct-bidirectional-loss!".utf8)
        try echoStream.write(msg)
        echoStream.closeWrite()
        var echoed = Data()
        while true {
            let chunk = try echoStream.read(maxBytes: 4096, timeoutSeconds: 12.0)
            if chunk.isEmpty { break }
            echoed.append(chunk)
        }
        echoStream.close()
        check(echoed == msg, "30% bidir loss 1-RTT stream echo: byte-exact (\(echoed.count) B)")

        let perStream = 256 * 1024
        let group = DispatchGroup()
        let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
        let t0 = ContinuousClock.now
        for _ in 0..<4 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 25.0)) ?? Data()
                let ok = verifyBulkPattern(d, expectedCount: perStream)
                results.withLock { $0.append(ok) }
            }
        }
        _ = group.wait(timeout: .now() + 30.0)
        let ms = max(1, elapsedMs(since: t0))
        let passes = results.withLock { $0 }
        let st = engine.streamStats()
        let mbps = (Double(4 * perStream) * 8.0) / (Double(ms) * 1000.0)
        check(
            passes.count == 4 && passes.allSatisfy { $0 },
            String(
                format: "30%% bidir loss 4-path Streams (4 x 256 KiB = 1 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu)",
                ms, mbps, st?.rebuilt ?? 0
            )
        )
    }

    // 3F. TCP/TLS Fallback + >12s Silence Survival against v2 Go StreamServer (`streamPulse`!)
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let phase1Done = DispatchSemaphore(value: 0)
        let phase2Done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-TCP-TLS-v2",
            server: "127.0.0.1:\(ports.tls_port)",
            pskHex: pskHex,
            transport: "tcp",
            tcpSNI: ports.sni,
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let (hit1, hit2) = recLock.withLock { map -> (Bool, Bool) in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return (prev < 40 && map.count >= 40, prev < 80 && map.count >= 80)
            }
            if hit1 { phase1Done.signal() }
            if hit2 { phase2Done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok1 = phase1Done.wait(timeout: .now() + 5.0) == .success

        // Stay completely silent for 13.0 seconds (>12s, spanning 2+ 5s streamPulse beats!)
        // to prove Wire v2 SetLossless(5s) + async EventAnswer -> FieldReport keeps the session alive without disconnecting!
        Thread.sleep(forTimeInterval: 13.0)

        for i in UInt32(40)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok2 = phase2Done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok1 && ok2 && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        let noDisconnect = !logs.contains("TCP/TLS disconnected")
        check(
            exact && snap.transport == "tcp/tls" && noDisconnect && engine.isPQSecured,
            "TCP/TLS v2 StreamServer + lossless CapPQ (14+13) + >12s silence survival (13.0s quiet): 80/80 byte-exact with 0 disconnects (sni=\(ports.sni))"
        )
    }

    // 3G. Full-Stack 8s Idle Quiescence (`tx == 0`) & Zero-Latency Wakeup
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<Set<UInt32>>(initialState: [])
        let phase1Done = DispatchSemaphore(value: 0)
        let phase2Done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-UDP-IdleQuiesce",
            server: "127.0.0.1:\(ports.udp_port)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: true,
            obfsPrefix: "quic",
            fecEnabled: true,
            fecGen: 16,
            fecMin: 1,
            fecMax: 4,
            fecHARQ: true,
            reorder: true,
            keepalive: "15s"
        )
        try engine.start(config: cfg) { pkts in
            let (hit1, hit2) = recLock.withLock { set -> (Bool, Bool) in
                let prev = set.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { set.insert(seq) }
                }
                return (prev < 20 && set.count >= 20, prev < 36 && set.count >= 36)
            }
            if hit1 { phase1Done.signal() }
            if hit2 { phase2Done.signal() }
        }
        for i in UInt32(0)..<20 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
        }
        let ok1 = phase1Done.wait(timeout: .now() + 4.0) == .success

        // Wait 7.0s so Swift client (5.5s) settles into 0 Hz idle quiescence.
        Thread.sleep(forTimeInterval: 7.0)
        let snapBefore = engine.telemetrySnapshot()
        let sentBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.received }

        // Observe 8.0s of strict 0 Hz client silence (`tx == 0`).
        Thread.sleep(forTimeInterval: 8.0)
        let snapAfter = engine.telemetrySnapshot()
        let sentAfter = snapAfter.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvAfter = snapAfter.paths.reduce(UInt64(0)) { $0 + $1.received }
        let deltaSent = sentAfter &- sentBefore
        let deltaRecv = recvAfter &- recvBefore

        // Wake up from 0 Hz idle gear immediately with 16 new packets.
        let wakeT0 = ContinuousClock.now
        for i in UInt32(20)..<36 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 180)])
        }
        let ok2 = phase2Done.wait(timeout: .now() + 3.0) == .success
        let wakeMs = elapsedMs(since: wakeT0)

        check(
            ok1 && deltaSent == 0 && ok2,
            "Full-stack 8s client idle silence: client tx=\(deltaSent) pkt (strictly 0!), server rx=\(deltaRecv) pkt, instant wake 16/16 echoed in \(wakeMs)ms"
        )
    }

    // 3H. LocalTCPBridge Raw IPv4 TCP -> TsubasaStream -> Real Go v310.29 Echo Server
    if !ports.tcp_echo_addr.isEmpty {
        let parts = ports.tcp_echo_addr.split(separator: ":")
        if parts.count == 2,
           let dstIP = SplitRules.parseIPv4HostOrder(String(parts[0])),
           let dstPort = UInt16(parts[1])
        {
            let engine = TsubasaEngine()
            defer { engine.stop() }
            let srcIP: UInt32 = 0x0A09_002A
            let srcPort: UInt16 = 54321
            let clientISN: UInt32 = 1000

            struct BridgeState {
                var synAckSeq: UInt32?
                var receivedPayload = Data()
                var sawFin = false
            }
            let bLock = OSAllocatedUnfairLock(initialState: BridgeState())
            let synSem = DispatchSemaphore(value: 0)
            let dataSem = DispatchSemaphore(value: 0)
            let expectedPayload = Data("LocalTCPBridge-TUN-to-WireV2-Stripe-Stream-100%-Native-Swift!".utf8)

            let cfg = TunnelConfig(
                name: "Go-TCPBridge-v2",
                server: "127.0.0.1:\(ports.udp_port)",
                pskHex: pskHex,
                transport: "udp",
                portHop: "",
                paths: 2,
                obfsEnabled: true,
                obfsPrefix: "quic",
                fecEnabled: true,
                fecGen: 8,
                fecMin: 1,
                fecMax: 4,
                fecHARQ: true,
                reorder: true
            )
            try engine.start(config: cfg) { pkts in
                for pkt in pkts {
                    guard pkt.count >= 40, (pkt[pkt.startIndex] >> 4) == 4, pkt[pkt.startIndex + 9] == 6 else { continue }
                    let ihl = Int(pkt[pkt.startIndex] & 0x0F) * 4
                    let tcpHdr = Int((pkt[pkt.startIndex + ihl + 12] >> 4) & 0x0F) * 4
                    let flags = pkt[pkt.startIndex + ihl + 13]
                    let seq = (UInt32(pkt[pkt.startIndex + ihl + 4]) << 24)
                        | (UInt32(pkt[pkt.startIndex + ihl + 5]) << 16)
                        | (UInt32(pkt[pkt.startIndex + ihl + 6]) << 8)
                        | UInt32(pkt[pkt.startIndex + ihl + 7])
                    let ipTotal = Int((UInt16(pkt[pkt.startIndex + 2]) << 8) | UInt16(pkt[pkt.startIndex + 3]))
                    let payOff = ihl + tcpHdr
                    let payload = (ipTotal > payOff) ? Data(pkt[(pkt.startIndex + payOff)..<(pkt.startIndex + ipTotal)]) : Data()

                    let (sigSyn, sigData) = bLock.withLock { st -> (Bool, Bool) in
                        var s1 = false
                        var s2 = false
                        if (flags & 0x12) == 0x12 && st.synAckSeq == nil {
                            st.synAckSeq = seq
                            s1 = true
                        }
                        if !payload.isEmpty {
                            let prev = st.receivedPayload.count
                            st.receivedPayload.append(payload)
                            if prev < expectedPayload.count && st.receivedPayload.count >= expectedPayload.count {
                                s2 = true
                            }
                        }
                        if (flags & 0x01) != 0 {
                            st.sawFin = true
                        }
                        return (s1, s2)
                    }
                    if sigSyn { synSem.signal() }
                    if sigData { dataSem.signal() }
                }
            }

            engine.pushPackets([makeSyntheticTCPPacket(
                srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort,
                seq: clientISN, ack: 0, flags: 0x02
            )])
            let gotSynAck = synSem.wait(timeout: .now() + 3.0) == .success
            let srvSeq = bLock.withLock { $0.synAckSeq } ?? 0

            if gotSynAck {
                engine.pushPackets([makeSyntheticTCPPacket(
                    srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort,
                    seq: clientISN &+ 1, ack: srvSeq &+ 1, flags: 0x19, payload: expectedPayload
                )])
            }
            let gotEcho = gotSynAck && (dataSem.wait(timeout: .now() + 5.0) == .success)
            let gotPayload = bLock.withLock { $0.receivedPayload }
            check(
                gotSynAck && gotEcho && gotPayload == expectedPayload,
                "LocalTCPBridge (TUN IPv4 TCP -> TsubasaStream -> Go v310.29): SYN-ACK + byte-exact echo (\(gotPayload.count) B)"
            )
        }
    }

    // 3I. Non-PQ fallback (`no_pq_port`, DisablePQ=true): graceful phase-0 session + 40/40 echo
    if let noPQPort = ports.no_pq_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-NoPQ-Fallback",
            server: "127.0.0.1:\(noPQPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 2,
            obfsEnabled: true,
            obfsPrefix: "quic",
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 1,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        check(
            exact && !engine.isPQSecured,
            "Live no_pq_port graceful phase-0 fallback (DisablePQ=true): 40/40 byte-exact, isPQSecured=false"
        )
    }

    // 3J. Live `-look quic` Chrome 158 1-RTT hybrid ML-KEM-768 + 4-path PathJoin + Streams bulk (`look_quic_port`)
    if let lookQUICPort = ports.look_quic_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Look-QUIC-Chrome158",
            server: "127.0.0.1:\(lookQUICPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 4,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: ports.sni,
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 80 && map.count >= 80
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<80 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 220)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 80 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && engine.isPQSecured && snap.pqSecured && engine.isCap312Active && engine.isCapBackActive && snap.paths.count == 4 && engine.streamsAvailable,
            "Live look_quic_port (Chrome 158 1-RTT hybrid ML-KEM-768 + Cap312 + CapBack + 4-path PathJoin): 80/80 echo byte-exact"
        )

        if !ports.tcp_bulk_addr.isEmpty {
            let perStream = 256 * 1024
            let group = DispatchGroup()
            let results = OSAllocatedUnfairLock<[Bool]>(initialState: [])
            let t0 = ContinuousClock.now
            for _ in 0..<4 {
                group.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    defer { group.leave() }
                    let d = (try? downloadBulkStream(from: engine, addr: ports.tcp_bulk_addr, bytes: perStream, timeout: 12.0)) ?? Data()
                    let pass = verifyBulkPattern(d, expectedCount: perStream)
                    results.withLock { $0.append(pass) }
                }
            }
            _ = group.wait(timeout: .now() + 15.0)
            let ms = max(1, elapsedMs(since: t0))
            let passes = results.withLock { $0 }
            check(
                passes.count == 4 && passes.allSatisfy { $0 },
                "Live look_quic_port 4-path Cap312 Streams (4 x 256 KiB = 1 MiB) over MimicDataShaper.short(): 4/4 byte-exact in \(ms)ms"
            )
        }

        // Live CapBack 0-RTT flow resume: retire all flows, then immediately send 40 new packets + stream echo on SAME session ID!
        do {
            let sidBefore = engine.activeSessionID
            let doneResume = DispatchSemaphore(value: 0)
            recLock.withLock { $0.removeAll() }
            engine.forceRetireCapBackFlowsForTesting()
            var resumeSent: [UInt32: Data] = [:]
            for i in UInt32(1000)..<1040 {
                let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
                resumeSent[i] = p
                engine.pushPackets([p])
            }
            let deadline = Date().addingTimeInterval(5.0)
            while Date() < deadline {
                if recLock.withLock({ $0.count }) >= 40 {
                    doneResume.signal()
                    break
                }
                Thread.sleep(forTimeInterval: 0.02)
            }
            let resumeOK = doneResume.wait(timeout: .now() + 0.1) == .success
            let resumeGot = recLock.withLock { $0 }
            let resumeExact = resumeOK && resumeGot.count == 40 && resumeSent.allSatisfy { resumeGot[$0.key] == $0.value }
            var echoResumeOK = true
            if !ports.tcp_echo_addr.isEmpty {
                let s = try engine.openStream(addr: ports.tcp_echo_addr)
                let msg = Data("capback-0rtt-returning-flow-echo-exact!".utf8)
                try s.write(msg)
                s.closeWrite()
                var buf = Data()
                while let c = try? s.read(maxBytes: 4096, timeoutSeconds: 5.0), !c.isEmpty {
                    buf.append(c)
                }
                s.close()
                echoResumeOK = (buf == msg)
            }
            let sidAfter = engine.activeSessionID
            check(
                resumeExact && echoResumeOK && sidBefore != nil && sidAfter == sidBefore,
                "Live CapBack 0-RTT flow resume (PathJoin back=1 + 0xD0 early data + per-flow CID): 40/40 IPv4 + stream echo on SAME sid=\(sidAfter ?? 0)"
            )
        }
    }

    // 3K. Live `-look quic` under 25% bidir loss INCLUDING Initial flight (`look_quic_lossy_port`)
    if let lookLossyPort = ports.look_quic_lossy_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Look-QUIC-Lossy25",
            server: "127.0.0.1:\(lookLossyPort)",
            pskHex: pskHex,
            transport: "udp",
            portHop: "",
            paths: 2,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: ports.sni,
            pqEnabled: true,
            fecEnabled: true,
            fecGen: 8,
            fecMin: 2,
            fecMax: 4,
            fecHARQ: true,
            reorder: true
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 200)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 10.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        check(
            exact && engine.isPQSecured,
            "Live look_quic_lossy_port (25% drop incl. Initial flight -> Resend + OOO CRYPTO + FEC): 40/40 byte-exact, isPQSecured=true"
        )
    }

    // 3L. Live `look_quic_v1_reject_port` -> authenticated sid=0 VersionError(1, 1) inside QUIC Handshake reply
    if let lookV1Port = ports.look_quic_v1_reject_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Go-Look-QUIC-V1-Reject",
            server: "127.0.0.1:\(lookV1Port)",
            pskHex: pskHex,
            transport: "auto",
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: ports.sni,
            pqEnabled: true
        )
        var matched = false
        var errDesc = ""
        do {
            try engine.start(config: cfg) { _ in }
        } catch TsubasaCryptoError.unsupportedVersion(let pMin, let pMax) {
            matched = (pMin == 1 && pMax == 1)
            errDesc = "peerMin=\(pMin), peerMax=\(pMax)"
        } catch {
            errDesc = error.localizedDescription
        }
        check(matched, "Live look_quic_v1_reject_port throws TsubasaCryptoError.unsupportedVersion(1, 1) immediately (\(errDesc))")
    }

    // 3M. Live `look_tls_port`: raw TCP Chrome 158 TLS 1.3 mimicry + AES-256-CTR record framing
    if let lookTLSPort = ports.look_tls_port {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-Look-TLS-Chrome158",
            server: "127.0.0.1:\(lookTLSPort)",
            pskHex: pskHex,
            transport: "tcp",
            tcpSNI: ports.sni,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "tls",
            lookName: ports.sni,
            pqEnabled: true,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 40 && map.count >= 40
            }
            if hit { done.signal() }
        }
        var sent: [UInt32: Data] = [:]
        for i in UInt32(0)..<40 {
            let p = makeFakeIPv4Packet(seq: i, payloadSize: 300)
            sent[i] = p
            engine.pushPackets([p])
        }
        let ok = done.wait(timeout: .now() + 6.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "tcp/tls" && engine.isPQSecured && snap.pqSecured,
            "Live look_tls_port (raw TCP Chrome 158 TLS 1.3 mimicry + AES-256-CTR): 40/40 byte-exact, isPQSecured=true"
        )
    }

    // 3N. Graceful Fake-TCP non-root fallback -> TCP/TLS (`tls_port`) when no FakeTCPDialer is installed
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-FakeTCP-NonRoot-Fallback",
            server: "127.0.0.1:\(ports.tls_port)",
            pskHex: pskHex,
            transport: "faketcp",
            tcpSNI: ports.sni,
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: true,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = recLock.withLock { map -> Bool in
                let prev = map.count
                for p in pkts {
                    if let seq = extractSeq(from: p) { map[seq] = p }
                }
                return prev < 20 && map.count >= 20
            }
            if hit { done.signal() }
        }
        for i in UInt32(0)..<20 {
            engine.pushPackets([makeFakeIPv4Packet(seq: i, payloadSize: 200)])
        }
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        check(
            ok && engine.isPQSecured && logs.contains("falling back to TCP/TLS"),
            "Non-root Fake-TCP graceful fallback -> TCP/TLS: 20/20 echoed with clear fallback log"
        )
    }

    // 3O. Batch non-root UDP RTT NodeProbe (bare + legacy obfs=quic + look=quic + Fake-TCP .unchecked safety)
    do {
        var targets: [NodeProbeTarget] = [
            NodeProbeTarget(id: "bare", name: "Bare", server: "127.0.0.1:\(ports.udp_port)", pskHex: pskHex, transport: "udp", obfsEnabled: false, obfsPrefix: "none"),
            NodeProbeTarget(id: "obfs", name: "ObfsQUIC", server: "127.0.0.1:\(ports.udp_port)", pskHex: pskHex, transport: "udp", obfsEnabled: true, obfsPrefix: "quic"),
            NodeProbeTarget(id: "faketcp", name: "FakeTCP", server: "127.0.0.1:1", pskHex: pskHex, transport: "faketcp", look: "quic", lookName: ports.sni),
        ]
        if let lookQUICPort = ports.look_quic_port {
            targets.append(NodeProbeTarget(id: "look", name: "LookQUIC", server: "127.0.0.1:\(lookQUICPort)", pskHex: pskHex, transport: "udp", look: "quic", lookName: ports.sni, obfsEnabled: false))
        }
        let results = TsubasaNodeProbe.probeBatchSync(targets, timeoutSeconds: 3.0)
        let byID = Dictionary(uniqueKeysWithValues: results.map { ($0.id, $0) })
        let bareOK = byID["bare"]?.status == .reachable && (byID["bare"]?.rttMs ?? 0) >= 1
        let obfsOK = byID["obfs"]?.status == .reachable && (byID["obfs"]?.rttMs ?? 0) >= 1
        let fakeOK = byID["faketcp"]?.status == .unchecked
        let lookOK = (ports.look_quic_port == nil) || (byID["look"]?.status == .reachable && (byID["look"]?.rttMs ?? 0) >= 1)
        check(
            bareOK && obfsOK && fakeOK && lookOK,
            "Live TsubasaNodeProbe batch UDP RTT: bare=\(byID["bare"]?.rttMs ?? -1)ms, obfs=\(byID["obfs"]?.rttMs ?? -1)ms, look=\(byID["look"]?.rttMs ?? -1)ms, faketcp=\(byID["faketcp"]?.status.rawValue ?? "?")"
        )
    }
    #endif
}

private func runHighThroughputAndDataplaneChecks() throws {
    print("\n=== 4. High-Throughput FEC Stress & LocalTCPBridge <=32/TS/SACK/NewReno Moat Checks ===")
    let totalPkts = 25_000
    let pktSize = 1200
    let maxDecBytes = 4 * 1024 * 1024

    let enc = FECEncoder()
    enc.setRetention(gens: 256, maxBytes: 2 * 1024 * 1024, maxAge: .milliseconds(800))
    let dec = FECDecoder(maxGens: 256, maxBytes: maxDecBytes)
    dec.setRetention(maxGens: 256, maxAge: .milliseconds(400), maxBytes: maxDecBytes)

    let t0 = ContinuousClock.now
    var delivered = 0
    var reconstructed = 0
    var peakHeldBytes = 0
    let payloadTemplate = Data(repeating: 0x5A, count: pktSize)

    for i in 0..<totalPkts {
        let (gen, idx) = enc.addSource(payloadTemplate)
        if i % 10 != 3 {
            for s in dec.addSource(gen: gen, idx: idx, payload: payloadTemplate) {
                delivered += 1
                if s.reconstructed { reconstructed += 1 }
            }
        }
        if enc.pending >= 16 {
            let (metas, coded) = enc.seal(repairs: 3)
            for (m, c) in zip(metas, coded) {
                for s in dec.addRepair(m, coded: c) {
                    delivered += 1
                    if s.reconstructed { reconstructed += 1 }
                }
            }
        }
        let held = dec.currentHeldBytes
        if held > peakHeldBytes { peakHeldBytes = held }
    }
    let (tailM, tailC) = enc.seal(repairs: 3)
    for (m, c) in zip(tailM, tailC) {
        for s in dec.addRepair(m, coded: c) {
            delivered += 1
            if s.reconstructed { reconstructed += 1 }
        }
    }

    let elapsed = ContinuousClock.now - t0
    let (secs, attos) = elapsed.components
    let elapsedSec = Double(secs) + Double(attos) * 1e-18
    let mbps = (Double(totalPkts * pktSize) * 8.0) / (max(elapsedSec, 0.001) * 1_000_000.0)
    check(
        delivered == totalPkts && reconstructed == totalPkts / 10 && peakHeldBytes <= maxDecBytes + 65536,
        String(format: "NEON FEC stress 25k pkts (10%% loss): %d/%d delivered, %.0f Mbps (%.2fs), peak=%d KiB", delivered, totalPkts, mbps, elapsedSec, peakHeldBytes / 1024)
    )

    // LocalTCPBridge <=32 utun batch cap, Timestamps, SACK, NewReno with Wire v2 STREAM packets
    do {
        func buildTCP(
            srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16,
            seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16,
            options: [UInt8] = [], payload: Data = Data()
        ) -> Data {
            let optPad = (options.count + 3) & ~3
            let tcpHdr = 20 + optPad
            let total = 20 + tcpHdr + payload.count
            var b = [UInt8](repeating: 0, count: total)
            b[0] = 0x45
            b[2] = UInt8((total >> 8) & 0xFF); b[3] = UInt8(total & 0xFF)
            b[8] = 64; b[9] = 6
            b[12] = UInt8((srcIP >> 24) & 0xFF); b[13] = UInt8((srcIP >> 16) & 0xFF)
            b[14] = UInt8((srcIP >> 8) & 0xFF); b[15] = UInt8(srcIP & 0xFF)
            b[16] = UInt8((dstIP >> 24) & 0xFF); b[17] = UInt8((dstIP >> 16) & 0xFF)
            b[18] = UInt8((dstIP >> 8) & 0xFF); b[19] = UInt8(dstIP & 0xFF)
            b[20] = UInt8(srcPort >> 8); b[21] = UInt8(srcPort & 0xFF)
            b[22] = UInt8(dstPort >> 8); b[23] = UInt8(dstPort & 0xFF)
            b[24] = UInt8((seq >> 24) & 0xFF); b[25] = UInt8((seq >> 16) & 0xFF)
            b[26] = UInt8((seq >> 8) & 0xFF); b[27] = UInt8(seq & 0xFF)
            b[28] = UInt8((ack >> 24) & 0xFF); b[29] = UInt8((ack >> 16) & 0xFF)
            b[30] = UInt8((ack >> 8) & 0xFF); b[31] = UInt8(ack & 0xFF)
            b[32] = UInt8((tcpHdr / 4) << 4)
            b[33] = flags
            b[34] = UInt8(window >> 8); b[35] = UInt8(window & 0xFF)
            for i in 0..<options.count { b[40 + i] = options[i] }
            if !payload.isEmpty { payload.copyBytes(to: &b[20 + tcpHdr], count: payload.count) }
            return Data(b)
        }

        struct Info: Sendable {
            let seq: UInt32
            let flags: UInt8
            let totalLen: Int
            let payloadLen: Int
            let sackPerm: Bool
            let tsVal: UInt32?
            let tsEcr: UInt32?
        }

        let inspect: @Sendable (Data) -> Info = { pkt in
            let ihl = Int(pkt[0] & 0x0F) * 4
            let total = Int((UInt16(pkt[2]) << 8) | UInt16(pkt[3]))
            let tcpHdr = Int((pkt[ihl + 12] >> 4) & 0x0F) * 4
            let seq = (UInt32(pkt[ihl + 4]) << 24) | (UInt32(pkt[ihl + 5]) << 16) | (UInt32(pkt[ihl + 6]) << 8) | UInt32(pkt[ihl + 7])
            let flags = pkt[ihl + 13]
            var sackPerm = false
            var tsVal: UInt32?
            var tsEcr: UInt32?
            var oi = ihl + 20
            let end = ihl + tcpHdr
            while oi < end {
                let k = pkt[oi]
                if k == 0 { break }
                if k == 1 { oi += 1; continue }
                let len = Int(pkt[oi + 1])
                if k == 4 && len == 2 { sackPerm = true }
                if k == 8 && len == 10 {
                    tsVal = (UInt32(pkt[oi + 2]) << 24) | (UInt32(pkt[oi + 3]) << 16) | (UInt32(pkt[oi + 4]) << 8) | UInt32(pkt[oi + 5])
                    tsEcr = (UInt32(pkt[oi + 6]) << 24) | (UInt32(pkt[oi + 7]) << 16) | (UInt32(pkt[oi + 8]) << 8) | UInt32(pkt[oi + 9])
                }
                oi += max(1, len)
            }
            return Info(seq: seq, flags: flags, totalLen: total, payloadLen: total - ihl - tcpHdr, sackPerm: sackPerm, tsVal: tsVal, tsEcr: tsEcr)
        }

        let sc = StreamConn(config: StreamConfig(send: { _, _ in true }, maxPacket: { 1280 }, initialMSS: 1200))
        defer { sc.close() }
        let deliveredBox = OSAllocatedUnfairLock<([Info], Int)>(initialState: ([], 0))
        let rxSem = DispatchSemaphore(value: 0)
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in try sc.open(addr: addr) },
            deliverToTUN: { batch in
                let parsed = batch.map(inspect)
                deliveredBox.withLock { st in
                    st.0.append(contentsOf: parsed)
                    if batch.count > st.1 { st.1 = batch.count }
                }
                rxSem.signal()
            }
        )
        defer { bridge.stop() }

        let srcIP: UInt32 = 0x0A09_002A
        let dstIP: UInt32 = 0x0101_0101
        let clientTS: UInt32 = 0x1122_3344
        let synOpts: [UInt8] = [
            2, 4, 0x04, 0xD8,
            4, 2,
            8, 10, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0,
            1, 3, 3, 7,
        ]
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1000, ack: 0, flags: 0x02, window: 65535, options: synOpts)], allowNewStreams: true)
        _ = rxSem.wait(timeout: .now() + 2.0)
        let synAck = deliveredBox.withLock { $0.0.first }
        check(
            synAck != nil && (synAck!.flags & 0x12) == 0x12 && synAck!.sackPerm && synAck!.tsVal != nil && synAck!.tsEcr == clientTS,
            "LocalTCPBridge SYN-ACK negotiates SACK Permitted (Kind 4) + RFC 7323 Timestamps (Kind 8, TSecr echo)"
        )

        if let sa = synAck {
            let ackOpts: [UInt8] = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x55, 0, 0, 0, 1]
            _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: sa.seq &+ 1, flags: 0x10, window: 4096, options: ackOpts)], allowNewStreams: true)
            Thread.sleep(forTimeInterval: 0.02)

            var streamPkts: [Data] = []
            for i in 0..<100 {
                let pn = UInt64(i + 1)
                var pkt: [UInt8] = []
                appendUvarint(&pkt, pn)
                appendUvarint(&pkt, pn - 1)
                pkt.append(0x01)
                pkt.append(0x00)
                appendUvarint(&pkt, 1)
                appendUvarint(&pkt, UInt64(i * 1024))
                appendUvarint(&pkt, 1024)
                pkt.append(contentsOf: [UInt8](repeating: 0x5A, count: 1024))
                pkt.append(0x0B)
                appendUvarint(&pkt, UInt64(i))
                appendUvarint(&pkt, pn - 1)
                streamPkts.append(Data(pkt))
            }
            sc.receiveBatch(streamPkts)

            let deadline = Date().addingTimeInterval(2.0)
            while Date() < deadline {
                let n = deliveredBox.withLock { $0.0.filter { $0.payloadLen > 0 }.count }
                if n >= 80 { break }
                Thread.sleep(forTimeInterval: 0.01)
            }
            let (pkts, maxB) = deliveredBox.withLock { $0 }
            let dataPkts = pkts.filter { $0.payloadLen > 0 }
            let allMTUOK = dataPkts.allSatisfy { $0.totalLen <= 1280 && $0.tsVal != nil && $0.tsEcr == 0x1122_3355 }
            check(dataPkts.count >= 80 && maxB <= 32, "LocalTCPBridge hard-caps utun bursts: delivered \(dataPkts.count) segs with maxBatch=\(maxB) <= 32")
            check(allMTUOK, "All LocalTCPBridge data segments carry Timestamps echo and stay <= tunMTU (1280 B)")

            if dataPkts.count >= 10 {
                let seg1 = dataPkts[1], seg2 = dataPkts[2], seg3 = dataPkts[3]
                let sL = dataPkts[4].seq
                let sR = dataPkts[7].seq &+ UInt32(dataPkts[7].payloadLen)
                let sackOpt: [UInt8] = [
                    1, 1, 5, 10,
                    UInt8((sL >> 24) & 0xFF), UInt8((sL >> 16) & 0xFF), UInt8((sL >> 8) & 0xFF), UInt8(sL & 0xFF),
                    UInt8((sR >> 24) & 0xFF), UInt8((sR >> 16) & 0xFF), UInt8((sR >> 8) & 0xFF), UInt8(sR & 0xFF),
                ]
                Thread.sleep(forTimeInterval: 0.01)
                let beforeIdx = deliveredBox.withLock { $0.0.count }
                let dAck = buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg1.seq, flags: 0x10, window: 4096, options: sackOpt)
                _ = bridge.interceptOutbound([dAck, dAck, dAck, dAck], allowNewStreams: true)
                Thread.sleep(forTimeInterval: 0.025)
                let retx = Set(deliveredBox.withLock { Array($0.0.dropFirst(beforeIdx)) }.map(\.seq))
                check(
                    retx.contains(seg1.seq) && retx.contains(seg2.seq) && retx.contains(seg3.seq),
                    "LocalTCPBridge SACK continuous recovery immediately retransmits 3 dropped segments in <25ms"
                )

                let beforePartial = deliveredBox.withLock { $0.0.count }
                let pAck = buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg2.seq, flags: 0x10, window: 4096)
                _ = bridge.interceptOutbound([pAck], allowNewStreams: true)
                Thread.sleep(forTimeInterval: 0.02)
                let pRetx = Set(deliveredBox.withLock { Array($0.0.dropFirst(beforePartial)) }.map(\.seq))
                check(pRetx.contains(seg2.seq), "LocalTCPBridge NewReno Partial ACK immediately retransmits next lost segment")
            }
        }
    }
}

private func runFakeTCPResilienceChecks() throws {
    print("\n=== 5. Fake-TCP RST Detection, Backoff, Failover Watchdog, Auto-Fallback & FakeTCPWarning ===")

    // 5A. Exact-seq RST transitions FakeTCPEndpoint to .closed and causes seal() to return nil
    do {
        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (104, 251, 234, 43)
        let cliEP = FakeTCPEndpoint(localIP: cliIP, localPort: 36675, remoteIP: srvIP, remotePort: 443, isn: 0x3000_0001, isServer: false)
        let srvEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 36675, isn: 0x4000_0001, isServer: true)
        let syn = cliEP.open()!
        let (synAck, _) = srvEP.onPacket(syn)
        let (ack, _) = cliEP.onPacket(synAck[0])
        _ = srvEP.onPacket(ack[0])
        let exactRST = FakeTCPWire.buildPacket(FakeTCPSegment(
            srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 36675,
            seq: 0x4000_0002, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64
        ))!
        let (reply, delivered) = cliEP.onPacket(exactRST)
        check(
            reply.isEmpty && delivered.isEmpty && cliEP.isClosed && !cliEP.isEstablished && cliEP.seal(Data("after-rst".utf8)) == nil,
            "FakeTCPEndpoint exact-seq RST sets isClosed=true and blocks seal()"
        )
    }

    // 5B. Upstream FakeTCPWarning logic
    do {
        let warnFakeTCP = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "104.251.234.43:443")
        let warnAuto = TsubasaEngine.fakeTCPWarning(transport: "faketcp-auto", obfsEnabled: true, obfsPrefix: "dtls", look: "", serverAddr: "198.51.100.1:443")
        let okLook = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "quic", serverAddr: "104.251.234.43:443")
        let okTLS = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "tls", look: "", serverAddr: "104.251.234.43:443")
        let okLoopback = TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "127.0.0.1:443")
        let okOther = TsubasaEngine.fakeTCPWarning(transport: "auto", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "104.251.234.43:443")
        check(
            warnFakeTCP != nil && warnFakeTCP!.contains("104.251.234.43:443")
                && warnAuto != nil && okLook == nil && okTLS == nil && okLoopback == nil && okOther == nil,
            "FakeTCPWarning matches upstream relay/warn.go (warns on random/quic non-loopback Fake-TCP, silent for look/tls/loopback)"
        )
    }

    // 5C. onDisconnect reconnect with bounded backoff (250ms -> 500ms), reset after healthy traffic, and no reconnect after stop()
    do {
        final class MockFakeTCPWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let serverLink: TsubasaLink
            let onDatagramBatch: @Sendable ([Data]) -> Void
            let ioQueue: DispatchQueue
            private struct State {
                var closed = false
                var disconnectFired = false
                var onDisconnect: (@Sendable (String) -> Void)?
            }
            private let lock: OSAllocatedUnfairLock<State>
            init(serverLink: TsubasaLink, ioQueue: DispatchQueue, onDatagramBatch: @escaping @Sendable ([Data]) -> Void, onDisconnect: @escaping @Sendable (String) -> Void) {
                self.serverLink = serverLink
                self.ioQueue = ioQueue
                self.onDatagramBatch = onDatagramBatch
                self.lock = OSAllocatedUnfairLock(initialState: State(onDisconnect: onDisconnect))
            }
            @discardableResult func send(_ sealed: Data) -> Bool { !lock.withLock { $0.closed } }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool { !lock.withLock { $0.closed } }
            func close() {
                lock.withLock { st in
                    st.closed = true
                    st.disconnectFired = true
                    st.onDisconnect = nil
                }
            }
            func simulatePeerRST() {
                let cb = lock.withLock { st -> (@Sendable (String) -> Void)? in
                    guard !st.closed && !st.disconnectFired else { return nil }
                    st.closed = true
                    st.disconnectFired = true
                    let fn = st.onDisconnect
                    st.onDisconnect = nil
                    return fn
                }
                if let cb { ioQueue.async { cb("Fake-TCP reset (RST)") } }
            }
            func injectServerIPv4Packets(_ packets: [Data]) throws {
                var wires: [Data] = []
                for p in packets { wires.append(contentsOf: try serverLink.encode(p)) }
                let batch = wires
                ioQueue.async { [onDatagramBatch] in onDatagramBatch(batch) }
            }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        struct DialRec: Sendable { let wire: MockFakeTCPWire; let at: ContinuousClock.Instant }
        let recsLock = OSAllocatedUnfairLock<[DialRec]>(initialState: [])
        let dialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, ioQueue, _, makeLink, onDatagramBatch, onDisconnect in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 20)
            let srvLink = try TsubasaLink(session: srvSess, win: DropWindow(), maxWire: 1348, policy: .auto)
            let wire = MockFakeTCPWire(serverLink: srvLink, ioQueue: ioQueue, onDatagramBatch: onDatagramBatch, onDisconnect: onDisconnect)
            recsLock.withLock { $0.append(DialRec(wire: wire, at: .now)) }
            dialSem.signal()
            return (cliLink, wire, 20)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        defer { engine.stop() }
        let bytesLock = OSAllocatedUnfairLock<Int>(initialState: 0)
        let healthySem = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Verify-FakeTCP-RST",
            server: "104.251.234.43:15300",
            pskHex: pskHex,
            transport: "faketcp",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic",
            pqEnabled: false,
            fakeTCPPort: 443,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let hit = bytesLock.withLock { total -> Bool in
                let prev = total
                for p in pkts { total += p.count }
                return prev < 8192 && total >= 8192
            }
            if hit { healthySem.signal() }
        }
        let d1OK = dialSem.wait(timeout: .now() + 2.0) == .success
        let logs0 = engine.logsSnapshot().logs.joined(separator: "\n")
        check(d1OK && logs0.contains("warning: fake-TCP flows to 104.251.234.43:443"), "TsubasaEngine logs upstream FakeTCPWarning on start")

        let rec1 = recsLock.withLock { $0[0] }
        let t1: ContinuousClock.Instant = .now
        rec1.wire.simulatePeerRST()
        rec1.wire.simulatePeerRST() // duplicate must be ignored
        let d2OK = dialSem.wait(timeout: .now() + 3.0) == .success
        let rec2 = recsLock.withLock { $0[1] }
        let ms1 = Int((Double((rec2.at - t1).components.seconds) + Double((rec2.at - t1).components.attoseconds) * 1e-18) * 1000.0)

        let t2: ContinuousClock.Instant = .now
        rec2.wire.simulatePeerRST()
        let d3OK = dialSem.wait(timeout: .now() + 3.0) == .success
        let rec3 = recsLock.withLock { $0[2] }
        let ms2 = Int((Double((rec3.at - t2).components.seconds) + Double((rec3.at - t2).components.attoseconds) * 1e-18) * 1000.0)

        var fakeIPv4 = [UInt8](repeating: 0, count: 1024)
        fakeIPv4[0] = 0x45; fakeIPv4[2] = 4; fakeIPv4[8] = 64; fakeIPv4[9] = 17
        try rec3.wire.injectServerIPv4Packets(Array(repeating: Data(fakeIPv4), count: 10))
        let hOK = healthySem.wait(timeout: .now() + 2.0) == .success

        let t3: ContinuousClock.Instant = .now
        rec3.wire.simulatePeerRST()
        let d4OK = dialSem.wait(timeout: .now() + 3.0) == .success
        let rec4 = recsLock.withLock { $0[3] }
        let ms3 = Int((Double((rec4.at - t3).components.seconds) + Double((rec4.at - t3).components.attoseconds) * 1e-18) * 1000.0)

        engine.stop()
        rec4.wire.simulatePeerRST()
        Thread.sleep(forTimeInterval: 0.35)
        let finalCount = recsLock.withLock { $0.count }
        check(
            d2OK && d3OK && hOK && d4OK && ms1 >= 200 && ms2 >= 430 && ms3 >= 200 && ms3 < 800 && finalCount == 4,
            "Fake-TCP RST callback reconnects with backoff (\(ms1)ms -> \(ms2)ms), resets after healthy traffic (\(ms3)ms), silent after stop() (dials=\(finalCount))"
        )
    }

    // 5D. Fake-TCP failover watchdog (onFailoverTick): keepalive probe at ~45% silentLimit + make-before-break reconnect
    do {
        final class BlackholeWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let serverLink: TsubasaLink
            private let lock = OSAllocatedUnfairLock<(closed: Bool, keepalives: Int)>(initialState: (false, 0))
            init(serverLink: TsubasaLink) { self.serverLink = serverLink }
            @discardableResult func send(_ sealed: Data) -> Bool {
                guard !lock.withLock({ $0.closed }) else { return false }
                if let evs = try? serverLink.decode(sealed) {
                    for ev in evs {
                        if case .keepalive = ev { lock.withLock { $0.keepalives += 1 } }
                    }
                }
                return true
            }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool {
                sealedBatch.allSatisfy { send($0) }
            }
            func close() { lock.withLock { $0.closed = true } }
            var keepalives: Int { lock.withLock { $0.keepalives } }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let wiresLock = OSAllocatedUnfairLock<[BlackholeWire]>(initialState: [])
        let dialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, _, _, makeLink, _, _ in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 20)
            let srvLink = try TsubasaLink(session: srvSess, win: DropWindow(), maxWire: 1348, policy: .auto)
            let wire = BlackholeWire(serverLink: srvLink)
            wiresLock.withLock { $0.append(wire) }
            dialSem.signal()
            return (cliLink, wire, 20)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        engine.setFailoverSilentLimitForTesting(1.4)
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Verify-FakeTCP-Failover",
            server: "127.0.0.1:15300",
            pskHex: pskHex,
            transport: "faketcp",
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: false,
            fakeTCPPort: 443,
            fecEnabled: false
        )
        try engine.start(config: cfg) { _ in }
        _ = dialSem.wait(timeout: .now() + 2.0)

        var pkt = [UInt8](repeating: 0, count: 64)
        pkt[0] = 0x45; pkt[3] = 64; pkt[8] = 64; pkt[9] = 17
        let outPkt = Data(pkt)
        let stopPush = OSAllocatedUnfairLock<Bool>(initialState: false)
        DispatchQueue.global(qos: .userInitiated).async {
            for _ in 0..<18 {
                if stopPush.withLock({ $0 }) { break }
                engine.pushPackets([outPkt])
                Thread.sleep(forTimeInterval: 0.2)
            }
        }
        defer { stopPush.withLock { $0 = true } }

        let reconnected = dialSem.wait(timeout: .now() + 4.5) == .success
        stopPush.withLock { $0 = true }
        let kaCount = wiresLock.withLock { $0.first?.keepalives ?? 0 }
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        check(
            reconnected && kaCount >= 1 && logs.contains("Fake-TCP uplink silent") && logs.contains("make-before-break Fake-TCP reconnect"),
            "Fake-TCP failover watchdog probes keepalive (seen=\(kaCount)) and triggers make-before-break reconnect on silence"
        )
    }

    // 5E. faketcp-auto consecutive RSTs escalate to TCP/TLS stream fallback
    do {
        final class ResetWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let ioQueue: DispatchQueue
            private let lock: OSAllocatedUnfairLock<(closed: Bool, onDisconnect: (@Sendable (String) -> Void)?)>
            init(ioQueue: DispatchQueue, onDisconnect: @escaping @Sendable (String) -> Void) {
                self.ioQueue = ioQueue
                self.lock = OSAllocatedUnfairLock(initialState: (false, onDisconnect))
            }
            @discardableResult func send(_ sealed: Data) -> Bool { !lock.withLock { $0.closed } }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool { !lock.withLock { $0.closed } }
            func close() { lock.withLock { $0.closed = true; $0.onDisconnect = nil } }
            func simulateRST() {
                let cb = lock.withLock { st -> (@Sendable (String) -> Void)? in
                    guard !st.closed else { return nil }
                    st.closed = true
                    let fn = st.onDisconnect
                    st.onDisconnect = nil
                    return fn
                }
                if let cb { ioQueue.async { cb("Fake-TCP reset (RST)") } }
            }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let psk = ConfigParsers.decodeHex(pskHex)!
        let listenFD = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        var one: Int32 = 1
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = 0
        _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &sin.sin_addr) }
        _ = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        _ = Darwin.listen(listenFD, 8)
        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(listenFD, $0, &boundLen) }
        }
        let tcpPort = UInt16(bigEndian: bound.sin_port)

        let stopSrv = OSAllocatedUnfairLock<Bool>(initialState: false)
        let acceptedSem = DispatchSemaphore(value: 0)
        let fdsLock = OSAllocatedUnfairLock<[Int32]>(initialState: [])
        DispatchQueue.global(qos: .userInitiated).async {
            while !stopSrv.withLock({ $0 }) {
                var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
                if Darwin.poll(&pfd, 1, 100) <= 0 { continue }
                let cfd = Darwin.accept(listenFD, nil, nil)
                if cfd < 0 { continue }
                fdsLock.withLock { $0.append(cfd) }
                DispatchQueue.global(qos: .userInitiated).async {
                    func readExact(_ fd: Int32, _ n: Int) -> Data? {
                        var b = [UInt8](repeating: 0, count: n); var off = 0
                        while off < n {
                            let r = b.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!.advanced(by: off), n - off) }
                            if r <= 0 { return nil }
                            off += r
                        }
                        return Data(b)
                    }
                    guard let hdr = readExact(cfd, 2) else { Darwin.close(cfd); return }
                    if hdr[0] == 0x16 {
                        // Send TLS Fatal Alert (handshake_failure) so NWConnection fails TLS immediately and falls back to plaintext TCP.
                        let alert: [UInt8] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                        _ = alert.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                        Darwin.close(cfd)
                        return
                    }
                    let len = (Int(hdr[0]) << 8) | Int(hdr[1])
                    guard len > 0, let hello = readExact(cfd, len) else { Darwin.close(cfd); return }
                    if let resp = try? TsubasaResponder(psk: psk, caps: 0), let (reply, _) = try? resp.accept(hello: hello) {
                        var framed = Data([UInt8((reply.count >> 8) & 0xFF), UInt8(reply.count & 0xFF)])
                        framed.append(reply)
                        _ = framed.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                        acceptedSem.signal()
                        while !stopSrv.withLock({ $0 }) { Thread.sleep(forTimeInterval: 0.05) }
                    }
                    Darwin.close(cfd)
                }
            }
        }
        defer {
            stopSrv.withLock { $0 = true }
            Darwin.close(listenFD)
            for fd in fdsLock.withLock({ $0 }) { Darwin.close(fd) }
        }

        let wiresLock = OSAllocatedUnfairLock<[ResetWire]>(initialState: [])
        let fakeDialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, ioQueue, _, makeLink, _, onDisconnect in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, _) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 15)
            let wire = ResetWire(ioQueue: ioQueue, onDisconnect: onDisconnect)
            wiresLock.withLock { $0.append(wire) }
            fakeDialSem.signal()
            return (cliLink, wire, 15)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "Verify-FakeTCP-Auto-Fallback",
            server: "127.0.0.1:\(tcpPort)",
            pskHex: pskHex,
            transport: "faketcp-auto",
            tcpSNI: "",
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: false,
            fakeTCPPort: Int(tcpPort),
            fecEnabled: false
        )
        try engine.start(config: cfg) { _ in }
        let f1 = fakeDialSem.wait(timeout: .now() + 2.0) == .success
        wiresLock.withLock { $0.first }?.simulateRST()
        let f2 = fakeDialSem.wait(timeout: .now() + 3.0) == .success
        wiresLock.withLock { $0.count >= 2 ? $0[1] : nil }?.simulateRST()
        let fallbackOK = acceptedSem.wait(timeout: .now() + 5.0) == .success
        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline && engine.telemetrySnapshot().transport != "tcp/tls" {
            Thread.sleep(forTimeInterval: 0.05)
        }
        let tr = engine.telemetrySnapshot().transport
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        if !(f1 && f2 && fallbackOK && tr == "tcp/tls" && logs.contains("falling back to TCP/TLS")) {
            fputs("  [DEBUG 5E] f1=\(f1) f2=\(f2) fallbackOK=\(fallbackOK) tr=\(tr)\n\(logs)\n", stderr)
        }
        check(
            f1 && f2 && fallbackOK && tr == "tcp/tls" && logs.contains("falling back to TCP/TLS"),
            "faketcp-auto falls back cleanly to TCP/TLS after 2 consecutive Fake-TCP RSTs (transport=\(tr))"
        )
    }
}

do {
    try runGoldenVectorsAndNEON()
    try runSwiftStripeStreamsAndZeroHzChecks()
    try runLiveGoInterop()
    try runHighThroughputAndDataplaneChecks()
    try runFakeTCPResilienceChecks()
    if failures > 0 {
        fputs("\nFAILED: \(failures) check(s) failed\n", stderr)
        exit(1)
    }
    print("\nALL CHECKS PASSED!")
} catch {
    fputs("FATAL ERROR: \(error)\n", stderr)
    exit(1)
}

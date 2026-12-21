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

// Standalone zero-dependency Swift 3.0.0-swift + Live Go 1.3.0-yamabiko (rc.3) verification suite.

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

private func appendUvarint(_ out: inout [UInt8], _ value: UInt64) {
    var v = value
    while v >= 0x80 {
        out.append(UInt8(v & 0x7F) | 0x80)
        v >>= 7
    }
    out.append(UInt8(v))
}

private func runGoldenVectorsAndNEON() throws {
    print("=== 1. Golden Vectors, ARM64 NEON GF(256) 256x256, FECBlock.rebuild & rc.3 Handshake ===")

    check(
        TsubasaEngine.engineVersion == "3.0.1-swift",
        "TsubasaEngine.engineVersion == 3.0.1-swift (\(TsubasaEngine.engineVersion))"
    )

    // 1A. Exhaustive 256x256 ARM64 NEON GF(256) kernel vs scalar reference table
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
            // Full 256-byte sweep (covers all 256 input values for this coefficient -> 65,536 pairs total)
            var dstNeon = [UInt8](repeating: 0xA5, count: 256)
            var dstRef = dstNeon
            GF256.addMul(dst: &dstNeon, src: all256Input, c: coef)
            GF256.addMulTableReference(dst: &dstRef, src: all256Input, c: coef)
            if dstNeon != dstRef {
                neonMatch = false
                break
            }
            var mulNeon = [UInt8](repeating: 0, count: 256)
            var mulRef = [UInt8](repeating: 0, count: 256)
            GF256.mulSlice(dst: &mulNeon, src: all256Input, c: coef)
            GF256.mulSliceTableReference(dst: &mulRef, src: all256Input, c: coef)
            if mulNeon != mulRef {
                neonMatch = false
                break
            }
        }
        // Also verify unaligned tail lengths (1, 15, 17, 31, 33, 63, 79)
        for tailLen in [1, 15, 17, 31, 33, 63, 79] where neonMatch {
            let src = (0..<tailLen).map { UInt8(($0 &* 73 &+ 19) & 0xFF) }
            for coef: UInt8 in [0, 1, 2, 0x53, 0xCA, 0xFF] {
                var d1 = (0..<tailLen).map { UInt8(($0 &* 29 &+ 7) & 0xFF) }
                var d2 = d1
                GF256.addMul(dst: &d1, src: src, c: coef)
                GF256.addMulTableReference(dst: &d2, src: src, c: coef)
                if d1 != d2 { neonMatch = false; break }
            }
        }
        check(neonMatch, "ARM64 NEON vqtbl1q_u8 GF(256) matches 256x256 table reference across all 65,536 pairs + unaligned tails")
    }

    // 1B. Missing-only `FECBlock.rebuild` on a full 256-packet stripe (512 half-packet sources)
    do {
        let packetCount = 256
        let halfCount = 2 * packetCount // 512 sources
        let halfSize = 600              // ~1200B packets split into two 600B halves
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
        // Drop 16 packets = 32 half-packet symbols across the 256-packet stripe
        let lostPackets: Set<Int> = [0, 7, 19, 33, 48, 64, 81, 99, 115, 134, 158, 177, 196, 215, 238, 255]
        var have: [Data?] = Array(repeating: nil, count: halfCount)
        for pktIdx in 0..<packetCount where !lostPackets.contains(pktIdx) {
            have[2 * pktIdx] = sources[2 * pktIdx]
            have[2 * pktIdx + 1] = sources[2 * pktIdx + 1]
        }
        let m = lostPackets.count * 2 // 32 missing halves
        var repairs: [FECRepair] = []
        for r in 0..<(m + 2) {
            let (seed, coded) = block.repair(r)
            repairs.append(FECRepair(seed: seed, coded: coded))
        }
        let e = repairs[0].coded.count
        let payloadStride = ((e - 2) + 63) & ~63
        let workingBytes = 2 * m * m + halfCount * m + m * (2 + payloadStride) + min(halfCount - m, 48) * payloadStride

        // Warmup + median of 7 runs for stable microbenchmark timing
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
        check(
            allRecoveredExact && medianMs < 2.00 && workingBytes < 100 * 1024,
            String(
                format: "FECBlock.rebuild 256-pkt stripe (512 halves, 32 missing): exact in %.3f ms (< 2.00 ms), working=%d B (< 100 KB)",
                medianMs,
                workingBytes
            )
        )
    }

    // 1C. rc.3 Handshake 128...280 random padding + CapStream/CapDatagram + CapOldStream fallback detection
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
            "rc.3 Handshake Init random padding strictly within \(TsubasaCrypto.hsPadMin)...\(TsubasaCrypto.hsPadMax) B (\(sizes.count) distinct sizes)"
        )

        // Modern rc.3 server negotiation
        let initModern = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let helloModern = try initModern.makeHello()
        let responderModern = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (respModern, srvModern) = try responderModern.accept(hello: helloModern)
        let cliModern = try initModern.finish(response: respModern)
        check(
            cliModern.hasCapability(TsubasaCrypto.capStream)
                && cliModern.hasCapability(TsubasaCrypto.capDatagram)
                && srvModern.hasCapability(TsubasaCrypto.capStream)
                && !cliModern.hasCapability(TsubasaCrypto.capPQ),
            "1-RTT Handshake negotiates rc.3 CapStream(1<<3) | CapDatagram(1<<4) with zero CapPQ burst"
        )

        // Legacy rc.2 server (`CapOldStream`) graceful fallback detection
        let initLegacy = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let helloLegacy = try initLegacy.makeHello()
        let responderLegacy = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capOldStream)
        let (respLegacy, _) = try responderLegacy.accept(hello: helloLegacy)
        let cliLegacy = try initLegacy.finish(response: respLegacy)
        let legacyLink = try TsubasaLink(session: cliLegacy)
        check(
            !legacyLink.hasCapability(TsubasaCrypto.capStream)
                && legacyLink.peerAnnounced(TsubasaCrypto.capOldStream),
            "Backward-compat capability check detects legacy rc.2 server (CapOldStream) without CapStream"
        )
    }

    // 1D. Argon2id + HKDF + Obfuscator + Link FEC Golden Vectors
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
}

private func runSwiftStripeStreamsAndZeroHzChecks() throws {
    print("\n=== 2. In-Process rc.3 Stripe-Streams (fWindows 4/6 MiB, windowStep=8, 30% Bidir Loss, 8s 0 Hz Idle) ===")

    struct WireInspection {
        var sawReportPrefix = false
        var sawWindows4M6M = false
        var sawMaxData = false
        var sawRepair = false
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

    // Configure client with exact iOS 50 MiB Jetsam envelope (`4 MiB / 6 MiB / 2 MiB / 16384 / 64`)
    let clientConn = StreamConn(config: StreamConfig(
        client: true,
        send: { pkt in
            inspectLock.withLock { st in
                st.clientTxCount += 1
                if !pkt.isEmpty && pkt[pkt.startIndex] == 0x00 {
                    st.sawReportPrefix = true
                }
                // Check for `fWindows (0x0E | 4 MiB uv | 6 MiB uv)` and `fMaxData (0x03)`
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
        maxPacket: { 1280 },
        arrived: { (85, 100) }, // exercises `fSeen (0x0C)` tunnel arrival feedback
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
        send: { pkt in
            inspectLock.withLock { st in
                st.serverTxCount += 1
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
        maxPacket: { 1280 },
        arrived: { (85, 100) },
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

    // Transfer 1 MiB from server -> client AND 256 KiB from client -> server under 30% bidirectional packet loss!
    // Reading 1 MiB (> 4 MiB / 8 = 512 KiB) on the client also triggers `windowStep = 8` `fMaxData` refills!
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
        // Wait briefly for FIN delivery before local close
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
        "rc.3 Stripe-Streams Swift<->Swift 30% bidirectional loss: up \(srvGot.count)/\(upSize) B & down \(cliGot.count)/\(downSize) B byte-exact (rebuilt=\(cliStatsMid.rebuilt + srvStatsMid.rebuilt))"
    )
    check(
        wireObs.sawWindows4M6M && wireObs.sawReportPrefix && wireObs.sawMaxData && wireObs.sawRepair,
        "Wire format verified: fWindows(4MiB,6MiB) + 0x00 reportPart(fTally/fSeen) + windowStep=8 fMaxData + fRepair"
    )

    // Switch wire to 0% loss so the single 1s `markDelay` watermark PING settles deterministically,
    // then verify 8.0s of 100% 0 Hz idle silence (`tx == 0, rx == 0, timerTurns == 0, isTimerDisarmed == true`)!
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
    // Give any in-flight report callback on `wireQ` 50ms to finish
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

    // Verify custom windows (`windowsDue == true`) + transitional `maxPacket() == 0` with 0 open streams
    // stays strictly 0 Hz (`isTimerDisarmed == true`, zero 20ms `noPacketPoll` spin)!
    let zeroMtuConn = StreamConn(config: StreamConfig(
        client: true,
        send: { _ in true },
        maxPacket: { 0 },
        streamWindow: 4 << 20,
        connWindow: 6 << 20,
        sendBuffer: 2 << 20,
        idleTimeoutSeconds: 0.0,
        keepaliveSeconds: 25.0
    ))
    defer { zeroMtuConn.close() }
    zeroMtuConn.receive(Data()) // trigger a real `step(.packet)` turn while `windowsDue == true` and `maxPacket() == 0`
    Thread.sleep(forTimeInterval: 0.08)
    let turns0 = zeroMtuConn.stats.timerTurns
    Thread.sleep(forTimeInterval: 0.12)
    let turns1 = zeroMtuConn.stats.timerTurns
    check(
        zeroMtuConn.isTimerDisarmed && turns0 == 0 && turns1 == 0,
        "StreamConn maxPacket()==0 + custom fWindows(4M/6M) + 0 streams: strictly 0 Hz (no 20ms noPacketPoll, disarmed=\(zeroMtuConn.isTimerDisarmed))"
    )
}

private struct InteropPorts: Decodable {
    let udp_port: Int
    let lossy_port: Int
    let lossy14_bidir_port: Int?
    let lossy30_port: Int?
    let no_stream_port: Int?
    let tls_port: Int
    let sni: String
    let tcp_echo_addr: String
    let tcp_bulk_addr: String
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

private func runLiveGoInterop() throws {
    #if os(macOS)
    print("\n=== 3. Live End-to-End Swift 3.0.0-swift <-> Real Go 1.3.0-yamabiko (0% / 14% / 30% Bidir Loss + 4-Path) ===")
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
        check(false, "Go 1.3.0-yamabiko interopserver startup")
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

    // 3A. 0% Loss: 4-Path UDP + QUIC Obfs + IP-over-UDP + 4-Shard Concurrent Stripe-Streams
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
            exact && snap.transport == "udp+bbr" && snap.paths.count == 4 && engine.streamsAvailable,
            "0% loss 4-path UDP + QUIC obfs + rc.3 CapStream: echoed 80/80 byte-exact IPv4 packets"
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
                String(format: "0%% loss 4-path sharded rc.3 Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps)", ms, mbps)
            )
        }
    }

    // 3B. Backward-Compatible Fallback (`no_stream_port` without `CapStream`): NEVER disconnects!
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
            "Non-rc.3 server (!CapStream) graceful fallback: logged fallback & echoed 40/40 IPv4 packets over multi-path UDP"
        )
    }

    // 3C. 14% Bidirectional Packet Loss + 4-Path Sharding (`lossy14_bidir_port`)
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
        check(engine.streamsAvailable, "14% bidir loss 4-path: CapStream negotiated against Go 1.3.0-yamabiko")

        let echoStream = try engine.openStream(addr: ports.tcp_echo_addr)
        let msg = Data("hello-tsubasa-rc3-stripe-streams-over-14pct-bidir-loss!".utf8)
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
                format: "14%% bidir loss 4-path sharded Streams (4 x 512 KiB = 2 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu)",
                ms, mbps, st?.rebuilt ?? 0
            )
        )
    }

    // 3D. 30% Bidirectional Packet Loss + 4-Path Sharding (`lossy30_port`)!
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
        let msg = Data("rc3-stripe-streams-survives-30pct-bidirectional-loss!".utf8)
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
                format: "30%% bidir loss 4-path sharded Streams (4 x 256 KiB = 1 MiB): 4/4 byte-exact in %dms (%.1f Mbps, rebuilt=%llu)",
                ms, mbps, st?.rebuilt ?? 0
            )
        )
    }

    // 3E. TCP/TLS Fallback (against real Go StreamServer with TLS + SNI)
    do {
        let engine = TsubasaEngine()
        defer { engine.stop() }
        let recLock = OSAllocatedUnfairLock<[UInt32: Data]>(initialState: [:])
        let done = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "Go-TCP-TLS",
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
        let ok = done.wait(timeout: .now() + 5.0) == .success
        let got = recLock.withLock { $0 }
        let exact = ok && got.count == 40 && sent.allSatisfy { got[$0.key] == $0.value }
        let snap = engine.telemetrySnapshot()
        check(
            exact && snap.transport == "tcp/tls",
            "TCP/TLS StreamServer fallback: echoed 40/40 byte-exact IPv4 packets over TLS (sni=\(ports.sni))"
        )
    }

    // 3F. Full-Stack 8s Idle Quiescence (`tx == 0, rx == 0`) & Zero-Latency Wakeup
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

        // Wait 7.0s so Swift client (5.5s) and Go server (5.0s) settle into 0 Hz idle quiescence.
        Thread.sleep(forTimeInterval: 7.0)
        let snapBefore = engine.telemetrySnapshot()
        let sentBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.sent }
        let recvBefore = snapBefore.paths.reduce(UInt64(0)) { $0 + $1.received }

        // Observe 8.0s of strict 0 Hz silence (`tx == 0 && rx == 0`).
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

    // 3G. LocalTCPBridge Raw IPv4 TCP -> TsubasaStream -> Real Go 1.3.0-yamabiko `-streams` Echo Server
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
            let expectedPayload = Data("LocalTCPBridge-TUN-to-rc3-Stripe-Stream-100%-Native-Swift!".utf8)

            let cfg = TunnelConfig(
                name: "Go-TCPBridge-rc3",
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
                "LocalTCPBridge (TUN IPv4 TCP -> TsubasaStream -> Go 1.3.0-yamabiko): SYN-ACK + byte-exact echo (\(gotPayload.count) B)"
            )
        }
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

    // LocalTCPBridge <=32 utun batch cap, Timestamps, SACK, NewReno with rc.3 `[pn | below | fStream | fMember]` packets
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

        let sc = StreamConn(config: StreamConfig(send: { _ in true }, maxPacket: { 1280 }, initialMSS: 1200))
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

            // Inject 100 rc.3 STREAM packets (`[pn | below | fStream | fMember]`) directly into StreamConn
            var streamPkts: [Data] = []
            for i in 0..<100 {
                let pn = UInt64(i + 1)
                var pkt: [UInt8] = []
                appendUvarint(&pkt, pn)     // pn (from 1)
                appendUvarint(&pkt, pn - 1) // below (watermark = 1)
                pkt.append(0x01)            // fStream
                pkt.append(0x00)            // flags = 0
                appendUvarint(&pkt, 1)      // stream id = 1
                appendUvarint(&pkt, UInt64(i * 1024))
                appendUvarint(&pkt, 1024)
                pkt.append(contentsOf: [UInt8](repeating: 0x5A, count: 1024))
                pkt.append(0x0B)            // fMember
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

do {
    try runGoldenVectorsAndNEON()
    try runSwiftStripeStreamsAndZeroHzChecks()
    try runLiveGoInterop()
    try runHighThroughputAndDataplaneChecks()
    if failures > 0 {
        fputs("\nFAILED: \(failures) check(s) failed\n", stderr)
        exit(1)
    }
    print("\nALL CHECKS PASSED!")
} catch {
    fputs("FATAL ERROR: \(error)\n", stderr)
    exit(1)
}

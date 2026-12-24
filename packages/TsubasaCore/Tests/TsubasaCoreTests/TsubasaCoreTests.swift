import Foundation
import os
import XCTest
@testable import TsubasaCore

final class TsubasaCoreTests: XCTestCase {
    func testArgon2idGoldenVectorsMatchGoDerivePSK() {
        let cases: [(String, String)] = [
            ("", "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"),
            ("yamabiko-test-secret", "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"),
            ("你好世界-tsubasa-2026!", "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878"),
        ]
        for (pw, expectedHex) in cases {
            XCTAssertEqual(Argon2id.derivePSKHex(password: pw), expectedHex)
        }
    }

    func testHKDFAndObfuscatorMatchGo() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let bind = Data("0123456789abcdef0123456789abcdef".utf8)
        let key = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
        let hex = key.withUnsafeBytes { raw in raw.map { String(format: "%02x", $0) }.joined() }
        XCTAssertEqual(hex, "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139")

        let expectedInner = try XCTUnwrap(ConfigParsers.decodeHex("12345678aabbccdd0102030405060708090a"))
        let goWrapped = try XCTUnwrap(ConfigParsers.decodeHex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47"))
        let obf = Obfuscator(psk: psk, mode: .quic)
        XCTAssertEqual(try obf.unwrap(goWrapped), expectedInner)
        for i in 0..<32 {
            let payload = Data((0..<(17 + i * 19)).map { UInt8(($0 &* 31 &+ i) & 0xFF) })
            let w = obf.wrap(payload)
            XCTAssertEqual(try obf.unwrap(w), payload)
        }
        XCTAssertEqual(try obf.unwrap(goWrapped), expectedInner)
    }

    func testWireV2HandshakeVersionNegotiationAndV1Rejection() throws {
        XCTAssertEqual(TsubasaEngine.engineVersion, "3.1.0-swift")
        XCTAssertEqual(TsubasaCrypto.protocolVersion, 2)
        XCTAssertEqual(TsubasaCrypto.minProtocolVersion, 2)
        XCTAssertEqual(TsubasaCrypto.capHops, 1 << 6)

        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        for _ in 0..<16 {
            let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
            let hello = try initr.makeHello()
            XCTAssertGreaterThanOrEqual(hello.count, TsubasaCrypto.hsPadMin)
            XCTAssertLessThanOrEqual(hello.count, TsubasaCrypto.hsPadMax)
        }

        let initV2 = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let hello = try initV2.makeHello()
        let respV2 = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (reply, srvSess) = try respV2.accept(hello: hello)
        let cliSess = try initV2.finish(response: reply)
        XCTAssertEqual(cliSess.version, 2)
        XCTAssertEqual(srvSess.version, 2)
        XCTAssertTrue(cliSess.hasCapability(TsubasaCrypto.capStream))

        // v2 initiator vs v1-only responder must throw unsupportedVersion(peerMin: 1, peerMax: 1)
        let initMismatch = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream)
        let helloMismatch = try initMismatch.makeHello()
        let respV1 = try TsubasaResponder(psk: psk, caps: 0, minVersion: 1, maxVersion: 1)
        let (rejectReply, rejectSess) = try respV1.acceptAllowingReject(hello: helloMismatch)
        XCTAssertNil(rejectSess)
        XCTAssertThrowsError(try initMismatch.finish(response: rejectReply)) { err in
            if case TsubasaCryptoError.unsupportedVersion(let lo, let hi) = err {
                XCTAssertEqual(lo, 1)
                XCTAssertEqual(hi, 1)
            } else {
                XCTFail("Expected unsupportedVersion(1, 1), got \(err)")
            }
        }
    }

    func testWireV2FrameFlagsTrailingFieldsAndLinkFieldsStateMachine() throws {
        let body = FrameCodec.buildKeepalive(padTo: 1)
        var tlv: [UInt8] = []
        FrameCodec.appendField(&tlv, tag: FrameCodec.fieldSeen, value: [0x10, 0x00, 0x01])
        let joined = FrameCodec.joinFields(body: body, fields: tlv)
        XCTAssertEqual(joined[joined.startIndex] & FrameCodec.flagFields, FrameCodec.flagFields)

        let (splitBody, splitFields, want) = try FrameCodec.splitFields(joined)
        XCTAssertFalse(want)
        XCTAssertEqual(splitBody[splitBody.startIndex] & FrameCodec.typeBits, FrameType.keepalive.rawValue)
        XCTAssertEqual(splitFields, Data(tlv))

        // Full two-sided LinkFields roundtrip: FieldEvery, FieldShape, FieldReport, FieldSeen, 41B reserve
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (reply, srvSess) = try resp.accept(hello: hello)
        let cliSess = try initr.finish(response: reply)

        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        cliLink.wantReports(0.250)
        srvLink.wantReports(0.250)

        let maxBefore = srvLink.maxStreamPayload()
        let (kaWire, _) = cliLink.keepaliveOn(path: 0)
        let srvEvs = try srvLink.decode(kaWire)
        XCTAssertTrue(srvEvs.contains { if case .answer(path: 0) = $0 { return true }; return false })
        XCTAssertEqual(maxBefore - srvLink.maxStreamPayload(), 2 + FrameCodec.ackLen + 2)

        let srvReply = try XCTUnwrap(srvLink.tellOn(path: 0))
        let cliEvs = try cliLink.decode(srvReply)
        XCTAssertTrue(cliEvs.contains { if case .ack(path: 0, number: _) = $0 { return true }; return false })
        // Send FieldSeen back so both sides settle with isDue == false
        if let seenBack = cliLink.tellOn(path: 0) {
            _ = try srvLink.decode(seenBack)
        }
        XCTAssertFalse(cliLink.isDue)
        XCTAssertFalse(srvLink.isDue)

        // ProbeReq & Probe still decode cleanly under Wire v2
        let req = try FrameCodec.buildProbeReq(gen: 0, specs: [ProbeSpec(size: 64, count: 2)])
        let parsedReq = try FrameCodec.parse(req)
        XCTAssertEqual(parsedReq.type, .probeReq)
        XCTAssertEqual(parsedReq.specs.first?.size, 64)
    }

    func testFECAndFramesMatchGo() throws {
        let enc = FECEncoder()
        let s0 = Data("packet-zero-hello".utf8)
        let s1 = Data("packet-one-world-longer-payload!".utf8)
        let s2 = Data("pkt2".utf8)
        _ = enc.addSource(s0)
        _ = enc.addSource(s1)
        _ = enc.addSource(s2)
        let (metas, coded) = enc.seal(repairs: 2)
        XCTAssertEqual(metas[0], RepairMeta(gen: 0, k: 3, e: 34, seed: 0, mixed: false))
        XCTAssertEqual(metas[1], RepairMeta(gen: 0, k: 3, e: 34, seed: 885_181_228, mixed: false))
        XCTAssertEqual(coded[0].map { String(format: "%02x", $0) }.joined(), "004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89")
        XCTAssertEqual(coded[1].map { String(format: "%02x", $0) }.joined(), "00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037")

        let dec = FECDecoder()
        _ = dec.addSource(gen: 0, idx: 1, payload: s1)
        _ = dec.addRepair(metas[0], coded: coded[0])
        let rec = dec.addRepair(metas[1], coded: coded[1])
        XCTAssertEqual(rec.count, 2)

        let encMixed = FECEncoder()
        encMixed.mixed = true
        _ = encMixed.addSource(s0)
        _ = encMixed.addSource(s1)
        _ = encMixed.addSource(s2)
        let (mMixed, cMixed) = encMixed.seal(repairs: 2)
        XCTAssertEqual(cMixed[0].map { String(format: "%02x", $0) }.joined(), "00614e40f2988e821c76e2c6d7dc179bdbfdd780ca07ec6b7e60f9781280ca78a655")
        XCTAssertEqual(cMixed[1].map { String(format: "%02x", $0) }.joined(), "0009c329485f6f8e80c57a35b05bfbf216c7b09256e187f469e31a127c92561243d4")
        let decMixed = FECDecoder()
        _ = decMixed.addSource(gen: 0, idx: 2, payload: s2)
        _ = decMixed.addRepair(mMixed[0], coded: cMixed[0])
        let recMixed = decMixed.addRepair(mMixed[1], coded: cMixed[1])
        XCTAssertEqual(recMixed.count, 2)
    }

    func testReorderBufferFixedRingAndNextDeadlineDisarm() {
        let rb = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
        XCTAssertEqual(rb.capacity, 256)
        XCTAssertNil(rb.nextDeadline)
        let t0: ContinuousClock.Instant = .now

        let r0 = rb.push(seq: 0, payload: Data([10]), now: t0)
        XCTAssertEqual(r0.count, 1)
        XCTAssertNil(rb.nextDeadline)

        let r2 = rb.push(seq: 2, payload: Data([12]), now: t0 + .milliseconds(5))
        XCTAssertTrue(r2.isEmpty)
        XCTAssertEqual(rb.pendingCount, 1)
        XCTAssertNotNil(rb.nextDeadline)

        let r1 = rb.push(seq: 1, payload: Data([11]), now: t0 + .milliseconds(10))
        XCTAssertEqual(r1, [Data([11]), Data([12])])
        XCTAssertEqual(rb.pendingCount, 0)
        XCTAssertNil(rb.nextDeadline)
    }

    func testRefuser6TCPv6RSTICMPv6AndRateLimit() {
        func makeV6(next: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40 + payload.count)
            pkt[0] = 0x60
            pkt[4] = UInt8((payload.count >> 8) & 0xFF)
            pkt[5] = UInt8(payload.count & 0xFF)
            pkt[6] = next
            pkt[7] = 64
            for i in 0..<16 {
                pkt[8 + i] = src[i]
                pkt[24 + i] = dst[i]
            }
            for i in 0..<payload.count { pkt[40 + i] = payload[i] }
            return Data(pkt)
        }
        let src: [UInt8] = [0xFD, 0x00, 0x00, 0x10, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dst: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
        let refuser = Refuser6()
        let now: ContinuousClock.Instant = .now

        var syn = [UInt8](repeating: 0, count: 20)
        syn[0] = 0xC0; syn[1] = 0x01; syn[2] = 0x01; syn[3] = 0xBB
        syn[7] = 10; syn[12] = 0x50; syn[13] = 0x02
        let rst = refuser.refuse(makeV6(next: 6, src: src, dst: dst, payload: syn), now: now)
        XCTAssertNotNil(rst)
        XCTAssertEqual(rst?[53], 0x14) // RST | ACK
        XCTAssertEqual(rst?[51], 11)   // ack = seq + 1

        var rstIn = syn; rstIn[13] = 0x04
        XCTAssertNil(refuser.refuse(makeV6(next: 6, src: src, dst: dst, payload: rstIn), now: now))

        let udp = makeV6(next: 17, src: src, dst: dst, payload: [UInt8](repeating: 0x22, count: 16))
        let udpReply = refuser.refuse(udp, now: now)
        XCTAssertEqual(udpReply?[6], 58)
        XCTAssertEqual(udpReply?[40], 1)
        XCTAssertEqual(udpReply?[41], 4)

        let echo6 = makeV6(next: 58, src: src, dst: dst, payload: [128, 0, 0, 0, 0, 1, 0, 1])
        let echoReply = refuser.refuse(echo6, now: now)
        XCTAssertEqual(echoReply?[40], 1)
        XCTAssertEqual(echoReply?[41], 0)

        var icmpCount = 0
        for _ in 0..<80 {
            if refuser.refuse(udp, now: now) != nil { icmpCount += 1 }
        }
        XCTAssertEqual(icmpCount, 62) // 64 initial bucket minus 2 already sent
        XCTAssertNotNil(refuser.refuse(makeV6(next: 6, src: src, dst: dst, payload: syn), now: now))
    }

    func testSizeWindowCalibratorDiscoversDropWindow() {
        var settings = SizeWindowCalibrator.Settings(maxWire: 1360)
        settings.initialDelay = 0.0
        settings.roundTimeout = 0.02
        settings.interval = 60.0

        final class ResultBox: @unchecked Sendable {
            let lock = OSAllocatedUnfairLock<(win: DropWindow, maxWire: Int, cal: SizeWindowCalibrator?)>(
                initialState: (DropWindow(), 0, nil)
            )
        }
        let box = ResultBox()
        let done = DispatchSemaphore(value: 0)

        let cal = SizeWindowCalibrator(
            settings: settings,
            sendReq: { gen, specs in
                DispatchQueue.global(qos: .userInitiated).async {
                    let c = box.lock.withLock { $0.cal }
                    for sp in specs {
                        let sz = Int(sp.size)
                        if sz >= 300 && sz <= 550 { continue }
                        for _ in 0..<Int(sp.count) {
                            c?.onProbe(gen: gen, size: sz)
                        }
                    }
                }
                return true
            },
            onResult: { win, maxWire in
                box.lock.withLock {
                    $0.win = win
                    $0.maxWire = maxWire
                }
                done.signal()
            },
            log: { _ in }
        )
        box.lock.withLock { $0.cal = cal }
        cal.start()
        XCTAssertEqual(done.wait(timeout: .now() + 5.0), .success)
        cal.stop()
        box.lock.withLock { $0.cal = nil }

        let (discoveredWin, discoveredMax) = box.lock.withLock { ($0.win, $0.maxWire) }
        XCTAssertEqual(discoveredWin, DropWindow(lo: 300, hi: 550))
        XCTAssertEqual(discoveredMax, 1360)
    }

    func testStreamOutlivesDeallocatedConnWithoutCrashing() throws {
        var stream: TsubasaStream?
        do {
            let conn = StreamConn(config: StreamConfig(
                send: { _, _ in true },
                maxPacket: { 1200 },
                initialMSS: 1200
            ))
            stream = try conn.open(addr: "example.com:443")
            conn.close()
        }
        let s = try XCTUnwrap(stream)
        s.closeWrite()
        s.reset(code: 4)
        s.close()
        XCTAssertEqual(s.writeNonBlocking(Data([1, 2, 3])), -1)
        XCTAssertThrowsError(try s.write(Data([1, 2, 3])))
    }

    func testCCChanceBinomialAndFisherExact() {
        XCTAssertTrue(CCChance.tooMany(n: 40, k: 20, q: 0.05))
        XCTAssertFalse(CCChance.tooMany(n: 40, k: 2, q: 0.05))
        XCTAssertTrue(CCChance.tooFew(n: 60, k: 0, q: 0.25))
        XCTAssertLessThan(CCChance.moreThan(n1: 50, k1: 25, n2: 50, k2: 1), CCChance.lossAlarm)
        XCTAssertGreaterThan(CCChance.moreThan(n1: 50, k1: 3, n2: 50, k2: 2), CCChance.lossAlarm)
    }

    func testCCRateProbeRTTAndStartupQueueExit() {
        let rate = CCRate(mss: 1200)
        var now: ContinuousClock.Instant = .now
        var delivered: UInt64 = 0
        let rtt100: Int64 = 100_000_000

        rate.fateOf(phase: CCRate.phaseUncounted, delivered: 1200, lost: 0)
        delivered += 1200
        now = now + .milliseconds(100)
        rate.onAck(
            now: now,
            delivered: delivered,
            rs: CCRateSample(rate: 12_000, priorDelivered: 0, appLimited: false, rttNs: rtt100, outNs: rtt100, queueNs: 0),
            inflight: 0
        )
        XCTAssertFalse(rate.filled)
        XCTAssertEqual(rate.mode, .startup)

        // 3 consecutive inflated queue rounds (> 25% of minRTT + 2ms) exit Startup
        for _ in 0..<3 {
            let prior = delivered
            rate.fateOf(phase: CCRate.phaseUncounted, delivered: Double(8 * 1200), lost: 0)
            delivered += UInt64(8 * 1200)
            now = now + .milliseconds(160)
            rate.onAck(
                now: now,
                delivered: delivered,
                rs: CCRateSample(rate: 1_000_000, priorDelivered: prior, appLimited: false, rttNs: 160_000_000, outNs: 160_000_000, queueNs: 60_000_000),
                inflight: 16 * 1200
            )
        }
        XCTAssertTrue(rate.filled, "3 consecutive inflated queue rounds must exit Startup")
    }

    func testStreamTallyWireV2ThreeUvarintsAndExactBinomialLossShare() {
        let tally = StreamTally(
            largest: 300,
            settled: 295,
            next: 240,
            stripes: [
                StreamHeldStripe(first: 200, whole: false, packets: 58, repairs: 6),
                StreamHeldStripe(first: 264, whole: true, packets: 0, repairs: 0),
            ],
            more: false
        )
        var repBuf: [UInt8] = []
        StreamTallyCodec.appendTally(&repBuf, tally)

        var pkt: [UInt8] = []
        StreamWireCodec.appendReportPart(&pkt, reports: repBuf)
        StreamWireCodec.appendUvarint(&pkt, 42)
        StreamWireCodec.appendUvarint(&pkt, 10)
        StreamWireCodec.appendWindows(&pkt, stream: 4 << 20, conn: 6 << 20)
        StreamWireCodec.appendMember(&pkt, index: 0, off: 0)

        let parsed = StreamWireCodec.parsePacket(Data(pkt))
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.pn, 42)
        XCTAssertEqual(parsed?.below, 10)
        XCTAssertEqual(parsed?.frames.count, 3)
        XCTAssertEqual(parsed?.frames[0].tally, tally)
        XCTAssertEqual(parsed?.frames[1].type, .windows)
        XCTAssertEqual(parsed?.frames[1].id, 4 << 20)
        XCTAssertEqual(parsed?.frames[1].max, 6 << 20)

        if let own = StreamWireCodec.ownPart(Data(pkt)), let ownParsed = StreamWireCodec.parsePacket(own) {
            XCTAssertEqual(ownParsed.pn, 42)
            XCTAssertEqual(ownParsed.frames.count, 2)
        } else {
            XCTFail("ownPart must strip 0x00 report prefix cleanly")
        }

        // Exact binomial StreamLossShare step-change reset when loss drops from 75% to 0%
        var ls = StreamLossShare()
        ls.fates(n: 256, lost: 192)
        XCTAssertGreaterThan(ls.share, 0.70)
        ls.fates(n: 128, lost: 0)
        XCTAssertLessThan(ls.share, 0.05)
    }

    func testPathEstimatorLazyRingFillerExclusionAndPlatformCap() {
        let est = PathEstimator()
        XCTAssertEqual(est.currentRingCapacity, 0)

        let t0: ContinuousClock.Instant = .now
        let ackBefore = PathAck(ctr: 1, number: 1, packets: 1, bytes: 64, recvAtMicros: 1000, holdMicros: 0)
        let r0 = est.onAck(ackBefore, now: t0)
        XCTAssertEqual(r0.rttSeconds, 0)
        XCTAssertEqual(est.currentRingCapacity, 0)

        est.onSend(ctr: 1, bytes: 1200, now: t0, filler: false)
        est.onSend(ctr: 2, bytes: 60, now: t0, filler: true)
        XCTAssertGreaterThan(est.currentRingCapacity, 0)
        XCTAssertEqual(est.view().inFlight, 1200, "filler packets must be excluded from inFlight")
        #if os(iOS)
        XCTAssertLessThanOrEqual(est.currentRingCapacity, 16384)
        #else
        XCTAssertLessThanOrEqual(est.currentRingCapacity, 65536)
        #endif

        let t1 = t0 + .milliseconds(45)
        let ackAfter = PathAck(ctr: 1, number: 1, packets: 1, bytes: 1200, recvAtMicros: 46_000, holdMicros: 5_000)
        let r1 = est.onAck(ackAfter, now: t1)
        XCTAssertEqual(r1.rttSeconds, 0.040, accuracy: 0.002)
        XCTAssertEqual(est.minRTTSeconds(), 0.040, accuracy: 0.002)
    }

    func testPathSetZeroHzIdleSuppression() {
        let ps = PathSet()
        let ests = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        let inbound = Array(repeating: (loss: 0.0, n: 0.0), count: TsubasaCrypto.maxPaths)
        let t0: ContinuousClock.Instant = .now
        ps.openPaths(4)
        // After 3s while never busy and never asked, strictly 0 Hz (no 5s standby probeIdle!)
        let (askAfter, probeAfter) = ps.dueProbes(
            timed: true,
            retell1Ns: 100_000_000,
            estimators: ests,
            inboundLosses: inbound,
            now: t0 + .seconds(10)
        )
        XCTAssertTrue(askAfter.isEmpty)
        XCTAssertTrue(probeAfter.isEmpty, "Idle PathSet must emit 0 probes after bootstrap window (0 Hz redline)")
    }

    func testTCPTLSStreamExtractFramesCompactsWithoutMemoryGrowth() {
        let payloadLen = 1317
        var framed = Data(capacity: 2 + payloadLen)
        framed.append(UInt8((payloadLen >> 8) & 0xFF))
        framed.append(UInt8(payloadLen & 0xFF))
        framed.append(Data(repeating: 0x5A, count: payloadLen))

        var streamChunk = Data()
        for _ in 0..<50 { streamChunk.append(framed) }
        let chunkBytes = [UInt8](streamChunk)

        var recvBuf: [UInt8] = []
        var offset = 0
        var extracted = 0
        var pos = 0
        let totalTarget = 32 * 1024 * 1024
        var fed = 0
        while fed < totalTarget {
            let take = 16384
            var slice = Data(capacity: take)
            var rem = take
            while rem > 0 {
                let avail = chunkBytes.count - pos
                let n = min(rem, avail)
                slice.append(contentsOf: chunkBytes[pos..<(pos + n)])
                pos = (pos + n) % chunkBytes.count
                rem -= n
            }
            let msgs = TCPTLSStream.extractFrames(from: &recvBuf, offset: &offset, appending: slice)
            for m in msgs {
                XCTAssertEqual(m.count, payloadLen)
            }
            extracted += msgs.count
            fed += take
            XCTAssertLessThan(recvBuf.count, 131_072)
        }
        XCTAssertGreaterThan(extracted, 24_000)
    }

    func testNEONGF256AllLengths0To2048AndFECBlockRebuild() {
        #if arch(arm64)
        XCTAssertTrue(GF256.kernelName.contains("neon"))
        #endif
        let allInputs = (0..<256).map { UInt8($0) }
        for c in 0...255 {
            let coef = UInt8(c)
            var neonDst = [UInt8](repeating: 0x3C, count: 256)
            var refDst = neonDst
            GF256.addMul(dst: &neonDst, src: allInputs, c: coef)
            GF256.addMulTableReference(dst: &refDst, src: allInputs, c: coef)
            XCTAssertEqual(neonDst, refDst)
        }
        let srcAll = (0..<2048).map { UInt8(($0 &* 73 &+ 19) & 0xFF) }
        for len in 0...2048 {
            let src = Array(srcAll[0..<len])
            let coef = UInt8((len * 37 + 1) & 0xFF)
            var d1 = [UInt8](repeating: 0x5A, count: len)
            var d2 = d1
            GF256.addMul(dst: &d1, src: src, c: coef)
            GF256.addMulTableReference(dst: &d2, src: src, c: coef)
            XCTAssertEqual(d1, d2)
        }

        let sources = (0..<512).map { idx in
            Data((0..<580).map { j in UInt8((idx &* 41 &+ j &* 7) & 0xFF) })
        }
        let block = FECBlock(sources: sources)
        let missingIndices: Set<Int> = [0, 1, 34, 35, 128, 129, 256, 257, 400, 401, 510, 511]
        let have: [Data?] = sources.enumerated().map { missingIndices.contains($0.offset) ? nil : $0.element }
        var reps: [FECRepair] = []
        for r in 0..<(missingIndices.count + 2) {
            let (seed, coded) = block.repair(r)
            reps.append(FECRepair(seed: seed, coded: coded))
        }
        let rebuilt = FECBlock.rebuild(have: have, repairs: reps, e: reps[0].coded.count)
        XCTAssertNotNil(rebuilt)
        for idx in missingIndices {
            XCTAssertEqual(rebuilt?[idx], sources[idx])
        }
    }

    func testStreamOOOCapAndWireV2StripeCountReap() throws {
        let sentWire = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                sentWire.withLock { $0.append(pkt) }
                return true
            },
            maxPacket: { 1280 },
            initialRTTSeconds: 0.01,
            initialMSS: 1200,
            tailRepair: false,
            idleTimeoutSeconds: 0.0,
            keepaliveSeconds: 25.0
        ))
        defer { conn.close() }

        let s = try conn.open(addr: "reap.test:443")
        try s.write(Data(repeating: 0xAB, count: 1600))
        s.closeWrite()
        Thread.sleep(forTimeInterval: 0.03)

        let outPkts = sentWire.withLock { $0 }
        XCTAssertGreaterThanOrEqual(outPkts.count, 2)
        var stripeFirst: UInt64 = 0
        var memberCount = 0
        var maxPN: UInt64 = 0
        for pkt in outPkts {
            guard let parsed = StreamWireCodec.parsePacket(pkt) else { continue }
            if parsed.pn > maxPN { maxPN = parsed.pn }
            for f in parsed.frames where f.type == .member {
                let first = parsed.pn - f.off
                if stripeFirst == 0 { stripeFirst = first }
                if first == stripeFirst { memberCount += 1 }
            }
        }
        XCTAssertGreaterThan(stripeFirst, 0)
        XCTAssertGreaterThanOrEqual(memberCount, 2)

        var finPkt: [UInt8] = []
        StreamWireCodec.appendUvarint(&finPkt, 1)
        StreamWireCodec.appendUvarint(&finPkt, 0)
        StreamWireCodec.appendStream(&finPkt, id: s.id, off: 0, data: Data(), fin: true)
        conn.receive(Data(finPkt))
        let eofChunk = try s.read(maxBytes: 64, timeoutSeconds: 1.0)
        XCTAssertTrue(eofChunk.isEmpty)
        s.close()

        var partialRep: [UInt8] = []
        StreamTallyCodec.appendTally(&partialRep, StreamTally(
            largest: maxPN,
            settled: maxPN + 1,
            next: stripeFirst,
            stripes: [StreamHeldStripe(first: stripeFirst, whole: false, packets: memberCount - 1, repairs: 0)],
            more: false
        ))
        conn.receive(Data(StreamWireCodec.reportPart(partialRep)))
        Thread.sleep(forTimeInterval: 0.03)
        XCTAssertEqual(conn.stats.streams, 1)

        var fullCountRep: [UInt8] = []
        StreamTallyCodec.appendTally(&fullCountRep, StreamTally(
            largest: maxPN,
            settled: maxPN + 1,
            next: stripeFirst,
            stripes: [StreamHeldStripe(first: stripeFirst, whole: false, packets: memberCount, repairs: 0)],
            more: false
        ))
        conn.receive(Data(StreamWireCodec.reportPart(fullCountRep)))
        Thread.sleep(forTimeInterval: 0.04)
        XCTAssertEqual(conn.stats.streams, 0)

        // parsePacketInto reuses capacity cleanly
        var scratch: [StreamWireFrame] = []
        scratch.reserveCapacity(8)
        let capBefore = scratch.capacity
        for pkt in outPkts {
            let expected = StreamWireCodec.parsePacket(pkt)
            let got = StreamWireCodec.parsePacketInto(pkt, into: &scratch)
            XCTAssertEqual(got?.pn, expected?.pn)
            XCTAssertEqual(scratch.count, expected?.frames.count)
            XCTAssertGreaterThanOrEqual(scratch.capacity, capBefore)
        }
    }

    func testLocalTCPBridgeBatchCapTimestampsSACKAndNewReno() throws {
        func buildTestTCP(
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

        struct CapturedPkt: Sendable {
            let seq: UInt32
            let ack: UInt32
            let flags: UInt8
            let totalLen: Int
            let payloadLen: Int
            let sackPerm: Bool
            let tsVal: UInt32?
            let tsEcr: UInt32?
        }

        let inspect: @Sendable (Data) -> CapturedPkt = { pkt in
            let ihl = Int(pkt[0] & 0x0F) * 4
            let total = Int((UInt16(pkt[2]) << 8) | UInt16(pkt[3]))
            let tcpHdr = Int((pkt[ihl + 12] >> 4) & 0x0F) * 4
            let seq = (UInt32(pkt[ihl + 4]) << 24) | (UInt32(pkt[ihl + 5]) << 16) | (UInt32(pkt[ihl + 6]) << 8) | UInt32(pkt[ihl + 7])
            let ack = (UInt32(pkt[ihl + 8]) << 24) | (UInt32(pkt[ihl + 9]) << 16) | (UInt32(pkt[ihl + 10]) << 8) | UInt32(pkt[ihl + 11])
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
            return CapturedPkt(seq: seq, ack: ack, flags: flags, totalLen: total, payloadLen: total - ihl - tcpHdr, sackPerm: sackPerm, tsVal: tsVal, tsEcr: tsEcr)
        }

        let conn = StreamConn(config: StreamConfig(send: { _, _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
        defer { conn.close() }
        let createdStreams = OSAllocatedUnfairLock<[TsubasaStream]>(initialState: [])
        let delivered = OSAllocatedUnfairLock<([CapturedPkt], Int)>(initialState: ([], 0))
        let rxSem = DispatchSemaphore(value: 0)

        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in
                let s = try conn.open(addr: addr)
                createdStreams.withLock { $0.append(s) }
                return s
            },
            deliverToTUN: { batch in
                let parsed = batch.map(inspect)
                delivered.withLock { st in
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
        let syn = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1000, ack: 0, flags: 0x02, window: 65535, options: synOpts)
        XCTAssertTrue(bridge.interceptOutbound([syn], allowNewStreams: true).isEmpty)
        XCTAssertEqual(rxSem.wait(timeout: .now() + 2.0), .success)

        let synAck = try XCTUnwrap(delivered.withLock { $0.0.first })
        XCTAssertEqual(synAck.flags & 0x12, 0x12)
        XCTAssertTrue(synAck.sackPerm)
        XCTAssertEqual(synAck.tsEcr, clientTS)

        let ackOpts: [UInt8] = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x55, 0, 0, 0, 1]
        let hsAck = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1001, ack: synAck.seq &+ 1, flags: 0x10, window: 4096, options: ackOpts)
        _ = bridge.interceptOutbound([hsAck], allowNewStreams: true)
        Thread.sleep(forTimeInterval: 0.02)

        let s = try XCTUnwrap(createdStreams.withLock { $0.first })
        let payload100K = Data(repeating: 0x55, count: 100 * 1024)
        let ing = s.ingestData(off: 0, data: payload100K, fin: false)
        ing.notify?()

        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline {
            let count = delivered.withLock { $0.0.filter { $0.payloadLen > 0 }.count }
            if count >= 80 { break }
            Thread.sleep(forTimeInterval: 0.01)
        }
        let (allPkts, maxBatch) = delivered.withLock { $0 }
        let dataPkts = allPkts.filter { $0.payloadLen > 0 }
        XCTAssertGreaterThanOrEqual(dataPkts.count, 80)
        XCTAssertLessThanOrEqual(maxBatch, 32)
    }

    func testPhase2SplitRulesPrivacyDNSAndRedaction() {
        XCTAssertEqual(SplitRules.proxyDomainSuffixes.count, 61)
        XCTAssertTrue(SplitRules.shared.matchesProxyDomain("api.openai.com"))
        XCTAssertTrue(SplitRules.shared.matchesProxyDomain("github.com"))
        XCTAssertFalse(SplitRules.shared.matchesProxyDomain("taobao.com"))
        XCTAssertTrue(SplitRules.ruleUpdateURLs.allSatisfy { $0.absoluteString.contains("gaoyifan/china-operator-ip") && $0.absoluteString.hasSuffix("/china.txt") })

        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x0000_0000, prefixLen: 1)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x0A00_0000, prefixLen: 8)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0xAC00_0000, prefixLen: 8)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0xC0A8_0100, prefixLen: 24)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x7F00_0000, prefixLen: 8)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0xA9FE_0000, prefixLen: 16)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x6440_0000, prefixLen: 10)))
        XCTAssertTrue(SplitRules.shared.allCIDRs.allSatisfy { SplitRules.isValidPublicBypassCIDR($0) })

        let secret = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        let cfg = TunnelConfig(name: "n", server: "198.51.100.1:443", pskHex: secret)
        XCTAssertFalse(String(reflecting: cfg).contains(secret))
        XCTAssertFalse(String(describing: cfg).contains(secret))
    }
}

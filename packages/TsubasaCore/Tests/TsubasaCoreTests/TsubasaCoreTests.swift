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
        // Verify pooled CCCryptorReset produces exact roundtrips across multiple distinct nonces/modes
        for i in 0..<32 {
            let payload = Data((0..<(17 + i * 19)).map { UInt8(($0 &* 31 &+ i) & 0xFF) })
            let w = obf.wrap(payload)
            XCTAssertEqual(try obf.unwrap(w), payload)
        }
        XCTAssertEqual(try obf.unwrap(goWrapped), expectedInner)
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

        // SplitMix64 mixed coefficients (used by Tail-FEC in Streams)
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
                        if sz >= 300 && sz <= 550 { continue } // simulated carrier size-drop window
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

    func testPathSetStaggersInitialProbesAndDetectsAllDead() {
        let ps = PathSet()
        let ests = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        let t0: ContinuousClock.Instant = .now
        ps.openPaths(4, now: t0)
        ps.noteDataActivity(now: t0)

        // At t0, only path 0 is eligible; paths 1..3 are staggered by probeStaggerMs
        let due0 = ps.dueProbes(estimators: ests, now: t0)
        XCTAssertEqual(due0, [0])

        // After 1st stagger interval, path 1 wakes without path 2 & 3 slamming simultaneously
        let due1 = ps.dueProbes(estimators: ests, now: t0 + .milliseconds(PathSet.probeStaggerMs + 5))
        XCTAssertTrue(due1.contains(1))
        XCTAssertFalse(due1.contains(3))

        // Mark all 4 paths dead (> deadPackets unacked for > deadAfterSeconds)
        for p in UInt8(0)..<4 {
            for _ in 0..<PathSet.deadPackets {
                ps.noteSend(path: p, now: t0)
            }
        }
        XCTAssertFalse(ps.allPathsDead(now: t0))
        XCTAssertTrue(ps.allPathsDead(now: t0 + .seconds(Int(PathSet.deadAfterSeconds) + 1)))
    }

    func testStreamOutlivesDeallocatedConnWithoutCrashing() throws {
        var stream: TsubasaStream?
        do {
            let conn = StreamConn(config: StreamConfig(
                send: { _ in true },
                maxPacket: { 1200 },
                initialMSS: 1200
            ))
            stream = try conn.open(addr: "example.com:443")
            conn.close()
        }
        // `StreamConn` is now deallocated; concurrent proxy threads calling closeWrite/close/reset/write must NEVER trap.
        let s = try XCTUnwrap(stream)
        s.closeWrite()
        s.reset(code: 4)
        s.close()
        XCTAssertEqual(s.writeNonBlocking(Data([1, 2, 3])), -1)
        XCTAssertThrowsError(try s.write(Data([1, 2, 3])))
    }

    func testBBRProbeRTTExitsAndOverrunResetsBandwidth() {
        let bbr = StreamBBR(mss: 1200)
        var t: ContinuousClock.Instant = .now
        var delivered: UInt64 = 0

        // Seed high burst bandwidth (50 MB/s) and 50ms minRTT so probeRTT cwnd is ~1.25 MB >> 4*MSS
        for _ in 0..<6 {
            t = t + .milliseconds(50)
            delivered += 200_000
            let rs = StreamBBR.RateSample(rate: 50_000_000, priorDelivered: delivered - 100_000, appLimited: false, rtt: 0.050)
            bbr.onAck(now: t, delivered: delivered, rs: rs, inflight: 200_000)
        }
        // Advance > 10s without a lower RTT sample to trigger ProbeRTT
        t = t + .seconds(11)
        delivered += 100_000
        bbr.onAck(
            now: t,
            delivered: delivered,
            rs: StreamBBR.RateSample(rate: 50_000_000, priorDelivered: delivered - 50_000, appLimited: false, rtt: 0.060),
            inflight: 100_000
        )
        XCTAssertEqual(bbr.mode, .probeRTT)

        // With inflight = 100_000 (>> 4*MSS = 4800, but <= 0.5*BDP = 1_250_000), ProbeRTT MUST arm and exit after 200ms + 1 round
        t = t + .milliseconds(50)
        delivered += 50_000
        bbr.onAck(
            now: t,
            delivered: delivered,
            rs: StreamBBR.RateSample(rate: 10_000_000, priorDelivered: delivered, appLimited: false, rtt: 0.050),
            inflight: 100_000
        )
        t = t + .milliseconds(250)
        delivered += 50_000
        bbr.onAck(
            now: t,
            delivered: delivered,
            rs: StreamBBR.RateSample(rate: 10_000_000, priorDelivered: delivered, appLimited: false, rtt: 0.050),
            inflight: 100_000
        )
        XCTAssertNotEqual(bbr.mode, .probeRTT, "ProbeRTT must exit once inflight <= cwnd() and 200ms + 1 round elapses")

        // Verify startup policer overrun() resets inflated burst bandwidth and marks filled
        let bbr2 = StreamBBR(mss: 1200)
        var t2: ContinuousClock.Instant = .now
        var del2: UInt64 = 0
        // Round 1: initial burst inflates bw to 30 MB/s
        t2 = t2 + .milliseconds(100)
        del2 += 100_000
        bbr2.onAck(now: t2, delivered: del2, rs: StreamBBR.RateSample(rate: 30_000_000, priorDelivered: del2, appLimited: false, rtt: 0.100), inflight: 100_000)
        XCTAssertFalse(bbr2.filled)
        // Rounds 2 & 3: policer caps delivery at ~1 MB/s while dropping >50% of bytes (>= 32*1200 B/round)
        for _ in 0..<2 {
            bbr2.fateOf(phase: StreamBBR.phaseUncounted, bytes: 100_000, lost: false)
            bbr2.fateOf(phase: StreamBBR.phaseUncounted, bytes: 200_000, lost: true)
            t2 = t2 + .milliseconds(100)
            del2 += 100_000
            bbr2.onAck(now: t2, delivered: del2, rs: StreamBBR.RateSample(rate: 1_000_000, priorDelivered: del2, appLimited: false, rtt: 0.100), inflight: 100_000)
        }
        XCTAssertTrue(bbr2.filled, "Policer overrun must exit startup after 2 alike >50% loss rounds")
        XCTAssertLessThan(bbr2.bandwidth, 5_000_000, "Policer overrun must reset inflated burst bandwidth down to delivered rate")
    }

    func testStreamTallyCodecAndLossShare3SigmaReset() {
        let tally = StreamTally(
            largest: 300,
            delay: 1250,
            settled: 295,
            next: 240,
            missing: 12,
            bytes: 360_000,
            ahead: 6_000,
            stripes: [
                StreamHeldStripe(first: 200, whole: false, packets: 58, repairs: 6),
                StreamHeldStripe(first: 264, whole: true, packets: 0, repairs: 0),
            ],
            more: false
        )
        var repBuf: [UInt8] = []
        StreamTallyCodec.appendTally(&repBuf, tally)
        StreamWireCodec.appendSeen(&repBuf, lost: 14, of: 100)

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
        XCTAssertEqual(parsed?.frames.count, 4)
        XCTAssertEqual(parsed?.frames[0].tally, tally)
        XCTAssertEqual(parsed?.frames[1].type, .seen)
        XCTAssertEqual(parsed?.frames[1].off, 14)
        XCTAssertEqual(parsed?.frames[1].max, 100)
        XCTAssertEqual(parsed?.frames[2].type, .windows)
        XCTAssertEqual(parsed?.frames[2].id, 4 << 20)
        XCTAssertEqual(parsed?.frames[2].max, 6 << 20)

        // Verify `ownPart` strips reports and keeps numbered content only
        if let own = StreamWireCodec.ownPart(Data(pkt)), let ownParsed = StreamWireCodec.parsePacket(own) {
            XCTAssertEqual(ownParsed.pn, 42)
            XCTAssertEqual(ownParsed.frames.count, 2)
        } else {
            XCTFail("ownPart must strip 0x00 report prefix cleanly")
        }

        // Verify `StreamLossShare` 512/64 3-sigma step-change reset when path drops from 75% loss to 0%:
        // triggers 3-sigma reset once recent 64 diverges >3 sigma, then re-anchors after `settle = 64` clean packets.
        var ls = StreamLossShare()
        ls.fates(n: 256, lost: 192) // 75% burst loss
        XCTAssertGreaterThan(ls.share, 0.70)
        ls.fates(n: 128, lost: 0)   // trigger 3-sigma reset + complete 64-packet settle window
        XCTAssertLessThan(ls.share, 0.05, "3-sigma step change + 64-packet settle must reset stale loss share")
        _ = tally
    }

    func testPathEstimatorLazyRingAllocation() {
        let est = PathEstimator()
        XCTAssertFalse(est.isRingAllocated, "PathEstimator must not allocate ring before first onSend")

        let t0: ContinuousClock.Instant = .now
        let ackBeforeSend = PathEstimator.AckReport(
            ctr: 1,
            number: 1,
            packets: 1,
            bytes: 64,
            recvAtMicros: 1000,
            holdMicros: 0
        )
        let r0 = est.onAck(ackBeforeSend, now: t0)
        XCTAssertEqual(r0.rttSeconds, 0)
        XCTAssertEqual(r0.queueSeconds, 0)
        XCTAssertFalse(est.isRingAllocated, "onAck on untouched path must keep ring unallocated")

        est.onSend(ctr: 4, bytes: 64, now: t0)
        XCTAssertTrue(est.isRingAllocated, "first onSend must allocate ring lazily")

        let t1 = t0 + .milliseconds(45)
        let ackAfterSend = PathEstimator.AckReport(
            ctr: 4,
            number: 4,
            packets: 4,
            bytes: 256,
            recvAtMicros: 46_000,
            holdMicros: 5_000
        )
        let r1 = est.onAck(ackAfterSend, now: t1)
        XCTAssertEqual(r1.rttSeconds, 0.040, accuracy: 0.002)
        XCTAssertEqual(est.minRTTSeconds(), 0.040, accuracy: 0.002)
    }

    func testSinglePathCanaryProbeReqAndVersion() throws {
        XCTAssertEqual(TsubasaEngine.engineVersion, "3.0.1-swift")

        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        for _ in 0..<16 {
            let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
            let hello = try initr.makeHello()
            XCTAssertGreaterThanOrEqual(hello.count, TsubasaCrypto.hsPadMin)
            XCTAssertLessThanOrEqual(hello.count, TsubasaCrypto.hsPadMax)
        }

        let req = try FrameCodec.buildProbeReq(gen: 0, specs: [ProbeSpec(size: 64, count: 2)])
        let parsedReq = try FrameCodec.parse(req)
        XCTAssertEqual(parsedReq.type, .probeReq)
        XCTAssertEqual(parsedReq.gen, 0)
        XCTAssertEqual(parsedReq.specs.count, 1)
        XCTAssertEqual(parsedReq.specs[0].size, 64)
        XCTAssertEqual(parsedReq.specs[0].count, 2)

        let probe = FrameCodec.buildProbe(gen: 0, size: 64, padTo: 64 - TsubasaCrypto.overhead - Obfuscator.overhead)
        let parsedProbe = try FrameCodec.parse(probe)
        XCTAssertEqual(parsedProbe.type, .probe)
        XCTAssertEqual(parsedProbe.gen, 0)
        XCTAssertEqual(parsedProbe.probeSize, 64)
    }

    func testTCPTLSStreamExtractFramesCompactsWithoutMemoryGrowth() {
        // Simulate 40 MB of continuous mid-frame streaming where recvBuf NEVER hits empty:
        // old Data.removeFirst() leaked 40+ MB and triggered iOS 50 MiB Jetsam kills.
        let payloadLen = 1317
        var framed = Data(capacity: 2 + payloadLen)
        framed.append(UInt8((payloadLen >> 8) & 0xFF))
        framed.append(UInt8(payloadLen & 0xFF))
        framed.append(Data(repeating: 0x5A, count: payloadLen))

        var streamChunk = Data()
        for _ in 0..<50 { streamChunk.append(framed) } // 65,950 bytes (not a multiple of 65,536!)
        let chunkBytes = [UInt8](streamChunk)

        var recvBuf: [UInt8] = []
        var offset = 0
        var extracted = 0
        var pos = 0
        let totalTarget = 32 * 1024 * 1024 // 32 MiB
        var fed = 0
        while fed < totalTarget {
            let take = 16384 // typical TLS record size — always splits mid-frame!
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
            XCTAssertLessThan(recvBuf.count, 131_072, "recvBuf must compact and never grow unbounded")
        }
        XCTAssertGreaterThan(extracted, 24_000)

        // Zero-length frame header must be skipped cleanly without spinning
        var zBuf: [UInt8] = []
        var zOff = 0
        let zData = Data([0x00, 0x00, 0x00, 0x03, 0x61, 0x62, 0x63])
        let zMsgs = TCPTLSStream.extractFrames(from: &zBuf, offset: &zOff, appending: zData)
        XCTAssertEqual(zMsgs.count, 1)
        XCTAssertEqual(zMsgs[0], Data([0x61, 0x62, 0x63]))
        XCTAssertEqual(zBuf.count, 0)
        XCTAssertEqual(zOff, 0)
    }

    func testStreamBBRStartupIgnoresAppLimitedCellularJitter() {
        let bbr = StreamBBR(mss: 1200)
        var now: ContinuousClock.Instant = .now
        var delivered: UInt64 = 0

        // First app-limited packet sets baseline 100ms minRTT
        bbr.fateOf(phase: StreamBBR.phaseUncounted, bytes: 1200, lost: false)
        delivered += 1200
        now = now + .milliseconds(100)
        bbr.onAck(
            now: now,
            delivered: delivered,
            rs: StreamBBR.RateSample(rate: 12_000, priorDelivered: 0, appLimited: true, rtt: 0.100),
            inflight: 0
        )
        XCTAssertFalse(bbr.filled)

        // 5 consecutive app-limited 5G jitter rounds (250ms > 1.25 * 100ms) must NOT exit Startup
        for _ in 0..<5 {
            let prior = delivered
            bbr.fateOf(phase: StreamBBR.phaseUncounted, bytes: 35, lost: false)
            delivered += 35
            now = now + .milliseconds(250)
            bbr.onAck(
                now: now,
                delivered: delivered,
                rs: StreamBBR.RateSample(rate: 140, priorDelivered: prior, appLimited: true, rtt: 0.250),
                inflight: 35
            )
        }
        XCTAssertFalse(bbr.filled, "App-limited 5G RTT jitter must never prematurely exit Startup")
        XCTAssertEqual(bbr.mode, .startup)

        // 3 consecutive full non-app-limited queue-building rounds DO exit Startup
        for _ in 0..<3 {
            let prior = delivered
            bbr.fateOf(phase: StreamBBR.phaseUncounted, bytes: 8 * 1200, lost: false)
            delivered += UInt64(8 * 1200)
            now = now + .milliseconds(160)
            bbr.onAck(
                now: now,
                delivered: delivered,
                rs: StreamBBR.RateSample(rate: 1_000_000, priorDelivered: prior, appLimited: false, rtt: 0.160),
                inflight: 16 * 1200
            )
        }
        XCTAssertTrue(bbr.filled, "Real non-app-limited queue inflation over 3 rounds must still exit Startup")
    }

    func testPathSetAntiThrashAndPinnedStreamPathResolution() {
        let ps = PathSet()
        let ests = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        let t0: ContinuousClock.Instant = .now
        ps.openPaths(4, now: t0)
        ps.noteDataActivity(now: t0)

        // Seed Path 0 with real data traffic & ~10% loss; Paths 1..3 carry ONLY keepalives (0% loss).
        var t = t0
        for i: UInt64 in 1...100 {
            let ctr = i
            ests[0].onSend(ctr: ctr, bytes: 1360, now: t)
            ps.noteSend(path: 0, isData: true, now: t)
            ests[1].onSend(ctr: ctr, bytes: 46, now: t)
            ps.noteSend(path: 1, isData: false, now: t)
            t = t + .milliseconds(10)
            // Path 0 reports 90/100 delivered (10% loss), Path 1 reports 100/100 (0% loss)
            let p0Delivered = (i * 9) / 10
            _ = ests[0].onAck(.init(ctr: ctr, number: i, packets: max(1, p0Delivered), bytes: max(1, p0Delivered) * 1360, recvAtMicros: i * 10_000, holdMicros: 0), now: t)
            _ = ests[1].onAck(.init(ctr: ctr, number: i, packets: i, bytes: i * 46, recvAtMicros: i * 10_000, holdMicros: 0), now: t)
        }
        ps.noteDataActivity(now: t)
        ps.pathAcked(path: 0, estimators: ests, now: t)
        ps.pathAcked(path: 1, estimators: ests, now: t + .milliseconds(300))

        // Keepalive-only standby Path 1 must NEVER evict living data Path 0.
        XCTAssertEqual(ps.pickSteady(), 0, "Keepalive-only standby path must not evict living data steady path")

        // Pinned shard resolution uses open & alive Path 2, then falls back to steady (0) when Path 2 dies.
        XCTAssertEqual(ps.resolveStreamPath(2, now: t + .milliseconds(300)), 2)
        for _ in 0..<PathSet.deadPackets {
            ps.noteSend(path: 2, isData: true, now: t)
        }
        let afterDead = t + .seconds(Int(PathSet.deadAfterSeconds) + 1)
        XCTAssertEqual(ps.resolveStreamPath(2, now: afterDead), ps.pickSteady(), "Dead pinned path must fall back to steady")

        // Once Path 1 carries real data packets too, it may take over steady, and 10s cooldown prevents rapid thrashing.
        let tData = afterDead + .milliseconds(100)
        for _ in 0..<PathSet.minDataPacketsForEviction {
            ps.noteSend(path: 1, isData: true, now: tData)
        }
        ps.noteDataActivity(now: tData)
        ps.pathAcked(path: 1, estimators: ests, now: tData)
        XCTAssertEqual(ps.pickSteady(), 1, "Data-carrying lower-loss path should take over steady")

        // Immediately after switching to Path 1, even if Path 0 improves, <10s cooldown keeps Path 1 steady.
        ps.noteDataActivity(now: tData + .seconds(2))
        ps.pathAcked(path: 0, estimators: ests, now: tData + .seconds(2))
        XCTAssertEqual(ps.pickSteady(), 1, "10s hysteresis cooldown must prevent steady thrashing")

        // If current steady Path 1 actually dies, failover is immediate despite cooldown.
        for _ in 0..<PathSet.deadPackets {
            ps.noteSend(path: 1, isData: true, now: tData + .seconds(2))
        }
        let t1Dead = tData + .seconds(2 + Int(PathSet.deadAfterSeconds) + 1)
        ps.noteDataActivity(now: t1Dead)
        ps.pathAcked(path: 0, estimators: ests, now: t1Dead)
        XCTAssertNotEqual(ps.pickSteady(), 1, "Dead steady path must fail over immediately")
    }

    func testStreamBBRUncappedLossCompensationAndProbeBounds() {
        let bbr = StreamBBR(mss: 1200)
        var t: ContinuousClock.Instant = .now
        var delivered: UInt64 = 0

        // Complete Startup (3 flat rounds -> filled -> drain -> probeBW)
        for _ in 0..<5 {
            t = t + .milliseconds(50)
            delivered += 200_000
            bbr.onAck(now: t, delivered: delivered, rs: .init(rate: 4_000_000, priorDelivered: delivered - 100_000, appLimited: false, rtt: 0.050), inflight: 200_000)
        }
        // Drain to BDP so ProbeBW begins
        t = t + .milliseconds(50)
        delivered += 50_000
        bbr.onAck(now: t, delivered: delivered, rs: .init(rate: 4_000_000, priorDelivered: delivered - 50_000, appLimited: false, rtt: 0.050), inflight: 100_000)
        XCTAssertEqual(bbr.mode, .probeBW)

        // Drive 15 probe cycles with rising bandwidth: pacingGain <= 1.25x and cwndGain <= 2.0x.
        var bw = 4_000_000.0
        for _ in 0..<15 {
            bw *= 1.25
            t = t + .milliseconds(60)
            delivered += 400_000
            let inflight = max(bbr.bdp(gain: 1.5), 400_000)
            bbr.onAck(now: t, delivered: delivered, rs: .init(rate: bw, priorDelivered: delivered - 200_000, appLimited: false, rtt: 0.050), inflight: inflight)
            XCTAssertLessThanOrEqual(bbr.pacingGain, 1.25, "ProbeBW pacingGain must not overshoot 1.25x")
            XCTAssertLessThanOrEqual(bbr.cwndGain, 2.0, "ProbeBW cwndGain must not overshoot 2.0x")
        }

        // Verify rc.3 uncapped random-loss compensation `1 / (1 - lossDown)` (e.g. 60% random loss -> 2.5x)
        let bbrLoss = StreamBBR(mss: 1200)
        bbrLoss.fateOf(phase: 0, delivered: 40_000, lost: 60_000) // 60% non-congestive drain loss (>= 64 KiB)
        XCTAssertEqual(bbrLoss.lossFactor(), 2.5, accuracy: 0.01)

        // When cruising loss markedly exceeds draining loss (policer / queue overflow), compensation turns off (`1.0`).
        bbrLoss.fateOf(phase: 1, delivered: 5_000, lost: 95_000)
        XCTAssertTrue(bbrLoss.congested)
        XCTAssertEqual(bbrLoss.lossFactor(), 1.0)
    }

    func testNEONGF256Exhaustive256x256AndFECBlockMissingOnlyRebuild() {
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
            XCTAssertEqual(neonDst, refDst, "NEON GF256 mismatch at coef=\(coef)")
        }

        // 256-packet stripe (512 half-packet sources) missing-only `FECBlock.rebuild`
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

    func testStreamOOOCapInvariantAndNoSilentDropAck() throws {
        let sentPackets = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let cfg = StreamConfig(
            send: { pkt in
                sentPackets.withLock { $0.append(pkt) }
                return true
            },
            maxPacket: { 1200 },
            initialMSS: 1200
        )
        let conn = StreamConn(config: cfg)
        defer { conn.close() }
        let s = try conn.open(addr: "example.com:443")

        // Verify readChunkAndState single-lock semantics and OOO deduplication
        let chunk = Data(repeating: 0xAB, count: 4096)
        let r1 = s.ingestData(off: 0, data: chunk, fin: false)
        XCTAssertTrue(r1.accepted)
        let snap = s.readChunkAndState(maxBytes: 1200)
        if case .data(let d) = snap.result {
            XCTAssertEqual(d.count, 1200)
        } else {
            XCTFail("Expected data chunk")
        }
        XCTAssertEqual(snap.remainingReadBytes, 4096 - 1200)
        XCTAssertEqual(snap.availableWriteCapacity, cfg.sendBuffer)

        // Duplicate/overlapping OOO segments must deduplicate cleanly.
        let dupChunk = Data(repeating: 0xEF, count: 65536)
        for _ in 0..<20 {
            let dupRes = s.ingestData(off: 100_000, data: dupChunk, fin: false)
            XCTAssertTrue(dupRes.accepted, "Duplicate OOO segment must be deduplicated cleanly")
        }

        // Verify a17fa40 writeOffLocked: resetting a stream with unread data credits recvHigh as consumed.
        s.withLock {
            s.resetSent = true
            s.writeOffLocked()
            XCTAssertEqual(s.consumedTotalLocked(), s.recvHigh, "writeOffLocked must credit recvHigh as consumed")
        }
        let lateRes = s.ingestData(off: 200_000, data: Data(repeating: 0x77, count: 4096), fin: false)
        XCTAssertEqual(lateRes.deltaHigh, (200_000 + 4096) - (100_000 + 65536))
        s.withLock {
            XCTAssertEqual(s.consumedTotalLocked(), 200_000 + 4096, "Data arriving on a reset stream must advance consumed to recvHigh")
        }
    }

    func testPathSetBootstrapRetryThenZeroHzIdle() {
        let ps = PathSet()
        let ests = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        let t0: ContinuousClock.Instant = .now
        ps.openPaths(4, now: t0) // NOT busy (no data activity yet)

        // Within 2.5s bootstrap window, unacked standby Path 1 gets up to 3 initial probes even when !busy.
        var p1Count = 0
        var t = t0
        for _ in 0..<12 {
            t = t + .milliseconds(200)
            if ps.dueProbes(estimators: ests, now: t).contains(1) {
                p1Count += 1
            }
        }
        XCTAssertEqual(p1Count, PathSet.initialProbeMaxAttempts, "Unacked standby path should retry 3 times within 2.5s bootstrap window")

        // After 2.5s bootstrap window while !busy, strictly 0 Hz (no probes emitted).
        let afterWindow = t0 + .milliseconds(3000)
        XCTAssertTrue(ps.dueProbes(estimators: ests, now: afterWindow).isEmpty, "Idle PathSet must emit 0 probes after 2.5s bootstrap window")
    }

    func testLocalTCPBridgeBatchCapTimestampsSACKAndNewReno() throws {
        // Helpers to build and parse raw IPv4/TCP test packets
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

        let conn = StreamConn(config: StreamConfig(send: { _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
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
            2, 4, 0x04, 0xD8, // MSS 1240
            4, 2,             // SACK Permitted
            8, 10, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, // Timestamps
            1, 3, 3, 7,       // WScale(7)
        ]
        let syn = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1000, ack: 0, flags: 0x02, window: 65535, options: synOpts)
        XCTAssertTrue(bridge.interceptOutbound([syn], allowNewStreams: true).isEmpty)
        XCTAssertEqual(rxSem.wait(timeout: .now() + 2.0), .success)

        let synAck = try XCTUnwrap(delivered.withLock { $0.0.first })
        XCTAssertEqual(synAck.flags & 0x12, 0x12, "Expected SYN-ACK")
        XCTAssertTrue(synAck.sackPerm, "SYN-ACK must negotiate SACK Permitted (Kind 4)")
        XCTAssertNotNil(synAck.tsVal, "SYN-ACK must emit TCP Timestamps (Kind 8)")
        XCTAssertEqual(synAck.tsEcr, clientTS, "SYN-ACK must echo client TSval in TSecr")

        // Complete handshake with large scaled window (512 KiB = 4096 << 7)
        let ackOpts: [UInt8] = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x55, 0, 0, 0, 1]
        let hsAck = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1001, ack: synAck.seq &+ 1, flags: 0x10, window: 4096, options: ackOpts)
        _ = bridge.interceptOutbound([hsAck], allowNewStreams: true)
        Thread.sleep(forTimeInterval: 0.02)

        // Inject 100 KiB (~84 segments) into the stream: bridge MUST deliver in utun-safe <=32-pkt batches
        // and EVERY data segment must stay <= tunMTU (1280) with Timestamps echoing 0x11223355.
        let s = try XCTUnwrap(createdStreams.withLock { $0.first })
        let payload100K = Data(repeating: 0x55, count: 100 * 1024)
        let ing = s.ingestData(off: 0, data: payload100K, fin: false)
        ing.notify?()

        // Wait until >= 80 data segments arrive
        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline {
            let count = delivered.withLock { $0.0.filter { $0.payloadLen > 0 }.count }
            if count >= 80 { break }
            Thread.sleep(forTimeInterval: 0.01)
        }
        let (allPkts, maxBatch) = delivered.withLock { $0 }
        let dataPkts = allPkts.filter { $0.payloadLen > 0 }
        XCTAssertGreaterThanOrEqual(dataPkts.count, 80)
        XCTAssertLessThanOrEqual(maxBatch, 32, "Every deliverToTUN batch must be <= 32 packets to protect Darwin utun ring")
        for dp in dataPkts {
            XCTAssertLessThanOrEqual(dp.totalLen, 1280, "Segment with 12B Timestamps must not exceed tunMTU")
            XCTAssertNotNil(dp.tsVal)
            XCTAssertEqual(dp.tsEcr, 0x1122_3355)
        }

        // Simulate burst loss of segments [1], [2], [3]: peer ACKs up to seg[1].seq and SACKs seg[4]..seg[7].
        let seg1 = dataPkts[1]
        let seg2 = dataPkts[2]
        let seg3 = dataPkts[3]
        let sackLeft = dataPkts[4].seq
        let sackRight = dataPkts[7].seq &+ UInt32(dataPkts[7].payloadLen)
        let sackOpt: [UInt8] = [
            1, 1, 5, 10,
            UInt8((sackLeft >> 24) & 0xFF), UInt8((sackLeft >> 16) & 0xFF), UInt8((sackLeft >> 8) & 0xFF), UInt8(sackLeft & 0xFF),
            UInt8((sackRight >> 24) & 0xFF), UInt8((sackRight >> 16) & 0xFF), UInt8((sackRight >> 8) & 0xFF), UInt8(sackRight & 0xFF),
        ]
        // First advance sndUna to seg1.seq, then send 3 DupACKs with SACK block after 5ms so minSegRetxGapSec elapsed
        Thread.sleep(forTimeInterval: 0.01)
        let beforeRetxCount = delivered.withLock { $0.0.count }
        let dupAck = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg1.seq, flags: 0x10, window: 4096, options: sackOpt)
        _ = bridge.interceptOutbound([dupAck, dupAck, dupAck, dupAck], allowNewStreams: true)
        Thread.sleep(forTimeInterval: 0.025)

        let retxSeqs = Set(delivered.withLock { Array($0.0.dropFirst(beforeRetxCount)) }.map(\.seq))
        XCTAssertTrue(retxSeqs.contains(seg1.seq), "SACK fast recovery must immediately retransmit lost seg1")
        XCTAssertTrue(retxSeqs.contains(seg2.seq), "SACK continuous recovery must immediately retransmit lost seg2 without 40ms cooldown")
        XCTAssertTrue(retxSeqs.contains(seg3.seq), "SACK continuous recovery must immediately retransmit lost seg3 without 80ms RTO")

        // Also verify NewReno Partial ACK: acknowledge seg1 (advancing sndUna to seg2.seq) -> seg2 retransmitted immediately!
        let beforePartial = delivered.withLock { $0.0.count }
        let partialAck = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1001, ack: seg2.seq, flags: 0x10, window: 4096)
        _ = bridge.interceptOutbound([partialAck], allowNewStreams: true)
        Thread.sleep(forTimeInterval: 0.02)
        let partialSeqs = Set(delivered.withLock { Array($0.0.dropFirst(beforePartial)) }.map(\.seq))
        XCTAssertTrue(partialSeqs.contains(seg2.seq), "NewReno Partial ACK must immediately retransmit next unacked segment")
    }

    func testRC3StripeStreamsRebuildWindowsAndZeroHzDisarm() throws {
        let sentWire = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let cfg = StreamConfig(
            client: true,
            send: { pkt in
                sentWire.withLock { $0.append(pkt) }
                return true
            },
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
        )
        let conn = StreamConn(config: cfg)
        defer { conn.close() }
        let stream = try conn.open(addr: "stripe.test:443")
        try stream.write(Data("ping".utf8))
        stream.closeWrite()

        // Build two inbound rc.3 stripe packets for `stream.id`, drop p2, and deliver p1 + 2 half-packet repairs!
        var p1: [UInt8] = []
        StreamWireCodec.appendUvarint(&p1, 1) // pn=1
        StreamWireCodec.appendUvarint(&p1, 0) // below=0 (watermark=1)
        StreamWireCodec.appendStream(&p1, id: stream.id, off: 0, data: Data("hello-".utf8), fin: false)
        StreamWireCodec.appendMember(&p1, index: 0, off: 0)

        var p2: [UInt8] = []
        StreamWireCodec.appendUvarint(&p2, 2) // pn=2
        StreamWireCodec.appendUvarint(&p2, 1) // below=1
        StreamWireCodec.appendStream(&p2, id: stream.id, off: 6, data: Data("rc3-stripe!".utf8), fin: true)
        StreamWireCodec.appendMember(&p2, index: 1, off: 1)

        var halves: [Data] = []
        for raw in [Data(p1), Data(p2)] {
            let h = (raw.count + 1) / 2
            halves.append(Data(raw[..<h]))
            halves.append(Data(raw[h...]))
        }
        let blk = FECBlock(sources: halves)
        var repPkts: [Data] = []
        for r in 0..<2 {
            let (seed, sym) = blk.repair(r)
            var rp: [UInt8] = []
            StreamWireCodec.appendUvarint(&rp, UInt64(3 + r))
            StreamWireCodec.appendUvarint(&rp, UInt64(2 + r))
            StreamWireCodec.appendRepair(&rp, first: 1, span: 1, k: 2, seed: seed, coded: sym)
            repPkts.append(Data(rp))
        }

        conn.receiveBatch([Data(p1), repPkts[0], repPkts[1]])
        var received = Data()
        while true {
            let c = try stream.read(maxBytes: 4096, timeoutSeconds: 2.0)
            if c.isEmpty { break }
            received.append(c)
        }
        XCTAssertEqual(received, Data("hello-rc3-stripe!".utf8))
        stream.close()

        // Acknowledge client's sent packets via rc.3 TALLY report so sender stripes settle and timer parks at 0 Hz!
        Thread.sleep(forTimeInterval: 0.02)
        let outPkts = sentWire.withLock { $0 }
        let sawWindows = outPkts.contains { pkt in
            StreamWireCodec.parsePacket(pkt)?.frames.contains(where: { $0.type == .windows && $0.id == (4 << 20) && $0.max == (6 << 20) }) ?? false
        }
        XCTAssertTrue(sawWindows, "First outbound packet must announce iOS-safe fWindows(4MiB, 6MiB)")
        XCTAssertEqual(conn.stats.rebuilt, 1)

        // Custom windows (`windowsDue == true`) + `maxPacket() == 0` + 0 streams must stay disarmed (no 20ms `noPacketPoll`)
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
        zeroMtuConn.noteStreamMayFinish()
        Thread.sleep(forTimeInterval: 0.10)
        XCTAssertTrue(zeroMtuConn.isTimerDisarmed, "maxPacket()==0 with 0 streams must never enter 20ms noPacketPoll")
        XCTAssertEqual(zeroMtuConn.stats.timerTurns, 0)
    }

    /// Verifies upstream `v300.07` + `v301.01` P0/P1 changes:
    /// 1. `stripeCount` with `packets == s.k` (even with `whole == false`) acks members so closed streams are reaped (`tally.go:491`).
    /// 2. `parsePacketInto` reuses frame array capacity across packets with identical decode output.
    /// 3. Zero-copy `FECEncoder` (`seal` + `moreRepairs`) decodes bit-exact across varied source sizes.
    func testV30101StripeCountReapAndZeroCopyFEC() throws {
        // 1. P0: Peer drops pkt 1 initially, receives pkt 2 (or receives all k packets before knowing stripe size)
        //    and reports `whole: false, packets: k` in TALLY -> closed stream MUST be reaped (no leak).
        let sentWire = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt in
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
        try s.write(Data(repeating: 0xAB, count: 1600)) // spans 2 packets -> 2-member stripe
        s.closeWrite()
        Thread.sleep(forTimeInterval: 0.03)

        let outPkts = sentWire.withLock { $0 }
        XCTAssertGreaterThanOrEqual(outPkts.count, 2)
        // Find stripe `first` and member count from emitted MEMBER frames.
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

        // Deliver peer FIN for stream `s` so both sides are closed.
        var finPkt: [UInt8] = []
        StreamWireCodec.appendUvarint(&finPkt, 1)
        StreamWireCodec.appendUvarint(&finPkt, 0)
        StreamWireCodec.appendStream(&finPkt, id: s.id, off: 0, data: Data(), fin: true)
        conn.receive(Data(finPkt))
        let eofChunk = try s.read(maxBytes: 64, timeoutSeconds: 1.0)
        XCTAssertTrue(eofChunk.isEmpty)
        s.close()

        // First send a TALLY with `packets = memberCount - 1, whole = false`: stream MUST NOT be reaped yet.
        var partialRep: [UInt8] = []
        StreamWireCodec.appendTally(&partialRep, StreamTally(
            largest: maxPN,
            delayUs: 1000,
            settled: maxPN + 1,
            next: stripeFirst,
            missing: 1,
            bytes: 0,
            ahead: 0,
            stripes: [StreamHeldStripe(first: stripeFirst, whole: false, packets: memberCount - 1, repairs: 0)],
            more: false
        ))
        conn.receive(Data(StreamWireCodec.reportPart(partialRep)))
        Thread.sleep(forTimeInterval: 0.03)
        XCTAssertEqual(conn.stats.streams, 1, "partial count < k must not mark stripe members acked")

        // Now send a TALLY with `packets = memberCount, whole = false` (v300.07 scenario): stream MUST be reaped!
        var fullCountRep: [UInt8] = []
        StreamWireCodec.appendTally(&fullCountRep, StreamTally(
            largest: maxPN,
            delayUs: 1000,
            settled: maxPN + 1,
            next: stripeFirst,
            missing: 0,
            bytes: 0,
            ahead: 0,
            stripes: [StreamHeldStripe(first: stripeFirst, whole: false, packets: memberCount, repairs: 0)],
            more: false
        ))
        conn.receive(Data(StreamWireCodec.reportPart(fullCountRep)))
        Thread.sleep(forTimeInterval: 0.04)
        XCTAssertEqual(conn.stats.streams, 0, "stripeCount with packets == k must ack members and reap closed stream")

        // 2. P1a: `parsePacketInto` matches `parsePacket` and retains array capacity across calls.
        var scratch: [StreamWireFrame] = []
        scratch.reserveCapacity(8)
        let capBefore = scratch.capacity
        for pkt in outPkts {
            let expected = StreamWireCodec.parsePacket(pkt)
            let got = StreamWireCodec.parsePacketInto(pkt, into: &scratch)
            XCTAssertEqual(got?.pn, expected?.pn)
            XCTAssertEqual(got?.below, expected?.below)
            XCTAssertEqual(scratch.count, expected?.frames.count)
            XCTAssertGreaterThanOrEqual(scratch.capacity, capBefore)
        }

        // 3. P1b: Zero-copy `FECEncoder` (`seal` + `moreRepairs`) decodes bit-exact for varied sizes.
        let enc = FECEncoder()
        enc.mixed = true
        enc.setRetention(gens: 4, maxBytes: 1 << 20, maxAge: .seconds(10))
        let sources: [Data] = [
            Data(),
            Data([0x42]),
            Data((0..<17).map { UInt8($0 &* 13) }),
            Data((0..<1299).map { UInt8(($0 &* 31) ^ 0x5A) }),
            Data((0..<512).map { UInt8($0 & 0xFF) }),
            Data((0..<1300).map { UInt8(($0 &* 7) &+ 3) }),
        ]
        var genID: UInt32 = 0
        for src in sources {
            genID = enc.addSource(src).gen
        }
        let (m1, c1) = enc.seal(repairs: 2)
        let (m2, c2) = enc.moreRepairs(gen: genID, count: 2)
        XCTAssertEqual(m1.count, 2)
        XCTAssertEqual(m2.count, 2)

        let dec = FECDecoder()
        // Deliver only sources 1 and 4, drop 0, 2, 3, 5 -> recover all 4 using the 4 repairs!
        _ = dec.addSource(gen: genID, idx: 1, payload: sources[1])
        _ = dec.addSource(gen: genID, idx: 4, payload: sources[4])
        var recovered: [Int: Data] = [:]
        for (meta, coded) in zip(m1 + m2, c1 + c2) {
            for sym in dec.addRepair(meta, coded: coded) {
                recovered[sym.idx] = sym.payload
            }
        }
        for dropped in [0, 2, 3, 5] {
            XCTAssertEqual(recovered[dropped], sources[dropped], "zero-copy FECEncoder repair must reconstruct idx \(dropped) bit-for-bit")
        }
    }
}

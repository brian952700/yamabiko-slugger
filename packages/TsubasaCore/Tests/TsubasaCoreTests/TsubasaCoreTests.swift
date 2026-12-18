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

    func testReorderTrackerClearsCoveredPacket() {
        var reo = StreamReorderTracker()
        let now: ContinuousClock.Instant = .now
        reo.declared(pn: 42, repairable: false)
        reo.covered(pn: 42)
        let widened = reo.acked(ranges: [StreamAckRange(lo: 40, hi: 45)], now: now)
        XCTAssertEqual(widened, 0)
        XCTAssertEqual(reo.widen, 0)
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
        XCTAssertEqual(TsubasaEngine.engineVersion, "2.2.7-swift")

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
}

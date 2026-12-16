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
}

import Foundation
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
        XCTAssertEqual(coded[0].map { String(format: "%02x", $0) }.joined(), "00e6b2bc4db965742d2b60ba3c9c1cad6c323cde8547db428ad6136d8fde856d80a7")
        XCTAssertEqual(coded[1].map { String(format: "%02x", $0) }.joined(), "0099d618a786f1813bf78ef71efe8102afc71e86919cf9e310ec0ad76f8691d7eeb0")

        let dec = FECDecoder()
        _ = dec.addSource(gen: 0, idx: 1, payload: s1)
        _ = dec.addRepair(metas[0], coded: coded[0])
        let rec = dec.addRepair(metas[1], coded: coded[1])
        XCTAssertEqual(rec.count, 2)
    }
}

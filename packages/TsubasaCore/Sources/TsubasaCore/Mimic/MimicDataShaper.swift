// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Security

/// Asymmetric QUIC short-header data shaper matching `third_party/tsubasa/internal/mimic/shortheader.go` bit-for-bit.
///
/// - Client -> Server (`overhead = 9`): `[0x40|(rand&0x3F)][ConnID(8B)][pkt[0:12] XOR mask][pkt[12:]]`
/// - Server -> Client (`overhead = 1`): `[0x40|(rand&0x3F)][pkt[0:12] XOR mask][pkt[12:]]`
public final class MimicDataShaper: WireShaper, @unchecked Sendable {
    public static let connIDLen = 8
    public static let dataOverheadClient = 1 + connIDLen // 9
    public static let dataOverheadServer = 1
    private static let shortHdrInner = 12
    private static let shortSample = 16

    private let hpCipher: AESBlockCipher
    private let cidCipher: AESBlockCipher
    public let isClient: Bool

    public var overhead: Int {
        isClient ? Self.dataOverheadClient : Self.dataOverheadServer
    }

    public init(psk: Data, isClient: Bool = true) {
        let hpKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: Data("tsubasa quic data hp v1".utf8), length: 16)
        let cidKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: Data("tsubasa quic data cid v1".utf8), length: 16)
        self.hpCipher = AESBlockCipher(key: hpKey)
        self.cidCipher = AESBlockCipher(key: cidKey)
        self.isClient = isClient
    }

    public static func connID(psk: Data, sid: UInt32, path: UInt8) -> Data {
        let shaper = MimicDataShaper(psk: psk, isClient: false)
        let hdr: [UInt8] = [
            UInt8(truncatingIfNeeded: sid >> 24),
            UInt8(truncatingIfNeeded: sid >> 16),
            UInt8(truncatingIfNeeded: sid >> 8),
            UInt8(truncatingIfNeeded: sid),
            path,
        ]
        return Data(shaper.computeConnID(hdr))
    }

    private func computeConnID(_ hdr: [UInt8]) -> [UInt8] {
        var block = [UInt8](repeating: 0, count: 16)
        block[0] = hdr[0]
        block[1] = hdr[1]
        block[2] = hdr[2]
        block[3] = hdr[3]
        block[4] = hdr[4] & 0x7F // mask off key-phase bit 63
        let enc = cidCipher.encryptBlock(block)
        return Array(enc.prefix(Self.connIDLen))
    }

    public func wrap(_ pkt: Data) -> Data {
        precondition(pkt.count >= Self.shortHdrInner + Self.shortSample, "mimic: data packet shorter than header+tag")
        let pktBytes = Array(pkt)
        var firstByte: UInt8 = 0
        _ = SecRandomCopyBytes(kSecRandomDefault, 1, &firstByte)

        var out: [UInt8] = []
        out.reserveCapacity(overhead + pktBytes.count)
        out.append(0x40 | (firstByte & 0x3F))
        if isClient {
            out.append(contentsOf: computeConnID(pktBytes))
        }
        let at = out.count
        out.append(contentsOf: pktBytes)

        let sample = Array(out[(at + Self.shortHdrInner)..<(at + Self.shortHdrInner + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<Self.shortHdrInner {
            out[at + i] ^= mask[i]
        }
        return Data(out)
    }

    public func unwrap(_ wire: Data) throws -> Data {
        let at = isClient ? 1 : (1 + Self.connIDLen)
        guard wire.count >= at + Self.shortHdrInner + Self.shortSample else {
            throw MimicError.notData
        }
        let b = Array(wire)
        guard (b[0] & 0xC0) == 0x40 else {
            throw MimicError.notData
        }
        var out = Array(b[at...])
        let sample = Array(out[Self.shortHdrInner..<(Self.shortHdrInner + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<Self.shortHdrInner {
            out[i] ^= mask[i]
        }
        if !isClient {
            let expected = computeConnID(out)
            var diff: UInt8 = 0
            for i in 0..<Self.connIDLen {
                diff |= expected[i] ^ b[1 + i]
            }
            guard diff == 0 else {
                throw MimicError.notData
            }
        }
        return Data(out)
    }

    public func peekSID(_ wire: Data) -> UInt32? {
        let at = isClient ? 1 : (1 + Self.connIDLen)
        guard wire.count >= at + Self.shortHdrInner + Self.shortSample else { return nil }
        let b = Array(wire)
        guard (b[0] & 0xC0) == 0x40 else { return nil }
        let sample = Array(b[(at + Self.shortHdrInner)..<(at + Self.shortHdrInner + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        var hdr = [UInt8](repeating: 0, count: 5)
        for i in 0..<5 { hdr[i] = b[at + i] ^ mask[i] }
        if !isClient {
            let expected = computeConnID(hdr)
            var diff: UInt8 = 0
            for i in 0..<Self.connIDLen { diff |= expected[i] ^ b[1 + i] }
            guard diff == 0 else { return nil }
        }
        let s0 = UInt32(hdr[0]) << 24
        let s1 = UInt32(hdr[1]) << 16
        let s2 = UInt32(hdr[2]) << 8
        let s3 = UInt32(hdr[3])
        return s0 | s1 | s2 | s3
    }
}

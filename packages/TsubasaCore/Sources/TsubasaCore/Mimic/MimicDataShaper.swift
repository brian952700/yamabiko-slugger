// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Security

/// Asymmetric QUIC short-header data shaper matching `third_party/tsubasa/internal/mimic/shortheader.go` bit-for-bit.
///
/// - Client -> Server (`overhead = 9`): `[0x40|(mask[inner]&0x3F)][ConnID(8B)][pkt[0:inner] XOR mask][pkt[inner:]]`
/// - Server -> Client (`overhead = 1`): `[0x40|(mask[inner]&0x3F)][pkt[0:inner] XOR mask][pkt[inner:]]`
/// - 0-RTT Early (`earlyHeaderLen = 17`, `earlyOverhead = 8`): `[0xD0|(mask[inner]&0x0F)][v1(4)][8][dcid(8)][0][0x4000|len(pkt)][masked][sealed]`
public final class MimicDataShaper: WireShaper, @unchecked Sendable {
    public static let connIDLen = 8
    public static let dataOverheadClient = 1 + connIDLen // 9
    public static let dataOverheadServer = 1
    public static let earlyHeaderLen = 1 + 4 + 1 + connIDLen + 1 + 2 // 17
    public static let earlyOverhead = earlyHeaderLen - dataOverheadClient // 8
    private static let shortSample = 16

    private let hpCipher: AESBlockCipher
    private let cidCipher: AESBlockCipher
    public let isClient: Bool
    private let flow: [UInt8]?
    public let innerLen: Int

    public var overhead: Int {
        isClient ? Self.dataOverheadClient : Self.dataOverheadServer
    }

    public init(psk: Data, isClient: Bool = true, flow: Data? = nil, innerLen: Int = TsubasaCrypto.headerSize) {
        let hpKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: Data("tsubasa quic data hp v1".utf8), length: 16)
        let cidKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: Data("tsubasa quic data cid v1".utf8), length: 16)
        self.hpCipher = AESBlockCipher(key: hpKey)
        self.cidCipher = AESBlockCipher(key: cidKey)
        self.isClient = isClient
        self.flow = flow.map { Array($0.prefix(4)) }
        self.innerLen = innerLen
    }

    private init(hpCipher: AESBlockCipher, cidCipher: AESBlockCipher, isClient: Bool, flow: [UInt8]?, innerLen: Int) {
        self.hpCipher = hpCipher
        self.cidCipher = cidCipher
        self.isClient = isClient
        self.flow = flow
        self.innerLen = innerLen
    }

    /// Returns a copy configured for `Cap312` 8-byte `ShortHeader` packets.
    public func short() -> MimicDataShaper {
        MimicDataShaper(
            hpCipher: hpCipher,
            cidCipher: cidCipher,
            isClient: isClient,
            flow: flow,
            innerLen: TsubasaCrypto.shortHeader
        )
    }

    /// Returns a copy bound to a per-flow 4-byte `flowID` for `CapBack` returning flows.
    public func withFlow(_ flowID: Data) -> MimicDataShaper {
        MimicDataShaper(
            hpCipher: hpCipher,
            cidCipher: cidCipher,
            isClient: isClient,
            flow: Array(flowID.prefix(4)),
            innerLen: innerLen
        )
    }

    /// Derives the 4-byte per-flow discriminator for a `CapBack` returning flow from `psk` and `x25519`.
    public static func flowID(psk: Data, x25519: Data) -> Data {
        var info = Data("tsubasa quic flow|".utf8)
        info.append(x25519)
        return TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: info, length: 4)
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
        return Data(shaper.computeConnID(hdr, flow: nil))
    }

    public static func pathConnID(psk: Data, x25519: Data, sid: UInt32, path: UInt8) -> Data {
        let shaper = MimicDataShaper(psk: psk, isClient: false)
        let fid = Array(flowID(psk: psk, x25519: x25519))
        let hdr: [UInt8] = [
            UInt8(truncatingIfNeeded: sid >> 24),
            UInt8(truncatingIfNeeded: sid >> 16),
            UInt8(truncatingIfNeeded: sid >> 8),
            UInt8(truncatingIfNeeded: sid),
            path,
        ]
        return Data(shaper.computeConnID(hdr, flow: fid))
    }

    public static func isEarly(_ wire: Data) -> Bool {
        guard wire.count > earlyHeaderLen else { return false }
        let base = wire.startIndex
        guard (wire[base] & 0xF0) == 0xD0 else { return false }
        guard wire[base + 1] == 0 && wire[base + 2] == 0 && wire[base + 3] == 0 && wire[base + 4] == 1 else { return false }
        guard wire[base + 5] == UInt8(connIDLen) && wire[base + 6 + connIDLen] == 0 else { return false }
        let lenField = (Int(wire[base + earlyHeaderLen - 2]) << 8) | Int(wire[base + earlyHeaderLen - 1])
        return lenField == (0x4000 | (wire.count - earlyHeaderLen))
    }

    private func computeConnID(_ hdr: [UInt8], flow f: [UInt8]?) -> [UInt8] {
        var block = [UInt8](repeating: 0, count: 16)
        block[0] = hdr[0]
        block[1] = hdr[1]
        block[2] = hdr[2]
        block[3] = hdr[3]
        block[4] = hdr[4] & 0x7F // mask off key-phase bit 63
        if let f, f.count == 4 {
            block[5] = 1
            block[6] = f[0]
            block[7] = f[1]
            block[8] = f[2]
            block[9] = f[3]
            let enc = cidCipher.encryptBlock(block)
            return [f[0], f[1], f[2], f[3], enc[0], enc[1], enc[2], enc[3]]
        }
        let enc = cidCipher.encryptBlock(block)
        return Array(enc.prefix(Self.connIDLen))
    }

    private func isKnownCID(_ cid: ArraySlice<UInt8>, hdr: [UInt8]) -> Bool {
        guard cid.count == Self.connIDLen else { return false }
        let staticCID = computeConnID(hdr, flow: nil)
        let flowCID = computeConnID(hdr, flow: Array(cid.prefix(4)))
        var diffA: UInt8 = 0
        var diffB: UInt8 = 0
        let base = cid.startIndex
        for i in 0..<Self.connIDLen {
            diffA |= staticCID[i] ^ cid[base + i]
            diffB |= flowCID[i] ^ cid[base + i]
        }
        return diffA == 0 || diffB == 0
    }

    public func wrap(_ pkt: Data) -> Data {
        precondition(pkt.count >= innerLen + Self.shortSample, "mimic: data packet shorter than header+tag")
        let pktBytes = Array(pkt)

        var out: [UInt8] = []
        out.reserveCapacity(overhead + pktBytes.count)
        out.append(0) // placeholder for firstByte
        if isClient {
            out.append(contentsOf: computeConnID(pktBytes, flow: flow))
        }
        let at = out.count
        out.append(contentsOf: pktBytes)

        let sample = Array(out[(at + innerLen)..<(at + innerLen + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<innerLen {
            out[at + i] ^= mask[i]
        }
        out[0] = 0x40 | (mask[innerLen] & 0x3F)
        return Data(out)
    }

    /// Wraps a sealed packet as a 0-RTT early-data packet (`0xD0`) behind a `CapBack` returning hello.
    public func wrapEarly(dcid: Data, pkt: Data) -> Data {
        precondition(dcid.count == Self.connIDLen, "mimic: early DCID must be 8 bytes")
        precondition(pkt.count >= innerLen + Self.shortSample, "mimic: early packet shorter than header+tag")
        let pktBytes = Array(pkt)
        var out: [UInt8] = []
        out.reserveCapacity(Self.earlyHeaderLen + pktBytes.count)
        out.append(0) // placeholder
        out.append(contentsOf: [0, 0, 0, 1, UInt8(Self.connIDLen)])
        out.append(contentsOf: dcid)
        out.append(0)
        let lenVal = UInt16(0x4000 | pktBytes.count)
        out.append(UInt8(lenVal >> 8))
        out.append(UInt8(lenVal & 0xFF))
        let at = out.count
        out.append(contentsOf: pktBytes)

        let sample = Array(out[(at + innerLen)..<(at + innerLen + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<innerLen {
            out[at + i] ^= mask[i]
        }
        out[0] = 0xD0 | (mask[innerLen] & 0x0F)
        return Data(out)
    }

    private func headerOffset(_ wire: Data) -> Int {
        guard !wire.isEmpty else { return 0 }
        let at: Int
        if !isClient && Self.isEarly(wire) {
            at = Self.earlyHeaderLen
        } else if (wire[wire.startIndex] & 0xC0) != 0x40 {
            return 0
        } else {
            at = isClient ? 1 : (1 + Self.connIDLen)
        }
        guard wire.count >= at + innerLen + Self.shortSample else { return 0 }
        return at
    }

    public func unwrap(_ wire: Data) throws -> Data {
        let at = headerOffset(wire)
        guard at > 0 else {
            throw MimicError.notData
        }
        let b = Array(wire)
        var out = Array(b[at...])
        let sample = Array(out[innerLen..<(innerLen + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<innerLen {
            out[i] ^= mask[i]
        }
        if at == Self.dataOverheadClient {
            guard isKnownCID(b[1..<at], hdr: out) else {
                throw MimicError.notData
            }
        }
        return Data(out)
    }

    public func peekSID(_ wire: Data) -> UInt32? {
        let at = headerOffset(wire)
        guard at > 0 else { return nil }
        let b = Array(wire)
        let sample = Array(b[(at + innerLen)..<(at + innerLen + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        var hdr = [UInt8](repeating: 0, count: 5)
        for i in 0..<5 { hdr[i] = b[at + i] ^ mask[i] }
        if at == Self.dataOverheadClient {
            guard isKnownCID(b[1..<at], hdr: hdr) else { return nil }
        }
        let s0 = UInt32(hdr[0]) << 24
        let s1 = UInt32(hdr[1]) << 16
        let s2 = UInt32(hdr[2]) << 8
        let s3 = UInt32(hdr[3])
        return s0 | s1 | s2 | s3
    }
}

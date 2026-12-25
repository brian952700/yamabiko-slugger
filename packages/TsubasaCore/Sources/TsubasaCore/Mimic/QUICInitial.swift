// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation

/// RFC 9000 Section 16 QUIC variable-length integer codec.
public enum QUICVarint {
    public static func read(_ bytes: [UInt8], at offset: Int) -> (value: UInt64, length: Int)? {
        guard offset < bytes.count else { return nil }
        let first = bytes[offset]
        let len = 1 << Int(first >> 6)
        guard offset + len <= bytes.count else { return nil }
        var v = UInt64(first & 0x3F)
        for i in 1..<len {
            v = (v << 8) | UInt64(bytes[offset + i])
        }
        return (v, len)
    }

    public static func encodedLength(_ v: UInt64) -> Int {
        if v < (1 << 6) { return 1 }
        if v < (1 << 14) { return 2 }
        if v < (1 << 30) { return 4 }
        return 8
    }

    public static func append(_ out: inout [UInt8], _ v: UInt64, size requestedSize: Int = 0) {
        let size = requestedSize == 0 ? encodedLength(v) : requestedSize
        switch size {
        case 1:
            out.append(UInt8(v & 0x3F))
        case 2:
            out.append(0x40 | UInt8((v >> 8) & 0x3F))
            out.append(UInt8(v & 0xFF))
        case 4:
            out.append(0x80 | UInt8((v >> 24) & 0x3F))
            out.append(UInt8((v >> 16) & 0xFF))
            out.append(UInt8((v >> 8) & 0xFF))
            out.append(UInt8(v & 0xFF))
        default:
            out.append(0xC0 | UInt8((v >> 56) & 0x3F))
            out.append(UInt8((v >> 48) & 0xFF))
            out.append(UInt8((v >> 40) & 0xFF))
            out.append(UInt8((v >> 32) & 0xFF))
            out.append(UInt8((v >> 24) & 0xFF))
            out.append(UInt8((v >> 16) & 0xFF))
            out.append(UInt8((v >> 8) & 0xFF))
            out.append(UInt8(v & 0xFF))
        }
    }
}

/// RFC 9001 QUIC v1 Initial packet protection keys, AEAD, and header protection.
public struct QUICInitialKeys: Sendable {
    public let key: Data
    public let iv: Data
    public let hpKey: Data
    private let symKey: SymmetricKey
    private let hpCipher: AESBlockCipher

    public init(key: Data, iv: Data, hpKey: Data) {
        self.key = key
        self.iv = iv
        self.hpKey = hpKey
        self.symKey = SymmetricKey(data: key)
        self.hpCipher = AESBlockCipher(key: hpKey)
    }

    public func headerMask(sample: [UInt8]) -> [UInt8] {
        let enc = hpCipher.encryptBlock(sample)
        return Array(enc.prefix(5))
    }

    static func headerMask(hpCipher: AESBlockCipher, sample: [UInt8]) -> [UInt8] {
        let enc = hpCipher.encryptBlock(sample)
        return Array(enc.prefix(5))
    }

    private func nonceBytes(pn: UInt64) -> [UInt8] {
        var n = Array(iv)
        for i in 0..<8 {
            n[4 + i] ^= UInt8(truncatingIfNeeded: pn >> UInt64((7 - i) * 8))
        }
        return n
    }

    public func seal(header: Data, pnLen: Int, pn: UInt64, payload: Data) throws -> Data {
        guard pnLen >= 1 && pnLen <= 4 && header.count >= 1 + pnLen else {
            throw MimicError.protocolError("bad packet number length")
        }
        guard pnLen + payload.count + 16 >= 20 else {
            throw MimicError.shortPacket
        }
        let nonce = try AES.GCM.Nonce(data: nonceBytes(pn: pn))
        let sealed = try AES.GCM.seal(payload, using: symKey, nonce: nonce, authenticating: header)

        var out = Array(header)
        out.reserveCapacity(header.count + sealed.ciphertext.count + 16)
        out.append(contentsOf: sealed.ciphertext)
        out.append(contentsOf: sealed.tag)

        let pnOff = header.count - pnLen
        let sample = Array(out[(pnOff + 4)..<(pnOff + 20)])
        let mask = headerMask(sample: sample)
        if (out[0] & 0x80) != 0 {
            out[0] ^= (mask[0] & 0x0F)
        } else {
            out[0] ^= (mask[0] & 0x1F)
        }
        for i in 0..<pnLen {
            out[pnOff + i] ^= mask[1 + i]
        }
        return Data(out)
    }

    public func open(packet: Data, pnOff: Int, largest: Int64 = -1) throws -> (header: Data, pn: UInt64, payload: Data) {
        let b = Array(packet)
        guard pnOff >= 1 && b.count >= pnOff + 20 else {
            throw MimicError.shortPacket
        }
        let sample = Array(b[(pnOff + 4)..<(pnOff + 20)])
        let mask = headerMask(sample: sample)
        var first = b[0]
        if (first & 0x80) != 0 {
            first ^= (mask[0] & 0x0F)
        } else {
            first ^= (mask[0] & 0x1F)
        }
        let pnLen = Int(first & 0x03) + 1
        guard b.count >= pnOff + pnLen + 16 else {
            throw MimicError.shortPacket
        }

        var hdr = Array(b[0..<(pnOff + pnLen)])
        hdr[0] = first
        var truncated: UInt64 = 0
        for i in 0..<pnLen {
            hdr[pnOff + i] ^= mask[1 + i]
            truncated = (truncated << 8) | UInt64(hdr[pnOff + i])
        }
        let pn = Self.decodePacketNumber(largest: largest, truncated: truncated, bits: pnLen * 8)
        let nonce = try AES.GCM.Nonce(data: nonceBytes(pn: pn))
        let ctStart = pnOff + pnLen
        let tagStart = b.count - 16
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: b[ctStart..<tagStart], tag: b[tagStart..<b.count])
        let plain: Data
        do {
            plain = try AES.GCM.open(box, using: symKey, authenticating: hdr)
        } catch {
            throw MimicError.protectionFailed
        }
        return (Data(hdr), pn, plain)
    }

    public static func decodePacketNumber(largest: Int64, truncated: UInt64, bits: Int) -> UInt64 {
        let expected = UInt64(bitPattern: largest + 1)
        let win: UInt64 = 1 << UInt64(bits)
        let hwin = win / 2
        let mask = win - 1
        let candidate = (expected & ~mask) | truncated
        let maxPN: UInt64 = (1 << 62) - win
        if candidate + hwin <= expected && candidate < maxPN {
            return candidate + win
        }
        if candidate > expected + hwin && candidate >= win {
            return candidate - win
        }
        return candidate
    }
}

public struct QUICInitialSecrets: Sendable {
    public static let initialSaltV1 = Data([
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A,
    ])

    public let initialSecret: Data
    public let client: QUICInitialKeys
    public let server: QUICInitialKeys

    public static func expandLabel(secret: Data, label: String, length: Int) -> Data {
        let full = Array(("tls13 " + label).utf8)
        var info: [UInt8] = []
        info.reserveCapacity(4 + full.count)
        FrameCodec.appendBE16(&info, UInt16(length))
        info.append(UInt8(full.count))
        info.append(contentsOf: full)
        info.append(0)
        return TsubasaCrypto.hkdfExpandSHA256(prk: secret, info: Data(info), length: length)
    }

    public static func derive(dcid: Data) -> QUICInitialSecrets {
        let initSec = TsubasaCrypto.hkdfExtractSHA256(secret: dcid, salt: initialSaltV1)
        func keysFor(_ label: String) -> QUICInitialKeys {
            let dirSec = expandLabel(secret: initSec, label: label, length: 32)
            let k = expandLabel(secret: dirSec, label: "quic key", length: 16)
            let iv = expandLabel(secret: dirSec, label: "quic iv", length: 12)
            let hp = expandLabel(secret: dirSec, label: "quic hp", length: 16)
            return QUICInitialKeys(key: k, iv: iv, hpKey: hp)
        }
        return QUICInitialSecrets(
            initialSecret: initSec,
            client: keysFor("client in"),
            server: keysFor("server in")
        )
    }
}

public struct QUICInitialHeader: Sendable {
    public let dcid: Data
    public let scid: Data
    public let token: Data
    public let pnOffset: Int
    public let end: Int

    public static func parse(_ data: Data) throws -> QUICInitialHeader {
        let b = Array(data)
        guard b.count >= 7 else { throw MimicError.shortPacket }
        let ver0 = UInt32(b[1]) << 24
        let ver1 = UInt32(b[2]) << 16
        let ver2 = UInt32(b[3]) << 8
        let ver3 = UInt32(b[4])
        let version = ver0 | ver1 | ver2 | ver3
        guard (b[0] & 0xF0) == 0xC0 && version == 1 else {
            throw MimicError.notInitial
        }
        var p = 5
        let dcidLen = Int(b[p])
        guard dcidLen <= 20 else { throw MimicError.notInitial }
        p += 1
        guard p + dcidLen <= b.count else { throw MimicError.shortPacket }
        let dcid = Data(b[p..<(p + dcidLen)])
        p += dcidLen

        guard p < b.count else { throw MimicError.shortPacket }
        let scidLen = Int(b[p])
        guard scidLen <= 20 else { throw MimicError.notInitial }
        p += 1
        guard p + scidLen <= b.count else { throw MimicError.shortPacket }
        let scid = Data(b[p..<(p + scidLen)])
        p += scidLen

        guard let (tokLen, tn) = QUICVarint.read(b, at: p), tokLen <= UInt64(b.count) else {
            throw MimicError.shortPacket
        }
        p += tn
        guard p + Int(tokLen) <= b.count else { throw MimicError.shortPacket }
        let token = Data(b[p..<(p + Int(tokLen))])
        p += Int(tokLen)

        guard let (length, ln) = QUICVarint.read(b, at: p), length <= UInt64(b.count) else {
            throw MimicError.shortPacket
        }
        p += ln
        let end = p + Int(length)
        guard end <= b.count && Int(length) >= 20 else {
            throw MimicError.shortPacket
        }
        return QUICInitialHeader(dcid: dcid, scid: scid, token: token, pnOffset: p, end: end)
    }
}

public enum QUICFrameType {
    public static let padding: UInt64 = 0x00
    public static let ping: UInt64 = 0x01
    public static let ack: UInt64 = 0x02
    public static let ackECN: UInt64 = 0x03
    public static let crypto: UInt64 = 0x06
    public static let connectionClose: UInt64 = 0x1C
}

public struct QUICFrame: Sendable {
    public let type: UInt64
    public var offset: UInt64 = 0
    public var data: Data = Data()

    public static func parseAll(_ payload: Data) throws -> [QUICFrame] {
        let b = Array(payload)
        var i = 0
        var out: [QUICFrame] = []
        while i < b.count {
            guard let (t, tn) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }
            i += tn
            var f = QUICFrame(type: t)
            switch t {
            case QUICFrameType.padding:
                while i < b.count && b[i] == 0 { i += 1 }
            case QUICFrameType.ping:
                break
            case QUICFrameType.ack, QUICFrameType.ackECN:
                guard let (_, n1) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n1
                guard let (_, n2) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n2
                guard let (count, n3) = QUICVarint.read(b, at: i), count <= UInt64(b.count) else { throw MimicError.badFrame }; i += n3
                guard let (_, n4) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n4
                for _ in 0..<Int(count) {
                    guard let (_, g) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += g
                    guard let (_, l) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += l
                }
                if t == QUICFrameType.ackECN {
                    for _ in 0..<3 {
                        guard let (_, n) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n
                    }
                }
            case QUICFrameType.crypto:
                guard let (off, n1) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n1
                guard let (len, n2) = QUICVarint.read(b, at: i), len <= UInt64(b.count - i) else { throw MimicError.badFrame }; i += n2
                f.offset = off
                f.data = Data(b[i..<(i + Int(len))])
                i += Int(len)
            case QUICFrameType.connectionClose:
                guard let (_, n1) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n1
                guard let (_, n2) = QUICVarint.read(b, at: i) else { throw MimicError.badFrame }; i += n2
                guard let (len, n3) = QUICVarint.read(b, at: i), len <= UInt64(b.count - i) else { throw MimicError.badFrame }; i += n3
                i += Int(len)
            default:
                throw MimicError.badFrame
            }
            out.append(f)
        }
        return out
    }

    public static func appendCrypto(_ out: inout [UInt8], offset: UInt64, data: ArraySlice<UInt8>, offSize: Int = 0, lenSize: Int = 2) {
        out.append(UInt8(QUICFrameType.crypto))
        QUICVarint.append(&out, offset, size: offSize)
        QUICVarint.append(&out, UInt64(data.count), size: lenSize)
        out.append(contentsOf: data)
    }
}

public struct QUICCryptoStream: Sendable {
    public static let maxBytes = 64 * 1024
    private var parts: [(off: UInt64, data: [UInt8])] = []

    public init() {}

    @discardableResult
    public mutating func add(offset: UInt64, data: Data) -> Bool {
        if offset > UInt64(Self.maxBytes) || UInt64(data.count) > UInt64(Self.maxBytes) - offset {
            return false
        }
        parts.append((offset, Array(data)))
        return true
    }

    public func contiguous() -> Data {
        let sorted = parts.sorted { $0.off < $1.off }
        var out: [UInt8] = []
        for p in sorted {
            if p.off > UInt64(out.count) { break }
            let end = p.off + UInt64(p.data.count)
            if end > UInt64(out.count) {
                let skip = out.count - Int(p.off)
                out.append(contentsOf: p.data[skip...])
            }
        }
        return Data(out)
    }
}

public enum QUICInitialAssembler {
    public static let chaffReserve = 64

    public static func chaffShare(room: Int) -> Int {
        room - chaffReserve
    }

    public static func initialHeaderOverhead(dcidLen: Int, scidLen: Int, tokenLen: Int = 0) -> Int {
        1 + 4 + 1 + dcidLen + 1 + scidLen + QUICVarint.encodedLength(UInt64(tokenLen)) + tokenLen + 2 + 1
    }

    public static func buildInitialHeader(dcid: Data, scid: Data, token: Data = Data(), payloadLen: Int, pn: UInt64) -> Data {
        var h: [UInt8] = [0xC0, 0, 0, 0, 1]
        h.append(UInt8(dcid.count))
        h.append(contentsOf: dcid)
        h.append(UInt8(scid.count))
        h.append(contentsOf: scid)
        QUICVarint.append(&h, UInt64(token.count))
        if !token.isEmpty {
            h.append(contentsOf: token)
        }
        QUICVarint.append(&h, UInt64(payloadLen), size: 2)
        h.append(UInt8(truncatingIfNeeded: pn))
        return Data(h)
    }

    public static func chaffPayload(piece: [UInt8], offset: Int, room: Int) -> Data {
        precondition(piece.count <= chaffShare(room: room))
        var nFrames = Int.random(in: 3...10)
        nFrames = min(nFrames, piece.count)
        let nPings = Int.random(in: 2...8)

        var cuts = Set<Int>()
        if nFrames > 1 {
            while cuts.count < nFrames - 1 {
                cuts.insert(Int.random(in: 1..<piece.count))
            }
        }
        var at: [Int] = [0]
        at.append(contentsOf: cuts.sorted())
        at.append(piece.count)

        var frames: [[UInt8]] = []
        var used = 0
        for i in 0..<(at.count - 1) {
            if at[i] == at[i + 1] { continue }
            var f: [UInt8] = []
            QUICFrame.appendCrypto(&f, offset: UInt64(offset + at[i]), data: piece[at[i]..<at[i + 1]], offSize: 0, lenSize: 2)
            frames.append(f)
            used += f.count
        }
        for _ in 0..<nPings {
            frames.append([UInt8(QUICFrameType.ping)])
            used += 1
        }
        frames.shuffle()

        var payload: [UInt8] = []
        payload.reserveCapacity(room)
        var padLeft = room - used
        for (i, f) in frames.enumerated() {
            if padLeft > 0 && i > 0 && Bool.random() {
                let run = Int.random(in: 0...padLeft)
                if run > 0 {
                    payload.append(contentsOf: repeatElement(UInt8(0), count: run))
                    padLeft -= run
                }
            }
            payload.append(contentsOf: f)
        }
        if padLeft > 0 {
            payload.append(contentsOf: repeatElement(UInt8(0), count: padLeft))
        }
        return Data(payload)
    }

    public static func assembleClientInitial(
        secrets: QUICInitialSecrets,
        hello: Data,
        dcid: Data,
        scid: Data = Data(),
        token: Data = Data(),
        datagramSize: Int = MimicConstants.defaultDatagramSize,
        firstPacket: UInt64 = 1,
        useChaff: Bool = true
    ) throws -> [Data] {
        guard datagramSize >= 1200 else {
            throw MimicError.protocolError("DatagramSize below 1200")
        }
        guard dcid.count <= 20 && scid.count <= 20 else {
            throw MimicError.protocolError("CID too long")
        }
        let overhead = initialHeaderOverhead(dcidLen: dcid.count, scidLen: scid.count, tokenLen: token.count)
        let room = datagramSize - overhead - 16
        guard room >= 64 else {
            throw MimicError.protocolError("DatagramSize too small")
        }
        let stream = Array(hello)
        guard stream.count <= QUICCryptoStream.maxBytes else {
            throw MimicError.protocolError("hello exceeds stream bound")
        }

        let maxDatagrams = stream.count / (room - 16) + 2
        var out: [Data] = []
        var off = 0
        var pn = firstPacket
        var first = true
        while first || off < stream.count {
            first = false
            guard out.count < maxDatagrams else {
                throw MimicError.protocolError("flight did not finish")
            }
            let frames: Data
            if useChaff {
                let take = min(chaffShare(room: room), stream.count - off)
                frames = chaffPayload(piece: Array(stream[off..<(off + take)]), offset: off, room: room)
                off += take
            } else {
                var f: [UInt8] = []
                let cryptoHdr = 1 + QUICVarint.encodedLength(UInt64(off)) + 2
                let take = max(0, min(room - cryptoHdr, stream.count - off))
                if take > 0 {
                    QUICFrame.appendCrypto(&f, offset: UInt64(off), data: stream[off..<(off + take)], offSize: 0, lenSize: 2)
                    off += take
                }
                if f.count < room {
                    f.append(contentsOf: repeatElement(UInt8(0), count: room - f.count))
                }
                frames = Data(f)
            }
            let hdr = buildInitialHeader(dcid: dcid, scid: scid, token: token, payloadLen: 1 + frames.count + 16, pn: pn)
            let pkt = try secrets.client.seal(header: hdr, pnLen: 1, pn: pn, payload: frames)
            guard pkt.count == datagramSize else {
                throw MimicError.protocolError("assembled datagram size mismatch")
            }
            out.append(pkt)
            pn += 1
        }
        return out
    }

    public static func buildSingleInitialPacket(
        keys: QUICInitialKeys,
        dcid: Data,
        scid: Data,
        pn: UInt64,
        frames: Data,
        size: Int
    ) throws -> Data {
        let room = size - initialHeaderOverhead(dcidLen: dcid.count, scidLen: scid.count) - 16
        guard room >= frames.count && room >= 4 else {
            throw MimicError.protocolError("Initial packet size too small for frames")
        }
        var padded = Data(capacity: room)
        padded.append(frames)
        if room > frames.count {
            padded.append(Data(count: room - frames.count))
        }
        let hdr = buildInitialHeader(dcid: dcid, scid: scid, payloadLen: 1 + padded.count + 16, pn: pn)
        let pkt = try keys.seal(header: hdr, pnLen: 1, pn: pn, payload: padded)
        guard pkt.count == size else {
            throw MimicError.protocolError("Initial packet size mismatch")
        }
        return pkt
    }

    public static func openInitial(
        datagrams: [Data],
        keyedDCID: Data?,
        useServerKeys: Bool
    ) throws -> (stream: Data, dcid: Data, scid: Data, largestPN: UInt64) {
        var cs = QUICCryptoStream()
        var keys: QUICInitialKeys? = nil
        var hdrDCID = Data()
        var hdrSCID = Data()
        var largest: UInt64 = 0

        for d in datagrams {
            var off = 0
            while off < d.count {
                let slice = Data(d[d.startIndex.advanced(by: off)..<d.endIndex])
                let h = try QUICInitialHeader.parse(slice)
                if keys == nil {
                    hdrDCID = h.dcid
                    hdrSCID = h.scid
                    let sec = QUICInitialSecrets.derive(dcid: keyedDCID ?? h.dcid)
                    keys = useServerKeys ? sec.server : sec.client
                }
                let pkt = Data(slice[slice.startIndex..<slice.startIndex.advanced(by: h.end)])
                let (_, pn, payload) = try keys!.open(packet: pkt, pnOff: h.pnOffset, largest: -1)
                if pn > largest { largest = pn }
                let frames = try QUICFrame.parseAll(payload)
                for f in frames where f.type == QUICFrameType.crypto {
                    cs.add(offset: f.offset, data: f.data)
                }
                off += h.end
            }
        }
        return (cs.contiguous(), hdrDCID, hdrSCID, largest)
    }
}

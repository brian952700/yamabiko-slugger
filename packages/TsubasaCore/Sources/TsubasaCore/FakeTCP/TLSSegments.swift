// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Fake-TCP `-look` TLS 1.3 segment handshake (`SegClient`) and 5-byte `RecordShaper`,
/// matching `third_party/tsubasa/internal/mimic/tlsseg.go` bit-for-bit.
public enum TLSSegmentsConstants {
    public static let tlsSegmentMax = 1400
    public static let recordOverhead = MimicTLSRecord.headerLen // 5
}

/// Client-side Fake-TCP `-look` Chrome 158 TLS 1.3 segment handshake (`SegClient`).
public final class TLSSegClient {
    private let psk: Data
    private let hi: HybridInitiator
    private let ch: ClientHello
    public let helloSegments: [Data]
    private var suite: UInt16 = 0

    public static func start(
        psk: Data,
        serverName: String,
        caps: UInt64 = TsubasaCrypto.allCapabilities,
        pathJoin: PathJoin? = nil
    ) throws -> (client: TLSSegClient, segments: [Data]) {
        let hi = try HybridInitiator(psk: psk, caps: caps, pathJoin: pathJoin)
        let payloadLen = MimicConstants.echPayloadLens.randomElement() ?? 176
        let initMsg = try hi.makeInit(sealedLen: payloadLen - MimicConstants.echNonceLen)

        let random = TsubasaCrypto.randomBytes(32)
        let sessionID = TsubasaCrypto.randomBytes(32)
        let enc = TsubasaCrypto.randomBytes(32)
        let cfg = TsubasaCrypto.randomBytes(1)[0]

        var echPayload = Data(capacity: initMsg.nonce.count + initMsg.sealed.count)
        echPayload.append(initMsg.nonce)
        echPayload.append(initMsg.sealed)
        var hybridKey = Data(capacity: initMsg.kemKey.count + initMsg.x25519.count)
        hybridKey.append(initMsg.kemKey)
        hybridKey.append(initMsg.x25519)

        let hello = try ChromeTemplates.tls.build(ClientHelloFill(
            random: random,
            sessionID: sessionID,
            serverName: serverName,
            hybridKey: hybridKey,
            x25519Key: initMsg.x25519,
            echPayload: ChromeTemplates.echBody(config: cfg, enc: enc, payload: echPayload)
        ))
        let (ch, _) = try ClientHello.parse(hello)
        let record = MimicTLSRecord.build(type: MimicTLSRecord.handshake, version: 0x0301, body: hello)

        var segs: [Data] = []
        var off = 0
        while off < record.count {
            let take = min(TLSSegmentsConstants.tlsSegmentMax, record.count - off)
            segs.append(Data(record[record.startIndex.advanced(by: off)..<record.startIndex.advanced(by: off + take)]))
            off += take
        }
        let cli = TLSSegClient(psk: psk, hi: hi, ch: ch, helloSegments: segs)
        return (cli, segs)
    }

    private init(psk: Data, hi: HybridInitiator, ch: ClientHello, helloSegments: [Data]) {
        self.psk = psk
        self.hi = hi
        self.ch = ch
        self.helloSegments = helloSegments
    }

    public func receive(_ seg: Data) throws -> TsubasaSession? {
        guard let (typ, body, rest) = Self.cutRecord(seg), typ == MimicTLSRecord.handshake else {
            return nil
        }
        guard let (sh, consumed) = try? ServerHello.parse(body),
              consumed == body.count,
              (try? ServerHello.check(clientHello: ch, serverHello: sh)) != nil,
              let ks = sh.serverKeyShare(),
              ks.group == MimicConstants.groupX25519MLKEM768,
              ks.key.count == MimicConstants.hybridServerShareLen else {
            return nil
        }
        let ct = Data(ks.key.prefix(TsubasaCrypto.hybridKEMCipherSize))
        let ephS = Data(ks.key.suffix(MimicConstants.x25519ShareLen))

        let rem = Array(rest)
        var off = 0
        while rem.count - off > MimicTLSRecord.headerLen {
            let rType = rem[off]
            let verMajor = rem[off + 1]
            let size = (Int(rem[off + 3]) << 8) | Int(rem[off + 4])
            guard verMajor == 3 && size > 0 else { return nil }
            let bodyStart = off + MimicTLSRecord.headerLen
            let bodyEnd = min(rem.count, bodyStart + size)
            let recBody = Data(rem[bodyStart..<bodyEnd])
            off = bodyEnd
            if rType != MimicTLSRecord.applicationData || recBody.count < MimicTLSRecord.replyMin {
                continue
            }
            let reply = HybridReply(
                x25519: ephS,
                kemCipher: ct,
                nonce: Data(recBody.prefix(MimicConstants.echNonceLen)),
                sealed: Data(recBody.dropFirst(MimicConstants.echNonceLen))
            )
            do {
                let sess = try hi.finish(reply: reply)
                self.suite = sh.suite
                return sess
            } catch TsubasaCryptoError.authFailed, TsubasaCryptoError.shortPacket {
                continue
            }
        }
        return nil
    }

    public func finished() -> Data {
        let fin = TsubasaCrypto.randomBytes(MimicConstants.tlsFinishedLen(suite: suite))
        var out = MimicTLSRecord.build(type: MimicTLSRecord.changeCipherSpec, version: 0x0303, body: Data([1]))
        out.append(MimicTLSRecord.build(type: MimicTLSRecord.applicationData, version: 0x0303, body: fin))
        return out
    }

    static func cutRecord(_ data: Data) -> (type: UInt8, body: Data, rest: Data)? {
        let b = Array(data)
        guard b.count >= MimicTLSRecord.headerLen, b[1] == 3 else { return nil }
        let size = (Int(b[3]) << 8) | Int(b[4])
        guard size > 0 && MimicTLSRecord.headerLen + size <= b.count else { return nil }
        let body = Data(b[MimicTLSRecord.headerLen..<(MimicTLSRecord.headerLen + size)])
        let rest = Data(b[(MimicTLSRecord.headerLen + size)...])
        return (b[0], body, rest)
    }
}

/// 5-byte TLS ApplicationData record shaper for Fake-TCP `-look`, matching Go `mimic.RecordShaper` bit-for-bit.
public final class FakeTCPRecordShaper: WireShaper, @unchecked Sendable {
    public static let overhead = TLSSegmentsConstants.recordOverhead // 5
    private static let shortSample = 16

    private let hpCipher: AESBlockCipher
    public let innerLen: Int
    public var overhead: Int { Self.overhead }

    public init(psk: Data, innerLen: Int = TsubasaCrypto.headerSize) {
        let k = TsubasaCrypto.hkdfExpandSHA256(
            prk: psk,
            info: Data("tsubasa tls record hp v1".utf8),
            length: 16
        )
        self.hpCipher = AESBlockCipher(key: k)
        self.innerLen = innerLen
    }

    private init(hpCipher: AESBlockCipher, innerLen: Int) {
        self.hpCipher = hpCipher
        self.innerLen = innerLen
    }

    /// Returns a `Cap312` short-header variant masking only the 8-byte `ShortHeader` (`RecordShaper.Short()`).
    public func short() -> FakeTCPRecordShaper {
        FakeTCPRecordShaper(hpCipher: hpCipher, innerLen: TsubasaCrypto.shortHeader)
    }

    public func wrap(_ pkt: Data) -> Data {
        precondition(pkt.count >= innerLen + Self.shortSample, "faketcp: packet too short for RecordShaper")
        var body = Array(pkt)
        let sample = Array(body[innerLen..<(innerLen + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<innerLen {
            body[i] ^= mask[i]
        }
        return MimicTLSRecord.build(type: MimicTLSRecord.applicationData, version: 0x0303, body: Data(body))
    }

    public func unwrap(_ wire: Data) throws -> Data {
        guard let (typ, body, rest) = TLSSegClient.cutRecord(wire),
              rest.isEmpty,
              typ == MimicTLSRecord.applicationData,
              body.count >= innerLen + Self.shortSample else {
            throw MimicError.notData
        }
        var out = Array(body)
        let sample = Array(out[innerLen..<(innerLen + Self.shortSample)])
        let mask = hpCipher.encryptBlock(sample)
        for i in 0..<innerLen {
            out[i] ^= mask[i]
        }
        return Data(out)
    }

    /// Extracts the 4-byte session ID without unmasking the rest of the header.
    public func peekSID(_ wire: Data) -> UInt32? {
        guard let (typ, body, rest) = TLSSegClient.cutRecord(wire),
              rest.isEmpty,
              typ == MimicTLSRecord.applicationData,
              body.count >= innerLen + Self.shortSample else {
            return nil
        }
        let b = Array(body)
        let mask = hpCipher.encryptBlock(Array(b[innerLen..<(innerLen + Self.shortSample)]))
        let s0 = UInt32(b[0] ^ mask[0]) << 24
        let s1 = UInt32(b[1] ^ mask[1]) << 16
        let s2 = UInt32(b[2] ^ mask[2]) << 8
        let s3 = UInt32(b[3] ^ mask[3])
        return s0 | s1 | s2 | s3
    }
}

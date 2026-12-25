// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Security

/// Chrome 158 QUIC 1-RTT hybrid handshake (`third_party/tsubasa/internal/mimic/carrier.go`)
/// and raw TCP Chrome 158 TLS 1.3 mimicry (`third_party/tsubasa/internal/mimic/tlslook.go`).
public struct MimicShape: Sendable {
    public var datagram: Int
    public var filler: Int

    public static let `default` = MimicShape(datagram: MimicConstants.defaultDatagramSize, filler: 0)

    public init(datagram: Int = MimicConstants.defaultDatagramSize, filler: Int = 0) {
        self.datagram = datagram
        self.filler = filler
    }
}

public final class MimicClientHandshake {
    private static let maxHeldInitials = 8
    private static let maxHeldHandshake = 16

    private let psk: Data
    private let shape: MimicShape
    public let dcid: Data
    private let token: Data
    public let isReturning: Bool
    public let hello: Data
    private let ch: ClientHello
    public let x25519: Data
    private let hybrid: HybridInitiator
    private var nextPN: UInt64 = 1

    private var serverSCID: Data = Data()
    private var serverPN: UInt64 = 0
    private var suite: UInt16 = 0
    private var hpCipher: AESBlockCipher?

    private var heldInitials: [Data] = []
    private var heldHandshake: [Data] = []

    /// Reports, after `receive(_:)` succeeds on a `PathJoin(back: true)` returning handshake,
    /// that the server no longer holds the session (`fieldHere == 0`).
    public var isGone: Bool { hybrid.isGone }

    public static func start(
        psk: Data,
        serverName: String,
        caps: UInt64 = TsubasaCrypto.allCapabilities | TsubasaCrypto.capBack,
        shape: MimicShape = .default,
        pathJoin: PathJoin? = nil,
        returns: Bool = false
    ) throws -> (handshake: MimicClientHandshake, flight: [Data]) {
        let hi = try HybridInitiator(psk: psk, caps: caps, pathJoin: pathJoin)
        let payloadLen = MimicConstants.echPayloadLens.randomElement() ?? 176
        let initMsg = try hi.makeInit(sealedLen: payloadLen - MimicConstants.echNonceLen)

        let random = TsubasaCrypto.randomBytes(32)
        let enc = TsubasaCrypto.randomBytes(32)
        let cfg = TsubasaCrypto.randomBytes(1)[0]
        let dcid = TsubasaCrypto.randomBytes(8)

        var ticket: Data? = nil
        var token = Data()
        if returns {
            let (ticketLen, tokenLen) = ChromeTemplates.givenBefore(serverName: serverName)
            ticket = TsubasaCrypto.randomBytes(ticketLen)
            if tokenLen > 0 {
                token = TsubasaCrypto.randomBytes(tokenLen)
            }
        }

        var echPayload = Data(capacity: initMsg.nonce.count + initMsg.sealed.count)
        echPayload.append(initMsg.nonce)
        echPayload.append(initMsg.sealed)

        var hybridKey = Data(capacity: initMsg.kemKey.count + initMsg.x25519.count)
        hybridKey.append(initMsg.kemKey)
        hybridKey.append(initMsg.x25519)

        let hello = try ChromeTemplates.quic.build(ClientHelloFill(
            random: random,
            sessionID: Data(),
            serverName: serverName,
            hybridKey: hybridKey,
            x25519Key: initMsg.x25519,
            quicParams: ChromeTemplates.chromeTransportParams(),
            echPayload: ChromeTemplates.echBody(config: cfg, enc: enc, payload: echPayload),
            ticket: ticket,
            early: returns
        ))
        let (ch, _) = try ClientHello.parse(hello)
        let hs = MimicClientHandshake(
            psk: psk,
            shape: shape,
            dcid: dcid,
            token: token,
            isReturning: returns,
            hello: hello,
            ch: ch,
            x25519: initMsg.x25519,
            hybrid: hi
        )
        let flight = try hs.resend()
        return (hs, flight)
    }

    private init(
        psk: Data,
        shape: MimicShape,
        dcid: Data,
        token: Data,
        isReturning: Bool,
        hello: Data,
        ch: ClientHello,
        x25519: Data,
        hybrid: HybridInitiator
    ) {
        self.psk = psk
        self.shape = shape
        self.dcid = dcid
        self.token = token
        self.isReturning = isReturning
        self.hello = hello
        self.ch = ch
        self.x25519 = x25519
        self.hybrid = hybrid
    }

    /// Re-emits the same ClientHello with incremented packet numbers and fresh chaff layout.
    public func resend() throws -> [Data] {
        let secrets = QUICInitialSecrets.derive(dcid: dcid)
        let flight = try QUICInitialAssembler.assembleClientInitial(
            secrets: secrets,
            hello: hello,
            dcid: dcid,
            token: token,
            datagramSize: shape.datagram,
            firstPacket: nextPN,
            useChaff: true
        )
        nextPN += UInt64(flight.count)
        return flight
    }

    /// Wraps a sealed data packet as a QUIC v1 0-RTT (`0xD0`) early-data packet sent behind a returning hello.
    public func early(shaper: MimicDataShaper, packet: Data) -> Data {
        shaper.wrapEarly(dcid: dcid, pkt: packet)
    }

    /// Builds a per-flow `MimicDataShaper` carrying `flowID(psk, x25519)` for a returning `CapBack` flow.
    public func flowShaper(short: Bool = false) -> MimicDataShaper {
        let base = MimicDataShaper(psk: psk, isClient: true).withFlow(MimicDataShaper.flowID(psk: psk, x25519: x25519))
        return short ? base.short() : base
    }

    /// Feeds one datagram from the server (possibly coalesced Initial + Handshake packets).
    /// Returns the upgraded phase-1 `TsubasaSession` once authenticated, `nil` if more packets are needed,
    /// or throws an authenticated refusal error (e.g. `TsubasaCryptoError.unsupportedVersion`).
    public func receive(_ datagram: Data) throws -> TsubasaSession? {
        var added = false
        var off = 0
        let total = datagram.count
        while off < total {
            let slice = Data(datagram[datagram.startIndex.advanced(by: off)..<datagram.endIndex])
            let first = slice[slice.startIndex]
            var end = 0
            switch first & 0xF0 {
            case 0xC0:
                if let h = try? QUICInitialHeader.parse(slice) {
                    end = h.end
                    let pkt = Data(slice.prefix(end))
                    Self.holdUnique(&heldInitials, pkt, bound: Self.maxHeldInitials)
                }
            case 0xE0:
                if let h = try? Self.parseHandshakeHeader(slice) {
                    end = h.end
                    let pkt = Data(slice.prefix(end))
                    Self.holdUnique(&heldHandshake, pkt, bound: Self.maxHeldHandshake)
                }
            default:
                break
            }
            if end == 0 { break }
            added = true
            off += end
        }
        guard added else { return nil }

        var kept: [Data] = []
        for initPkt in heldInitials {
            let (sess, keep) = try tryComplete(initialPacket: initPkt)
            if let sess {
                return sess
            }
            if keep {
                kept.append(initPkt)
            }
        }
        heldInitials = kept
        return nil
    }

    /// Cosmetic client SecondFlight (Initial ACK + Handshake ACK coalesced, plus Handshake Finished).
    public func secondFlight() throws -> [Data] {
        guard let hpCipher else { return [] }
        let secrets = QUICInitialSecrets.derive(dcid: dcid)
        var ack: [UInt8] = [UInt8(QUICFrameType.ack)]
        QUICVarint.append(&ack, serverPN)
        ack.append(contentsOf: [0, 0, 0])

        let hdrLen = Self.handshakeHeaderLen(dcidLen: serverSCID.count, scidLen: 0)
        let ackBody = TsubasaCrypto.randomBytes(8 + Int.random(in: 0..<12) + 16)
        let hsAck = try Self.buildHandshakePacket(
            hpCipher: hpCipher,
            dcid: serverSCID,
            scid: Data(),
            pn: 0,
            payload: ackBody,
            size: hdrLen + ackBody.count
        )
        let initPkt = try QUICInitialAssembler.buildSingleInitialPacket(
            keys: secrets.client,
            dcid: serverSCID,
            scid: Data(),
            pn: nextPN,
            frames: Data(ack),
            size: shape.datagram - hsAck.count
        )
        nextPN += 1

        let finBody = TsubasaCrypto.randomBytes(4 + MimicConstants.tlsFinishedLen(suite: suite) - 1)
        let finPkt = try Self.buildHandshakePacket(
            hpCipher: hpCipher,
            dcid: serverSCID,
            scid: Data(),
            pn: 1,
            payload: finBody,
            size: hdrLen + finBody.count
        )
        var d1 = Data(capacity: initPkt.count + hsAck.count)
        d1.append(initPkt)
        d1.append(hsAck)
        return [d1, finPkt]
    }

    private func tryComplete(initialPacket: Data) throws -> (session: TsubasaSession?, keep: Bool) {
        guard let opened = try? QUICInitialAssembler.openInitial(datagrams: [initialPacket], keyedDCID: dcid, useServerKeys: true) else {
            return (nil, false)
        }
        let stream = Array(opened.stream)
        guard stream.count >= 4, stream[0] == 2 else {
            return (nil, false)
        }
        let bodyLen = (Int(stream[1]) << 16) | (Int(stream[2]) << 8) | Int(stream[3])
        let missing = (4 + bodyLen) - stream.count
        guard missing >= 0 && missing <= MimicConstants.helloTail else {
            return (nil, false)
        }

        let tailMask = Array(Self.helloTailMask(psk: psk, ephC: x25519))
        for hsPkt in heldHandshake {
            guard hsPkt.count >= MimicConstants.helloTail else { continue }
            let hsBytes = Array(hsPkt)
            var fullHello = stream
            if missing > 0 {
                let tailStart = MimicConstants.helloTail - missing
                let hsTailBase = hsBytes.count - MimicConstants.helloTail
                for i in tailStart..<MimicConstants.helloTail {
                    fullHello.append(hsBytes[hsTailBase + i] ^ tailMask[i])
                }
            }
            guard let (sh, consumed) = try? ServerHello.parse(Data(fullHello)),
                  consumed == fullHello.count,
                  (try? ServerHello.check(clientHello: ch, serverHello: sh)) != nil,
                  let ks = sh.serverKeyShare(),
                  ks.group == MimicConstants.groupX25519MLKEM768,
                  ks.key.count == MimicConstants.hybridServerShareLen else {
                continue
            }
            let ct = Data(ks.key.prefix(TsubasaCrypto.hybridKEMCipherSize))
            let ephS = Data(ks.key.suffix(MimicConstants.x25519ShareLen))
            let hp = Self.handshakeHP(psk: psk, ephC: x25519, ephS: ephS)
            guard let (pn, body) = try? Self.openHandshakePacket(hpCipher: hp, datagram: hsPkt),
                  pn == 0,
                  body.count >= MimicConstants.echNonceLen + TsubasaCrypto.hybridReplyMin + MimicConstants.helloTail else {
                continue
            }
            let trimmedBody = body.prefix(body.count - MimicConstants.helloTail)
            let reply = HybridReply(
                x25519: ephS,
                kemCipher: ct,
                nonce: Data(trimmedBody.prefix(MimicConstants.echNonceLen)),
                sealed: Data(trimmedBody.dropFirst(MimicConstants.echNonceLen))
            )
            do {
                let sess = try hybrid.finish(reply: reply)
                self.serverSCID = opened.scid
                self.serverPN = opened.largestPN
                self.suite = sh.suite
                self.hpCipher = hp
                return (sess, true)
            } catch TsubasaCryptoError.authFailed, TsubasaCryptoError.shortPacket {
                continue
            } catch {
                throw error
            }
        }
        return (nil, true)
    }

    private static func holdUnique(_ list: inout [Data], _ d: Data, bound: Int) {
        if list.contains(d) { return }
        if list.count >= bound { list.removeFirst() }
        list.append(d)
    }

    static func helloTailMask(psk: Data, ephC: Data) -> Data {
        var info = Data("tsubasa hello tail|".utf8)
        info.append(ephC)
        return TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: info, length: MimicConstants.helloTail)
    }

    static func handshakeHP(psk: Data, ephC: Data, ephS: Data) -> AESBlockCipher {
        var info = Data("tsubasa handshake hp|".utf8)
        info.append(ephC)
        info.append(ephS)
        let k = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: info, length: 16)
        return AESBlockCipher(key: k)
    }

    static func handshakeHeaderLen(dcidLen: Int, scidLen: Int) -> Int {
        1 + 4 + 1 + dcidLen + 1 + scidLen + 2 + 4
    }

    static func parseHandshakeHeader(_ data: Data) throws -> (dcid: Data, scid: Data, pnOff: Int, end: Int) {
        let b = Array(data)
        guard b.count >= 7 else { throw MimicError.notLong }
        let ver0 = UInt32(b[1]) << 24
        let ver1 = UInt32(b[2]) << 16
        let ver2 = UInt32(b[3]) << 8
        let ver3 = UInt32(b[4])
        guard (b[0] & 0xF0) == 0xE0 && (ver0 | ver1 | ver2 | ver3) == 1 else {
            throw MimicError.notLong
        }
        var p = 5
        guard p < b.count else { throw MimicError.shortPacket }
        let dl = Int(b[p]); p += 1
        guard dl <= 20 && p + dl <= b.count else { throw MimicError.shortPacket }
        let dcid = Data(b[p..<(p + dl)]); p += dl

        guard p < b.count else { throw MimicError.shortPacket }
        let sl = Int(b[p]); p += 1
        guard sl <= 20 && p + sl <= b.count else { throw MimicError.shortPacket }
        let scid = Data(b[p..<(p + sl)]); p += sl

        guard let (length, ln) = QUICVarint.read(b, at: p) else { throw MimicError.shortPacket }
        p += ln
        guard length >= 20 && length <= UInt64(b.count - p) else { throw MimicError.shortPacket }
        return (dcid, scid, p, p + Int(length))
    }

    static func buildHandshakePacket(
        hpCipher: AESBlockCipher,
        dcid: Data,
        scid: Data,
        pn: UInt32,
        payload: Data,
        size: Int
    ) throws -> Data {
        let hdr = handshakeHeaderLen(dcidLen: dcid.count, scidLen: scid.count)
        guard payload.count == size - hdr && payload.count >= 16 else {
            throw MimicError.protocolError("bad Handshake packet payload size")
        }
        var pkt: [UInt8] = [0xE3, 0, 0, 0, 1, UInt8(dcid.count)]
        pkt.append(contentsOf: dcid)
        pkt.append(UInt8(scid.count))
        pkt.append(contentsOf: scid)
        QUICVarint.append(&pkt, UInt64(4 + payload.count), size: 2)
        FrameCodec.appendBE32(&pkt, pn)
        pkt.append(contentsOf: payload)

        let pnOff = hdr - 4
        let sample = Array(pkt[(pnOff + 4)..<(pnOff + 20)])
        let mask = QUICInitialKeys.headerMask(hpCipher: hpCipher, sample: sample)
        pkt[0] ^= (mask[0] & 0x0F)
        for k in 0..<4 {
            pkt[pnOff + k] ^= mask[1 + k]
        }
        return Data(pkt)
    }

    static func openHandshakePacket(hpCipher: AESBlockCipher, datagram: Data) throws -> (pn: UInt32, payload: Data) {
        let h = try parseHandshakeHeader(datagram)
        let b = Array(datagram)
        guard h.end == b.count && h.pnOff + 20 <= b.count else {
            throw MimicError.shortPacket
        }
        let sample = Array(b[(h.pnOff + 4)..<(h.pnOff + 20)])
        let mask = QUICInitialKeys.headerMask(hpCipher: hpCipher, sample: sample)
        guard ((b[0] ^ (mask[0] & 0x0F)) & 0x03) == 3 else {
            throw MimicError.protocolError("Handshake packet without 4-byte PN")
        }
        let p0 = UInt32(b[h.pnOff] ^ mask[1]) << 24
        let p1 = UInt32(b[h.pnOff + 1] ^ mask[2]) << 16
        let p2 = UInt32(b[h.pnOff + 2] ^ mask[3]) << 8
        let p3 = UInt32(b[h.pnOff + 3] ^ mask[4])
        return (p0 | p1 | p2 | p3, Data(b[(h.pnOff + 4)..<h.end]))
    }
}

// MARK: - Raw TCP Chrome 158 TLS 1.3 Mimicry (`third_party/tsubasa/internal/mimic/tlslook.go`)

public enum MimicTLSRecord {
    public static let changeCipherSpec: UInt8 = 20
    public static let handshake: UInt8 = 22
    public static let applicationData: UInt8 = 23
    public static let headerLen = 5
    public static let maxPlain = 1 << 14        // 16384
    public static let maxCipher = (1 << 14) + 256
    public static let replyMin = MimicConstants.echNonceLen + TsubasaCrypto.hybridReplyMin // 56
    public static let maxFlightRecords = 8

    public static func build(type: UInt8, version: UInt16, body: Data) -> Data {
        var out: [UInt8] = [
            type,
            UInt8(version >> 8),
            UInt8(version & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF),
        ]
        out.reserveCapacity(5 + body.count)
        out.append(contentsOf: body)
        return Data(out)
    }

    public static func tlsStreams(psk: Data, ephC: Data, ephS: Data) -> (c2s: AESCTRStream, s2c: AESCTRStream) {
        var c2sInfo = Data("tsubasa tls stream c2s|".utf8)
        c2sInfo.append(ephC)
        c2sInfo.append(ephS)
        let c2sKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: c2sInfo, length: 32)

        var s2cInfo = Data("tsubasa tls stream s2c|".utf8)
        s2cInfo.append(ephC)
        s2cInfo.append(ephS)
        let s2cKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: s2cInfo, length: 32)

        return (AESCTRStream(key: c2sKey), AESCTRStream(key: s2cKey))
    }
}

/// Stateful Chrome 158 TLS 1.3 mimicry client handshake + post-handshake record codec.
public final class MimicTLSClient {
    public struct HandshakeResult {
        public let session: TsubasaSession
        public let c2sStream: AESCTRStream
        public let s2cStream: AESCTRStream
    }

    /// Runs the Chrome 158 TLS 1.3 mimic handshake over synchronous read/write closures,
    /// matching Go `mimic.TLSClientHandshake` bit-for-bit.
    public static func handshake(
        psk: Data,
        serverName: String,
        caps: UInt64 = TsubasaCrypto.capPQ | TsubasaCrypto.cap310 | TsubasaCrypto.cap312,
        writeAll: (Data) throws -> Void,
        readExact: (Int) throws -> Data
    ) throws -> HandshakeResult {
        let hi = try HybridInitiator(psk: psk, caps: caps)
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

        try writeAll(MimicTLSRecord.build(type: MimicTLSRecord.handshake, version: 0x0301, body: hello))

        func readOneRecord() throws -> (type: UInt8, body: Data) {
            let hdr = try readExact(MimicTLSRecord.headerLen)
            let b = Array(hdr)
            let size = (Int(b[3]) << 8) | Int(b[4])
            guard b[1] == 3, size > 0, size <= MimicTLSRecord.maxCipher else {
                throw MimicError.protocolError("invalid TLS record header")
            }
            let body = try readExact(size)
            return (b[0], body)
        }

        let (typ1, body1) = try readOneRecord()
        guard typ1 == MimicTLSRecord.handshake else {
            throw MimicError.protocolError("first server record is not Handshake")
        }
        let (sh, consumed) = try ServerHello.parse(body1)
        guard consumed == body1.count else {
            throw MimicError.badHello
        }
        try ServerHello.check(clientHello: ch, serverHello: sh)
        guard let ks = sh.serverKeyShare(),
              ks.group == MimicConstants.groupX25519MLKEM768,
              ks.key.count == MimicConstants.hybridServerShareLen else {
            throw MimicError.invalidServerHello("missing hybrid key share")
        }
        let ct = Data(ks.key.prefix(TsubasaCrypto.hybridKEMCipherSize))
        let ephS = Data(ks.key.suffix(MimicConstants.x25519ShareLen))

        var session: TsubasaSession? = nil
        var seen = 0
        while session == nil {
            let (typ, body) = try readOneRecord()
            if typ == MimicTLSRecord.changeCipherSpec { continue }
            seen += 1
            guard typ == MimicTLSRecord.applicationData, seen <= MimicTLSRecord.maxFlightRecords else {
                throw TsubasaCryptoError.authFailed
            }
            if body.count < MimicTLSRecord.replyMin { continue }
            let reply = HybridReply(
                x25519: ephS,
                kemCipher: ct,
                nonce: Data(body.prefix(MimicConstants.echNonceLen)),
                sealed: Data(body.dropFirst(MimicConstants.echNonceLen))
            )
            do {
                session = try hi.finish(reply: reply)
            } catch TsubasaCryptoError.authFailed {
                continue
            }
        }

        let (c2s, s2c) = MimicTLSRecord.tlsStreams(psk: psk, ephC: initMsg.x25519, ephS: ephS)
        let fin = TsubasaCrypto.randomBytes(MimicConstants.tlsFinishedLen(suite: sh.suite))
        var out = MimicTLSRecord.build(type: MimicTLSRecord.changeCipherSpec, version: 0x0303, body: Data([1]))
        out.append(MimicTLSRecord.build(type: MimicTLSRecord.applicationData, version: 0x0303, body: fin))
        try writeAll(out)

        return HandshakeResult(session: session!, c2sStream: c2s, s2cStream: s2c)
    }

    /// Incremental TLS 1.3 ApplicationData record decoder for post-handshake `MimicTLSClient` streams.
    public final class RecordDecoder {
        private let s2c: AESCTRStream
        private var rawBuf: [UInt8] = []
        private var rawOff: Int = 0

        public init(s2c: AESCTRStream) {
            self.s2c = s2c
        }

        public func feed(_ chunk: Data) throws -> Data {
            chunk.withUnsafeBytes { raw in
                if let p = raw.bindMemory(to: UInt8.self).baseAddress, raw.count > 0 {
                    rawBuf.append(contentsOf: UnsafeBufferPointer(start: p, count: raw.count))
                }
            }
            var plain = Data()
            while rawBuf.count - rawOff >= MimicTLSRecord.headerLen {
                let typ = rawBuf[rawOff]
                let verMajor = rawBuf[rawOff + 1]
                let size = (Int(rawBuf[rawOff + 3]) << 8) | Int(rawBuf[rawOff + 4])
                guard verMajor == 3 && size > 0 else {
                    throw MimicError.protocolError("bad TLS record in stream")
                }
                if rawBuf.count - rawOff < MimicTLSRecord.headerLen + size {
                    break
                }
                let bodyStart = rawOff + MimicTLSRecord.headerLen
                let bodyEnd = bodyStart + size
                rawOff = bodyEnd
                if typ == MimicTLSRecord.changeCipherSpec {
                    continue
                }
                guard typ == MimicTLSRecord.applicationData else {
                    throw MimicError.protocolError("unexpected TLS record type \(typ)")
                }
                var body = Array(rawBuf[bodyStart..<bodyEnd])
                s2c.xorInPlace(&body)
                plain.append(contentsOf: body)
            }
            if rawOff == rawBuf.count {
                rawOff = 0
                if rawBuf.capacity > 262_144 {
                    rawBuf = []
                } else {
                    rawBuf.removeAll(keepingCapacity: true)
                }
            } else if rawOff >= 65_536 {
                rawBuf = Array(rawBuf[rawOff...])
                rawOff = 0
            }
            return plain
        }
    }

    /// Wraps raw stream bytes into TLS 1.3 ApplicationData records encrypted under `c2s`.
    public static func wrapRecords(_ plain: Data, c2s: AESCTRStream) -> Data {
        guard !plain.isEmpty else { return Data() }
        var out = Data(capacity: plain.count + ((plain.count / MimicTLSRecord.maxPlain) + 1) * 5)
        var off = 0
        let total = plain.count
        while off < total {
            let take = min(MimicTLSRecord.maxPlain, total - off)
            var slice = Array(plain[plain.startIndex.advanced(by: off)..<plain.startIndex.advanced(by: off + take)])
            c2s.xorInPlace(&slice)
            out.append(MimicTLSRecord.applicationData)
            out.append(0x03)
            out.append(0x03)
            out.append(UInt8((take >> 8) & 0xFF))
            out.append(UInt8(take & 0xFF))
            out.append(contentsOf: slice)
            off += take
        }
        return out
    }
}

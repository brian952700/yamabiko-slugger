// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

public enum MimicConstants {
    public static let extServerName: UInt16 = 0
    public static let extSupportedGroups: UInt16 = 10
    public static let extSignatureAlgorithms: UInt16 = 13
    public static let extALPN: UInt16 = 16
    public static let extPadding: UInt16 = 21
    public static let extPreSharedKey: UInt16 = 41
    public static let extEarlyData: UInt16 = 42
    public static let extSupportedVersions: UInt16 = 43
    public static let extKeyShare: UInt16 = 51
    public static let extQUICTransportParams: UInt16 = 57
    public static let extEncryptedClientHello: UInt16 = 0xFE0D

    public static let groupX25519: UInt16 = 0x001D
    public static let groupX25519MLKEM768: UInt16 = 0x11EC

    public static let suiteAES128GCMSHA256: UInt16 = 0x1301
    public static let suiteAES256GCMSHA384: UInt16 = 0x1302
    public static let suiteCHACHA20POLY1305SHA256: UInt16 = 0x1303

    public static let versionTLS13: UInt16 = 0x0304
    public static let legacyVersion: UInt16 = 0x0303

    public static let x25519ShareLen = 32
    public static let hybridClientShareLen = MLKEM768.encapsulationKeySize + x25519ShareLen // 1216
    public static let hybridServerShareLen = MLKEM768.ciphertextSize + x25519ShareLen       // 1120

    public static let echNonceLen = 12
    public static let echPayloadLens = [144, 176, 208, 240]
    public static let helloTail = 64
    public static let defaultDatagramSize = 1250

    static let hrrRandom: [UInt8] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ]

    public static func isGREASE(_ v: UInt16) -> Bool {
        (v & 0x0F0F) == 0x0A0A && (v >> 8) == (v & 0xFF)
    }

    public static func isTLS13Suite(_ s: UInt16) -> Bool {
        s == suiteAES128GCMSHA256 || s == suiteAES256GCMSHA384 || s == suiteCHACHA20POLY1305SHA256
    }

    public static func tlsFinishedLen(suite: UInt16) -> Int {
        suite == suiteAES256GCMSHA384 ? (4 + 48 + 1 + 16) : (4 + 32 + 1 + 16)
    }

    public static func isECHPayloadLen(_ n: Int) -> Bool {
        echPayloadLens.contains(n)
    }
}

public enum MimicError: Error, LocalizedError, Equatable {
    case badHello
    case helloRetryRequest
    case invalidTemplate(String)
    case invalidServerHello(String)
    case shortPacket
    case notInitial
    case notLong
    case protectionFailed
    case badFrame
    case notData
    case notOurs
    case protocolError(String)

    public var errorDescription: String? {
        switch self {
        case .badHello: return "mimic: malformed TLS hello"
        case .helloRetryRequest: return "mimic: HelloRetryRequest not supported"
        case .invalidTemplate(let m): return "mimic: \(m)"
        case .invalidServerHello(let m): return "mimic: \(m)"
        case .shortPacket: return "mimic: packet too short"
        case .notInitial: return "mimic: not a QUIC v1 Initial packet"
        case .notLong: return "mimic: not a QUIC v1 long-header packet"
        case .protectionFailed: return "mimic: packet protection failed"
        case .badFrame: return "mimic: malformed QUIC frame"
        case .notData: return "mimic: not a short-header data packet"
        case .notOurs: return "mimic: not a hybrid handshake of this build"
        case .protocolError(let m): return "mimic: \(m)"
        }
    }
}

public struct TLSExtension: Equatable, Sendable {
    public var type: UInt16
    public var data: Data

    public init(type: UInt16, data: Data) {
        self.type = type
        self.data = data
    }
}

public struct TLSKeyShare: Equatable, Sendable {
    public var group: UInt16
    public var key: Data

    public init(group: UInt16, key: Data) {
        self.group = group
        self.key = key
    }
}

private struct ByteReader {
    let bytes: [UInt8]
    var pos: Int = 0
    var bad: Bool = false

    init(_ data: Data) {
        self.bytes = Array(data)
    }

    init(_ slice: [UInt8]) {
        self.bytes = slice
    }

    var remaining: Int { bytes.count - pos }

    mutating func readBytes(_ n: Int) -> [UInt8] {
        if bad || n < 0 || pos + n > bytes.count {
            bad = true
            return []
        }
        let out = Array(bytes[pos..<(pos + n)])
        pos += n
        return out
    }

    mutating func u8() -> UInt8 {
        let b = readBytes(1)
        return b.isEmpty ? 0 : b[0]
    }

    mutating func u16() -> UInt16 {
        let b = readBytes(2)
        guard b.count == 2 else { return 0 }
        return (UInt16(b[0]) << 8) | UInt16(b[1])
    }

    mutating func vec8() -> [UInt8] { readBytes(Int(u8())) }
    mutating func vec16() -> [UInt8] { readBytes(Int(u16())) }
}

public struct ClientHello: Equatable, Sendable {
    public var version: UInt16
    public var random: Data
    public var sessionID: Data
    public var cipherSuites: [UInt16]
    public var compression: Data
    public var extensions: [TLSExtension]

    public init(
        version: UInt16,
        random: Data,
        sessionID: Data,
        cipherSuites: [UInt16],
        compression: Data,
        extensions: [TLSExtension]
    ) {
        self.version = version
        self.random = random
        self.sessionID = sessionID
        self.cipherSuites = cipherSuites
        self.compression = compression
        self.extensions = extensions
    }

    public static func parse(_ raw: Data) throws -> (hello: ClientHello, consumed: Int) {
        let b = Array(raw)
        guard b.count >= 4, b[0] == 1 else { throw MimicError.badHello }
        let n = (Int(b[1]) << 16) | (Int(b[2]) << 8) | Int(b[3])
        guard n <= b.count - 4 else { throw MimicError.badHello }

        var r = ByteReader(Array(b[4..<(4 + n)]))
        let ver = r.u16()
        let rnd = r.readBytes(32)
        let sid = r.vec8()
        let suitesRaw = r.vec16()
        let comp = r.vec8()
        let extsRaw = r.vec16()
        guard !r.bad, r.remaining == 0, suitesRaw.count % 2 == 0 else {
            throw MimicError.badHello
        }

        var suites: [UInt16] = []
        suites.reserveCapacity(suitesRaw.count / 2)
        var si = 0
        while si + 1 < suitesRaw.count {
            suites.append((UInt16(suitesRaw[si]) << 8) | UInt16(suitesRaw[si + 1]))
            si += 2
        }

        var er = ByteReader(extsRaw)
        var exts: [TLSExtension] = []
        while er.remaining > 0 {
            let t = er.u16()
            let d = er.vec16()
            if er.bad { throw MimicError.badHello }
            exts.append(TLSExtension(type: t, data: Data(d)))
        }

        return (
            ClientHello(
                version: ver,
                random: Data(rnd),
                sessionID: Data(sid),
                cipherSuites: suites,
                compression: Data(comp),
                extensions: exts
            ),
            4 + n
        )
    }

    public func `extension`(_ type: UInt16) -> Data? {
        extensions.first(where: { $0.type == type })?.data
    }

    public var serverName: String {
        guard let d = `extension`(MimicConstants.extServerName) else { return "" }
        var r = ByteReader(d)
        var list = ByteReader(r.vec16())
        while list.remaining > 0 && !list.bad {
            let kind = list.u8()
            let name = list.vec16()
            if kind == 0 && !list.bad {
                return String(decoding: name, as: UTF8.self)
            }
        }
        return ""
    }

    public func keyShares() -> [TLSKeyShare] {
        guard let d = `extension`(MimicConstants.extKeyShare) else { return [] }
        var r = ByteReader(d)
        var list = ByteReader(r.vec16())
        var out: [TLSKeyShare] = []
        while list.remaining > 0 {
            let g = list.u16()
            let k = list.vec16()
            if list.bad { return [] }
            out.append(TLSKeyShare(group: g, key: Data(k)))
        }
        return out
    }

    public func supportedVersions() -> [UInt16] {
        guard let d = `extension`(MimicConstants.extSupportedVersions), !d.isEmpty else { return [] }
        let b = Array(d)
        guard Int(b[0]) == b.count - 1, (b.count - 1) % 2 == 0 else { return [] }
        var out: [UInt16] = []
        var i = 1
        while i + 1 < b.count {
            out.append((UInt16(b[i]) << 8) | UInt16(b[i + 1]))
            i += 2
        }
        return out
    }

    public func marshal() -> Data {
        var body: [UInt8] = []
        body.reserveCapacity(1920)
        FrameCodec.appendBE16(&body, version)
        body.append(contentsOf: random)
        body.append(UInt8(sessionID.count))
        body.append(contentsOf: sessionID)
        FrameCodec.appendBE16(&body, UInt16(2 * cipherSuites.count))
        for s in cipherSuites {
            FrameCodec.appendBE16(&body, s)
        }
        body.append(UInt8(compression.count))
        body.append(contentsOf: compression)

        var exts: [UInt8] = []
        exts.reserveCapacity(1800)
        for e in extensions {
            FrameCodec.appendBE16(&exts, e.type)
            FrameCodec.appendBE16(&exts, UInt16(e.data.count))
            exts.append(contentsOf: e.data)
        }
        FrameCodec.appendBE16(&body, UInt16(exts.count))
        body.append(contentsOf: exts)

        var out: [UInt8] = [
            1,
            UInt8((body.count >> 16) & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF),
        ]
        out.append(contentsOf: body)
        return Data(out)
    }
}

public struct ServerHello: Equatable, Sendable {
    public var random: Data
    public var sessionID: Data
    public var suite: UInt16
    public var extensions: [TLSExtension]

    public static func build(
        random: Data,
        sessionID: Data,
        suite: UInt16,
        group: UInt16,
        keyExchange: Data
    ) throws -> Data {
        guard MimicConstants.isTLS13Suite(suite) else {
            throw MimicError.invalidServerHello("unsupported suite")
        }
        try checkServerShare(group: group, key: keyExchange)
        guard random.count == 32, Array(random) != MimicConstants.hrrRandom else {
            throw MimicError.helloRetryRequest
        }
        var verBytes: [UInt8] = []
        FrameCodec.appendBE16(&verBytes, MimicConstants.versionTLS13)
        var ksBytes: [UInt8] = []
        FrameCodec.appendBE16(&ksBytes, group)
        FrameCodec.appendBE16(&ksBytes, UInt16(keyExchange.count))
        ksBytes.append(contentsOf: keyExchange)
        let sh = ServerHello(
            random: random,
            sessionID: sessionID,
            suite: suite,
            extensions: [
                TLSExtension(type: MimicConstants.extSupportedVersions, data: Data(verBytes)),
                TLSExtension(type: MimicConstants.extKeyShare, data: Data(ksBytes)),
            ]
        )
        return sh.marshal()
    }

    public static func parse(_ raw: Data) throws -> (hello: ServerHello, consumed: Int) {
        let b = Array(raw)
        guard b.count >= 4, b[0] == 2 else { throw MimicError.badHello }
        let n = (Int(b[1]) << 16) | (Int(b[2]) << 8) | Int(b[3])
        guard n <= b.count - 4 else { throw MimicError.badHello }

        var r = ByteReader(Array(b[4..<(4 + n)]))
        let ver = r.u16()
        let rnd = r.readBytes(32)
        let sid = r.vec8()
        let suite = r.u16()
        let comp = r.u8()
        let extsRaw = r.vec16()
        guard !r.bad, r.remaining == 0, ver == MimicConstants.legacyVersion, comp == 0 else {
            throw MimicError.badHello
        }
        if rnd == MimicConstants.hrrRandom {
            throw MimicError.helloRetryRequest
        }
        var er = ByteReader(extsRaw)
        var exts: [TLSExtension] = []
        while er.remaining > 0 {
            let t = er.u16()
            let d = er.vec16()
            if er.bad { throw MimicError.badHello }
            exts.append(TLSExtension(type: t, data: Data(d)))
        }
        return (
            ServerHello(random: Data(rnd), sessionID: Data(sid), suite: suite, extensions: exts),
            4 + n
        )
    }

    public func marshal() -> Data {
        var body: [UInt8] = []
        FrameCodec.appendBE16(&body, MimicConstants.legacyVersion)
        body.append(contentsOf: random)
        body.append(UInt8(sessionID.count))
        body.append(contentsOf: sessionID)
        FrameCodec.appendBE16(&body, suite)
        body.append(0)
        var exts: [UInt8] = []
        for e in extensions {
            FrameCodec.appendBE16(&exts, e.type)
            FrameCodec.appendBE16(&exts, UInt16(e.data.count))
            exts.append(contentsOf: e.data)
        }
        FrameCodec.appendBE16(&body, UInt16(exts.count))
        body.append(contentsOf: exts)

        var out: [UInt8] = [
            2,
            UInt8((body.count >> 16) & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF),
        ]
        out.append(contentsOf: body)
        return Data(out)
    }

    public func selectedVersion() -> UInt16? {
        guard let d = extensions.first(where: { $0.type == MimicConstants.extSupportedVersions })?.data,
              d.count == 2 else { return nil }
        let b = d.startIndex
        return (UInt16(d[b]) << 8) | UInt16(d[b + 1])
    }

    public func serverKeyShare() -> TLSKeyShare? {
        guard let d = extensions.first(where: { $0.type == MimicConstants.extKeyShare })?.data,
              d.count >= 4 else { return nil }
        let b = d.startIndex
        let group = (UInt16(d[b]) << 8) | UInt16(d[b + 1])
        let len = Int((UInt16(d[b + 2]) << 8) | UInt16(d[b + 3]))
        guard len == d.count - 4 else { return nil }
        return TLSKeyShare(group: group, key: Data(d[(b + 4)..<d.endIndex]))
    }

    public static func check(clientHello ch: ClientHello, serverHello sh: ServerHello) throws {
        guard sh.sessionID == ch.sessionID else {
            throw MimicError.invalidServerHello("session id mismatch")
        }
        guard ch.cipherSuites.contains(sh.suite) else {
            throw MimicError.invalidServerHello("unoffered cipher suite")
        }
        guard sh.selectedVersion() == MimicConstants.versionTLS13 else {
            throw MimicError.invalidServerHello("not TLS 1.3")
        }
        guard ch.supportedVersions().contains(MimicConstants.versionTLS13) else {
            throw MimicError.invalidServerHello("client did not offer TLS 1.3")
        }
        guard let ks = sh.serverKeyShare() else {
            throw MimicError.invalidServerHello("missing key share")
        }
        guard ch.keyShares().contains(where: { $0.group == ks.group }) else {
            throw MimicError.invalidServerHello("unoffered group")
        }
        try checkServerShare(group: ks.group, key: ks.key)
        var seen = Set<UInt16>()
        for e in sh.extensions {
            guard seen.insert(e.type).inserted else {
                throw MimicError.invalidServerHello("duplicate extension")
            }
            guard ch.extension(e.type) != nil else {
                throw MimicError.invalidServerHello("unexpected extension")
            }
        }
    }

    private static func checkServerShare(group: UInt16, key: Data) throws {
        switch group {
        case MimicConstants.groupX25519MLKEM768:
            guard key.count == MimicConstants.hybridServerShareLen else {
                throw MimicError.invalidServerHello("bad hybrid share len")
            }
        case MimicConstants.groupX25519:
            guard key.count == MimicConstants.x25519ShareLen else {
                throw MimicError.invalidServerHello("bad x25519 share len")
            }
        default:
            throw MimicError.invalidServerHello("unsupported group")
        }
    }
}

public struct ClientHelloFill: Sendable {
    public var random: Data       // 32 bytes
    public var sessionID: Data    // 0 bytes for QUIC, 32 for TCP TLS
    public var serverName: String
    public var hybridKey: Data    // ML-KEM-768 ek(1184) || X25519 ephC(32)
    public var x25519Key: Data    // 32 bytes
    public var quicParams: Data   // for QUIC template
    public var echPayload: Data   // outer ECH extension body
    public var ticket: Data?      // returning browser PSK ticket (CapBack)
    public var early: Bool        // include TLS 1.3 early_data (0x002A) extension

    public init(
        random: Data,
        sessionID: Data = Data(),
        serverName: String,
        hybridKey: Data,
        x25519Key: Data,
        quicParams: Data = Data(),
        echPayload: Data,
        ticket: Data? = nil,
        early: Bool = false
    ) {
        self.random = random
        self.sessionID = sessionID
        self.serverName = serverName
        self.hybridKey = hybridKey
        self.x25519Key = x25519Key
        self.quicParams = quicParams
        self.echPayload = echPayload
        self.ticket = ticket
        self.early = early
    }
}

/// Captured browser ClientHello template matching `third_party/tsubasa/internal/mimic/template.go`.
public final class ClientHelloTemplate: Sendable {
    private enum SlotKind: Sendable {
        case none
        case keyShare
        case sni
        case quicParams
        case ech
    }

    private enum ReservedUse: Int, Sendable {
        case none = 0
        case suite = 1
        case group = 2
        case version = 3
        case sigAlg = 4
        case extFirst = 5
        case extLast = 6
    }

    private struct TmplExt: Sendable {
        let type: UInt16
        let slot: SlotKind
        let fixed: Data
        let reservedAt: [Int]
        let reserved: ReservedUse
        let pin: Int // -1 first, +1 last, 0 shuffled
    }

    public let version: UInt16
    public let sessionIDLen: Int
    public let cipherSuites: [UInt16]
    public let compression: Data
    public let hybridGroup: UInt16
    public let hybridLen: Int
    public let x25519Len: Int
    private let reservedKey: Data?
    private let exts: [TmplExt]

    public init(raw: Data) throws {
        let (h, consumed) = try ClientHello.parse(raw)
        guard consumed == raw.count else {
            throw MimicError.invalidTemplate("trailing bytes after ClientHello")
        }
        self.version = h.version
        self.sessionIDLen = h.sessionID.count
        self.cipherSuites = h.cipherSuites
        self.compression = h.compression

        var hGroup: UInt16 = 0
        var hLen = 0
        var xLen = 0
        var rKey: Data? = nil
        for (i, ks) in h.keyShares().enumerated() {
            if ks.group == MimicConstants.groupX25519MLKEM768 {
                hGroup = ks.group
                hLen = ks.key.count
            } else if ks.group == MimicConstants.groupX25519 {
                xLen = ks.key.count
            } else if MimicConstants.isGREASE(ks.group) && i == 0 {
                rKey = ks.key
            } else {
                throw MimicError.invalidTemplate("unsupported key share group")
            }
        }
        guard hGroup != 0 else {
            throw MimicError.invalidTemplate("missing hybrid key share")
        }
        self.hybridGroup = hGroup
        self.hybridLen = hLen
        self.x25519Len = xLen
        self.reservedKey = rKey

        var builtExts: [TmplExt] = []
        builtExts.reserveCapacity(h.extensions.count)
        for (i, e) in h.extensions.enumerated() {
            let slot: SlotKind
            var fixed = Data()
            var reserved: ReservedUse = .none
            var reservedAt: [Int] = []
            var pin = 0

            switch e.type {
            case MimicConstants.extKeyShare:
                slot = .keyShare
            case MimicConstants.extServerName:
                slot = .sni
            case MimicConstants.extQUICTransportParams:
                slot = .quicParams
            case MimicConstants.extEncryptedClientHello:
                slot = .ech
            default:
                slot = .none
                fixed = e.data
                if MimicConstants.isGREASE(e.type) {
                    if i == 0 {
                        reserved = .extFirst
                        pin = -1
                    } else if i == h.extensions.count - 1 {
                        reserved = .extLast
                        pin = 1
                    } else {
                        throw MimicError.invalidTemplate("GREASE extension not first or last")
                    }
                } else {
                    switch e.type {
                    case MimicConstants.extSupportedGroups:
                        reserved = .group
                        reservedAt = Self.reservedOffsets(in: e.data, from: 2)
                    case MimicConstants.extSupportedVersions:
                        reserved = .version
                        reservedAt = Self.reservedOffsets(in: e.data, from: 1)
                    case MimicConstants.extSignatureAlgorithms:
                        reserved = .sigAlg
                        reservedAt = Self.reservedOffsets(in: e.data, from: 2)
                    default:
                        break
                    }
                }
            }
            builtExts.append(TmplExt(type: e.type, slot: slot, fixed: fixed, reservedAt: reservedAt, reserved: reserved, pin: pin))
        }
        self.exts = builtExts
    }

    private static func reservedOffsets(in data: Data, from: Int) -> [Int] {
        let b = Array(data)
        var out: [Int] = []
        var i = from
        while i + 1 < b.count {
            let v = (UInt16(b[i]) << 8) | UInt16(b[i + 1])
            if MimicConstants.isGREASE(v) {
                out.append(i)
            }
            i += 2
        }
        return out
    }

    public func build(_ fill: ClientHelloFill) throws -> Data {
        guard fill.random.count == 32 else {
            throw MimicError.invalidTemplate("random must be 32 bytes")
        }
        guard fill.hybridKey.count == hybridLen else {
            throw MimicError.invalidTemplate("HybridKey length mismatch")
        }
        guard fill.sessionID.count == sessionIDLen else {
            throw MimicError.invalidTemplate("SessionID length mismatch")
        }
        guard fill.x25519Key.count == x25519Len else {
            throw MimicError.invalidTemplate("X25519Key length mismatch")
        }

        let order = drawOrder()
        let rv = Self.drawReserved()
        return buildOrdered(fill, order: order, reserved: rv)
    }

    private static func drawReserved() -> [UInt16] {
        var v = [UInt16](repeating: 0, count: 7)
        for i in 0..<7 {
            let nibble = UInt16(Int.random(in: 0..<16))
            let b = (nibble << 4) | 0x0A
            v[i] = (b << 8) | b
        }
        if v[ReservedUse.extLast.rawValue] == v[ReservedUse.extFirst.rawValue] {
            v[ReservedUse.extLast.rawValue] ^= 0x1010
        }
        return v
    }

    private func drawOrder() -> [Int] {
        var first: [Int] = []
        var free: [Int] = []
        var last: [Int] = []
        var psk: [Int] = []
        for (i, e) in exts.enumerated() {
            if e.type == MimicConstants.extPreSharedKey {
                psk.append(i)
            } else if e.pin < 0 {
                first.append(i)
            } else if e.pin > 0 {
                last.append(i)
            } else {
                free.append(i)
            }
        }
        free.shuffle()
        return first + free + last + psk
    }

    private func buildOrdered(_ fill: ClientHelloFill, order: [Int], reserved rv: [UInt16]) -> Data {
        var suites = cipherSuites
        for i in 0..<suites.count {
            if MimicConstants.isGREASE(suites[i]) {
                suites[i] = rv[ReservedUse.suite.rawValue]
            }
        }

        var outExts: [TLSExtension] = []
        outExts.reserveCapacity(order.count)
        for idx in order {
            let te = exts[idx]
            var typ = te.type
            var body = te.fixed
            switch te.slot {
            case .sni:
                body = Self.buildSNI(fill.serverName)
            case .keyShare:
                body = buildKeyShare(fill, reservedGroup: rv[ReservedUse.group.rawValue])
            case .quicParams:
                body = fill.quicParams
            case .ech:
                body = fill.echPayload
            case .none:
                if te.pin != 0 {
                    typ = rv[te.reserved.rawValue]
                }
                if !te.reservedAt.isEmpty {
                    var bytes = Array(body)
                    let val = rv[te.reserved.rawValue]
                    for at in te.reservedAt where at + 1 < bytes.count {
                        bytes[at] = UInt8(val >> 8)
                        bytes[at + 1] = UInt8(val & 0xFF)
                    }
                    body = Data(bytes)
                }
            }
            outExts.append(TLSExtension(type: typ, data: body))
        }
        if fill.early {
            let pos = Int.random(in: 0...outExts.count)
            outExts.insert(TLSExtension(type: MimicConstants.extEarlyData, data: Data()), at: pos)
        }
        if let ticket = fill.ticket {
            outExts.append(TLSExtension(type: MimicConstants.extPreSharedKey, data: Self.offerTicket(ticket)))
        }

        let ch = ClientHello(
            version: version,
            random: fill.random,
            sessionID: fill.sessionID,
            cipherSuites: suites,
            compression: compression,
            extensions: outExts
        )
        return ch.marshal()
    }

    private static func buildSNI(_ name: String) -> Data {
        let nameBytes = Array(name.utf8)
        var entry: [UInt8] = [0]
        FrameCodec.appendBE16(&entry, UInt16(nameBytes.count))
        entry.append(contentsOf: nameBytes)
        var out: [UInt8] = []
        FrameCodec.appendBE16(&out, UInt16(entry.count))
        out.append(contentsOf: entry)
        return Data(out)
    }

    private func buildKeyShare(_ fill: ClientHelloFill, reservedGroup: UInt16) -> Data {
        var list: [UInt8] = []
        func add(_ group: UInt16, _ key: Data) {
            FrameCodec.appendBE16(&list, group)
            FrameCodec.appendBE16(&list, UInt16(key.count))
            list.append(contentsOf: key)
        }
        if let rk = reservedKey {
            add(reservedGroup, rk)
        }
        add(hybridGroup, fill.hybridKey)
        if x25519Len > 0 {
            add(MimicConstants.groupX25519, fill.x25519Key)
        }
        var out: [UInt8] = []
        FrameCodec.appendBE16(&out, UInt16(list.count))
        out.append(contentsOf: list)
        return Data(out)
    }

    /// Builds a TLS 1.3 `pre_shared_key` (41) extension offering one fake resumption ticket,
    /// matching `third_party/tsubasa/internal/mimic/template.go:offerTicket`.
    public static func offerTicket(_ ticket: Data) -> Data {
        let age = TsubasaCrypto.randomBytes(4)
        let binder = TsubasaCrypto.randomBytes(32)
        var b: [UInt8] = []
        b.reserveCapacity(2 + 2 + ticket.count + 4 + 2 + 1 + 32)
        FrameCodec.appendBE16(&b, UInt16(2 + ticket.count + age.count))
        FrameCodec.appendBE16(&b, UInt16(ticket.count))
        b.append(contentsOf: ticket)
        b.append(contentsOf: age)
        FrameCodec.appendBE16(&b, UInt16(1 + binder.count))
        b.append(UInt8(binder.count))
        b.append(contentsOf: binder)
        return Data(b)
    }
}

/// Embedded Chrome 158 ClientHello captures (`third_party/tsubasa/internal/mimic/chrome/`).
public enum ChromeTemplates {
    private static let fixedChromeQUICParams: [(id: UInt64, value: [UInt8])] = [
        (0x01, [0x80, 0x00, 0x75, 0x30]),             // max_idle_timeout: 30 s
        (0x03, [0x45, 0xC0]),                         // max_udp_payload_size: 1472
        (0x04, [0x80, 0xF0, 0x00, 0x00]),             // initial_max_data: 15 MiB
        (0x05, [0x80, 0x60, 0x00, 0x00]),             // initial_max_stream_data_bidi_local: 6 MiB
        (0x06, [0x80, 0x60, 0x00, 0x00]),             // initial_max_stream_data_bidi_remote
        (0x07, [0x80, 0x60, 0x00, 0x00]),             // initial_max_stream_data_uni
        (0x08, [0x40, 0x64]),                         // initial_max_streams_bidi: 100
        (0x09, [0x40, 0x67]),                         // initial_max_streams_uni: 103
        (0x0F, []),                                   // initial_source_connection_id: empty
        (0x20, [0x80, 0x01, 0x00, 0x00]),             // max_datagram_frame_size: 65536
        (0x3128, Array("ORIG".utf8)),                 // google_connection_options
    ]

    public static let quic: ClientHelloTemplate = {
        let data = ConfigParsers.decodeHex(quicClientHello158Hex)!
        return try! ClientHelloTemplate(raw: data)
    }()

    public static let tls: ClientHelloTemplate = {
        let data = ConfigParsers.decodeHex(tlsClientHello158Hex)!
        return try! ClientHelloTemplate(raw: data)
    }()

    public static func chromeTransportParams() -> Data {
        var params: [(id: UInt64, value: [UInt8])] = fixedChromeQUICParams

        // version_information (0x11): version 1 + {1, GREASE 0x?a?a?a?a} in random order
        let rand32 = UInt32.random(in: 0...UInt32.max)
        let grease: UInt32 = 0x0A0A_0A0A | (rand32 & 0xF0F0_F0F0)
        var vi: [UInt8] = []
        FrameCodec.appendBE32(&vi, 1)
        if Bool.random() {
            FrameCodec.appendBE32(&vi, 1)
            FrameCodec.appendBE32(&vi, grease)
        } else {
            FrameCodec.appendBE32(&vi, grease)
            FrameCodec.appendBE32(&vi, 1)
        }
        params.append((0x11, vi))

        // GREASE transport parameter: id = 31*N + 27, 0..15 random bytes
        let maxN: UInt64 = ((1 << 62) - 1 - 27) / 31
        let greaseID: UInt64 = 31 * UInt64.random(in: 0...maxN) + 27
        let valLen = Int.random(in: 0...15)
        var val = [UInt8](repeating: 0, count: valLen)
        for i in 0..<valLen { val[i] = UInt8.random(in: 0...255) }
        params.append((greaseID, val))

        params.shuffle()
        var out: [UInt8] = []
        out.reserveCapacity(128)
        for p in params {
            QUICVarint.append(&out, p.id)
            QUICVarint.append(&out, UInt64(p.value.count))
            out.append(contentsOf: p.value)
        }
        return Data(out)
    }

    /// Returns the expected resumption ticket and QUIC Initial token lengths for a returning browser
    /// (`third_party/tsubasa/internal/mimic/carrier.go:givenBefore`).
    public static func givenBefore(serverName name: String) -> (ticket: Int, token: Int) {
        let lower = name.lowercased()
        for domain in ["google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com"] {
            if lower == domain || lower.hasSuffix("." + domain) {
                return (416 + name.utf8.count, 70)
            }
        }
        return (192, 0)
    }

    public static func echBody(config: UInt8, enc: Data, payload: Data) -> Data {
        var b: [UInt8] = [0] // outer
        FrameCodec.appendBE16(&b, 0x0001)
        FrameCodec.appendBE16(&b, 0x0001)
        b.append(config)
        FrameCodec.appendBE16(&b, UInt16(enc.count))
        b.append(contentsOf: enc)
        FrameCodec.appendBE16(&b, UInt16(payload.count))
        b.append(contentsOf: payload)
        return Data(b)
    }

    public static func parseECHBody(_ data: Data) throws -> Data {
        var r = ByteReader(data)
        guard r.u8() == 0 else { throw MimicError.notOurs }
        _ = r.u16()
        _ = r.u16()
        _ = r.u8()
        _ = r.vec16()
        let payload = r.vec16()
        guard !r.bad, r.remaining == 0 else { throw MimicError.notOurs }
        return Data(payload)
    }

    /// Exact copy of `third_party/tsubasa/internal/mimic/chrome/quic_clienthello_158.hex` (1913 bytes).
    public static let quicClientHello158Hex: String = [
        "01000775030373960b15ebf21754e5ea06260d71534322987ff1fb6f9430353d67ac3670b9dd00000613011302130301000746001000050003026833000a000a000811ec001d00170018002b0003020304ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f44cd00050003026833001b0003020002003304ea04e811ec04c071e2c3b6393a78b229fa5176da4918857262c97733ca3c8902ecb7fd5118c05aaef32b1f79f97f851375e5e1a2c535b115cbb82b3b1fba66263ae6cf089a382ddb9495018e99c0b7b87b011a33926df1632ef09eefd60bcf864f5446874b618de20208494035c9a64b60647a2accac1a77725d5cc4f43cb8001c2c2bd13cec879d63b8ae3665c423c0a413e73ef8322434c15c5dd5702ba67d0f422e9da61931121111a834de402565a50cf6456381e227a77033bb59bb04fc52f19b1b2596b80cc6c3236cc9e37b69aaa82787ba81856594d01c9f2f0902e7da40bf82c4e15aba81e9202b870349938cc174c7d1620ba7f0059ec59e30a68186f1566c8c95e68a9746181aca170875a52894019f524c67d1791bd01b53b7ea338c2833c1fa1d6026244f035046f886003299cf30c92db3261976973e3711ec5bcc26053c2aca18e5ca0f77f71e709a12848868a75c457ef9705ab0c92a16490969024e46b3f6595b7c78af1cf1adaea2550a949b688674820687ab3cb2e0b74579e554696a36fd03519d528d25f385d0339066f820f727a42e18b2365bb2878334c55aafdc31ce1ec5532e500681d85b3c4ba6c3a14478546cbd25103a178a376cb2dc1b0e658a7bfafa4c00344a8684cd43f654edcc311bc4a4363032a9ac6ff1a52101086217f1cc061259d22552a0164efe8241fa2c28e0c18dac3584ff91506561b8c356ab80601d71f19617a312f31a4328d269d7b3c52f3c462259a06bc56c72d81f2534c805363e5cf605de3734c7e48c8183c2f4a18b1f878585696d3a9c31a85b7babb18705c25383f58b18176428daac0507a8c73aa67abb8cbbb1126bb6b85b113898a83a1353c120f491b011193a3212619a981f591f2bd001eb3984b86c62e6ac9ece16987428acc568725b92649ce070309b6af5abcc7f1a0adc447ddecc81410731fa848a2bf9a1a682b8dac4984b8c266ddba120f8c8c20394c8844a9a2c68fba59b14e738f03b558ee47977561c57e186c2155d485752d82567bf636525e0c7dda730a9a69f4986226c19018969a9677b0e3dc3cfc3aa278437c524c67d9dca4822479246dc17a8faa49a88240457674a2728e5a7325c57c35ff31067a87d0b4601f494855664b225624f397c8390f1363c45c986d612f3921bba650a7ecb1041f33688a82a56679ead054d6acac94e442c44d23008d894d191534fc663de40c8f961700b18c552b8c631fc1d1f58c34d5277811490d953c1b26b73dc228b8ba317085b070ea7283a70291eb7236306a3b6b29f33310f98f835e7c383a7f2802e3614de970a57f1135da06bbde70d205964b4703c0b03982871951b22af8f547e953164fa434e5b30538494873864607bc330066a1ce0b825a4caccfcf45a1d002c19247c9ab7bbcb9c38fee156bb7769892592285637e00b0646e8ad60693f84d332b90150b6b9aa3280b7d36105d0d912a20c664e759a4e69a5954267482c649a46a15106907b790016682af9a341bf8160e159647b0a0bda8a45c7380bdd361e0de34bd42873165296cb3850390502e150bde862a1db596b73f88783a88f19d6cc6c36c9d7b727c68338dff5c85cf1195edbc5c7d97786944a8182ac94884d078c89dcdfc01e15d19b9a509eee40017f8b843b75ead8deb3a7e20c936da544c903b2c1999257799cd1dd748024cc94a63398a4fe55698529ac34943d001d0020e5ad63857fbdc763a7bafd1b91febc64bd39f9db0bbf6e3fdb07cd2e0746ef6a002d000201010039005a09024067050480600000110c00000001000000018a0a2afa080240640f00040480f000000604806000000104800075307128044f524947c6b47e9df7ef7f9c0a19a61ee6e3936d903dbe030245c0070480600000200480010000000d00140012040308040401050308050501080606010201fe0d00da00000100012400202f54522531af45642e3d76d4c24bb5e0509167fbfda419421de73a2f94ac8a7700b024006e3a9451b6d386e77d377de0148b5fbc2b349d79eb0ade29f432f76f5435204ec9747fe0051c37d9e8136edd16fa33d97577729a0fecfce208aadecc6ede9e75cc62ce479d7902b4272a357ab8b30d534bae81282d5218d801449d0298c2f41b8f4b4dd123c0841a9b5cd49fbab6fe1cbcb9afa48d7215ef5a39c0c7207c05589be0e9be75d150ee6b639f5107e12ac0ebbf3420f715ae2450387346bc8a703b9cf37bf6deb741b96bc0dbd59b510000000e000c000009612e6578616d706c65",
    ].joined()

    /// Exact copy of `third_party/tsubasa/internal/mimic/chrome/tls_clienthello_158.hex` (1912 bytes).
    public static let tlsClientHello158Hex: String = [
        "010007740303cdb69d88efd4471b4e8baba525a38b0485cf45ccab625629b08ca5dc4487436a202d5e231e8b31c49af6a9b14c9dbd6de1b908516f4ef6c388a95fe5b6819256d100208a8a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f00350100070b5a5a000000120000ff01000100001b000302000200050005010000000044cd0005000302683200230000fe0d00ba00000100012a0020c47aae61fac308d2d5925158d2c80ce4a75629e071e214008a388321e256bb650090c1ba1b053cac7a2dc2b22d8bce59abdb11b1414b1190ba6a89214e0cb818bd63da84d681d16ba9935ac31664eb7edad02579d45ee4ec853e2759f6aa56bc89c46eb3e1062759f3718ce5c8e03aec960929844d33e7eee990615c98f33d10277ddfd8747dd36ef4fa00657732cd697ff55dc53f4643efcc102814f1d787539376110e222a2f96734c8dd51de6e0f7c5e0002d00020101003304ef04edeaea00010011ec04c056308a7db238de060f3bd3134d290e573ba9e1f276a9b2accde9c7894207ac85897920b07c5b5f93d0441c777fd4754a8c323ddf1b41b79c870e5a75899581205c7b65e13ae5513eb62a388b559ff095c191986b68820eb4834640b120e320b2ff0768bc4589bb38427482c755eab73bf709093a41bcdb2f8ebcc291a2022e1b9dce910fd3013c53a890e5168726cc8cf0f9bdd63355956124900a789867543b666e8fb114cc295a12764ecbc8caded7377036a145bc911c3c60aef93e7a591b8806b3188c4225050fe8608652320139c55d432712c846b09fc45cfa3bca6ff7171d794f1b169861b0af136997334721c2f0cc84a1ced10b5162576ee1866aa44301d467a46a1a2cc75aa131fc1983b732cc82a1199603bc870de6996c8dfb9362c89fc1014afe9a02a06460b1c16ea5f61026084837944e894599d46c099ac1036c00aef77ca5875105f665c3f821055a97b97067afdb460f0d276f9f94c2bc190158ab6eabc32aa44928df50178e574be0d51b8a743f32b065af345149413f1c776893594c9f6a9eac57b5c88b7beb80982a7cbc90d9604362a256ebb4334239f29cb87f721acf5aa5519a911a3271d1e6583b33ca05277450a65762309908a21243f42bddd73bb7259193095fc81c9235e73e96e11c2e9b00e1525c826ac035778fc4b0a1f6399514671498653cf64110ce448ddef866bbb41c0d4c90aca489fa9c83c1dcc64fc69aa0c097c48bcc01fc3c0f7044de91a38d70b719698e97978c4ed44e89bb15ca434ecf2097fdc250991828c380ab3387cf2147494b17a1509c8c5a796ada228116c952d963876072b439c444020761472b2b44029807a276031c60bd51c43677189742115b6634ea87795880a6596a93eb9cc14d287ac33bcfa3944fd3d937f61519c0d2a4c04a8b8866a8b7e7435271972d7098bec8030ab61e951c8cbe351baf22393e53cb6f2a01c4273ab5259a12da83d74a7a5f60ab5b892457a242464b9284eb4f4112138218cc1e938bf68116c7da84cb33b0e3a30ceb1b8731058d1ed22bf668608a3c78823510b9063a56949a76f54e02381faa491248a89696c9106cfb052bba399588aae49ab46c2b3370c8c56b5a14b530cb14f7670616455b5671e9d96571cab7d50aca3287139f2875cd3293f7fbbaef9631d3f63b6d67af9446b99c2465c52a0fb223ab403c731f01611aab505e2b0d356bc1c955aaf74530a8740765a4b975325b3aa5a6b4dc08d4fcace1e94be37890c8fb7e31fa8fb23053da69b876529d9ec96d5dda79f964045d5298d2d20602333b1c489cd4117eb2f7a59c1c430d512f7c4a8ccb2c4edf56cc6cc353e92bcd45ba39c1a6ca1e0ab432d09a8945c048cb44cf115f1eb00d40d80e9e698c8acb5735ccae4a126e11953e7a5a5e566aca41f47ded2aa454e3058e693d9323a7b6fab8c86482e80b060dcab3e4752b917954b1b7acce732b71cb9b465931d3612331050d6a5b5b31ebac0930775ae88ae451114dc651de44af1871ae927584aaa6c60ff262af4a927209155ad42d29c0cec8b51450f70e95d899cf25cd72e93439ca4c401c581258c1ba964bc534186c1498e0677ee3a270e311042cf4aa19842167f8f7e4a9454c0893f9f8d67b9941a39123e519d943f8946ebf13706341bc4943065e76296c4a79ac8002888837ceb3fab7143b64351b8111589ba254ab0308001d0020fcafb4080c6dfd9f3bf0d6e7c03dc9ca9ba0722247963fd5dc6ddb1d6c4db60f002b0007060a0a03040303000a000c000aeaea11ec001d001700180010000e000c02683208687474702f312e31000b00020100000d001a00183a3a09040905090604030804040105030805050108060601ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f0000000e000c000009612e6578616d706c65001700009a9a000100",
    ].joined()
}

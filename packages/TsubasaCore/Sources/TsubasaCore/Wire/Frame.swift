import Foundation

public enum FrameType: UInt8, Sendable {
    case data = 0x01
    case frag = 0x02
    case keepalive = 0x03
    case probeReq = 0x04
    case probe = 0x05
    case shapeCfg = 0x06
    case fecData = 0x07
    case fecRepair = 0x08
    case fecCfg = 0x09
    case ack = 0x0A
    case status = 0x0B
    case fecDataR = 0x0C
    case nack = 0x0D
    case kem = 0x0E
    case stream = 0x0F
    case ports = 0x10
}

public enum FrameError: Error, LocalizedError {
    case truncated
    case unknownType(UInt8)
    case outOfBounds

    public var errorDescription: String? {
        switch self {
        case .truncated: return "frame: truncated"
        case .unknownType(let t): return "frame: unknown type 0x\(String(format: "%02x", t))"
        case .outOfBounds: return "frame: field out of bounds"
        }
    }
}

public struct ProbeSpec: Equatable, Sendable {
    public let size: UInt16
    public let count: UInt8
    public init(size: UInt16, count: UInt8) {
        self.size = size
        self.count = count
    }
}

public struct NackEntry: Equatable, Sendable {
    public let gen: UInt32
    public let have: UInt16
    public let tryNum: UInt8
    public init(gen: UInt32, have: UInt16, tryNum: UInt8) {
        self.gen = gen
        self.have = have
        self.tryNum = tryNum
    }
}

public struct AckPayload: Equatable, Sendable {
    public let path: UInt8
    public let ctr: UInt64
    public let packets: UInt64
    public let bytes: UInt64
    public let recvAtMicros: UInt64
    public let holdMicros: UInt32

    public init(path: UInt8, ctr: UInt64, packets: UInt64, bytes: UInt64, recvAtMicros: UInt64, holdMicros: UInt32) {
        self.path = path
        self.ctr = ctr
        self.packets = packets
        self.bytes = bytes
        self.recvAtMicros = recvAtMicros
        self.holdMicros = holdMicros
    }
}

public struct ParsedFrame: Sendable {
    public var type: FrameType
    public var data: Data = Data()
    public var seq: UInt32 = 0
    public var msgID: UInt16 = 0
    public var off: UInt16 = 0
    public var total: UInt16 = 0

    // Control
    public var gen: UInt32 = 0
    public var probeSize: UInt16 = 0
    public var specs: [ProbeSpec] = []
    public var winLo: UInt16 = 0
    public var winHi: UInt16 = 0
    public var maxWire: UInt16 = 0

    // FEC
    public var fecGen: UInt32 = 0
    public var fecIdx: UInt16 = 0
    public var fecK: UInt16 = 0
    public var fecE: UInt16 = 0
    public var fecSeed: UInt32 = 0
    public var fecRGen: UInt32 = 0
    public var repair: Data = Data()
    public var redundancy: UInt16 = 0
    public var fecLossQ16: UInt16 = 0
    public var fecFlags: UInt8 = 0
    public var nacks: [NackEntry] = []

    // ACK
    public var ack: AckPayload?

    // STATUS
    public var hop: UInt8 = 0
    public var minRTTms: UInt16 = 0
    public var lossQ16: UInt16 = 0
    public var btlBwKbps: UInt32 = 0

    // STREAM / KEEPALIVE / PORTS
    public var token: UInt32 = 0
    public var keep: UInt8 = 0
    public var ports: [UInt16] = []
    public var carry: UInt8 = 0
}

public enum FrameCodec {
    public static let dataHdr = 7
    public static let fragHdr = 13
    public static let probeReqHdr = 6
    public static let probeHdr = 7
    public static let shapeCfgLen = 7
    public static let fecDataHdr = 7
    public static let fecRepairHdr = 13
    public static let fecCfgLen = 5
    public static let fecCfgFlagsLen = 6
    public static let ackLen = 38
    public static let statusLen = 14
    public static let fecDataRHdr = 9
    public static let embRepairHdr = 12
    public static let nackHdr = 2
    public static let nackEntryLen = 7
    public static let kemHdr = 9
    public static let streamHdr = 7

    public static let fecCfgHARQ: UInt8 = 1 << 0
    public static let fecCfgRest: UInt8 = 1 << 1
    public static let fecCfgKeep: UInt8 = 1 << 2
    public static let fecCfgWide: UInt8 = 1 << 3

    public static let keepMoved: UInt8 = 1
    public static let keepInPlace: UInt8 = 2
    public static let maxPorts = 64

    public static func buildData(_ data: Data, seq: UInt32, padTo: Int = 0) throws -> Data {
        guard data.count <= 0xFFFF else { throw FrameError.outOfBounds }
        let need = dataHdr + data.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.data.rawValue
            putBE16(p, 1, UInt16(data.count))
            putBE32(p, 3, seq)
        }
        if !data.isEmpty {
            out.replaceSubrange(dataHdr..<(dataHdr + data.count), with: data)
        }
        return out
    }

    public static func buildFrag(
        msgID: UInt16,
        seq: UInt32,
        off: UInt16,
        total: UInt16,
        data: Data,
        padTo: Int = 0
    ) throws -> Data {
        guard data.count <= 0xFFFF, Int(off) + data.count <= Int(total) else {
            throw FrameError.outOfBounds
        }
        let need = fragHdr + data.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.frag.rawValue
            putBE16(p, 1, msgID)
            putBE32(p, 3, seq)
            putBE16(p, 7, off)
            putBE16(p, 9, total)
            putBE16(p, 11, UInt16(data.count))
        }
        if !data.isEmpty {
            out.replaceSubrange(fragHdr..<(fragHdr + data.count), with: data)
        }
        return out
    }

    public static func buildKeepalive(padTo: Int = 1) -> Data {
        let len = max(1, padTo)
        var out = Data(count: len)
        out[0] = FrameType.keepalive.rawValue
        return out
    }

    public static func buildProbeReq(gen: UInt32, specs: [ProbeSpec], padTo: Int = 0) throws -> Data {
        guard specs.count <= 255 else { throw FrameError.outOfBounds }
        let need = probeReqHdr + 3 * specs.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.probeReq.rawValue
            putBE32(p, 1, gen)
            p[5] = UInt8(specs.count)
            for (i, sp) in specs.enumerated() {
                let o = probeReqHdr + 3 * i
                putBE16(p, o, sp.size)
                p[o + 2] = sp.count
            }
        }
        return out
    }

    public static func buildProbe(gen: UInt32, size: UInt16, padTo: Int = 0) -> Data {
        let totalLen = max(padTo, probeHdr)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.probe.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, size)
        }
        return out
    }

    public static func buildShapeCfg(winLo: UInt16, winHi: UInt16, maxWire: UInt16, padTo: Int = 0) -> Data {
        let totalLen = max(padTo, shapeCfgLen)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.shapeCfg.rawValue
            putBE16(p, 1, winLo)
            putBE16(p, 3, winHi)
            putBE16(p, 5, maxWire)
        }
        return out
    }

    public static func buildFecData(gen: UInt32, idx: UInt16, inner: Data) -> Data {
        var out = Data(count: fecDataHdr + inner.count)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.fecData.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, idx)
        }
        if !inner.isEmpty {
            out.replaceSubrange(fecDataHdr..<(fecDataHdr + inner.count), with: inner)
        }
        return out
    }

    public static func buildFecRepair(
        gen: UInt32,
        k: UInt16,
        e: UInt16,
        seed: UInt32,
        coded: Data,
        padTo: Int = 0
    ) -> Data {
        let need = fecRepairHdr + coded.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.fecRepair.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, k)
            putBE16(p, 7, e)
            putBE32(p, 9, seed)
        }
        if !coded.isEmpty {
            out.replaceSubrange(fecRepairHdr..<(fecRepairHdr + coded.count), with: coded)
        }
        return out
    }

    public static func buildFecDataR(
        gen: UInt32,
        idx: UInt16,
        inner: Data,
        rGen: UInt32,
        rK: UInt16,
        rE: UInt16,
        rSeed: UInt32,
        coded: Data,
        padTo: Int = 0
    ) throws -> Data {
        guard inner.count <= 0xFFFF, coded.count == Int(rE) else {
            throw FrameError.outOfBounds
        }
        let off = fecDataRHdr + inner.count
        let need = off + embRepairHdr + coded.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.fecDataR.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, idx)
            putBE16(p, 7, UInt16(inner.count))
            putBE32(p, off, rGen)
            putBE16(p, off + 4, rK)
            putBE16(p, off + 6, rE)
            putBE32(p, off + 8, rSeed)
        }
        if !inner.isEmpty {
            out.replaceSubrange(fecDataRHdr..<(fecDataRHdr + inner.count), with: inner)
        }
        if !coded.isEmpty {
            out.replaceSubrange((off + embRepairHdr)..<(off + embRepairHdr + coded.count), with: coded)
        }
        return out
    }

    public static func buildAck(_ a: AckPayload, padTo: Int = 0) -> Data {
        let totalLen = max(padTo, ackLen)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.ack.rawValue
            p[1] = a.path
            putBE64(p, 2, a.ctr)
            putBE64(p, 10, a.packets)
            putBE64(p, 18, a.bytes)
            putBE64(p, 26, a.recvAtMicros)
            putBE32(p, 34, a.holdMicros)
        }
        return out
    }

    public static func buildFecCfg(redundancy: UInt16, lossQ16: UInt16, flags: UInt8, padTo: Int = 0) -> Data {
        let totalLen = max(padTo, fecCfgFlagsLen)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.fecCfg.rawValue
            putBE16(p, 1, redundancy)
            putBE16(p, 3, lossQ16)
            p[5] = flags
        }
        return out
    }

    public static func buildNack(_ entries: [NackEntry], padTo: Int = 0) throws -> Data {
        guard entries.count <= 255 else { throw FrameError.outOfBounds }
        let need = nackHdr + nackEntryLen * entries.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.nack.rawValue
            p[1] = UInt8(entries.count)
            for (i, e) in entries.enumerated() {
                let o = nackHdr + nackEntryLen * i
                putBE32(p, o, e.gen)
                putBE16(p, o + 4, e.have)
                p[o + 6] = e.tryNum
            }
        }
        return out
    }

    public static func buildStream(token: UInt32, data: Data, padTo: Int = 0) throws -> Data {
        guard data.count <= 0xFFFF else { throw FrameError.outOfBounds }
        let need = streamHdr + data.count
        let totalLen = max(padTo, need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.stream.rawValue
            putBE16(p, 1, UInt16(data.count))
            putBE32(p, 3, token)
        }
        if !data.isEmpty {
            out.replaceSubrange(streamHdr..<(streamHdr + data.count), with: data)
        }
        return out
    }

    public static func parse(_ plain: Data) throws -> ParsedFrame {
        let count = plain.count
        guard count >= 1 else { throw FrameError.truncated }
        let base = plain.startIndex
        let rawType = plain[base]
        guard let ft = FrameType(rawValue: rawType) else {
            throw FrameError.unknownType(rawType)
        }

        switch ft {
        case .data:
            guard count >= dataHdr else { throw FrameError.truncated }
            let n = Int(readBE16(plain, base + 1))
            guard dataHdr + n <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .data)
            f.seq = readBE32(plain, base + 3)
            f.data = Data(plain[(base + dataHdr)..<(base + dataHdr + n)])
            return f

        case .frag:
            guard count >= fragHdr else { throw FrameError.truncated }
            let msgID = readBE16(plain, base + 1)
            let seq = readBE32(plain, base + 3)
            let off = readBE16(plain, base + 7)
            let total = readBE16(plain, base + 9)
            let n = Int(readBE16(plain, base + 11))
            guard fragHdr + n <= count, Int(off) + n <= Int(total) else {
                throw FrameError.outOfBounds
            }
            var f = ParsedFrame(type: .frag)
            f.msgID = msgID
            f.seq = seq
            f.off = off
            f.total = total
            f.data = Data(plain[(base + fragHdr)..<(base + fragHdr + n)])
            return f

        case .keepalive:
            var f = ParsedFrame(type: .keepalive)
            if count >= 6 && plain[base + 1] == keepMoved {
                f.keep = keepMoved
                f.token = readBE32(plain, base + 2)
            } else if count >= 4 && plain[base + 1] == keepInPlace {
                let n = Int(readBE16(plain, base + 2))
                if 4 + n <= count {
                    f.keep = keepInPlace
                    f.data = Data(plain[(base + 4)..<(base + 4 + n)])
                }
            }
            return f

        case .probeReq:
            guard count >= probeReqHdr else { throw FrameError.truncated }
            let gen = readBE32(plain, base + 1)
            let n = Int(plain[base + 5])
            guard probeReqHdr + 3 * n <= count else { throw FrameError.outOfBounds }
            var specs: [ProbeSpec] = []
            specs.reserveCapacity(n)
            for i in 0..<n {
                let o = base + probeReqHdr + 3 * i
                specs.append(ProbeSpec(size: readBE16(plain, o), count: plain[o + 2]))
            }
            var f = ParsedFrame(type: .probeReq)
            f.gen = gen
            f.specs = specs
            return f

        case .probe:
            guard count >= probeHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .probe)
            f.gen = readBE32(plain, base + 1)
            f.probeSize = readBE16(plain, base + 5)
            return f

        case .shapeCfg:
            guard count >= shapeCfgLen else { throw FrameError.truncated }
            var f = ParsedFrame(type: .shapeCfg)
            f.winLo = readBE16(plain, base + 1)
            f.winHi = readBE16(plain, base + 3)
            f.maxWire = readBE16(plain, base + 5)
            return f

        case .fecData:
            guard count >= fecDataHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .fecData)
            f.fecGen = readBE32(plain, base + 1)
            f.fecIdx = readBE16(plain, base + 5)
            f.data = Data(plain[(base + fecDataHdr)..<(base + count)])
            return f

        case .fecDataR:
            guard count >= fecDataRHdr else { throw FrameError.truncated }
            let innerLen = Int(readBE16(plain, base + 7))
            let off = fecDataRHdr + innerLen
            guard off + embRepairHdr <= count else { throw FrameError.outOfBounds }
            let rE = Int(readBE16(plain, base + off + 6))
            guard off + embRepairHdr + rE <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .fecDataR)
            f.fecGen = readBE32(plain, base + 1)
            f.fecIdx = readBE16(plain, base + 5)
            f.data = Data(plain[(base + fecDataRHdr)..<(base + off)])
            f.fecRGen = readBE32(plain, base + off)
            f.fecK = readBE16(plain, base + off + 4)
            f.fecE = UInt16(rE)
            f.fecSeed = readBE32(plain, base + off + 8)
            f.repair = Data(plain[(base + off + embRepairHdr)..<(base + off + embRepairHdr + rE)])
            return f

        case .fecRepair:
            guard count >= fecRepairHdr else { throw FrameError.truncated }
            let e = Int(readBE16(plain, base + 7))
            guard fecRepairHdr + e <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .fecRepair)
            f.fecGen = readBE32(plain, base + 1)
            f.fecK = readBE16(plain, base + 5)
            f.fecE = UInt16(e)
            f.fecSeed = readBE32(plain, base + 9)
            f.data = Data(plain[(base + fecRepairHdr)..<(base + fecRepairHdr + e)])
            return f

        case .fecCfg:
            guard count >= fecCfgLen else { throw FrameError.truncated }
            var f = ParsedFrame(type: .fecCfg)
            f.redundancy = readBE16(plain, base + 1)
            f.fecLossQ16 = readBE16(plain, base + 3)
            if count >= fecCfgFlagsLen {
                f.fecFlags = plain[base + 5]
            }
            return f

        case .nack:
            guard count >= nackHdr else { throw FrameError.truncated }
            let n = Int(plain[base + 1])
            guard nackHdr + nackEntryLen * n <= count else { throw FrameError.outOfBounds }
            var nacks: [NackEntry] = []
            nacks.reserveCapacity(n)
            for i in 0..<n {
                let o = base + nackHdr + nackEntryLen * i
                nacks.append(NackEntry(
                    gen: readBE32(plain, o),
                    have: readBE16(plain, o + 4),
                    tryNum: plain[o + 6]
                ))
            }
            var f = ParsedFrame(type: .nack)
            f.nacks = nacks
            return f

        case .ack:
            guard count >= ackLen else { throw FrameError.truncated }
            var f = ParsedFrame(type: .ack)
            f.ack = AckPayload(
                path: plain[base + 1],
                ctr: readBE64(plain, base + 2),
                packets: readBE64(plain, base + 10),
                bytes: readBE64(plain, base + 18),
                recvAtMicros: readBE64(plain, base + 26),
                holdMicros: readBE32(plain, base + 34)
            )
            return f

        case .status:
            guard count >= statusLen else { throw FrameError.truncated }
            var f = ParsedFrame(type: .status)
            f.hop = plain[base + 1]
            f.minRTTms = readBE16(plain, base + 2)
            f.lossQ16 = readBE16(plain, base + 4)
            f.btlBwKbps = readBE32(plain, base + 6)
            f.winLo = readBE16(plain, base + 10)
            f.winHi = readBE16(plain, base + 12)
            return f

        case .kem:
            guard count >= kemHdr else { throw FrameError.truncated }
            let n = Int(plain[base + 8])
            guard kemHdr + n <= count else { throw FrameError.outOfBounds }
            return ParsedFrame(type: .kem)

        case .stream:
            guard count >= streamHdr else { throw FrameError.truncated }
            let n = Int(readBE16(plain, base + 1))
            guard streamHdr + n <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .stream)
            f.token = readBE32(plain, base + 3)
            f.data = Data(plain[(base + streamHdr)..<(base + streamHdr + n)])
            return f

        case .ports:
            guard count >= 3 else { throw FrameError.truncated }
            let n = Int(plain[base + 1])
            var f = ParsedFrame(type: .ports)
            if n == 0 {
                f.carry = plain[base + 2]
                return f
            }
            guard n <= maxPorts, 2 + 2 * n <= count else { throw FrameError.outOfBounds }
            var list: [UInt16] = []
            list.reserveCapacity(n)
            for i in 0..<n {
                list.append(readBE16(plain, base + 2 + 2 * i))
            }
            f.ports = list
            return f
        }
    }

    // MARK: - Big-Endian Helpers

    @inline(__always)
    private static func putBE16(_ p: UnsafeMutableBufferPointer<UInt8>, _ off: Int, _ v: UInt16) {
        p[off] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 1] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    private static func putBE32(_ p: UnsafeMutableBufferPointer<UInt8>, _ off: Int, _ v: UInt32) {
        p[off] = UInt8(truncatingIfNeeded: v >> 24)
        p[off + 1] = UInt8(truncatingIfNeeded: v >> 16)
        p[off + 2] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 3] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    private static func putBE64(_ p: UnsafeMutableBufferPointer<UInt8>, _ off: Int, _ v: UInt64) {
        p[off] = UInt8(truncatingIfNeeded: v >> 56)
        p[off + 1] = UInt8(truncatingIfNeeded: v >> 48)
        p[off + 2] = UInt8(truncatingIfNeeded: v >> 40)
        p[off + 3] = UInt8(truncatingIfNeeded: v >> 32)
        p[off + 4] = UInt8(truncatingIfNeeded: v >> 24)
        p[off + 5] = UInt8(truncatingIfNeeded: v >> 16)
        p[off + 6] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 7] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    private static func readBE16(_ d: Data, _ idx: Data.Index) -> UInt16 {
        (UInt16(d[idx]) << 8) | UInt16(d[idx + 1])
    }

    @inline(__always)
    private static func readBE32(_ d: Data, _ idx: Data.Index) -> UInt32 {
        (UInt32(d[idx]) << 24) | (UInt32(d[idx + 1]) << 16) | (UInt32(d[idx + 2]) << 8) | UInt32(d[idx + 3])
    }

    @inline(__always)
    private static func readBE64(_ d: Data, _ idx: Data.Index) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 {
            v = (v << 8) | UInt64(d[idx + i])
        }
        return v
    }
}

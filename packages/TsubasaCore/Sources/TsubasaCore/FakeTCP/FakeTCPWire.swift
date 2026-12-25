// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Portable, syscall-free IPv4+TCP framing, Windows-desktop / Linux-server stack look,
/// RFC 5961 RST resistance, and `FakeTCPEndpoint` state machine matching
/// `third_party/tsubasa/internal/faketcp/{faketcp,conn,stack}.go` bit-for-bit.
public enum FakeTCPConstants {
    public static let ipv4HdrLen = 20
    public static let tcpHdrLen = 20
    public static let hdrOverhead = ipv4HdrLen + tcpHdrLen // 40 (12 bytes more than IP+UDP's 28)
    public static let maxPayload = 0xFFFF - hdrOverhead    // 65495

    public static let flagFIN: UInt8 = 1 << 0
    public static let flagSYN: UInt8 = 1 << 1
    public static let flagRST: UInt8 = 1 << 2
    public static let flagPSH: UInt8 = 1 << 3
    public static let flagACK: UInt8 = 1 << 4

    public static let mss: UInt16 = 1460
    public static let synWindow: UInt16 = 64240

    public static let dialerTTL: UInt8 = 128
    public static let dialerScale: UInt8 = 8
    public static let dialerWindow: UInt32 = 262_656
    public static let dialerMost: UInt32 = 65535 << 8

    public static let listenerTTL: UInt8 = 64
    public static let listenerScale: UInt8 = 7
    public static let listenerWindow: UInt32 = 64_128
    public static let listenerMost: UInt32 = 3 << 20
}

public enum FakeTCPError: Error, LocalizedError, Equatable {
    case shortPacket
    case notTCP
    case badChecksum
    case unsupported(String)

    public var errorDescription: String? {
        switch self {
        case .shortPacket: return "faketcp: packet too short"
        case .notTCP: return "faketcp: not an IPv4/TCP packet"
        case .badChecksum: return "faketcp: bad TCP checksum"
        case .unsupported(let m): return "faketcp: \(m)"
        }
    }
}

public struct FakeTCPSegment: Equatable, Sendable {
    public var srcIP: (UInt8, UInt8, UInt8, UInt8)
    public var dstIP: (UInt8, UInt8, UInt8, UInt8)
    public var srcPort: UInt16
    public var dstPort: UInt16
    public var seq: UInt32
    public var ack: UInt32
    public var flags: UInt8
    public var payload: Data
    public var options: [UInt8]
    public var window: UInt16
    public var id: UInt16
    public var ttl: UInt8

    public init(
        srcIP: (UInt8, UInt8, UInt8, UInt8),
        dstIP: (UInt8, UInt8, UInt8, UInt8),
        srcPort: UInt16,
        dstPort: UInt16,
        seq: UInt32,
        ack: UInt32,
        flags: UInt8,
        payload: Data = Data(),
        options: [UInt8] = [],
        window: UInt16 = FakeTCPConstants.synWindow,
        id: UInt16 = 0,
        ttl: UInt8 = FakeTCPConstants.dialerTTL
    ) {
        self.srcIP = srcIP
        self.dstIP = dstIP
        self.srcPort = srcPort
        self.dstPort = dstPort
        self.seq = seq
        self.ack = ack
        self.flags = flags
        self.payload = payload
        self.options = options
        self.window = window
        self.id = id
        self.ttl = ttl
    }

    public static func == (lhs: FakeTCPSegment, rhs: FakeTCPSegment) -> Bool {
        lhs.srcIP.0 == rhs.srcIP.0 && lhs.srcIP.1 == rhs.srcIP.1 && lhs.srcIP.2 == rhs.srcIP.2 && lhs.srcIP.3 == rhs.srcIP.3
            && lhs.dstIP.0 == rhs.dstIP.0 && lhs.dstIP.1 == rhs.dstIP.1 && lhs.dstIP.2 == rhs.dstIP.2 && lhs.dstIP.3 == rhs.dstIP.3
            && lhs.srcPort == rhs.srcPort && lhs.dstPort == rhs.dstPort
            && lhs.seq == rhs.seq && lhs.ack == rhs.ack
            && lhs.flags == rhs.flags && lhs.payload == rhs.payload
            && lhs.options == rhs.options && lhs.window == rhs.window
            && lhs.id == rhs.id && lhs.ttl == rhs.ttl
    }
}

public enum FakeTCPWire {
    /// Serializes a full IPv4 + TCP packet with valid IPv4 header checksum and TCP checksum.
    public static func buildPacket(_ s: FakeTCPSegment) -> Data? {
        let hdr = FakeTCPConstants.tcpHdrLen + s.options.count
        let total = FakeTCPConstants.ipv4HdrLen + hdr + s.payload.count
        guard total <= 0xFFFF, (hdr % 4) == 0 else { return nil }

        var b = [UInt8](repeating: 0, count: total)
        // IPv4 header
        b[0] = 0x45
        b[2] = UInt8((total >> 8) & 0xFF)
        b[3] = UInt8(total & 0xFF)
        b[4] = UInt8(s.id >> 8)
        b[5] = UInt8(s.id & 0xFF)
        b[6] = 0x40 // DF
        b[8] = s.ttl
        b[9] = 6 // TCP
        b[12] = s.srcIP.0; b[13] = s.srcIP.1; b[14] = s.srcIP.2; b[15] = s.srcIP.3
        b[16] = s.dstIP.0; b[17] = s.dstIP.1; b[18] = s.dstIP.2; b[19] = s.dstIP.3
        let ipSum = internetChecksum(b[0..<FakeTCPConstants.ipv4HdrLen])
        b[10] = UInt8(ipSum >> 8)
        b[11] = UInt8(ipSum & 0xFF)

        // TCP header
        let tOff = FakeTCPConstants.ipv4HdrLen
        b[tOff + 0] = UInt8(s.srcPort >> 8)
        b[tOff + 1] = UInt8(s.srcPort & 0xFF)
        b[tOff + 2] = UInt8(s.dstPort >> 8)
        b[tOff + 3] = UInt8(s.dstPort & 0xFF)
        b[tOff + 4] = UInt8(truncatingIfNeeded: s.seq >> 24)
        b[tOff + 5] = UInt8(truncatingIfNeeded: s.seq >> 16)
        b[tOff + 6] = UInt8(truncatingIfNeeded: s.seq >> 8)
        b[tOff + 7] = UInt8(truncatingIfNeeded: s.seq)
        b[tOff + 8] = UInt8(truncatingIfNeeded: s.ack >> 24)
        b[tOff + 9] = UInt8(truncatingIfNeeded: s.ack >> 16)
        b[tOff + 10] = UInt8(truncatingIfNeeded: s.ack >> 8)
        b[tOff + 11] = UInt8(truncatingIfNeeded: s.ack)
        b[tOff + 12] = UInt8((hdr / 4) << 4)
        b[tOff + 13] = s.flags
        b[tOff + 14] = UInt8(s.window >> 8)
        b[tOff + 15] = UInt8(s.window & 0xFF)
        for i in 0..<s.options.count {
            b[tOff + FakeTCPConstants.tcpHdrLen + i] = s.options[i]
        }
        if !s.payload.isEmpty {
            let pBytes = Array(s.payload)
            for i in 0..<pBytes.count {
                b[tOff + hdr + i] = pBytes[i]
            }
        }
        let tcpLen = hdr + s.payload.count
        let tSum = tcpChecksum(src: s.srcIP, dst: s.dstIP, tcpSegment: b[tOff..<(tOff + tcpLen)])
        b[tOff + 16] = UInt8(tSum >> 8)
        b[tOff + 17] = UInt8(tSum & 0xFF)
        return Data(b)
    }

    /// Length of a TLS ApplicationData record (`0x17 0x03 0x03 len16`) at the start of `data`, or `0` if none.
    /// Matching `third_party/tsubasa/internal/faketcp/faketcp.go:record`.
    public static func tlsRecordLength(_ data: Data) -> Int {
        guard data.count >= 5 else { return 0 }
        let base = data.startIndex
        guard data[base] == 0x17, data[base + 1] == 0x03, data[base + 2] == 0x03 else {
            return 0
        }
        return 5 + ((Int(data[base + 3]) << 8) | Int(data[base + 4]))
    }

    /// Splits a GRO/LRO-coalesced Fake-TCP payload consisting of back-to-back TLS ApplicationData
    /// records (`0x17 0x03 0x03 len16`) back into individual wire records (`faketcp.go:cut`).
    public static func cutCoalesced(_ data: Data) -> [Data] {
        var remaining = data
        var out: [Data] = []
        while !remaining.isEmpty {
            let n = tlsRecordLength(remaining)
            if n > 0 && n < remaining.count {
                let split = remaining.startIndex.advanced(by: n)
                out.append(Data(remaining[remaining.startIndex..<split]))
                remaining = remaining[split..<remaining.endIndex]
            } else {
                out.append(Data(remaining))
                break
            }
        }
        return out
    }

    /// Parses and verifies an IPv4 + TCP packet.
    public static func parsePacket(_ raw: Data) throws -> FakeTCPSegment {
        try parsePacket(raw, verifyChecksum: true)
    }

    static func parsePacket(_ raw: Data, verifyChecksum: Bool) throws -> FakeTCPSegment {
        let b = Array(raw)
        guard b.count >= FakeTCPConstants.ipv4HdrLen else { throw FakeTCPError.shortPacket }
        guard (b[0] >> 4) == 4 && b[9] == 6 else { throw FakeTCPError.notTCP }
        let ihl = Int(b[0] & 0x0F) * 4
        guard ihl >= FakeTCPConstants.ipv4HdrLen && b.count >= ihl + FakeTCPConstants.tcpHdrLen else {
            throw FakeTCPError.shortPacket
        }
        let total = (Int(b[2]) << 8) | Int(b[3])
        guard total >= ihl + FakeTCPConstants.tcpHdrLen && total <= b.count else {
            throw FakeTCPError.shortPacket
        }
        let t = b[ihl..<total]
        let dataOff = Int(t[t.startIndex + 12] >> 4) * 4
        guard dataOff >= FakeTCPConstants.tcpHdrLen && dataOff <= t.count else {
            throw FakeTCPError.shortPacket
        }

        let srcIP = (b[12], b[13], b[14], b[15])
        let dstIP = (b[16], b[17], b[18], b[19])
        if verifyChecksum {
            guard tcpChecksum(src: srcIP, dst: dstIP, tcpSegment: t) == 0 else {
                throw FakeTCPError.badChecksum
            }
        }

        let ti = t.startIndex
        let srcPort = (UInt16(t[ti]) << 8) | UInt16(t[ti + 1])
        let dstPort = (UInt16(t[ti + 2]) << 8) | UInt16(t[ti + 3])
        let seq0 = UInt32(t[ti + 4]) << 24
        let seq1 = UInt32(t[ti + 5]) << 16
        let seq2 = UInt32(t[ti + 6]) << 8
        let seq3 = UInt32(t[ti + 7])
        let ack0 = UInt32(t[ti + 8]) << 24
        let ack1 = UInt32(t[ti + 9]) << 16
        let ack2 = UInt32(t[ti + 10]) << 8
        let ack3 = UInt32(t[ti + 11])
        let flags = t[ti + 13]
        let window = (UInt16(t[ti + 14]) << 8) | UInt16(t[ti + 15])
        let id = (UInt16(b[4]) << 8) | UInt16(b[5])
        let ttl = b[8]
        let opts = Array(t[(ti + FakeTCPConstants.tcpHdrLen)..<(ti + dataOff)])
        let payload = Data(t[(ti + dataOff)..<t.endIndex])

        return FakeTCPSegment(
            srcIP: srcIP,
            dstIP: dstIP,
            srcPort: srcPort,
            dstPort: dstPort,
            seq: seq0 | seq1 | seq2 | seq3,
            ack: ack0 | ack1 | ack2 | ack3,
            flags: flags,
            payload: payload,
            options: opts,
            window: window,
            id: id,
            ttl: ttl
        )
    }

    public static func internetChecksum(_ slice: ArraySlice<UInt8>) -> UInt16 {
        var acc: UInt32 = 0
        var i = slice.startIndex
        let end = slice.endIndex
        while i + 1 < end {
            let word = (UInt32(slice[i]) << 8) | UInt32(slice[i + 1])
            acc &+= word
            i += 2
        }
        if i < end {
            acc &+= UInt32(slice[i]) << 8
        }
        while (acc >> 16) != 0 {
            acc = (acc & 0xFFFF) + (acc >> 16)
        }
        return ~UInt16(truncatingIfNeeded: acc)
    }

    public static func tcpChecksum(
        src: (UInt8, UInt8, UInt8, UInt8),
        dst: (UInt8, UInt8, UInt8, UInt8),
        tcpSegment: ArraySlice<UInt8>
    ) -> UInt16 {
        let len = tcpSegment.count
        var acc: UInt32 = 0
        acc &+= (UInt32(src.0) << 8) | UInt32(src.1)
        acc &+= (UInt32(src.2) << 8) | UInt32(src.3)
        acc &+= (UInt32(dst.0) << 8) | UInt32(dst.1)
        acc &+= (UInt32(dst.2) << 8) | UInt32(dst.3)
        acc &+= 6 // IPPROTO_TCP
        acc &+= UInt32(len & 0xFFFF)

        var i = tcpSegment.startIndex
        let end = tcpSegment.endIndex
        while i + 1 < end {
            let word = (UInt32(tcpSegment[i]) << 8) | UInt32(tcpSegment[i + 1])
            acc &+= word
            i += 2
        }
        if i < end {
            acc &+= UInt32(tcpSegment[i]) << 8
        }
        while (acc >> 16) != 0 {
            acc = (acc & 0xFFFF) + (acc >> 16)
        }
        return ~UInt16(truncatingIfNeeded: acc)
    }
}

/// Pure, thread-safe Fake-TCP connection state machine with Windows-desktop / Linux-server
/// TCP stack fingerprinting and RFC 5961 RST resistance.
public final class FakeTCPEndpoint: @unchecked Sendable {
    public enum ConnectionState: Equatable, Sendable {
        case initial
        case synSent
        case synRcvd
        case established
        case closed
    }

    private struct Offer {
        var scale: Int8 = -1
        var sack: Bool = false
        var ts: Bool = false
    }

    private struct Mutable {
        var st: ConnectionState
        var sndSeq: UInt32
        var rcvSeq: UInt32 = 0
        let synSeq: UInt32
        var peer = Offer()
        var win: UInt32 = 0
        var unread: UInt32 = 0
        var tuned: UInt32 = 0
        var ipID: UInt16
    }

    public let localIP: (UInt8, UInt8, UInt8, UInt8)
    public let remoteIP: (UInt8, UInt8, UInt8, UInt8)
    public let localPort: UInt16
    public let remotePort: UInt16
    public let isServer: Bool

    private let lock: OSAllocatedUnfairLock<Mutable>

    public init(
        localIP: (UInt8, UInt8, UInt8, UInt8),
        localPort: UInt16,
        remoteIP: (UInt8, UInt8, UInt8, UInt8),
        remotePort: UInt16,
        isn: UInt32,
        isServer: Bool = false
    ) {
        self.localIP = localIP
        self.localPort = localPort
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.isServer = isServer
        let initID = UInt16(truncatingIfNeeded: isn >> 16) ^ UInt16(truncatingIfNeeded: isn)
        self.lock = OSAllocatedUnfairLock(initialState: Mutable(
            st: .initial,
            sndSeq: isn,
            synSeq: isn,
            ipID: initID
        ))
    }

    public var isEstablished: Bool {
        lock.withLock { $0.st == .established }
    }

    public var isClosed: Bool {
        lock.withLock { $0.st == .closed }
    }

    public var currentState: ConnectionState {
        lock.withLock { $0.st }
    }

    /// Emits a SYN (or retransmits it) while not yet established/closed.
    public func open() -> Data? {
        guard !isServer else { return nil }
        return lock.withLock { m in
            if m.st == .established || m.st == .closed { return nil }
            m.st = .synSent
            m.sndSeq = m.synSeq
            return makeSegmentLocked(&m, flags: FakeTCPConstants.flagSYN, payload: Data())
        }
    }

    /// Wraps one payload datagram into a `PSH|ACK` TCP segment, advancing `sndSeq`.
    public func seal(_ data: Data) -> Data? {
        guard data.count <= FakeTCPConstants.maxPayload else { return nil }
        return lock.withLock { m in
            guard m.st == .established else { return nil }
            let pkt = makeSegmentLocked(&m, flags: FakeTCPConstants.flagPSH | FakeTCPConstants.flagACK, payload: data)
            m.sndSeq &+= UInt32(data.count)
            return pkt
        }
    }

    /// Wraps a batch of datagrams into consecutive TCP segments (`faketcp/conn.go:seal`).
    /// When `joined == true` (`Cap312` TLS-record uncoalescing), omits `PSH` on interior segments
    /// (`i < data.count - 1`) that are self-delimiting TLS records (`0x17 0x03 0x03 len16`), setting
    /// `ACK|PSH` only on the last segment or non-TLS-record segments.
    public func sealBatch(_ data: [Data], joined: Bool = false) -> [Data] {
        guard !data.isEmpty else { return [] }
        return lock.withLock { m in
            guard m.st == .established else { return [] }
            var out: [Data] = []
            out.reserveCapacity(data.count)
            let lastIdx = data.count - 1
            for (i, d) in data.enumerated() {
                guard d.count <= FakeTCPConstants.maxPayload else { continue }
                let elidePSH = joined && i < lastIdx && FakeTCPWire.tlsRecordLength(d) == d.count
                let flags: UInt8 = elidePSH
                    ? FakeTCPConstants.flagACK
                    : (FakeTCPConstants.flagACK | FakeTCPConstants.flagPSH)
                if let pkt = makeSegmentLocked(&m, flags: flags, payload: d) {
                    out.append(pkt)
                    m.sndSeq &+= UInt32(d.count)
                }
            }
            return out
        }
    }

    /// Processes an inbound IPv4/TCP packet, returning any control replies and recovered payloads.
    public func onPacket(_ raw: Data) -> (send: [Data], deliver: [Data]) {
        guard let s = try? FakeTCPWire.parsePacket(raw, verifyChecksum: false) else {
            return ([], [])
        }
        return lock.withLock { m in
            let needsChecksum = (m.st != .established) || ((s.flags & (FakeTCPConstants.flagSYN | FakeTCPConstants.flagRST)) != 0)
            if needsChecksum {
                guard (try? FakeTCPWire.parsePacket(raw, verifyChecksum: true)) != nil else {
                    return ([], [])
                }
            }
            if (s.flags & FakeTCPConstants.flagRST) != 0 {
                return (handleResetLocked(&m, seg: s), [])
            }

            if isServer && (m.st == .initial || m.st == .synRcvd) && (s.flags & FakeTCPConstants.flagSYN) != 0 {
                m.peer = Self.parseOffer(s.options)
                m.rcvSeq = s.seq &+ 1
                m.sndSeq = m.synSeq
                m.st = .synRcvd
                let synAck = makeSegmentLocked(&m, flags: FakeTCPConstants.flagSYN | FakeTCPConstants.flagACK, payload: Data())
                m.sndSeq &+= 1
                return (synAck.map { [$0] } ?? [], [])
            }

            if !isServer && m.st == .synSent
                && (s.flags & FakeTCPConstants.flagSYN) != 0
                && (s.flags & FakeTCPConstants.flagACK) != 0 {
                m.peer = Self.parseOffer(s.options)
                m.rcvSeq = s.seq &+ 1
                m.sndSeq = m.synSeq &+ 1
                m.st = .established
                let ackPkt = makeSegmentLocked(&m, flags: FakeTCPConstants.flagACK, payload: Data())
                return (ackPkt.map { [$0] } ?? [], [])
            }

            if isServer && m.st == .synRcvd && (s.flags & FakeTCPConstants.flagACK) != 0 {
                m.st = .established
            }
            if m.st != .established {
                return ([], [])
            }
            if !s.payload.isEmpty {
                let end = s.seq &+ UInt32(s.payload.count)
                if Int32(bitPattern: end &- m.rcvSeq) > 0 {
                    m.rcvSeq = end
                }
                noteArrivedLocked(&m, count: UInt32(s.payload.count))
                return ([], [Data(s.payload)])
            }
            return ([], [])
        }
    }

    /// Emits a `RST|ACK` teardown packet.
    public func reset() -> Data? {
        lock.withLock { m in
            makeSegmentLocked(&m, flags: FakeTCPConstants.flagRST | FakeTCPConstants.flagACK, payload: Data())
        }
    }

    // MARK: - RFC 5961 RST Handling & Stack Fingerprinting

    private func handleResetLocked(_ m: inout Mutable, seg s: FakeTCPSegment) -> [Data] {
        switch m.st {
        case .synSent:
            if (s.flags & FakeTCPConstants.flagACK) != 0 && s.ack == (m.synSeq &+ 1) {
                m.st = .closed
            }
        case .synRcvd:
            if s.seq == m.rcvSeq {
                m.st = .closed
            }
        case .established:
            let win = m.win == 0 ? UInt32(FakeTCPConstants.synWindow) : m.win
            let d = s.seq &- m.rcvSeq
            if d == 0 {
                m.st = .closed
            } else if d < win {
                if let challenge = makeSegmentLocked(&m, flags: FakeTCPConstants.flagACK, payload: Data()) {
                    return [challenge]
                }
            }
        case .initial, .closed:
            break
        }
        return []
    }

    private func makeSegmentLocked(_ m: inout Mutable, flags: UInt8, payload: Data) -> Data? {
        let opts: [UInt8] = (flags & FakeTCPConstants.flagSYN) != 0 ? synOptionsLocked(m) : []
        let win = windowFieldLocked(&m, flags: flags)
        let id = nextIdentLocked(&m, flags: flags)
        let ttl = isServer ? FakeTCPConstants.listenerTTL : FakeTCPConstants.dialerTTL
        let seg = FakeTCPSegment(
            srcIP: localIP,
            dstIP: remoteIP,
            srcPort: localPort,
            dstPort: remotePort,
            seq: m.sndSeq,
            ack: m.rcvSeq,
            flags: flags,
            payload: payload,
            options: opts,
            window: win,
            id: id,
            ttl: ttl
        )
        return FakeTCPWire.buildPacket(seg)
    }

    private func synOptionsLocked(_ m: Mutable) -> [UInt8] {
        let mssHi = UInt8(FakeTCPConstants.mss >> 8)
        let mssLo = UInt8(FakeTCPConstants.mss & 0xFF)
        if !isServer {
            // Windows desktop SYN options: MSS=1460, NOP, WScale=8, NOP, NOP, SACKPerm (12B)
            return [2, 4, mssHi, mssLo, 1, 3, 3, FakeTCPConstants.dialerScale, 1, 1, 4, 2]
        }
        var o: [UInt8] = [2, 4, mssHi, mssLo]
        if m.peer.sack {
            o.append(contentsOf: [1, 1, 4, 2])
        }
        if m.peer.scale >= 0 {
            o.append(contentsOf: [1, 3, 3, FakeTCPConstants.listenerScale])
        }
        return o
    }

    private func scaleLocked(_ m: Mutable) -> UInt8 {
        if m.peer.scale < 0 { return 0 }
        return isServer ? FakeTCPConstants.listenerScale : FakeTCPConstants.dialerScale
    }

    private func windowFieldLocked(_ m: inout Mutable, flags: UInt8) -> UInt16 {
        if (flags & FakeTCPConstants.flagSYN) != 0 {
            return FakeTCPConstants.synWindow
        }
        if m.win == 0 {
            m.win = isServer ? FakeTCPConstants.listenerWindow : FakeTCPConstants.dialerWindow
        }
        let free = m.win - min(m.unread, m.win / 4)
        m.unread = 0
        let s = scaleLocked(m)
        if s > 0 {
            return UInt16(truncatingIfNeeded: free >> UInt32(s))
        }
        return UInt16(min(free, 0xFFFF))
    }

    private func noteArrivedLocked(_ m: inout Mutable, count: UInt32) {
        if m.win == 0 {
            _ = windowFieldLocked(&m, flags: 0)
        }
        m.unread &+= count
        m.tuned &+= count
        if m.tuned >= m.win / 2 {
            var most = isServer ? FakeTCPConstants.listenerMost : FakeTCPConstants.dialerMost
            if scaleLocked(m) == 0 {
                most = 0xFFFF
            }
            m.win = min(m.win &* 2, most)
            m.tuned = 0
        }
    }

    private func nextIdentLocked(_ m: inout Mutable, flags: UInt8) -> UInt16 {
        if isServer && (flags & FakeTCPConstants.flagSYN) != 0 {
            return 0
        }
        m.ipID &+= 1
        return m.ipID
    }

    private static func parseOffer(_ opts: [UInt8]) -> Offer {
        var o = Offer()
        var i = 0
        while i < opts.count {
            let kind = opts[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < opts.count else { break }
            let n = Int(opts[i + 1])
            guard n >= 2 && i + n <= opts.count else { break }
            if kind == 3 && n == 3 {
                o.scale = Int8(min(opts[i + 2], 14))
            } else if kind == 4 && n == 2 {
                o.sack = true
            } else if kind == 8 && n == 10 {
                o.ts = true
            }
            i += n
        }
        return o
    }
}

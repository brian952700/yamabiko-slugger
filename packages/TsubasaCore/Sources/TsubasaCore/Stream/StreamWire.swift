import Foundation

// MARK: - Stream Wire Framing & Data Structures (bit-exact with `tsubasa/internal/stream/wire.go`)

enum StreamFrameType: UInt8 {
    case stream = 0x01
    case ack = 0x02
    case maxData = 0x03
    case reset = 0x04
    case open = 0x05
    case ping = 0x06
    case repair = 0x07
    case rebuilt = 0x08
    case ackFreq = 0x09
    case datagram = 0x0A
}

enum StreamWireConstants {
    static let flagFIN: UInt8 = 0x01
    static let streamFrameOverhead = 1 + 1 + 10 + 10 + 10 // 32 bytes worst-case
    static let repairHeader = 10 + 1 + 10 + 8 + 4 + 3     // 36 bytes worst-case
}

struct StreamAckRange: Equatable {
    var lo: UInt64
    var hi: UInt64
}

struct StreamWireFrame {
    var type: StreamFrameType
    var id: UInt64 = 0
    var off: UInt64 = 0
    var fin: Bool = false
    var data: Data = Data()
    var max: UInt64 = 0
    var code: UInt8 = 0
    var addr: String = ""
    var ranges: [StreamAckRange] = []
    var ackDelay: UInt64 = 0
    var seed: UInt32 = 0
}

enum StreamWireCodec {
    @inline(__always)
    static func appendUvarint(_ out: inout [UInt8], _ value: UInt64) {
        var v = value
        while v >= 0x80 {
            out.append(UInt8(v & 0x7F) | 0x80)
            v >>= 7
        }
        out.append(UInt8(v))
    }

    @inline(__always)
    static func appendBE64(_ out: inout [UInt8], _ v: UInt64) {
        out.append(UInt8(truncatingIfNeeded: v >> 56))
        out.append(UInt8(truncatingIfNeeded: v >> 48))
        out.append(UInt8(truncatingIfNeeded: v >> 40))
        out.append(UInt8(truncatingIfNeeded: v >> 32))
        out.append(UInt8(truncatingIfNeeded: v >> 24))
        out.append(UInt8(truncatingIfNeeded: v >> 16))
        out.append(UInt8(truncatingIfNeeded: v >> 8))
        out.append(UInt8(truncatingIfNeeded: v))
    }

    @inline(__always)
    static func appendBE32(_ out: inout [UInt8], _ v: UInt32) {
        out.append(UInt8(truncatingIfNeeded: v >> 24))
        out.append(UInt8(truncatingIfNeeded: v >> 16))
        out.append(UInt8(truncatingIfNeeded: v >> 8))
        out.append(UInt8(truncatingIfNeeded: v))
    }

    static func appendStreamHeader(_ out: inout [UInt8], id: UInt64, off: UInt64, length: UInt64, fin: Bool) {
        out.append(StreamFrameType.stream.rawValue)
        out.append(fin ? StreamWireConstants.flagFIN : 0)
        appendUvarint(&out, id)
        appendUvarint(&out, off)
        appendUvarint(&out, length)
    }

    static func appendOpen(_ out: inout [UInt8], id: UInt64, addr: String) {
        let utf8 = Array(addr.utf8)
        let n = min(utf8.count, 255)
        out.append(StreamFrameType.open.rawValue)
        appendUvarint(&out, id)
        out.append(UInt8(n))
        if n > 0 {
            out.append(contentsOf: utf8.prefix(n))
        }
    }

    static func appendMaxData(_ out: inout [UInt8], id: UInt64, max: UInt64) {
        out.append(StreamFrameType.maxData.rawValue)
        appendUvarint(&out, id)
        appendUvarint(&out, max)
    }

    static func appendReset(_ out: inout [UInt8], id: UInt64, code: UInt8) {
        out.append(StreamFrameType.reset.rawValue)
        appendUvarint(&out, id)
        out.append(code)
    }

    static func appendAckFreq(_ out: inout [UInt8], seq: UInt64, every: UInt64, delayUs: UInt64) {
        out.append(StreamFrameType.ackFreq.rawValue)
        appendUvarint(&out, seq)
        appendUvarint(&out, every)
        appendUvarint(&out, delayUs)
    }

    static func appendRepair(_ out: inout [UInt8], first: UInt64, covered: UInt64, seed: UInt32, coded: [UInt8]) {
        out.append(StreamFrameType.repair.rawValue)
        appendUvarint(&out, first)
        appendBE64(&out, covered)
        appendBE32(&out, seed)
        appendUvarint(&out, UInt64(coded.count))
        out.append(contentsOf: coded)
    }

    static func appendRebuilt(_ out: inout [UInt8], first: UInt64, bitmap: UInt64) {
        out.append(StreamFrameType.rebuilt.rawValue)
        appendUvarint(&out, first)
        appendUvarint(&out, bitmap)
    }

    /// Encodes `ranges` (highest-first, disjoint, non-adjacent) matching Go's `appendAck`.
    static func appendAck(_ out: inout [UInt8], ranges: [StreamAckRange], delayUs: UInt64) {
        guard let first = ranges.first else { return }
        out.append(StreamFrameType.ack.rawValue)
        appendUvarint(&out, first.hi)
        appendUvarint(&out, delayUs)
        appendUvarint(&out, UInt64(ranges.count - 1))
        appendUvarint(&out, first.hi - first.lo)
        var prevLo = first.lo
        for r in ranges.dropFirst() {
            appendUvarint(&out, prevLo - r.hi - 2)
            appendUvarint(&out, r.hi - r.lo)
            prevLo = r.lo
        }
    }

    static func parsePacket(_ packet: Data) -> (pn: UInt64, frames: [StreamWireFrame])? {
        return packet.withUnsafeBytes { raw -> (UInt64, [StreamWireFrame])? in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let count = raw.count
            var idx = 0

            func readUv() -> UInt64? {
                var x: UInt64 = 0
                var s: UInt64 = 0
                var i = 0
                while idx < count {
                    let b = base[idx]
                    idx += 1
                    if i == 9 && b > 1 { return nil }
                    if b < 0x80 {
                        return x | (UInt64(b) << s)
                    }
                    x |= UInt64(b & 0x7F) << s
                    s += 7
                    i += 1
                    if i > 9 { return nil }
                }
                return nil
            }

            func readByte() -> UInt8? {
                guard idx < count else { return nil }
                let b = base[idx]
                idx += 1
                return b
            }

            func readBytes(_ n: Int) -> Data? {
                guard n >= 0, idx + n <= count else { return nil }
                let d = Data(bytes: base.advanced(by: idx), count: n)
                idx += n
                return d
            }

            guard let pn = readUv() else { return nil }
            var frames: [StreamWireFrame] = []
            frames.reserveCapacity(4)

            while idx < count {
                guard let rawType = readByte(), let ft = StreamFrameType(rawValue: rawType) else {
                    return nil
                }
                var f = StreamWireFrame(type: ft)
                switch ft {
                case .stream:
                    guard let flags = readByte(),
                          let id = readUv(),
                          let off = readUv(),
                          let n = readUv(),
                          n <= UInt64(count - idx),
                          let payload = readBytes(Int(n)) else { return nil }
                    f.fin = (flags & StreamWireConstants.flagFIN) != 0
                    f.id = id
                    f.off = off
                    f.data = payload

                case .ack:
                    guard let largest = readUv(),
                          let ackDelay = readUv(),
                          let n = readUv(),
                          let first = readUv(),
                          first <= largest,
                          n <= 256 else { return nil }
                    f.ackDelay = ackDelay
                    var lo = largest - first
                    f.ranges.reserveCapacity(Int(n) + 1)
                    f.ranges.append(StreamAckRange(lo: lo, hi: largest))
                    for _ in 0..<n {
                        guard let gap = readUv(), let ln = readUv() else { return nil }
                        guard lo >= gap + 2, lo - gap - 2 >= ln else { return nil }
                        let hi = lo - gap - 2
                        lo = hi - ln
                        f.ranges.append(StreamAckRange(lo: lo, hi: hi))
                    }

                case .maxData:
                    guard let id = readUv(), let maxV = readUv() else { return nil }
                    f.id = id
                    f.max = maxV

                case .reset:
                    guard let id = readUv(), let code = readByte() else { return nil }
                    f.id = id
                    f.code = code

                case .open:
                    guard let id = readUv(),
                          let n = readByte(),
                          let rawAddr = readBytes(Int(n)) else { return nil }
                    f.id = id
                    f.addr = String(data: rawAddr, encoding: .utf8) ?? ""

                case .ping:
                    break

                case .rebuilt:
                    guard let first = readUv(), let bitmap = readUv() else { return nil }
                    f.off = first
                    f.max = bitmap

                case .ackFreq:
                    guard let seq = readUv(), let every = readUv(), let delayUs = readUv() else { return nil }
                    f.id = seq
                    f.max = every
                    f.off = delayUs

                case .datagram:
                    guard let id = readUv(),
                          let n = readUv(),
                          n <= UInt64(count - idx),
                          let payload = readBytes(Int(n)) else { return nil }
                    f.id = id
                    f.data = payload

                case .repair:
                    guard let first = readUv(), idx + 12 <= count else { return nil }
                    var covered: UInt64 = 0
                    for _ in 0..<8 {
                        covered = (covered << 8) | UInt64(base[idx])
                        idx += 1
                    }
                    var seed: UInt32 = 0
                    for _ in 0..<4 {
                        seed = (seed << 8) | UInt32(base[idx])
                        idx += 1
                    }
                    guard let rawLen = readUv() else { return nil }
                    let n = Int(min(rawLen, 1 << 16))
                    guard let coded = readBytes(n) else { return nil }
                    f.off = first
                    f.max = covered
                    f.seed = seed
                    f.data = coded
                }
                frames.append(f)
            }
            return (pn, frames)
        }
    }

    @inline(__always)
    static func inRanges(_ ranges: [StreamAckRange], pn: UInt64) -> Bool {
        for r in ranges {
            if pn >= r.lo && pn <= r.hi { return true }
        }
        return false
    }
}

// MARK: - Sorted Disjoint Half-Open Interval Set `[start, end)`

struct StreamRange: Equatable {
    var start: UInt64
    var end: UInt64
}

struct StreamRangeSet {
    private(set) var ranges: [StreamRange] = []

    var isEmpty: Bool { ranges.isEmpty }

    var first: StreamRange? { ranges.first }

    var totalSize: UInt64 {
        var total: UInt64 = 0
        for r in ranges {
            total &+= (r.end - r.start)
        }
        return total
    }

    mutating func add(_ start: UInt64, _ end: UInt64) {
        guard start < end else { return }
        // Find first range whose end >= start
        var lo = 0
        var hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if ranges[mid].end < start {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        var ns = start
        var ne = end
        var i = lo
        while i < ranges.count && ranges[i].start <= ne {
            if ranges[i].start < ns { ns = ranges[i].start }
            if ranges[i].end > ne { ne = ranges[i].end }
            i += 1
        }
        let merged = StreamRange(start: ns, end: ne)
        if lo == i {
            ranges.insert(merged, at: lo)
        } else {
            ranges[lo] = merged
            if i > lo + 1 {
                ranges.removeSubrange((lo + 1)..<i)
            }
        }
    }

    mutating func remove(_ start: UInt64, _ end: UInt64) {
        guard start < end, !ranges.isEmpty else { return }
        var lo = 0
        var hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if ranges[mid].end <= start {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        var idx = lo
        while idx < ranges.count && ranges[idx].start < end {
            let r = ranges[idx]
            if r.start < start && r.end > end {
                // Split in two
                ranges[idx] = StreamRange(start: r.start, end: start)
                ranges.insert(StreamRange(start: end, end: r.end), at: idx + 1)
                return
            } else if r.start < start {
                ranges[idx] = StreamRange(start: r.start, end: start)
                idx += 1
            } else if r.end > end {
                ranges[idx] = StreamRange(start: end, end: r.end)
                return
            } else {
                ranges.remove(at: idx)
            }
        }
    }

    func contains(_ x: UInt64) -> Bool {
        var lo = 0
        var hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if ranges[mid].end <= x {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return lo < ranges.count && ranges[lo].start <= x && x < ranges[lo].end
    }

    func covers(_ start: UInt64, _ end: UInt64) -> Bool {
        guard start < end else { return true }
        var lo = 0
        var hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if ranges[mid].end <= start {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return lo < ranges.count && ranges[lo].start <= start && ranges[lo].end >= end
    }

    func prefixEnd(_ from: UInt64) -> UInt64 {
        var lo = 0
        var hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if ranges[mid].end <= from {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        if lo < ranges.count && ranges[lo].start <= from {
            return ranges[lo].end
        }
        return from
    }

    mutating func trimBelow(_ cutoff: UInt64) {
        if cutoff == 0 { return }
        remove(0, cutoff)
    }

    mutating func keepNewest(_ maxCount: Int) {
        if ranges.count > maxCount {
            ranges.removeFirst(ranges.count - maxCount)
        }
    }

    func overlapping(_ start: UInt64, _ end: UInt64) -> [StreamRange] {
        guard start < end, !ranges.isEmpty else { return [] }
        var lo = 0
        var hi = ranges.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if ranges[mid].end <= start {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        var out: [StreamRange] = []
        var i = lo
        while i < ranges.count && ranges[i].start < end {
            out.append(ranges[i])
            i += 1
        }
        return out
    }

    func ackRanges(maxCount: Int) -> [StreamAckRange] {
        guard !ranges.isEmpty else { return [] }
        var out: [StreamAckRange] = []
        out.reserveCapacity(min(maxCount, ranges.count))
        var i = ranges.count - 1
        while i >= 0 && out.count < maxCount {
            out.append(StreamAckRange(lo: ranges[i].start, hi: ranges[i].end - 1))
            i -= 1
        }
        return out
    }
}

// MARK: - Chunked FIFO Byte Queue (Zero O(N) Shifts)

struct StreamByteQueue {
    private var chunks: [Data] = []
    private var headChunk: Int = 0
    private var headOffset: Int = 0
    private(set) var count: Int = 0

    mutating func push(_ data: Data) {
        guard !data.isEmpty else { return }
        chunks.append(data)
        count += data.count
    }

    mutating func read(maxBytes: Int) -> Data {
        guard count > 0, maxBytes > 0 else { return Data() }
        let take = min(count, maxBytes)
        // Fast path: single chunk covers the request cleanly
        if headChunk < chunks.count {
            let first = chunks[headChunk]
            let avail = first.count - headOffset
            if take <= avail {
                let start = first.startIndex.advanced(by: headOffset)
                let slice = Data(first[start..<start.advanced(by: take)])
                headOffset += take
                count -= take
                if headOffset >= first.count {
                    chunks[headChunk] = Data()
                    headChunk += 1
                    headOffset = 0
                    compactIfNeeded()
                }
                return slice
            }
        }
        var out = Data(capacity: take)
        var rem = take
        while rem > 0 && headChunk < chunks.count {
            let c = chunks[headChunk]
            let avail = c.count - headOffset
            let n = min(rem, avail)
            let start = c.startIndex.advanced(by: headOffset)
            out.append(c[start..<start.advanced(by: n)])
            headOffset += n
            rem -= n
            count -= n
            if headOffset >= c.count {
                chunks[headChunk] = Data()
                headChunk += 1
                headOffset = 0
            }
        }
        compactIfNeeded()
        return out
    }

    mutating func discard(_ nRaw: Int) {
        var rem = min(nRaw, count)
        while rem > 0 && headChunk < chunks.count {
            let c = chunks[headChunk]
            let avail = c.count - headOffset
            if rem >= avail {
                rem -= avail
                count -= avail
                chunks[headChunk] = Data()
                headChunk += 1
                headOffset = 0
            } else {
                headOffset += rem
                count -= rem
                rem = 0
            }
        }
        compactIfNeeded()
    }

    func appendAt(into out: inout [UInt8], offset: Int, length: Int) {
        guard length > 0, offset >= 0, offset + length <= count else { return }
        var skip = offset
        var idx = headChunk
        var off = headOffset
        while idx < chunks.count {
            let avail = chunks[idx].count - off
            if skip < avail {
                off += skip
                break
            }
            skip -= avail
            idx += 1
            off = 0
        }
        var rem = length
        while rem > 0 && idx < chunks.count {
            let c = chunks[idx]
            let avail = c.count - off
            let n = min(rem, avail)
            c.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                out.append(contentsOf: UnsafeBufferPointer(start: base.advanced(by: off), count: n))
            }
            rem -= n
            idx += 1
            off = 0
        }
    }

    mutating func reset() {
        chunks.removeAll(keepingCapacity: false)
        headChunk = 0
        headOffset = 0
        count = 0
    }

    private mutating func compactIfNeeded() {
        if headChunk > 0 && headChunk >= chunks.count - headChunk {
            chunks.removeFirst(headChunk)
            headChunk = 0
        }
    }
}

// MARK: - Adaptive Reordering Tolerance (mirrors `internal/stream/reorder.go`)

struct StreamReorderTracker {
    private static let maxWiden = 4
    private static let quietRTTs = 64.0

    private struct Slot {
        var pnPlus1: UInt64 = 0 // 0 = empty slot
        var phase: UInt8 = 0
        var bytes: Int = 0
        var copied: Bool = false
    }

    private(set) var widen: Int = 0
    private var recent = [Slot](repeating: Slot(), count: 64)
    private var nextIdx: Int = 0
    private var quietFrom: ContinuousClock.Instant = .now

    var countRule: Bool { widen == 0 }

    func extraSeconds(minRTT: Double) -> Double {
        (minRTT / 4.0) * Double(widen)
    }

    mutating func declared(pn: UInt64, repairable: Bool, phase: UInt8 = 3, bytes: Int = 0, copied: Bool = false) {
        guard !repairable else { return }
        recent[nextIdx] = Slot(pnPlus1: pn + 1, phase: phase, bytes: bytes, copied: copied)
        nextIdx = (nextIdx + 1) % recent.count
    }

    /// Clears a previously lost packet once a round of tail repairs covers it so its
    /// rebuilt ACK is not misread as path reordering.
    mutating func covered(pn: UInt64) {
        let needle = pn + 1
        for i in 0..<recent.count where recent[i].pnPlus1 == needle {
            recent[i].pnPlus1 = 0
        }
    }

    mutating func acked(
        ranges: [StreamAckRange],
        now: ContinuousClock.Instant,
        onSpurious: ((_ phase: UInt8, _ bytes: Int, _ copied: Bool) -> Void)? = nil
    ) -> Int {
        var n = 0
        for i in 0..<recent.count {
            let slot = recent[i]
            if slot.pnPlus1 == 0 || !StreamWireCodec.inRanges(ranges, pn: slot.pnPlus1 - 1) {
                continue
            }
            recent[i].pnPlus1 = 0
            n += 1
            widen = min(widen + 1, Self.maxWiden)
            quietFrom = now
            onSpurious?(slot.phase, slot.bytes, slot.copied)
        }
        return n
    }

    mutating func decay(now: ContinuousClock.Instant, srtt: Double) {
        guard widen > 0, srtt > 0, durationSeconds(now - quietFrom) >= Self.quietRTTs * srtt else {
            return
        }
        quietFrom = now
        widen -= 1
    }
}

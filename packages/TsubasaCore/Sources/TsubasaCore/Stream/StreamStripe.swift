import Darwin
import Foundation

// MARK: - Stripe Erasure Coding, LossShare & Receiver Store (`tsubasa/internal/stream/stripe.go` rc.3)

enum StreamStripeConstants {
    static let stripeMin = 64
    static let stripeMax = 256
    static let maxStripeSpan: UInt64 = 4 * 256 // 1024
    static let stripeQuietSec: Double = 0.002
    static let bulk: Double = 0.5
    static let sure: Double = 0.97
    static let doubt: Double = 1.0 - 0.97
    static let smallBytes = 512
    static let certain: Double = 0.999
    static let maxLoss: Double = 0.8
    static let reportRepeat = 3
    static let markDelaySec: Double = 1.0
    static let seenEvery = 16
    static let lossSpan = 512
    static let lossRecent = 64
    static let lossHint = 64
}

// MARK: - Adaptive 512/64 Loss Share Estimator (with 3-Sigma Step-Change Reset)

struct StreamLossShare {
    var share: Double = 0
    var seen: Int = 0
    private var recent: UInt64 = 0
    private var filled: Int = 0
    private var settle: Int = 0

    init(share: Double = 0, seen: Int = 0) {
        self.share = share
        self.seen = seen
    }

    mutating func fates(n: Int, lost: Int) {
        guard n > 0 else { return }
        for i in 0..<n {
            fate(lost: lost > 0 && ((i + 1) * lost) / n > (i * lost) / n)
        }
    }

    mutating func fate(lost: Bool) {
        let x = lost ? 1.0 : 0.0
        if seen < StreamStripeConstants.lossSpan {
            seen += 1
        }
        share += (x - share) / Double(seen)
        recent = (recent << 1) | (lost ? 1 : 0)
        if filled < StreamStripeConstants.lossRecent {
            filled += 1
        }
        if filled < StreamStripeConstants.lossRecent {
            return
        }
        let late = Double(recent.nonzeroBitCount) / Double(StreamStripeConstants.lossRecent)
        if settle > 0 {
            settle -= 1
            if settle == 0 {
                share = late
                seen = StreamStripeConstants.lossRecent
            }
            return
        }
        if seen > StreamStripeConstants.lossRecent {
            let minP = 1.0 / Double(StreamStripeConstants.lossRecent)
            let p = min(max(share, minP), 1.0 - minP)
            let d = late - share
            if d * d > 9.0 * p * (1.0 - p) / Double(StreamStripeConstants.lossRecent) {
                share = late
                seen = StreamStripeConstants.lossRecent
                settle = StreamStripeConstants.lossRecent
            }
        }
    }

    mutating func remember(_ loss: Double) {
        if loss > 0 && seen == 0 {
            share = min(loss, 1.0)
            seen = StreamStripeConstants.lossHint
        }
    }

    func sized(margin: Bool) -> Double {
        var p = share
        if margin && seen > 0 && p > 0 && p < 1.0 {
            p += (p * (1.0 - p) / Double(seen)).squareRoot()
        }
        return min(p, StreamStripeConstants.maxLoss)
    }
}

// MARK: - Binomial Coverage Probability (`covered` & `binomRow`)

enum StreamStripeMath {
    /// Probability that a stripe short of `need` half-packet symbols receives enough symbols
    /// from `reps` repairs in flight and `srcs` source packets in flight (each lost with prob `p`).
    static func covered(p: Double, need: Int, srcs: Int, reps: Int) -> Double {
        if need <= 0 && srcs == 0 {
            return 1.0
        }
        if p <= 0.0 {
            return reps >= need ? 1.0 : 0.0
        }
        if p >= 1.0 || reps < need {
            return 0.0
        }
        var atLeast = binomRow(n: reps, q: 1.0 - p)
        var sum = 0.0
        for m in stride(from: reps, through: 0, by: -1) {
            sum += atLeast[m]
            atLeast[m] = sum
        }
        @inline(__always)
        func at(_ m: Int) -> Double {
            if m <= 0 { return 1.0 }
            if m > reps { return 0.0 }
            return atLeast[m]
        }
        if srcs == 0 {
            return at(need)
        }
        var chance = 0.0
        let srcLost = binomRow(n: srcs, q: p)
        for (y, py) in srcLost.enumerated() where py > 0 {
            chance += py * at(need + 2 * y)
        }
        return chance
    }

    static func binomRow(n: Int, q: Double) -> [Double] {
        var row = [Double](repeating: 0, count: n + 1)
        if n == 0 {
            row[0] = 1.0
            return row
        }
        if q <= 0.0 {
            row[0] = 1.0
            return row
        }
        if q >= 1.0 {
            row[n] = 1.0
            return row
        }
        var mode = Int(Double(n + 1) * q)
        if mode > n {
            mode = n
        }
        @inline(__always)
        func lg(_ x: Int) -> Double {
            var sign: Int32 = 0
            return lgamma_r(Double(x) + 1.0, &sign)
        }
        row[mode] = exp(
            lg(n) - lg(mode) - lg(n - mode)
                + Double(mode) * log(q)
                + Double(n - mode) * log1p(-q)
        )
        let odds = q / (1.0 - q)
        if mode < n {
            for i in mode..<n {
                row[i + 1] = row[i] * Double(n - i) / Double(i + 1) * odds
            }
        }
        if mode > 0 {
            for i in stride(from: mode, through: 1, by: -1) {
                row[i - 1] = row[i] * Double(i) / Double(n - i + 1) / odds
            }
        }
        return row
    }
}

// MARK: - Receiver Watermark Store & Unfinished Stripe Sets

struct StreamRecvSlot {
    var got: Bool = false
    var bytes: Data? = nil
    var first: UInt64 = 0
    var index: Int = 0
}

struct StreamRecvStore {
    private(set) var base: UInt64 = 0
    let maxSpan: UInt64
    private var slots: [StreamRecvSlot] = []
    private var slotsHead: Int = 0
    private(set) var held: Int = 0

    var trackedCount: Int { slots.count - slotsHead }

    init(maxSpan: Int) {
        self.maxSpan = UInt64(max(1024, maxSpan))
    }

    mutating func advance(_ w: UInt64) {
        guard w > base else { return }
        let avail = UInt64(slots.count - slotsHead)
        let n = Int(min(w - base, avail))
        for k in 0..<n {
            if let b = slots[slotsHead + k].bytes {
                held -= b.count
            }
            slots[slotsHead + k] = StreamRecvSlot()
        }
        slotsHead += n
        if slotsHead == slots.count {
            slots.removeAll(keepingCapacity: true)
            slotsHead = 0
        } else if slotsHead >= 1024 && slotsHead >= slots.count - slotsHead {
            slots.removeFirst(slotsHead)
            slotsHead = 0
        }
        base = w
    }

    @inline(__always)
    func got(_ pn: UInt64) -> Bool {
        if pn < base { return true }
        let off = pn - base
        let avail = UInt64(slots.count - slotsHead)
        return off < avail && slots[slotsHead + Int(off)].got
    }

    mutating func put(pn: UInt64, bytes: Data?, first: UInt64, index: Int) -> Bool {
        if pn < base {
            return true
        }
        let off = pn - base
        if off >= maxSpan {
            return false
        }
        let i = Int(off)
        while (slots.count - slotsHead) <= i {
            slots.append(StreamRecvSlot())
        }
        if !slots[slotsHead + i].got {
            slots[slotsHead + i] = StreamRecvSlot(got: true, bytes: bytes, first: first, index: index)
            if let b = bytes {
                held += b.count
            }
        }
        return true
    }

    @inline(__always)
    func slot(_ pn: UInt64) -> StreamRecvSlot? {
        if pn < base { return nil }
        let off = pn - base
        let avail = UInt64(slots.count - slotsHead)
        guard off < avail else { return nil }
        return slots[slotsHead + Int(off)]
    }

    mutating func releaseStripeBytes(first: UInt64, span: UInt64) {
        let startPN = max(first, base)
        let endPN = first &+ span
        guard startPN <= endPN else { return }
        let avail = UInt64(slots.count - slotsHead)
        var pn = startPN
        while pn <= endPN {
            let off = pn - base
            if off >= avail { break }
            let idx = slotsHead + Int(off)
            if slots[idx].first == first, let b = slots[idx].bytes {
                held -= b.count
                slots[idx].bytes = nil
            }
            pn &+= 1
        }
    }
}

struct StreamRecvRepair {
    let seed: UInt32
    let coded: Data
}

final class StreamRecvSet {
    let first: UInt64
    var span: UInt64 = 0
    var k: Int = 0
    var e: Int = 0
    var got: Int = 0
    var whole: Bool = false
    var repairs: [StreamRecvRepair] = []

    init(first: UInt64) {
        self.first = first
    }
}

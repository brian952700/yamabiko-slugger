// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

// MARK: - Receiver Cumulative Account & Tally Reports (bit-exact with `tsubasa/internal/stream/tally.go` v310.29)

enum StreamTallyConstants {
    static let arrivalSpan = 4096
    static let lateSpan = 512
    static let maxStripesNamed = 32
    static let stripesAll = 400
    static let againSpan = 128
    static let againUnit = 1000
}

struct StreamHeldStripe: Equatable, Sendable {
    var first: UInt64
    var whole: Bool
    var packets: Int
    var repairs: Int
}

/// Wire v2 slim `TALLY (0x0D)` frame: 3 leading uvarints (`largest`, `settledOff`, `nextOff`) + stripes.
struct StreamTally: Equatable, Sendable {
    var largest: UInt64 = 0
    var settled: UInt64 = 0 // below this packet number nothing more is waited for
    var next: UInt64 = 0    // every packet below `next` (from watermark up) is arrived or rebuilt
    var stripes: [StreamHeldStripe] = []
    var more: Bool = false
}

enum StreamTallyCodec {
    /// Writes a v310.29 `TALLY (0x0D)` frame matching Go `appendTally` byte-for-byte:
    /// `0x0D | largest uv | largest+1-settled uv | largest+1-next uv | 2n+more uv | n stripes`
    static func appendTally(_ out: inout [UInt8], _ t: StreamTally) {
        out.append(StreamFrameType.tally.rawValue)
        StreamWireCodec.appendUvarint(&out, t.largest)
        StreamWireCodec.appendUvarint(&out, (t.largest &+ 1) &- t.settled)
        StreamWireCodec.appendUvarint(&out, (t.largest &+ 1) &- t.next)
        var n = UInt64(t.stripes.count) << 1
        if t.more {
            n |= 1
        }
        StreamWireCodec.appendUvarint(&out, n)
        var prev = t.largest
        for (i, s) in t.stripes.enumerated() {
            if i == 0 {
                StreamWireCodec.appendUvarint(&out, prev &- s.first)
            } else {
                StreamWireCodec.appendUvarint(&out, s.first &- prev)
            }
            prev = s.first
            if s.whole {
                out.append(0)
            } else {
                StreamWireCodec.appendUvarint(&out, UInt64(s.packets) &+ 1)
                StreamWireCodec.appendUvarint(&out, UInt64(s.repairs))
            }
        }
    }

    /// Reads a v310.29 `TALLY (0x0D)` frame body (after the `0x0D` type byte) matching Go `readTally`.
    static func readTally(_ r: inout StreamWireReader) -> StreamTally? {
        var t = StreamTally()
        t.largest = r.readUv()
        let settledOff = r.readUv()
        let nextOff = r.readUv()
        let n = r.readUv()
        let stripeCount = n >> 1
        if r.failed
            || settledOff > t.largest &+ 1
            || nextOff > t.largest &+ 1
            || stripeCount > UInt64(StreamTallyConstants.stripesAll)
        {
            return nil
        }
        t.settled = (t.largest &+ 1) &- settledOff
        t.next = (t.largest &+ 1) &- nextOff
        t.more = (n & 1) != 0
        if stripeCount > 0 {
            t.stripes.reserveCapacity(Int(stripeCount))
        }
        var prev = t.largest
        for i in 0..<stripeCount {
            let gap = r.readUv()
            var s = StreamHeldStripe(first: 0, whole: false, packets: 0, repairs: 0)
            if i == 0 && gap <= prev {
                s.first = prev - gap
            } else if i > 0 && gap > 0 && prev <= t.largest && gap <= t.largest - prev {
                s.first = prev + gap
            } else {
                return nil
            }
            prev = s.first
            let st = r.readUv()
            if st == 0 {
                s.whole = true
            } else {
                let rep = r.readUv()
                if st - 1 > UInt64(StreamStripeConstants.stripeMax)
                    || rep > UInt64(4 * StreamStripeConstants.stripeMax)
                {
                    return nil
                }
                s.packets = Int(st - 1)
                s.repairs = Int(rep)
            }
            if r.failed || s.first == 0 {
                return nil
            }
            t.stripes.append(s)
        }
        return t
    }
    /// Reads a `Cap312` `fWays` (0x13) payload into `(path, below)` pairs.
    static func readWays(_ data: Data) -> [(path: UInt8, below: UInt64)] {
        guard !data.isEmpty else { return [] }
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return [] }
            var r = StreamWireReader(base: base, count: raw.count)
            let count = r.readUv()
            guard !r.failed, count <= 64 else { return [] }
            var out: [(UInt8, UInt64)] = []
            out.reserveCapacity(Int(count))
            for _ in 0..<count {
                let path = r.readByte()
                let below = r.readUv()
                if r.failed { return [] }
                out.append((path, below))
            }
            return out
        }
    }
}

// MARK: - Receiver Arrivals Account & Adaptive Out-of-Order Lateness Window

struct StreamTopMark {
    let n: UInt64
    let at: ContinuousClock.Instant
}

/// Per-path arrival order tracker (`order` in `third_party/tsubasa/internal/stream/tally.go` v312.25).
struct StreamOrder {
    private(set) var top: UInt64 = 0
    private(set) var topAt: ContinuousClock.Instant? = nil
    private(set) var below: UInt64 = 0
    var gap: UInt64 = 0

    private var tops: [StreamTopMark] = []
    private var past: Int = 0
    private var lateSec: Double = 0
    private var lateWasSec: Double = 0
    private var lateIn: Int = 0

    @inline(__always)
    func latenessSeconds() -> Double { max(lateSec, lateWasSec) }

    mutating func came(pn: UInt64, now: ContinuousClock.Instant) {
        lateIn += 1
        if lateIn >= StreamTallyConstants.lateSpan {
            lateWasSec = lateSec
            lateSec = 0
            lateIn = 0
        }
        if pn > top || topAt == nil {
            top = pn
            topAt = now
            tops.append(StreamTopMark(n: pn, at: now))
            if tops.count >= 2 * StreamTallyConstants.arrivalSpan {
                let drop = tops.count - StreamTallyConstants.arrivalSpan
                pastTo(tops[drop - 1].n &+ 1)
                past -= drop
                tops.removeFirst(drop)
            }
            return
        }
        var lo = 0
        var hi = tops.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if tops[mid].n > pn { hi = mid } else { lo = mid + 1 }
        }
        if lo < tops.count {
            let d = durationSeconds(now - tops[lo].at)
            if d > lateSec { lateSec = d }
        }
    }

    mutating func pass(now: ContinuousClock.Instant, waitSeconds: Double) {
        let before = now - streamDurationFromSeconds(waitSeconds)
        var i = past
        while i < tops.count && tops[i].at <= before {
            i += 1
        }
        if i > past {
            pastTo(tops[i - 1].n &+ 1)
        }
    }

    mutating func pastTo(_ w: UInt64) {
        if w > below { below = w }
        while past < tops.count && tops[past].n < below {
            past += 1
        }
    }
}

/// Receiver arrival tracker with v312.25 spell-loss (`lostAgain`) and multi-path `by` tracking.
struct StreamArrivals {
    private(set) var top: UInt64 = 0
    private(set) var topAt: ContinuousClock.Instant? = nil
    private(set) var settled: UInt64 = 0
    var next: UInt64 = 0

    private var by: [UInt8: StreamOrder] = [:]
    private var here: [Bool] = []
    private var hereHead: Int = 0
    private(set) var open: Int = 0

    /// Numbers passed by the settled mark, and those that had not arrived (`back` sizing fallback).
    private(set) var passed: UInt64 = 0
    private(set) var gone: UInt64 = 0
    private var after: Double = 0
    private var again: Double = 0
    private var wasGone: Bool = false

    private var tops: [StreamTopMark] = []
    private var past: Int = 0

    private var lateSec: Double = 0
    private var lateWasSec: Double = 0
    private var lateIn: Int = 0

    @inline(__always)
    func latenessSeconds() -> Double {
        max(lateSec, lateWasSec)
    }

    /// Probability that the packet after a lost packet is also lost (`arrivals.lostAgain`, v312.25).
    func lostAgain() -> Double {
        guard passed > 0, gone > 0 else { return 0 }
        let p = Double(gone) / Double(passed)
        return max((again + 8.0 * p) / (after + 8.0), p)
    }

    mutating func addBy(path: UInt8, pn: UInt64, now: ContinuousClock.Instant, gap: Bool = false) {
        var o = by[path] ?? StreamOrder()
        o.came(pn: pn, now: now)
        if gap && pn >= o.below {
            o.gap = pn
        }
        by[path] = o
    }

    /// Per-path `(path, below)` entries for `fWays` (0x13) when more than one path has delivered packets.
    func waysEntries() -> [(path: UInt8, below: UInt64)] {
        guard by.count > 1 else { return [] }
        return by.keys.sorted().compactMap { path in
            guard let o = by[path], o.below > 0 else { return nil }
            return (path, o.below)
        }
    }

    mutating func add(pn: UInt64, now: ContinuousClock.Instant, fresh: Bool) {
        if settled == 0 {
            settled = 1
        }
        if pn >= settled {
            if pn - settled >= UInt64(4 * StreamTallyConstants.arrivalSpan) {
                _ = settleTo(pn - UInt64(StreamTallyConstants.arrivalSpan))
            }
            let i = Int(pn - settled)
            while (here.count - hereHead) <= i {
                here.append(false)
                open += 1
            }
            if here[hereHead + i] {
                return
            }
            here[hereHead + i] = true
            open -= 1
        } else if !fresh {
            return
        }

        lateIn += 1
        if lateIn >= StreamTallyConstants.lateSpan {
            lateWasSec = lateSec
            lateSec = 0
            lateIn = 0
        }

        if pn > top || topAt == nil {
            top = pn
            topAt = now
            tops.append(StreamTopMark(n: pn, at: now))
            if tops.count >= 2 * StreamTallyConstants.arrivalSpan {
                let drop = tops.count - StreamTallyConstants.arrivalSpan
                if past < drop {
                    _ = settleTo(tops[drop - 1].n &+ 1)
                }
                past -= drop
                tops.removeFirst(drop)
            }
            return
        }

        var lo = 0
        var hi = tops.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if tops[mid].n > pn {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        if lo < tops.count {
            let d = durationSeconds(now - tops[lo].at)
            if d > lateSec {
                lateSec = d
            }
        }
    }

    mutating func settle(now: ContinuousClock.Instant, tripSeconds: Double = 0) -> Bool {
        var pathLost = false
        var activeCount = 0
        var allBelow: UInt64 = UInt64.max
        if !by.isEmpty {
            for key in Array(by.keys) {
                var o = by[key]!
                o.pass(now: now, waitSeconds: o.latenessSeconds())
                if o.gap > 0 && o.below > o.gap {
                    o.gap = 0
                    pathLost = true
                }
                if tripSeconds > 0, let tAt = o.topAt, durationSeconds(now - tAt) < tripSeconds {
                    activeCount += 1
                    allBelow = min(allBelow, o.below)
                }
                by[key] = o
            }
        }
        let waitSec = (activeCount > 1 && tripSeconds > 0) ? max(latenessSeconds(), tripSeconds) : latenessSeconds()
        let before = now - streamDurationFromSeconds(waitSec)
        var i = past
        while i < tops.count && tops[i].at <= before {
            i += 1
        }
        var target: UInt64 = settled
        if i > past {
            target = max(target, tops[i - 1].n &+ 1)
        }
        if activeCount > 1 && allBelow != UInt64.max {
            target = max(target, allBelow)
        }
        if target <= settled {
            return pathLost
        }
        return settleTo(target) || pathLost
    }

    mutating func settleTo(_ w: UInt64) -> Bool {
        if settled == 0 {
            settled = 1
        }
        if w <= settled {
            return false
        }
        var lost = false
        let n = w - settled
        passed &+= n
        let avail = UInt64(here.count - hereHead)
        let take = Int(min(n, avail))
        for k in 0..<take {
            let arrivedHere = here[hereHead + k]
            if wasGone {
                after += 1.0
                if !arrivedHere {
                    again += 1.0
                }
                if after >= Double(StreamTallyConstants.againSpan) {
                    after *= 0.5
                    again *= 0.5
                }
            }
            wasGone = !arrivedHere
            if !arrivedHere {
                open -= 1
                gone &+= 1
                lost = true
            }
        }
        if n > avail {
            lost = true
            gone &+= (n - avail)
            here.removeAll(keepingCapacity: true)
            hereHead = 0
        } else {
            hereHead += take
            if hereHead == here.count {
                here.removeAll(keepingCapacity: true)
                hereHead = 0
            } else if hereHead >= 1024 && hereHead >= here.count - hereHead {
                here.removeFirst(hereHead)
                hereHead = 0
            }
        }
        settled = w
        while past < tops.count && tops[past].n < w {
            past += 1
        }
        return lost
    }

    func settleDue() -> ContinuousClock.Instant? {
        if open == 0 || past >= tops.count {
            return nil
        }
        return tops[past].at + streamDurationFromSeconds(latenessSeconds())
    }
}

struct StreamFarState {
    var largest: UInt64 = 0
    var settled: UInt64 = 0
    var next: UInt64 = 0
}

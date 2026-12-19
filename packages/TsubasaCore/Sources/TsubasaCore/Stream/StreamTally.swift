import Foundation

// MARK: - Receiver Cumulative Account & Tally Reports (bit-exact with `tsubasa/internal/stream/tally.go` rc.3)

enum StreamTallyConstants {
    static let arrivalSpan = 4096
    static let lateSpan = 512
    static let maxStripesNamed = 32
}

struct StreamHeldStripe: Equatable, Sendable {
    var first: UInt64
    var whole: Bool
    var packets: Int
    var repairs: Int
}

struct StreamTally: Equatable, Sendable {
    var largest: UInt64 = 0
    var delay: UInt64 = 0   // microseconds since `largest` arrived
    var settled: UInt64 = 0 // below this packet number nothing more is waited for
    var next: UInt64 = 0    // every packet below `next` (from watermark up) is arrived or rebuilt
    var missing: UInt64 = 0 // numbers below `settled` that never arrived
    var bytes: UInt64 = 0   // cumulative bytes of all arrived numbered packets
    var ahead: UInt64 = 0   // bytes of arrived packets at or above `settled`
    var stripes: [StreamHeldStripe] = []
    var more: Bool = false
}

enum StreamTallyCodec {
    /// Writes a `TALLY (0x0D)` frame matching Go `appendTally` byte-for-byte.
    static func appendTally(_ out: inout [UInt8], _ t: StreamTally) {
        out.append(StreamFrameType.tally.rawValue)
        StreamWireCodec.appendUvarint(&out, t.largest)
        StreamWireCodec.appendUvarint(&out, t.delay)
        StreamWireCodec.appendUvarint(&out, (t.largest &+ 1) &- t.settled)
        StreamWireCodec.appendUvarint(&out, (t.largest &+ 1) &- t.next)
        StreamWireCodec.appendUvarint(&out, t.missing)
        StreamWireCodec.appendUvarint(&out, t.bytes)
        StreamWireCodec.appendUvarint(&out, t.ahead)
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

    /// Reads a `TALLY (0x0D)` frame body (after the `0x0D` type byte) matching Go `readTally`.
    static func readTally(_ r: inout StreamWireReader) -> StreamTally? {
        var t = StreamTally()
        t.largest = r.readUv()
        t.delay = r.readUv()
        let settledOff = r.readUv()
        let nextOff = r.readUv()
        t.missing = r.readUv()
        t.bytes = r.readUv()
        t.ahead = r.readUv()
        let n = r.readUv()
        let stripeCount = n >> 1
        if r.failed
            || settledOff > t.largest &+ 1
            || nextOff > t.largest &+ 1
            || stripeCount > UInt64(StreamTallyConstants.maxStripesNamed)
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
}

// MARK: - Receiver Arrivals Account & Adaptive Out-of-Order Lateness Window

struct StreamTopMark {
    let n: UInt64
    let at: ContinuousClock.Instant
}

struct StreamArrivals {
    private(set) var top: UInt64 = 0
    private(set) var topAt: ContinuousClock.Instant? = nil
    private(set) var settled: UInt64 = 0
    var next: UInt64 = 0

    private var sizes: [UInt16] = []
    private var sizesHead: Int = 0
    private(set) var open: Int = 0

    private(set) var missing: UInt64 = 0
    private(set) var bytes: UInt64 = 0
    private(set) var ahead: UInt64 = 0

    private var tops: [StreamTopMark] = []
    private var past: Int = 0

    private var lateSec: Double = 0
    private var lateWasSec: Double = 0
    private var lateIn: Int = 0

    @inline(__always)
    func latenessSeconds() -> Double {
        max(lateSec, lateWasSec)
    }

    mutating func add(pn: UInt64, size: Int, now: ContinuousClock.Instant, fresh: Bool) {
        if settled == 0 {
            settled = 1
        }
        if pn >= settled {
            if pn - settled >= UInt64(4 * StreamTallyConstants.arrivalSpan) {
                _ = settleTo(pn - UInt64(StreamTallyConstants.arrivalSpan))
            }
            let i = Int(pn - settled)
            while (sizes.count - sizesHead) <= i {
                sizes.append(0)
                open += 1
            }
            if sizes[sizesHead + i] != 0 {
                return // duplicate already recorded above settled
            }
            let clamped = UInt16(min(max(size, 1), 65535))
            sizes[sizesHead + i] = clamped
            open -= 1
            ahead &+= UInt64(clamped)
            bytes &+= UInt64(clamped)
        } else if fresh {
            bytes &+= UInt64(max(0, size))
            if missing > 0 {
                missing &-= 1
            }
        } else {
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

        // Out-of-order arrival: binary search first topMark strictly above `pn`.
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

    mutating func settle(now: ContinuousClock.Instant) -> Bool {
        let before = now - streamDurationFromSeconds(latenessSeconds())
        var i = past
        while i < tops.count && tops[i].at <= before {
            i += 1
        }
        if i == past {
            return false
        }
        return settleTo(tops[i - 1].n &+ 1)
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
        let avail = UInt64(sizes.count - sizesHead)
        let take = Int(min(n, avail))
        for k in 0..<take {
            let s = sizes[sizesHead + k]
            if s != 0 {
                ahead = ahead >= UInt64(s) ? (ahead - UInt64(s)) : 0
            } else {
                open -= 1
                missing &+= 1
                lost = true
            }
        }
        if n > avail {
            missing &+= (n - avail)
            lost = true
            sizes.removeAll(keepingCapacity: true)
            sizesHead = 0
        } else {
            sizesHead += take
            if sizesHead == sizes.count {
                sizes.removeAll(keepingCapacity: true)
                sizesHead = 0
            } else if sizesHead >= 1024 && sizesHead >= sizes.count - sizesHead {
                sizes.removeFirst(sizesHead)
                sizesHead = 0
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
    var bytes: UInt64 = 0
    var ahead: UInt64 = 0
    var missing: UInt64 = 0
}

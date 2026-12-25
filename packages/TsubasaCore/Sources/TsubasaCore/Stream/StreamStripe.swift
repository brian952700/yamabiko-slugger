// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation

// MARK: - Stripe Erasure Coding, LossShare & Receiver Store (`tsubasa/internal/stream/stripe.go` v310.29)

enum StreamStripeConstants {
    static let stripeMin = 64
    static let stripeMax = 256
    static let maxStripeSpan: UInt64 = 4 * 256 // 1024
    static let stripeQuietSec: Double = 0.002
    static let briefSpanSec: Double = 0.008
    static let datagramLifeSec: Double = 1.0
    static let spellSpanSec: Double = 10.0
    static let bulk: Double = 0.5
    static let sure: Double = 0.97
    static let doubt: Double = 1.0 - 0.97
    static let smallBytes = 512
    static let certain: Double = 0.999
    static let maxLoss: Double = 0.8
    static let reportRepeat = 3
    static let reportMost = 16
    static let markDelaySec: Double = 1.0
    static let lossSpan = 512
    static let lossRecent = 64
    static let lossHint = 64
}

// MARK: - Adaptive 512/64 Loss Share Estimator (with Exact Binomial Step-Change Reset)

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
        let k = recent.nonzeroBitCount
        if settle > 0 {
            settle -= 1
            if settle == 0 {
                share = Double(k) / Double(StreamStripeConstants.lossRecent)
                seen = StreamStripeConstants.lossRecent
            }
            return
        }
        if seen <= StreamStripeConstants.lossRecent {
            return
        }
        let edge = 1.0 / Double(StreamStripeConstants.lossSpan)
        let p = min(max(share, edge), 1.0 - edge)
        if CCChance.tooFew(n: StreamStripeConstants.lossRecent, k: k, q: p)
            || CCChance.tooMany(n: StreamStripeConstants.lossRecent, k: k, q: p)
        {
            share = Double(k) / Double(StreamStripeConstants.lossRecent)
            seen = StreamStripeConstants.lossRecent
            settle = StreamStripeConstants.lossRecent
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
    /// Probability that a stripe short of `need` symbols (`cut` symbols per packet: `2` for halves, `1` for uncut)
    /// receives enough symbols from `reps` repairs in flight and `srcs` source packets in flight.
    static func covered(p: Double, need: Int, srcs: Int, reps: Int, cut: Int = 2) -> Double {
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
            chance += py * at(need + cut * y)
        }
        return chance
    }

    /// Spell-aware coverage probability (`brief.go:coveredSpells`, v312.25).
    static func coveredSpells(p: Double, q: Double, cut: Int, need: Int, srcs: Int, reps: Int) -> Double {
        if need > 0 || q <= 0 {
            return covered(p: q, need: need, srcs: srcs, reps: reps, cut: cut)
        }
        return 1.0 - (p / q) * (1.0 - covered(p: q, need: 0, srcs: srcs, reps: reps, cut: cut))
    }

    static func binomRow(n: Int, q: Double) -> [Double] {
        if n == 0 { return [1.0] }
        if q <= 0.0 {
            var row = [Double](repeating: 0, count: n + 1)
            row[0] = 1.0
            return row
        }
        if q >= 1.0 {
            var row = [Double](repeating: 0, count: n + 1)
            row[n] = 1.0
            return row
        }
        return CCChance.binomRow(n: n, q: q)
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
    var brief: Bool = false
    var uncut: Bool = false
    var repairs: [StreamRecvRepair] = []

    init(first: UInt64) {
        self.first = first
    }
}

/// Long-window exponentially decayed loss tracker (`spells` in `brief.go`, v312.25).
struct StreamSpells {
    private var n: Double = 0
    private var lost: Double = 0
    private var at: ContinuousClock.Instant? = nil

    mutating func add(n dn: Double, lost dl: Double, now: ContinuousClock.Instant) {
        if let prev = at {
            let dt = durationSeconds(now - prev)
            if dt > 0 {
                let k = exp(-dt / StreamStripeConstants.spellSpanSec)
                n *= k
                lost *= k
            }
        }
        n += dn
        lost += dl
        at = now
    }

    func share() -> Double {
        guard n > 0 else { return 0 }
        return min(lost / n, StreamStripeConstants.maxLoss)
    }
}

/// Adaptive post-rest burst pacer (`haste` in `third_party/tsubasa/internal/stream/haste.go`, v312.25).
struct StreamHaste {
    static let firstBurst = 256 << 10
    static let hasteMore = 1.25
    static let hasteWhole = 1.0 / 1.25
    static let hastePackets = 10
    static let hasteBrief = 32
    static let hasteBursts = 16

    struct Fared {
        let speed: Double
        let lost: Double
        let bytes: Int
    }

    var rate: Double = 0
    var held: Bool = false
    var after: Int = 0
    var well: Int = 0
    var ill: Int = 0
    var again: Double = 0
    var past: [Fared] = []

    var on: Bool = false
    var over: Bool = false
    var more: Bool = false
    var pace: Double = 0
    var at: ContinuousClock.Instant = .now
    var last: ContinuousClock.Instant = .now
    var n: Int = 0
    var bytes: Int = 0
    var trail: Int = 0
    var behind: Int = 0
    var told: Int = 0
    var gone: Double = 0
    var queueNs: Int64 = -1

    mutating func begin(rate curRate: Double, first: Double, now: ContinuousClock.Instant) {
        on = true
        over = false
        more = false
        at = now
        last = now
        n = 0
        bytes = 0
        trail = 0
        behind = 0
        told = 0
        gone = 0
        queueNs = -1

        pace = rate
        if rate == 0 {
            pace = max(curRate, first)
        } else if again > 0 {
            pace = again
            more = true
        } else if !held {
            pace = max(curRate, CCRate.bbrHighGain * rate)
            more = true
        } else if well >= after {
            pace = Self.hasteMore * rate
            more = true
        }
    }

    mutating func sent(size: Int, data: Bool, now: ContinuousClock.Instant) {
        trail += 1
        behind += size
        if data {
            n += trail
            bytes += behind
            last = now
            trail = 0
            behind = 0
        }
    }

    mutating func fates(n dn: Int, lost: Int, view v: CCView) {
        guard on, told < n, dn > 0 else { return }
        if queueNs < 0 {
            queueNs = v.queueNs
        }
        let of = min(dn, n - told)
        told += of
        gone += Double(lost) * Double(of) / Double(dn)
        judge(view: v)
    }

    mutating func end(view v: CCView) {
        if on && !over {
            over = true
            judge(view: v)
        }
    }

    private mutating func judge(view v: CCView) {
        guard on && over && told >= n else { return }
        on = false
        let cameBytes = Double(bytes) * (Double(n) - gone) / Double(max(n, 1))
        guard cameBytes >= Double(Self.hastePackets * v.mss), pace > 0 else { return }

        let wallSec = max(0.0, durationSeconds(last - at))
        let pacedSec = Double(bytes) / pace
        let tookSec = max(wallSec, pacedSec)
        guard tookSec > 0 else { return }
        let went = Double(bytes) / tookSec
        let share = gone / Double(max(n, 1))
        let ownLoss = own(speed: went, share: share)
        past.append(Fared(speed: went, lost: share, bytes: bytes))
        if past.count > Self.hasteBursts {
            past.removeFirst()
        }
        let rawGrewSec = Double(max(0, v.queueNs - queueNs)) * 1e-9
        let grewSec = rawGrewSec < max(0.001, tookSec / 4.0) ? 0.0 : rawGrewSec
        let through = min((1.0 - share) / (1.0 - min(ownLoss, StreamStripeConstants.maxLoss)), 1.0) * (tookSec / (tookSec + grewSec))
        let came = max(went * through, v.bandwidth)
        let whole = through >= Self.hasteWhole
        let brief = v.srttSeconds > 0 && tookSec < v.srttSeconds / Double(Self.hasteBrief)
        if whole && went < Self.hasteWhole * pace {
            return
        }
        if whole {
            ill = 0
        } else {
            ill += 1
        }
        if !held && whole {
            again = 0
            if !brief {
                rate = came
            } else if rate == 0 {
                rate = came / CCRate.bbrHighGain
            }
        } else if !held && ill < 2 {
            again = pace
        } else if !held {
            held = true
            after = 1
            set(rate: came)
        } else if more && whole && came > rate * (1.0 + Self.hasteMore) / 2.0 {
            after = 1
            set(rate: came)
        } else if more {
            after = min(2 * after, 64)
            well = 0
            ill = 0
        } else if ill > 2 || (ill > 1 && well == 0) {
            set(rate: came)
        } else if whole && !brief {
            well += 1
        }
    }

    private mutating func set(rate newRate: Double) {
        rate = newRate
        again = 0
        well = 0
        ill = 0
    }

    private func own(speed: Double, share: Double) -> Double {
        var slower = 1.0
        var faster = 1.0
        for b in past {
            if b.speed * Self.hasteMore <= speed {
                slower = min(slower, b.lost)
            } else if b.speed >= speed * Self.hasteMore && b.bytes >= bytes {
                faster = min(faster, b.lost)
            }
        }
        if faster < 1.0 && share >= Self.hasteWhole * faster {
            return share
        }
        return slower < 1.0 ? slower : 0.0
    }
}

/// Multi-path stream lane scoreboard & shared-bottleneck covariance detector (`lane.go`, v312.25).
final class StreamLane {
    static let outsKept = 128
    static let outsFew = 4
    static let outsEveryNs: Int64 = 4_000_000_000 / Int64(outsKept)
    static let tryTripSec: Double = 0.040
    static let tryShare: Double = 0.25

    struct OutSample {
        var atNs: Int64 = 0
        var outNs: Int64 = 0
    }

    let id: UInt8
    var here: Bool = false
    var path: PathEstimator? = nil
    var pv = CCView()
    var changes: UInt64 = 0
    var fated: UInt64 = 0
    var lostSeen: UInt64 = 0
    var nextSend: ContinuousClock.Instant = .now
    var loss = StreamLossShare()
    var spells = StreamSpells()
    var haste = StreamHaste()

    var outs = [OutSample](repeating: OutSample(), count: StreamLane.outsKept)
    var outN: Int = 0
    var seenShared: Bool = false
    var alikeShared: Bool = false

    init(id: UInt8) {
        self.id = id
    }

    func recordOut(everyNs: Int64) -> Bool {
        guard here, pv.outKnown else { return false }
        if outN > 0 {
            let last = outs[(outN + Self.outsKept - 1) % Self.outsKept].atNs
            if pv.atNs < last {
                outN = 0
            } else if pv.atNs - last < everyNs {
                return false
            }
        }
        outs[outN % Self.outsKept] = OutSample(atNs: pv.atNs, outNs: pv.outNs)
        outN += 1
        return true
    }

    /// Evaluates queue covariance against `main`: `alike == true` indicates a shared bottleneck.
    func beside(main: StreamLane) -> (seen: Bool, alike: Bool) {
        guard self !== main, here, main.here else { return (false, false) }
        var n = 0.0, x = 0.0, y = 0.0, xx = 0.0, yy = 0.0, xy = 0.0
        var j = main.outN - 2
        let minMain = max(main.outN - Self.outsKept, 0)
        let minSelf = max(outN - Self.outsKept, 0)
        var i = outN - 1
        while i >= minSelf {
            let o = outs[i % Self.outsKept]
            while j >= minMain && main.outs[j % Self.outsKept].atNs > o.atNs {
                j -= 1
            }
            if j < minMain { break }
            let from = main.outs[j % Self.outsKept]
            let to = main.outs[(j + 1) % Self.outsKept]
            if to.atNs >= o.atNs && to.atNs > from.atNs {
                let frac = Double(o.atNs - from.atNs) / Double(to.atNs - from.atNs)
                let interpOut = Double(from.outNs) + Double(to.outNs - from.outNs) * frac
                let a = (interpOut - Double(main.pv.outNs)) * 1e-9
                let b = Double(o.outNs - pv.outNs) * 1e-9
                n += 1; x += a; y += b; xx += a * a; yy += b * b; xy += a * b
            }
            i -= 1
        }
        guard n >= Double(Self.outsFew) else { return (false, false) }
        xx = xx / n - (x / n) * (x / n)
        yy = yy / n - (y / n) * (y / n)
        xy = xy / n - (x / n) * (y / n)
        let refTrip = max(main.pv.minRTTSeconds, Self.tryTripSec)
        return (sqrt(max(0, xx)) > refTrip * Self.tryShare / 2.0, 4.0 * xy > xx + yy)
    }

    /// Estimated delivery completion time for one additional packet on this lane.
    func etaSeconds(now: ContinuousClock.Instant, packetBytes: Int) -> Double {
        let wait = max(0.0, durationSeconds(nextSend - now))
        let rtt = pv.srttSeconds > 0 ? pv.srttSeconds : 0.100
        let queue = pv.queueSeconds
        let rate = pv.pacing > 0 ? pv.pacing : 1_000_000.0
        return wait + rtt / 2.0 + queue + Double(packetBytes) / rate
    }
}

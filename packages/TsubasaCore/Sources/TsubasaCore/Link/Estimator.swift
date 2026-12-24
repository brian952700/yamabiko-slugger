// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

public struct PathAck: Sendable {
    public let ctr: UInt64
    public let number: UInt64
    public let packets: UInt64
    public let bytes: UInt64
    public let recvAtMicros: UInt64
    public let holdMicros: UInt32

    public init(ctr: UInt64, number: UInt64, packets: UInt64, bytes: UInt64, recvAtMicros: UInt64, holdMicros: UInt32) {
        self.ctr = ctr
        self.number = number
        self.packets = packets
        self.bytes = bytes
        self.recvAtMicros = recvAtMicros
        self.holdMicros = holdMicros
    }
}

public struct PathSample: Sendable {
    public let rttSeconds: Double
    public let queueSeconds: Double
    public init(rttSeconds: Double = 0, queueSeconds: Double = 0) {
        self.rttSeconds = rttSeconds
        self.queueSeconds = queueSeconds
    }
}

/// Decayed packet-arrival tally used by the receiving side to measure inbound loss
/// on each path (matching `cc.Tally` in `third_party/tsubasa/internal/cc/cc.go`).
public struct CCTally: Sendable {
    private static let lossTauSec: Double = 15.0
    private static let minLossPackets: Double = 50.0

    private var sent: Double = 0
    private var recv: Double = 0
    private var totalCounted: Double = 0
    private var at: ContinuousClock.Instant?
    private var lastSent: UInt64 = 0
    private var lastRecv: UInt64 = 0
    private var have: Bool = false

    public init() {}

    public mutating func add(sent curSent: UInt64, recv curRecv: UInt64, now: ContinuousClock.Instant = .now) {
        if let prev = at {
            let dt = Double(durationNanos(now - prev)) * 1e-9
            if dt > 0 {
                let decay = exp(-dt / Self.lossTauSec)
                sent *= decay
                recv *= decay
            }
        }
        at = now
        if have && curSent >= lastSent && curRecv >= lastRecv {
            let ds = Double(curSent - lastSent)
            sent += ds
            recv += Double(curRecv - lastRecv)
            totalCounted += ds
        }
        lastSent = curSent
        lastRecv = curRecv
        have = true
    }

    public func loss() -> (loss: Double, n: Double, ok: Bool) {
        if sent < Self.minLossPackets {
            return (0, sent, false)
        }
        return (min(1.0, max(0.0, 1.0 - recv / sent)), sent, true)
    }

    public var counted: Double { totalCounted }

    public mutating func reset() {
        self = CCTally()
    }
}

/// Unified per-path RTT, one-way queue, delivery-rate, loss, and BBR/Careful-Resume
/// controller matching `third_party/tsubasa/internal/cc/{cc,view}.go`.
///
/// iOS 50 MiB Jetsam redline:
/// - Lazily allocates send ring on first `onSend` (`4096` slots on iOS, `16384` on macOS).
/// - `lengthen()` caps growth strictly at `<= 16384` slots on iOS (`<= 65536` on macOS).
public final class PathEstimator: @unchecked Sendable {
    public static let marksCount = 16
    public static let tagShare = 8
    private static let lossTauSec: Double = 15.0
    private static let minLossPackets: Double = 50.0
    private static let owdWindowNs: Int64 = 10_000_000_000

    #if os(iOS)
    public static let sendRingInitial = 4096
    public static let sendRingMax = 16384
    #else
    public static let sendRingInitial = 16384
    public static let sendRingMax = 65536
    #endif

    private struct WindowedMin {
        let windowNs: Int64
        var cur: Int64 = 0
        var prev: Int64 = 0
        var curAt: ContinuousClock.Instant = .now
        var haveCur: Bool = false
        var havePrev: Bool = false

        mutating func add(_ v: Int64, now: ContinuousClock.Instant) -> Int64 {
            if !haveCur {
                cur = v
                curAt = now
                haveCur = true
            } else if durationNanos(now - curAt) > windowNs {
                prev = cur
                havePrev = true
                cur = v
                curAt = now
            } else if v < cur {
                cur = v
            }
            if havePrev && prev < cur {
                return prev
            }
            return cur
        }

        func minVal() -> (Int64, Bool) {
            guard haveCur else { return (0, false) }
            if havePrev && prev < cur {
                return (prev, true)
            }
            return (cur, true)
        }
    }

    private struct SendSlot {
        var ctr: UInt64 = 0
        var atNs: Int64 = 0
        var sum: UInt64 = 0
        var tag: UInt32 = 0
        var bytes: UInt16 = 0
        var flags: UInt8 = 0 // bit 0 = set, bit 1 = told

        @inline(__always) var isSet: Bool { (flags & 1) != 0 }
        @inline(__always) var isTold: Bool { (flags & 2) != 0 }
        @inline(__always) mutating func markTold() { flags |= 2 }
    }

    private struct SentTag {
        var n: UInt32 = 0
        var delivered: UInt64 = 0
        var recvAtNs: Int64 = 0
        var sentAtNs: Int64 = 0
        var clocked: Bool = false
        var limited: Bool = false
        var phase: UInt8 = 0
        var cycle: UInt8 = 0
    }

    private struct MarkPair {
        var sent: Double = 0
        var recv: Double = 0
    }

    private struct State {
        var sent: [SendSlot] = []
        var tags: [SentTag] = []
        var tag = SentTag()
        var retag: Bool = false

        var lastRTTNs: Int64 = 0
        var rttSamples: UInt64 = 0
        var srttNs: Int64 = 0
        var rttVarNs: Int64 = 0

        var sum: UInt64 = 0
        var ackSum: UInt64 = 0
        var lastSentAtNs: Int64 = 0
        var limitedUntil: UInt64 = 0
        var told: Bool = false

        var fated: UInt64 = 0
        var lost: UInt64 = 0
        var late: UInt64 = 0

        var rate: CCRate = CCRate(mss: 1200)
        var heldAt: ContinuousClock.Instant?

        var epoch: ContinuousClock.Instant?
        var owd = WindowedMin(windowNs: PathEstimator.owdWindowNs)
        var queueNs: Int64 = 0

        var last = PathAck(ctr: 0, number: 0, packets: 0, bytes: 0, recvAtMicros: 0, holdMicros: 0)
        var haveLast: Bool = false
        var first: Bool = true

        var lossSent: Double = 0
        var lossRecv: Double = 0
        var lossCounted: Double = 0
        var lossAt: ContinuousClock.Instant?
        var since: [MarkPair] = [MarkPair](repeating: MarkPair(), count: PathEstimator.marksCount)
    }

    private let lock: OSAllocatedUnfairLock<State>

    public init(epoch: ContinuousClock.Instant? = nil) {
        var st = State()
        st.epoch = epoch
        self.lock = OSAllocatedUnfairLock(initialState: st)
    }

    public var currentRingCapacity: Int {
        lock.withLock { $0.sent.count }
    }

    public func sizes(mss: Int) {
        guard mss > 0 else { return }
        lock.withLock { st in
            if st.rate.mss != mss {
                st.rate.mss = mss
                st.rate.initCwnd = CCRate.initCwndPackets * mss
            }
        }
    }

    public func onSend(ctr: UInt64, bytes: Int, now: ContinuousClock.Instant = .now, filler: Bool = false) {
        lock.withLock { st in
            if st.epoch == nil {
                st.epoch = now
            }
            if st.sent.isEmpty {
                st.sent = [SendSlot](repeating: SendSlot(), count: Self.sendRingInitial)
                st.tags = [SentTag](repeating: SentTag(), count: Self.sendRingInitial / Self.tagShare)
            }
            let atNs = durationNanos(now - st.epoch!)
            let r = st.rate
            let idle = st.sum == st.ackSum
            let limited = filler || st.limitedUntil > 0 || r.mode == .probeRTT
            var phase = r.phase(appLimited: true)
            var cycle: UInt8 = 0
            if !filler {
                phase = r.sendPhase(limited: limited)
                cycle = r.cycleID(appLimited: limited)
            }
            let g = st.tag
            if st.retag || idle || g.n == 0 || g.limited != limited || g.phase != phase || g.cycle != cycle {
                var t = SentTag(
                    n: g.n &+ 1,
                    delivered: st.last.bytes,
                    recvAtNs: Int64(st.last.recvAtMicros) &* 1_000,
                    sentAtNs: st.lastSentAtNs,
                    clocked: st.haveLast,
                    limited: limited,
                    phase: phase,
                    cycle: cycle
                )
                if t.n == 0 { t.n = 1 }
                if idle {
                    t.sentAtNs = atNs
                    let (d, ok) = st.owd.minVal()
                    if ok {
                        t.recvAtNs = atNs &+ d
                        t.clocked = true
                    } else {
                        t.clocked = false
                    }
                }
                st.tag = t
                st.retag = false
                st.tags[Int(t.n) & (st.tags.count - 1)] = t
            }
            if phase == CCRate.crPhase {
                r.cr.sent += Double(bytes)
            }
            if !filler {
                st.sum &+= UInt64(max(0, bytes))
            }
            var idx = Int(ctr & UInt64(st.sent.count - 1))
            let cur = st.sent[idx]
            if cur.isSet && cur.sum > st.ackSum && Int(st.sum &- st.ackSum) <= 2 * r.cwnd() {
                if Self.lengthenLocked(&st) {
                    idx = Int(ctr & UInt64(st.sent.count - 1))
                }
            }
            st.sent[idx] = SendSlot(
                ctr: ctr,
                atNs: atNs,
                sum: st.sum,
                tag: st.tag.n,
                bytes: UInt16(min(max(0, bytes), Int(UInt16.max))),
                flags: 1
            )
        }
    }

    private static func lengthenLocked(_ st: inout State) -> Bool {
        let curLen = st.sent.count
        guard curLen < sendRingMax else { return false }
        let newLen = min(curLen * 2, sendRingMax)
        let newTagsLen = max(1, newLen / tagShare)
        var newSent = [SendSlot](repeating: SendSlot(), count: newLen)
        var newTags = [SentTag](repeating: SentTag(), count: newTagsLen)
        let sMask = UInt64(newLen - 1)
        for si in st.sent where si.isSet {
            newSent[Int(si.ctr & sMask)] = si
        }
        let tMask = newTagsLen - 1
        for g in st.tags where g.n != 0 {
            newTags[Int(g.n) & tMask] = g
        }
        st.sent = newSent
        st.tags = newTags
        return true
    }

    @discardableResult
    public func onAck(_ a: PathAck, now: ContinuousClock.Instant = .now) -> PathSample {
        lock.withLock { st in
            var sampleRTTNs: Int64 = 0
            var sampleQueueNs: Int64 = 0
            var rs = CCRateSample()
            let r = st.rate
            let epoch = st.epoch ?? now
            if st.epoch == nil { st.epoch = epoch }
            let nowSinceEpoch = durationNanos(now - epoch)

            var foundIdx: Int? = nil
            if !st.sent.isEmpty {
                let idx = Int(a.ctr & UInt64(st.sent.count - 1))
                let slot = st.sent[idx]
                if slot.isSet && slot.ctr == a.ctr && !slot.isTold {
                    foundIdx = idx
                }
            }

            if let idx = foundIdx {
                let si = st.sent[idx]
                let elapsed = nowSinceEpoch - si.atNs
                if elapsed >= 0 {
                    let holdNs = Int64(a.holdMicros) &* 1_000
                    let rttNs = max(elapsed - holdNs, 1_000) // min 1 µs
                    sampleRTTNs = rttNs
                    st.lastRTTNs = rttNs
                    st.rttSamples &+= 1
                    if st.srttNs == 0 {
                        st.srttNs = rttNs
                        st.rttVarNs = rttNs / 2
                    } else {
                        let diff = st.srttNs >= rttNs ? (st.srttNs - rttNs) : (rttNs - st.srttNs)
                        st.rttVarNs = (3 &* st.rttVarNs &+ diff) / 4
                        st.srttNs = (7 &* st.srttNs &+ rttNs) / 8
                    }
                    let recvAtNs = Int64(a.recvAtMicros) &* 1_000
                    let owd = recvAtNs &- si.atNs
                    let minOwd = st.owd.add(owd, now: now)
                    sampleQueueNs = max(0, owd &- minOwd)
                    st.queueNs = sampleQueueNs
                    rs.rttNs = rttNs
                    var base = r.minRTTNs
                    if base == 0 || rttNs < base { base = rttNs }
                    rs.outNs = base &+ sampleQueueNs
                    rs.queueNs = sampleQueueNs
                    r.crRTT(rs.outNs)
                }
                st.sent[idx].markTold()
            }

            if st.haveLast && (a.bytes < st.last.bytes || a.packets < st.last.packets || a.number < st.last.number) {
                return PathSample(
                    rttSeconds: Double(sampleRTTNs) * 1e-9,
                    queueSeconds: Double(sampleQueueNs) * 1e-9
                )
            }

            if let idx = foundIdx {
                let si = st.sent[idx]
                if !st.tags.isEmpty && si.tag != 0 {
                    let g = st.tags[Int(si.tag) & (st.tags.count - 1)]
                    if g.n == si.tag {
                        var intervalNs = nowSinceEpoch - g.sentAtNs
                        if g.clocked {
                            intervalNs = (Int64(a.recvAtMicros) &* 1_000) &- g.recvAtNs
                        }
                        let sendInterval = si.atNs - g.sentAtNs
                        if sendInterval > intervalNs {
                            intervalNs = sendInterval
                        }
                        let floorNs = r.minRTTNs > 0 ? r.minRTTNs : 1_000_000
                        if intervalNs >= floorNs / 2 && intervalNs > 0 && a.bytes > g.delivered {
                            rs.rate = Double(a.bytes - g.delivered) / (Double(intervalNs) * 1e-9)
                        }
                        rs.priorDelivered = g.delivered
                        rs.appLimited = g.limited
                    }
                }
                if si.sum > st.ackSum {
                    st.ackSum = si.sum
                }
                st.lastSentAtNs = si.atNs
            }

            if st.limitedUntil > 0 && a.bytes > st.limitedUntil {
                st.limitedUntil = 0
            }

            let advanced = !st.haveLast || a.bytes > st.last.bytes || a.number > st.last.number
            if st.haveLast || st.first {
                let sentPkts = a.number >= st.last.number ? (a.number - st.last.number) : 0
                if sentPkts > 0 {
                    Self.decayLossLocked(&st, now: now)
                    let recvDelta = a.packets >= st.last.packets ? (a.packets - st.last.packets) : 0
                    st.lossSent += Double(sentPkts)
                    st.lossCounted += Double(sentPkts)
                    st.lossRecv += Double(recvDelta)
                    for i in 0..<st.since.count {
                        st.since[i].sent += Double(sentPkts)
                        st.since[i].recv += Double(recvDelta)
                    }
                    Self.spanLocked(&st, ack: a)
                } else if a.packets > st.last.packets {
                    st.late &+= (a.packets - st.last.packets)
                }
            } else {
                Self.decayLossLocked(&st, now: now)
            }

            st.last = a
            st.haveLast = true
            st.first = false
            st.retag = true

            if advanced {
                let inflight = st.sum >= st.ackSum ? Int(st.sum - st.ackSum) : 0
                r.onAck(now: now, delivered: a.bytes, rs: rs, inflight: inflight)
            }

            return PathSample(
                rttSeconds: Double(sampleRTTNs) * 1e-9,
                queueSeconds: Double(sampleQueueNs) * 1e-9
            )
        }
    }

    private static func spanLocked(_ st: inout State, ack a: PathAck) {
        var from = st.last.number
        let to = a.number
        guard to > from else { return }
        let sent = to - from
        let recvDelta = a.packets >= st.last.packets ? (a.packets - st.last.packets) : 0
        let got = recvDelta &+ st.late
        let arrived = min(got, sent)
        st.late = got - arrived
        st.fated &+= sent
        st.lost &+= (sent - arrived)
        let share = Double(arrived) / Double(sent)

        guard !st.sent.isEmpty else { return }
        struct Kind {
            var phase: UInt8
            var cycle: UInt8
            var bytes: Double
        }
        var kinds: [Kind] = []
        let ring = UInt64(st.sent.count)
        if sent > ring {
            from = to - ring
        }
        let base = a.ctr &- a.number
        let sMask = ring - 1
        let tMask = st.tags.count - 1
        var n = from &+ 1
        while n <= to {
            let ctr = base &+ n
            let si = st.sent[Int(ctr & sMask)]
            if si.isSet && si.ctr == ctr {
                var phase = CCRate.phaseUncounted
                var cycle: UInt8 = 0
                if si.tag != 0 && !st.tags.isEmpty {
                    let g = st.tags[Int(si.tag) & tMask]
                    if g.n == si.tag {
                        phase = g.phase
                        cycle = g.cycle
                    }
                }
                if !kinds.isEmpty && kinds[kinds.count - 1].phase == phase && kinds[kinds.count - 1].cycle == cycle {
                    kinds[kinds.count - 1].bytes += Double(si.bytes)
                } else {
                    kinds.append(Kind(phase: phase, cycle: cycle, bytes: Double(si.bytes)))
                }
            }
            n &+= 1
        }
        let r = st.rate
        for k in kinds {
            let deliv = k.bytes * share
            let lost = k.bytes - deliv
            r.fateOf(phase: k.phase, delivered: deliv, lost: lost)
            r.cycleFateOf(id: k.cycle, phase: k.phase, delivered: deliv, lost: lost)
            if k.phase == CCRate.crPhase {
                r.crFate(delivered: deliv, lost: lost)
            }
        }
    }

    private static func decayLossLocked(_ st: inout State, now: ContinuousClock.Instant) {
        if let prev = st.lossAt {
            let dt = Double(durationNanos(now - prev)) * 1e-9
            if dt > 0 {
                let decay = exp(-dt / lossTauSec)
                st.lossSent *= decay
                st.lossRecv *= decay
                for i in 0..<st.since.count {
                    st.since[i].sent *= decay
                    st.since[i].recv *= decay
                }
            }
        }
        st.lossAt = now
    }

    // MARK: - View & Senders' Feedback (third_party/tsubasa/internal/cc/view.go)

    public func view() -> CCView {
        lock.withLock { st in
            let r = st.rate
            var v = CCView()
            v.srttNs = st.srttNs
            v.rttVarNs = st.rttVarNs
            v.lastRTTNs = st.lastRTTNs
            v.minRTTNs = r.minRTTNs
            v.queueNs = st.queueNs
            v.inFlight = st.sum >= st.ackSum ? Int(st.sum - st.ackSum) : 0
            v.window = r.cwnd()
            v.pacing = r.pacingRate(srttNs: st.srttNs)
            v.bandwidth = r.bandwidth
            v.bdp = r.bdp()
            v.mss = r.mss
            v.probeRTT = r.mode == .probeRTT
            v.delivered = st.last.bytes
            v.fated = st.fated
            v.lost = st.lost
            v.mode = r.mode.name
            v.round = r.round
            v.filled = r.filled
            v.sampled = r.pathSampled
            v.told = st.told
            v.limitedUntil = st.limitedUntil
            v.lossFactor = r.lossFactor()
            v.lossBelow = r.lossDown
            v.lossAt = r.lossUp
            v.lossKnown = r.fateRuns > 0
            v.overdriven = r.congested
            v.knee = r.knee
            v.resume = r.cr.outcome
            v.keepNs = r.keepNs()
            return v
        }
    }

    @discardableResult
    public func offer(waiting: Int, now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock { st in
            st.told = true
            let r = st.rate
            let inflight = st.sum >= st.ackSum ? (st.sum - st.ackSum) : 0
            if waiting < 0 {
                let rttNs = st.srttNs > 0 ? st.srttNs : CCRate.initialRTTNs
                let held: Bool
                if let hAt = st.heldAt {
                    held = durationNanos(now - hAt) < rttNs
                } else {
                    held = false
                }
                if held {
                    r.crCheck(now: now, waiting: r.initCwnd + 1)
                } else if r.cr.state == .unvalidated {
                    r.crCheck(now: now, waiting: 0)
                }
                let queued = st.queueNs > Int64(Double(r.minRTTNs) * (CCRate.startupQueueRTT - 1.0)) + 2_000_000
                if held || queued || r.minRTTNs == 0 {
                    st.limitedUntil = 0
                } else {
                    st.limitedUntil = max(st.limitedUntil, st.last.bytes &+ inflight &+ 1)
                }
                return st.limitedUntil > 0
            }
            r.crCheck(now: now, waiting: waiting)
            let curBw = r.bandwidth
            if (curBw > 0 && inflight &+ UInt64(waiting) < UInt64(max(0, r.bdp())))
                || (curBw == 0 && waiting < r.mss && Int(inflight) < r.cwnd())
            {
                st.limitedUntil = max(st.limitedUntil, st.last.bytes &+ inflight &+ UInt64(waiting) &+ 1)
            }
            return st.limitedUntil > 0
        }
    }

    public func held(now: ContinuousClock.Instant = .now) {
        lock.withLock { st in
            st.heldAt = now
            st.limitedUntil = 0
        }
    }

    public func gap(nanos d: Int64) {
        lock.withLock { $0.rate.gap(nanos: d) }
    }

    public func gap(seconds s: Double) {
        gap(nanos: Int64(s * 1e9))
    }

    public func dry() {
        lock.withLock { st in
            let inflight = st.sum >= st.ackSum ? (st.sum - st.ackSum) : 0
            st.limitedUntil = st.last.bytes &+ inflight &+ 1
        }
    }

    public func retained() -> CCResume? {
        let v = view()
        guard v.filled, v.bandwidth > 0, v.minRTTNs > 0 else { return nil }
        var r = CCResume(bandwidth: v.bandwidth, minRTTNs: v.minRTTNs)
        if v.lossKnown { r.loss = v.lossBelow }
        let (seen, _) = loss()
        r.seen = seen
        return r
    }

    public func resume(_ r: CCResume) {
        lock.withLock { $0.rate.crStart(r) }
    }

    public func seed(rttSeconds: Double) {
        guard rttSeconds > 0 else { return }
        let ns = Int64(rttSeconds * 1e9)
        lock.withLock { st in
            if st.srttNs == 0 && ns > 0 {
                st.srttNs = ns
                st.rttVarNs = ns / 2
            }
        }
    }

    public func pacingRate() -> Double {
        lock.withLock { $0.rate.pacingRate(srttNs: $0.srttNs) }
    }

    // MARK: - Loss & Telemetry Accessors

    public func loss() -> (loss: Double, ok: Bool) {
        lock.withLock { st in
            guard st.lossSent >= Self.minLossPackets else { return (0, false) }
            return (min(1.0, max(0.0, 1.0 - st.lossRecv / st.lossSent)), true)
        }
    }

    public func lossSamples() -> Double {
        lock.withLock { $0.lossSent }
    }

    public func lossCounted() -> Double {
        lock.withLock { $0.lossCounted }
    }

    public func mark(_ i: Int) {
        guard i >= 0 && i < Self.marksCount else { return }
        lock.withLock { st in
            st.since[i] = MarkPair()
        }
    }

    public func lossSince(_ i: Int) -> (loss: Double, n: Double) {
        guard i >= 0 && i < Self.marksCount else { return (0, 0) }
        return lock.withLock { st in
            let s = st.since[i]
            guard s.sent > 0 else { return (0, 0) }
            return (min(1.0, max(0.0, 1.0 - s.recv / s.sent)), s.sent)
        }
    }

    public func skipOutage() {
        lock.withLock { $0.haveLast = false }
    }

    public func outDelayNanos() -> (Int64, Bool) {
        lock.withLock { $0.owd.minVal() }
    }

    public func reset() {
        lock.withLock { st in
            st.lastRTTNs = 0
            st.queueNs = 0
            st.srttNs = 0
            st.rttVarNs = 0
            st.owd = WindowedMin(windowNs: Self.owdWindowNs)
            st.lossSent = 0
            st.lossRecv = 0
            st.lossCounted = 0
            st.haveLast = false
            st.since = [MarkPair](repeating: MarkPair(), count: Self.marksCount)
            st.last = PathAck(ctr: 0, number: 0, packets: 0, bytes: 0, recvAtMicros: 0, holdMicros: 0)
            st.lastSentAtNs = 0
            st.ackSum = st.sum
            st.limitedUntil = 0
            st.late = 0
            st.retag = true
            st.rate = CCRate(mss: st.rate.mss)
        }
    }

    public func resetLoss() {
        lock.withLock { st in
            st.lossSent = 0
            st.lossRecv = 0
            st.haveLast = false
        }
    }

    public func minRTTSeconds() -> Double {
        lock.withLock { Double($0.rate.minRTTNs) * 1e-9 }
    }

    public func lastRTTSeconds() -> Double {
        lock.withLock { Double($0.lastRTTNs) * 1e-9 }
    }

    public func rttSamples() -> UInt64 {
        lock.withLock { $0.rttSamples }
    }

    public func btlBwBytesPerSec() -> Double {
        lock.withLock { $0.rate.bandwidth }
    }
}

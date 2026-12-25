// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

// MARK: - Exact Binomial & Fisher Tests (third_party/tsubasa/internal/cc/chance.go)

public enum CCChance {
    /// Threshold under which an observed loss count is treated as statistically
    /// inconsistent with the path's baseline loss share.
    public static let lossAlarm: Double = 5e-4

    @inline(__always)
    private static func logFact(_ x: Int) -> Double {
        Foundation.lgamma(Double(x) + 1.0)
    }

    /// Probability mass of each count `0...n` under `Binomial(n, q)` (`0 < q < 1`).
    public static func binomRow(n: Int, q: Double) -> [Double] {
        var row = [Double](repeating: 0.0, count: n + 1)
        if n == 0 {
            row[0] = 1.0
            return row
        }
        var mode = Int(Double(n + 1) * q)
        if mode > n { mode = n }
        if mode < 0 { mode = 0 }
        row[mode] = exp(
            logFact(n) - logFact(mode) - logFact(n - mode)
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

    /// Reports whether `k` or more events out of `n` (each with probability `q`) has p < `lossAlarm`.
    public static func tooMany(n: Int, k: Int, q: Double) -> Bool {
        Double(k) > Double(n) * q && tail(n: n, k: k, q: q) < lossAlarm
    }

    /// Reports whether `k` or fewer events out of `n` (each with probability `q`) has p < `lossAlarm`.
    public static func tooFew(n: Int, k: Int, q: Double) -> Bool {
        Double(k) < Double(n) * q && tail(n: n, k: n - k, q: 1.0 - q) < lossAlarm
    }

    private static func tail(n: Int, k: Int, q: Double) -> Double {
        guard n > 0, k >= 0, k <= n, q > 0, q < 1 else { return 1.0 }
        var t = exp(
            logFact(n) - logFact(k) - logFact(n - k)
                + Double(k) * log(q)
                + Double(n - k) * log1p(-q)
        )
        var sum = t
        let odds = q / (1.0 - q)
        var i = k
        while i < n && sum < lossAlarm && t > sum * 1e-17 {
            t *= Double(n - i) / Double(i + 1) * odds
            sum += t
            i += 1
        }
        return sum
    }

    /// One-sided Fisher's exact test: probability that of `n1` and `n2` trials with
    /// `k1` and `k2` events, at least `k1` fall into the first lot under equal chance.
    public static func moreThan(n1: Int, k1: Int, n2: Int, k2: Int) -> Double {
        let n = n1 + n2
        let k = k1 + k2
        if k1 <= 0 || n1 <= 0 || n2 <= 0 {
            return 1.0
        }
        @inline(__always)
        func lc(_ a: Int, _ b: Int) -> Double {
            logFact(a) - logFact(b) - logFact(a - b)
        }
        let all = lc(n, n1)
        var sum = 0.0
        let hi = min(k, n1)
        if k1 <= hi {
            for x in k1...hi {
                if k - x > n2 { continue }
                let t = exp(lc(k, x) + lc(n - k, n1 - x) - all)
                sum += t
                if t < sum * 1e-12 {
                    break
                }
            }
        }
        return min(sum, 1.0)
    }
}

// MARK: - Path View & Careful Resume Hint (third_party/tsubasa/internal/cc/{view,resume}.go)

/// Snapshot of a path's congestion-control account at one instant.
public struct CCView: Sendable {
    public var srttNs: Int64 = 0
    public var rttVarNs: Int64 = 0
    public var lastRTTNs: Int64 = 0
    public var minRTTNs: Int64 = 0
    public var queueNs: Int64 = 0

    public var inFlight: Int = 0
    public var window: Int = 0
    public var pacing: Double = 0
    public var bandwidth: Double = 0
    public var bdp: Int = 0
    public var mss: Int = 1200
    public var probeRTT: Bool = false

    public var delivered: UInt64 = 0
    public var fated: UInt64 = 0
    public var lost: UInt64 = 0

    public var mode: String = "startup"
    public var round: UInt64 = 0
    public var filled: Bool = false
    public var sampled: Bool = false
    public var told: Bool = false
    public var limitedUntil: UInt64 = 0
    public var lossFactor: Double = 1.0
    public var lossBelow: Double = 0
    public var lossAt: Double = 0
    public var lossKnown: Bool = false
    public var overdriven: Bool = false
    public var knee: Double = 0
    public var resume: String = ""
    public var keepNs: Int64 = 0
    public var outKnown: Bool = false
    public var atNs: Int64 = 0
    public var outNs: Int64 = 0
    public var passes: Int = 0
    public var drops: Int = 0

    public var srttSeconds: Double { Double(srttNs) * 1e-9 }
    public var rttVarSeconds: Double { Double(rttVarNs) * 1e-9 }
    public var lastRTTSeconds: Double { Double(lastRTTNs) * 1e-9 }
    public var minRTTSeconds: Double { Double(minRTTNs) * 1e-9 }
    public var queueSeconds: Double { Double(queueNs) * 1e-9 }
    public var keepSeconds: Double { Double(keepNs) * 1e-9 }

    public init() {}
}

/// What an earlier session measured of a path, for RFC 9959 Careful Resume.
public struct CCResume: Sendable {
    public var bandwidth: Double = 0
    public var minRTTNs: Int64 = 0
    public var loss: Double = 0
    public var seen: Double = 0

    public var minRTTSeconds: Double { Double(minRTTNs) * 1e-9 }

    public init(bandwidth: Double = 0, minRTTNs: Int64 = 0, loss: Double = 0, seen: Double = 0) {
        self.bandwidth = bandwidth
        self.minRTTNs = minRTTNs
        self.loss = loss
        self.seen = seen
    }
}

// MARK: - Unified Rate Controller (third_party/tsubasa/internal/cc/{rate,resume}.go)

struct CCRateSample {
    var rate: Double = 0
    var priorDelivered: UInt64 = 0
    var appLimited: Bool = false
    var rttNs: Int64 = 0
    var outNs: Int64 = 0
    var queueNs: Int64 = 0
    var sentAtNs: Int64 = 0
}

struct CCPhaseFate {
    var delivered: Double = 0
    var lost: Double = 0
}

/// Spell-loss variance tracker (`mood` in `third_party/tsubasa/internal/cc/rate.go`, v312.25).
struct CCMood {
    static let moodRounds = 32
    var now = CCPhaseFate()
    var n: Int = 0
    var mean: Double = 0
    var v: Double = 0

    mutating func endRound(mss: Double) {
        let all = now.delivered + now.lost
        guard all >= CCRate.kneePackets * mss else { return }
        n = min(n + 1, Self.moodRounds)
        let d = now.lost / all - mean
        let a = 1.0 / Double(n)
        mean += a * d
        v = (1.0 - a) * (v + a * d * d)
        now = CCPhaseFate()
    }
}

private struct CCCycleFate {
    var n: UInt64 = 0
    var id: UInt8 = 0
    var full: Bool = false
    var cruiseNs: Int64 = 0
    var fate: (CCPhaseFate, CCPhaseFate, CCPhaseFate) = (CCPhaseFate(), CCPhaseFate(), CCPhaseFate())

    mutating func addFate(phase: Int, delivered: Double, lost: Double) {
        switch phase {
        case 0:
            fate.0.delivered += delivered
            fate.0.lost += lost
        case 1:
            fate.1.delivered += delivered
            fate.1.lost += lost
        case 2:
            fate.2.delivered += delivered
            fate.2.lost += lost
        default:
            break
        }
    }

    func fateAt(_ phase: Int) -> CCPhaseFate {
        switch phase {
        case 0: return fate.0
        case 1: return fate.1
        default: return fate.2
        }
    }
}

private struct CCMaxFilter {
    static let bwRounds = 10
    struct Slot {
        var round: UInt64 = 0
        var v: Double = 0
        var set: Bool = false
    }
    var slots: [Slot] = [Slot](repeating: Slot(), count: bwRounds)
    var maxVal: Double = 0

    mutating func update(round: UInt64, v: Double) {
        let idx = Int(round % UInt64(Self.bwRounds))
        if !slots[idx].set || slots[idx].round != round {
            slots[idx] = Slot(round: round, v: v, set: true)
        } else if v > slots[idx].v {
            slots[idx].v = v
        }
        var m = 0.0
        for s in slots {
            if s.set && round &- s.round < UInt64(Self.bwRounds) && s.v > m {
                m = s.v
            }
        }
        maxVal = m
    }

    func get() -> Double { maxVal }

    mutating func reset(round: UInt64, v: Double) {
        for i in 0..<slots.count { slots[i] = Slot() }
        maxVal = 0
        update(round: round, v: v)
    }

    mutating func scale(_ factor: Double) {
        for i in 0..<slots.count where slots[i].set {
            slots[i].v *= factor
        }
        maxVal *= factor
    }
}

/// Unified BBR + Careful Resume rate controller, matching `third_party/tsubasa/internal/cc/{rate,resume}.go`.
final class CCRate {
    enum Mode: Int {
        case startup = 0
        case drain = 1
        case probeBW = 2
        case probeRTT = 3

        var name: String {
            switch self {
            case .startup: return "startup"
            case .drain: return "drain"
            case .probeBW: return "probe-bw"
            case .probeRTT: return "probe-rtt"
            }
        }
    }

    enum CRState: UInt8 {
        case off = 0
        case recon = 1
        case unvalidated = 2
        case validating = 3
        case done = 4
    }

    struct Careful {
        var state: CRState = .off
        var hint: CCResume = CCResume()
        var until: ContinuousClock.Instant = .now
        var sent: Double = 0
        var fate: CCPhaseFate = CCPhaseFate()
        var maxRTTNs: Int64 = 0
        var outcome: String = ""
        var jumpedAt: ContinuousClock.Instant = .now
        var seeded: Bool = false
    }

    static let initialRTTNs: Int64 = 300_000_000
    static let bbrHighGain: Double = 2.885
    static let lossRoundPackets: Int = 32
    static let lossRoundsOver: Int = 2
    static let alikeShare: Double = 0.6
    static let startupQueueRTT: Double = 1.25
    static let cssGain: Double = 1.0 + (bbrHighGain - 1.0) / 4.0
    static let startupQueueRounds: Int = 3
    static let minRTTWindowNs: Int64 = 10_000_000_000
    static let probeRTTTimeNs: Int64 = 200_000_000
    static let minCwndPackets: Int = 4
    static let initCwndPackets: Int = 32
    static let phaseUncounted: UInt8 = 3
    static let crPhase: UInt8 = 4
    static let kneePackets: Double = 30.0
    static let probeBWGains: [Double] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]

    static let crRTTLow: Double = 0.5
    static let crRTTHigh: Double = 2.0
    static let crQueueRTT: Double = 1.5
    static let crExcessLoss: Double = 0.05
    static let crRetreatShare: Double = 0.5
    static let crCeiling: Double = 0.9
    static let bbrMargin: Double = 0.012
    static let probeOver: Double = 0.25

    var mss: Int
    var initCwnd: Int

    var mode: Mode = .startup
    var pacingGain: Double = bbrHighGain
    var cwndGain: Double = bbrHighGain

    private var bw = CCMaxFilter()
    var minRTTNs: Int64 = 0
    private var minAt: ContinuousClock.Instant?

    var round: UInt64 = 0
    private var nextRoundAt: UInt64 = 0
    private var fullBw: Double = 0
    private var fullBwRounds: Int = 0
    var filled: Bool = false
    var pathSampled: Bool = false
    private var cycleIdx: Int = 0
    private var cycleAt: ContinuousClock.Instant = .now
    private var probeRTTUntil: ContinuousClock.Instant?
    private var probeRTTFrom: UInt64 = 0
    private var probeRTTMinNs: Int64 = 0

    private var roundMinRTTNs: Int64 = 0
    private var inflatedRound: Int = 0
    private var hold: Bool = false
    private var ceiling: Double = 0

    private var fate: (CCPhaseFate, CCPhaseFate) = (CCPhaseFate(), CCPhaseFate())
    var lossDown: Double = 0
    var lossUp: Double = 0
    var fateRuns: Int = 0
    private var cruiseRuns: Int = 0
    var congested: Bool = false

    var knee: Double = 0
    private var kneeStep: Double = 0
    private var raised: Bool = false
    private var kneeWait: Int = 0
    private var kneeClean: Int = 0
    private var fruitless: Int = 0
    private var cycles: UInt64 = 0
    private var since: UInt64 = 0
    private var skip: Bool = false
    private var cyc: [CCCycleFate] = [CCCycleFate](repeating: CCCycleFate(), count: 4)
    private var sumFate: [CCPhaseFate] = [CCPhaseFate](repeating: CCPhaseFate(), count: 3)
    private var sumCruiseSec: Double = 0
    private var sumCycles: Double = 0
    private var mood = CCMood()

    // Fairness & thirds-of-round queue slope (`giveWay` in `internal/cc/rate.go`, v312.25)
    private var thirds: (Int64, Int64, Int64) = (0, 0, 0)
    private var seenThirds: (Bool, Bool, Bool) = (false, false, false)
    private var mixedThirds: Bool = false
    private var sentFromNs: Int64 = 0
    private var sentForNs: Int64 = 0
    private var cutAt: ContinuousClock.Instant? = nil
    private var stillUntil: ContinuousClock.Instant? = nil
    private var probeOverRate: Double = probeOver
    private var probeBw: Double = 0
    private var probeQNs: Int64 = 0

    private var roundFate = CCPhaseFate()
    private var roundAt: ContinuousClock.Instant?
    private var lastRound: Double = 0
    private var prevRound: Double = 0
    private var lossRounds: Int = 0

    private var lastFate = CCPhaseFate()
    private var topFate = CCPhaseFate()
    private var startFate = CCPhaseFate()
    private var topOpen: Bool = false
    private var drained: Bool = false

    var cr = Careful()

    private var gapMeanNs: Int64 = 0
    private var gapDevNs: Int64 = 0
    private var qRoundNs: Int64 = 0
    private var qLastNs: Int64 = 0
    private var qSeen: Bool = false
    private var qProbeNs: Int64 = 0
    private var queues: Bool = false

    init(mss: Int = 1200) {
        self.mss = max(1, mss)
        self.initCwnd = Self.initCwndPackets * self.mss
        enterStartup()
    }

    var bandwidth: Double { bw.get() }

    func enterStartup() {
        mode = .startup
        pacingGain = Self.bbrHighGain
        cwndGain = Self.bbrHighGain
    }

    // MARK: - Careful Resume (RFC 9959)

    func crStart(_ r: CCResume) {
        guard r.bandwidth > 0, r.minRTTNs > 0, cr.state == .off else { return }
        cr = Careful(state: .recon, hint: r, outcome: "waiting")
    }

    func crCheck(now: ContinuousClock.Instant, waiting: Int) {
        switch cr.state {
        case .recon:
            if minRTTNs == 0 || waiting <= initCwnd { return }
            let lo = Int64(Double(cr.hint.minRTTNs) * Self.crRTTLow)
            let hi = Int64(Double(cr.hint.minRTTNs) * Self.crRTTHigh)
            if minRTTNs < lo || minRTTNs > hi {
                cr.state = .done
                cr.outcome = "not used: the round trip differs"
                return
            }
            jump(cr.hint, rttNs: minRTTNs)
            cr.state = .unvalidated
            cr.until = now.advanced(by: .nanoseconds(minRTTNs))
            cr.jumpedAt = now
            cr.outcome = "jumped"
        case .unvalidated:
            if now >= cr.until {
                cr.state = .validating
                crJudge()
            }
        default:
            break
        }
    }

    func sendPhase(limited: Bool) -> UInt8 {
        if cr.state == .unvalidated {
            return Self.crPhase
        }
        return phase(appLimited: limited)
    }

    func crFate(delivered: Double, lost: Double) {
        cr.fate.lost += lost
        cr.fate.delivered += delivered
        crJudge()
    }

    func crJudge() {
        guard cr.state == .validating else {
            return
        }
        // PR #30: retreat cleanly when Careful Resume enters validating with zero sent bytes,
        // avoiding a permanent crValidating hang and clearing any seeded loss prior.
        if cr.sent <= 0 {
            if cr.seeded && fateRuns == 1 {
                lossDown = 0
                fateRuns = 0
                cr.seeded = false
            }
            retreat(rate: 0)
            cr.outcome = "retreated"
            cr.state = .done
            return
        }
        let total = cr.fate.lost + cr.fate.delivered
        if total < cr.sent - 0.5 || total == 0 {
            return
        }
        let loss = cr.fate.lost / total
        let queue = minRTTNs > 0 && cr.maxRTTNs > Int64(Double(minRTTNs) * Self.crQueueRTT) + 10_000_000
        let usual = max(cr.hint.loss, cr.hint.seen)
        if loss > usual + max(Self.crExcessLoss, usual / 2.0) || queue {
            let durNs = max(durationNanos(cr.until - cr.jumpedAt), minRTTNs)
            let durSec = max(Double(durNs) * 1e-9, 1e-6)
            retreat(rate: Self.crRetreatShare * cr.fate.delivered / durSec)
            cr.outcome = "retreated"
        } else {
            resumeStartup(ceiling: cr.hint.bandwidth)
            cr.outcome = "validated"
        }
        cr.state = .done
    }

    func crRTT(_ rttNs: Int64) {
        if cr.state == .unvalidated || cr.state == .validating {
            if rttNs > cr.maxRTTNs {
                cr.maxRTTNs = rttNs
            }
        }
    }

    private func jump(_ r: CCResume, rttNs: Int64) {
        bw.update(round: round, v: Self.crRetreatShare * r.bandwidth)
        if minRTTNs == 0 || rttNs < minRTTNs {
            minRTTNs = rttNs
        }
        if r.loss > 0 && fateRuns == 0 {
            lossDown = r.loss
            fateRuns = 1
            cr.seeded = true
        }
        mode = .startup
        pacingGain = 1.0
        cwndGain = 2.0
        hold = true
    }

    private func resumeStartup(ceiling c: Double) {
        mode = .startup
        pacingGain = Self.bbrHighGain
        cwndGain = Self.bbrHighGain
        fullBw = 0
        fullBwRounds = 0
        inflatedRound = 0
        hold = false
        ceiling = c
    }

    private func retreat(rate: Double) {
        bw = CCMaxFilter()
        if rate > 0 {
            bw.update(round: round, v: rate)
        }
        enterStartup()
        fullBw = 0
        fullBwRounds = 0
        inflatedRound = 0
        filled = false
        hold = false
        ceiling = 0
    }

    func still(for seconds: Double, now: ContinuousClock.Instant = .now) {
        let until = now.advanced(by: .nanoseconds(Int64(max(0, seconds) * 1e9)))
        if let cur = stillUntil, cur > until { return }
        stillUntil = until
    }

    // MARK: - Core BBR Ack Processing

    func onAck(now: ContinuousClock.Instant, delivered: UInt64, rs: CCRateSample, inflight: Int) {
        if rs.outNs > 0 && (roundMinRTTNs == 0 || rs.outNs < roundMinRTTNs) {
            roundMinRTTNs = rs.outNs
        }
        if rs.outNs > 0 {
            if !qSeen || rs.queueNs < qRoundNs {
                qRoundNs = rs.queueNs
                qSeen = true
            }
            // Track minimum queue in each third of the previous round for `giveWay` fairness.
            if mode == .probeBW && sentForNs > 0 && rs.sentAtNs >= sentFromNs {
                let rel = rs.sentAtNs - sentFromNs
                let tIdx = Int(min(2, (rel &* 3) / sentForNs))
                if pacingGain != 1.0 || rs.appLimited {
                    mixedThirds = true
                } else {
                    switch tIdx {
                    case 0:
                        if !seenThirds.0 || rs.queueNs < thirds.0 { thirds.0 = rs.queueNs; seenThirds.0 = true }
                    case 1:
                        if !seenThirds.1 || rs.queueNs < thirds.1 { thirds.1 = rs.queueNs; seenThirds.1 = true }
                    default:
                        if !seenThirds.2 || rs.queueNs < thirds.2 { thirds.2 = rs.queueNs; seenThirds.2 = true }
                    }
                }
            }
        }
        if rs.outNs > 0 && mode == .probeBW && cycleIdx < 2 && rs.queueNs > qProbeNs {
            qProbeNs = rs.queueNs
        }
        if rs.priorDelivered >= nextRoundAt {
            round &+= 1
            nextRoundAt = delivered
            checkFullPipe(rs)
            if qSeen {
                giveWay(now: now)
                qLastNs = qRoundNs
                qSeen = false
            }
            checkStartupQueue(appLimited: rs.appLimited)
            roundMinRTTNs = 0
            let f = roundFate
            if mode == .startup {
                topFate = CCPhaseFate(
                    delivered: lastFate.delivered + f.delivered,
                    lost: lastFate.lost + f.lost
                )
                lastFate = f
                startFate.delivered += f.delivered
                startFate.lost += f.lost
            }
            prevRound = lastRound
            lastRound = 0
            if let rAt = roundAt {
                let dNs = durationNanos(now - rAt)
                if dNs > 0 {
                    lastRound = f.delivered / (Double(dNs) * 1e-9)
                    sentForNs = dNs
                    sentFromNs = max(0, rs.sentAtNs - dNs)
                }
            }
            if f.delivered + f.lost >= Double(Self.lossRoundPackets * mss) && pastLine(f) {
                lossRounds += 1
            } else {
                lossRounds = 0
            }
            mood.endRound(mss: Double(mss))
            thirds = (0, 0, 0)
            seenThirds = (false, false, false)
            mixedThirds = false
            roundFate = CCPhaseFate()
            roundAt = now
            overrun()
        }
        if rs.rate > 0 && (!rs.appLimited || rs.rate > bw.get()) {
            var rate = rs.rate
            if knee > 0 && rate > knee {
                rate = knee
            }
            bw.update(round: round, v: rate)
            pathSampled = pathSampled || !rs.appLimited
        }
        let stale: Bool
        if minRTTNs > 0, let mAt = minAt {
            stale = durationNanos(now - mAt) > Self.minRTTWindowNs
        } else {
            stale = false
        }
        if rs.rttNs > 0 {
            if minRTTNs == 0 || rs.rttNs <= minRTTNs || (stale && rs.appLimited && mode != .probeRTT) {
                minRTTNs = rs.rttNs
                minAt = now
            } else if rs.rttNs <= minRTTNs + keepNs() && mode != .probeRTT {
                minAt = now
            }
            if mode == .probeRTT, probeRTTUntil != nil, (probeRTTMinNs == 0 || rs.rttNs < probeRTTMinNs) {
                probeRTTMinNs = rs.rttNs
            }
        }
        switch mode {
        case .startup:
            if filled {
                mode = .drain
                pacingGain = 1.0 / Self.bbrHighGain
                cwndGain = Self.bbrHighGain
                drained = false
                topOpen = fateRuns == 0 && topFate.lost > 0 && inflatedRound == 0 && ceiling == 0 && !hold
            }
        case .drain:
            if Double(inflight) <= Double(bdp()) * lossFactor() {
                drained = true
                if topOpen {
                    pacingGain = Self.probeBWGains[1]
                } else {
                    enterProbeBW(now: now)
                }
            }
        case .probeBW:
            if let stUntil = stillUntil, now < stUntil {
                pacingGain = 1.0
                cycleIdx = max(cycleIdx, 2)
                cycleAt = now
            } else {
                advanceCycle(now: now, inflight: inflight)
            }
        case .probeRTT:
            if probeRTTUntil == nil && inflight <= cwnd() {
                probeRTTUntil = now.advanced(by: .nanoseconds(Self.probeRTTTimeNs))
                probeRTTFrom = round
            } else if let until = probeRTTUntil, round > probeRTTFrom && now > until {
                if probeRTTMinNs > 0 {
                    minRTTNs = probeRTTMinNs
                }
                minAt = now
                if filled {
                    enterProbeBW(now: now)
                } else {
                    enterStartup()
                }
            }
        }
        if mode != .probeRTT, minRTTNs > 0, let mAt = minAt, durationNanos(now - mAt) > Self.minRTTWindowNs {
            mode = .probeRTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntil = nil
            probeRTTMinNs = 0
        }
    }

    private func checkStartupQueue(appLimited: Bool) {
        if mode != .startup || filled || hold || appLimited || minRTTNs == 0 || roundMinRTTNs == 0 {
            return
        }
        let limit = Int64(Double(minRTTNs) * Self.startupQueueRTT) + 2_000_000
        if roundMinRTTNs > limit {
            inflatedRound += 1
        } else {
            inflatedRound = 0
        }
        if inflatedRound >= Self.startupQueueRounds {
            filled = true
        } else if inflatedRound > 0 {
            pacingGain = Self.cssGain
        } else {
            pacingGain = Self.bbrHighGain
        }
    }

    func phase(appLimited: Bool) -> UInt8 {
        if appLimited && mode != .startup && pacingGain <= 1.0 {
            return 0
        }
        if mode == .drain {
            return drained ? 0 : Self.phaseUncounted
        }
        if mode == .startup || mode != .probeBW {
            return Self.phaseUncounted
        }
        if pacingGain < 1.0 { return 0 }
        if pacingGain > 1.0 { return 2 }
        return 1
    }

    func fateOf(phase: UInt8, delivered: Double, lost: Double) {
        roundFate.lost += lost
        roundFate.delivered += delivered
        if phase > 1 { return }
        if phase == 0 {
            fate.0.lost += lost
            fate.0.delivered += delivered
        } else {
            fate.1.lost += lost
            fate.1.delivered += delivered
            mood.now.lost += lost
            mood.now.delivered += delivered
        }
        foldFate()
    }

    private func foldFate() {
        let minBytes = Double(64 << 10)
        let need = fateRuns == 0 ? Double(Self.lossRoundPackets * mss) : minBytes
        let d = fate.0
        if d.delivered + d.lost >= need {
            let ld = d.lost / (d.delivered + d.lost)
            if fateRuns == 0 {
                lossDown = ld
            } else {
                lossDown += (ld - lossDown) / 4.0
            }
            fateRuns += 1
            fate.0 = CCPhaseFate()
            if topOpen {
                topOpen = false
                againOnLine(d)
            }
        }
        let u = fate.1
        if u.delivered + u.lost >= minBytes {
            let lu = u.lost / (u.delivered + u.lost)
            if cruiseRuns == 0 {
                lossUp = lu
            } else {
                lossUp += (lu - lossUp) / 4.0
            }
            cruiseRuns += 1
            fate.1 = CCPhaseFate()
        }
        congested = cruiseRuns > 0 && fateRuns > 0 && lossUp > lossDown + max(0.02, lossDown / 2.0)
    }

    func cycleID(appLimited: Bool) -> UInt8 {
        guard mode == .probeBW else { return 0 }
        let idx = Int(cycles % 4)
        if appLimited {
            cyc[idx].full = false
            return 0
        }
        return cyc[idx].id
    }

    func cycleFateOf(id: UInt8, phase: UInt8, delivered: Double, lost: Double) {
        guard id != 0, phase <= 2 else { return }
        for i in 0..<cyc.count {
            if cyc[i].id == id {
                cyc[i].addFate(phase: Int(phase), delivered: delivered, lost: lost)
                return
            }
        }
    }

    private func beginCycle(full: Bool) {
        cycles &+= 1
        // PR #27: clear qProbe at cycle start so skipped/interrupted probes never carry stale peaks.
        probeBw = bw.get()
        probeQNs = qLastNs
        qProbeNs = 0
        let shift = min(fruitless, 3)
        let strideMask = UInt64(1 << shift)
        skip = !full || (fruitless > 0 && (cycles % strideMask) != 0)
        let id = UInt8(1 + (cycles % 255))
        cyc[Int(cycles % 4)] = CCCycleFate(n: cycles, id: id, full: !skip)
    }

    /// Coexistence fairness (`giveWay` in `internal/cc/rate.go`, v312.25):
    /// scales down `bw` when the queue grows steadily across all three thirds of a cruise round,
    /// or starts probing early when the queue shrinks steadily across all three thirds.
    private func giveWay(now: ContinuousClock.Instant) {
        guard mode == .probeBW,
              !mixedThirds,
              seenThirds.0 && seenThirds.1 && seenThirds.2,
              sentForNs > 0 else { return }
        if let cAt = cutAt, durationNanos(now - cAt) < max(minRTTNs, sentForNs) {
            return
        }
        let k = keepNs()
        if thirds.0 > thirds.1 &+ k && thirds.1 > thirds.2 &+ k && cycleIdx >= 2 {
            beginCycle(full: true)
            cycleIdx = 0
            pacingGain = skip ? 1.0 : (1.0 + probeOverRate)
            cycleAt = now
            return
        }
        let g1 = max(thirds.1, k) &- max(thirds.0, k)
        let g2 = max(thirds.2, k) &- max(thirds.1, k)
        let g = min(g1, g2)
        if g > 0 {
            let factor = 1.0 / (1.0 + 3.0 * Double(g) / Double(sentForNs))
            bw.scale(factor)
            cutAt = now
        }
    }

    private func judgeCycle(_ c: CCCycleFate) {
        guard c.full, c.n >= since, mode == .probeBW else { return }
        sumCruiseSec = sumCruiseSec * 0.75 + Double(c.cruiseNs) * 1e-9
        sumCycles = sumCycles * 0.75 + 1.0
        var l = (0.0, 0.0, 0.0)
        var sd = (0.0, 0.0, 0.0)
        var all = CCPhaseFate()
        for k in 0..<3 {
            let cf = c.fateAt(k)
            sumFate[k].delivered = sumFate[k].delivered * 0.75 + cf.delivered
            sumFate[k].lost = sumFate[k].lost * 0.75 + cf.lost
            all.delivered += sumFate[k].delivered
            all.lost += sumFate[k].lost
        }
        let p = all.lost / max(all.delivered + all.lost, 1.0)
        let minRTTSec = max(Double(minRTTNs) * 1e-9, 1e-3)
        for k in 0..<3 {
            let tot = sumFate[k].delivered + sumFate[k].lost
            let n = tot / Double(mss)
            if n < Self.kneePackets || sumCruiseSec <= 0 {
                return
            }
            let lk = sumFate[k].lost / tot
            let rounds = (k == 1) ? max(sumCruiseSec / minRTTSec, 1.0) : max(sumCycles, 1.0)
            let sdk = sqrt(mood.v / rounds + p * (1.0 - p) / n)
            switch k {
            case 0: l.0 = lk; sd.0 = sdk
            case 1: l.1 = lk; sd.1 = sdk
            default: l.2 = lk; sd.2 = sdk
            }
        }
        let gain = Self.probeBWGains[0]
        let over = (l.1 - l.0) > max(0.02, 2.0 * hypot(sd.1, sd.0))
        let extra = (gain * (1.0 - l.2) - (1.0 - l.1)) / (gain - 1.0)
        let doubt = 2.0 * hypot(gain * sd.2, sd.1) / (gain - 1.0)
        let room = (extra - doubt) > (1.0 - l.0) / 2.0
        let none = (extra + doubt) < (1.0 - l.0) / 2.0
        let delivered = sumFate[1].delivered / sumCruiseSec

        func resetSum() {
            sumFate = [CCPhaseFate](repeating: CCPhaseFate(), count: 3)
            sumCruiseSec = 0
            sumCycles = 0
            since = cycles &+ 1
        }

        if over && (none || raised) {
            if raised {
                kneeWait = min(2 * max(kneeWait, 1), 64)
            }
            raised = false
            setKnee(delivered)
        } else if over {
            // inconclusive
        } else if knee > 0 && (room || raised) {
            fruitless = 0
            if raised {
                raised = false
                kneeWait = 1
                if kneeStep >= gain - 1.0 {
                    knee = 0
                    return
                }
            }
            if !room { return }
            kneeClean += 1
            if kneeClean < kneeWait { return }
            knee *= (1.0 + kneeStep)
            kneeStep = min(2.0 * kneeStep, gain - 1.0)
            bw.reset(round: round, v: knee)
            raised = true
            kneeClean = 0
            resetSum()
        } else if none {
            fruitless += 1
            kneeClean = 0
        } else if room {
            fruitless = 0
        }
    }

    private func setKnee(_ v: Double) {
        knee = v
        bw.reset(round: round, v: v)
        kneeStep = 1.0 / 32.0
        kneeClean = 0
        fruitless = 0
        sumFate = [CCPhaseFate](repeating: CCPhaseFate(), count: 3)
        sumCruiseSec = 0
        sumCycles = 0
        since = cycles &+ 1
    }

    private func overrun() {
        if mode != .startup || hold || lossRounds < Self.lossRoundsOver {
            return
        }
        let hi = max(lastRound, prevRound)
        let lo = min(lastRound, prevRound)
        if lo <= 0 || lo < Self.alikeShare * hi {
            return
        }
        if hi < bw.get() {
            bw.reset(round: round, v: hi)
        }
        filled = true
    }

    private func pastLine(_ f: CCPhaseFate) -> Bool {
        if fateRuns == 0 || congested || mss <= 0 {
            return f.lost > f.delivered
        }
        let n = Int((f.delivered + f.lost) / Double(mss) + 0.5)
        let k = Int(f.lost / Double(mss) + 0.5)
        let edge = 1.0 / Double(n + 2)
        return CCChance.tooMany(n: n, k: k, q: min(max(lossDown, edge), 1.0 - edge))
    }

    private func againOnLine(_ d: CCPhaseFate) {
        guard mode == .drain, mss > 0 else { return }
        func count(_ f: CCPhaseFate) -> (Int, Int) {
            (Int((f.delivered + f.lost) / Double(mss) + 0.5), Int(f.lost / Double(mss) + 0.5))
        }
        let (n, lost) = count(d)
        let (tn, tk) = count(topFate)
        let (en, ek) = count(CCPhaseFate(
            delivered: max(0, startFate.delivered - topFate.delivered),
            lost: max(0, startFate.lost - topFate.lost)
        ))
        if CCChance.moreThan(n1: tn, k1: tk, n2: n, k2: lost) < CCChance.lossAlarm
            || CCChance.moreThan(n1: tn, k1: tk, n2: en, k2: ek) < CCChance.lossAlarm
        {
            let v = bw.get()
            if v > 0 && bdpGain(Self.probeBWGains[1]) >= Int(Self.kneePackets) * mss {
                setKnee(v)
            }
        } else if lost > 0 {
            let denom = tn + en + n
            if denom > 0 {
                lossDown = Double(tk + ek + lost) / Double(denom)
            }
            filled = false
            fullBw = 0
            fullBwRounds = 0
            lossRounds = 0
            inflatedRound = 0
            enterStartup()
        }
    }

    func lossFactor() -> Double {
        if fateRuns < 1 || congested || lossDown >= 1.0 {
            return 1.0
        }
        return 1.0 / (1.0 - lossDown)
    }

    private func checkFullPipe(_ rs: CCRateSample) {
        if filled || hold || rs.appLimited { return }
        if ceiling > 0 && bw.get() >= Self.crCeiling * ceiling {
            filled = true
            return
        }
        let curBw = bw.get()
        if curBw >= fullBw * 1.25 {
            fullBw = curBw
            fullBwRounds = 0
            return
        }
        fullBwRounds += 1
        if fullBwRounds >= 3 {
            filled = true
        }
    }

    private func enterProbeBW(now: ContinuousClock.Instant) {
        mode = .probeBW
        cwndGain = 2.0
        cycleIdx = 2 + Int.random(in: 0..<6)
        beginCycle(full: false)
        pacingGain = Self.probeBWGains[cycleIdx]
        cycleAt = now
    }

    private func advanceCycle(now: ContinuousClock.Instant, inflight: Int) {
        let elapsed = durationNanos(now - cycleAt) > minRTTNs
        if pacingGain == 1.25 {
            if !elapsed || inflight < bdpGain(1.25) { return }
        } else if pacingGain == 0.75 {
            if !elapsed && inflight > bdp() { return }
        } else {
            if !elapsed { return }
        }
        if pacingGain == 1.0 {
            cyc[Int(cycles % 4)].cruiseNs &+= max(0, durationNanos(now - cycleAt))
        }
        cycleIdx = (cycleIdx + 1) % Self.probeBWGains.count
        if cycleIdx == 0 {
            beginCycle(full: true)
        } else if cycleIdx == 2 {
            judgeCycle(cyc[Int((cycles &- 1) % 4)])
            if !skip {
                queues = qProbeNs > keepNs()
                qProbeNs = 0
            }
        }
        pacingGain = Self.probeBWGains[cycleIdx]
        if skip && cycleIdx < 2 {
            pacingGain = 1.0
        }
        cycleAt = now
    }

    func bdp() -> Int { bdpGain(1.0) }

    func bdpGain(_ g: Double) -> Int {
        let curBw = bw.get()
        if curBw == 0 || minRTTNs == 0 {
            return initCwnd
        }
        return Int(g * curBw * (Double(minRTTNs) * 1e-9))
    }

    func cwnd() -> Int {
        if mode == .probeRTT {
            return max(Self.minCwndPackets * mss, bdpGain(0.5))
        }
        var w = Int(Double(bdpGain(cwndGain)) * lossFactor()) + 3 * mss
        if bw.get() == 0 || (!pathSampled && w < initCwnd) {
            w = initCwnd
        }
        let minW = Self.minCwndPackets * mss
        if w < minW { w = minW }
        return w
    }

    func keepNs() -> Int64 {
        gapMeanNs &+ 2 &* gapDevNs
    }

    func gap(nanos d: Int64) {
        if gapMeanNs == 0 {
            gapMeanNs = d
            gapDevNs = d / 2
            return
        }
        let diff = gapMeanNs >= d ? (gapMeanNs - d) : (d - gapMeanNs)
        gapDevNs &+= (diff - gapDevNs) / 4
        gapMeanNs &+= (d - gapMeanNs) / 8
    }

    private func gain() -> Double {
        var g = pacingGain
        if mode == .probeBW && g == 1.0 && minRTTNs > 0 && queues && knee == 0 {
            let extra = Double(keepNs() - qLastNs) / Double(minRTTNs)
            g += min(max(extra, 0.0), Self.probeBWGains[0] - 1.0)
        }
        return g
    }

    func pacingRate(srttNs rawSRTT: Int64) -> Double {
        let srtt = rawSRTT > 0 ? rawSRTT : Self.initialRTTNs
        let srttSec = Double(srtt) * 1e-9
        var floor = Double(Self.minCwndPackets * mss) / srttSec
        let initial = pacingGain * Double(initCwnd) / srttSec
        let curBw = bw.get()
        if curBw > 0 {
            if !filled {
                floor = max(floor, initial)
            }
            let rate = gain() * curBw * (1.0 - Self.bbrMargin) * lossFactor()
            return max(rate, floor)
        }
        return max(initial, floor)
    }
}

@inline(__always)
func durationNanos(_ d: Duration) -> Int64 {
    let (s, a) = d.components
    return s &* 1_000_000_000 &+ (a / 1_000_000_000)
}

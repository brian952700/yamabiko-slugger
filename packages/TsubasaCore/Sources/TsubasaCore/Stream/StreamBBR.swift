import Darwin
import Foundation

/// BBR congestion controller with HyStart++ queue exit, uncapped random-loss compensation,
/// ProbeBW knee policer detection (`judgeCycle`), Careful Resume (RFC 9959), and 5G cellular
/// slow-start anti-jitter guard (`tsubasa/internal/stream/bbr.go` rc.3).
final class StreamBBR {
    enum Mode: CustomStringConvertible {
        case startup
        case drain
        case probeBW
        case probeRTT

        var description: String {
            switch self {
            case .startup: return "startup"
            case .drain: return "drain"
            case .probeBW: return "probe-bw"
            case .probeRTT: return "probe-rtt"
            }
        }
    }

    struct RateSample {
        var rate: Double = 0           // bytes/sec
        var priorDelivered: UInt64 = 0
        var appLimited: Bool = false
        var rtt: Double = 0            // seconds
    }

    struct ResumeHint: Sendable {
        public var bandwidth: Double
        public var minRTTSeconds: Double
        public var loss: Double
        public var seen: Double

        public init(bandwidth: Double, minRTTSeconds: Double, loss: Double = 0, seen: Double = 0) {
            self.bandwidth = bandwidth
            self.minRTTSeconds = minRTTSeconds
            self.loss = loss
            self.seen = seen
        }
    }

    struct PhaseFate {
        var delivered: Double = 0
        var lost: Double = 0
    }

    private struct CycleFate {
        var n: UInt64 = 0
        var id: UInt8 = 0
        var full: Bool = false
        var cruiseSeconds: Double = 0
        var fate: [PhaseFate] = [PhaseFate(), PhaseFate(), PhaseFate()]
    }

    private struct MaxFilter {
        struct Slot {
            var round: UInt64 = 0
            var value: Double = 0
            var set: Bool = false
        }
        var slots = [Slot](repeating: Slot(), count: 10)
        private(set) var maxValue: Double = 0

        mutating func update(round: UInt64, value: Double) {
            let idx = Int(round % 10)
            if !slots[idx].set || slots[idx].round != round {
                slots[idx] = Slot(round: round, value: value, set: true)
            } else if value > slots[idx].value {
                slots[idx].value = value
            }
            var m = 0.0
            for s in slots where s.set && round &- s.round < 10 {
                if s.value > m { m = s.value }
            }
            maxValue = m
        }

        mutating func reset(round: UInt64, value: Double) {
            slots = [Slot](repeating: Slot(), count: 10)
            maxValue = 0
            if value > 0 {
                update(round: round, value: value)
            }
        }
    }

    static let phaseUncounted: UInt8 = 3
    static let crPhase: UInt8 = 4
    static let initCwndPackets = 32

    private static let highGain: Double = 2.885
    private static let lossRoundPackets = 32
    private static let lossRoundsOver = 2
    private static let alikeShare: Double = 0.6
    private static let startupQueueRTT: Double = 1.25
    private static let cssGain: Double = 1.0 + (2.885 - 1.0) / 4.0
    private static let startupQueueRounds = 3
    private static let minRTTWindowSeconds: Double = 10.0
    private static let probeRTTSeconds: Double = 0.200
    private static let minCwndPackets = 4
    private static let kneePackets: Double = 30.0
    private static let crRetreatShare: Double = 0.5
    private static let crCeiling: Double = 0.9
    private static let probeBWGains: [Double] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]

    let mss: Int
    let initCwnd: Int

    private(set) var mode: Mode = .startup
    private(set) var pacingGain: Double = highGain
    private(set) var cwndGain: Double = highGain

    private var bw = MaxFilter()
    private(set) var minRTT: Double = 0
    private var minAt: ContinuousClock.Instant = .now

    private(set) var round: UInt64 = 0
    private var nextRoundAt: UInt64 = 0
    private var fullBw: Double = 0
    private var fullBwRounds: Int = 0
    private(set) var filled: Bool = false
    private var pathSampled: Bool = false
    private var cycleIdx: Int = 2
    private var cycleAt: ContinuousClock.Instant = .now
    private var probeRTTUntil: ContinuousClock.Instant?
    private var probeRTTFrom: UInt64 = 0
    private var probeRTTMin: Double = 0

    private var roundMinRTT: Double = 0
    private var inflatedRound: Int = 0
    private var hold: Bool = false
    private var ceiling: Double = 0

    private var fate = [PhaseFate(), PhaseFate(), PhaseFate()]
    private(set) var lossDown: Double = 0
    private(set) var lossUp: Double = 0
    private(set) var fateRuns: Int = 0
    private(set) var cruiseRuns: Int = 0
    private(set) var congested: Bool = false

    // Knee policer detection (`judgeCycle`, `bbr.go:57-70`)
    private(set) var knee: Double = 0
    private var kneeStep: Double = 0
    private var raised: Bool = false
    private var kneeWait: Int = 0
    private var kneeClean: Int = 0
    private var fruitless: Int = 0
    private var cycles: UInt64 = 0
    private var since: UInt64 = 0
    private var skip: Bool = false
    private var cyc = [CycleFate](repeating: CycleFate(), count: 4)
    private var sum = [PhaseFate(), PhaseFate(), PhaseFate()]
    private var sumCruise: Double = 0

    // Startup policer-overrun detection (`overrun`, `bbr.go:75-80`)
    private var roundFate = PhaseFate()
    private var roundAt: ContinuousClock.Instant?
    private var lastRoundRate: Double = 0
    private var prevRoundRate: Double = 0
    private var lossRounds: Int = 0

    init(mss: Int) {
        self.mss = max(256, mss)
        self.initCwnd = Self.initCwndPackets * self.mss
        enterStartup()
    }

    var bandwidth: Double { bw.maxValue }

    private func enterStartup() {
        mode = .startup
        pacingGain = Self.highGain
        cwndGain = Self.highGain
    }

    func onAck(now: ContinuousClock.Instant, delivered: UInt64, rs: RateSample, inflight: Int) {
        if rs.rtt > 0 && (roundMinRTT == 0 || rs.rtt < roundMinRTT) {
            roundMinRTT = rs.rtt
        }
        if rs.priorDelivered >= nextRoundAt {
            round &+= 1
            nextRoundAt = delivered
            checkFullPipe(rs)
            checkStartupQueue(rs, roundDelivered: roundFate.delivered)
            roundMinRTT = 0

            let f = roundFate
            prevRoundRate = lastRoundRate
            lastRoundRate = 0
            if let rAt = roundAt {
                let d = durationSeconds(now - rAt)
                if d > 0 {
                    lastRoundRate = f.delivered / d
                }
            }
            if f.delivered + f.lost >= Double(Self.lossRoundPackets * mss) && f.lost > f.delivered {
                lossRounds += 1
            } else {
                lossRounds = 0
            }
            roundFate = PhaseFate()
            roundAt = now
            checkOverrun()
        }
        if rs.rate > 0 && (!rs.appLimited || rs.rate > bw.maxValue) {
            var rate = rs.rate
            if knee > 0 && rate > knee {
                rate = knee
            }
            bw.update(round: round, value: rate)
            pathSampled = pathSampled || !rs.appLimited
        }

        let stale = minRTT > 0 && durationSeconds(now - minAt) > Self.minRTTWindowSeconds
        if rs.rtt > 0 {
            if minRTT == 0 || rs.rtt <= minRTT || (stale && rs.appLimited && mode != .probeRTT) {
                minRTT = rs.rtt
                minAt = now
            }
            if mode == .probeRTT && probeRTTUntil != nil && (probeRTTMin == 0 || rs.rtt < probeRTTMin) {
                probeRTTMin = rs.rtt
            }
        }

        switch mode {
        case .startup:
            if filled {
                mode = .drain
                pacingGain = 1.0 / Self.highGain
                cwndGain = Self.highGain
            }
        case .drain:
            if inflight <= bdp() {
                enterProbeBW(now: now)
            }
        case .probeBW:
            advanceCycle(now: now, inflight: inflight)
        case .probeRTT:
            if probeRTTUntil == nil && inflight <= cwnd() {
                probeRTTUntil = now + streamDurationFromSeconds(Self.probeRTTSeconds)
                probeRTTFrom = round
            } else if let until = probeRTTUntil, round > probeRTTFrom && now > until {
                if probeRTTMin > 0 {
                    minRTT = probeRTTMin
                }
                minAt = now
                if filled {
                    enterProbeBW(now: now)
                } else {
                    enterStartup()
                }
            }
        }

        if mode != .probeRTT && minRTT > 0 && durationSeconds(now - minAt) > Self.minRTTWindowSeconds {
            mode = .probeRTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntil = nil
            probeRTTMin = 0
        }
    }

    private func checkStartupQueue(_ rs: RateSample, roundDelivered: Double) {
        guard mode == .startup, !filled, !hold, minRTT > 0, roundMinRTT > 0 else { return }
        // Preserve 5G cellular slow-start anti-jitter guard: ignore round RTT spikes while
        // app-limited or when fewer than 4 * MSS bytes were delivered in the round.
        if rs.appLimited || roundDelivered < Double(Self.minCwndPackets * mss) {
            inflatedRound = 0
            pacingGain = Self.highGain
            return
        }
        let limit = minRTT * Self.startupQueueRTT + 0.002
        if roundMinRTT > limit {
            inflatedRound += 1
        } else {
            inflatedRound = 0
        }
        if inflatedRound >= Self.startupQueueRounds {
            filled = true
        } else if inflatedRound > 0 {
            pacingGain = Self.cssGain
        } else {
            pacingGain = Self.highGain
        }
    }

    func phase(appLimited: Bool) -> UInt8 {
        if appLimited { return 0 }
        if mode == .drain { return 0 }
        if mode != .probeBW { return Self.phaseUncounted }
        if pacingGain < 1.0 { return 0 }
        if pacingGain > 1.0 { return 2 }
        return 1
    }

    func fateOf(phase: UInt8, delivered: Double, lost: Double) {
        roundFate.lost += lost
        roundFate.delivered += delivered
        guard phase <= 2 else { return }
        let idx = Int(phase)
        fate[idx].lost += lost
        fate[idx].delivered += delivered
        foldFate()
    }

    func fateOf(phase: UInt8, bytes: Int, lost: Bool) {
        if lost {
            fateOf(phase: phase, delivered: 0, lost: Double(bytes))
        } else {
            fateOf(phase: phase, delivered: Double(bytes), lost: 0)
        }
    }

    private func foldFate() {
        let minBytes: Double = 65536.0 // 64 << 10 (`bbr.go:316`)
        let d = fate[0]
        if d.delivered + d.lost >= minBytes {
            let ld = d.lost / (d.delivered + d.lost)
            if fateRuns == 0 {
                lossDown = ld
            } else {
                lossDown += (ld - lossDown) / 4.0
            }
            fateRuns += 1
            fate[0] = PhaseFate()
        }
        let u = fate[1]
        if u.delivered + u.lost >= minBytes {
            let lu = u.lost / (u.delivered + u.lost)
            if cruiseRuns == 0 {
                lossUp = lu
            } else {
                lossUp += (lu - lossUp) / 4.0
            }
            cruiseRuns += 1
            fate[1] = PhaseFate()
        }
        fate[2] = PhaseFate()
        congested = cruiseRuns > 0 && fateRuns > 0 && lossUp > lossDown + max(0.02, lossDown / 2.0)
    }

    // MARK: - Gain Cycle Tracking & Knee Policer Detection (`judgeCycle`)

    func cycleID(appLimited: Bool) -> UInt8 {
        guard mode == .probeBW else { return 0 }
        let slot = Int(cycles % 4)
        if appLimited {
            cyc[slot].full = false
            return 0
        }
        return cyc[slot].id
    }

    func cycleFateOf(id: UInt8, phase: UInt8, delivered: Double, lost: Double) {
        guard id != 0, phase <= 2 else { return }
        let p = Int(phase)
        for i in 0..<4 where cyc[i].id == id {
            cyc[i].fate[p].delivered += delivered
            cyc[i].fate[p].lost += lost
            return
        }
    }

    private func beginCycle(full: Bool) {
        cycles &+= 1
        let skipMask = UInt64(1 << min(fruitless, 3))
        skip = !full || (fruitless > 0 && (cycles % skipMask) != 0)
        let id = UInt8(1 + (cycles % 255))
        cyc[Int(cycles % 4)] = CycleFate(n: cycles, id: id, full: !skip)
    }

    private func judgeCycle(_ c: CycleFate) {
        guard c.full, c.n >= since, mode == .probeBW else { return }
        sumCruise = sumCruise * 0.75 + c.cruiseSeconds
        var l = [0.0, 0.0, 0.0]
        var sd = [0.0, 0.0, 0.0]
        for k in 0..<3 {
            sum[k].delivered = sum[k].delivered * 0.75 + c.fate[k].delivered
            sum[k].lost = sum[k].lost * 0.75 + c.fate[k].lost
        }
        for k in 0..<3 {
            let total = sum[k].delivered + sum[k].lost
            let n = total / Double(mss)
            if n < Self.kneePackets || sumCruise <= 0 {
                return
            }
            l[k] = sum[k].lost / total
            sd[k] = (l[k] * (1.0 - l[k]) / n).squareRoot()
        }
        let down = 0
        let cruise = 1
        let probe = 2
        let gain = Self.probeBWGains[0] // 1.25
        let over = (l[cruise] - l[down]) > max(0.02, 2.0 * hypot(sd[cruise], sd[down]))
        let extra = (gain * (1.0 - l[probe]) - (1.0 - l[cruise])) / (gain - 1.0)
        let doubt = 2.0 * hypot(gain * sd[probe], sd[cruise]) / (gain - 1.0)
        let halfClean = (1.0 - l[down]) / 2.0
        let room = (extra - doubt) > halfClean
        let none = (extra + doubt) < halfClean
        let deliveredRate = sum[cruise].delivered / sumCruise

        func again() {
            sum = [PhaseFate(), PhaseFate(), PhaseFate()]
            sumCruise = 0
            since = cycles &+ 1
        }

        if over && (none || raised) {
            knee = deliveredRate
            bw.reset(round: round, value: knee)
            if raised {
                kneeWait = min(2 * max(kneeWait, 1), 64)
            }
            raised = false
            kneeStep = 1.0 / 32.0
            kneeClean = 0
            fruitless = 0
            again()
        } else if over {
            // Lost at cruising rate, probe extra inconclusive: wait for next cycle.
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
            guard room else { return }
            kneeClean += 1
            guard kneeClean >= kneeWait else { return }
            knee *= (1.0 + kneeStep)
            kneeStep = min(2.0 * kneeStep, gain - 1.0)
            bw.reset(round: round, value: knee)
            raised = true
            kneeClean = 0
            again()
        } else if none {
            fruitless += 1
            kneeClean = 0
        } else if room {
            fruitless = 0
        }
    }

    private func checkOverrun() {
        guard mode == .startup, !hold, lossRounds >= Self.lossRoundsOver else { return }
        let hi = max(lastRoundRate, prevRoundRate)
        let lo = min(lastRoundRate, prevRoundRate)
        guard lo > 0, lo >= Self.alikeShare * hi else { return }
        if hi < bw.maxValue {
            bw.reset(round: round, value: hi)
        }
        filled = true
    }

    /// Uncapped random-loss compensation (`rc.3` `bbr.go:542-547`).
    func lossFactor() -> Double {
        if fateRuns < 1 || congested || lossDown >= 1.0 {
            return 1.0
        }
        return 1.0 / (1.0 - lossDown)
    }

    private func checkFullPipe(_ rs: RateSample) {
        guard !filled, !hold, !rs.appLimited else { return }
        if ceiling > 0 && bw.maxValue >= Self.crCeiling * ceiling {
            filled = true
            return
        }
        let cur = bw.maxValue
        if cur >= fullBw * 1.25 {
            fullBw = cur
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
        let dt = durationSeconds(now - cycleAt)
        let elapsed = dt > minRTT
        if pacingGain == 1.25 {
            if !elapsed || inflight < bdp(gain: 1.25) { return }
        } else if pacingGain == 0.75 {
            if !elapsed && inflight > bdp() { return }
        } else {
            if !elapsed { return }
        }
        if pacingGain == 1.0 {
            cyc[Int(cycles % 4)].cruiseSeconds += max(0.0, dt)
        }
        cycleIdx = (cycleIdx + 1) % Self.probeBWGains.count
        if cycleIdx == 0 {
            beginCycle(full: true)
        } else if cycleIdx == 2 && cycles >= 1 {
            judgeCycle(cyc[Int((cycles - 1) % 4)])
        }
        pacingGain = Self.probeBWGains[cycleIdx]
        if skip && cycleIdx < 2 {
            pacingGain = 1.0
        }
        cycleAt = now
    }

    // MARK: - Careful Resume (RFC 9959, `resume.go:160-188`)

    func jump(hint: ResumeHint, rttSeconds: Double, now: ContinuousClock.Instant = .now) {
        bw.update(round: round, value: Self.crRetreatShare * hint.bandwidth)
        if minRTT == 0 || rttSeconds < minRTT {
            minRTT = rttSeconds
            minAt = now
        }
        if hint.loss > 0 && fateRuns == 0 {
            lossDown = hint.loss
            fateRuns = 1
        }
        mode = .startup
        pacingGain = 1.0
        cwndGain = 2.0
        hold = true
    }

    func resumeStartup(ceiling: Double) {
        mode = .startup
        pacingGain = Self.highGain
        cwndGain = Self.highGain
        fullBw = 0
        fullBwRounds = 0
        inflatedRound = 0
        hold = false
        self.ceiling = ceiling
    }

    func retreat(rate: Double) {
        bw.reset(round: round, value: rate)
        enterStartup()
        fullBw = 0
        fullBwRounds = 0
        inflatedRound = 0
        filled = false
        hold = false
        ceiling = 0
    }

    // MARK: - Window & Pacing

    func bdp(gain: Double = 1.0) -> Int {
        let curBw = bw.maxValue
        if curBw <= 0 || minRTT <= 0 {
            return initCwnd
        }
        return Int(gain * curBw * minRTT)
    }

    func cwnd() -> Int {
        if mode == .probeRTT {
            return max(Self.minCwndPackets * mss, bdp(gain: 0.5))
        }
        var w = Int(Double(bdp(gain: cwndGain)) * lossFactor()) + 3 * mss
        if bw.maxValue <= 0 || (!pathSampled && w < initCwnd) {
            w = initCwnd
        }
        return max(Self.minCwndPackets * mss, w)
    }

    func pacingRate(srtt: Double) -> Double {
        let rtt = srtt > 0 ? srtt : 0.100
        var floor = Double(Self.minCwndPackets * mss) / rtt
        let initial = pacingGain * Double(initCwnd) / rtt
        let curBw = bw.maxValue
        if curBw > 0 {
            if !filled {
                floor = max(floor, initial)
            }
            return max(pacingGain * curBw * lossFactor(), floor)
        }
        return max(initial, floor)
    }
}

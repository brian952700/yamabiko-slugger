import Foundation

/// BBR congestion controller with HyStart++ queue exit and random-loss compensation,
/// matching `tsubasa/internal/stream/bbr.go` bit-for-bit.
final class StreamBBR {
    enum Mode {
        case startup
        case drain
        case probeBW
        case probeRTT
    }

    struct RateSample {
        var rate: Double = 0           // bytes/sec
        var priorDelivered: UInt64 = 0
        var appLimited: Bool = false
        var rtt: Double = 0            // seconds
    }

    private struct PhaseFate {
        var delivered: Double = 0
        var lost: Double = 0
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
            update(round: round, value: value)
        }
    }

    static let phaseUncounted: UInt8 = 3

    private static let highGain: Double = 2.885
    private static let maxRandomLoss: Double = 0.40
    private static let lossRoundPackets = 32
    private static let lossRoundsOver = 2
    private static let alikeShare: Double = 0.6
    private static let startupQueueRTT: Double = 1.25
    private static let cssGain: Double = 1.0 + (2.885 - 1.0) / 4.0
    private static let startupQueueRounds = 3
    private static let minRTTWindowSeconds: Double = 10.0
    private static let probeRTTSeconds: Double = 0.200
    private static let minCwndPackets = 4
    private static let initCwndPackets = 32
    private static let probeBWGains: [Double] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]

    private let mss: Int
    private let initCwnd: Int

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
    private var probeStartBw: Double = 0
    private var probeStreak: Int = 0
    private var probeRTTUntil: ContinuousClock.Instant?
    private var probeRTTFrom: UInt64 = 0

    private var roundMinRTT: Double = 0
    private var inflatedRound: Int = 0

    private var fate = [PhaseFate(), PhaseFate(), PhaseFate()]
    private(set) var lossDown: Double = 0
    private var lossUp: Double = 0
    private(set) var fateRuns: Int = 0
    private var cruiseRuns: Int = 0
    private(set) var congested: Bool = false

    // Startup policer-overrun detection (mirrors `tsubasa/internal/stream/bbr.go` rc.2.5)
    private var roundFate = PhaseFate()
    private var prevRoundLost: Double = 0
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
            prevRoundLost = f.lost
            roundFate = PhaseFate()
            roundAt = now
            checkOverrun()
        }
        if rs.rate > 0 && (!rs.appLimited || rs.rate > bw.maxValue) {
            bw.update(round: round, value: rs.rate)
            pathSampled = pathSampled || !rs.appLimited
        }
        let prevMinRTT = minRTT
        let minRTTExpired = minRTT > 0 && durationSeconds(now - minAt) > Self.minRTTWindowSeconds
        if rs.rtt > 0 && (minRTT == 0 || rs.rtt <= minRTT || minRTTExpired) {
            minRTT = rs.rtt
            minAt = now
        }

        let wasProbeRTT = (mode == .probeRTT)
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
                probeRTTUntil = now + .milliseconds(200)
                probeRTTFrom = round
            } else if let until = probeRTTUntil, round > probeRTTFrom && now > until {
                minAt = now
                if filled {
                    enterProbeBW(now: now)
                } else {
                    enterStartup()
                }
            }
        }

        if !wasProbeRTT && mode != .probeRTT && minRTTExpired && (rs.rtt == 0 || rs.rtt > prevMinRTT) {
            mode = .probeRTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntil = nil
        }
    }

    private func checkStartupQueue(_ rs: RateSample, roundDelivered: Double) {
        guard mode == .startup, !filled, minRTT > 0, roundMinRTT > 0 else { return }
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

    func fateOf(phase: UInt8, bytes: Int, lost: Bool) {
        if lost {
            roundFate.lost += Double(bytes)
        } else {
            roundFate.delivered += Double(bytes)
        }
        guard phase <= 2 else { return }
        let idx = Int(phase)
        if lost {
            fate[idx].lost += Double(bytes)
        } else {
            fate[idx].delivered += Double(bytes)
        }
        foldFate()
    }

    /// Reverts a packet previously counted as lost once a late ACK proves it was only reordered,
    /// preventing jitter from falsely inflating `lossUp` and tripping `congested = true`.
    func rollbackSpuriousLoss(phase: UInt8, bytes: Int) {
        let b = Double(bytes)
        if roundFate.lost >= b {
            roundFate.lost -= b
        } else {
            roundFate.lost = 0
        }
        roundFate.delivered += b
        guard phase <= 2 else { return }
        let idx = Int(phase)
        if fate[idx].lost >= b {
            fate[idx].lost -= b
            fate[idx].delivered += b
        } else if idx == 1 && cruiseRuns > 0 {
            // Spurious losses already folded into `lossUp`: subtract the rolled-back share
            // relative to the folding bucket size so jitter bursts clear false `congested`.
            let minBytes = Double(min(max(65536, bdp() / 2), 512 * 1024))
            lossUp = max(lossDown, lossUp - b / minBytes)
        }
        foldFate()
    }

    /// Ends Startup early when a token-bucket policer (no queue) causes sustained >50% loss
    /// with flat delivery across consecutive rounds, resetting the inflated burst bandwidth estimate.
    private func checkOverrun() {
        guard mode == .startup, lossRounds >= Self.lossRoundsOver else { return }
        let hi = max(lastRoundRate, prevRoundRate)
        let lo = min(lastRoundRate, prevRoundRate)
        guard lo > 0, lo >= Self.alikeShare * hi else { return }
        if hi < bw.maxValue {
            bw.reset(round: round, value: hi)
        }
        filled = true
    }

    private func foldFate() {
        let minBytes = Double(min(max(65536, bdp() / 2), 512 * 1024))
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

    func lossFactor() -> Double {
        if fateRuns < 1 || congested { return 1.0 }
        let p = min(lossDown, Self.maxRandomLoss)
        return 1.0 / (1.0 - p)
    }

    private func checkFullPipe(_ rs: RateSample) {
        guard !filled, !rs.appLimited else { return }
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
        cycleIdx = Int.random(in: 5..<Self.probeBWGains.count)
        pacingGain = Self.probeBWGains[cycleIdx]
        probeStartBw = 0
        probeStreak = 0
        cycleAt = now
    }

    private func advanceCycle(now: ContinuousClock.Instant, inflight: Int) {
        let elapsed = durationSeconds(now - cycleAt) > minRTT
        if pacingGain > 1.0 {
            if !elapsed || inflight < bdp(gain: pacingGain) { return }
            let queueOK = minRTT <= 0 || roundMinRTT <= 0
                || roundMinRTT <= minRTT * Self.startupQueueRTT + 0.002
            let lossFree = roundFate.lost == 0 && prevRoundLost == 0
            // Bounded ProbeBW continuation: keep pacingGain at 1.25x and cwndGain at 2.0x
            // (never 1.5x/2.5x overshoot) for at most 3 streak rounds when queue and loss stay clean.
            if !congested && queueOK && lossFree && probeStartBw > 0 && bw.maxValue >= probeStartBw * 1.15 && probeStreak < 3 {
                probeStreak += 1
                probeStartBw = bw.maxValue
                pacingGain = 1.25
                cwndGain = 2.0
                cycleAt = now
                return
            }
            probeStreak = 0
            probeStartBw = 0
            cwndGain = 2.0
        } else if pacingGain < 1.0 {
            if !elapsed && inflight > bdp() { return }
        } else {
            if !elapsed { return }
        }
        cycleIdx = (cycleIdx + 1) % Self.probeBWGains.count
        pacingGain = Self.probeBWGains[cycleIdx]
        cwndGain = 2.0
        if cycleIdx == 0 {
            probeStartBw = bw.maxValue
            probeStreak = 0
        }
        cycleAt = now
    }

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

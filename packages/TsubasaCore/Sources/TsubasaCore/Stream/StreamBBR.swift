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
    }

    static let phaseUncounted: UInt8 = 3

    private static let highGain: Double = 2.885
    private static let maxRandomLoss: Double = 0.30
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
    private var pacingGain: Double = highGain
    private var cwndGain: Double = highGain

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
    private var probeRTTRound: Bool = false

    private var roundMinRTT: Double = 0
    private var inflatedRound: Int = 0

    private var fate = [PhaseFate(), PhaseFate(), PhaseFate()]
    private(set) var lossDown: Double = 0
    private var lossUp: Double = 0
    private(set) var fateRuns: Int = 0
    private var cruiseRuns: Int = 0
    private var congested: Bool = false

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
            checkStartupQueue()
            roundMinRTT = 0
        }
        if rs.rate > 0 && (!rs.appLimited || rs.rate > bw.maxValue) {
            bw.update(round: round, value: rs.rate)
            pathSampled = pathSampled || !rs.appLimited
        }
        if rs.rtt > 0 && (minRTT == 0 || rs.rtt <= minRTT || durationSeconds(now - minAt) > Self.minRTTWindowSeconds) {
            minRTT = rs.rtt
            minAt = now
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
            if probeRTTUntil == nil && inflight <= Self.minCwndPackets * mss {
                probeRTTUntil = now + .milliseconds(200)
                probeRTTRound = false
                nextRoundAt = delivered
            } else if let until = probeRTTUntil {
                if rs.priorDelivered >= nextRoundAt {
                    probeRTTRound = true
                }
                if probeRTTRound && now > until {
                    minAt = now
                    if filled {
                        enterProbeBW(now: now)
                    } else {
                        enterStartup()
                    }
                }
            }
        }

        if mode != .probeRTT && minRTT > 0 && durationSeconds(now - minAt) > Self.minRTTWindowSeconds {
            mode = .probeRTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntil = nil
        }
    }

    private func checkStartupQueue() {
        guard mode == .startup, !filled, minRTT > 0, roundMinRTT > 0 else { return }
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
        guard phase <= 2 else { return }
        let idx = Int(phase)
        if lost {
            fate[idx].lost += Double(bytes)
        } else {
            fate[idx].delivered += Double(bytes)
        }
        foldFate()
    }

    private func foldFate() {
        let minBytes = 65536.0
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
        cycleIdx = Int.random(in: 2..<Self.probeBWGains.count)
        pacingGain = Self.probeBWGains[cycleIdx]
        cycleAt = now
    }

    private func advanceCycle(now: ContinuousClock.Instant, inflight: Int) {
        let elapsed = durationSeconds(now - cycleAt) > minRTT
        if pacingGain == 1.25 {
            if !elapsed || inflight < bdp(gain: 1.25) { return }
        } else if pacingGain == 0.75 {
            if !elapsed && inflight > bdp() { return }
        } else {
            if !elapsed { return }
        }
        cycleIdx = (cycleIdx + 1) % Self.probeBWGains.count
        pacingGain = Self.probeBWGains[cycleIdx]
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

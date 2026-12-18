import Foundation
import os

public struct PathStat: Codable, Equatable, Sendable, Identifiable {
    public let id: UInt8
    public let active: Bool
    public let dead: Bool
    public let loss: Double?
    public let rttMs: Int
    public let sent: UInt64
    public let received: UInt64

    public init(id: UInt8, active: Bool, dead: Bool, loss: Double?, rttMs: Int, sent: UInt64, received: UInt64) {
        self.id = id
        self.active = active
        self.dead = dead
        self.loss = loss
        self.rttMs = rttMs
        self.sent = sent
        self.received = received
    }
}

/// Multi-path selection & liveness tracking, matching `tsubasa/link/paths.go`.
final class PathSet: @unchecked Sendable {
    static let lossMarginAbs = 0.02
    static let lossMarginRel = 0.25
    static let rttJoinSeconds = 0.015
    static let rttStaySeconds = 0.025
    #if os(iOS)
    // Cellular 5G/CGNAT-safe multi-path pacing:
    // Avoids the desktop 40 pps × 3 paths (120 pps) startup fake-QUIC probe flood
    // that triggers stateful carrier UDP uplink blackholing within ~1.5 seconds.
    static let deadPackets: UInt64 = 12
    static let deadAfterSeconds = 4.0
    static let probeBusySeconds = 0.250
    static let probeIdleSeconds = 30.0
    static let probeDeadSeconds = 1.5
    static let probeNewSeconds = 0.200
    static let probeStaggerMs = 180
    static let joinSamples = 24.0
    #else
    static let deadPackets: UInt64 = 30
    static let deadAfterSeconds = 2.0
    static let probeBusySeconds = 0.100
    static let probeIdleSeconds = 30.0
    static let probeDeadSeconds = 1.0
    static let probeNewSeconds = 0.050
    static let probeStaggerMs = 50
    static let joinSamples = 60.0
    #endif
    static let joinDoubt = 1.5
    static let busyForSeconds = 2.0
    static let evalEverySeconds = 0.250
    static let steadyCooldownSeconds = 10.0
    static let minDataPacketsForEviction: UInt64 = 16
    static let initialProbeWindowSeconds = 2.5
    static let initialProbeRetrySeconds = 0.45
    static let initialProbeMaxAttempts = 3

    struct PathSend {
        var open = false
        var probeNotBefore: ContinuousClock.Instant?
        var lastProbe: ContinuousClock.Instant?
        var initialProbesSent: Int = 0
        var everAcked: Bool = false
        var ackedSent: UInt64 = 0
        var sent: UInt64 = 0
        var dataSent: UInt64 = 0
        var lastSend: ContinuousClock.Instant?
        var unackedSince: ContinuousClock.Instant?
    }

    struct State {
        var send: [PathSend]
        var active: [UInt8] = [0]
        var steady: UInt8 = 0
        var lastSteadySwitch: ContinuousClock.Instant?
        var openedAt: ContinuousClock.Instant?
        var turn: UInt32 = 0
        var multi: Bool = false
        var heard: [Bool]
        var lastEval: ContinuousClock.Instant?
        var lastData: ContinuousClock.Instant?
    }

    private let lock: OSAllocatedUnfairLock<State>

    init() {
        var send = [PathSend](repeating: PathSend(), count: TsubasaCrypto.maxPaths)
        send[0].open = true
        let heard = [Bool](repeating: false, count: TsubasaCrypto.maxPaths)
        self.lock = OSAllocatedUnfairLock(initialState: State(send: send, heard: heard))
    }

    func openPaths(_ count: Int, now: ContinuousClock.Instant = .now) {
        let n = min(count, TsubasaCrypto.maxPaths)
        lock.withLock { st in
            if n > 1 {
                st.openedAt = now
                for i in 1..<n {
                    st.send[i].open = true
                    // Stagger initial standby path probes so multi-path sockets don't slam
                    // mobile CGNAT / carrier UDP filters in the exact same millisecond.
                    st.send[i].probeNotBefore = now + .milliseconds(i * Self.probeStaggerMs)
                }
                st.multi = true
            }
        }
    }

    func allPathsDead(now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock { st in
            var anyOpen = false
            for s in st.send where s.open {
                anyOpen = true
                if !deadLocked(s, now: now) {
                    return false
                }
            }
            return anyOpen
        }
    }

    var isMultipath: Bool {
        lock.withLock { $0.multi }
    }

    func pick() -> UInt8 {
        lock.withLock { st in
            if st.active.count == 1 {
                return st.active[0]
            }
            st.turn &+= 1
            return st.active[Int(st.turn) % st.active.count]
        }
    }

    /// Single lowest-loss / lowest-RTT active path dedicated to `StreamConn`,
    /// avoiding cross-path delay jitter that disrupts BBR & reordering detection.
    func pickSteady() -> UInt8 {
        lock.withLock { $0.steady }
    }

    /// Resolves a pinned path for a stream shard: uses `preferred` when it is valid,
    /// open, and not dead; otherwise falls back to `steady`.
    func resolveStreamPath(_ preferred: UInt8, now: ContinuousClock.Instant = .now) -> UInt8 {
        lock.withLock { st in
            let idx = Int(preferred)
            if idx >= 0 && idx < st.send.count && st.send[idx].open && !deadLocked(st.send[idx], now: now) {
                return preferred
            }
            return st.steady
        }
    }

    func activeIDs() -> [UInt8] {
        lock.withLock { $0.active }
    }

    func noteDataActivity(now: ContinuousClock.Instant = .now) {
        lock.withLock { st in
            st.lastData = now
        }
    }

    func isBusy(now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock { st in
            guard let ld = st.lastData else { return false }
            return durationSeconds(now - ld) < Self.busyForSeconds
        }
    }

    func noteSend(path: UInt8, isData: Bool = false, now: ContinuousClock.Instant = .now) {
        let idx = Int(path)
        lock.withLock { st in
            st.send[idx].sent &+= 1
            if isData {
                st.send[idx].dataSent &+= 1
            }
            st.send[idx].lastSend = now
            if st.send[idx].unackedSince == nil {
                st.send[idx].unackedSince = now
            }
        }
    }

    func pathHeard(_ path: UInt8) -> Bool {
        guard path > 0, Int(path) < TsubasaCrypto.maxPaths else { return false }
        return lock.withLock { st in
            if st.heard[Int(path)] { return false }
            st.heard[Int(path)] = true
            st.send[Int(path)].open = true
            st.send[Int(path)].everAcked = true
            st.multi = true
            return true
        }
    }

    func wasDead(path: UInt8, now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock { st in
            deadLocked(st.send[Int(path)], now: now)
        }
    }

    func pathAcked(path: UInt8, estimators: [PathEstimator], now: ContinuousClock.Instant = .now) {
        lock.withLock { st in
            let idx = Int(path)
            st.send[idx].everAcked = true
            st.send[idx].ackedSent = st.send[idx].sent
            st.send[idx].unackedSince = nil
            evaluateLocked(&st, estimators: estimators, now: now)
        }
    }

    func dueProbes(estimators: [PathEstimator], now: ContinuousClock.Instant = .now) -> [UInt8] {
        lock.withLock { st in
            guard st.multi else { return [] }
            evaluateLocked(&st, estimators: estimators, now: now)
            let busy: Bool
            if let ld = st.lastData {
                busy = durationSeconds(now - ld) < Self.busyForSeconds
            } else {
                busy = false
            }

            let inBootstrapWindow: Bool
            if let oa = st.openedAt {
                inBootstrapWindow = durationSeconds(now - oa) <= Self.initialProbeWindowSeconds
            } else {
                inBootstrapWindow = false
            }

            var due: [UInt8] = []
            for i in 0..<st.send.count {
                guard st.send[i].open else { continue }
                if let readyAt = st.send[i].probeNotBefore, now < readyAt {
                    continue
                }
                let id = UInt8(i)
                let on = st.active.contains(id)
                let isInitialProbe = st.send[i].lastProbe == nil
                // Allow up to 3 initial registration probes within 2.5s of openPaths() for unacked
                // standby paths (prevents 1-shot probe loss on 20-35% lossy cellular links), then
                // return strictly to 0 Hz when idle so cellular radios drop to RRC_IDLE.
                let needBootstrapRetry = i > 0
                    && inBootstrapWindow
                    && !st.send[i].everAcked
                    && st.send[i].initialProbesSent < Self.initialProbeMaxAttempts
                if !busy && !isInitialProbe && !needBootstrapRetry {
                    continue
                }
                let every: Double
                if !busy && needBootstrapRetry && !isInitialProbe {
                    every = Self.initialProbeRetrySeconds
                } else if deadLocked(st.send[i], now: now) {
                    every = Self.probeDeadSeconds
                } else if busy && !on && estimators[i].lossSamples() < Self.joinSamples {
                    every = Self.probeNewSeconds
                } else if busy {
                    every = Self.probeBusySeconds
                } else {
                    every = Self.probeIdleSeconds
                }

                var last = st.send[i].lastProbe
                if on, let ls = st.send[i].lastSend {
                    if last == nil || ls > last! {
                        last = ls
                    }
                }
                if last == nil || durationSeconds(now - last!) >= every {
                    st.send[i].lastProbe = now
                    if i > 0 && !st.send[i].everAcked {
                        st.send[i].initialProbesSent += 1
                    }
                    due.append(id)
                }
            }
            return due
        }
    }

    func snapshot(estimators: [PathEstimator], recvCounts: [UInt64], now: ContinuousClock.Instant = .now) -> [PathStat] {
        lock.withLock { st in
            var out: [PathStat] = []
            for i in 0..<st.send.count where st.send[i].open {
                let id = UInt8(i)
                let (loss, known) = estimators[i].loss()
                let minRttMs = Int((estimators[i].minRTTSeconds() * 1000.0).rounded())
                out.append(PathStat(
                    id: id,
                    active: st.active.contains(id),
                    dead: deadLocked(st.send[i], now: now),
                    loss: known ? loss : nil,
                    rttMs: minRttMs,
                    sent: st.send[i].sent,
                    received: recvCounts[i]
                ))
            }
            return out
        }
    }

    // MARK: - Selection Algorithm (mirrors paths.go `choose`)

    private struct Candidate {
        let id: UInt8
        let loss: Double
        let n: Double
        let known: Bool
        let rtt: Double
        let dead: Bool

        var atBest: Double {
            guard n > 0 else { return loss }
            return loss - PathSet.joinDoubt * sqrt(loss * (1.0 - loss) / n)
        }
    }

    private func deadLocked(_ s: PathSend, now: ContinuousClock.Instant) -> Bool {
        guard let since = s.unackedSince else { return false }
        return (s.sent &- s.ackedSent) >= Self.deadPackets
            && durationSeconds(now - since) > Self.deadAfterSeconds
    }

    private func evaluateLocked(_ st: inout State, estimators: [PathEstimator], now: ContinuousClock.Instant) {
        guard st.multi else { return }
        guard let ld = st.lastData, durationSeconds(now - ld) < Self.busyForSeconds else { return }
        if let le = st.lastEval, durationSeconds(now - le) < Self.evalEverySeconds { return }
        st.lastEval = now

        var cands: [Candidate] = []
        for i in 0..<st.send.count where st.send[i].open {
            let (loss, lossKnown) = estimators[i].loss()
            let samples = estimators[i].lossSamples()
            cands.append(Candidate(
                id: UInt8(i),
                loss: loss,
                n: samples,
                known: lossKnown && samples >= Self.joinSamples,
                rtt: estimators[i].minRTTSeconds(),
                dead: deadLocked(st.send[i], now: now)
            ))
        }
        st.active = choose(cands: cands, current: st.active)
        steadyLocked(&st, cands: cands, now: now)
    }

    private func steadyLocked(_ st: inout State, cands: [Candidate], now: ContinuousClock.Instant) {
        let curIdx = Int(st.steady)
        let curOpen = curIdx < st.send.count && st.send[curIdx].open
        let curDead = !curOpen || deadLocked(st.send[curIdx], now: now)

        if !curDead && st.active.contains(st.steady) {
            return
        }

        // Hysteresis cooldown: never thrash a living steady path faster than once per 10s.
        if !curDead, let lastSwitch = st.lastSteadySwitch,
           durationSeconds(now - lastSwitch) < Self.steadyCooldownSeconds {
            return
        }

        let curCarriesData = curOpen && st.send[curIdx].dataSent >= Self.minDataPacketsForEviction

        var best: UInt8?
        var bestCand: Candidate?
        for c in cands {
            if !st.active.contains(c.id) || !c.known || c.dead { continue }
            // Never let a keepalive-only idle standby path (0% loss on 46B probes) evict
            // a living steady path that is actively carrying bulk data packets.
            if !curDead && curCarriesData && st.send[Int(c.id)].dataSent < Self.minDataPacketsForEviction {
                continue
            }
            if best == nil || c.loss < bestCand!.loss || (c.loss == bestCand!.loss && c.rtt < bestCand!.rtt) {
                best = c.id
                bestCand = c
            }
        }

        if let next = best {
            if next != st.steady {
                st.steady = next
                st.lastSteadySwitch = now
            }
        } else if curDead {
            // Current steady path is dead: immediately fail over to any alive active path.
            let fallback = st.active.first { !deadLocked(st.send[Int($0)], now: now) } ?? st.active[0]
            if fallback != st.steady {
                st.steady = fallback
                st.lastSteadySwitch = now
            }
        }
    }

    private func choose(cands: [Candidate], current: [UInt8]) -> [UInt8] {
        var measured = cands.filter { $0.known && !$0.dead }
        if measured.isEmpty {
            let keep = cands.filter { !$0.dead && current.contains($0.id) }.map { $0.id }
            if !keep.isEmpty { return keep }
            if let firstAlive = cands.first(where: { !$0.dead }) {
                return [firstAlive.id]
            }
            return current
        }
        measured.sort { a, b in
            if a.loss != b.loss { return a.loss < b.loss }
            if a.rtt != b.rtt { return a.rtt < b.rtt }
            return a.id < b.id
        }
        let best = measured[0]
        let margin = max(Self.lossMarginAbs, Self.lossMarginRel * best.loss)
        var out: [UInt8] = [best.id]
        for c in measured.dropFirst() {
            let isCur = current.contains(c.id)
            let lossLimit = isCur ? 2.0 * margin : margin
            let rttLimit = isCur ? Self.rttStaySeconds : Self.rttJoinSeconds
            if c.atBest <= best.loss + lossLimit && c.rtt <= best.rtt + rttLimit {
                out.append(c.id)
            }
        }
        out.sort()
        return out
    }
}

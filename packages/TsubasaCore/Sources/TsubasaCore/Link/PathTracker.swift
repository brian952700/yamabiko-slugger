// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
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

    public let asked: Int
    public let questions: UInt64
    public let known: Bool
    public let judged: Bool
    public let minRTTSeconds: Double
    public let srttSeconds: Double
    public let rttVarSeconds: Double
    public let queueSeconds: Double
    public let rateBytesPerSec: Double
    public let pressed: Bool
    public let came: UInt64
    public let went: UInt64

    public var recv: UInt64 { received }

    enum CodingKeys: String, CodingKey {
        case id, active, dead, loss, rttMs, sent, received
        case asked, questions, known, judged
        case minRTTSeconds, srttSeconds, rttVarSeconds, queueSeconds, rateBytesPerSec, pressed
        case came, went
    }

    public init(
        id: UInt8,
        active: Bool,
        dead: Bool,
        loss: Double?,
        rttMs: Int,
        sent: UInt64,
        received: UInt64,
        asked: Int = 0,
        questions: UInt64 = 0,
        known: Bool? = nil,
        judged: Bool = false,
        minRTTSeconds: Double = 0,
        srttSeconds: Double = 0,
        rttVarSeconds: Double = 0,
        queueSeconds: Double = 0,
        rateBytesPerSec: Double = 0,
        pressed: Bool = false,
        came: UInt64 = 0,
        went: UInt64 = 0
    ) {
        self.id = id
        self.active = active
        self.dead = dead
        self.loss = loss
        self.rttMs = rttMs
        self.sent = sent
        self.received = received
        self.asked = asked
        self.questions = questions
        self.known = known ?? (loss != nil)
        self.judged = judged
        self.minRTTSeconds = minRTTSeconds
        self.srttSeconds = srttSeconds
        self.rttVarSeconds = rttVarSeconds
        self.queueSeconds = queueSeconds
        self.rateBytesPerSec = rateBytesPerSec
        self.pressed = pressed
        self.came = came
        self.went = went
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UInt8.self, forKey: .id)
        active = try c.decode(Bool.self, forKey: .active)
        dead = try c.decode(Bool.self, forKey: .dead)
        loss = try c.decodeIfPresent(Double.self, forKey: .loss)
        rttMs = try c.decode(Int.self, forKey: .rttMs)
        sent = try c.decode(UInt64.self, forKey: .sent)
        received = try c.decode(UInt64.self, forKey: .received)
        asked = try c.decodeIfPresent(Int.self, forKey: .asked) ?? 0
        questions = try c.decodeIfPresent(UInt64.self, forKey: .questions) ?? 0
        known = try c.decodeIfPresent(Bool.self, forKey: .known) ?? (loss != nil)
        judged = try c.decodeIfPresent(Bool.self, forKey: .judged) ?? false
        minRTTSeconds = try c.decodeIfPresent(Double.self, forKey: .minRTTSeconds) ?? 0
        srttSeconds = try c.decodeIfPresent(Double.self, forKey: .srttSeconds) ?? 0
        rttVarSeconds = try c.decodeIfPresent(Double.self, forKey: .rttVarSeconds) ?? 0
        queueSeconds = try c.decodeIfPresent(Double.self, forKey: .queueSeconds) ?? 0
        rateBytesPerSec = try c.decodeIfPresent(Double.self, forKey: .rateBytesPerSec) ?? 0
        pressed = try c.decodeIfPresent(Bool.self, forKey: .pressed) ?? false
        came = try c.decodeIfPresent(UInt64.self, forKey: .came) ?? 0
        went = try c.decodeIfPresent(UInt64.self, forKey: .went) ?? 0
    }
}

/// Multi-path active selection & statistical `10^-6` active-probe failover,
/// matching `third_party/tsubasa/link/paths.go` (v310.29).
///
/// **0 Hz Mobile Redline**:
/// Unlike desktop Go (`probeIdle = 5s` across all paths forever), when `!busy`
/// standby paths do NOT emit periodic idle probes; only active questions (`asked > 0`),
/// overdue `dueFrom` reports, or brief initial bootstrap probes (`< 2.5s` before first ack)
/// fire. Once idle and settled, background TX is strictly 0 Hz.
public final class PathSet: @unchecked Sendable {
    public static let reportEverySeconds: Double = 0.250
    public static let deadChance: Double = 1e-6
    public static let lossInMost: Double = 0.75
    /// `FieldCarry` flags matching `third_party/tsubasa/link/paths.go` / `relay/explore.go`:
    /// low 6 bits = count, `0x40` = `carryFew` (fixed extra paths), `0x80` = `carryAlone`.
    public static let carryAlone: Int = 0x80
    public static let carryFew: Int = 0x40
    public static let carryCountMask: Int = 0x3F

    private static let lossMarginAbs = 0.02
    private static let lossMarginRel = 0.25
    private static let rttJoinNs: Int64 = 15_000_000
    private static let rttStayNs: Int64 = 25_000_000
    private static let probeBusyNs: Int64 = 100_000_000
    private static let probeDeadNs: Int64 = 1_000_000_000
    private static let probeNewNs: Int64 = 10_000_000
    private static let probeSlackNs: Int64 = 3_000_000
    private static let joinDoubt = 1.5
    private static let joinSamples = 60.0
    private static let judgeSamples = 800.0
    public static let busyForSeconds: Double = 2.0
    private static let busyForNs: Int64 = 2_000_000_000
    private static let evalEveryNs: Int64 = 250_000_000

    private struct PathSend {
        var open: Bool = false
        var judged: Bool = false
        var lastProbe: ContinuousClock.Instant?
        var asked: Int = 0
        var asks: UInt64 = 0
        var askedAt: ContinuousClock.Instant?
        var need: Int = 1
        var waitNs: Int64 = 20_000_000
        var dead: Bool = false
        var answers: UInt64 = 0
        var late: UInt64 = 0
        var onTrust: Bool = false
        var promised: Double = 0

        var sent: UInt64 = 0
        var lastSend: ContinuousClock.Instant?
        var unackedSince: ContinuousClock.Instant?
        var reportedAt: ContinuousClock.Instant?
        var dueFrom: ContinuousClock.Instant?
        var everAcked: Bool = false
    }

    struct Way {
        var lost: Double = 0
        var n: Double = 0
        var othersLost: Double = 0
        var othersN: Double = 0

        mutating func add(mine: Bool, open: Bool, lost: Double, n: Double) {
            if mine {
                self.lost = lost
                self.n = n
            } else if open {
                self.othersLost += lost
                self.othersN += n
            }
        }

        func loss() -> Double {
            let others = (othersLost + 1.0) / (othersN + 2.0)
            return max((lost + 2.0 * others) / (n + 2.0), 1.0 / (n + othersN + 2.0))
        }
    }

    private struct Candidate {
        let id: UInt8
        let loss: Double
        let n: Double
        let known: Bool
        let rttNs: Int64
        let dead: Bool
        let judged: Bool
        let onTrust: Bool
        let paired: Bool
        var since: [(loss: Double, n: Double)]

        func atBest() -> Double {
            guard n > 0 else { return loss }
            return loss - PathSet.joinDoubt * sqrt(loss * (1.0 - loss) / n)
        }

        func loaded(cost: Double) -> Candidate {
            var copy = self
            let newLoss = 1.0 - (1.0 - loss) * (1.0 - cost)
            var newSince = since
            for j in 0..<newSince.count {
                newSince[j].loss = 1.0 - (1.0 - newSince[j].loss) * (1.0 - cost)
            }
            copy = Candidate(
                id: id, loss: newLoss, n: n, known: known, rttNs: rttNs,
                dead: dead, judged: judged, onTrust: onTrust, paired: paired, since: newSince
            )
            return copy
        }
    }

    private struct State {
        var send = [PathSend](repeating: PathSend(), count: TsubasaCrypto.maxPaths)
        var active: [UInt8] = [0]
        var timedMask: UInt32 = 0
        var steady: UInt8 = 0
        var turn: UInt32 = 0
        var multi: Bool = false
        var carry: Int = 0
        var judgeOn: Int = 0
        var heard = [Bool](repeating: false, count: TsubasaCrypto.maxPaths)
        var everyNs: Int64 = 0
        var lastEval: ContinuousClock.Instant?
        var lastData: ContinuousClock.Instant?
        let createdAt: ContinuousClock.Instant = .now

        var load: Double = 0
        var loadRate: Double = 0
        var rate: Double = 0
        var rateSent: UInt64 = 0
        var rateAt: ContinuousClock.Instant?

        var lossless: Bool = false
        var waitMostNs: Int64 = 5_000_000_000

        init() {
            send[0].open = true
        }
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())

    public init() {}

    public var isMultipath: Bool {
        lock.withLock { $0.multi }
    }

    public var isWatched: Bool {
        lock.withLock { $0.multi || $0.carry > 0 }
    }

    public var isLossless: Bool {
        lock.withLock { $0.lossless }
    }

    public func setEveryNanos(_ ns: Int64) {
        lock.withLock { $0.everyNs = ns }
    }

    public func setLossless(waitMostNanos: Int64) {
        lock.withLock { st in
            st.lossless = true
            st.waitMostNs = max(20_000_000, waitMostNanos)
        }
    }

    public func lateness() -> (late: UInt64, answers: UInt64) {
        lock.withLock { ($0.send[0].late, $0.send[0].answers) }
    }

    public func seedLateness(late: UInt64, answers: UInt64) {
        lock.withLock { st in
            st.send[0].late = late
            st.send[0].answers = answers
        }
    }

    public func recordLosslessSample(path: UInt8, late: Bool) {
        let idx = Int(path)
        guard idx < TsubasaCrypto.maxPaths else { return }
        lock.withLock { st in
            st.send[idx].answers &+= 1
            if late {
                st.send[idx].late &+= 1
            }
        }
    }

    public func setCarry(_ n: Int) {
        lock.withLock { $0.carry = max(0, n & Self.carryCountMask) }
    }

    public func setJudgeOn(_ n: Int) {
        lock.withLock { $0.judgeOn = max(0, n) }
    }

    public func openPaths(_ n: Int) {
        let capped = min(max(1, n), TsubasaCrypto.maxPaths)
        lock.withLock { st in
            if capped > 1 {
                for i in 1..<capped {
                    st.send[i].open = true
                }
                Self.severalLocked(&st)
            }
        }
    }

    /// Opens a single path when inbound traffic arrives on it. Returns `true` if newly opened.
    @discardableResult
    public func pathHeard(_ path: UInt8) -> Bool {
        let idx = Int(path)
        guard path > 0 && idx < TsubasaCrypto.maxPaths else { return false }
        return lock.withLock { st in
            if st.heard[idx] { return false }
            st.send[idx].open = true
            Self.severalLocked(&st)
            st.heard[idx] = true
            return true
        }
    }

    public func openPath(estimators: [PathEstimator]) -> UInt8? {
        lock.withLock { st in
            for i in 1..<st.send.count where !st.send[i].open {
                Self.resetPathLocked(&st, path: UInt8(i), estimators: estimators, now: .now)
                st.send[i].open = true
                Self.severalLocked(&st)
                return UInt8(i)
            }
            return nil
        }
    }

    public func pathMoved(_ path: UInt8, estimators: [PathEstimator], now: ContinuousClock.Instant = .now) {
        guard Int(path) < TsubasaCrypto.maxPaths else { return }
        lock.withLock { st in
            Self.resetPathLocked(&st, path: path, estimators: estimators, now: now)
        }
    }

    private static func resetPathLocked(
        _ st: inout State,
        path: UInt8,
        estimators: [PathEstimator],
        now: ContinuousClock.Instant
    ) {
        let idx = Int(path)
        st.send[idx].judged = false
        st.send[idx].asked = 0
        st.send[idx].dead = false
        st.send[idx].lastProbe = nil
        st.send[idx].onTrust = false
        st.send[idx].unackedSince = nil
        st.send[idx].reportedAt = now
        st.send[idx].dueFrom = nil
        st.timedMask &= ~(UInt32(1) << UInt32(idx))
        estimators[idx].reset()
        for j in 0..<estimators.count where j != idx {
            estimators[j].mark(idx)
        }
        if st.active.contains(path) && st.active.count > 1 {
            let next = st.active.filter { $0 != path }
            st.active = next
            if st.steady == path, let first = next.first {
                st.steady = first
            }
        }
    }

    private static func severalLocked(_ st: inout State) {
        guard !st.multi else { return }
        for i in 0..<st.send.count {
            st.send[i].unackedSince = nil
        }
        st.multi = true
    }

    public func pick() -> UInt8 {
        lock.withLock { st in
            if st.active.count == 1 {
                return st.active[0]
            }
            st.turn &+= 1
            return st.active[Int(st.turn) % st.active.count]
        }
    }

    public func pickSteady() -> UInt8 {
        lock.withLock { $0.steady }
    }

    /// Returns the paths a `Cap312` stream connection may stripe packets across right now
    /// (`Link.StreamPaths` in `third_party/tsubasa/link/paths.go`).
    public func streamPaths(cap312: Bool) -> (paths: [UInt8], most: Int) {
        lock.withLock { st in
            let steady = st.steady
            let timed = st.timedMask
            var paths: [UInt8] = []
            if cap312 && (timed & (timed &- 1)) != 0 {
                var steadyUntimed = false
                for i in 0..<st.send.count {
                    let s = st.send[i]
                    let on = (timed & (UInt32(1) << UInt32(i))) != 0
                    if UInt8(i) == steady && !on && !s.dead {
                        steadyUntimed = true
                        break
                    }
                    if on && s.open && !s.dead {
                        paths.append(UInt8(i))
                    }
                }
                if steadyUntimed {
                    paths.removeAll()
                }
            }
            if paths.isEmpty {
                paths.append(steady)
            }
            let most = st.carry > 0 ? st.carry : paths.count
            return (paths, most)
        }
    }

    public func activeIDs() -> [UInt8] {
        lock.withLock { $0.active }
    }

    public func openIDs() -> [UInt8] {
        lock.withLock { st in
            var out: [UInt8] = []
            for i in 0..<st.send.count where st.send[i].open {
                out.append(UInt8(i))
            }
            return out
        }
    }

    public func noteDataActivity(now: ContinuousClock.Instant = .now) {
        lock.withLock { st in
            if st.multi || st.carry > 0 {
                st.lastData = now
            }
        }
    }

    public func isBusy(now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock { st in
            guard let last = st.lastData else { return false }
            return durationNanos(now - last) < Self.busyForNs
        }
    }

    public func sentAt() -> ContinuousClock.Instant? {
        lock.withLock { st in
            var latest: ContinuousClock.Instant?
            for s in st.send {
                if let t = s.lastSend {
                    if latest == nil || t > latest! {
                        latest = t
                    }
                }
            }
            return latest
        }
    }

    public func noteSend(path: UInt8, now: ContinuousClock.Instant = .now) {
        let idx = Int(path)
        guard idx < TsubasaCrypto.maxPaths else { return }
        lock.withLock { st in
            st.send[idx].sent &+= 1
            if st.send[idx].dueFrom == nil {
                let repOk: Bool
                if let repAt = st.send[idx].reportedAt {
                    repOk = durationNanos(now - repAt) >= st.everyNs
                } else {
                    repOk = true
                }
                if repOk {
                    st.send[idx].dueFrom = now
                }
            }
            let prevSend = st.send[idx].lastSend
            st.send[idx].lastSend = now
            if st.send[idx].unackedSince == nil {
                st.send[idx].unackedSince = now
            } else if let prevSend, durationNanos(now - prevSend) > Self.busyForNs {
                st.send[idx].unackedSince = now
            }
        }
    }

    // MARK: - Statistical 10^-6 Active-Probe Failover

    public static func answerTimeNanos(_ v: CCView) -> Int64 {
        max(v.srttNs &+ 4 &* v.rttVarNs, 20_000_000)
    }

    public static func lateToDeath(late: UInt64, answers: UInt64) -> Int {
        let miss = (Double(late) + 1.0) / (Double(answers) + 2.0)
        return max(Int(ceil(log(deadChance) / log(min(miss, lossInMost)))), 1)
    }

    static func questionsToDeath(out: Way, back: Way) -> Int {
        let miss = 1.0 - (1.0 - out.loss()) * (1.0 - back.loss())
        return max(Int(ceil(log(deadChance) / log(min(miss, lossInMost)))), 1)
    }

    public func questionTerms(
        path idx: Int,
        timed: Bool,
        retell1Ns: Int64,
        estimators: [PathEstimator],
        inboundLosses: [(loss: Double, n: Double)]
    ) -> (need: Int, waitNs: Int64) {
        let (openMask, lossless, late, answers) = lock.withLock { st -> ([Bool], Bool, UInt64, UInt64) in
            (
                st.send.map(\.open),
                st.lossless,
                st.send[idx].late,
                st.send[idx].answers
            )
        }
        var out = Way()
        for j in 0..<estimators.count {
            let (l, _) = estimators[j].loss()
            let n = estimators[j].lossSamples()
            out.add(mine: j == idx, open: openMask[j], lost: l * n, n: n)
        }
        var back = Way()
        for j in 0..<min(inboundLosses.count, openMask.count) {
            let (l, n) = inboundLosses[j]
            back.add(mine: j == idx, open: openMask[j], lost: l * n, n: n)
        }
        let need: Int
        if lossless {
            need = Self.lateToDeath(late: late, answers: answers)
        } else if !timed {
            need = Self.questionsToDeath(out: back, back: back)
        } else {
            need = Self.questionsToDeath(out: out, back: back)
        }
        let v = estimators[idx].view()
        if v.srttNs > 0 {
            return (need, Self.answerTimeNanos(v))
        }
        return (need, max(retell1Ns, 20_000_000))
    }

    public func asked(
        path: UInt8,
        now: ContinuousClock.Instant = .now,
        timed: Bool,
        retell1Ns: Int64,
        estimators: [PathEstimator],
        inboundLosses: [(loss: Double, n: Double)]
    ) {
        let idx = Int(path)
        guard idx < TsubasaCrypto.maxPaths else { return }
        let (need, waitNs) = questionTerms(
            path: idx,
            timed: timed,
            retell1Ns: retell1Ns,
            estimators: estimators,
            inboundLosses: inboundLosses
        )
        lock.withLock { st in
            if st.send[idx].asked == 0 {
                st.send[idx].need = need
                st.send[idx].waitNs = waitNs
            } else if st.lossless {
                st.send[idx].waitNs = min(2 &* st.send[idx].waitNs, st.waitMostNs)
            }
            st.send[idx].asked += 1
            st.send[idx].asks &+= 1
            st.send[idx].askedAt = now
        }
    }

    private static func deadLocked(_ st: inout State, _ idx: Int, now: ContinuousClock.Instant) -> Bool {
        let s = st.send[idx]
        if !s.dead && s.asked > 0 && s.asked >= s.need,
           let at = s.askedAt,
           durationNanos(now - at) >= s.waitNs
        {
            st.send[idx].dead = true
        }
        return st.send[idx].dead
    }

    /// Clears `asked` & `dead` when an untimed keepalive answer arrives.
    public func clearAsked(path: UInt8) {
        let idx = Int(path)
        guard idx < TsubasaCrypto.maxPaths else { return }
        lock.withLock { st in
            st.send[idx].asked = 0
            st.send[idx].dead = false
            st.send[idx].everAcked = true
        }
    }

    /// Checks whether `path` was dead right before a report arrived (so `SkipOutage` can run).
    public func checkWasDeadBeforeReport(path: UInt8, now: ContinuousClock.Instant = .now) -> Bool {
        let idx = Int(path)
        guard idx < TsubasaCrypto.maxPaths else { return false }
        return lock.withLock { st in
            Self.deadLocked(&st, idx, now: now)
        }
    }

    public func onPathAcked(path: UInt8, estimators: [PathEstimator], now: ContinuousClock.Instant = .now) {
        let idx = Int(path)
        guard idx < TsubasaCrypto.maxPaths else { return }
        let outKnown = estimators[idx].outDelayNanos().1
        lock.withLock { st in
            st.send[idx].asked = 0
            st.send[idx].dead = false
            st.send[idx].everAcked = true
            st.send[idx].unackedSince = nil
            st.send[idx].reportedAt = now
            st.send[idx].dueFrom = nil
            if outKnown {
                st.timedMask |= (UInt32(1) << UInt32(idx))
            }
        }
        evaluatePaths(estimators: estimators, now: now)
    }

    public func silent(now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock { st in
            var anyOpen = false
            for i in 0..<st.send.count where st.send[i].open {
                if !Self.deadLocked(&st, i, now: now) {
                    return false
                }
                anyOpen = true
            }
            return anyOpen
        }
    }

    /// Reports whether answers are awaited (an overdue/due report or an active question).
    /// Note: on idle links after a report arrives, `dueFrom == nil` and `asked == 0` -> returns `false` (0 Hz!).
    public func asking(timed: Bool) -> Bool {
        lock.withLock { st in
            if timed {
                for s in st.send where s.open && s.dueFrom != nil {
                    return true
                }
            }
            for s in st.send where s.open && s.asked > 0 && !s.dead {
                return true
            }
            return false
        }
    }

    /// Computes which paths need active `FlagWant` questions (`ask`) vs non-asking standby probes (`probe`).
    /// Enforces the **0 Hz Mobile Redline**: zero standby probes when `!busy` (except `< 2.5s` initial bootstrap).
    public func dueProbes(
        timed: Bool,
        retell1Ns: Int64,
        estimators: [PathEstimator],
        inboundLosses: [(loss: Double, n: Double)],
        now: ContinuousClock.Instant = .now
    ) -> (ask: [UInt8], probe: [UInt8]) {
        var ask: [UInt8] = []
        let busy = isBusy(now: now)

        // Step 1: check active questions, dead paths (when busy), and overdue dueFrom reports.
        let snapshot = lock.withLock { st -> [(idx: Int, open: Bool, dead: Bool, asked: Int, askedAt: ContinuousClock.Instant?, waitNs: Int64, dueFrom: ContinuousClock.Instant?, everyNs: Int64)] in
            var arr: [(Int, Bool, Bool, Int, ContinuousClock.Instant?, Int64, ContinuousClock.Instant?, Int64)] = []
            for i in 0..<st.send.count {
                let dead = Self.deadLocked(&st, i, now: now)
                let s = st.send[i]
                arr.append((i, s.open, dead, s.asked, s.askedAt, s.waitNs, s.dueFrom, st.everyNs))
            }
            return arr
        }

        for item in snapshot {
            guard item.open else { continue }
            if item.dead {
                // 0 Hz redline: only probe dead paths at 1s while actively carrying traffic (`busy`)!
                if timed && busy,
                   let at = item.askedAt,
                   durationNanos(now - at) >= Self.probeDeadNs - Self.probeSlackNs
                {
                    ask.append(UInt8(item.idx))
                }
            } else if item.asked > 0 {
                if let at = item.askedAt, durationNanos(now - at) >= item.waitNs {
                    ask.append(UInt8(item.idx))
                }
            } else if timed, let due = item.dueFrom {
                let lateNs = durationNanos(now - due) - item.everyNs
                if lateNs >= 20_000_000 {
                    let (_, w) = questionTerms(
                        path: item.idx,
                        timed: timed,
                        retell1Ns: retell1Ns,
                        estimators: estimators,
                        inboundLosses: inboundLosses
                    )
                    if lateNs >= w {
                        ask.append(UInt8(item.idx))
                    }
                }
            }
        }

        let isMulti = lock.withLock { $0.multi }
        guard isMulti else {
            return (ask, [])
        }

        evaluatePaths(estimators: estimators, now: now)

        // Step 2: standby path measurement probes (STRICT 0 Hz suppression when `!busy`!).
        let askSet = Set(ask)
        let probe: [UInt8] = lock.withLock { st in
            let nowBusy: Bool
            if let ld = st.lastData {
                nowBusy = durationNanos(now - ld) < Self.busyForNs
            } else {
                nowBusy = false
            }
            let bootstrapWindow = durationNanos(now - st.createdAt) < 2_500_000_000
            var due: [UInt8] = []

            for i in 0..<st.send.count {
                guard st.send[i].open else { continue }
                if Self.deadLocked(&st, i, now: now) || askSet.contains(UInt8(i)) {
                    continue
                }
                let on = st.active.contains(UInt8(i))
                let everyNs: Int64
                if nowBusy {
                    if !on && (estimators[i].lossSamples() < Self.joinSamples || (st.carry > 0 && !st.send[i].judged)) {
                        everyNs = Self.probeNewNs
                    } else {
                        everyNs = Self.probeBusyNs
                    }
                } else {
                    // 0 Hz IDLE REDLINE: suppress all standby probes when idle!
                    // Only allow brief initial bootstrap if a newly opened path has never been acked.
                    if !st.send[i].everAcked && bootstrapWindow {
                        everyNs = 500_000_000
                    } else {
                        continue
                    }
                }

                var last = st.send[i].lastProbe
                if on, let lastSend = st.send[i].lastSend {
                    if last == nil || lastSend > last! {
                        last = lastSend
                    }
                }
                let elapsedOk: Bool
                if let last {
                    elapsedOk = durationNanos(now - last) >= everyNs - Self.probeSlackNs
                } else {
                    elapsedOk = true
                }
                if elapsedOk {
                    st.send[i].lastProbe = now
                    due.append(UInt8(i))
                }
            }
            return due
        }
        return (ask, probe)
    }

    // MARK: - Path Choice & Load Estimation

    public func evaluatePaths(estimators: [PathEstimator], now: ContinuousClock.Instant = .now) {
        let shouldRun = lock.withLock { st -> Bool in
            guard st.multi else { return false }
            guard let ld = st.lastData, durationNanos(now - ld) < Self.busyForNs else {
                return false
            }
            if let last = st.lastEval, durationNanos(now - last) < Self.evalEveryNs {
                return false
            }
            st.lastEval = now
            return true
        }
        guard shouldRun else { return }

        lock.withLock { st in
            let judgeTarget = st.judgeOn > 0 ? Double(st.judgeOn) : Self.judgeSamples
            var cands: [Candidate] = []
            for i in 0..<st.send.count where st.send[i].open {
                let dead = Self.deadLocked(&st, i, now: now)
                let (loss, lossOK) = estimators[i].loss()
                let n = estimators[i].lossSamples()
                let (outNs, timed) = estimators[i].outDelayNanos()
                let known = lossOK && timed && n >= Self.joinSamples
                if estimators[i].lossCounted() >= judgeTarget {
                    st.send[i].judged = true
                }
                var sinceArr = [(loss: Double, n: Double)](repeating: (0, 0), count: TsubasaCrypto.maxPaths)
                for j in 0..<st.send.count where j != i && st.send[j].open {
                    sinceArr[j] = estimators[i].lossSince(j)
                }
                cands.append(Candidate(
                    id: UInt8(i),
                    loss: loss,
                    n: n,
                    known: known,
                    rttNs: outNs,
                    dead: dead,
                    judged: st.send[i].judged,
                    onTrust: st.send[i].onTrust,
                    paired: true,
                    since: sinceArr
                ))
            }

            var sentTotal: UInt64 = 0
            for s in st.send { sentTotal &+= s.sent }
            if let rAt = st.rateAt {
                let dt = Double(durationNanos(now - rAt)) * 1e-9
                if dt > 0 {
                    st.rate += (Double(sentTotal &- st.rateSent) / dt - st.rate) / 4.0
                }
            }
            st.rateSent = sentTotal
            st.rateAt = now

            let loadNow = (st.loadRate > 0 && st.rate < st.loadRate) ? (st.load * st.rate / st.loadRate) : st.load
            let current = st.active
            let next = Self.choose(cands: cands, current: current, carry: st.carry, load: loadNow)

            for c in cands {
                let idx = Int(c.id)
                let inNext = next.contains(c.id)
                let inCur = current.contains(c.id)
                if !inNext {
                    st.send[idx].onTrust = false
                } else if !inCur && c.known {
                    st.send[idx].onTrust = true
                    st.send[idx].promised = c.loss
                    estimators[idx].mark(idx)
                } else if st.send[idx].onTrust {
                    let (with, n) = estimators[idx].lossSince(idx)
                    if n >= judgeTarget {
                        st.load = max(1.0 - (1.0 - with) / max(1.0 - st.send[idx].promised, 1e-9), 0.0)
                        st.loadRate = st.rate
                        st.send[idx].onTrust = false
                    }
                }
            }

            st.active = next
            if !next.contains(st.steady) {
                var best = next[0]
                var bestCand: Candidate?
                for c in cands where next.contains(c.id) && c.known {
                    if let bc = bestCand {
                        if c.loss < bc.loss || (c.loss == bc.loss && c.rttNs < bc.rttNs) {
                            best = c.id
                            bestCand = c
                        }
                    } else {
                        best = c.id
                        bestCand = c
                    }
                }
                st.steady = best
            }
        }
    }

    private static func lessLoss(la: Double, na: Double, lb: Double, nb: Double) -> Bool {
        (lb - la) > lossMarginAbs / 2.0 + 2.0 * sqrt(la * (1.0 - la) / na + lb * (1.0 - lb) / nb)
    }

    private static func clearlyBetter(_ a: Candidate, _ b: Candidate) -> Bool {
        var la = a.loss
        var na = a.n
        var lb = b.loss
        var nb = b.n
        if a.paired && b.paired {
            la = a.since[Int(b.id)].loss
            na = a.since[Int(b.id)].n
            lb = b.since[Int(a.id)].loss
            nb = b.since[Int(a.id)].n
        }
        guard na >= joinSamples && nb >= joinSamples else { return false }
        if lessLoss(la: la, na: na, lb: lb, nb: nb) { return true }
        return la <= lb + lossMarginAbs / 2.0 && a.rttNs &+ rttJoinNs < b.rttNs
    }

    private static func choose(cands: [Candidate], current: [UInt8], carry: Int, load: Double) -> [UInt8] {
        var measured = cands.filter { $0.known && !$0.dead }
        if measured.isEmpty {
            let keep = cands.filter { !$0.dead && current.contains($0.id) }.map(\.id)
            if !keep.isEmpty { return keep }
            if let alive = cands.first(where: { !$0.dead }) { return [alive.id] }
            return current
        }
        measured.sort { a, b in
            if a.loss != b.loss { return a.loss < b.loss }
            if a.rttNs != b.rttNs { return a.rttNs < b.rttNs }
            return a.id < b.id
        }
        let best = measured[0]
        let margin = max(lossMarginAbs, lossMarginRel * best.loss)
        if carry > 0 {
            var held: [UInt8] = []
            for c in cands where !c.known && !c.dead && current.contains(c.id) && held.count < carry {
                held.append(c.id)
            }
            return chooseFew(measured: measured, held: held, current: current, margin: margin, carry: carry, load: load)
        }
        var out: [UInt8] = [best.id]
        for c in measured.dropFirst() {
            let isCur = current.contains(c.id)
            let lossLimit = isCur ? 2.0 * margin : margin
            let rttLimit = isCur ? rttStayNs : rttJoinNs
            if c.atBest() <= best.loss + lossLimit && c.rttNs <= best.rttNs &+ rttLimit {
                out.append(c.id)
            }
        }
        out.sort()
        return out
    }

    private static func chooseFew(
        measured: [Candidate],
        held: [UInt8],
        current: [UInt8],
        margin: Double,
        carry rawCarry: Int,
        load: Double
    ) -> [UInt8] {
        let carry = rawCarry - held.count
        var kept: [Candidate] = []
        var rest: [Candidate] = []
        for c in measured {
            if current.contains(c.id) { kept.append(c) } else { rest.append(c) }
        }
        while kept.count > max(0, carry) {
            kept.removeLast()
        }
        for c in rest {
            if kept.count < carry {
                if kept.isEmpty || (c.atBest() <= kept[0].loss + margin && c.rttNs <= kept[0].rttNs &+ rttJoinNs) {
                    kept.append(c)
                }
                continue
            }
            guard c.judged && !kept.isEmpty else { continue }
            var outIdx = -1
            let loadedC = c.loaded(cost: load)
            for i in 0..<kept.count {
                if !kept[i].onTrust && clearlyBetter(loadedC, kept[i]) {
                    if outIdx < 0
                        || kept[i].loss > kept[outIdx].loss
                        || (kept[i].loss == kept[outIdx].loss && kept[i].rttNs > kept[outIdx].rttNs)
                    {
                        outIdx = i
                    }
                }
            }
            if outIdx >= 0 {
                kept[outIdx] = c
            }
        }
        var out = held
        out.append(contentsOf: kept.map(\.id))
        out.sort()
        return out.isEmpty ? current : out
    }

    public func snapshot(
        estimators: [PathEstimator],
        recvCounts: [UInt64],
        recvBytes: [UInt64],
        now: ContinuousClock.Instant = .now
    ) -> [PathStat] {
        lock.withLock { st in
            var out: [PathStat] = []
            for i in 0..<st.send.count where st.send[i].open {
                let v = estimators[i].view()
                let (loss, known) = estimators[i].loss()
                let rate = v.knee > 0 ? v.knee : v.bandwidth
                let pressed = v.knee > 0 || (v.told && v.filled && v.sampled && v.limitedUntil == 0)
                let minR = estimators[i].minRTTSeconds()
                let dispRTT = v.srttSeconds > 0 ? v.srttSeconds : minR
                let rttMs = dispRTT > 0 ? max(1, Int((dispRTT * 1000.0).rounded())) : 0
                out.append(PathStat(
                    id: UInt8(i),
                    active: st.active.contains(UInt8(i)),
                    dead: Self.deadLocked(&st, i, now: now),
                    loss: known ? loss : nil,
                    rttMs: rttMs,
                    sent: st.send[i].sent,
                    received: i < recvCounts.count ? recvCounts[i] : 0,
                    asked: st.send[i].asked,
                    questions: st.send[i].asks,
                    known: known,
                    judged: st.send[i].judged,
                    minRTTSeconds: minR,
                    srttSeconds: v.srttSeconds,
                    rttVarSeconds: v.rttVarSeconds,
                    queueSeconds: v.queueSeconds,
                    rateBytesPerSec: rate,
                    pressed: pressed,
                    came: i < recvBytes.count ? recvBytes[i] : 0,
                    went: v.delivered
                ))
            }
            return out
        }
    }
}

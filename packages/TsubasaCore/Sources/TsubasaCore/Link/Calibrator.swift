// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Pure Swift port of `tsubasa/internal/calib/calib.go`:
/// runs an in-band `PROBEREQ` / `PROBE` sweep after UDP connect to discover any
/// middlebox packet-size drop window `[lo, hi]` and refines both edges to the byte.
///
/// Mobile/5G hardened:
/// - Never probes above `maxWire` (`1360 B` IP-total `1388 B` by default, `discoverMTU = false`),
///   preventing oversized MTU probes from colliding with cellular GTP-U ceilings.
/// - Only emits 1 compact `PROBEREQ` packet per round (zero uplink packet flood).
/// - Cooperatively cancellable via `stop()` without blocking shutdown.
final class SizeWindowCalibrator: @unchecked Sendable {
    struct Settings: Sendable {
        var sizes: [Int]
        var repeatCount: Int = 3
        var roundTimeout: TimeInterval = 1.20
        var initialDelay: TimeInterval = 2.0
        #if os(iOS)
        var interval: TimeInterval = 1800.0
        #else
        var interval: TimeInterval = 600.0
        #endif
        var minWire: Int = 48
        var maxWire: Int = 1360

        init(maxWire: Int = 1360) {
            let ceiling = max(48, min(0xFFFF, maxWire))
            self.maxWire = ceiling
            let raw = [64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1360]
            var seen = Set<Int>()
            var clean: [Int] = []
            for s in raw {
                let clamped = max(minWire, min(ceiling, s))
                if seen.insert(clamped).inserted {
                    clean.append(clamped)
                }
            }
            clean.sort()
            self.sizes = clean.isEmpty ? [minWire] : clean
        }
    }

    private static let askAttempts = 8
    private static let askRounds = 24
    private static let dropDoubt = 1e-6
    #if os(iOS)
    private static let maxAsk = 10
    #else
    private static let maxAsk = 16
    #endif
    private static let retryAfter: TimeInterval = 15.0
    private static let coarseJitter = 16
    private static let intervalSpread: Double = 0.30 // ±30% random jitter across calibration beats

    private struct State {
        var stopped: Bool = false
        var paused: Bool = false
        var gen: UInt32 = 0
        var pending: [UInt32: [Int: Int]] = [:]
    }

    private let settings: Settings
    private let sendReq: @Sendable (UInt32, [ProbeSpec]) -> Bool
    private let onResult: @Sendable (DropWindow, Int) -> Void
    private let shouldRunPeriodic: @Sendable () -> Bool
    private let log: @Sendable (String) -> Void
    private let queue = DispatchQueue(label: "com.theslugger.yamabiko.calib", qos: .utility)
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let stopSem = DispatchSemaphore(value: 0)
    private var canary: Int = 0

    init(
        settings: Settings,
        sendReq: @escaping @Sendable (UInt32, [ProbeSpec]) -> Bool,
        onResult: @escaping @Sendable (DropWindow, Int) -> Void,
        shouldRunPeriodic: @escaping @Sendable () -> Bool = { true },
        log: @escaping @Sendable (String) -> Void
    ) {
        self.settings = settings
        self.sendReq = sendReq
        self.onResult = onResult
        self.shouldRunPeriodic = shouldRunPeriodic
        self.log = log
    }

    func setPaused(_ paused: Bool) {
        lock.withLock { $0.paused = paused }
    }

    func start() {
        queue.async { [weak self] in
            self?.runLoop()
        }
    }

    func stop() {
        let shouldSignal = lock.withLock { st -> Bool in
            if st.stopped { return false }
            st.stopped = true
            st.pending.removeAll()
            return true
        }
        if shouldSignal {
            stopSem.signal()
        }
    }

    /// Feeds an arriving `PROBE` frame into the active calibration round.
    func onProbe(gen: UInt32, size: Int) {
        lock.withLock { st in
            guard !st.stopped, st.pending[gen] != nil else { return }
            st.pending[gen]?[size, default: 0] += 1
        }
    }

    private func isStopped() -> Bool {
        lock.withLock { $0.stopped }
    }

    /// Sleeps up to `seconds`, waking immediately if `stop()` is called.
    /// Returns `false` if stopped.
    private func sleepOrStop(_ seconds: TimeInterval) -> Bool {
        if isStopped() { return false }
        guard seconds > 0 else { return true }
        let res = stopSem.wait(timeout: .now() + seconds)
        if res == .success {
            // Re-signal so any subsequent check also wakes immediately.
            stopSem.signal()
            return false
        }
        return !isStopped()
    }

    private func nextIntervalSeconds() -> TimeInterval {
        settings.interval * Double.random(in: (1.0 - Self.intervalSpread)...(1.0 + Self.intervalSpread))
    }

    private func coarseSizes() -> [Int] {
        let base = settings.sizes
        var out: [Int] = []
        out.reserveCapacity(base.count)
        for (i, rawSz) in base.enumerated() {
            var gap = Self.coarseJitter * 4
            if i > 0 {
                gap = min(gap, rawSz - base[i - 1])
            }
            if i + 1 < base.count {
                gap = min(gap, base[i + 1] - rawSz)
            }
            var sz = rawSz
            let jitter = gap / 4
            if jitter > 0 {
                sz += Int.random(in: -jitter...jitter)
            }
            let clamped = max(settings.minWire, min(settings.maxWire, sz))
            out.append(clamped)
        }
        out.sort()
        var dedup: [Int] = []
        dedup.reserveCapacity(out.count)
        for sz in out where dedup.last != sz {
            dedup.append(sz)
        }
        return dedup.isEmpty ? [settings.minWire] : dedup
    }

    private func runLoop() {
        guard sleepOrStop(settings.initialDelay) else { return }
        var retry = Self.retryAfter
        var completedInitial = false
        while !isStopped() {
            var wait = nextIntervalSeconds()
            let isPaused = lock.withLock { $0.paused }
            if isPaused || (completedInitial && !shouldRunPeriodic()) {
                // Skip periodic calibration while sleeping or idle so cellular radios stay in RRC_IDLE.
                guard sleepOrStop(wait) else { return }
                continue
            }
            if let win = calibrateOnce() {
                completedInitial = true
                retry = Self.retryAfter
                onResult(win, settings.maxWire)
            } else {
                if isStopped() { return }
                let jitteredRetry = retry * Double.random(in: (1.0 - Self.intervalSpread)...(1.0 + Self.intervalSpread))
                wait = min(jitteredRetry, wait)
                retry = min(retry * 2.0, settings.interval)
            }
            guard sleepOrStop(wait) else { return }
        }
    }

    /// Runs one coarse sweep + binary edge refinement.
    /// Returns `nil` when stopped or inconclusive (keep existing shaping).
    private func calibrateOnce() -> DropWindow? {
        canary = 0
        let sweepSizes = coarseSizes()
        var passed: [Int: Bool] = [:]
        var anyPass = false

        for _ in 0..<Self.askAttempts where !anyPass {
            guard let counts = runRound(sizes: sweepSizes) else { return nil }
            for sz in sweepSizes where (counts[sz] ?? 0) > 0 {
                passed[sz] = true
                anyPass = true
            }
        }
        guard anyPass else {
            log("calibrate: no probe response; keeping maxWire=\(settings.maxWire)")
            return nil
        }
        for sz in sweepSizes where passed[sz] == true {
            canary = sz
            break
        }

        for sz in sweepSizes where passed[sz] != true {
            guard let isDropped = checkDropped(size: sz) else {
                log("calibrate: inconclusive on size \(sz); keeping previous shaping")
                return nil
            }
            passed[sz] = !isDropped
        }

        guard let (win, found) = detectWindow(sizes: sweepSizes, passed: passed) else {
            log("calibrate: window edge probe inconclusive; keeping previous shaping")
            return nil
        }
        if !found {
            log("calibrate: no drop window detected (all probed sizes <= \(settings.maxWire) pass)")
            return DropWindow()
        }
        log("calibrate: drop window wire [\(win.lo),\(win.hi)] (IP [\(win.lo + 28),\(win.hi + 28)]) maxWire=\(settings.maxWire)")
        return win
    }

    private func detectWindow(sizes: [Int], passed: [Int: Bool]) -> (DropWindow, Bool)? {
        let n = sizes.count
        var loIdx = -1
        for i in 0..<(n - 1) {
            if passed[sizes[i]] == true && passed[sizes[i + 1]] != true {
                loIdx = i
                break
            }
        }
        if loIdx == -1 {
            return (DropWindow(), false)
        }
        var hiIdx = -1
        for j in (loIdx + 1)..<(n - 1) {
            if passed[sizes[j]] != true && passed[sizes[j + 1]] == true {
                hiIdx = j
                break
            }
        }

        guard let loEdge = refineLowerEdge(loPass: sizes[loIdx], hiDrop: sizes[loIdx + 1]) else {
            return nil
        }
        var hiEdge = settings.maxWire
        if hiIdx != -1 {
            guard let refinedHi = refineUpperEdge(loDrop: sizes[hiIdx], hiPass: sizes[hiIdx + 1]) else {
                return nil
            }
            hiEdge = refinedHi
        }
        if hiEdge < loEdge {
            hiEdge = loEdge
        }
        return (DropWindow(lo: loEdge, hi: hiEdge), true)
    }

    private func refineLowerEdge(loPass rawLo: Int, hiDrop rawHi: Int) -> Int? {
        var lo = max(settings.minWire, rawLo)
        var hi = rawHi
        while hi - lo > 1 {
            let mid = (lo + hi) / 2
            guard let drop = checkDropped(size: mid) else { return nil }
            if drop { hi = mid } else { lo = mid }
        }
        return hi
    }

    private func refineUpperEdge(loDrop rawLo: Int, hiPass rawHi: Int) -> Int? {
        var lo = rawLo
        var hi = rawHi
        while hi - lo > 1 {
            let mid = (lo + hi) / 2
            guard let drop = checkDropped(size: mid) else { return nil }
            if drop { lo = mid } else { hi = mid }
        }
        return lo
    }

    private func checkDropped(size: Int) -> Bool? {
        var lost = 0
        var canarySent = 0
        var canaryGot = 0
        var count = settings.repeatCount
        var empty = 0
        var rounds = 0
        while empty < Self.askAttempts && rounds < Self.askRounds {
            rounds += 1
            guard let counts = askRound(size: size, count: count) else { return nil }
            if (counts[size] ?? 0) > 0 {
                return false
            }
            if size != canary && (counts[canary] ?? 0) > 0 {
                empty = 0
                lost += count
                canarySent += count
                canaryGot += min(counts[canary] ?? 0, count)
                let loss = Double(canarySent - canaryGot + 1) / Double(canarySent + 2)
                let need = Int(ceil(Foundation.log(Self.dropDoubt) / Foundation.log(loss)))
                if lost >= need {
                    return true
                }
                count = min(max(need - lost, settings.repeatCount), Self.maxAsk)
            } else {
                empty += 1
            }
        }
        return nil
    }

    private func askRound(size: Int, count: Int) -> [Int: Int]? {
        let rep = UInt8(max(1, min(255, count)))
        var specs: [ProbeSpec] = [ProbeSpec(size: UInt16(size), count: rep)]
        if canary != 0 && canary != size {
            specs.append(ProbeSpec(size: UInt16(canary), count: rep))
        }
        return runSpecs(specs)
    }

    private func runRound(sizes: [Int]) -> [Int: Int]? {
        var specs: [ProbeSpec] = []
        specs.reserveCapacity(sizes.count + 1)
        var askedCanary = false
        let rep = UInt8(max(1, min(255, settings.repeatCount)))
        for sz in sizes {
            specs.append(ProbeSpec(size: UInt16(sz), count: rep))
            if sz == canary { askedCanary = true }
        }
        if canary != 0 && !askedCanary {
            specs.append(ProbeSpec(size: UInt16(canary), count: rep))
        }
        return runSpecs(specs)
    }

    private func runSpecs(_ specs: [ProbeSpec]) -> [Int: Int]? {
        var shuffled = specs
        if shuffled.count > 1 {
            shuffled.shuffle()
        }
        let gen: UInt32? = lock.withLock { st in
            guard !st.stopped else { return nil }
            st.gen &+= 1
            let g = st.gen
            st.pending[g] = [:]
            return g
        }
        guard let gen else { return nil }

        _ = sendReq(gen, shuffled)
        guard sleepOrStop(settings.roundTimeout) else {
            lock.withLock { _ = $0.pending.removeValue(forKey: gen) }
            return nil
        }

        return lock.withLock { st in
            let c = st.pending.removeValue(forKey: gen) ?? [:]
            return st.stopped ? nil : c
        }
    }
}

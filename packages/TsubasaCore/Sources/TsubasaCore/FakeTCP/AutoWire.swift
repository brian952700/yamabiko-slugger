// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Portable UDP <-> Fake-TCP adaptive wire selector matching `third_party/tsubasa/relay/autowire.go`.
public final class AutoWireStateMachine {
    public enum Phase: Equatable, Sendable {
        case steady
        case probing
        case trial
        case confirm
    }

    public enum Action: Equatable, Sendable {
        case none
        case startProbe
        case stopProbe
        case toFakeTCP
        case toUDP
    }

    public struct Tick: Equatable, Sendable {
        public var bytes: UInt64
        public var rttNs: Int64

        public init(bytes: UInt64 = 0, rttNs: Int64 = 0) {
            self.bytes = bytes
            self.rttNs = rttNs
        }
    }

    public struct Input: Sendable {
        public var bytes: UInt64
        public var tookSeconds: Double
        public var rttSeconds: Double
        public var lossy: Bool
        public var silent: Bool
        public var probeUp: Bool

        public init(
            bytes: UInt64,
            tookSeconds: Double = 0,
            rttSeconds: Double = 0,
            lossy: Bool = false,
            silent: Bool = false,
            probeUp: Bool = false
        ) {
            self.bytes = bytes
            self.tookSeconds = tookSeconds
            self.rttSeconds = rttSeconds
            self.lossy = lossy
            self.silent = silent
            self.probeUp = probeUp
        }
    }

    public static let tickSeconds: Double = 2.0
    public static let trialTicks = 4
    public static let confirmTicks = 2
    public static let pastLimit = 64
    public static let probeTicks = 2
    public static let firstWait = 1 + trialTicks // 5
    public static let maxWaitFactor = 64

    public private(set) var isFakeTCP: Bool = false
    public private(set) var phase: Phase = .steady
    private var age: Int = 0
    private var past: [Tick] = []
    private var tried: [Tick] = []
    private var dead: Bool = false
    private var wait: Int = firstWait
    private var rest: Int = 0
    private var lastBytes: UInt64 = 0
    private var counted: Bool = false

    public init() {}

    public func step(_ input: Input) -> Action {
        let fresh = !counted
        let rawDelta = input.bytes >= lastBytes ? (input.bytes - lastBytes) : 0
        var scaledBytes = rawDelta
        if input.tookSeconds > 0 {
            scaledBytes = UInt64((Double(rawDelta) * Self.tickSeconds / input.tookSeconds).rounded(.towardZero))
        }
        let tick = Tick(bytes: scaledBytes, rttNs: Int64(max(0.0, input.rttSeconds) * 1e9))
        lastBytes = input.bytes
        counted = true
        if rest > 0 {
            rest -= 1
        }
        if phase != .trial && !fresh {
            past.append(tick)
            if past.count > Self.pastLimit {
                past.removeFirst()
            }
        }

        switch phase {
        case .steady:
            if !input.silent {
                if rest > 0 || (!isFakeTCP && !input.lossy) || !Self.carrying(past) {
                    return .none
                }
            }
            dead = input.silent
            if isFakeTCP {
                return startTry()
            }
            phase = .probing
            age = 0
            return .startProbe

        case .probing:
            age += 1
            if dead && !input.silent {
                phase = .steady
                return .stopProbe
            }
            if input.probeUp {
                return startTry()
            }
            if age >= Self.probeTicks {
                finishNothing(afterTrial: false)
                return .stopProbe
            }

        case .trial:
            if fresh { return .none }
            let (lo, hi) = Self.span(past)
            if !Self.isBetter(tick, lo: lo, hi: hi) {
                finishNothing(afterTrial: true)
                return moveWire()
            }
            tried.append(tick)
            if tried.count == Self.trialTicks {
                phase = .confirm
                age = 0
                return moveWire()
            }

        case .confirm:
            if fresh { return .none }
            let (lo, hi) = Self.span(tried)
            age += 1
            let isWorse = Self.isWorse(tick, lo: lo, hi: hi)
            if isWorse && age < Self.confirmTicks {
                return .none
            }
            phase = .steady
            rest = Self.maxWaitFactor * Self.firstWait
            if isWorse {
                past = tried
                tried = []
                return moveWire()
            }
            tried = []
        }
        return .none
    }

    public func switchFailed() {
        isFakeTCP.toggle()
        counted = false
        if phase == .trial {
            finishNothing(afterTrial: false)
            return
        }
        phase = .steady
        past = []
        tried = []
    }

    private func startTry() -> Action {
        phase = .trial
        tried = []
        if dead {
            phase = .steady
            past = []
            rest = Self.firstWait
            wait = 2 * Self.firstWait
        }
        return moveWire()
    }

    private func moveWire() -> Action {
        isFakeTCP.toggle()
        counted = false
        return isFakeTCP ? .toFakeTCP : .toUDP
    }

    private func finishNothing(afterTrial: Bool) {
        phase = .steady
        tried = []
        if dead { return }
        if afterTrial {
            rest = Self.maxWaitFactor * Self.firstWait
        } else {
            rest = wait
            wait = min(2 * wait, Self.maxWaitFactor * Self.firstWait)
        }
    }

    private static func span(_ ts: [Tick]) -> (lo: Tick, hi: Tick) {
        guard let first = ts.first else { return (Tick(), Tick()) }
        var lo = Tick(bytes: first.bytes, rttNs: 0)
        var hi = Tick(bytes: 0, rttNs: 0)
        for t in ts {
            if t.bytes < lo.bytes { lo.bytes = t.bytes }
            if t.bytes > hi.bytes { hi.bytes = t.bytes }
            if t.rttNs > 0 {
                if lo.rttNs == 0 || t.rttNs < lo.rttNs { lo.rttNs = t.rttNs }
                if t.rttNs > hi.rttNs { hi.rttNs = t.rttNs }
            }
        }
        return (lo, hi)
    }

    private static func isBetter(_ t: Tick, lo: Tick, hi: Tick) -> Bool {
        let byteSpan = hi.bytes &- lo.bytes
        if t.bytes > hi.bytes &+ byteSpan {
            return true
        }
        return t.bytes >= lo.bytes && t.rttNs > 0 && lo.rttNs > 0 && (t.rttNs + (hi.rttNs - lo.rttNs)) < lo.rttNs
    }

    private static func isWorse(_ t: Tick, lo: Tick, hi: Tick) -> Bool {
        t.bytes < lo.bytes || (t.bytes <= hi.bytes && t.rttNs > 0 && hi.rttNs > 0 && t.rttNs > hi.rttNs)
    }

    private static func carrying(_ ts: [Tick]) -> Bool {
        guard ts.count >= trialTicks else { return false }
        for t in ts.suffix(trialTicks) where t.bytes == 0 {
            return false
        }
        return true
    }
}

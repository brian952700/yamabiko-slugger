import Foundation

/// Receive-side resequencing buffer for inner DATA/FRAG frames, matching
/// `tsubasa/internal/reorder/reorder.go`.
public final class ReorderBuffer {
    private struct Pending {
        let payload: Data
        let at: ContinuousClock.Instant
    }

    private let start: UInt32
    private var next: UInt32
    private let maxDepth: Int
    private let hold: Duration
    private var buf: [UInt32: Pending] = [:]
    private var oldest: ContinuousClock.Instant?

    private var lateWindow: Duration = .zero
    private var skipped: [UInt32: ContinuousClock.Instant] = [:]
    private var skipOrder: [UInt32] = []
    private var skipHead: Int = 0

    public init(start: UInt32 = 0, maxDepth: Int = 256, hold: Duration = .milliseconds(40)) {
        self.start = start
        self.next = start
        self.maxDepth = max(8, maxDepth)
        self.hold = hold < .milliseconds(1) ? .milliseconds(1) : hold
    }

    @inline(__always)
    private static func seqLess(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) < 0
    }

    public func acceptLate(_ window: Duration) {
        lateWindow = window
        if window <= .zero {
            skipped.removeAll()
            skipOrder.removeAll()
            skipHead = 0
        }
    }

    public var pendingCount: Int { buf.count }

    public func reset() {
        next = start
        oldest = nil
        buf.removeAll(keepingCapacity: true)
        skipped.removeAll(keepingCapacity: true)
        skipOrder.removeAll(keepingCapacity: true)
        skipHead = 0
    }

    public func push(seq: UInt32, payload: Data, now: ContinuousClock.Instant = .now) -> [Data] {
        if seq == next {
            var out: [Data] = [payload]
            next &+= 1
            out.append(contentsOf: drain())
            return out
        }
        if Self.seqLess(seq, next) {
            if let at = skipped.removeValue(forKey: seq) {
                if (now - at) <= lateWindow {
                    return [payload]
                }
            }
            return []
        }
        if buf[seq] == nil {
            if buf.isEmpty || oldest == nil {
                oldest = now
            }
            buf[seq] = Pending(payload: payload, at: now)
        }
        if buf.count >= maxDepth {
            return skipToFirst(now: now)
        }
        return []
    }

    public func flush(now: ContinuousClock.Instant = .now) -> [Data] {
        guard !buf.isEmpty, let oldest else { return [] }
        if (now - oldest) < hold { return [] }
        return skipToFirst(now: now)
    }

    private func skipToFirst(now: ContinuousClock.Instant) -> [Data] {
        guard !buf.isEmpty else { return [] }
        let first = minSeq()
        noteSkipped(from: next, to: first, now: now)
        next = first
        return drain()
    }

    private func noteSkipped(from rawFrom: UInt32, to: UInt32, now: ContinuousClock.Instant) {
        guard lateWindow > .zero else { return }
        let limit = UInt32(4 * maxDepth)
        var from = rawFrom
        if (to &- from) > limit {
            from = to &- limit
        }
        var s = from
        while s != to {
            skipped[s] = now
            skipOrder.append(s)
            s &+= 1
        }
        while skipHead < skipOrder.count {
            let key = skipOrder[skipHead]
            if let at = skipped[key],
               skipOrder.count - skipHead <= Int(limit),
               (now - at) <= lateWindow {
                break
            }
            skipped.removeValue(forKey: key)
            skipHead += 1
        }
        if skipHead > 0 && skipHead >= skipOrder.count - skipHead {
            skipOrder.removeFirst(skipHead)
            skipHead = 0
        }
    }

    private func drain() -> [Data] {
        var out: [Data] = []
        while let p = buf.removeValue(forKey: next) {
            out.append(p.payload)
            next &+= 1
        }
        refreshOldest()
        return out
    }

    private func minSeq() -> UInt32 {
        var first = true
        var m: UInt32 = 0
        for s in buf.keys {
            if first || Self.seqLess(s, m) {
                m = s
                first = false
            }
        }
        return m
    }

    private func refreshOldest() {
        if buf.isEmpty {
            oldest = nil
            return
        }
        var m: ContinuousClock.Instant?
        for p in buf.values {
            if m == nil || p.at < m! {
                m = p.at
            }
        }
        oldest = m
    }
}

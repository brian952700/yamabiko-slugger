// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Fixed power-of-2 ring receive-side resequencing buffer for inner DATA/FRAG frames,
/// matching `tsubasa/internal/reorder/reorder.go` (v310.29).
///
/// Zero per-packet heap dictionary allocations on `push`, and exposes `nextDeadline`
/// (`nil` when `held == 0`) so callers can disarm timers cleanly at 0 Hz.
public final class ReorderBuffer {
    private struct Slot {
        var payload: Data = Data()
        var at: ContinuousClock.Instant = .now
        var full: Bool = false
    }

    private let start: UInt32
    private var head: UInt32
    private var ring: [Slot]
    private let mask: UInt32
    private var held: Int = 0
    private var span: UInt32 = 0
    private var since: ContinuousClock.Instant?
    private let hold: Duration

    private var lateWindow: Duration = .zero
    private var skipped: [UInt32: ContinuousClock.Instant] = [:]
    private var skipOrder: [UInt32] = []
    private var skipHead: Int = 0

    public init(start: UInt32 = 0, maxDepth: Int = 256, hold: Duration = .milliseconds(40)) {
        var n = 8
        while n < maxDepth {
            n *= 2
        }
        self.start = start
        self.head = start
        self.ring = [Slot](repeating: Slot(), count: n)
        self.mask = UInt32(n - 1)
        self.hold = hold < .milliseconds(1) ? .milliseconds(1) : hold
    }

    /// Capacity of the fixed power-of-2 ring.
    public var capacity: Int { ring.count }

    /// How many out-of-order packets are currently held.
    public var pendingCount: Int { held }

    /// Exact one-shot deadline when the missing head packet will be given up,
    /// or `nil` when `held == 0` (so idle timers disarm to 0 Hz).
    public var nextDeadline: ContinuousClock.Instant? {
        guard held > 0, let since else { return nil }
        return since.advanced(by: hold)
    }

    public func acceptLate(_ window: Duration) {
        lateWindow = window
        if window <= .zero {
            skipped.removeAll()
            skipOrder.removeAll()
            skipHead = 0
        }
    }

    public func reset() {
        head = start
        held = 0
        span = 0
        since = nil
        for i in 0..<ring.count {
            if ring[i].full {
                ring[i] = Slot()
            }
        }
        skipped.removeAll(keepingCapacity: true)
        skipOrder.removeAll(keepingCapacity: true)
        skipHead = 0
    }

    public func push(seq: UInt32, payload: Data, now: ContinuousClock.Instant = .now) -> [Data] {
        var out: [Data] = []
        push(seq: seq, payload: payload, now: now) { out.append($0) }
        return out
    }

    public func push(seq: UInt32, payload: Data, now: ContinuousClock.Instant = .now, emit: (Data) -> Void) {
        let d = seq &- head
        if d == 0 {
            emit(payload)
            head &+= 1
            if span > 0 {
                span &-= 1
            }
            retire(emit: emit)
            return
        }
        if Int32(bitPattern: d) < 0 {
            if let at = skipped.removeValue(forKey: seq) {
                if (now - at) <= lateWindow {
                    emit(payload)
                }
            }
            return
        }
        let ringLen = UInt32(ring.count)
        if d >= ringLen {
            skipTo(seq &- ringLen &+ 1, now: now, emit: emit)
            push(seq: seq, payload: payload, now: now, emit: emit)
            return
        }
        let idx = Int(seq & mask)
        if ring[idx].full {
            return
        }
        ring[idx] = Slot(payload: payload, at: now, full: true)
        if held == 0 {
            since = now
        }
        held += 1
        if d &+ 1 > span {
            span = d &+ 1
        }
    }

    /// Gives up missing head packets whose hold deadline has elapsed and returns newly deliverable payloads.
    public func flush(now: ContinuousClock.Instant = .now) -> [Data] {
        release(now: now)
    }

    public func release(now: ContinuousClock.Instant = .now) -> [Data] {
        var out: [Data] = []
        release(now: now) { out.append($0) }
        return out
    }

    public func release(now: ContinuousClock.Instant = .now, emit: (Data) -> Void) {
        while held > 0, let s = since, (now - s) >= hold {
            var first = head
            while !ring[Int(first & mask)].full {
                first &+= 1
            }
            skipTo(first, now: now, emit: emit)
        }
    }

    private func skipTo(_ to: UInt32, now: ContinuousClock.Instant, emit: (Data) -> Void) {
        var gap = head
        let walk = min(to &- head, span)
        var i: UInt32 = 0
        while i < walk {
            let seq = head &+ i
            let idx = Int(seq & mask)
            if ring[idx].full {
                noteSkipped(from: gap, to: seq, now: now)
                let p = ring[idx].payload
                ring[idx] = Slot()
                held -= 1
                emit(p)
                gap = seq &+ 1
            }
            i &+= 1
        }
        noteSkipped(from: gap, to: to, now: now)
        span &-= walk
        head = to
        retire(emit: emit)
    }

    private func retire(emit: (Data) -> Void) {
        while span > 0 {
            let idx = Int(head & mask)
            if !ring[idx].full {
                break
            }
            let p = ring[idx].payload
            ring[idx] = Slot()
            held -= 1
            head &+= 1
            span &-= 1
            emit(p)
        }
        if held == 0 {
            span = 0
            since = nil
            return
        }
        var oldest: ContinuousClock.Instant?
        var i: UInt32 = 0
        while i < span {
            let idx = Int((head &+ i) & mask)
            if ring[idx].full {
                let at = ring[idx].at
                if oldest == nil || at < oldest! {
                    oldest = at
                }
            }
            i &+= 1
        }
        since = oldest
    }

    private func noteSkipped(from rawFrom: UInt32, to: UInt32, now: ContinuousClock.Instant) {
        guard lateWindow > .zero, rawFrom != to else { return }
        let limit = UInt32(4 * ring.count)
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
}

import Foundation
import os

/// Per-path RTT, delivery rate, queueing delay, and egress loss estimator,
/// matching `tsubasa/internal/cc/cc.go`.
///
/// Uses a lazily allocated power-of-2 O(1) ring buffer keyed by monotonic packet counter
/// (`ctr & ringMask`) instead of a hash dictionary — zero pruning, zero RAM on unused paths
/// or TCP/TLS sessions, and fixed ~160 KiB per active path on iOS, matching Go `cc.go`.
final class PathEstimator: @unchecked Sendable {
    private static let lossTauSeconds: Double = 15.0
    #if os(iOS)
    private static let minLossPackets: Double = 20.0
    private static let ringSize = 4096 // power of 2 (~128 KiB/path under 50 MiB Jetsam)
    #else
    private static let minLossPackets: Double = 50.0
    private static let ringSize = 16384 // power of 2 (matches tsubasa rc.2.5 sendRing)
    #endif
    private static let ringMask: UInt64 = UInt64(ringSize - 1)
    private static let rttWindow: Duration = .seconds(10)
    private static let bwWindow: Duration = .seconds(10)

    struct AckReport {
        let ctr: UInt64
        let number: UInt64
        let packets: UInt64
        let bytes: UInt64
        let recvAtMicros: UInt64
        let holdMicros: UInt32
    }

    private struct SendSlot {
        var valid: Bool = false
        var ctr: UInt64 = 0
        var at: ContinuousClock.Instant = .now
        var bytes: Int = 0
    }

    private struct WindowedMin {
        let window: Duration
        var cur: Double = 0
        var prev: Double = 0
        var curAt: ContinuousClock.Instant?
        var haveCur = false
        var havePrev = false

        mutating func add(_ v: Double, now: ContinuousClock.Instant) -> Double {
            if !haveCur {
                cur = v
                curAt = now
                haveCur = true
            } else if let curAt, (now - curAt) > window {
                prev = cur
                havePrev = true
                cur = v
                self.curAt = now
            } else if v < cur {
                cur = v
            }
            if havePrev && prev < cur {
                return prev
            }
            return cur
        }
    }

    private struct State {
        var ring: [SendSlot] = []
        var minRTTSeconds: Double = 0
        var minRTTAt: ContinuousClock.Instant?
        var lastRTTSeconds: Double = 0
        var btlBwBytesPerSec: Double = 0
        var btlBwAt: ContinuousClock.Instant?
        var epoch: ContinuousClock.Instant?
        var owd = WindowedMin(window: .seconds(10))
        var queueSeconds: Double = 0
        var lastAck: AckReport?
        var lossSent: Double = 0
        var lossRecv: Double = 0
        var lossAt: ContinuousClock.Instant?
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())

    func onSend(ctr: UInt64, bytes: Int, now: ContinuousClock.Instant = .now) {
        let idx = Int(ctr & Self.ringMask)
        lock.withLock { st in
            if st.ring.isEmpty {
                st.ring = [SendSlot](repeating: SendSlot(), count: Self.ringSize)
            }
            if st.epoch == nil {
                st.epoch = now
            }
            st.ring[idx] = SendSlot(valid: true, ctr: ctr, at: now, bytes: bytes)
        }
    }

    func onAck(_ a: AckReport, now: ContinuousClock.Instant = .now) -> (rttSeconds: Double, queueSeconds: Double) {
        let idx = Int(a.ctr & Self.ringMask)
        return lock.withLock { st in
            var rttOut = 0.0
            var queueOut = 0.0

            if !st.ring.isEmpty && st.ring[idx].valid && st.ring[idx].ctr == a.ctr {
                let si = st.ring[idx]
                st.ring[idx].valid = false
                let elapsed = durationSeconds(now - si.at)
                if elapsed >= 0 {
                    let hold = Double(a.holdMicros) / 1_000_000.0
                    let rtt = max(elapsed - hold, 0.000_001)
                    rttOut = rtt
                    st.lastRTTSeconds = rtt
                    if st.minRTTSeconds == 0 || rtt < st.minRTTSeconds
                        || (st.minRTTAt != nil && (now - st.minRTTAt!) > Self.rttWindow) {
                        st.minRTTSeconds = rtt
                        st.minRTTAt = now
                    }
                    if let epoch = st.epoch {
                        let recvAtSec = Double(a.recvAtMicros) / 1_000_000.0
                        let sendOffSec = durationSeconds(si.at - epoch)
                        let owd = recvAtSec - sendOffSec
                        let minOWD = st.owd.add(owd, now: now)
                        queueOut = owd - minOWD
                        st.queueSeconds = queueOut
                    }
                }
            }

            if let last = st.lastAck {
                if a.bytes < last.bytes || a.packets < last.packets || a.number < last.number {
                    return (rttOut, queueOut)
                }
                let dt = Double(a.recvAtMicros &- last.recvAtMicros) / 1_000_000.0
                let db = Double(a.bytes - last.bytes)
                if dt > 0 && db > 0 {
                    let rate = db / dt
                    if rate > st.btlBwBytesPerSec
                        || (st.btlBwAt != nil && (now - st.btlBwAt!) > Self.bwWindow) {
                        st.btlBwBytesPerSec = rate
                        st.btlBwAt = now
                    }
                }
                if a.number > last.number {
                    let sentDelta = Double(a.number - last.number)
                    decayLoss(&st, now: now)
                    st.lossSent += sentDelta
                    st.lossRecv += Double(a.packets - last.packets)
                }
            } else {
                decayLoss(&st, now: now)
            }

            st.lastAck = a
            return (rttOut, queueOut)
        }
    }

    private func decayLoss(_ st: inout State, now: ContinuousClock.Instant) {
        if let prev = st.lossAt {
            let dt = max(0, durationSeconds(now - prev))
            let decay = exp(-dt / Self.lossTauSeconds)
            st.lossSent *= decay
            st.lossRecv *= decay
        }
        st.lossAt = now
    }

    func skipOutage() {
        lock.withLock { st in
            st.lastAck = nil
        }
    }

    func loss() -> (loss: Double, known: Bool) {
        lock.withLock { st in
            guard st.lossSent >= Self.minLossPackets else { return (0, false) }
            let l = min(1.0, max(0.0, 1.0 - st.lossRecv / st.lossSent))
            return (l, true)
        }
    }

    func lossSamples() -> Double {
        lock.withLock { $0.lossSent }
    }

    func minRTTSeconds() -> Double {
        lock.withLock { $0.minRTTSeconds }
    }

    func lastRTTSeconds() -> Double {
        lock.withLock { $0.lastRTTSeconds }
    }

    func btlBwBytesPerSec() -> Double {
        lock.withLock { $0.btlBwBytesPerSec }
    }

    var isRingAllocated: Bool {
        lock.withLock { !$0.ring.isEmpty }
    }
}

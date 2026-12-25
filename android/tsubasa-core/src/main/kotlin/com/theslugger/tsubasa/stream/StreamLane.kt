// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

import com.theslugger.tsubasa.link.PathEstimator
import kotlin.math.abs
import kotlin.math.sqrt

/**
 * Path descriptor passed by the tunnel into `StreamConfig.pathsProvider`, matching `stream.Path`.
 */
data class StreamPathDescriptor(
    val id: Int,
    val account: PathEstimator,
    val doubt: Boolean = false
)

/**
 * Per-path scheduler scoreboard row for multi-path stream striping (`tsubasa/internal/stream/lane.go`).
 */
internal class StreamLane(val id: Int) {
    companion object {
        const val OUTS_KEPT = 128
        const val OUTS_FEW = 4
        const val OUTS_EVERY_NANOS = 4_000_000_000L / OUTS_KEPT // 31.25ms
        const val YIELDS_MOST = 1.0 / 16.0
        const val TRY_SHARE = 0.25
        const val TRY_PAIRS = 8
        const val TRY_TRIP_NANOS = 20_000_000L          // 20ms
        const val TRY_FOR_NANOS = 5_000_000_000L        // 5s
        const val TRY_AGAIN_NANOS = 10_000_000_000L     // 10s
        const val TRY_AGAIN_MOST_NANOS = 600_000_000_000L // 10m
        private const val HOUR_NANOS = 3_600_000_000_000L
    }

    var here: Boolean = false
    var doubt: Boolean = false

    var path: PathEstimator? = null
    var pv: CCView = CCView()
    var pvInFlight: Int = 0
    var pvSinceNanos: Long = 0L
    var changes: Long = 0L
    var fated: Long = 0L
    var lostSeen: Long = 0L
    var limited: Boolean = false
    var heldAtNanos: Long? = null
    var nextSendNanos: Long = 0L

    var wentAtNanos: Long = 0L
    var runAtNanos: Long = 0L

    val loss = LossShare()
    val spells = SpellsTracker()
    val haste = HastePacer()

    var open: SendStripe? = null
    var quietDueNanos: Long? = null
    var quietHeld: Boolean = false
    var quietDone: Boolean = false

    // Shared-bottleneck one-way delay history (`lane.go:65-67`)
    val outAt = LongArray(OUTS_KEPT)
    val outVal = LongArray(OUTS_KEPT)
    var outN: Int = 0
    var seen: Boolean = false
    var alike: Boolean = false

    var helps: Boolean = false
    var pinnedNanos: Long? = null
    var tryAtNanos: Long = 0L
    var tryInNanos: Long = 0L

    /** Shared-bottleneck correlation against `main` (`lane.go:136-163`). */
    fun beside(main: StreamLane): Pair<Boolean, Boolean> {
        if (this === main || !here || !main.here) return false to false
        var n = 0.0
        var x = 0.0
        var y = 0.0
        var xx = 0.0
        var yy = 0.0
        var xy = 0.0
        var j = main.outN - 2
        val minI = maxOf(outN - OUTS_KEPT, 0)
        val minJ = maxOf(main.outN - OUTS_KEPT, 0)
        var i = outN - 1
        while (i >= minI) {
            val oiAt = outAt[i % OUTS_KEPT]
            val oiOut = outVal[i % OUTS_KEPT]
            while (j >= minJ && main.outAt[j % OUTS_KEPT] > oiAt) {
                j -= 1
            }
            if (j < minJ) break
            val fromAt = main.outAt[j % OUTS_KEPT]
            val fromOut = main.outVal[j % OUTS_KEPT]
            val toAt = main.outAt[(j + 1) % OUTS_KEPT]
            val toOut = main.outVal[(j + 1) % OUTS_KEPT]
            if (toAt < oiAt || toAt == fromAt) {
                i -= 1
                continue
            }
            val interpOut = fromOut + ((toOut - fromOut).toDouble() * (oiAt - fromAt).toDouble() / (toAt - fromAt).toDouble()).toLong()
            val a = (interpOut - main.pv.outNanos) * 1e-9
            val b = (oiOut - pv.outNanos) * 1e-9
            n += 1.0
            x += a
            y += b
            xx += a * a
            yy += b * b
            xy += a * b
            i -= 1
        }
        if (n < OUTS_FEW.toDouble()) return false to false
        val varX = xx / n - (x / n) * (x / n)
        val varY = yy / n - (y / n) * (y / n)
        val cov = xy / n - (x / n) * (y / n)
        val thresh = maxOf(main.pv.minRttNanos, TRY_TRIP_NANOS) * 1e-9 * TRY_SHARE / 2.0
        return (sqrt(maxOf(varX, 0.0)) > thresh) to (4.0 * cov > varX + varY)
    }

    fun rate(): Double {
        val rttN = if (pv.srttNanos > 0L) pv.srttNanos else StreamBBR.INITIAL_RTT_NANOS
        val firstWin = if (pv.first > 0) minOf(pv.first, pv.window) else pv.window
        val floor = firstWin.toDouble() / (rttN * 1e-9)
        return maxOf(pv.bandwidth, floor)
    }

    fun takes(size: Int): Long {
        val r = rate()
        if (r <= 0.0 || size <= 0) return 0L
        return (size.toDouble() / r * 1e9).toLong()
    }

    /** Returns `(dueNanos, lateNanos)` (`lane.go:296-302`). */
    fun word(nowNanos: Long): Pair<Long, Long> {
        val since = pvSinceNanos
        if (since == 0L) return 0L to 0L
        val due = (since + pv.srttNanos) - nowNanos
        val heardAgo = if (pv.heardNanos > 0L) maxOf(0L, nowNanos - pv.heardNanos) else Long.MAX_VALUE / 4
        val jitter = maxOf(4L * pv.rttvarNanos, pv.srttNanos / 4L)
        val late = maxOf(minOf(-due, heardAgo) - jitter, 0L)
        return maxOf(due, 0L) to late
    }

    fun bring(size: Int, windows: Int, nowNanos: Long): Long {
        val (w, late) = word(nowNanos)
        return brings(size, windows, nowNanos, w, late)
    }

    fun brings(size: Int, windows: Int, nowNanos: Long, wordNanos: Long, lateNanos: Long): Long {
        if (doubt) return HOUR_NANOS
        val sendWait = if (nextSendNanos > nowNanos) nextSendNanos - nowNanos else 0L
        val qWait = maxOf(0L, pv.outNanos - pv.outLeastNanos)
        var wait = maxOf(sendWait, maxOf(qWait, lateNanos))
        if (pvInFlight + size > windows * pv.window) {
            wait = maxOf(wait, wordNanos)
        }
        return wait + takes(size) + pv.outLeastNanos + (pv.ownLoss * pv.srttNanos.toDouble()).toLong()
    }

    fun rested(nowNanos: Long): Boolean {
        val first = if (pv.first > 0) pv.first else pv.window
        return (runAtNanos != 0L && (nowNanos - runAtNanos) < pv.srttNanos) ||
            (wentAtNanos != 0L && (nowNanos - wentAtNanos) > pv.srttNanos && pvInFlight < first / 8)
    }

    fun surely(size: Int, windows: Int, nowNanos: Long): Long {
        var t = bring(size, windows, nowNanos)
        if (!pv.filled && pvSinceNanos != 0L) {
            t += maxOf(takes(pvInFlight) - maxOf(0L, nowNanos - pvSinceNanos), 0L)
        }
        return t
    }

    fun paced(size: Int, paceRate: Double, nowNanos: Long) {
        if (paceRate <= 0.0) return
        val floor = nowNanos - 2_000_000L
        if (nextSendNanos == 0L || (nextSendNanos - floor) < 0L) {
            nextSendNanos = floor
        }
        nextSendNanos += (size.toDouble() / paceRate * 1e9).toLong()
    }

    fun waits(dNanos: Long, nowNanos: Long) {
        if (dNanos <= 0L) return
        if (nextSendNanos == 0L || (nextSendNanos - nowNanos) < 0L) {
            nextSendNanos = nowNanos
        }
        nextSendNanos += dNanos
    }

    fun done(size: Int): Long {
        if (pv.filled || pv.srttNanos <= 0L || pv.pacing <= 0.0) {
            return takes(size)
        }
        var t = 0L
        var left = size.toDouble()
        var pace = pv.pacing
        val tripSec = pv.srttNanos * 1e-9
        while (left > pace * tripSec && pace > 0.0) {
            left -= pace * tripSec
            t += pv.srttNanos
            pace *= StreamBBR.START_GAIN
        }
        return t + (left / maxOf(pace, 1.0) * 1e9).toLong()
    }
}

/**
 * Active shared-bottleneck bandwidth addition trial (`lane.go:467-513`).
 */
internal class LaneTrial {
    internal class Heard(
        val lane: StreamLane,
        var ends: Int = 0,
        var thenDelivered: Long = 0L,
        var atNanos: Long = 0L
    )

    var of: StreamLane? = null
    var beganNanos: Long = 0L
    var fromNanos: Long = 0L
    var tripNanos: Long = StreamLane.TRY_TRIP_NANOS
    var top: Boolean = false
    var loan: Int = 0
    val heard = ArrayList<Heard>()
    val gotAll = DoubleArray(2 * StreamLane.TRY_PAIRS)
    val gotIts = DoubleArray(2 * StreamLane.TRY_PAIRS)
    var pairs: Int = 0
    var n: Int = 0
    var sum: Double = 0.0
    var sq: Double = 0.0

    fun reset() {
        of = null
        beganNanos = 0L
        fromNanos = 0L
        tripNanos = StreamLane.TRY_TRIP_NANOS
        top = false
        loan = 0
        heard.clear()
        gotAll.fill(0.0)
        gotIts.fill(0.0)
        pairs = 0
        n = 0
        sum = 0.0
        sq = 0.0
    }

    fun says(): Int {
        if (n < 2) return 0
        val nf = n.toDouble()
        val mean = sum / nf
        val variance = maxOf(sq / nf - mean * mean, 0.0)
        val off = sqrt(variance / (nf - 1.0)) * (1.0 + 2.0 / (nf - 1.0))
        return when {
            mean > off -> 1
            mean < -off -> -1
            else -> 0
        }
    }
}

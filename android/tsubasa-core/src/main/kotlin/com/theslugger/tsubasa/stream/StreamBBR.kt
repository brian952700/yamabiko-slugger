// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.hypot
import kotlin.math.ln
import kotlin.math.ln1p
import kotlin.math.sqrt
import kotlin.random.Random

/**
 * Exact binomial and Fisher exact statistical helpers matching `tsubasa/internal/cc/chance.go`.
 */
object CCChance {
    const val LOSS_ALARM = 5e-4

    private val LANCZOS_P = doubleArrayOf(
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7
    )
    private val HALF_LN_2PI = 0.5 * ln(2.0 * PI)

    internal fun lgamma(z: Double): Double {
        if (z == 1.0 || z == 2.0) return 0.0
        val zm1 = z - 1.0
        var x = LANCZOS_P[0]
        for (i in 1 until LANCZOS_P.size) {
            x += LANCZOS_P[i] / (zm1 + i.toDouble())
        }
        val t = zm1 + 7.5
        return HALF_LN_2PI + (zm1 + 0.5) * ln(t) - t + ln(x)
    }

    private fun lg(x: Int): Double = lgamma(x.toDouble() + 1.0)

    /** Probability of each count `0..n` under Binomial(n, q), matching `cc.BinomRow`. */
    fun binomRow(n: Int, q: Double): DoubleArray {
        val row = DoubleArray(n + 1)
        if (n == 0) {
            row[0] = 1.0
            return row
        }
        var mode = ((n + 1).toDouble() * q).toInt()
        if (mode > n) mode = n
        if (mode < 0) mode = 0
        row[mode] = exp(
            lg(n) - lg(mode) - lg(n - mode) +
                mode.toDouble() * ln(q) +
                (n - mode).toDouble() * ln1p(-q)
        )
        val odds = q / (1.0 - q)
        for (i in mode until n) {
            row[i + 1] = row[i] * (n - i).toDouble() / (i + 1).toDouble() * odds
        }
        for (i in mode downTo 1) {
            row[i - 1] = row[i] * i.toDouble() / (n - i + 1).toDouble() / odds
        }
        return row
    }

    fun tooMany(n: Int, k: Int, q: Double): Boolean =
        k.toDouble() > n.toDouble() * q && tail(n, k, q) < LOSS_ALARM

    fun tooFew(n: Int, k: Int, q: Double): Boolean =
        k.toDouble() < n.toDouble() * q && tail(n, n - k, 1.0 - q) < LOSS_ALARM

    private fun tail(n: Int, k: Int, q: Double): Double {
        if (k <= 0) return 1.0
        if (k > n) return 0.0
        var t = exp(
            lg(n) - lg(k) - lg(n - k) +
                k.toDouble() * ln(q) +
                (n - k).toDouble() * ln1p(-q)
        )
        var sum = t
        val odds = q / (1.0 - q)
        var i = k
        while (i < n && sum < LOSS_ALARM && t > sum * 1e-17) {
            t *= (n - i).toDouble() / (i + 1).toDouble() * odds
            sum += t
            i += 1
        }
        return sum
    }

    /** Fisher's exact test upper tail P(X >= k1), matching `cc.moreThan`. */
    fun moreThan(n1: Int, k1: Int, n2: Int, k2: Int): Double {
        val n = n1 + n2
        val k = k1 + k2
        if (k1 <= 0) return 1.0
        fun lc(a: Int, b: Int): Double = lg(a) - lg(b) - lg(a - b)
        val all = lc(n, n1)
        var sum = 0.0
        val upper = minOf(k, n1)
        for (x in k1..upper) {
            if (k - x > n2) continue
            val t = exp(lc(k, x) + lc(n - k, n1 - x) - all)
            sum += t
            if (t < sum * 1e-12) break
        }
        return minOf(sum, 1.0)
    }
}

/** Careful Resume hint carried across sessions on the same path (`cc/resume.go`). */
data class CCResume(
    val bandwidth: Double,
    val minRttNanos: Long,
    val loss: Double = 0.0,
    val seen: Double = 0.0
)

/** Snapshot of a path's congestion-control state (`cc/view.go`). */
data class CCView(
    val srttNanos: Long,
    val rttvarNanos: Long,
    val lastRttNanos: Long,
    val minRttNanos: Long,
    val queueNanos: Long,
    val inFlight: Int,
    val window: Int,
    val pacing: Double,
    val bandwidth: Double,
    val bdp: Int,
    val mss: Int,
    val probeRTT: Boolean,
    val delivered: Long,
    val fated: Long,
    val lost: Long,
    val mode: String,
    val round: Long,
    val filled: Boolean,
    val sampled: Boolean,
    val told: Boolean,
    val limitedUntil: Long,
    val lossFactor: Double,
    val lossBelow: Double,
    val lossAt: Double,
    val lossKnown: Boolean,
    val overdriven: Boolean,
    val knee: Double,
    val resume: String,
    val keepNanos: Long
) {
    val srttSeconds: Double get() = srttNanos * 1e-9
    val rttvarSeconds: Double get() = rttvarNanos * 1e-9
    val minRttSeconds: Double get() = minRttNanos * 1e-9
    val queueSeconds: Double get() = queueNanos * 1e-9
}

/**
 * Unified BBR + Careful Resume congestion controller matching `tsubasa/internal/cc/{rate,resume}.go` (v310.29).
 */
class StreamBBR(mssRaw: Int, nowNanos: Long = System.nanoTime()) {
    enum class Mode(val wireName: String) {
        STARTUP("startup"),
        DRAIN("drain"),
        PROBE_BW("probe-bw"),
        PROBE_RTT("probe-rtt")
    }

    internal enum class CRState { OFF, RECON, UNVALIDATED, VALIDATING, DONE }

    data class RateSample(
        var rate: Double = 0.0,         // bytes/sec
        var priorDelivered: Long = 0L,
        var appLimited: Boolean = false,
        var rttNanos: Long = 0L,
        var outNanos: Long = 0L,
        var queueNanos: Long = 0L
    )

    internal class PhaseFate {
        var delivered: Double = 0.0
        var lost: Double = 0.0

        fun reset() {
            delivered = 0.0
            lost = 0.0
        }

        fun copy(): PhaseFate = PhaseFate().also {
            it.delivered = delivered
            it.lost = lost
        }
    }

    internal class CycleFate {
        var n: Long = 0L
        var id: Int = 0
        var full: Boolean = false
        var cruiseNanos: Long = 0L
        val fate = Array(3) { PhaseFate() }

        fun reset(n: Long, id: Int, full: Boolean) {
            this.n = n
            this.id = id
            this.full = full
            this.cruiseNanos = 0L
            for (f in fate) f.reset()
        }
    }

    internal class CarefulState {
        var state: CRState = CRState.OFF
        var hint: CCResume? = null
        var untilNanos: Long = 0L
        var sent: Double = 0.0
        val fate = PhaseFate()
        var maxRttNanos: Long = 0L
        var outcome: String = ""
        var jumpedAtNanos: Long = 0L
    }

    private class MaxFilter {
        private class Slot {
            var round: Long = 0L
            var value: Double = 0.0
            var set: Boolean = false
        }

        private val slots = Array(BW_ROUNDS) { Slot() }
        var maxValue: Double = 0.0
            private set

        fun update(round: Long, value: Double) {
            val idx = Math.floorMod(round, BW_ROUNDS.toLong()).toInt()
            val slot = slots[idx]
            if (!slot.set || slot.round != round) {
                slot.round = round
                slot.value = value
                slot.set = true
            } else if (value > slot.value) {
                slot.value = value
            }
            var m = 0.0
            for (s in slots) {
                if (s.set && uLT(round - s.round, BW_ROUNDS.toLong()) && s.value > m) {
                    m = s.value
                }
            }
            maxValue = m
        }

        fun reset(round: Long, value: Double) {
            for (s in slots) {
                s.round = 0L
                s.value = 0.0
                s.set = false
            }
            maxValue = 0.0
            if (value > 0.0) {
                update(round, value)
            }
        }
    }

    companion object {
        const val PHASE_UNCOUNTED = 3
        const val CR_PHASE = 4

        const val INITIAL_RTT_NANOS = 300_000_000L
        const val STARTUP_QUEUE_RTT = 1.25

        private const val HIGH_GAIN = 2.885
        private const val LOSS_ROUND_PACKETS = 32
        private const val LOSS_ROUNDS_OVER = 2
        private const val ALIKE_SHARE = 0.6
        private const val CSS_GAIN = 1.0 + (2.885 - 1.0) / 4.0
        private const val STARTUP_QUEUE_ROUNDS = 3
        private const val BW_ROUNDS = 10
        private const val MIN_RTT_WINDOW_NANOS = 10_000_000_000L
        private const val PROBE_RTT_NANOS = 200_000_000L
        const val MIN_CWND_PACKETS = 4
        const val INIT_CWND_PACKETS = 32
        const val FIRST_WINDOW = INIT_CWND_PACKETS
        private const val KNEE_PACKETS = 30.0
        private const val FATE_MIN_BYTES = (64 shl 10).toDouble()
        private val PROBE_BW_GAINS = doubleArrayOf(1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0)

        // Careful Resume constants (`cc/resume.go`)
        private const val CR_RTT_LOW = 0.5
        private const val CR_RTT_HIGH = 2.0
        private const val CR_QUEUE_RTT = 1.5
        private const val CR_EXCESS_LOSS = 0.05
        private const val CR_RETREAT_SHARE = 0.5
        private const val CR_CEILING = 0.9
    }

    var mss: Int = maxOf(256, mssRaw)
        internal set
    var initCwnd: Int = INIT_CWND_PACKETS * mss
        internal set

    var mode: Mode = Mode.STARTUP
        private set
    private var pacingGain = HIGH_GAIN
    private var cwndGain = HIGH_GAIN

    private val bw = MaxFilter()
    var minRTTNanos: Long = 0L
        private set
    val minRTT: Double get() = minRTTNanos * 1e-9
    private var minAtNanos = nowNanos

    var round: Long = 0L
        private set
    private var nextRoundAt: Long = 0L
    private var fullBw: Double = 0.0
    private var fullBwRounds: Int = 0
    var filled: Boolean = false
        private set
    var pathSampled: Boolean = false
        private set
    private var cycleIdx: Int = 2
    private var cycleAtNanos = nowNanos
    private var probeRTTUntilNanos: Long? = null
    private var probeRTTFrom: Long = 0L
    private var probeRTTMinNanos: Long = 0L

    private var roundMinRTTNanos: Long = 0L
    private var inflatedRound: Int = 0
    internal var hold: Boolean = false
    internal var ceiling: Double = 0.0

    // Random vs congestive loss accounting (`fate[0]`=below, `fate[1]`=cruise)
    private val fate = Array(2) { PhaseFate() }
    var lossDown: Double = 0.0
        private set
    var lossUp: Double = 0.0
        private set
    var fateRuns: Int = 0
        private set
    private var cruiseRuns: Int = 0
    var congested: Boolean = false
        private set

    // Cycle-matched `knee` limiter detection (`rate.go:57-70`)
    var knee: Double = 0.0
        private set
    private var kneeStep: Double = 0.0
    private var raised: Boolean = false
    private var kneeWait: Int = 0
    private var kneeClean: Int = 0
    private var fruitless: Int = 0
    private var cycles: Long = 0L
    private var since: Long = 0L
    private var skip: Boolean = false
    private val cyc = Array(4) { CycleFate() }
    private val sum = Array(3) { PhaseFate() }
    private var sumCruise: Double = 0.0

    // Startup policer overrun & topOpen (`rate.go:72-90`)
    private val roundFate = PhaseFate()
    private var roundAtNanos: Long? = null
    private var lastRound: Double = 0.0
    private var prevRound: Double = 0.0
    private var lossRounds: Int = 0

    private var lastFate = PhaseFate()
    private var topFate = PhaseFate()
    private val startFate = PhaseFate()
    internal var topOpen: Boolean = false
        private set
    internal var drained: Boolean = false
        private set

    // Careful Resume state (`resume.go`)
    internal val cr = CarefulState()

    // Cruise micro-queue (`keep`, `gap`, `gain`, `qProbe`, `queues`, `rate.go:93-105`)
    private var gapMeanNanos: Long = 0L
    private var gapDevNanos: Long = 0L
    private var qRoundNanos: Long = 0L
    private var qLastNanos: Long = 0L
    private var qSeen: Boolean = false
    private var qProbeNanos: Long = 0L
    private var queues: Boolean = false

    init {
        enterStartup()
    }

    val bandwidth: Double get() = bw.maxValue
    internal val currentPacingGain: Double get() = pacingGain
    internal val currentCwndGain: Double get() = cwndGain
    internal val isCongested: Boolean get() = congested

    private fun enterStartup() {
        mode = Mode.STARTUP
        pacingGain = HIGH_GAIN
        cwndGain = HIGH_GAIN
    }

    fun onAck(nowNanos: Long, delivered: Long, rs: RateSample, inflight: Int) {
        if (rs.outNanos > 0L && (roundMinRTTNanos == 0L || rs.outNanos < roundMinRTTNanos)) {
            roundMinRTTNanos = rs.outNanos
        }
        if (rs.outNanos > 0L && (!qSeen || rs.queueNanos < qRoundNanos)) {
            qRoundNanos = rs.queueNanos
            qSeen = true
        }
        if (rs.outNanos > 0L && mode == Mode.PROBE_BW && cycleIdx < 2 && rs.queueNanos > qProbeNanos) {
            qProbeNanos = rs.queueNanos
        }
        if (uGE(rs.priorDelivered, nextRoundAt)) {
            round += 1L
            nextRoundAt = delivered
            checkFullPipe(rs)
            checkStartupQueue(rs.appLimited)
            roundMinRTTNanos = 0L
            if (qSeen) {
                qLastNanos = qRoundNanos
                qSeen = false
            }
            val f = roundFate.copy()
            if (mode == Mode.STARTUP) {
                topFate.delivered = lastFate.delivered + f.delivered
                topFate.lost = lastFate.lost + f.lost
                lastFate = f
                startFate.delivered += f.delivered
                startFate.lost += f.lost
            }
            prevRound = lastRound
            lastRound = 0.0
            val ra = roundAtNanos
            if (ra != null) {
                val dNanos = nowNanos - ra
                if (dNanos > 0L) {
                    lastRound = f.delivered / (dNanos * 1e-9)
                }
            }
            if (f.delivered + f.lost >= (LOSS_ROUND_PACKETS * mss).toDouble() && pastLine(f)) {
                lossRounds += 1
            } else {
                lossRounds = 0
            }
            roundFate.reset()
            roundAtNanos = nowNanos
            overrun()
        }

        if (rs.rate > 0.0 && (!rs.appLimited || rs.rate > bw.maxValue)) {
            var rate = rs.rate
            if (knee > 0.0 && rate > knee) {
                rate = knee
            }
            bw.update(round, rate)
            pathSampled = pathSampled || !rs.appLimited
        }

        val stale = minRTTNanos > 0L && (nowNanos - minAtNanos) > MIN_RTT_WINDOW_NANOS
        if (rs.rttNanos > 0L) {
            if (minRTTNanos == 0L || rs.rttNanos <= minRTTNanos || (stale && rs.appLimited && mode != Mode.PROBE_RTT)) {
                minRTTNanos = rs.rttNanos
                minAtNanos = nowNanos
            } else if (rs.rttNanos <= minRTTNanos + keepNanos() && mode != Mode.PROBE_RTT) {
                minAtNanos = nowNanos
            }
            if (mode == Mode.PROBE_RTT && probeRTTUntilNanos != null &&
                (probeRTTMinNanos == 0L || rs.rttNanos < probeRTTMinNanos)
            ) {
                probeRTTMinNanos = rs.rttNanos
            }
        }

        when (mode) {
            Mode.STARTUP -> {
                if (filled) {
                    mode = Mode.DRAIN
                    pacingGain = 1.0 / HIGH_GAIN
                    cwndGain = HIGH_GAIN
                    drained = false
                    topOpen = fateRuns == 0 && topFate.lost > 0.0 && inflatedRound == 0 && ceiling == 0.0 && !hold
                }
            }
            Mode.DRAIN -> {
                if (inflight.toDouble() <= bdp().toDouble() * lossFactor()) {
                    drained = true
                    if (topOpen) {
                        pacingGain = PROBE_BW_GAINS[1]
                    } else {
                        enterProbeBW(nowNanos)
                    }
                }
            }
            Mode.PROBE_BW -> {
                advanceCycle(nowNanos, inflight)
            }
            Mode.PROBE_RTT -> {
                val until = probeRTTUntilNanos
                if (until == null && inflight <= cwnd()) {
                    probeRTTUntilNanos = nowNanos + PROBE_RTT_NANOS
                    probeRTTFrom = round
                } else if (until != null && uGT(round, probeRTTFrom) && (nowNanos - until) > 0L) {
                    if (probeRTTMinNanos > 0L) {
                        minRTTNanos = probeRTTMinNanos
                    }
                    minAtNanos = nowNanos
                    if (filled) enterProbeBW(nowNanos) else enterStartup()
                }
            }
        }

        if (mode != Mode.PROBE_RTT && minRTTNanos > 0L && (nowNanos - minAtNanos) > MIN_RTT_WINDOW_NANOS) {
            mode = Mode.PROBE_RTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntilNanos = null
            probeRTTMinNanos = 0L
        }
    }

    private fun checkStartupQueue(appLimited: Boolean) {
        if (mode != Mode.STARTUP || filled || hold || appLimited || minRTTNanos == 0L || roundMinRTTNanos == 0L) {
            return
        }
        val limit = (minRTTNanos.toDouble() * STARTUP_QUEUE_RTT).toLong() + 2_000_000L
        if (roundMinRTTNanos > limit) {
            inflatedRound += 1
        } else {
            inflatedRound = 0
        }
        when {
            inflatedRound >= STARTUP_QUEUE_ROUNDS -> filled = true
            inflatedRound > 0 -> pacingGain = CSS_GAIN
            else -> pacingGain = HIGH_GAIN
        }
    }

    fun phase(appLimited: Boolean): Int {
        return when {
            appLimited && mode != Mode.STARTUP && pacingGain <= 1.0 -> 0
            mode == Mode.DRAIN -> if (drained) 0 else PHASE_UNCOUNTED
            mode == Mode.STARTUP -> PHASE_UNCOUNTED
            mode != Mode.PROBE_BW -> PHASE_UNCOUNTED
            pacingGain < 1.0 -> 0
            pacingGain > 1.0 -> 2
            else -> 1
        }
    }

    fun sendPhase(limited: Boolean): Int {
        if (cr.state == CRState.UNVALIDATED) return CR_PHASE
        return phase(limited)
    }

    fun cycleID(appLimited: Boolean): Int {
        if (mode != Mode.PROBE_BW) return 0
        val c = cyc[Math.floorMod(cycles, 4L).toInt()]
        if (appLimited) {
            c.full = false
            return 0
        }
        return c.id
    }

    fun fateOf(phase: Int, delivered: Double, lost: Double) {
        roundFate.lost += lost
        roundFate.delivered += delivered
        if (phase !in 0..1) return
        fate[phase].lost += lost
        fate[phase].delivered += delivered
        foldFate()
    }

    fun fateOf(phase: Int, bytes: Int, lost: Boolean) {
        val b = bytes.toDouble()
        if (lost) fateOf(phase, 0.0, b) else fateOf(phase, b, 0.0)
    }

    fun cycleFateOf(id: Int, phase: Int, delivered: Double, lost: Double) {
        if (id == 0 || phase !in 0..2) return
        for (c in cyc) {
            if (c.id == id) {
                c.fate[phase].lost += lost
                c.fate[phase].delivered += delivered
                return
            }
        }
    }

    private fun foldFate() {
        val need = if (fateRuns == 0) (LOSS_ROUND_PACKETS * mss).toDouble() else FATE_MIN_BYTES
        val d = fate[0]
        if (d.delivered + d.lost >= need) {
            val snapshot = d.copy()
            val ld = d.lost / (d.delivered + d.lost)
            lossDown = if (fateRuns == 0) ld else lossDown + (ld - lossDown) / 4.0
            fateRuns += 1
            d.reset()
            if (topOpen) {
                topOpen = false
                againOnLine(snapshot)
            }
        }
        val u = fate[1]
        if (u.delivered + u.lost >= FATE_MIN_BYTES) {
            val lu = u.lost / (u.delivered + u.lost)
            lossUp = if (cruiseRuns == 0) lu else lossUp + (lu - lossUp) / 4.0
            cruiseRuns += 1
            u.reset()
        }
        congested = cruiseRuns > 0 && fateRuns > 0 && lossUp > lossDown + maxOf(0.02, lossDown / 2.0)
    }

    private fun beginCycle(full: Boolean) {
        cycles += 1L
        val mask = (1L shl minOf(fruitless, 3)) - 1L
        skip = !full || (fruitless > 0 && (cycles and mask) != 0L)
        val slot = cyc[Math.floorMod(cycles, 4L).toInt()]
        slot.reset(
            n = cycles,
            id = (1L + Math.floorMod(cycles, 255L)).toInt(),
            full = !skip
        )
    }

    private fun judgeCycle(c: CycleFate) {
        if (!c.full || c.n < since || mode != Mode.PROBE_BW) return
        sumCruise = sumCruise * 0.75 + c.cruiseNanos * 1e-9
        val l = DoubleArray(3)
        val sd = DoubleArray(3)
        for (k in 0..2) {
            sum[k].delivered = sum[k].delivered * 0.75 + c.fate[k].delivered
            sum[k].lost = sum[k].lost * 0.75 + c.fate[k].lost
        }
        for (k in 0..2) {
            val total = sum[k].delivered + sum[k].lost
            val n = total / mss.toDouble()
            if (n < KNEE_PACKETS || sumCruise <= 0.0) return
            l[k] = sum[k].lost / total
            sd[k] = sqrt(l[k] * (1.0 - l[k]) / n)
        }
        val gain = PROBE_BW_GAINS[0]
        val over = l[1] - l[0] > maxOf(0.02, 2.0 * hypot(sd[1], sd[0]))
        val extra = (gain * (1.0 - l[2]) - (1.0 - l[1])) / (gain - 1.0)
        val doubt = 2.0 * hypot(gain * sd[2], sd[1]) / (gain - 1.0)
        val halfPass = (1.0 - l[0]) / 2.0
        val room = extra - doubt > halfPass
        val none = extra + doubt < halfPass
        val deliveredRate = sum[1].delivered / sumCruise

        fun again() {
            for (f in sum) f.reset()
            sumCruise = 0.0
            since = cycles + 1L
        }

        when {
            over && (none || raised) -> {
                if (raised) {
                    kneeWait = minOf(2 * maxOf(kneeWait, 1), 64)
                }
                raised = false
                setKnee(deliveredRate)
            }
            over -> {
                // Inconclusive probe extra: wait for further cycle evidence.
            }
            knee > 0.0 && (room || raised) -> {
                fruitless = 0
                if (raised) {
                    raised = false
                    kneeWait = 1
                    if (kneeStep >= gain - 1.0) {
                        knee = 0.0
                        return
                    }
                }
                if (!room) return
                kneeClean += 1
                if (kneeClean < kneeWait) return
                knee *= (1.0 + kneeStep)
                kneeStep = minOf(2.0 * kneeStep, gain - 1.0)
                bw.reset(round, knee)
                raised = true
                kneeClean = 0
                again()
            }
            none -> {
                fruitless += 1
                kneeClean = 0
            }
            room -> {
                fruitless = 0
            }
        }
    }

    private fun setKnee(v: Double) {
        knee = v
        bw.reset(round, v)
        kneeStep = 1.0 / 32.0
        kneeClean = 0
        fruitless = 0
        for (f in sum) f.reset()
        sumCruise = 0.0
        since = cycles + 1L
    }

    private fun overrun() {
        if (mode != Mode.STARTUP || hold || lossRounds < LOSS_ROUNDS_OVER) return
        val hi = maxOf(lastRound, prevRound)
        val lo = minOf(lastRound, prevRound)
        if (lo <= 0.0 || lo < ALIKE_SHARE * hi) return
        if (hi < bw.maxValue) {
            bw.reset(round, hi)
        }
        filled = true
    }

    private fun pastLine(f: PhaseFate): Boolean {
        if (fateRuns == 0 || congested || mss <= 0) {
            return f.lost > f.delivered
        }
        val n = ((f.delivered + f.lost) / mss.toDouble() + 0.5).toInt()
        val k = (f.lost / mss.toDouble() + 0.5).toInt()
        val edge = 1.0 / (n + 2).toDouble()
        return CCChance.tooMany(n, k, lossDown.coerceIn(edge, 1.0 - edge))
    }

    private fun againOnLine(d: PhaseFate) {
        if (mode != Mode.DRAIN || mss <= 0) return
        fun count(f: PhaseFate): Pair<Int, Int> =
            ((f.delivered + f.lost) / mss.toDouble() + 0.5).toInt() to (f.lost / mss.toDouble() + 0.5).toInt()

        val (n, dLost) = count(d)
        val (tn, tk) = count(topFate)
        val early = PhaseFate().apply {
            delivered = maxOf(0.0, startFate.delivered - topFate.delivered)
            lost = maxOf(0.0, startFate.lost - topFate.lost)
        }
        val (en, ek) = count(early)
        when {
            CCChance.moreThan(tn, tk, n, dLost) < CCChance.LOSS_ALARM ||
                CCChance.moreThan(tn, tk, en, ek) < CCChance.LOSS_ALARM -> {
                val v = bw.maxValue
                if (v > 0.0 && bdp(PROBE_BW_GAINS[1]) >= (KNEE_PACKETS * mss).toInt()) {
                    setKnee(v)
                }
            }
            dLost > 0 -> {
                val totalN = tn + en + n
                if (totalN > 0) {
                    lossDown = (tk + ek + dLost).toDouble() / totalN.toDouble()
                }
                filled = false
                fullBw = 0.0
                fullBwRounds = 0
                lossRounds = 0
                inflatedRound = 0
                enterStartup()
            }
        }
    }

    // --- Careful Resume (`cc/resume.go`) ---

    internal fun crStart(r: CCResume) {
        if (r.bandwidth <= 0.0 || r.minRttNanos <= 0L || cr.state != CRState.OFF) return
        cr.state = CRState.RECON
        cr.hint = r
        cr.outcome = "waiting"
        cr.sent = 0.0
        cr.fate.reset()
        cr.maxRttNanos = 0L
    }

    internal fun crCheck(nowNanos: Long, waiting: Int) {
        when (cr.state) {
            CRState.RECON -> {
                val hint = cr.hint ?: return
                if (minRTTNanos == 0L || waiting <= initCwnd) return
                val lo = (hint.minRttNanos.toDouble() * CR_RTT_LOW).toLong()
                val hi = (hint.minRttNanos.toDouble() * CR_RTT_HIGH).toLong()
                if (minRTTNanos < lo || minRTTNanos > hi) {
                    cr.state = CRState.DONE
                    cr.outcome = "not used: the round trip differs"
                    return
                }
                jump(hint, minRTTNanos)
                cr.state = CRState.UNVALIDATED
                cr.untilNanos = nowNanos + minRTTNanos
                cr.jumpedAtNanos = nowNanos
                cr.outcome = "jumped"
            }
            CRState.UNVALIDATED -> {
                if (nowNanos >= cr.untilNanos) {
                    cr.state = CRState.VALIDATING
                    crJudge()
                }
            }
            else -> {}
        }
    }

    internal fun crFate(delivered: Double, lost: Double) {
        cr.fate.lost += lost
        cr.fate.delivered += delivered
        crJudge()
    }

    private fun crJudge() {
        val hint = cr.hint ?: return
        val total = cr.fate.lost + cr.fate.delivered
        if (cr.state != CRState.VALIDATING || total < cr.sent - 0.5 || total == 0.0) return
        val loss = cr.fate.lost / total
        val queue = minRTTNanos > 0L && cr.maxRttNanos > (minRTTNanos.toDouble() * CR_QUEUE_RTT).toLong() + 10_000_000L
        val usual = maxOf(hint.loss, hint.seen)
        if (loss > usual + maxOf(CR_EXCESS_LOSS, usual / 2.0) || queue) {
            val durNanos = maxOf(cr.untilNanos - cr.jumpedAtNanos, minRTTNanos)
            val durSec = maxOf(1e-6, durNanos * 1e-9)
            retreat(CR_RETREAT_SHARE * cr.fate.delivered / durSec)
            cr.outcome = "retreated"
        } else {
            resumeStartup(hint.bandwidth)
            cr.outcome = "validated"
        }
        cr.state = CRState.DONE
    }

    internal fun crRTT(rttNanos: Long) {
        if (cr.state == CRState.UNVALIDATED || cr.state == CRState.VALIDATING) {
            if (rttNanos > cr.maxRttNanos) cr.maxRttNanos = rttNanos
        }
    }

    private fun jump(r: CCResume, rttNanos: Long) {
        bw.update(round, CR_RETREAT_SHARE * r.bandwidth)
        if (minRTTNanos == 0L || rttNanos < minRTTNanos) {
            minRTTNanos = rttNanos
        }
        if (r.loss > 0.0 && fateRuns == 0) {
            lossDown = r.loss
            fateRuns = 1
        }
        mode = Mode.STARTUP
        pacingGain = 1.0
        cwndGain = 2.0
        hold = true
    }

    private fun resumeStartup(ceil: Double) {
        mode = Mode.STARTUP
        pacingGain = HIGH_GAIN
        cwndGain = HIGH_GAIN
        fullBw = 0.0
        fullBwRounds = 0
        inflatedRound = 0
        hold = false
        ceiling = ceil
    }

    private fun retreat(rate: Double) {
        bw.reset(round, if (rate > 0.0) rate else 0.0)
        enterStartup()
        fullBw = 0.0
        fullBwRounds = 0
        inflatedRound = 0
        filled = false
        hold = false
        ceiling = 0.0
    }

    fun lossFactor(): Double {
        if (fateRuns < 1 || congested || lossDown >= 1.0) return 1.0
        return 1.0 / (1.0 - lossDown)
    }

    private fun checkFullPipe(rs: RateSample) {
        if (filled || hold || rs.appLimited) return
        if (ceiling > 0.0 && bw.maxValue >= CR_CEILING * ceiling) {
            filled = true
            return
        }
        val cur = bw.maxValue
        if (cur >= fullBw * 1.25) {
            fullBw = cur
            fullBwRounds = 0
            return
        }
        fullBwRounds += 1
        if (fullBwRounds >= 3) {
            filled = true
        }
    }

    private fun enterProbeBW(nowNanos: Long) {
        mode = Mode.PROBE_BW
        cwndGain = 2.0
        cycleIdx = 2 + Random.nextInt(6)
        beginCycle(false)
        pacingGain = PROBE_BW_GAINS[cycleIdx]
        cycleAtNanos = nowNanos
    }

    private fun advanceCycle(nowNanos: Long, inflight: Int) {
        val elapsed = (nowNanos - cycleAtNanos) > minRTTNanos
        when {
            pacingGain > 1.0 -> if (!elapsed || inflight < bdp(1.25)) return
            pacingGain < 1.0 -> if (!elapsed && inflight > bdp()) return
            else -> if (!elapsed) return
        }
        if (pacingGain == 1.0) {
            cyc[Math.floorMod(cycles, 4L).toInt()].cruiseNanos += maxOf(0L, nowNanos - cycleAtNanos)
        }
        cycleIdx = (cycleIdx + 1) % PROBE_BW_GAINS.size
        when (cycleIdx) {
            0 -> beginCycle(true)
            2 -> {
                judgeCycle(cyc[Math.floorMod(cycles - 1L, 4L).toInt()])
                if (!skip) {
                    queues = qProbeNanos > keepNanos()
                    qProbeNanos = 0L
                }
            }
        }
        pacingGain = PROBE_BW_GAINS[cycleIdx]
        if (skip && cycleIdx < 2) {
            pacingGain = 1.0
        }
        cycleAtNanos = nowNanos
    }

    fun bdp(gain: Double = 1.0): Int {
        val curBw = bw.maxValue
        if (curBw <= 0.0 || minRTTNanos <= 0L) return initCwnd
        return (gain * curBw * (minRTTNanos * 1e-9)).toInt()
    }

    fun cwnd(): Int {
        if (mode == Mode.PROBE_RTT) {
            return maxOf(MIN_CWND_PACKETS * mss, bdp(0.5))
        }
        var w = (bdp(cwndGain).toDouble() * lossFactor()).toInt() + 3 * mss
        if (bw.maxValue <= 0.0 || (!pathSampled && w < initCwnd)) {
            w = initCwnd
        }
        return maxOf(MIN_CWND_PACKETS * mss, w)
    }

    fun keepNanos(): Long = gapMeanNanos + 2L * gapDevNanos

    fun gap(dNanos: Long) {
        if (dNanos <= 0L) return
        if (gapMeanNanos == 0L) {
            gapMeanNanos = dNanos
            gapDevNanos = dNanos / 2L
            return
        }
        gapDevNanos += (abs(gapMeanNanos - dNanos) - gapDevNanos) / 4L
        gapMeanNanos += (dNanos - gapMeanNanos) / 8L
    }

    private fun gain(): Double {
        var g = pacingGain
        if (mode == Mode.PROBE_BW && g == 1.0 && minRTTNanos > 0L && queues && knee == 0.0) {
            val delta = (keepNanos() - qLastNanos).toDouble() / minRTTNanos.toDouble()
            g += delta.coerceIn(0.0, PROBE_BW_GAINS[0] - 1.0)
        }
        return g
    }

    fun pacingRate(srttNanos: Long): Double {
        val rttSec = (if (srttNanos > 0L) srttNanos else INITIAL_RTT_NANOS) * 1e-9
        var floor = (MIN_CWND_PACKETS * mss).toDouble() / rttSec
        val initial = pacingGain * initCwnd.toDouble() / rttSec
        val curBw = bw.maxValue
        if (curBw > 0.0) {
            if (!filled) {
                floor = maxOf(floor, initial)
            }
            return maxOf(gain() * curBw * lossFactor(), floor)
        }
        return maxOf(initial, floor)
    }
}

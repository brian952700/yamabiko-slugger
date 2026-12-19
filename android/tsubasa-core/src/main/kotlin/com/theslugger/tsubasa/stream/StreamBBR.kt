package com.theslugger.tsubasa.stream

import kotlin.math.hypot
import kotlin.math.sqrt
import kotlin.random.Random

/**
 * `rc.3` BBR congestion controller with:
 * - Uncapped random-loss compensation (`1 / (1 - lossDown)`)
 * - Cycle-matched `knee` policer/limiter detection & exponential probing (`judgeCycle`)
 * - `probeRTTMin` + `stale && appLimited` standing-queue immunity
 * - Startup policer `overrun()` reset
 * - Yamabiko 5G cellular slow-start anti-jitter guard (`!rs.appLimited && roundDelivered >= 4 * mss`)
 *
 * Bit-for-bit aligned with `tsubasa/internal/stream/bbr.go` (`rc.3`) + Yamabiko 5G guard.
 */
internal class StreamBBR(mssRaw: Int, nowNanos: Long = System.nanoTime()) {
    enum class Mode(val wireName: String) {
        STARTUP("startup"),
        DRAIN("drain"),
        PROBE_BW("probe-bw"),
        PROBE_RTT("probe-rtt")
    }

    data class RateSample(
        var rate: Double = 0.0,         // bytes/sec
        var priorDelivered: Long = 0L,
        var appLimited: Boolean = false,
        var rtt: Double = 0.0           // seconds
    )

    internal class PhaseFate {
        var delivered: Double = 0.0
        var lost: Double = 0.0

        fun reset() {
            delivered = 0.0
            lost = 0.0
        }
    }

    internal class CycleFate {
        var n: Long = 0L
        var id: Int = 0
        var full: Boolean = false
        var cruiseSec: Double = 0.0
        val fate = Array(3) { PhaseFate() }

        fun reset(n: Long, id: Int, full: Boolean) {
            this.n = n
            this.id = id
            this.full = full
            this.cruiseSec = 0.0
            for (f in fate) f.reset()
        }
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

        private const val HIGH_GAIN = 2.885
        private const val LOSS_ROUND_PACKETS = 32
        private const val LOSS_ROUNDS_OVER = 2
        private const val ALIKE_SHARE = 0.6
        private const val STARTUP_QUEUE_RTT = 1.25
        private const val CSS_GAIN = 1.0 + (2.885 - 1.0) / 4.0
        private const val STARTUP_QUEUE_ROUNDS = 3
        private const val BW_ROUNDS = 10
        private const val MIN_RTT_WINDOW_SECONDS = 10.0
        private const val PROBE_RTT_NANOS = 200_000_000L
        const val MIN_CWND_PACKETS = 4
        const val INIT_CWND_PACKETS = 32
        private const val KNEE_PACKETS = 30.0
        private const val FATE_MIN_BYTES = (64 shl 10).toDouble()
        private val PROBE_BW_GAINS = doubleArrayOf(1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0)
    }

    val mss: Int = maxOf(256, mssRaw)
    val initCwnd: Int = INIT_CWND_PACKETS * mss

    var mode: Mode = Mode.STARTUP
        private set
    private var pacingGain = HIGH_GAIN
    private var cwndGain = HIGH_GAIN

    private val bw = MaxFilter()
    var minRTT: Double = 0.0
        private set
    private var minAtNanos = nowNanos

    var round: Long = 0L
        private set
    private var nextRoundAt: Long = 0L
    private var fullBw: Double = 0.0
    private var fullBwRounds: Int = 0
    var filled: Boolean = false
        private set
    private var pathSampled: Boolean = false
    private var cycleIdx: Int = 2
    private var cycleAtNanos = nowNanos
    private var probeRTTUntilNanos: Long? = null
    private var probeRTTFrom: Long = 0L
    private var probeRTTMin: Double = 0.0

    private var roundMinRTT: Double = 0.0
    private var inflatedRound: Int = 0
    internal var hold: Boolean = false
    internal var ceiling: Double = 0.0

    // Random vs congestive loss accounting
    private val fate = Array(3) { PhaseFate() }
    var lossDown: Double = 0.0
        private set
    var lossUp: Double = 0.0
        private set
    var fateRuns: Int = 0
        private set
    private var cruiseRuns: Int = 0
    private var congested: Boolean = false

    // Cycle-matched `knee` limiter detection (`bbr.go:59-70, 341-497`)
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

    // Startup policer overrun detection (`bbr.go:76-80, 513-525`)
    private val roundFate = PhaseFate()
    private var roundAtNanos: Long? = null
    private var lastRound: Double = 0.0
    private var prevRound: Double = 0.0
    private var lossRounds: Int = 0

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
        if (rs.rtt > 0.0 && (roundMinRTT == 0.0 || rs.rtt < roundMinRTT)) {
            roundMinRTT = rs.rtt
        }
        if (uGE(rs.priorDelivered, nextRoundAt)) {
            round += 1L
            nextRoundAt = delivered
            checkFullPipe(rs)
            checkStartupQueue(rs, roundFate.delivered)
            roundMinRTT = 0.0
            val fDelivered = roundFate.delivered
            val fLost = roundFate.lost
            prevRound = lastRound
            lastRound = 0.0
            val ra = roundAtNanos
            if (ra != null) {
                val dNanos = nowNanos - ra
                if (dNanos > 0L) {
                    lastRound = fDelivered / (dNanos * 1e-9)
                }
            }
            if (fDelivered + fLost >= (LOSS_ROUND_PACKETS * mss).toDouble() && fLost > fDelivered) {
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

        val stale = minRTT > 0.0 && (nowNanos - minAtNanos) * 1e-9 > MIN_RTT_WINDOW_SECONDS
        if (rs.rtt > 0.0) {
            if (minRTT == 0.0 || rs.rtt <= minRTT || (stale && rs.appLimited && mode != Mode.PROBE_RTT)) {
                minRTT = rs.rtt
                minAtNanos = nowNanos
            }
            if (mode == Mode.PROBE_RTT && probeRTTUntilNanos != null && (probeRTTMin == 0.0 || rs.rtt < probeRTTMin)) {
                probeRTTMin = rs.rtt
            }
        }

        when (mode) {
            Mode.STARTUP -> {
                if (filled) {
                    mode = Mode.DRAIN
                    pacingGain = 1.0 / HIGH_GAIN
                    cwndGain = HIGH_GAIN
                }
            }
            Mode.DRAIN -> {
                if (inflight <= bdp()) {
                    enterProbeBW(nowNanos)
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
                    if (probeRTTMin > 0.0) {
                        minRTT = probeRTTMin
                    }
                    minAtNanos = nowNanos
                    if (filled) enterProbeBW(nowNanos) else enterStartup()
                }
            }
        }

        if (mode != Mode.PROBE_RTT && minRTT > 0.0 && (nowNanos - minAtNanos) * 1e-9 > MIN_RTT_WINDOW_SECONDS) {
            mode = Mode.PROBE_RTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntilNanos = null
            probeRTTMin = 0.0
        }
    }

    /**
     * HyStart++ conservative slow-start queue check with Yamabiko's 5G cellular anti-jitter guard:
     * ignores app-limited or tiny (`< 4 * mss`) rounds so radio scheduling jitter on sparse packets
     * never prematurely aborts Startup.
     */
    private fun checkStartupQueue(rs: RateSample, roundDelivered: Double) {
        if (mode != Mode.STARTUP || filled || hold || minRTT <= 0.0 || roundMinRTT <= 0.0) return
        if (rs.appLimited || roundDelivered < (MIN_CWND_PACKETS * mss).toDouble()) {
            inflatedRound = 0
            pacingGain = HIGH_GAIN
            return
        }
        val limit = minRTT * STARTUP_QUEUE_RTT + 0.002
        if (roundMinRTT > limit) {
            inflatedRound += 1
        } else {
            inflatedRound = 0
        }
        if (inflatedRound >= STARTUP_QUEUE_ROUNDS) {
            filled = true
        } else if (inflatedRound > 0) {
            pacingGain = CSS_GAIN
        } else {
            pacingGain = HIGH_GAIN
        }
    }

    fun phase(appLimited: Boolean): Int {
        if (appLimited) return 0
        if (mode == Mode.DRAIN) return 0
        if (mode != Mode.PROBE_BW) return PHASE_UNCOUNTED
        if (pacingGain < 1.0) return 0
        if (pacingGain > 1.0) return 2
        return 1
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

    /** Records settled byte fate `(delivered, lost)` under `phase` (`bbr.go:294`). */
    fun fateOf(phase: Int, delivered: Double, lost: Double) {
        roundFate.lost += lost
        roundFate.delivered += delivered
        if (phase !in 0..2) return
        fate[phase].lost += lost
        fate[phase].delivered += delivered
        foldFate()
    }

    /** Packet-granular convenience overload for unit tests. */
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

    fun undoLost(phase: Int, bytes: Int) {
        if (bytes <= 0) return
        val b = bytes.toDouble()
        val roundUndo = minOf(roundFate.lost, b)
        roundFate.lost -= roundUndo
        roundFate.delivered += roundUndo
        if (phase !in 0..2) return
        val bucket = fate[phase]
        val bucketUndo = minOf(bucket.lost, b)
        bucket.lost -= bucketUndo
        bucket.delivered += bucketUndo
        val rem = b - bucketUndo
        if (rem > 0.0) {
            if (phase == 0 && fateRuns > 0) {
                val scale = if (fateRuns == 1) 1.0 else 0.25
                lossDown = maxOf(0.0, lossDown - (rem / FATE_MIN_BYTES) * scale)
            } else if (phase == 1 && cruiseRuns > 0) {
                val scale = if (cruiseRuns == 1) 1.0 else 0.25
                lossUp = maxOf(0.0, lossUp - (rem / FATE_MIN_BYTES) * scale)
            }
        }
        congested = cruiseRuns > 0 && fateRuns > 0 && lossUp > lossDown + maxOf(0.02, lossDown / 2.0)
    }

    private fun foldFate() {
        val d = fate[0]
        if (d.delivered + d.lost >= FATE_MIN_BYTES) {
            val ld = d.lost / (d.delivered + d.lost)
            lossDown = if (fateRuns == 0) ld else lossDown + (ld - lossDown) / 4.0
            fateRuns += 1
            d.reset()
        }
        val u = fate[1]
        if (u.delivered + u.lost >= FATE_MIN_BYTES) {
            val lu = u.lost / (u.delivered + u.lost)
            lossUp = if (cruiseRuns == 0) lu else lossUp + (lu - lossUp) / 4.0
            cruiseRuns += 1
            u.reset()
        }
        fate[2].reset()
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

    /** Detects a policer/limiter knee within gain cycles and probes upward cleanly (`bbr.go:428`). */
    private fun judgeCycle(c: CycleFate) {
        if (!c.full || c.n < since || mode != Mode.PROBE_BW) return
        sumCruise = sumCruise * 0.75 + c.cruiseSec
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
                knee = deliveredRate
                bw.reset(round, knee)
                if (raised) {
                    kneeWait = minOf(2 * maxOf(kneeWait, 1), 64)
                }
                raised = false
                kneeStep = 1.0 / 32.0
                kneeClean = 0
                fruitless = 0
                again()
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

    /** Uncapped random-loss compensation (`bbr.go:542`). */
    fun lossFactor(): Double {
        if (fateRuns < 1 || congested || lossDown >= 1.0) return 1.0
        return 1.0 / (1.0 - lossDown)
    }

    private fun checkFullPipe(rs: RateSample) {
        if (filled || hold || rs.appLimited) return
        if (ceiling > 0.0 && bw.maxValue >= 0.9 * ceiling) {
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
        val elapsed = (nowNanos - cycleAtNanos) * 1e-9 > minRTT
        when {
            pacingGain > 1.0 -> if (!elapsed || inflight < bdp(1.25)) return
            pacingGain < 1.0 -> if (!elapsed && inflight > bdp()) return
            else -> if (!elapsed) return
        }
        if (pacingGain == 1.0) {
            cyc[Math.floorMod(cycles, 4L).toInt()].cruiseSec += maxOf(0.0, (nowNanos - cycleAtNanos) * 1e-9)
        }
        cycleIdx = (cycleIdx + 1) % PROBE_BW_GAINS.size
        when (cycleIdx) {
            0 -> beginCycle(true)
            2 -> judgeCycle(cyc[Math.floorMod(cycles - 1L, 4L).toInt()])
        }
        pacingGain = PROBE_BW_GAINS[cycleIdx]
        if (skip && cycleIdx < 2) {
            pacingGain = 1.0
        }
        cycleAtNanos = nowNanos
    }

    fun bdp(gain: Double = 1.0): Int {
        val curBw = bw.maxValue
        if (curBw <= 0.0 || minRTT <= 0.0) return initCwnd
        return (gain * curBw * minRTT).toInt()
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

    fun pacingRate(srtt: Double): Double {
        val rtt = if (srtt > 0.0) srtt else 0.100
        var floor = (MIN_CWND_PACKETS * mss).toDouble() / rtt
        val initial = pacingGain * initCwnd.toDouble() / rtt
        val curBw = bw.maxValue
        if (curBw > 0.0) {
            if (!filled) {
                floor = maxOf(floor, initial)
            }
            return maxOf(pacingGain * curBw * lossFactor(), floor)
        }
        return maxOf(initial, floor)
    }
}

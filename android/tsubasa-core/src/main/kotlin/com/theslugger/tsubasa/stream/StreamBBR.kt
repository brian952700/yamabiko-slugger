package com.theslugger.tsubasa.stream

import kotlin.random.Random

/**
 * BBR congestion controller with HyStart++ queue exit and random-loss compensation,
 * matching `tsubasa/internal/stream/bbr.go` and Swift `StreamBBR` bit-for-bit.
 */
internal class StreamBBR(mssRaw: Int, nowNanos: Long = System.nanoTime()) {
    enum class Mode {
        STARTUP,
        DRAIN,
        PROBE_BW,
        PROBE_RTT
    }

    data class RateSample(
        var rate: Double = 0.0,         // bytes/sec
        var priorDelivered: Long = 0L,
        var appLimited: Boolean = false,
        var rtt: Double = 0.0           // seconds
    )

    private class PhaseFate {
        var delivered: Double = 0.0
        var lost: Double = 0.0
    }

    private class MaxFilter {
        private class Slot {
            var round: Long = 0L
            var value: Double = 0.0
            var set: Boolean = false
        }

        private val slots = Array(10) { Slot() }
        var maxValue: Double = 0.0
            private set

        fun update(round: Long, value: Double) {
            val idx = Math.floorMod(round, 10L).toInt()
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
                if (s.set && uLT(round - s.round, 10L) && s.value > m) {
                    m = s.value
                }
            }
            maxValue = m
        }
    }

    companion object {
        const val PHASE_UNCOUNTED = 3

        private const val HIGH_GAIN = 2.885
        private const val MAX_RANDOM_LOSS = 0.30
        private const val STARTUP_QUEUE_RTT = 1.25
        private const val CSS_GAIN = 1.0 + (2.885 - 1.0) / 4.0
        private const val STARTUP_QUEUE_ROUNDS = 3
        private const val MIN_RTT_WINDOW_SECONDS = 10.0
        private const val PROBE_RTT_NANOS = 200_000_000L
        private const val MIN_CWND_PACKETS = 4
        private const val INIT_CWND_PACKETS = 32
        private val PROBE_BW_GAINS = doubleArrayOf(1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0)
    }

    private val mss = maxOf(256, mssRaw)
    private val initCwnd = INIT_CWND_PACKETS * mss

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
    private var probeRTTRound: Boolean = false

    private var roundMinRTT: Double = 0.0
    private var inflatedRound: Int = 0

    private val fate = Array(3) { PhaseFate() }
    var lossDown: Double = 0.0
        private set
    private var lossUp: Double = 0.0
    var fateRuns: Int = 0
        private set
    private var cruiseRuns: Int = 0
    private var congested: Boolean = false

    init {
        enterStartup()
    }

    val bandwidth: Double get() = bw.maxValue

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
            checkStartupQueue()
            roundMinRTT = 0.0
        }
        if (rs.rate > 0.0 && (!rs.appLimited || rs.rate > bw.maxValue)) {
            bw.update(round, rs.rate)
            pathSampled = pathSampled || !rs.appLimited
        }
        if (rs.rtt > 0.0 && (minRTT == 0.0 || rs.rtt <= minRTT || (nowNanos - minAtNanos) * 1e-9 > MIN_RTT_WINDOW_SECONDS)) {
            minRTT = rs.rtt
            minAtNanos = nowNanos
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
                if (until == null && inflight <= MIN_CWND_PACKETS * mss) {
                    probeRTTUntilNanos = nowNanos + PROBE_RTT_NANOS
                    probeRTTRound = false
                    nextRoundAt = delivered
                } else if (until != null) {
                    if (uGE(rs.priorDelivered, nextRoundAt)) {
                        probeRTTRound = true
                    }
                    if (probeRTTRound && (nowNanos - until) > 0L) {
                        minAtNanos = nowNanos
                        if (filled) enterProbeBW(nowNanos) else enterStartup()
                    }
                }
            }
        }

        if (mode != Mode.PROBE_RTT && minRTT > 0.0 && (nowNanos - minAtNanos) * 1e-9 > MIN_RTT_WINDOW_SECONDS) {
            mode = Mode.PROBE_RTT
            pacingGain = 1.0
            cwndGain = 1.0
            probeRTTUntilNanos = null
        }
    }

    private fun checkStartupQueue() {
        if (mode != Mode.STARTUP || filled || minRTT <= 0.0 || roundMinRTT <= 0.0) return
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

    fun fateOf(phase: Int, bytes: Int, lost: Boolean) {
        if (phase !in 0..2) return
        if (lost) {
            fate[phase].lost += bytes.toDouble()
        } else {
            fate[phase].delivered += bytes.toDouble()
        }
        foldFate()
    }

    private fun foldFate() {
        val minBytes = 65536.0
        val d = fate[0]
        if (d.delivered + d.lost >= minBytes) {
            val ld = d.lost / (d.delivered + d.lost)
            lossDown = if (fateRuns == 0) ld else lossDown + (ld - lossDown) / 4.0
            fateRuns += 1
            d.delivered = 0.0
            d.lost = 0.0
        }
        val u = fate[1]
        if (u.delivered + u.lost >= minBytes) {
            val lu = u.lost / (u.delivered + u.lost)
            lossUp = if (cruiseRuns == 0) lu else lossUp + (lu - lossUp) / 4.0
            cruiseRuns += 1
            u.delivered = 0.0
            u.lost = 0.0
        }
        fate[2].delivered = 0.0
        fate[2].lost = 0.0
        congested = cruiseRuns > 0 && fateRuns > 0 && lossUp > lossDown + maxOf(0.02, lossDown / 2.0)
    }

    fun lossFactor(): Double {
        if (fateRuns < 1 || congested) return 1.0
        val p = minOf(lossDown, MAX_RANDOM_LOSS)
        return 1.0 / (1.0 - p)
    }

    private fun checkFullPipe(rs: RateSample) {
        if (filled || rs.appLimited) return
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
        cycleIdx = Random.nextInt(2, PROBE_BW_GAINS.size)
        pacingGain = PROBE_BW_GAINS[cycleIdx]
        cycleAtNanos = nowNanos
    }

    private fun advanceCycle(nowNanos: Long, inflight: Int) {
        val elapsed = (nowNanos - cycleAtNanos) * 1e-9 > minRTT
        when (pacingGain) {
            1.25 -> if (!elapsed || inflight < bdp(1.25)) return
            0.75 -> if (!elapsed && inflight > bdp()) return
            else -> if (!elapsed) return
        }
        cycleIdx = (cycleIdx + 1) % PROBE_BW_GAINS.size
        pacingGain = PROBE_BW_GAINS[cycleIdx]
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

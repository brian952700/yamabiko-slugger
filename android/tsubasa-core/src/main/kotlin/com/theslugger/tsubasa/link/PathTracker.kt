package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import kotlinx.serialization.Serializable
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.roundToInt
import kotlin.math.sqrt

@Serializable
data class PathStat(
    val id: Int,
    val active: Boolean,
    val dead: Boolean,
    val loss: Double? = null,
    val rttMs: Int,
    val sent: Long,
    val received: Long
)

/**
 * Mobile/5G-hardened multi-path selection & liveness tracker matching Swift `PathSet`.
 */
internal class PathSet {
    companion object {
        private const val LOSS_MARGIN_ABS = 0.02
        private const val LOSS_MARGIN_REL = 0.25
        private const val RTT_JOIN_SECONDS = 0.015
        private const val RTT_STAY_SECONDS = 0.025

        // Cellular 5G/CGNAT-safe multi-path pacing (mirrors iOS profile).
        const val DEAD_PACKETS = 12L
        const val DEAD_AFTER_SECONDS = 4.0
        const val PROBE_BUSY_SECONDS = 0.250
        const val PROBE_IDLE_SECONDS = 30.0
        const val PROBE_DEAD_SECONDS = 1.5
        const val PROBE_NEW_SECONDS = 0.200
        const val PROBE_STAGGER_MS = 180L
        const val JOIN_SAMPLES = 24.0

        private const val JOIN_DOUBT = 1.5
        private const val BUSY_FOR_SECONDS = 2.0
        private const val EVAL_EVERY_SECONDS = 0.250
        private const val DATA_SAMPLE_WINDOW_SECONDS = 15.0
        const val STEADY_COOLDOWN_SECONDS = 10.0
    }

    private class PathSend {
        var open = false
        var probeNotBeforeNanos: Long? = null
        var lastProbeNanos: Long? = null
        var ackedSent = 0L
        var sent = 0L
        var lastSendNanos: Long? = null
        var lastDataSendNanos: Long? = null
        var unackedSinceNanos: Long? = null
    }

    private val lock = ReentrantLock()
    private val send = Array(TsubasaCrypto.MAX_PATHS) { PathSend() }.apply { this[0].open = true }
    private var active = intArrayOf(0)
    private var steady = 0
    private var lastSteadySwitchNanos: Long? = null
    private var turn = 0
    private var multi = false
    private val heard = BooleanArray(TsubasaCrypto.MAX_PATHS)
    private var lastEvalNanos: Long? = null
    private var lastDataNanos: Long? = null

    fun openPaths(count: Int, nowNanos: Long = System.nanoTime()) {
        val n = minOf(count, TsubasaCrypto.MAX_PATHS)
        lock.withLock {
            if (n > 1) {
                for (i in 1 until n) {
                    send[i].open = true
                    send[i].probeNotBeforeNanos = nowNanos + i * PROBE_STAGGER_MS * 1_000_000L
                }
                multi = true
            }
        }
    }

    fun allPathsDead(nowNanos: Long = System.nanoTime()): Boolean = lock.withLock {
        var anyOpen = false
        for (s in send) {
            if (!s.open) continue
            anyOpen = true
            if (!deadLocked(s, nowNanos)) return false
        }
        anyOpen
    }

    val isMultipath: Boolean get() = lock.withLock { multi }

    fun pick(): Int = lock.withLock {
        if (active.size == 1) active[0]
        else {
            turn += 1
            active[Math.floorMod(turn, active.size)]
        }
    }

    /**
     * Single lowest-loss / lowest-RTT active path dedicated to `StreamConn`,
     * avoiding cross-path delay jitter that disrupts BBR & reordering detection.
     */
    fun pickSteady(): Int = lock.withLock { steady }

    /**
     * Returns [preferred] if that path is open and not declared dead, falling back
     * to [steady] when [preferred] is unavailable or unresponsive.
     */
    fun resolveStreamPath(preferred: Int, nowNanos: Long = System.nanoTime()): Int = lock.withLock {
        if (preferred in send.indices && send[preferred].open && !deadLocked(send[preferred], nowNanos)) {
            preferred
        } else {
            steady
        }
    }

    fun activeIDs(): IntArray = lock.withLock { active.copyOf() }

    fun noteDataActivity(nowNanos: Long = System.nanoTime()) = lock.withLock {
        lastDataNanos = nowNanos
    }

    fun noteSend(path: Int, nowNanos: Long = System.nanoTime(), isData: Boolean = false) = lock.withLock {
        val s = send[path]
        val prevLast = s.lastSendNanos
        s.sent += 1L
        s.lastSendNanos = nowNanos
        if (isData) s.lastDataSendNanos = nowNanos
        if (s.unackedSinceNanos == null || (prevLast != null && (nowNanos - prevLast) * 1e-9 > BUSY_FOR_SECONDS)) {
            s.unackedSinceNanos = nowNanos
        }
    }

    fun pathHeard(path: Int): Boolean {
        if (path <= 0 || path >= TsubasaCrypto.MAX_PATHS) return false
        return lock.withLock {
            if (heard[path]) return false
            heard[path] = true
            send[path].open = true
            multi = true
            true
        }
    }

    fun wasDead(path: Int, nowNanos: Long = System.nanoTime()): Boolean = lock.withLock {
        deadLocked(send[path], nowNanos)
    }

    fun pathAcked(path: Int, estimators: Array<PathEstimator>, nowNanos: Long = System.nanoTime()) = lock.withLock {
        send[path].ackedSent = send[path].sent
        send[path].unackedSinceNanos = null
        evaluateLocked(estimators, nowNanos)
    }

    fun dueProbes(estimators: Array<PathEstimator>, nowNanos: Long = System.nanoTime()): List<Int> = lock.withLock {
        if (!multi) return emptyList()
        evaluateLocked(estimators, nowNanos)
        val ld = lastDataNanos
        val busy = ld != null && (nowNanos - ld) * 1e-9 < BUSY_FOR_SECONDS

        val due = ArrayList<Int>()
        for (i in send.indices) {
            val s = send[i]
            if (!s.open) continue
            val readyAt = s.probeNotBeforeNanos
            if (readyAt != null && nowNanos < readyAt) continue

            val on = active.contains(i)
            val isInitialProbe = s.lastProbeNanos == null
            // Power-saving idle quiescence: once a standby path has registered via its
            // initial probe, suppress idle & dead-path probes when no data is flowing so
            // mobile 5G/LTE radios can drop into RRC_IDLE.
            if (!busy && !isInitialProbe) continue

            val every = when {
                deadLocked(s, nowNanos) -> PROBE_DEAD_SECONDS
                busy && !on && estimators[i].lossSamples() < JOIN_SAMPLES -> PROBE_NEW_SECONDS
                busy -> PROBE_BUSY_SECONDS
                else -> PROBE_IDLE_SECONDS
            }

            var last = s.lastProbeNanos
            if (on) {
                val ls = s.lastSendNanos
                if (ls != null && (last == null || ls > last)) last = ls
            }
            if (last == null || (nowNanos - last) * 1e-9 >= every) {
                s.lastProbeNanos = nowNanos
                due.add(i)
            }
        }
        due
    }

    fun snapshot(estimators: Array<PathEstimator>, recvCounts: LongArray, nowNanos: Long = System.nanoTime()): List<PathStat> =
        lock.withLock {
            val out = ArrayList<PathStat>()
            for (i in send.indices) {
                val s = send[i]
                if (!s.open) continue
                val (loss, known) = estimators[i].loss()
                val minRttMs = (estimators[i].minRTTSeconds() * 1000.0).roundToInt()
                out.add(
                    PathStat(
                        id = i,
                        active = active.contains(i),
                        dead = deadLocked(s, nowNanos),
                        loss = if (known) loss else null,
                        rttMs = minRttMs,
                        sent = s.sent,
                        received = recvCounts[i]
                    )
                )
            }
            out
        }

    private data class Candidate(
        val id: Int,
        val loss: Double,
        val n: Double,
        val known: Boolean,
        val rtt: Double,
        val dead: Boolean,
        val hasData: Boolean
    ) {
        val atBest: Double
            get() = if (n > 0.0) loss - JOIN_DOUBT * sqrt(loss * (1.0 - loss) / n) else loss
    }

    private fun deadLocked(s: PathSend, nowNanos: Long): Boolean {
        val since = s.unackedSinceNanos ?: return false
        return (s.sent - s.ackedSent) >= DEAD_PACKETS && (nowNanos - since) * 1e-9 > DEAD_AFTER_SECONDS
    }

    private fun hasRecentDataLocked(s: PathSend, nowNanos: Long): Boolean {
        val lds = s.lastDataSendNanos ?: return false
        return (nowNanos - lds) * 1e-9 < DATA_SAMPLE_WINDOW_SECONDS
    }

    private fun evaluateLocked(estimators: Array<PathEstimator>, nowNanos: Long) {
        if (!multi) return
        val ld = lastDataNanos ?: return
        if ((nowNanos - ld) * 1e-9 >= BUSY_FOR_SECONDS) return
        val le = lastEvalNanos
        if (le != null && (nowNanos - le) * 1e-9 < EVAL_EVERY_SECONDS) return
        lastEvalNanos = nowNanos

        val cands = ArrayList<Candidate>()
        for (i in send.indices) {
            if (!send[i].open) continue
            val (loss, lossKnown) = estimators[i].loss()
            val samples = estimators[i].lossSamples()
            cands.add(
                Candidate(
                    id = i,
                    loss = loss,
                    n = samples,
                    known = lossKnown && samples >= JOIN_SAMPLES,
                    rtt = estimators[i].minRTTSeconds(),
                    dead = deadLocked(send[i], nowNanos),
                    hasData = hasRecentDataLocked(send[i], nowNanos)
                )
            )
        }
        active = choose(cands, active)
        steadyLocked(cands, nowNanos)
    }

    private fun steadyLocked(cands: List<Candidate>, nowNanos: Long) {
        val cur = cands.firstOrNull { it.id == steady }
        val curDead = cur?.dead ?: true
        if (!curDead) {
            if (active.contains(steady)) return
            val lastSw = lastSteadySwitchNanos
            if (lastSw != null && (nowNanos - lastSw) * 1e-9 < STEADY_COOLDOWN_SECONDS) {
                return
            }
        }
        // Never allow a keepalive-only (no data samples) path to evict a live data-carrying steady path.
        val requireData = !curDead && (cur?.hasData == true)
        var best = -1
        var bestCand: Candidate? = null
        for (c in cands) {
            if (!active.contains(c.id) || c.dead || !c.known) continue
            if (requireData && !c.hasData) continue
            val prev = bestCand
            val isBetter = prev == null ||
                (c.hasData != prev.hasData && c.hasData) ||
                (c.hasData == prev.hasData && (c.loss < prev.loss || (c.loss == prev.loss && c.rtt < prev.rtt)))
            if (isBetter) {
                best = c.id
                bestCand = c
            }
        }
        if (best < 0) {
            if (requireData) return
            best = cands.firstOrNull { active.contains(it.id) && !it.dead }?.id ?: active[0]
        }
        if (best != steady) {
            steady = best
            lastSteadySwitchNanos = nowNanos
        }
    }

    private fun choose(cands: List<Candidate>, current: IntArray): IntArray {
        val measured = cands.filter { it.known && !it.dead }.sortedWith(
            compareBy<Candidate>({ it.loss }, { it.rtt }, { it.id })
        )
        if (measured.isEmpty()) {
            val keep = cands.filter { !it.dead && current.contains(it.id) }.map { it.id }
            if (keep.isNotEmpty()) return keep.toIntArray()
            val firstAlive = cands.firstOrNull { !it.dead }
            if (firstAlive != null) return intArrayOf(firstAlive.id)
            return current
        }
        // Compare data-carrying paths against the best data-carrying path so idle 46B keepalive
        // paths (0% loss) never evict a live path carrying real data traffic.
        val dataBest = measured.firstOrNull { it.hasData }
        val best = measured[0]
        val out = ArrayList<Int>()
        out.add(best.id)
        for (i in 1 until measured.size) {
            val c = measured[i]
            val isCur = current.contains(c.id)
            val ref = if (c.hasData && dataBest != null) dataBest else best
            val refMargin = maxOf(LOSS_MARGIN_ABS, LOSS_MARGIN_REL * ref.loss)
            val lossLimit = if (isCur) 2.0 * refMargin else refMargin
            val rttLimit = if (isCur) RTT_STAY_SECONDS else RTT_JOIN_SECONDS
            if (c.id == ref.id || (c.atBest <= ref.loss + lossLimit && c.rtt <= ref.rtt + rttLimit)) {
                out.add(c.id)
            }
        }
        if (dataBest == null) {
            for (c in cands) {
                if (c.hasData && !c.dead && current.contains(c.id) && !out.contains(c.id)) {
                    out.add(c.id)
                }
            }
        }
        out.sort()
        return out.toIntArray()
    }
}

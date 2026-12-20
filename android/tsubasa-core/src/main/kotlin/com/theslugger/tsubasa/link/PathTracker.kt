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
 * Multi-path selection & liveness tracker matching upstream `tsubasa/link/paths.go`.
 */
internal class PathSet {
    companion object {
        internal const val LOSS_MARGIN_ABS = 0.02
        internal const val LOSS_MARGIN_REL = 0.25
        internal const val RTT_JOIN_SECONDS = 0.015
        internal const val RTT_STAY_SECONDS = 0.025

        const val DEAD_PACKETS = 30L
        const val DEAD_AFTER_SECONDS = 2.0
        const val PROBE_BUSY_SECONDS = 0.100
        const val PROBE_IDLE_SECONDS = 30.0
        const val PROBE_DEAD_SECONDS = 1.0
        const val PROBE_NEW_SECONDS = 0.050
        const val PROBE_SLACK_SECONDS = 0.003
        const val JOIN_SAMPLES = 60.0

        private const val JOIN_DOUBT = 1.5
        private const val BUSY_FOR_SECONDS = 2.0
        private const val EVAL_EVERY_SECONDS = 0.250

        internal fun lessLoss(la: Double, na: Double, lb: Double, nb: Double): Boolean =
            lb - la > LOSS_MARGIN_ABS / 2.0 + 2.0 * sqrt(la * (1.0 - la) / na + lb * (1.0 - lb) / nb)

        internal fun clearlyBetter(a: Candidate, b: Candidate): Boolean {
            if (a.n < JOIN_SAMPLES || b.n < JOIN_SAMPLES) return false
            if (lessLoss(a.loss, a.n, b.loss, b.n)) return true
            return a.loss <= b.loss + LOSS_MARGIN_ABS / 2.0 && a.rtt + RTT_JOIN_SECONDS < b.rtt
        }
    }

    internal data class Candidate(
        val id: Int,
        val loss: Double,
        val n: Double,
        val known: Boolean,
        val rtt: Double,
        val dead: Boolean
    ) {
        val atBest: Double
            get() = if (n > 0.0) loss - JOIN_DOUBT * sqrt(loss * (1.0 - loss) / n) else loss
    }

    private class PathSend {
        var open = false
        var lastProbeNanos: Long? = null
        var ackedSent = 0L
        var sent = 0L
        var lastSendNanos: Long? = null
        var unackedSinceNanos: Long? = null
    }

    private val lock = ReentrantLock()
    private val send = Array(TsubasaCrypto.MAX_PATHS) { PathSend() }.apply { this[0].open = true }
    private var active = intArrayOf(0)
    private var steady = 0
    private var turn = 0
    private var multi = false
    private val heard = BooleanArray(TsubasaCrypto.MAX_PATHS)
    private var lastEvalNanos: Long? = null
    private var lastDataNanos: Long? = null

    fun openPaths(count: Int) {
        val n = minOf(count, TsubasaCrypto.MAX_PATHS)
        lock.withLock {
            if (n > 1) {
                for (i in 1 until n) {
                    send[i].open = true
                }
                severalLocked()
            }
        }
    }

    private fun severalLocked() {
        if (multi) return
        for (s in send) {
            s.ackedSent = s.sent
            s.unackedSinceNanos = null
        }
        multi = true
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
     * Single steady path dedicated to `StreamConn` (`link/paths.go:pickSteady`):
     * kept while it stays active, else the lowest-loss (then lowest-RTT) active path.
     */
    fun pickSteady(): Int = lock.withLock { steady }

    fun activeIDs(): IntArray = lock.withLock { active.copyOf() }

    fun noteDataActivity(nowNanos: Long = System.nanoTime()) = lock.withLock {
        lastDataNanos = nowNanos
    }

    fun noteSend(path: Int, nowNanos: Long = System.nanoTime()) = lock.withLock {
        val s = send[path]
        val prevLast = s.lastSendNanos
        s.sent += 1L
        s.lastSendNanos = nowNanos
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
            severalLocked()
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

            val on = active.contains(i)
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
            if (last == null || (nowNanos - last) * 1e-9 >= every - PROBE_SLACK_SECONDS) {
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

    private fun deadLocked(s: PathSend, nowNanos: Long): Boolean {
        val since = s.unackedSinceNanos ?: return false
        return (s.sent - s.ackedSent) >= DEAD_PACKETS && (nowNanos - since) * 1e-9 > DEAD_AFTER_SECONDS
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
                    dead = deadLocked(send[i], nowNanos)
                )
            )
        }
        active = choose(cands, active)
        steadyLocked(cands)
    }

    /** Matches upstream `link/paths.go:steadyLocked`. */
    private fun steadyLocked(cands: List<Candidate>) {
        if (active.contains(steady)) return
        var best = active[0]
        var bestCand: Candidate? = null
        for (c in cands) {
            if (!active.contains(c.id) || !c.known) continue
            val bc = bestCand
            if (bc == null || c.loss < bc.loss || (c.loss == bc.loss && c.rtt < bc.rtt)) {
                best = c.id
                bestCand = c
            }
        }
        steady = best
    }

    /** Matches upstream `link/paths.go:choose`. */
    internal fun choose(cands: List<Candidate>, current: IntArray): IntArray {
        val measured = cands.filter { it.known && !it.dead }.sortedWith(
            compareBy<Candidate>({ it.loss }, { it.rtt }, { it.id })
        )
        if (measured.isEmpty()) {
            val keep = cands.filter { !it.dead && current.contains(it.id) }.map { it.id }
            if (keep.isNotEmpty()) return keep.toIntArray()
            val firstAlive = cands.firstOrNull { !it.dead }
            if (firstAlive != null) return intArrayOf(firstAlive.id)
            return current.copyOf()
        }
        val best = measured[0]
        val margin = maxOf(LOSS_MARGIN_ABS, LOSS_MARGIN_REL * best.loss)
        val out = ArrayList<Int>()
        out.add(best.id)
        for (i in 1 until measured.size) {
            val c = measured[i]
            val isCur = current.contains(c.id)
            val lossLimit = if (isCur) 2.0 * margin else margin
            val rttLimit = if (isCur) RTT_STAY_SECONDS else RTT_JOIN_SECONDS
            if (c.atBest <= best.loss + lossLimit && c.rtt <= best.rtt + rttLimit) {
                out.add(c.id)
            }
        }
        out.sort()
        return out.toIntArray()
    }
}

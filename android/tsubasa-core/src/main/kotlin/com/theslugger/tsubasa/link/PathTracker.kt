// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.stream.CCView
import kotlinx.serialization.Serializable
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.ceil
import kotlin.math.ln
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
    val received: Long,
    val asked: Int = 0,
    val questions: Long = 0L,
    val judged: Boolean = false
)

/**
 * Multi-path selection & statistical `10^-6` active-probe failover tracker matching
 * `tsubasa/link/paths.go` (v310.29), while preserving strict **0 Hz** standby-probe
 * idle suppression on mobile.
 */
internal class PathSet {
    companion object {
        internal const val LOSS_MARGIN_ABS = 0.02
        internal const val LOSS_MARGIN_REL = 0.25
        internal const val RTT_JOIN_NANOS = 15_000_000L
        internal const val RTT_STAY_NANOS = 25_000_000L
        internal const val RTT_JOIN_SECONDS = 0.015
        internal const val RTT_STAY_SECONDS = 0.025

        const val REPORT_EVERY_NANOS = 250_000_000L
        const val DEAD_CHANCE = 1e-6
        const val LOSS_IN_MOST = 0.75

        const val PROBE_BUSY_NANOS = 100_000_000L
        const val PROBE_DEAD_NANOS = 1_000_000_000L
        const val PROBE_NEW_NANOS = 10_000_000L
        const val PROBE_SLACK_NANOS = 3_000_000L

        const val JOIN_SAMPLES = 60.0
        const val JUDGE_SAMPLES = 800.0
        private const val JOIN_DOUBT = 1.5
        const val BUSY_FOR_NANOS = 2_000_000_000L
        private const val EVAL_EVERY_NANOS = 250_000_000L
        private const val MIN_ANSWER_WAIT_NANOS = 20_000_000L

        internal fun answerTimeNanos(v: CCView): Long =
            maxOf(v.srttNanos + 4L * v.rttvarNanos, MIN_ANSWER_WAIT_NANOS)

        internal fun lateToDeath(late: Long, answers: Long): Int {
            val miss = (late.toDouble() + 1.0) / (answers.toDouble() + 2.0)
            return maxOf(ceil(ln(DEAD_CHANCE) / ln(minOf(miss, LOSS_IN_MOST))).toInt(), 1)
        }

        internal fun questionsToDeath(out: Way, back: Way): Int {
            val miss = 1.0 - (1.0 - out.loss()) * (1.0 - back.loss())
            return maxOf(ceil(ln(DEAD_CHANCE) / ln(minOf(miss, LOSS_IN_MOST))).toInt(), 1)
        }

        internal fun lessLoss(la: Double, na: Double, lb: Double, nb: Double): Boolean =
            lb - la > LOSS_MARGIN_ABS / 2.0 + 2.0 * sqrt(la * (1.0 - la) / na + lb * (1.0 - lb) / nb)

        internal fun clearlyBetter(a: Candidate, b: Candidate): Boolean {
            var la = a.loss
            var na = a.n
            var lb = b.loss
            var nb = b.n
            if (a.paired && b.paired) {
                la = a.sinceLoss[b.id]
                na = a.sinceN[b.id]
                lb = b.sinceLoss[a.id]
                nb = b.sinceN[a.id]
            }
            if (na < JOIN_SAMPLES || nb < JOIN_SAMPLES) return false
            if (lessLoss(la, na, lb, nb)) return true
            return la <= lb + LOSS_MARGIN_ABS / 2.0 && a.rttNanos + RTT_JOIN_NANOS < b.rttNanos
        }
    }

    internal class Way {
        var lost: Double = 0.0
        var n: Double = 0.0
        var othersLost: Double = 0.0
        var othersN: Double = 0.0

        fun add(mine: Boolean, open: Boolean, lost: Double, n: Double) {
            if (mine) {
                this.lost = lost
                this.n = n
            } else if (open) {
                othersLost += lost
                othersN += n
            }
        }

        fun loss(): Double {
            val others = (othersLost + 1.0) / (othersN + 2.0)
            return maxOf((lost + 2.0 * others) / (n + 2.0), 1.0 / (n + othersN + 2.0))
        }
    }

    internal class Candidate(
        val id: Int,
        var loss: Double,
        val n: Double,
        val known: Boolean,
        val rttNanos: Long,
        val dead: Boolean,
        val judged: Boolean = false,
        val onTrust: Boolean = false,
        val paired: Boolean = false,
        val sinceLoss: DoubleArray = DoubleArray(TsubasaCrypto.MAX_PATHS),
        val sinceN: DoubleArray = DoubleArray(TsubasaCrypto.MAX_PATHS)
    ) {
        constructor(
            id: Int,
            loss: Double,
            n: Double,
            known: Boolean,
            rtt: Double,
            dead: Boolean
        ) : this(id, loss, n, known, (rtt * 1e9).toLong(), dead)

        val atBest: Double
            get() = if (n > 0.0) loss - JOIN_DOUBT * sqrt(loss * (1.0 - loss) / n) else loss

        fun loaded(cost: Double): Candidate {
            val nl = 1.0 - (1.0 - loss) * (1.0 - cost)
            val ns = DoubleArray(sinceLoss.size) { j -> 1.0 - (1.0 - sinceLoss[j]) * (1.0 - cost) }
            return Candidate(id, nl, n, known, rttNanos, dead, judged, onTrust, paired, ns, sinceN)
        }
    }

    internal class PathSend {
        var open = false
        var judged = false
        var lastProbeNanos: Long = 0L
        var hasLastProbe = false
        var asked = 0
        var asks = 0L
        var askedAtNanos = 0L
        var need = 0
        var waitNanos = 0L
        var dead = false
        var answers = 0L
        var late = 0L
        var onTrust = false
        var promised = 0.0

        val sent = AtomicLong(0L)
        val lastSendNanos = AtomicLong(0L)
        val unackedSinceNanos = AtomicLong(0L)
        val reportedAtNanos = AtomicLong(0L)
        val dueFromNanos = AtomicLong(0L)
    }

    internal val lock = ReentrantLock()
    internal val send = Array(TsubasaCrypto.MAX_PATHS) { PathSend() }.apply { this[0].open = true }
    @Volatile private var active = intArrayOf(0)
    private val steady = AtomicInteger(0)
    private val turn = AtomicInteger(0)
    private val multi = AtomicBoolean(false)
    internal val carry = AtomicInteger(0)
    private val judgeOn = AtomicInteger(0)
    private val heard = Array(TsubasaCrypto.MAX_PATHS) { AtomicBoolean(false) }
    internal val timedPaths = AtomicInteger(0)
    internal val everyNanos = AtomicLong(0L)
    private var lastEvalNanos: Long = 0L
    private var hasLastEval = false
    internal val lastDataNanos = AtomicLong(0L)

    @Volatile internal var lossless: Boolean = false
    @Volatile internal var waitMostNanos: Long = 0L

    private var load: Double = 0.0
    private var loadRate: Double = 0.0
    private var rate: Double = 0.0
    private var rateSent: Long = 0L
    private var rateAtNanos: Long = 0L
    private var hasRateAt = false

    val isMultipath: Boolean get() = multi.get()
    val isWatched: Boolean get() = multi.get() || carry.get() > 0

    private fun judgeTarget(): Double {
        val n = judgeOn.get()
        return if (n > 0) n.toDouble() else JUDGE_SAMPLES
    }

    fun setCarry(n: Int) {
        carry.set(maxOf(0, n))
    }

    fun setLossless(mostNanos: Long) {
        lossless = true
        waitMostNanos = mostNanos
    }

    fun lateness(): Pair<Long, Long> = lock.withLock {
        send[0].late to send[0].answers
    }

    fun seedLateness(late: Long, answers: Long) = lock.withLock {
        send[0].late = late
        send[0].answers = answers
    }

    fun openPaths(count: Int): Boolean {
        val n = minOf(count, TsubasaCrypto.MAX_PATHS)
        lock.withLock {
            for (i in 1 until n) {
                send[i].open = true
            }
            if (n > 1) severalLocked()
        }
        return n > 1
    }

    fun openOnePath(onReset: (Int) -> Unit): Int? = lock.withLock {
        for (i in 1 until send.size) {
            if (!send[i].open) {
                resetPathLocked(i, onReset)
                send[i].open = true
                severalLocked()
                return@withLock i
            }
        }
        null
    }

    fun resetPath(path: Int, onReset: (Int) -> Unit) = lock.withLock {
        if (path in send.indices) {
            resetPathLocked(path, onReset)
        }
    }

    private fun resetPathLocked(path: Int, onReset: (Int) -> Unit) {
        val s = send[path]
        s.judged = false
        s.asked = 0
        s.dead = false
        s.hasLastProbe = false
        s.onTrust = false
        s.unackedSinceNanos.set(0L)
        s.reportedAtNanos.set(System.nanoTime())
        s.dueFromNanos.set(0L)
        timedPaths.getAndUpdate { it and (1 shl path).inv() }
        onReset(path)
        val cur = active
        if (cur.contains(path) && cur.size > 1) {
            val next = cur.filter { it != path }.toIntArray()
            active = next
            if (steady.get() == path) {
                steady.set(next[0])
            }
        }
    }

    private fun severalLocked() {
        if (multi.get()) return
        for (s in send) {
            s.unackedSinceNanos.set(0L)
        }
        multi.set(true)
    }

    fun pick(): Int {
        val a = active
        return if (a.size == 1) a[0]
        else a[Math.floorMod(turn.incrementAndGet(), a.size)]
    }

    fun pickSteady(): Int = steady.get()

    /**
     * Returns `(pathIDs, most)` of open, non-dead, timed paths for `StreamConn` multi-path
     * striping (`link/paths.go:StreamPaths`). Under legacy peers (`!cap312`) or before 2+ paths
     * are timed, returns only the single steady path.
     */
    fun streamPaths(cap312: Boolean): Pair<IntArray, Int> {
        val st = pickSteady()
        val timed = timedPaths.get()
        val out = ArrayList<Int>(4)
        if (cap312 && (timed and (timed - 1)) != 0) {
            lock.withLock {
                for (i in send.indices) {
                    val s = send[i]
                    val on = (timed and (1 shl i)) != 0
                    if (i == st && !on && !s.dead) {
                        out.clear()
                        break
                    }
                    if (on && s.open && !s.dead) {
                        out.add(i)
                    }
                }
            }
        }
        if (out.isEmpty()) {
            out.add(st)
        }
        val arr = out.toIntArray()
        val c = carry.get()
        val most = if (c > 0) c else arr.size
        return arr to most
    }

    fun pathBack(path: Int) = lock.withLock {
        if (path in send.indices) {
            val s = send[path]
            s.open = true
            s.asked = 0
            s.dead = false
            s.unackedSinceNanos.set(0L)
            s.dueFromNanos.set(0L)
        }
    }

    fun activeIDs(): IntArray = active.copyOf()

    fun openIDs(): List<Int> = lock.withLock {
        val out = ArrayList<Int>()
        for (i in send.indices) if (send[i].open) out.add(i)
        out
    }

    fun noteDataActivity(nowNanos: Long = System.nanoTime()) {
        lastDataNanos.set(nowNanos)
    }

    fun isBusy(nowNanos: Long = System.nanoTime()): Boolean {
        val ld = lastDataNanos.get()
        return ld != 0L && (nowNanos - ld) < BUSY_FOR_NANOS
    }

    fun noteSend(path: Int, nowNanos: Long = System.nanoTime()) {
        val s = send[path]
        s.sent.incrementAndGet()
        val ev = everyNanos.get()
        if (s.dueFromNanos.get() == 0L && (nowNanos - s.reportedAtNanos.get()) >= ev) {
            s.dueFromNanos.compareAndSet(0L, nowNanos)
        }
        val last = s.lastSendNanos.getAndSet(nowNanos)
        val since = s.unackedSinceNanos.get()
        if (since == 0L) {
            s.unackedSinceNanos.compareAndSet(0L, nowNanos)
        } else if (last != 0L && (nowNanos - last) > BUSY_FOR_NANOS) {
            s.unackedSinceNanos.set(nowNanos)
        }
    }

    fun sentAtNanos(): Long {
        var m = 0L
        for (s in send) {
            val v = s.lastSendNanos.get()
            if (v > m) m = v
        }
        return m
    }

    fun pathHeard(path: Int): Boolean {
        if (path <= 0 || path >= TsubasaCrypto.MAX_PATHS || heard[path].get()) return false
        lock.withLock {
            send[path].open = true
            severalLocked()
        }
        heard[path].set(true)
        return true
    }

    fun deadLocked(i: Int, nowNanos: Long): Boolean {
        val s = send[i]
        if (!s.dead && s.asked > 0 && s.asked >= s.need && (nowNanos - s.askedAtNanos) >= s.waitNanos) {
            s.dead = true
        }
        return s.dead
    }

    fun wasDead(path: Int, nowNanos: Long = System.nanoTime()): Boolean = lock.withLock {
        deadLocked(path, nowNanos)
    }

    fun recordAsked(path: Int, need: Int, waitNanos: Long, nowNanos: Long) = lock.withLock {
        val s = send[path]
        if (s.asked == 0) {
            s.need = need
            s.waitNanos = waitNanos
        } else if (lossless) {
            s.waitNanos = minOf(2L * s.waitNanos, waitMostNanos)
        }
        s.asked += 1
        s.asks += 1L
        s.askedAtNanos = nowNanos
    }

    fun clearAskedOnUntimedReport(path: Int) = lock.withLock {
        send[path].asked = 0
        send[path].dead = false
    }

    fun noteLosslessAnswer(path: Int, lateSample: Boolean) = lock.withLock {
        val s = send[path]
        s.answers += 1L
        if (lateSample) s.late += 1L
    }

    fun pathAcked(path: Int, estimators: Array<PathEstimator>, nowNanos: Long = System.nanoTime()) {
        val s = send[path]
        lock.withLock {
            s.asked = 0
            s.dead = false
        }
        s.unackedSinceNanos.set(0L)
        s.reportedAtNanos.set(nowNanos)
        s.dueFromNanos.set(0L)
        timedPaths.getAndUpdate { it or (1 shl path) }
        evaluatePaths(estimators, nowNanos)
    }

    fun isSilent(nowNanos: Long = System.nanoTime()): Boolean = lock.withLock {
        var anyOpen = false
        for (i in send.indices) {
            if (!send[i].open) continue
            if (!deadLocked(i, nowNanos)) return@withLock false
            anyOpen = true
        }
        anyOpen
    }

    fun allPathsDead(nowNanos: Long = System.nanoTime()): Boolean = isSilent(nowNanos)

    fun isAsking(timed: Boolean): Boolean {
        if (timed) {
            for (s in send) {
                if (s.dueFromNanos.get() != 0L) return true
            }
        }
        return lock.withLock {
            send.any { it.asked > 0 && !it.dead }
        }
    }

    /**
     * Returns `(askPaths, probePaths)`:
     * - `askPaths`: paths needing a `FlagWant` keepalive (late report, unanswered question, or dead path probe)
     * - `probePaths`: multipath standby measurement keepalives (ONLY when `busy`, preserving 0 Hz idle!)
     */
    fun dueProbes(
        timed: Boolean,
        estimators: Array<PathEstimator>,
        questionWaitFor: (Int) -> Long,
        nowNanos: Long = System.nanoTime()
    ): Pair<List<Int>, List<Int>> {
        val ask = ArrayList<Int>()
        val every = everyNanos.get()
        for (i in send.indices) {
            val s = send[i]
            val open: Boolean
            val asked: Int
            val askedAt: Long
            val wait: Long
            val dead: Boolean
            lock.withLock {
                open = s.open
                asked = s.asked
                askedAt = s.askedAtNanos
                wait = s.waitNanos
                dead = deadLocked(i, nowNanos)
            }
            val due = s.dueFromNanos.get()
            when {
                !open -> {}
                dead -> {
                    if (timed && (nowNanos - askedAt) >= PROBE_DEAD_NANOS - PROBE_SLACK_NANOS) {
                        ask.add(i)
                    }
                }
                asked > 0 -> {
                    if ((nowNanos - askedAt) >= wait) {
                        ask.add(i)
                    }
                }
                timed && due != 0L -> {
                    val late = (nowNanos - due) - every
                    if (late >= MIN_ANSWER_WAIT_NANOS) {
                        val w = questionWaitFor(i)
                        if (late >= w) {
                            ask.add(i)
                        }
                    }
                }
            }
        }

        if (!multi.get()) return ask to emptyList()
        evaluatePaths(estimators, nowNanos)

        // 0 Hz REDLINE: Do NOT emit background standby probes while idle (!busy).
        if (!isBusy(nowNanos)) return ask to emptyList()

        val curActive = active
        val probes = ArrayList<Int>()
        val carryLimit = carry.get()
        lock.withLock {
            for (i in send.indices) {
                val s = send[i]
                if (!s.open || deadLocked(i, nowNanos) || ask.contains(i)) continue
                val on = curActive.contains(i)
                val probeEvery = if (!on && (estimators[i].lossSamples() < JOIN_SAMPLES || (carryLimit > 0 && !s.judged))) {
                    PROBE_NEW_NANOS
                } else {
                    PROBE_BUSY_NANOS
                }
                var last = if (s.hasLastProbe) s.lastProbeNanos else 0L
                var hasLast = s.hasLastProbe
                if (on) {
                    val ls = s.lastSendNanos.get()
                    if (ls != 0L && (!hasLast || ls > last)) {
                        last = ls
                        hasLast = true
                    }
                }
                if (!hasLast || (nowNanos - last) >= probeEvery - PROBE_SLACK_NANOS) {
                    s.lastProbeNanos = nowNanos
                    s.hasLastProbe = true
                    probes.add(i)
                }
            }
        }
        return ask to probes
    }

    fun evaluatePaths(estimators: Array<PathEstimator>, nowNanos: Long = System.nanoTime()) {
        if (!multi.get()) return
        if (!isBusy(nowNanos)) return
        lock.withLock {
            if (hasLastEval && (nowNanos - lastEvalNanos) < EVAL_EVERY_NANOS) return
            lastEvalNanos = nowNanos
            hasLastEval = true

            val current = active
            val cands = ArrayList<Candidate>()
            val jt = judgeTarget()
            for (i in send.indices) {
                if (!send[i].open) continue
                val (loss, lossOk) = estimators[i].loss()
                val samples = estimators[i].lossSamples()
                val out = estimators[i].outNanos()
                val known = lossOk && out != null && samples >= JOIN_SAMPLES
                if (estimators[i].lossCounted() >= jt) {
                    send[i].judged = true
                }
                val sinceLoss = DoubleArray(TsubasaCrypto.MAX_PATHS)
                val sinceN = DoubleArray(TsubasaCrypto.MAX_PATHS)
                for (j in send.indices) {
                    if (j != i && send[j].open) {
                        val (sl, sn) = estimators[i].lossSince(j)
                        sinceLoss[j] = sl
                        sinceN[j] = sn
                    }
                }
                cands.add(
                    Candidate(
                        id = i,
                        loss = loss,
                        n = samples,
                        known = known,
                        rttNanos = out ?: 0L,
                        dead = deadLocked(i, nowNanos),
                        judged = send[i].judged,
                        onTrust = send[i].onTrust,
                        paired = true,
                        sinceLoss = sinceLoss,
                        sinceN = sinceN
                    )
                )
            }

            var totalSent = 0L
            for (s in send) totalSent += s.sent.get()
            if (hasRateAt && nowNanos > rateAtNanos) {
                val dt = (nowNanos - rateAtNanos) * 1e-9
                rate += ((totalSent - rateSent).toDouble() / dt - rate) / 4.0
            }
            rateSent = totalSent
            rateAtNanos = nowNanos
            hasRateAt = true

            val next = choose(cands, current, carry.get(), loadNowLocked())
            for (c in cands) {
                val s = send[c.id]
                when {
                    !next.contains(c.id) -> s.onTrust = false
                    !current.contains(c.id) && c.known -> {
                        s.onTrust = true
                        s.promised = c.loss
                        estimators[c.id].mark(c.id)
                    }
                    s.onTrust -> {
                        val (withLoss, n) = estimators[c.id].lossSince(c.id)
                        if (n >= jt) {
                            load = maxOf(1.0 - (1.0 - withLoss) / maxOf(1.0 - s.promised, 1e-9), 0.0)
                            loadRate = rate
                            s.onTrust = false
                        }
                    }
                }
            }
            active = next
            steadyLocked(cands, next)
        }
    }

    private fun loadNowLocked(): Double {
        if (loadRate > 0.0 && rate < loadRate) {
            return load * rate / loadRate
        }
        return load
    }

    private fun steadyLocked(cands: List<Candidate>, next: IntArray) {
        if (next.contains(steady.get())) return
        var best = next[0]
        var bestCand: Candidate? = null
        for (c in cands) {
            if (!next.contains(c.id) || !c.known) continue
            val bc = bestCand
            if (bc == null || c.loss < bc.loss || (c.loss == bc.loss && c.rttNanos < bc.rttNanos)) {
                best = c.id
                bestCand = c
            }
        }
        steady.set(best)
    }

    internal fun choose(
        cands: List<Candidate>,
        current: IntArray,
        carryLimit: Int = 0,
        loadCost: Double = 0.0
    ): IntArray {
        val measured = cands.filter { it.known && !it.dead }.sortedWith(
            compareBy<Candidate>({ it.loss }, { it.rttNanos }, { it.id })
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
        if (carryLimit > 0) {
            val held = ArrayList<Int>()
            for (c in cands) {
                if (!c.known && !c.dead && current.contains(c.id) && held.size < carryLimit) {
                    held.add(c.id)
                }
            }
            return chooseFew(measured, held, current, margin, carryLimit, loadCost)
        }
        val out = ArrayList<Int>()
        out.add(best.id)
        for (i in 1 until measured.size) {
            val c = measured[i]
            val isCur = current.contains(c.id)
            val lossLimit = if (isCur) 2.0 * margin else margin
            val rttLimit = if (isCur) RTT_STAY_NANOS else RTT_JOIN_NANOS
            if (c.atBest <= best.loss + lossLimit && c.rttNanos <= best.rttNanos + rttLimit) {
                out.add(c.id)
            }
        }
        out.sort()
        return out.toIntArray()
    }

    private fun chooseFew(
        measured: List<Candidate>,
        held: List<Int>,
        current: IntArray,
        margin: Double,
        carryRaw: Int,
        loadCost: Double
    ): IntArray {
        val carry = carryRaw - held.size
        val kept = ArrayList<Candidate>()
        val rest = ArrayList<Candidate>()
        for (c in measured) {
            if (current.contains(c.id)) kept.add(c) else rest.add(c)
        }
        while (kept.size > carry && kept.isNotEmpty()) {
            kept.removeAt(kept.size - 1)
        }
        for (c in rest) {
            if (kept.size < carry) {
                if (kept.isEmpty() || (c.atBest <= kept[0].loss + margin && c.rttNanos <= kept[0].rttNanos + RTT_JOIN_NANOS)) {
                    kept.add(c)
                }
                continue
            }
            if (!c.judged || kept.isEmpty()) continue
            var outIdx = -1
            val loaded = c.loaded(loadCost)
            for (i in kept.indices) {
                if (!kept[i].onTrust && clearlyBetter(loaded, kept[i]) &&
                    (outIdx < 0 || kept[i].loss > kept[outIdx].loss ||
                        (kept[i].loss == kept[outIdx].loss && kept[i].rttNanos > kept[outIdx].rttNanos))
                ) {
                    outIdx = i
                }
            }
            if (outIdx >= 0) {
                kept[outIdx] = c
            }
        }
        val out = ArrayList<Int>(held.size + kept.size)
        out.addAll(held)
        for (c in kept) out.add(c.id)
        out.sort()
        return out.toIntArray()
    }

    fun snapshot(
        estimators: Array<PathEstimator>,
        recvCounts: LongArray,
        nowNanos: Long = System.nanoTime()
    ): List<PathStat> = lock.withLock {
        val curActive = active
        val out = ArrayList<PathStat>()
        for (i in send.indices) {
            val s = send[i]
            if (!s.open) continue
            val (loss, known) = estimators[i].loss()
            val minRttMs = (estimators[i].minRTTSeconds() * 1000.0).roundToInt()
            out.add(
                PathStat(
                    id = i,
                    active = curActive.contains(i),
                    dead = deadLocked(i, nowNanos),
                    loss = if (known) loss else null,
                    rttMs = minRttMs,
                    sent = s.sent.get(),
                    received = recvCounts[i],
                    asked = s.asked,
                    questions = s.asks,
                    judged = s.judged
                )
            )
        }
        out
    }
}

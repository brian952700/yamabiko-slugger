package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.ProbeSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * In-band `PROBEREQ` / `PROBE` drop-window calibrator matching Swift `SizeWindowCalibrator`
 * (`discoverMTU = false`, ceiling = `maxWire = 1360`, cooperatively cancellable).
 */
internal class SizeWindowCalibrator(
    maxWireInit: Int = 1360,
    private val sendReq: (Long, List<ProbeSpec>) -> Boolean,
    private val onResult: (DropWindow, Int) -> Unit,
    private val shouldRunPeriodic: () -> Boolean = { true },
    private val log: (String) -> Unit
) {
    companion object {
        private const val REPEAT_COUNT = 3
        private const val ROUND_TIMEOUT_MS = 600L
        private const val INITIAL_DELAY_MS = 2000L
        private const val INTERVAL_MS = 1_800_000L
        private const val MIN_WIRE = 48
        private const val ASK_ATTEMPTS = 5
        private const val RETRY_AFTER_MS = 15_000L
    }

    val maxWire: Int = maxOf(MIN_WIRE, minOf(0xFFFF, maxWireInit))
    private val sizes: List<Int> = listOf(64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1360)
        .map { maxOf(MIN_WIRE, minOf(maxWire, it)) }
        .distinct()
        .sorted()
        .ifEmpty { listOf(MIN_WIRE) }

    private val lock = ReentrantLock()
    private var stopped = false
    private var gen = 0L
    private val pending = HashMap<Long, MutableMap<Int, Int>>()
    private val stopLatch = CountDownLatch(1)
    private var canary = 0
    private var thread: Thread? = null

    fun start() {
        val t = Thread({ runLoop() }, "yamabiko-calib").apply { isDaemon = true }
        lock.withLock {
            if (stopped) return
            thread = t
        }
        t.start()
    }

    fun stop() {
        lock.withLock {
            if (stopped) return
            stopped = true
            pending.clear()
        }
        stopLatch.countDown()
    }

    fun onProbe(probeGen: Long, size: Int) {
        lock.withLock {
            if (stopped) return
            val map = pending[probeGen] ?: return
            map[size] = (map[size] ?: 0) + 1
        }
    }

    private fun isStopped(): Boolean = lock.withLock { stopped }

    private fun sleepOrStop(ms: Long): Boolean {
        if (isStopped()) return false
        if (ms <= 0L) return true
        return try {
            val signaled = stopLatch.await(ms, TimeUnit.MILLISECONDS)
            !signaled && !isStopped()
        } catch (_: InterruptedException) {
            false
        }
    }

    private fun runLoop() {
        if (!sleepOrStop(INITIAL_DELAY_MS)) return
        var retry = RETRY_AFTER_MS
        var completedInitial = false
        while (!isStopped()) {
            var wait = INTERVAL_MS
            if (completedInitial && !shouldRunPeriodic()) {
                if (!sleepOrStop(wait)) return
                continue
            }
            val win = calibrateOnce()
            if (win != null) {
                completedInitial = true
                retry = RETRY_AFTER_MS
                onResult(win, maxWire)
            } else {
                if (isStopped()) return
                wait = minOf(retry, wait)
                retry = minOf(retry * 2L, INTERVAL_MS)
            }
            if (!sleepOrStop(wait)) return
        }
    }

    private fun calibrateOnce(): DropWindow? {
        canary = 0
        val passed = HashMap<Int, Boolean>()
        var anyPass = false

        for (attempt in 0 until ASK_ATTEMPTS) {
            if (anyPass) break
            val counts = runRound(sizes) ?: return null
            for (sz in sizes) {
                if ((counts[sz] ?: 0) > 0) {
                    passed[sz] = true
                    anyPass = true
                }
            }
        }
        if (!anyPass) {
            log("calibrate: no probe response; keeping maxWire=$maxWire")
            return null
        }
        canary = sizes.firstOrNull { passed[it] == true } ?: 0

        for (sz in sizes) {
            if (passed[sz] == true) continue
            val dropped = checkDropped(sz) ?: run {
                log("calibrate: inconclusive on size $sz; keeping previous shaping")
                return null
            }
            passed[sz] = !dropped
        }

        val (win, found) = detectWindow(passed) ?: run {
            log("calibrate: window edge probe inconclusive; keeping previous shaping")
            return null
        }
        if (!found) {
            log("calibrate: no drop window detected (all probed sizes <= $maxWire pass)")
            return DropWindow()
        }
        log("calibrate: drop window wire [${win.lo},${win.hi}] (IP [${win.lo + 28},${win.hi + 28}]) maxWire=$maxWire")
        return win
    }

    private fun detectWindow(passed: Map<Int, Boolean>): Pair<DropWindow, Boolean>? {
        val n = sizes.size
        var loIdx = -1
        for (i in 0 until n - 1) {
            if (passed[sizes[i]] == true && passed[sizes[i + 1]] != true) {
                loIdx = i
                break
            }
        }
        if (loIdx == -1) return DropWindow() to false

        var hiIdx = -1
        for (j in (loIdx + 1) until n - 1) {
            if (passed[sizes[j]] != true && passed[sizes[j + 1]] == true) {
                hiIdx = j
                break
            }
        }

        val loEdge = refineLowerEdge(sizes[loIdx], sizes[loIdx + 1]) ?: return null
        var hiEdge = maxWire
        if (hiIdx != -1) {
            hiEdge = refineUpperEdge(sizes[hiIdx], sizes[hiIdx + 1]) ?: return null
        }
        if (hiEdge < loEdge) hiEdge = loEdge
        return DropWindow(loEdge, hiEdge) to true
    }

    private fun refineLowerEdge(rawLo: Int, rawHi: Int): Int? {
        var lo = maxOf(MIN_WIRE, rawLo)
        var hi = rawHi
        while (hi - lo > 1) {
            val mid = (lo + hi) / 2
            val drop = checkDropped(mid) ?: return null
            if (drop) hi = mid else lo = mid
        }
        return hi
    }

    private fun refineUpperEdge(rawLo: Int, rawHi: Int): Int? {
        var lo = rawLo
        var hi = rawHi
        while (hi - lo > 1) {
            val mid = (lo + hi) / 2
            val drop = checkDropped(mid) ?: return null
            if (drop) lo = mid else hi = mid
        }
        return lo
    }

    private fun checkDropped(size: Int): Boolean? {
        var confirmed = false
        var attempt = 0
        while (attempt < ASK_ATTEMPTS) {
            val counts = runRound(listOf(size)) ?: return null
            if ((counts[size] ?: 0) > 0) return false
            if (size != canary && (counts[canary] ?: 0) > 0) {
                if (confirmed) return true
                confirmed = true
            } else {
                attempt += 1
            }
        }
        return null
    }

    private fun runRound(roundSizes: List<Int>): Map<Int, Int>? {
        val specs = ArrayList<ProbeSpec>(roundSizes.size + 1)
        var askedCanary = false
        for (sz in roundSizes) {
            specs.add(ProbeSpec(sz, REPEAT_COUNT))
            if (sz == canary) askedCanary = true
        }
        if (canary != 0 && !askedCanary) {
            specs.add(ProbeSpec(canary, REPEAT_COUNT))
        }

        val g = lock.withLock {
            if (stopped) return null
            gen = (gen + 1L) and 0xFFFF_FFFFL
            pending[gen] = HashMap()
            gen
        }
        sendReq(g, specs)
        if (!sleepOrStop(ROUND_TIMEOUT_MS)) {
            lock.withLock { pending.remove(g) }
            return null
        }
        return lock.withLock {
            val c = pending.remove(g) ?: emptyMap()
            if (stopped) null else c
        }
    }
}

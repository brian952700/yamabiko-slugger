// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import kotlin.math.ln

/**
 * Passive datagram length-drop detector matching `third_party/tsubasa/internal/cc/lengths.go`.
 *
 * Buckets sent packets into 64×32B steps (up to 2048B) per report span and uses exact
 * byte-budget bounds + binomial/KL tail thresholds (`1e-9` across `>= 3` reports) to detect
 * either a drop window step or an upper MTU/length ceiling (`tooLong`) passively from `FieldReport`
 * without sending periodic probes.
 */
internal class LengthsDetector {
    companion object {
        const val LENGTH_STEP = 32
        const val BUCKETS = 64
        const val LENGTH_DOUBT = 1e-9
        const val LENGTH_REPORTS = 3

        private fun xlog(x: Double, y: Double): Double =
            if (x == 0.0) 0.0 else x * ln(x / y)
    }

    private class Alike {
        var n: Int = 0
        var least: Int = 0
        var most: Int = 0
        var bytes: Int = 0

        fun add(count: Int, lo: Int, hi: Int, b: Int) {
            if (count <= 0) return
            if (n == 0) {
                least = lo
            } else if (lo < least) {
                least = lo
            }
            if (hi > most) most = hi
            n += count
            bytes += b
        }

        fun add(other: Alike) = add(other.n, other.least, other.most, other.bytes)

        fun reset() {
            n = 0; least = 0; most = 0; bytes = 0
        }
    }

    private class GoneBucket {
        var n: Int = 0
        var reports: Int = 0
        var others: Int = 0
        var othersLost: Int = 0

        fun reset() {
            n = 0; reports = 0; others = 0; othersLost = 0
        }
    }

    private class AboveBucket {
        var n: Int = 0
        var came: Int = 0
        var reports: Int = 0
        var others: Int = 0
        var othersLost: Int = 0

        fun reset() {
            n = 0; came = 0; reports = 0; others = 0; othersLost = 0
        }
    }

    private val tells = Array(BUCKETS) { Alike() }
    private val early = Array(BUCKETS) { Alike() }
    private var some: Long = 0L
    private var someE: Long = 0L
    private var totalN: Int = 0

    private val gone = Array(BUCKETS) { GoneBucket() }
    private val above = Array(BUCKETS) { AboveBucket() }

    var passes: Int = 0
        private set
    var drops: Int = 0
        private set

    fun add(bytes: Int, isEarly: Boolean) {
        val k = (bytes / LENGTH_STEP).coerceIn(0, BUCKETS - 1)
        if (isEarly) {
            early[k].add(1, bytes, bytes, bytes)
            someE = someE or (1L shl k)
        } else {
            tells[k].add(1, bytes, bytes, bytes)
            some = some or (1L shl k)
        }
        totalN += 1
    }

    fun came(bytes: Int) {
        val k = (bytes / LENGTH_STEP).coerceIn(0, BUCKETS - 1)
        gone[k].reset()
        for (i in 0..k) {
            above[i].reset()
        }
        if (bytes > passes) passes = bytes
        if (bytes >= drops) drops = 0
    }

    /**
     * Ends the current span: `lost` of its packets did not arrive, totaling `lostBytes`.
     * Returns the shortest length of a step nothing comes of any more (`> 0`), or `0` for none.
     */
    fun judge(lost: Int, lostBytes: Int): Int {
        var vanished = 0
        if (lost >= 0 && some != 0L) {
            vanished = tooLong(lost, lostBytes)
        }
        var left = some
        while (left != 0L && lost >= 0) {
            val k = java.lang.Long.numberOfTrailingZeros(left)
            left = left and (left - 1L)
            val tk = tells[k]
            val n = tk.n
            val g = gone[k]
            val cameBytes = if (lost == 0) tk.most else tk.least
            val (most, least) = among(k, lost, lostBytes)
            when {
                most < 0 -> {}
                most < n -> came(cameBytes)
                least == n && lost < totalN -> {
                    g.n += n
                    g.reports += 1
                    g.others += (totalN - n)
                    g.othersLost += (lost - n)
                    val loss = (g.othersLost + 1).toDouble() / (g.others + 2).toDouble()
                    if (g.reports >= LENGTH_REPORTS &&
                        g.n.toDouble() >= ln(LENGTH_DOUBT) / ln(loss) &&
                        vanished == 0
                    ) {
                        vanished = maxOf(k * LENGTH_STEP, 1)
                        g.reset()
                        if (passes <= vanished + LENGTH_STEP) {
                            passes = 0
                            drops = vanished
                        }
                    }
                }
            }
        }
        var clearMask = some or someE
        while (clearMask != 0L) {
            val k = java.lang.Long.numberOfTrailingZeros(clearMask)
            clearMask = clearMask and (clearMask - 1L)
            tells[k].reset()
            early[k].reset()
        }
        some = 0L
        someE = 0L
        totalN = 0
        return vanished
    }

    private fun among(k: Int, lost: Int, lostBytes: Int): Pair<Int, Int> {
        val others = Alike()
        var mask = (some and (1L shl k).inv()) or someE
        while (mask != 0L) {
            val i = java.lang.Long.numberOfTrailingZeros(mask)
            mask = mask and (mask - 1L)
            if (i != k) others.add(tells[i])
            others.add(early[i])
        }
        val own = tells[k]
        var most = -1
        var least = -1
        var j = minOf(own.n, lost)
        while (j >= 0 && lost - j <= others.n) {
            val rest = lost - j
            if (lostBytes - j * own.least >= rest * others.least &&
                lostBytes - j * own.most <= rest * others.most
            ) {
                if (most < 0) most = j
                least = j
            }
            j -= 1
        }
        return most to least
    }

    private fun tooLong(lost: Int, lostBytes: Int): Int {
        val long = Alike()
        val short = Alike()
        val shortEarly = Alike()
        var mask = some or someE
        while (mask != 0L) {
            val k = java.lang.Long.numberOfTrailingZeros(mask)
            mask = mask and (mask - 1L)
            short.add(tells[k])
            shortEarly.add(early[k])
        }
        val arrived = totalN - lost
        val inBytes = short.bytes + shortEarly.bytes - lostBytes
        var n = 0
        var surest = 0.0
        var from = 0
        val negLogDoubt = -ln(LENGTH_DOUBT)
        for (k in (BUCKETS - 1) downTo 1) {
            val t = tells[k]
            val e = early[k]
            if (t.n + e.n > 0) {
                long.add(t)
                long.add(e)
                n += t.n
                short.n -= t.n
                short.bytes -= t.bytes
                shortEarly.n -= e.n
                shortEarly.bytes -= e.bytes
                if (arrived > short.n + shortEarly.n || inBytes > short.bytes + shortEarly.bytes) {
                    came(long.least)
                    break
                }
            }
            if (n == 0 || long.least <= 0) continue
            val cameCount = minOf(n, maxOf(0, inBytes / long.least))
            val shortCame = arrived - cameCount - shortEarly.n
            if (shortCame <= 0) continue
            val g = above[k]
            g.n += n
            g.came += cameCount
            g.reports += 1
            g.others += short.n
            g.othersLost += (short.n - shortCame)
            if (g.reports >= LENGTH_REPORTS) {
                val pass = 1.0 - (g.othersLost + 1).toDouble() / (g.others + 2).toDouble()
                val share = g.came.toDouble() / g.n.toDouble()
                if (share < pass && pass > 0.0 && pass < 1.0) {
                    val u = g.n.toDouble() * (xlog(share, pass) + xlog(1.0 - share, 1.0 - pass))
                    if (u > maxOf(surest, negLogDoubt)) {
                        surest = u
                        from = k * LENGTH_STEP
                    }
                }
            }
        }
        if (from > 0) {
            for (g in above) g.reset()
            passes = 0
            drops = from
        }
        return from
    }

    fun reset() {
        for (i in 0 until BUCKETS) {
            tells[i].reset()
            early[i].reset()
            gone[i].reset()
            above[i].reset()
        }
        some = 0L
        someE = 0L
        totalN = 0
        passes = 0
        drops = 0
    }
}

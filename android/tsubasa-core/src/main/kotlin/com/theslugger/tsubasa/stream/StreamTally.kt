package com.theslugger.tsubasa.stream

/**
 * Cumulative receiver ledger & measured out-of-order settling account (`TALLY` / `0x0D`),
 * matching `tsubasa/internal/stream/tally.go` (`rc.3`) bit-for-bit.
 */
internal data class HeldStripe(
    val first: Long,
    val whole: Boolean,
    val packets: Int = 0,
    val repairs: Int = 0
)

internal data class StreamTally(
    val largest: Long,
    val delay: Long,
    val settled: Long,
    val next: Long,
    val missing: Long,
    val bytes: Long,
    val ahead: Long,
    val stripes: List<HeldStripe> = emptyList(),
    val more: Boolean = false
)

internal class FarState(
    var largest: Long = 0L,
    var settled: Long = 0L,
    var next: Long = 0L,
    var bytes: Long = 0L,
    var ahead: Long = 0L,
    var missing: Long = 0L
)

internal class StreamArrivals {
    companion object {
        const val ARRIVAL_SPAN = 4096
        const val LATE_SPAN = 512
        const val MAX_STRIPES_NAMED = StreamWireConstants.MAX_STRIPES_NAMED
    }

    internal class TopMark(val n: Long, val atNanos: Long)

    var top: Long = 0L
        private set
    var topAtNanos: Long? = null
        private set
    var settled: Long = 0L
        private set
    var next: Long = 0L

    private var sizes = IntArray(256)
    private var sizesHead = 0
    private var sizesLen = 0

    var open: Int = 0
        private set
    var missing: Long = 0L
        private set
    var bytes: Long = 0L
        private set
    var ahead: Long = 0L
        private set

    private val tops = ArrayList<TopMark>(64)
    private var past: Int = 0

    private var lateNanos: Long = 0L
    private var lateWasNanos: Long = 0L
    private var lateIn: Int = 0

    val hasArrivals: Boolean get() = topAtNanos != null

    fun latenessNanos(): Long = maxOf(lateNanos, lateWasNanos)

    private fun ensureSizesCapacity(extra: Int) {
        if (sizesHead + sizesLen + extra <= sizes.size) return
        if (sizesHead > 0 && sizesLen + extra <= sizes.size) {
            System.arraycopy(sizes, sizesHead, sizes, 0, sizesLen)
            sizes.fill(0, sizesLen, sizes.size)
            sizesHead = 0
            return
        }
        var nextCap = sizes.size shl 1
        while (nextCap < sizesLen + extra) nextCap = nextCap shl 1
        val nextArr = IntArray(nextCap)
        if (sizesLen > 0) {
            System.arraycopy(sizes, sizesHead, nextArr, 0, sizesLen)
        }
        sizes = nextArr
        sizesHead = 0
    }

    private fun sizesAppendZero() {
        ensureSizesCapacity(1)
        sizes[sizesHead + sizesLen] = 0
        sizesLen += 1
    }

    private fun sizesGet(index: Int): Int = sizes[sizesHead + index]

    private fun sizesSet(index: Int, value: Int) {
        sizes[sizesHead + index] = value
    }

    /** Records an arrived numbered packet (`tally.go:167`). */
    fun add(pn: Long, size: Int, nowNanos: Long, fresh: Boolean) {
        if (settled == 0L) {
            settled = 1L
        }
        if (uGE(pn, settled)) {
            if (uGE(pn - settled, (4 * ARRIVAL_SPAN).toLong())) {
                settleTo(pn - ARRIVAL_SPAN.toLong())
            }
            val i = (pn - settled).toInt()
            while (sizesLen <= i) {
                sizesAppendZero()
                open += 1
            }
            if (sizesGet(i) != 0) {
                return // already recorded
            }
            val clamped = size.coerceIn(1, 65535)
            sizesSet(i, clamped)
            open -= 1
            ahead += clamped.toLong()
            bytes += clamped.toLong()
        } else if (fresh) {
            bytes += size.toLong()
            if (missing > 0L) {
                missing -= 1L
            }
        } else {
            return
        }

        lateIn += 1
        if (lateIn >= LATE_SPAN) {
            lateWasNanos = lateNanos
            lateNanos = 0L
            lateIn = 0
        }

        if (topAtNanos == null || uGT(pn, top)) {
            top = pn
            topAtNanos = nowNanos
            tops.add(TopMark(pn, nowNanos))
            if (tops.size >= 2 * ARRIVAL_SPAN) {
                val drop = tops.size - ARRIVAL_SPAN
                if (past < drop) {
                    settleTo(tops[drop - 1].n + 1L)
                }
                past -= drop
                tops.subList(0, drop).clear()
            }
            return
        }

        // Out of order: measure lateness relative to the earliest higher-numbered top arrival.
        var lo = 0
        var hi = tops.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uGT(tops[mid].n, pn)) {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        if (lo < tops.size) {
            val d = nowNanos - tops[lo].atNanos
            if (d > lateNanos) {
                lateNanos = d
            }
        }
    }

    /** Advances `settled` to where it stands at `nowNanos`, returning true if any missing number was passed. */
    fun settle(nowNanos: Long): Boolean {
        val before = nowNanos - latenessNanos()
        var i = past
        while (i < tops.size && (tops[i].atNanos - before) <= 0L) {
            i += 1
        }
        if (i == past) return false
        return settleTo(tops[i - 1].n + 1L)
    }

    /** Advances `settled` up to `w` (`tally.go:235`). */
    fun settleTo(w: Long): Boolean {
        if (settled == 0L) {
            settled = 1L
        }
        if (uLE(w, settled)) {
            return false
        }
        var lost = false
        val n = w - settled
        val take = minOf(n, sizesLen.toLong()).toInt()
        for (k in 0 until take) {
            val s = sizes[sizesHead + k]
            sizes[sizesHead + k] = 0
            if (s != 0) {
                ahead -= s.toLong()
            } else {
                open -= 1
                missing += 1L
                lost = true
            }
        }
        if (uGT(n, sizesLen.toLong())) {
            missing += (n - sizesLen.toLong())
            lost = true
            sizesHead = 0
            sizesLen = 0
        } else {
            sizesHead += take
            sizesLen -= take
            if (sizesLen == 0) {
                sizesHead = 0
            }
        }
        settled = w
        while (past < tops.size && uLT(tops[past].n, w)) {
            past += 1
        }
        return lost
    }

    /** Next timestamp at which `settled` will pass an open gap, or `null` if none (`tally.go:268`). */
    fun settleDueNanos(): Long? {
        if (open == 0 || past >= tops.size) return null
        return tops[past].atNanos + latenessNanos()
    }
}

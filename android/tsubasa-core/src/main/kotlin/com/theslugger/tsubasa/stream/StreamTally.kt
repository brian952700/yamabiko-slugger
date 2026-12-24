// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

/**
 * Slim v310.29 cumulative receiver ledger & measured out-of-order settling account (`TALLY` / `0x0D`),
 * matching `tsubasa/internal/stream/tally.go` bit-for-bit.
 */
internal data class HeldStripe(
    val first: Long,
    val whole: Boolean,
    val packets: Int = 0,
    val repairs: Int = 0
)

internal data class StreamTally(
    val largest: Long,
    val settled: Long,
    val next: Long,
    val stripes: List<HeldStripe> = emptyList(),
    val more: Boolean = false
)

internal class FarState(
    var largest: Long = 0L,
    var settled: Long = 0L,
    var next: Long = 0L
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

    private var here = BooleanArray(256)
    private var hereHead = 0
    private var hereLen = 0

    var open: Int = 0
        private set
    var passed: Long = 0L
        private set
    var gone: Long = 0L
        private set

    private val tops = ArrayList<TopMark>(64)
    private var past: Int = 0

    private var lateNanos: Long = 0L
    private var lateWasNanos: Long = 0L
    private var lateIn: Int = 0

    val hasArrivals: Boolean get() = topAtNanos != null

    fun latenessNanos(): Long = maxOf(lateNanos, lateWasNanos)

    private fun ensureHereCapacity(extra: Int) {
        if (hereHead + hereLen + extra <= here.size) return
        if (hereHead > 0 && hereLen + extra <= here.size) {
            System.arraycopy(here, hereHead, here, 0, hereLen)
            here.fill(false, hereLen, here.size)
            hereHead = 0
            return
        }
        var nextCap = here.size shl 1
        while (nextCap < hereLen + extra) nextCap = nextCap shl 1
        val nextArr = BooleanArray(nextCap)
        if (hereLen > 0) {
            System.arraycopy(here, hereHead, nextArr, 0, hereLen)
        }
        here = nextArr
        hereHead = 0
    }

    private fun hereAppendFalse() {
        ensureHereCapacity(1)
        here[hereHead + hereLen] = false
        hereLen += 1
    }

    /** Records an arrived numbered packet (`tally.go:167`). */
    fun add(pn: Long, nowNanos: Long, fresh: Boolean) {
        if (settled == 0L) {
            settled = 1L
        }
        if (uGE(pn, settled)) {
            if (uGE(pn - settled, (4 * ARRIVAL_SPAN).toLong())) {
                settleTo(pn - ARRIVAL_SPAN.toLong())
            }
            val i = (pn - settled).toInt()
            while (hereLen <= i) {
                hereAppendFalse()
                open += 1
            }
            if (here[hereHead + i]) {
                return
            }
            here[hereHead + i] = true
            open -= 1
        } else if (!fresh) {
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
        var lost = if (i > past) settleTo(tops[i - 1].n + 1L) else false
        // When zero open gaps remain, every packet up through `top` has already arrived:
        // advance `settled` to `top + 1` immediately so the peer does not hold its final packet
        // unsettled and fire exponential PTO PINGs whenever `latenessNanos() > ackDelayNanos`.
        if (open == 0 && hasArrivals && uLE(settled, top)) {
            if (settleTo(top + 1L)) lost = true
        }
        return lost
    }

    /** Advances `settled` up to `w` (`tally.go:228`). */
    fun settleTo(w: Long): Boolean {
        if (settled == 0L) {
            settled = 1L
        }
        if (uLE(w, settled)) {
            return false
        }
        var lost = false
        val n = w - settled
        passed += n
        val take = minOf(n, hereLen.toLong()).toInt()
        for (k in 0 until take) {
            val arrived = here[hereHead + k]
            here[hereHead + k] = false
            if (!arrived) {
                open -= 1
                gone += 1L
                lost = true
            }
        }
        if (uGT(n, hereLen.toLong())) {
            gone += (n - hereLen.toLong())
            lost = true
            hereHead = 0
            hereLen = 0
        } else {
            hereHead += take
            hereLen -= take
            if (hereLen == 0) {
                hereHead = 0
            }
        }
        settled = w
        while (past < tops.size && uLT(tops[past].n, w)) {
            past += 1
        }
        return lost
    }

    /** Next timestamp at which `settled` will pass an open gap, or `null` if none (`tally.go:260`). */
    fun settleDueNanos(): Long? {
        if (open == 0 || past >= tops.size) return null
        return tops[past].atNanos + latenessNanos()
    }
}

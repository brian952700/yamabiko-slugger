// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

/**
 * v312.25 cumulative receiver ledger, per-path arrival ordering (`Order`), burst-loss tracking
 * (`AGAIN` / `0x12`), and per-path settled watermarks (`WAYS` / `0x13`),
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

internal class ArrivalOrder {
    internal class TopMark(val n: Long, val atNanos: Long)

    var top: Long = 0L
    var topAtNanos: Long? = null
    var below: Long = 0L
    var gap: Long = 0L

    private val tops = ArrayList<TopMark>(64)
    private var past: Int = 0

    private var lateNanos: Long = 0L
    private var lateWasNanos: Long = 0L
    private var lateIn: Int = 0

    fun latenessNanos(): Long = maxOf(lateNanos, lateWasNanos)

    fun came(pn: Long, nowNanos: Long) {
        lateIn += 1
        if (lateIn >= StreamArrivals.LATE_SPAN) {
            lateWasNanos = lateNanos
            lateNanos = 0L
            lateIn = 0
        }
        if (topAtNanos == null || uGT(pn, top)) {
            top = pn
            topAtNanos = nowNanos
            tops.add(TopMark(pn, nowNanos))
            if (tops.size >= 2 * StreamArrivals.ARRIVAL_SPAN) {
                val drop = tops.size - StreamArrivals.ARRIVAL_SPAN
                pastTo(tops[drop - 1].n + 1L)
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

    fun pass(nowNanos: Long, waitNanos: Long) {
        val before = nowNanos - waitNanos
        var i = past
        while (i < tops.size && (tops[i].atNanos - before) <= 0L) {
            i += 1
        }
        if (i > past) {
            pastTo(tops[i - 1].n + 1L)
        }
    }

    fun pastTo(w: Long) {
        if (uGT(w, below)) {
            below = w
        }
        while (past < tops.size && uLT(tops[past].n, below)) {
            past += 1
        }
    }

    fun passDueNanos(waitNanos: Long): Long? {
        if (past >= tops.size) return null
        return tops[past].atNanos + waitNanos
    }
}

internal class StreamArrivals {
    companion object {
        const val ARRIVAL_SPAN = 4096
        const val LATE_SPAN = 512
        const val MAX_STRIPES_NAMED = StreamWireConstants.MAX_STRIPES_NAMED
        const val MAX_STRIPES_ALL = StreamWireConstants.MAX_STRIPES_ALL
        const val AGAIN_SPAN = 128.0
        const val AGAIN_UNIT = 1000.0
    }

    private val order = ArrivalOrder()
    private val by = ArrayList<ArrivalOrder?>()
    private var waitNanos: Long = 0L

    val top: Long get() = order.top
    val topAtNanos: Long? get() = order.topAtNanos
    val hasArrivals: Boolean get() = order.topAtNanos != null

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

    private var after: Double = 0.0
    private var again: Double = 0.0
    private var wasGone: Boolean = false

    fun latenessNanos(): Long = order.latenessNanos()

    /** Conditional probability that the next packet is lost given the previous was (`tally.go:196`). */
    fun lostAgain(): Double {
        if (passed == 0L || gone == 0L) return 0.0
        val p = gone.toDouble() / passed.toDouble()
        return maxOf((again + 8.0 * p) / (after + 8.0), p)
    }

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

    /** Records an arrived numbered packet (`tally.go:207`). */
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
        order.came(pn, nowNanos)
        settleTo(order.below)
    }

    /** Records arrival on `path`, flagging `gap` if an earlier packet of the same stripe missed (`tally.go:235`). */
    fun addBy(path: Int, pn: Long, nowNanos: Long, gap: Boolean) {
        if (path < 0 || path > 255) return
        while (by.size <= path) {
            by.add(null)
        }
        var o = by[path]
        if (o == null) {
            o = ArrivalOrder()
            by[path] = o
        }
        o.came(pn, nowNanos)
        if (gap && uGE(pn, o.below)) {
            o.gap = pn
        }
    }

    /**
     * Advances `settled` and each path's order mark (`tally.go:254`).
     * `tripNanos`: current connection RTT; if multiple paths delivered within `tripNanos`, waits up to `tripNanos`.
     */
    fun settle(nowNanos: Long, tripNanos: Long = 0L): Boolean {
        var lost = false
        var active = 0
        var all = -1L // unsigned max (0xFFFF_FFFF_FFFF_FFFF)
        for (i in by.indices) {
            val o = by[i] ?: continue
            o.pass(nowNanos, o.latenessNanos())
            if (o.gap != 0L && uGT(o.below, o.gap)) {
                o.gap = 0L
                lost = true
            }
            val ta = o.topAtNanos
            if (ta != null && tripNanos > 0L && (nowNanos - ta) < tripNanos) {
                active += 1
                all = uMin(all, o.below)
            }
        }
        waitNanos = order.latenessNanos()
        if (active > 1) {
            waitNanos = maxOf(waitNanos, tripNanos)
            order.pastTo(all)
        }
        order.pass(nowNanos, waitNanos)
        return settleTo(order.below) || lost
    }

    /** Advances `settled` up to `w` (`tally.go:276`). */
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
            if (wasGone) {
                after += 1.0
                if (!arrived) again += 1.0
                if (after >= AGAIN_SPAN) {
                    after /= 2.0
                    again /= 2.0
                }
            }
            wasGone = !arrived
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
        order.pastTo(w)
        return lost
    }

    /** Earliest timestamp at which a settled mark passes a missing number (`tally.go:309`). */
    fun settleDueNanos(): Long? {
        var at: Long? = if (open > 0) order.passDueNanos(waitNanos) else null
        for (i in by.indices) {
            val o = by[i]
            if (o != null && o.gap != 0L) {
                val t = o.passDueNanos(o.latenessNanos())
                if (t != null && (at == null || (t - at) < 0L)) {
                    at = t
                }
            }
        }
        return at
    }

    /** Writes `WAYS (0x13)` frame for paths settled ahead of global `settled` (`tally.go:322`). */
    fun appendWays(out: StreamByteBuf) {
        var n = 0
        for (i in by.indices) {
            val o = by[i]
            if (o != null && uGT(o.below, settled)) {
                n += 1
            }
        }
        if (n == 0) return
        out.appendByte(StreamFrameType.WAYS.code.toInt())
        StreamWireCodec.appendUvarint(out, n.toLong())
        for (i in by.indices) {
            val o = by[i]
            if (o != null && uGT(o.below, settled)) {
                out.appendByte(i and 0xFF)
                StreamWireCodec.appendUvarint(out, top + 1L - o.below)
            }
        }
    }
}

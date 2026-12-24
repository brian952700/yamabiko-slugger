// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

/**
 * Receive-side resequencing buffer matching `tsubasa/internal/reorder/reorder.go` (v310.29):
 * fixed power-of-2 ring (default 256 slots) + exact one-shot [deadlineNanos] (null when empty,
 * 0 Hz safe).
 */
class ReorderBuffer(
    start: Long = 0L,
    maxDepthInit: Int = 256,
    holdMs: Long = 40L
) {
    private class Slot {
        var payload: ByteArray? = null
        var atNanos: Long = 0L
        var full: Boolean = false

        fun clear() {
            payload = null
            atNanos = 0L
            full = false
        }
    }

    private val startSeq = start and 0xFFFF_FFFFL
    private var head = startSeq
    private val ringSize: Int = run {
        var n = 8
        while (n < maxDepthInit) n *= 2
        n
    }
    private val ring = Array(ringSize) { Slot() }
    private val mask = (ringSize - 1).toLong()
    private var held = 0
    private var span = 0L
    private var sinceNanos: Long? = null
    private val holdNanos = maxOf(1L, holdMs) * 1_000_000L

    private var lateWindowNanos = 0L
    private var skipped: HashMap<Long, Long>? = null
    private val skipOrder = ArrayDeque<Long>()

    val pendingCount: Int get() = held
    internal val capacity: Int get() = ringSize

    fun acceptLate(windowMs: Long) {
        lateWindowNanos = maxOf(0L, windowMs) * 1_000_000L
        if (lateWindowNanos <= 0L) {
            skipped = null
            skipOrder.clear()
        } else if (skipped == null) {
            skipped = HashMap()
        }
    }

    fun push(seqRaw: Long, payload: ByteArray, nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        pushInto(seqRaw and 0xFFFF_FFFFL, payload, nowNanos, out)
        return out
    }

    private fun pushInto(seq: Long, payload: ByteArray, nowNanos: Long, out: MutableList<ByteArray>) {
        val d = (seq - head) and 0xFFFF_FFFFL
        when {
            d == 0L -> {
                out.add(payload)
                head = (head + 1L) and 0xFFFF_FFFFL
                if (span > 0L) span -= 1L
                retireInto(out)
            }
            d.toInt() < 0 -> {
                val sk = skipped
                if (sk != null) {
                    val at = sk.remove(seq)
                    if (at != null && (nowNanos - at) <= lateWindowNanos) {
                        out.add(payload)
                    }
                }
            }
            else -> {
                if (d >= ringSize.toLong()) {
                    val target = (seq - ringSize.toLong() + 1L) and 0xFFFF_FFFFL
                    skipTo(target, nowNanos, out)
                    pushInto(seq, payload, nowNanos, out)
                    return
                }
                val s = ring[(seq and mask).toInt()]
                if (s.full) return
                s.payload = payload
                s.atNanos = nowNanos
                s.full = true
                if (held == 0) {
                    sinceNanos = nowNanos
                }
                held += 1
                if (d + 1L > span) span = d + 1L
            }
        }
    }

    /** Exact one-shot deadline when head is given up, or `null` when nothing is held (0 Hz safe). */
    fun deadlineNanos(): Long? {
        val since = sinceNanos ?: return null
        if (held == 0) return null
        return since + holdNanos
    }

    /** Releases any held packets whose head deadline has passed (`reorder.Buffer.Release`). */
    fun release(nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        while (held > 0) {
            val since = sinceNanos ?: break
            if ((nowNanos - since) < holdNanos) break
            var first = head
            while (!ring[(first and mask).toInt()].full) {
                first = (first + 1L) and 0xFFFF_FFFFL
            }
            skipTo(first, nowNanos, out)
        }
        return out
    }

    /** Alias for [release] preserving existing call sites. */
    fun flush(nowNanos: Long = System.nanoTime()): List<ByteArray> = release(nowNanos)

    fun reset() {
        head = startSeq
        held = 0
        span = 0L
        sinceNanos = null
        for (s in ring) s.clear()
        skipped?.clear()
        skipOrder.clear()
    }

    private fun skipTo(to: Long, nowNanos: Long, out: MutableList<ByteArray>) {
        var gap = head
        val dist = (to - head) and 0xFFFF_FFFFL
        val walk = minOf(dist, span)
        var i = 0L
        while (i < walk) {
            val seq = (head + i) and 0xFFFF_FFFFL
            val s = ring[(seq and mask).toInt()]
            if (s.full) {
                noteSkipped(gap, seq, nowNanos)
                s.payload?.let { out.add(it) }
                s.clear()
                held -= 1
                gap = (seq + 1L) and 0xFFFF_FFFFL
            }
            i += 1L
        }
        noteSkipped(gap, to, nowNanos)
        span -= walk
        head = to
        retireInto(out)
    }

    private fun retireInto(out: MutableList<ByteArray>) {
        while (span > 0L) {
            val s = ring[(head and mask).toInt()]
            if (!s.full) break
            s.payload?.let { out.add(it) }
            s.clear()
            held -= 1
            head = (head + 1L) and 0xFFFF_FFFFL
            span -= 1L
        }
        if (held == 0) {
            span = 0L
            sinceNanos = null
            return
        }
        var first = true
        var oldest = 0L
        var i = 0L
        while (i < span) {
            val s = ring[((head + i) and mask).toInt()]
            if (s.full && (first || s.atNanos < oldest)) {
                oldest = s.atNanos
                first = false
            }
            i += 1L
        }
        sinceNanos = if (first) null else oldest
    }

    private fun noteSkipped(rawFrom: Long, to: Long, nowNanos: Long) {
        val sk = skipped ?: return
        if (lateWindowNanos <= 0L || rawFrom == to) return
        val limit = (4 * ringSize).toLong()
        var from = rawFrom
        if (((to - from) and 0xFFFF_FFFFL) > limit) {
            from = (to - limit) and 0xFFFF_FFFFL
        }
        var s = from
        while (s != to) {
            sk[s] = nowNanos
            skipOrder.addLast(s)
            s = (s + 1L) and 0xFFFF_FFFFL
        }
        while (skipOrder.isNotEmpty()) {
            val key = skipOrder.first()
            val at = sk[key]
            if (at != null && skipOrder.size <= limit.toInt() && (nowNanos - at) <= lateWindowNanos) break
            sk.remove(key)
            skipOrder.removeFirst()
        }
    }
}

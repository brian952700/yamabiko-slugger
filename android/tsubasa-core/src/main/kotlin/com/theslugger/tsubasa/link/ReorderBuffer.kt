package com.theslugger.tsubasa.link

/** Receive-side resequencing buffer matching Swift `ReorderBuffer`. */
class ReorderBuffer(
    private val start: Long = 0L,
    maxDepthInit: Int = 256,
    holdMs: Long = 40L
) {
    private class Pending(val payload: ByteArray, val atNanos: Long)

    private var next = start and 0xFFFF_FFFFL
    private val maxDepth = maxOf(8, maxDepthInit)
    private val holdNanos = maxOf(1L, holdMs) * 1_000_000L
    private val buf = HashMap<Long, Pending>()
    private var oldestNanos: Long? = null

    private var lateWindowNanos = 0L
    private val skipped = HashMap<Long, Long>()
    private val skipOrder = ArrayDeque<Long>()

    private fun seqLess(a: Long, b: Long): Boolean = ((a - b).toInt()) < 0

    val pendingCount: Int get() = buf.size

    fun acceptLate(windowMs: Long) {
        lateWindowNanos = maxOf(0L, windowMs) * 1_000_000L
        if (lateWindowNanos <= 0L) {
            skipped.clear()
            skipOrder.clear()
        }
    }

    fun push(seqRaw: Long, payload: ByteArray, nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val seq = seqRaw and 0xFFFF_FFFFL
        if (seq == next) {
            val out = ArrayList<ByteArray>()
            out.add(payload)
            next = (next + 1L) and 0xFFFF_FFFFL
            drainInto(out)
            return out
        }
        if (seqLess(seq, next)) {
            val at = skipped.remove(seq)
            if (at != null && (nowNanos - at) <= lateWindowNanos) {
                return listOf(payload)
            }
            return emptyList()
        }
        if (!buf.containsKey(seq)) {
            if (buf.isEmpty() || oldestNanos == null) oldestNanos = nowNanos
            buf[seq] = Pending(payload, nowNanos)
        }
        if (buf.size >= maxDepth) {
            return skipToFirst(nowNanos)
        }
        return emptyList()
    }

    fun flush(nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val oldest = oldestNanos ?: return emptyList()
        if (buf.isEmpty() || (nowNanos - oldest) < holdNanos) return emptyList()
        return skipToFirst(nowNanos)
    }

    private fun skipToFirst(nowNanos: Long): List<ByteArray> {
        if (buf.isEmpty()) return emptyList()
        val first = minSeq()
        noteSkipped(next, first, nowNanos)
        next = first
        val out = ArrayList<ByteArray>()
        drainInto(out)
        return out
    }

    private fun noteSkipped(rawFrom: Long, to: Long, nowNanos: Long) {
        if (lateWindowNanos <= 0L) return
        val limit = (4 * maxDepth).toLong()
        var from = rawFrom
        if (((to - from) and 0xFFFF_FFFFL) > limit) {
            from = (to - limit) and 0xFFFF_FFFFL
        }
        var s = from
        while (s != to) {
            skipped[s] = nowNanos
            skipOrder.addLast(s)
            s = (s + 1L) and 0xFFFF_FFFFL
        }
        while (skipOrder.isNotEmpty()) {
            val key = skipOrder.first()
            val at = skipped[key]
            if (at != null && skipOrder.size <= limit.toInt() && (nowNanos - at) <= lateWindowNanos) break
            skipped.remove(key)
            skipOrder.removeFirst()
        }
    }

    private fun drainInto(out: MutableList<ByteArray>) {
        while (true) {
            val p = buf.remove(next) ?: break
            out.add(p.payload)
            next = (next + 1L) and 0xFFFF_FFFFL
        }
        refreshOldest()
    }

    private fun minSeq(): Long {
        var first = true
        var m = 0L
        for (s in buf.keys) {
            if (first || seqLess(s, m)) {
                m = s
                first = false
            }
        }
        return m
    }

    private fun refreshOldest() {
        if (buf.isEmpty()) {
            oldestNanos = null
            return
        }
        var m = Long.MAX_VALUE
        for (p in buf.values) {
            if (p.atNanos < m) m = p.atNanos
        }
        oldestNanos = m
    }
}

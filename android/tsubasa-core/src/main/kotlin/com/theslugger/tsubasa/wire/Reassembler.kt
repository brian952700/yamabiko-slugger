// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.wire

/** Rebuilds messages split into FRAG frames by the sizing layer. */
internal class Reassembler(maxInFlight: Int = 512) {
    private class Partial(val seq: Long, total: Int) {
        val buf = ByteArray(total)
        val covered = BooleanArray(total)
        var got = 0
    }

    private val cap = if (maxInFlight > 0) maxInFlight else 512
    private val msgs = LinkedHashMap<Int, Partial>()

    fun push(f: ParsedFrame): ByteArray? {
        if (f.type != FrameType.FRAG) return null
        if (f.total == 0) {
            msgs.remove(f.msgID)
            return ByteArray(0)
        }
        val existing = msgs[f.msgID]
        val p = if (existing != null && existing.seq == f.seq && existing.buf.size == f.total) {
            existing
        } else {
            Partial(f.seq, f.total).also {
                msgs[f.msgID] = it
                evict()
            }
        }
        val start = f.off
        val frag = f.data
        if (start + frag.size > p.buf.size) return null
        for (i in frag.indices) {
            val pos = start + i
            if (!p.covered[pos]) {
                p.buf[pos] = frag[i]
                p.covered[pos] = true
                p.got += 1
            }
        }
        if (p.got >= f.total) {
            msgs.remove(f.msgID)
            return p.buf
        }
        return null
    }

    private fun evict() {
        val it = msgs.entries.iterator()
        while (msgs.size > cap && it.hasNext()) {
            it.next()
            it.remove()
        }
    }
}

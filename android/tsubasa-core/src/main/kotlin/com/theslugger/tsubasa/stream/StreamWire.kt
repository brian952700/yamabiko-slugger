package com.theslugger.tsubasa.stream

// MARK: - Stream Wire Framing & Data Structures (bit-exact with `tsubasa/internal/stream/wire.go`)

internal val EMPTY_BYTES = ByteArray(0)

internal fun uLT(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) < 0
internal fun uLE(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) <= 0
internal fun uGT(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) > 0
internal fun uGE(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) >= 0

/** Zero-boxing primitive growable byte buffer for high-throughput stream packet construction. */
internal class StreamByteBuf(initialCapacity: Int = 1280) {
    private var buf = ByteArray(maxOf(64, initialCapacity))
    var size: Int = 0
        private set

    private fun ensureCapacity(needed: Int) {
        if (needed <= buf.size) return
        var next = buf.size shl 1
        while (next < needed) next = next shl 1
        buf = buf.copyOf(next)
    }

    fun appendByte(b: Int) {
        ensureCapacity(size + 1)
        buf[size] = b.toByte()
        size += 1
    }

    fun appendBytes(src: ByteArray, off: Int = 0, len: Int = src.size - off) {
        if (len <= 0) return
        ensureCapacity(size + len)
        System.arraycopy(src, off, buf, size, len)
        size += len
    }

    fun truncate(newSize: Int) {
        if (newSize in 0..size) size = newSize
    }

    fun toByteArray(): ByteArray = buf.copyOf(size)
}

internal enum class StreamFrameType(val code: Byte) {
    STREAM(0x01),
    ACK(0x02),
    MAX_DATA(0x03),
    RESET(0x04),
    OPEN(0x05),
    PING(0x06),
    REPAIR(0x07),
    REBUILT(0x08),
    ACK_FREQ(0x09),
    DATAGRAM(0x0A);

    companion object {
        private val byCode = arrayOfNulls<StreamFrameType>(16).apply {
            for (ft in entries) {
                val idx = ft.code.toInt() and 0xFF
                if (idx < size) this[idx] = ft
            }
        }

        fun fromCode(b: Int): StreamFrameType? =
            if (b in 0 until byCode.size) byCode[b] else null
    }
}

internal object StreamWireConstants {
    const val FLAG_FIN = 0x01
    const val STREAM_FRAME_OVERHEAD = 1 + 1 + 10 + 10 + 10 // 32 bytes worst-case
    const val REPAIR_HEADER = 10 + 1 + 10 + 8 + 4 + 3      // 36 bytes worst-case
}

internal data class StreamAckRange(
    val lo: Long,
    val hi: Long
)

internal class StreamWireFrame(val type: StreamFrameType) {
    var id: Long = 0L
    var off: Long = 0L
    var fin: Boolean = false
    var data: ByteArray = EMPTY_BYTES
    var max: Long = 0L
    var code: Int = 0
    var addr: String = ""
    var ranges: List<StreamAckRange> = emptyList()
    var ackDelay: Long = 0L
    var seed: Long = 0L // UInt32 in low 32 bits
}

internal data class ParsedStreamPacket(
    val pn: Long,
    val frames: List<StreamWireFrame>
)

internal object StreamWireCodec {
    fun appendUvarint(out: StreamByteBuf, value: Long) {
        var v = value
        while ((v ushr 7) != 0L) {
            out.appendByte(((v and 0x7FL) or 0x80L).toInt())
            v = v ushr 7
        }
        out.appendByte(v.toInt())
    }

    fun appendBE64(out: StreamByteBuf, v: Long) {
        out.appendByte((v ushr 56).toInt())
        out.appendByte((v ushr 48).toInt())
        out.appendByte((v ushr 40).toInt())
        out.appendByte((v ushr 32).toInt())
        out.appendByte((v ushr 24).toInt())
        out.appendByte((v ushr 16).toInt())
        out.appendByte((v ushr 8).toInt())
        out.appendByte(v.toInt())
    }

    fun appendBE32(out: StreamByteBuf, v: Long) {
        out.appendByte((v ushr 24).toInt())
        out.appendByte((v ushr 16).toInt())
        out.appendByte((v ushr 8).toInt())
        out.appendByte(v.toInt())
    }

    fun appendStreamHeader(out: StreamByteBuf, id: Long, off: Long, length: Long, fin: Boolean) {
        out.appendByte(StreamFrameType.STREAM.code.toInt())
        out.appendByte(if (fin) StreamWireConstants.FLAG_FIN else 0)
        appendUvarint(out, id)
        appendUvarint(out, off)
        appendUvarint(out, length)
    }

    fun appendOpen(out: StreamByteBuf, id: Long, addr: String) {
        val utf8 = addr.toByteArray(Charsets.UTF_8)
        val n = minOf(utf8.size, 255)
        out.appendByte(StreamFrameType.OPEN.code.toInt())
        appendUvarint(out, id)
        out.appendByte(n)
        if (n > 0) {
            out.appendBytes(utf8, 0, n)
        }
    }

    fun appendMaxData(out: StreamByteBuf, id: Long, max: Long) {
        out.appendByte(StreamFrameType.MAX_DATA.code.toInt())
        appendUvarint(out, id)
        appendUvarint(out, max)
    }

    fun appendReset(out: StreamByteBuf, id: Long, code: Int) {
        out.appendByte(StreamFrameType.RESET.code.toInt())
        appendUvarint(out, id)
        out.appendByte(code and 0xFF)
    }

    fun appendAckFreq(out: StreamByteBuf, seq: Long, every: Long, delayUs: Long) {
        out.appendByte(StreamFrameType.ACK_FREQ.code.toInt())
        appendUvarint(out, seq)
        appendUvarint(out, every)
        appendUvarint(out, delayUs)
    }

    fun appendRepair(out: StreamByteBuf, first: Long, covered: Long, seed: Long, coded: ByteArray) {
        out.appendByte(StreamFrameType.REPAIR.code.toInt())
        appendUvarint(out, first)
        appendBE64(out, covered)
        appendBE32(out, seed)
        appendUvarint(out, coded.size.toLong())
        out.appendBytes(coded)
    }

    fun appendRebuilt(out: StreamByteBuf, first: Long, bitmap: Long) {
        out.appendByte(StreamFrameType.REBUILT.code.toInt())
        appendUvarint(out, first)
        appendUvarint(out, bitmap)
    }

    /** Encodes `ranges` (highest-first, disjoint, non-adjacent) matching Go's `appendAck`. */
    fun appendAck(out: StreamByteBuf, ranges: List<StreamAckRange>, delayUs: Long) {
        if (ranges.isEmpty()) return
        val first = ranges[0]
        out.appendByte(StreamFrameType.ACK.code.toInt())
        appendUvarint(out, first.hi)
        appendUvarint(out, delayUs)
        appendUvarint(out, (ranges.size - 1).toLong())
        appendUvarint(out, first.hi - first.lo)
        var prevLo = first.lo
        for (i in 1 until ranges.size) {
            val r = ranges[i]
            appendUvarint(out, prevLo - r.hi - 2L)
            appendUvarint(out, r.hi - r.lo)
            prevLo = r.lo
        }
    }

    fun parsePacket(packet: ByteArray): ParsedStreamPacket? {
        val count = packet.size
        var idx = 0

        fun readUv(): Long? {
            var x = 0L
            var s = 0
            var i = 0
            while (idx < count) {
                val b = packet[idx].toInt() and 0xFF
                idx += 1
                if (i == 9 && b > 1) return null
                if (b < 0x80) {
                    return x or (b.toLong() shl s)
                }
                x = x or ((b and 0x7F).toLong() shl s)
                s += 7
                i += 1
                if (i > 9) return null
            }
            return null
        }

        fun readByte(): Int? {
            if (idx >= count) return null
            val b = packet[idx].toInt() and 0xFF
            idx += 1
            return b
        }

        fun readBytes(n: Int): ByteArray? {
            if (n < 0 || idx + n > count) return null
            val out = if (n == 0) EMPTY_BYTES else packet.copyOfRange(idx, idx + n)
            idx += n
            return out
        }

        val pn = readUv() ?: return null
        val frames = ArrayList<StreamWireFrame>(4)

        while (idx < count) {
            val rawType = readByte() ?: return null
            val ft = StreamFrameType.fromCode(rawType) ?: return null
            val f = StreamWireFrame(ft)
            when (ft) {
                StreamFrameType.STREAM -> {
                    val flags = readByte() ?: return null
                    val id = readUv() ?: return null
                    val off = readUv() ?: return null
                    val n = readUv() ?: return null
                    if (uGT(n, (count - idx).toLong())) return null
                    val payload = readBytes(n.toInt()) ?: return null
                    f.fin = (flags and StreamWireConstants.FLAG_FIN) != 0
                    f.id = id
                    f.off = off
                    f.data = payload
                }

                StreamFrameType.ACK -> {
                    val largest = readUv() ?: return null
                    val ackDelay = readUv() ?: return null
                    val n = readUv() ?: return null
                    val first = readUv() ?: return null
                    if (uGT(first, largest) || uGT(n, 256L)) return null
                    f.ackDelay = ackDelay
                    var lo = largest - first
                    val nInt = n.toInt()
                    val ranges = ArrayList<StreamAckRange>(nInt + 1)
                    ranges.add(StreamAckRange(lo, largest))
                    for (i in 0 until nInt) {
                        val gap = readUv() ?: return null
                        val ln = readUv() ?: return null
                        if (uGT(gap, -3L)) return null // prevent gap + 2 overflow
                        val step = gap + 2L
                        if (uLT(lo, step)) return null
                        val hi = lo - step
                        if (uLT(hi, ln)) return null
                        lo = hi - ln
                        ranges.add(StreamAckRange(lo, hi))
                    }
                    f.ranges = ranges
                }

                StreamFrameType.MAX_DATA -> {
                    val id = readUv() ?: return null
                    val maxV = readUv() ?: return null
                    f.id = id
                    f.max = maxV
                }

                StreamFrameType.RESET -> {
                    val id = readUv() ?: return null
                    val code = readByte() ?: return null
                    f.id = id
                    f.code = code
                }

                StreamFrameType.OPEN -> {
                    val id = readUv() ?: return null
                    val n = readByte() ?: return null
                    val rawAddr = readBytes(n) ?: return null
                    f.id = id
                    f.addr = String(rawAddr, Charsets.UTF_8)
                }

                StreamFrameType.PING -> {}

                StreamFrameType.REBUILT -> {
                    val first = readUv() ?: return null
                    val bitmap = readUv() ?: return null
                    f.off = first
                    f.max = bitmap
                }

                StreamFrameType.ACK_FREQ -> {
                    val seq = readUv() ?: return null
                    val every = readUv() ?: return null
                    val delayUs = readUv() ?: return null
                    f.id = seq
                    f.max = every
                    f.off = delayUs
                }

                StreamFrameType.DATAGRAM -> {
                    val id = readUv() ?: return null
                    val n = readUv() ?: return null
                    if (uGT(n, (count - idx).toLong())) return null
                    val payload = readBytes(n.toInt()) ?: return null
                    f.id = id
                    f.data = payload
                }

                StreamFrameType.REPAIR -> {
                    val first = readUv() ?: return null
                    if (idx + 12 > count) return null
                    var covered = 0L
                    for (i in 0 until 8) {
                        covered = (covered shl 8) or (packet[idx].toLong() and 0xFFL)
                        idx += 1
                    }
                    var seed = 0L
                    for (i in 0 until 4) {
                        seed = (seed shl 8) or (packet[idx].toLong() and 0xFFL)
                        idx += 1
                    }
                    val rawLen = readUv() ?: return null
                    val n = if (uGT(rawLen, 65536L)) 65536 else rawLen.toInt()
                    val coded = readBytes(n) ?: return null
                    f.off = first
                    f.max = covered
                    f.seed = seed
                    f.data = coded
                }
            }
            frames.add(f)
        }
        return ParsedStreamPacket(pn, frames)
    }

    fun inRanges(ranges: List<StreamAckRange>, pn: Long): Boolean {
        for (i in ranges.indices) {
            val r = ranges[i]
            if (uGE(pn, r.lo) && uLE(pn, r.hi)) return true
        }
        return false
    }
}

// MARK: - Sorted Disjoint Half-Open Interval Set `[start, end)`

internal data class StreamRange(
    val start: Long,
    val end: Long
)

internal class StreamRangeSet {
    private val list = ArrayList<StreamRange>()

    val ranges: List<StreamRange> get() = list
    val isEmpty: Boolean get() = list.isEmpty()
    val first: StreamRange? get() = list.firstOrNull()

    val totalSize: Long
        get() {
            var total = 0L
            for (i in list.indices) {
                val r = list[i]
                total += (r.end - r.start)
            }
            return total
        }

    fun add(start: Long, end: Long) {
        if (!uLT(start, end)) return
        var lo = 0
        var hi = list.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLT(list[mid].end, start)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        var ns = start
        var ne = end
        var i = lo
        while (i < list.size && uLE(list[i].start, ne)) {
            if (uLT(list[i].start, ns)) ns = list[i].start
            if (uGT(list[i].end, ne)) ne = list[i].end
            i += 1
        }
        val merged = StreamRange(ns, ne)
        if (lo == i) {
            list.add(lo, merged)
        } else {
            list[lo] = merged
            if (i > lo + 1) {
                list.subList(lo + 1, i).clear()
            }
        }
    }

    fun remove(start: Long, end: Long) {
        if (!uLT(start, end) || list.isEmpty()) return
        var lo = 0
        var hi = list.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLE(list[mid].end, start)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        var idx = lo
        while (idx < list.size && uLT(list[idx].start, end)) {
            val r = list[idx]
            when {
                uLT(r.start, start) && uGT(r.end, end) -> {
                    list[idx] = StreamRange(r.start, start)
                    list.add(idx + 1, StreamRange(end, r.end))
                    return
                }
                uLT(r.start, start) -> {
                    list[idx] = StreamRange(r.start, start)
                    idx += 1
                }
                uGT(r.end, end) -> {
                    list[idx] = StreamRange(end, r.end)
                    return
                }
                else -> {
                    list.removeAt(idx)
                }
            }
        }
    }

    fun contains(x: Long): Boolean {
        var lo = 0
        var hi = list.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLE(list[mid].end, x)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return lo < list.size && uLE(list[lo].start, x) && uLT(x, list[lo].end)
    }

    fun covers(start: Long, end: Long): Boolean {
        if (!uLT(start, end)) return true
        var lo = 0
        var hi = list.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLE(list[mid].end, start)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return lo < list.size && uLE(list[lo].start, start) && uGE(list[lo].end, end)
    }

    fun prefixEnd(from: Long): Long {
        var lo = 0
        var hi = list.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLE(list[mid].end, from)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        if (lo < list.size && uLE(list[lo].start, from)) {
            return list[lo].end
        }
        return from
    }

    fun trimBelow(cutoff: Long) {
        if (cutoff == 0L) return
        remove(0L, cutoff)
    }

    fun keepNewest(maxCount: Int) {
        if (list.size > maxCount) {
            list.subList(0, list.size - maxCount).clear()
        }
    }

    fun overlapping(start: Long, end: Long): List<StreamRange> {
        if (!uLT(start, end) || list.isEmpty()) return emptyList()
        var lo = 0
        var hi = list.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLE(list[mid].end, start)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        val out = ArrayList<StreamRange>()
        var i = lo
        while (i < list.size && uLT(list[i].start, end)) {
            out.add(list[i])
            i += 1
        }
        return out
    }

    fun ackRanges(maxCount: Int): List<StreamAckRange> {
        if (list.isEmpty()) return emptyList()
        val cap = minOf(maxCount, list.size)
        val out = ArrayList<StreamAckRange>(cap)
        var i = list.size - 1
        while (i >= 0 && out.size < maxCount) {
            val r = list[i]
            out.add(StreamAckRange(r.start, r.end - 1L))
            i -= 1
        }
        return out
    }
}

// MARK: - Chunked FIFO Byte Queue (Zero O(N) Shifts)

internal class StreamByteQueue {
    private val chunks = ArrayList<ByteArray>()
    private var headChunk = 0
    private var headOffset = 0
    var count: Int = 0
        private set

    fun push(data: ByteArray) {
        if (data.isEmpty()) return
        chunks.add(data)
        count += data.size
    }

    fun read(maxBytes: Int): ByteArray {
        if (count <= 0 || maxBytes <= 0) return EMPTY_BYTES
        val take = minOf(count, maxBytes)
        if (headChunk < chunks.size) {
            val first = chunks[headChunk]
            val avail = first.size - headOffset
            if (take <= avail) {
                val slice = if (headOffset == 0 && take == first.size) {
                    first
                } else {
                    first.copyOfRange(headOffset, headOffset + take)
                }
                headOffset += take
                count -= take
                if (headOffset >= first.size) {
                    chunks[headChunk] = EMPTY_BYTES
                    headChunk += 1
                    headOffset = 0
                    compactIfNeeded()
                }
                return slice
            }
        }
        val out = ByteArray(take)
        var pos = 0
        var rem = take
        while (rem > 0 && headChunk < chunks.size) {
            val c = chunks[headChunk]
            val avail = c.size - headOffset
            val n = minOf(rem, avail)
            System.arraycopy(c, headOffset, out, pos, n)
            pos += n
            headOffset += n
            rem -= n
            count -= n
            if (headOffset >= c.size) {
                chunks[headChunk] = EMPTY_BYTES
                headChunk += 1
                headOffset = 0
            }
        }
        compactIfNeeded()
        return out
    }

    fun discard(nRaw: Int) {
        var rem = minOf(nRaw, count)
        while (rem > 0 && headChunk < chunks.size) {
            val c = chunks[headChunk]
            val avail = c.size - headOffset
            if (rem >= avail) {
                rem -= avail
                count -= avail
                chunks[headChunk] = EMPTY_BYTES
                headChunk += 1
                headOffset = 0
            } else {
                headOffset += rem
                count -= rem
                rem = 0
            }
        }
        compactIfNeeded()
    }

    fun appendAt(into: StreamByteBuf, offset: Int, length: Int) {
        if (length <= 0 || offset < 0 || offset + length > count) return
        var skip = offset
        var idx = headChunk
        var off = headOffset
        while (idx < chunks.size) {
            val avail = chunks[idx].size - off
            if (skip < avail) {
                off += skip
                break
            }
            skip -= avail
            idx += 1
            off = 0
        }
        var rem = length
        while (rem > 0 && idx < chunks.size) {
            val c = chunks[idx]
            val avail = c.size - off
            val n = minOf(rem, avail)
            into.appendBytes(c, off, n)
            rem -= n
            idx += 1
            off = 0
        }
    }

    fun reset() {
        chunks.clear()
        headChunk = 0
        headOffset = 0
        count = 0
    }

    private fun compactIfNeeded() {
        if (headChunk > 0 && headChunk >= chunks.size - headChunk) {
            chunks.subList(0, headChunk).clear()
            headChunk = 0
        }
    }
}

// MARK: - Adaptive Reordering Tolerance (mirrors `internal/stream/reorder.go`)

internal class StreamReorderTracker(nowNanos: Long = System.nanoTime()) {
    companion object {
        private const val MAX_WIDEN = 4
        private const val QUIET_RTTS = 64.0
    }

    var widen: Int = 0
        private set
    private val recent = LongArray(64)
    private val recentPhase = IntArray(64)
    private val recentSize = IntArray(64)
    private val recentCopied = BooleanArray(64)
    private var nextIdx = 0
    private var quietFromNanos = nowNanos

    val countRule: Boolean get() = widen == 0

    fun extraSeconds(minRTT: Double): Double = (minRTT / 4.0) * widen.toDouble()

    fun declared(
        pn: Long,
        repairable: Boolean,
        phase: Int = StreamBBR.PHASE_UNCOUNTED,
        size: Int = 0,
        copied: Boolean = false
    ) {
        if (repairable) return
        recent[nextIdx] = pn + 1L // 0 = empty slot
        recentPhase[nextIdx] = phase
        recentSize[nextIdx] = size
        recentCopied[nextIdx] = copied
        nextIdx = (nextIdx + 1) % recent.size
    }

    fun covered(pn: Long) {
        val target = pn + 1L
        for (i in recent.indices) {
            if (recent[i] == target) {
                recent[i] = 0L
                recentSize[i] = 0
            }
        }
    }

    fun acked(
        ranges: List<StreamAckRange>,
        nowNanos: Long,
        onSpurious: ((phase: Int, size: Int, copied: Boolean) -> Unit)? = null
    ): Int {
        var n = 0
        for (i in recent.indices) {
            val v = recent[i]
            if (v == 0L || !StreamWireCodec.inRanges(ranges, v - 1L)) continue
            val phase = recentPhase[i]
            val size = recentSize[i]
            val copied = recentCopied[i]
            recent[i] = 0L
            recentSize[i] = 0
            n += 1
            widen = minOf(widen + 1, MAX_WIDEN)
            quietFromNanos = nowNanos
            if (size > 0) {
                onSpurious?.invoke(phase, size, copied)
            }
        }
        return n
    }

    fun decay(nowNanos: Long, srtt: Double) {
        if (widen <= 0 || srtt <= 0.0 || (nowNanos - quietFromNanos) * 1e-9 < QUIET_RTTS * srtt) {
            return
        }
        quietFromNanos = nowNanos
        widen -= 1
    }
}

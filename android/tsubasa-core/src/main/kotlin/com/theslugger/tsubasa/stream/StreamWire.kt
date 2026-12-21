package com.theslugger.tsubasa.stream

// MARK: - rc.3 Stream Wire Framing & Data Structures (bit-exact with `tsubasa/internal/stream/wire.go`)

internal val EMPTY_BYTES = ByteArray(0)

internal fun uLT(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) < 0
internal fun uLE(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) <= 0
internal fun uGT(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) > 0
internal fun uGE(a: Long, b: Long): Boolean = java.lang.Long.compareUnsigned(a, b) >= 0
internal fun uMax(a: Long, b: Long): Long = if (uGT(a, b)) a else b
internal fun uMin(a: Long, b: Long): Long = if (uLT(a, b)) a else b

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

    fun clear() {
        size = 0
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

    fun toByteArray(): ByteArray = if (size == 0) EMPTY_BYTES else buf.copyOf(size)

    fun sliceUntil(end: Int): ByteArray {
        val e = minOf(maxOf(0, end), size)
        return if (e == 0) EMPTY_BYTES else buf.copyOf(e)
    }

    fun sliceFrom(start: Int): ByteArray {
        if (start >= size) return EMPTY_BYTES
        val s = maxOf(0, start)
        return buf.copyOfRange(s, size)
    }
}

internal enum class StreamFrameType(val code: Byte) {
    STREAM(0x01),
    MAX_DATA(0x03),
    RESET(0x04),
    OPEN(0x05),
    PING(0x06),
    REPAIR(0x07),
    ACK_FREQ(0x09),
    DATAGRAM(0x0A),
    MEMBER(0x0B),
    SEEN(0x0C),
    TALLY(0x0D),
    WINDOWS(0x0E),
    GONE(0x0F);

    val isReport: Boolean
        get() = this == TALLY || this == SEEN || this == GONE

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
    const val MEMBER_ROOM = 1 + 2 + 3                      // 6 bytes worst-case
    const val REPAIR_HEADER = 1 + 10 + 2 + 2 + 4 + 3       // 22 bytes worst-case
    const val SEEN_EVERY = 16
    const val SEEN_ROOM = 5
    const val DATAGRAM_OVERHEAD = 64

    const val STRIPE_MIN = 64
    const val STRIPE_MAX = 256
    const val MAX_STRIPE_SPAN = 4 * STRIPE_MAX             // 1024
    const val MAX_STRIPES_NAMED = 32
}

internal class StreamWireFrame(val type: StreamFrameType) {
    var id: Long = 0L
    var off: Long = 0L
    var fin: Boolean = false
    var data: ByteArray = EMPTY_BYTES
    var max: Long = 0L
    var code: Int = 0
    var addr: String = ""
    var seed: Long = 0L // UInt32 in low 32 bits
    var tally: StreamTally? = null
}

internal data class ParsedStreamPacket(
    val pn: Long,
    val below: Long,
    val frames: List<StreamWireFrame>
)

/** Cursor reader over a packet slice, mirroring Go `stream.reader` (`wire.go:58`). */
internal class StreamWireReader(
    private val buf: ByteArray,
    start: Int = 0,
    private val end: Int = buf.size
) {
    var pos: Int = start
        private set
    var failed: Boolean = false
        private set

    val remaining: Int get() = maxOf(0, end - pos)

    fun readByte(): Int {
        if (failed || pos >= end) {
            failed = true
            return 0
        }
        val b = buf[pos].toInt() and 0xFF
        pos += 1
        return b
    }

    fun readUv(): Long {
        if (failed) return 0L
        var x = 0L
        var s = 0
        var i = 0
        while (pos < end) {
            if (i == 10) {
                failed = true
                return 0L
            }
            val b = buf[pos].toInt() and 0xFF
            pos += 1
            if (b < 0x80) {
                if (i == 9 && b > 1) {
                    failed = true
                    return 0L
                }
                return x or (b.toLong() shl s)
            }
            x = x or ((b and 0x7F).toLong() shl s)
            s += 7
            i += 1
        }
        failed = true
        return 0L
    }

    fun readBytes(n: Int): ByteArray {
        if (failed || n < 0 || pos + n > end) {
            failed = true
            return EMPTY_BYTES
        }
        if (n == 0) return EMPTY_BYTES
        val out = buf.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    fun readBE32(): Long {
        if (failed || pos + 4 > end) {
            failed = true
            return 0L
        }
        val v = ((buf[pos].toLong() and 0xFFL) shl 24) or
            ((buf[pos + 1].toLong() and 0xFFL) shl 16) or
            ((buf[pos + 2].toLong() and 0xFFL) shl 8) or
            (buf[pos + 3].toLong() and 0xFFL)
        pos += 4
        return v
    }

    fun subReader(length: Int): StreamWireReader? {
        if (failed || length < 0 || pos + length > end) {
            failed = true
            return null
        }
        val sub = StreamWireReader(buf, pos, pos + length)
        pos += length
        return sub
    }
}

internal object StreamWireCodec {
    fun uvLen(value: Long): Int {
        var v = value
        var n = 1
        while ((v ushr 7) != 0L) {
            n += 1
            v = v ushr 7
        }
        return n
    }

    fun appendUvarint(out: StreamByteBuf, value: Long) {
        var v = value
        while ((v ushr 7) != 0L) {
            out.appendByte(((v and 0x7FL) or 0x80L).toInt())
            v = v ushr 7
        }
        out.appendByte(v.toInt())
    }

    fun appendBE32(out: StreamByteBuf, v: Long) {
        out.appendByte((v ushr 24).toInt())
        out.appendByte((v ushr 16).toInt())
        out.appendByte((v ushr 8).toInt())
        out.appendByte(v.toInt())
    }

    /** Prepends `[0x00 | len(reports) uv | reports]` when `reports` is non-empty (`wire.go:214`). */
    fun appendReportPart(out: StreamByteBuf, reports: ByteArray) {
        if (reports.isEmpty()) return
        out.appendByte(0x00)
        appendUvarint(out, reports.size.toLong())
        out.appendBytes(reports)
    }

    /**
     * Strips any leading `[0x00 | n uv | report[n]]` prefix and returns the packet's
     * own numbered content (`[pn uv | below uv | frame...]`), or `null` if malformed (`wire.go:223`).
     */
    fun ownPart(packet: ByteArray): ByteArray? {
        if (packet.isEmpty() || packet[0] != 0.toByte()) return packet
        val r = StreamWireReader(packet, 1, packet.size)
        val n = r.readUv()
        if (r.failed || uGT(n, r.remaining.toLong())) return null
        val start = r.pos + n.toInt()
        return if (start == packet.size) EMPTY_BYTES else packet.copyOfRange(start, packet.size)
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

    fun appendWindows(out: StreamByteBuf, streamWindow: Long, connWindow: Long) {
        out.appendByte(StreamFrameType.WINDOWS.code.toInt())
        appendUvarint(out, streamWindow)
        appendUvarint(out, connWindow)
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

    fun appendDatagram(out: StreamByteBuf, id: Long, payload: ByteArray) {
        out.appendByte(StreamFrameType.DATAGRAM.code.toInt())
        appendUvarint(out, id)
        appendUvarint(out, payload.size.toLong())
        out.appendBytes(payload)
    }

    fun appendMember(out: StreamByteBuf, index: Int, off: Long) {
        out.appendByte(StreamFrameType.MEMBER.code.toInt())
        appendUvarint(out, index.toLong())
        appendUvarint(out, off)
    }

    fun appendRepair(out: StreamByteBuf, first: Long, span: Long, k: Int, seed: Long, coded: ByteArray) {
        out.appendByte(StreamFrameType.REPAIR.code.toInt())
        appendUvarint(out, first)
        appendUvarint(out, span)
        appendUvarint(out, k.toLong())
        appendBE32(out, seed)
        appendUvarint(out, coded.size.toLong())
        out.appendBytes(coded)
    }

    fun appendSeen(out: StreamByteBuf, lost: Long, of: Long) {
        out.appendByte(StreamFrameType.SEEN.code.toInt())
        appendUvarint(out, lost)
        appendUvarint(out, of)
    }

    fun appendGone(out: StreamByteBuf) {
        out.appendByte(StreamFrameType.GONE.code.toInt())
    }

    fun appendTally(out: StreamByteBuf, t: StreamTally) {
        out.appendByte(StreamFrameType.TALLY.code.toInt())
        appendUvarint(out, t.largest)
        appendUvarint(out, t.delay)
        appendUvarint(out, t.largest + 1L - t.settled)
        appendUvarint(out, t.largest + 1L - t.next)
        appendUvarint(out, t.missing)
        appendUvarint(out, t.bytes)
        appendUvarint(out, t.ahead)
        var n = (t.stripes.size.toLong() shl 1)
        if (t.more) n = n or 1L
        appendUvarint(out, n)
        var prev = t.largest
        for (i in t.stripes.indices) {
            val s = t.stripes[i]
            if (i == 0) {
                appendUvarint(out, prev - s.first)
            } else {
                appendUvarint(out, s.first - prev)
            }
            prev = s.first
            if (s.whole) {
                out.appendByte(0)
            } else {
                appendUvarint(out, (s.packets + 1).toLong())
                appendUvarint(out, s.repairs.toLong())
            }
        }
    }

    fun readTally(r: StreamWireReader): StreamTally? {
        val largest = r.readUv()
        val delay = r.readUv()
        val settledDelta = r.readUv()
        val nextDelta = r.readUv()
        val missing = r.readUv()
        val bytes = r.readUv()
        val ahead = r.readUv()
        val n = r.readUv()
        if (r.failed ||
            uGT(settledDelta, largest + 1L) ||
            uGT(nextDelta, largest + 1L) ||
            uGT(n ushr 1, StreamWireConstants.MAX_STRIPES_NAMED.toLong())
        ) {
            return null
        }
        val settled = largest + 1L - settledDelta
        val next = largest + 1L - nextDelta
        val more = (n and 1L) != 0L
        val count = (n ushr 1).toInt()
        val stripes = if (count == 0) emptyList() else ArrayList<HeldStripe>(count)
        var prev = largest
        for (i in 0 until count) {
            val gap = r.readUv()
            val first: Long = when {
                i == 0 && uLE(gap, prev) -> prev - gap
                i > 0 && gap != 0L && uLE(gap, largest - prev) -> prev + gap
                else -> return null
            }
            prev = first
            val st = r.readUv()
            val hs = if (st == 0L) {
                HeldStripe(first = first, whole = true)
            } else {
                val rep = r.readUv()
                if (uGT(st - 1L, StreamWireConstants.STRIPE_MAX.toLong()) ||
                    uGT(rep, (4 * StreamWireConstants.STRIPE_MAX).toLong())
                ) {
                    return null
                }
                HeldStripe(first = first, whole = false, packets = (st - 1L).toInt(), repairs = rep.toInt())
            }
            if (r.failed || first == 0L) return null
            (stripes as ArrayList<HeldStripe>).add(hs)
        }
        return StreamTally(
            largest = largest,
            delay = delay,
            settled = settled,
            next = next,
            missing = missing,
            bytes = bytes,
            ahead = ahead,
            stripes = stripes,
            more = more
        )
    }

    /**
     * Parses an `rc.3` stream packet:
     * `packet = [ 0x00 | n uv | report[n] ] [ pn uv | below uv | frame... ]`
     * matching `tsubasa/internal/stream/wire.go:parsePacket` bit-for-bit.
     */
    fun parsePacket(packet: ByteArray): ParsedStreamPacket? {
        val out = ArrayList<StreamWireFrame>(4)
        val hdr = LongArray(2)
        if (!parsePacketInto(packet, out, hdr)) return null
        return ParsedStreamPacket(pn = hdr[0], below = hdr[1], frames = out)
    }

    /**
     * Zero-allocation-per-packet parser into caller-reused [out] list and 2-element [headerOut]
     * (`headerOut[0] = pn`, `headerOut[1] = below`), matching upstream `v301.01` `parsePacketInto`.
     */
    fun parsePacketInto(
        packet: ByteArray,
        out: MutableList<StreamWireFrame>,
        headerOut: LongArray
    ): Boolean {
        out.clear()
        if (packet.isEmpty()) return false
        val r = StreamWireReader(packet, 0, packet.size)

        if (packet[0] == 0.toByte()) {
            r.readByte()
            val n = r.readUv()
            if (r.failed || uGT(n, r.remaining.toLong())) return false
            val repReader = r.subReader(n.toInt()) ?: return false
            if (!parseFrames(repReader, out, reports = true)) return false
            if (r.remaining == 0) {
                headerOut[0] = 0L
                headerOut[1] = 0L
                return true
            }
        }

        val pn = r.readUv()
        val below = r.readUv()
        if (r.failed || pn == 0L) return false
        if (!parseFrames(r, out, reports = false)) return false
        headerOut[0] = pn
        headerOut[1] = below
        return true
    }

    private fun parseFrames(
        r: StreamWireReader,
        out: MutableList<StreamWireFrame>,
        reports: Boolean
    ): Boolean {
        while (r.remaining > 0 && !r.failed) {
            val rawType = r.readByte()
            val ft = StreamFrameType.fromCode(rawType) ?: return false
            if (ft.isReport != reports) return false
            val f = StreamWireFrame(ft)
            when (ft) {
                StreamFrameType.STREAM -> {
                    val flags = r.readByte()
                    f.fin = (flags and StreamWireConstants.FLAG_FIN) != 0
                    f.id = r.readUv()
                    f.off = r.readUv()
                    val n = r.readUv()
                    if (r.failed || uGT(n, r.remaining.toLong())) return false
                    f.data = r.readBytes(n.toInt())
                }

                StreamFrameType.MAX_DATA, StreamFrameType.WINDOWS -> {
                    f.id = r.readUv()
                    f.max = r.readUv()
                }

                StreamFrameType.RESET -> {
                    f.id = r.readUv()
                    f.code = r.readByte()
                }

                StreamFrameType.OPEN -> {
                    f.id = r.readUv()
                    val n = r.readByte()
                    val rawAddr = r.readBytes(n)
                    if (r.failed) return false
                    f.addr = String(rawAddr, Charsets.UTF_8)
                }

                StreamFrameType.PING, StreamFrameType.GONE -> {}

                StreamFrameType.TALLY -> {
                    val t = readTally(r) ?: return false
                    f.tally = t
                }

                StreamFrameType.SEEN -> {
                    f.off = r.readUv()
                    f.max = r.readUv()
                    if (uGT(f.off, f.max)) return false
                }

                StreamFrameType.ACK_FREQ -> {
                    f.id = r.readUv()
                    f.max = r.readUv()
                    f.off = r.readUv()
                }

                StreamFrameType.DATAGRAM -> {
                    f.id = r.readUv()
                    val n = r.readUv()
                    if (r.failed || uGT(n, r.remaining.toLong())) return false
                    f.data = r.readBytes(n.toInt())
                }

                StreamFrameType.MEMBER -> {
                    f.id = r.readUv()
                    f.off = r.readUv()
                }

                StreamFrameType.REPAIR -> {
                    f.off = r.readUv()
                    f.max = r.readUv()
                    f.id = r.readUv()
                    f.seed = r.readBE32()
                    val rawLen = r.readUv()
                    val clampedLen = if (uGT(rawLen, 65536L)) 65536 else rawLen.toInt()
                    f.data = r.readBytes(clampedLen)
                }
            }
            if (r.failed) return false
            out.add(f)
        }
        return !r.failed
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

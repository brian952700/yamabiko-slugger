// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.wire.AckPayload
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.FrameCodec
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class HopStatus(
    val hop: Int,
    val minRttNanos: Long,
    val loss: Double,
    val btlBw: Double,
    val win: DropWindow
)

/**
 * Wire Protocol v2 piggybacked TLV fields state machine matching `tsubasa/link/fields.go`.
 *
 * Manages:
 * - Versioned declarations `0x10..0x17` with RFC 1982 signed 16-bit version comparison,
 *   exponential backoff (`retell`), and stop-immediately on matching `FieldSeen` (`0x02`).
 * - Non-declarations: `FieldReport` (`0x01`, 37B), `FieldSeen` (`0x02`),
 *   `FieldWantHops` (`0x03`), `FieldHops` (`0x04`).
 */
class LinkFields {
    companion object {
        const val N_DECL = (FrameCodec.FIELD_DECL_HI - FrameCodec.FIELD_DECL_LO) + 1 // 8

        const val DUE_SEEN = 1 shl 0
        const val DUE_DECL = 1 shl 1
        const val DUE_ASK = 1 shl 2
        const val DUE_HOPS = 1 shl 3

        private const val MIN_RETELL_NANOS = 20_000_000L

        internal fun rfc1982Greater(ver: Int, prevVer: Int): Boolean =
            ((ver - prevVer).toShort()) > 0

        fun encodeHops(hops: List<HopStatus>): ByteArray {
            val out = ByteArrayOutputStream(hops.size * FrameCodec.HOP_LEN)
            for (hs in hops) {
                if (out.size() + FrameCodec.HOP_LEN > 255) break
                val rttMs = (hs.minRttNanos / 1_000_000L).coerceIn(0L, 0xFFFFL).toInt()
                val lossQ16 = (hs.loss * 65535.0 + 0.5).toLong().coerceIn(0L, 0xFFFFL).toInt()
                val rateKbps = (hs.btlBw * 8.0 / 1000.0 + 0.5).toLong().coerceIn(0L, 0xFFFF_FFFFL)
                val lo = hs.win.lo.coerceIn(0, 0xFFFF)
                val hi = hs.win.hi.coerceIn(0, 0xFFFF)
                val buf = ByteArray(FrameCodec.HOP_LEN)
                buf[0] = hs.hop.coerceIn(0, 0xFF).toByte()
                FrameCodec.putBE16(buf, 1, rttMs)
                FrameCodec.putBE16(buf, 3, lossQ16)
                FrameCodec.putBE32(buf, 5, rateKbps)
                FrameCodec.putBE16(buf, 9, lo)
                FrameCodec.putBE16(buf, 11, hi)
                out.write(buf)
            }
            return out.toByteArray()
        }

        fun parseHops(v: ByteArray): List<HopStatus> {
            val count = v.size / FrameCodec.HOP_LEN
            val out = ArrayList<HopStatus>(count)
            var off = 0
            while (off + FrameCodec.HOP_LEN <= v.size) {
                val hop = v[off].toInt() and 0xFF
                val rttMs = FrameCodec.readBE16(v, off + 1)
                val lossQ16 = FrameCodec.readBE16(v, off + 3)
                val rateKbps = FrameCodec.readBE32(v, off + 5)
                val lo = FrameCodec.readBE16(v, off + 9)
                val hi = FrameCodec.readBE16(v, off + 11)
                out.add(
                    HopStatus(
                        hop = hop,
                        minRttNanos = rttMs.toLong() * 1_000_000L,
                        loss = lossQ16.toDouble() / 65535.0,
                        btlBw = rateKbps.toDouble() * 1000.0 / 8.0,
                        win = DropWindow(lo, hi)
                    )
                )
                off += FrameCodec.HOP_LEN
            }
            return out
        }
    }

    internal class Declaration {
        var value: ByteArray = ByteArray(0)
        var ver: Int = 0 // UInt16
        var said: Boolean = false
        var seen: Boolean = false
        var firstNanos: Long = 0L
        var againNanos: Long = 0L
        var hasAgain: Boolean = false
        var tries: Int = 0
    }

    private class PeerDecl {
        var ver: Int = 0 // UInt16
        var have: Boolean = false
    }

    data class ToldResult(
        val events: List<LinkEvent>,
        val fresh: Boolean,
        val repeat: Boolean
    )

    private val lock = ReentrantLock()
    private val mine = Array(N_DECL) { Declaration() }
    private val theirs = Array(N_DECL) { PeerDecl() }
    private val seenBuf = ByteArrayOutputStream()

    internal val owed = AtomicInteger(0)
    internal val due = AtomicInteger(0)

    private val hopsAtNanos = AtomicLong(0L)
    @Volatile private var hopsProvider: (() -> List<HopStatus>)? = null
    private var hopsVal: ByteArray = ByteArray(0)

    internal val everyNanos = AtomicLong(0L)
    private var wantUs: Long = 0L
    internal val roundNanos = AtomicLong(0L)

    val hasOwed: Boolean get() = owed.get() != 0
    val isDue: Boolean get() = owed.get() != 0 || due.get() != 0
    val reportsEveryNanos: Long get() = everyNanos.get()

    fun markOwed(mask: Int) {
        if (mask != 0) {
            owed.getAndUpdate { it or mask }
        }
    }

    fun setHopsFrom(fn: (() -> List<HopStatus>)?) {
        hopsProvider = fn
    }

    fun askHops(nowNanos: Long, hsRttNanos: Long): Boolean {
        val at = hopsAtNanos.get()
        if (at != 0L && (nowNanos - at) < retellNanos(1, hsRttNanos)) {
            return false
        }
        hopsAtNanos.set(nowNanos)
        due.getAndUpdate { it or DUE_ASK }
        return true
    }

    /** Declares `value` under declaration `tag` (`0x10..0x17`). Returns true if value changed. */
    fun declare(tag: Int, value: ByteArray): Boolean = lock.withLock {
        declareLocked(tag, value)
    }

    internal fun declareLocked(tag: Int, value: ByteArray): Boolean {
        val idx = tag - FrameCodec.FIELD_DECL_LO
        if (idx !in 0 until N_DECL || value.size > 253) return false
        val d = mine[idx]
        if (d.said && d.value.contentEquals(value)) return false
        d.value = value.copyOf()
        d.ver = (d.ver + 1) and 0xFFFF
        d.said = true
        d.seen = false
        d.tries = 0
        d.againNanos = 0L
        d.hasAgain = false
        due.getAndUpdate { it or DUE_DECL }
        return true
    }

    /** Declares `FieldEvery` if not yet declared or shorter than previous interval. Returns true if changed. */
    fun wantReports(dNanos: Long): Long? = lock.withLock {
        val us = (dNanos / 1_000L).coerceIn(1L, 0xFFFF_FFFFL)
        if (wantUs == 0L || us < wantUs) {
            wantUs = us
            val v = ByteArray(4)
            FrameCodec.putBE32(v, 0, us)
            declareLocked(FrameCodec.FIELD_EVERY, v)
            us * 1_000L
        } else {
            null
        }
    }

    fun retellNanos(tries: Int, hsRttNanos: Long): Long {
        var base = roundNanos.get()
        if (base <= 0L) base = hsRttNanos
        val shift = minOf(maxOf(tries - 1, 0), 6)
        return maxOf(2L * base, MIN_RETELL_NANOS) shl shift
    }

    fun hasDueNonReport(nowNanos: Long): Boolean {
        val d = due.get()
        if ((d and DUE_DECL.inv()) != 0) return true
        if ((d and DUE_DECL) != 0) {
            return lock.withLock {
                mine.any { it.said && !it.seen && (!it.hasAgain || nowNanos >= it.againNanos) }
            }
        }
        return false
    }

    /**
     * Packs fields ready for `path` within `room` bytes.
     * Matches `link/fields.go:gather`.
     */
    fun gather(
        path: Int,
        nowNanos: Long,
        room: Int,
        alone: Boolean,
        hsRttNanos: Long,
        claimReport: (Int) -> AckPayload?
    ): ByteArray {
        if (room <= 0) return ByteArray(0)
        val out = ByteArrayOutputStream()
        lock.withLock {
            if (seenBuf.size() > 0 && out.size() + 2 + seenBuf.size() <= room) {
                FrameCodec.appendField(out, FrameCodec.FIELD_SEEN, seenBuf.toByteArray())
                seenBuf.reset()
                due.getAndUpdate { it and DUE_SEEN.inv() }
            }
            for (i in 0 until N_DECL) {
                val d = mine[i]
                if (!d.said || d.seen || out.size() + 4 + d.value.size > room) continue
                val tag = FrameCodec.FIELD_DECL_LO + i
                out.write(tag)
                out.write(2 + d.value.size)
                out.write((d.ver ushr 8) and 0xFF)
                out.write(d.ver and 0xFF)
                if (d.value.isNotEmpty()) out.write(d.value)
                if (d.tries == 0 || (alone && (!d.hasAgain || nowNanos >= d.againNanos))) {
                    d.tries += 1
                    if (d.tries == 1) {
                        d.firstNanos = nowNanos
                    }
                    d.againNanos = nowNanos + retellNanos(d.tries, hsRttNanos)
                    d.hasAgain = true
                }
            }
            val curDue = due.get()
            if ((curDue and DUE_ASK) != 0 && out.size() + 2 <= room) {
                out.write(FrameCodec.FIELD_WANT_HOPS)
                out.write(0)
                due.getAndUpdate { it and DUE_ASK.inv() }
            }
            if ((curDue and DUE_HOPS) != 0 && out.size() + 2 + hopsVal.size <= room) {
                FrameCodec.appendField(out, FrameCodec.FIELD_HOPS, hopsVal)
                due.getAndUpdate { it and DUE_HOPS.inv() }
            }
        }
        var remainingOwed = owed.get()
        var first = true
        while (remainingOwed != 0 && out.size() + 2 + FrameCodec.ACK_LEN <= room) {
            val targetPath = if (first && ((remainingOwed ushr path) and 1) != 0) {
                path
            } else {
                Integer.numberOfTrailingZeros(remainingOwed)
            }
            first = false
            remainingOwed = remainingOwed and (1 shl targetPath).inv()
            val ack = claimReport(targetPath)
            if (ack != null) {
                out.write(FrameCodec.FIELD_REPORT)
                out.write(FrameCodec.ACK_LEN)
                out.write(FrameCodec.encodeAck(ack))
            }
        }
        return out.toByteArray()
    }

    /**
     * Atomically clears `path`'s owed bit; returns true if it was previously set.
     */
    fun takeOwedBit(path: Int): Boolean {
        val bit = 1 shl path
        val prev = owed.getAndUpdate { it and bit.inv() }
        return (prev and bit) != 0
    }

    /**
     * Processes received TLV fields from `path`, matching `link/fields.go:told`.
     */
    fun told(
        fields: ByteArray,
        path: Int,
        nowNanos: Long,
        wake: Boolean,
        onReport: (AckPayload, Long, Boolean) -> Unit,
        onDeclared: (Int, ByteArray) -> List<LinkEvent>
    ): ToldResult {
        val events = ArrayList<LinkEvent>()
        var fresh = false
        var repeat = false
        var off = 0
        while (off < fields.size) {
            val next = FrameCodec.nextField(fields, off) ?: break
            off = next.nextOffset
            val tag = next.tag
            val v = next.value
            when {
                tag == FrameCodec.FIELD_REPORT -> {
                    val ack = FrameCodec.parseAck(v)
                    if (ack != null) {
                        onReport(ack, nowNanos, wake)
                        events.add(LinkEvent.Reported(ack.path))
                    }
                }
                tag == FrameCodec.FIELD_WANT_HOPS -> {
                    val hops = hopsProvider?.invoke() ?: emptyList()
                    lock.withLock {
                        hopsVal = encodeHops(hops)
                    }
                    due.getAndUpdate { it or DUE_HOPS }
                    fresh = true
                }
                tag == FrameCodec.FIELD_HOPS -> {
                    hopsAtNanos.set(0L)
                    events.add(LinkEvent.Hops(parseHops(v)))
                }
                tag == FrameCodec.FIELD_SEEN -> {
                    lock.withLock {
                        var i = 0
                        while (i + 3 <= v.size) {
                            val dTag = v[i].toInt() and 0xFF
                            if (dTag in FrameCodec.FIELD_DECL_LO..FrameCodec.FIELD_DECL_HI) {
                                val ver = FrameCodec.readBE16(v, i + 1)
                                val d = mine[dTag - FrameCodec.FIELD_DECL_LO]
                                if (d.said && !d.seen && d.ver == ver) {
                                    d.seen = true
                                    if (d.tries == 1) {
                                        val rtt = nowNanos - d.firstNanos
                                        if (rtt > 0L) roundNanos.set(rtt)
                                    }
                                }
                            }
                            i += 3
                        }
                        val unseen = mine.any { it.said && !it.seen }
                        if (!unseen) {
                            due.getAndUpdate { it and DUE_DECL.inv() }
                        }
                    }
                }
                tag in FrameCodec.FIELD_DECL_LO..FrameCodec.FIELD_DECL_HI && v.size >= 2 -> {
                    val ver = FrameCodec.readBE16(v, 0)
                    val isNew = lock.withLock {
                        val t = theirs[tag - FrameCodec.FIELD_DECL_LO]
                        val newer = !t.have || rfc1982Greater(ver, t.ver)
                        if (newer) {
                            t.ver = ver
                            t.have = true
                        }
                        updateSeenLocked(tag, t.ver)
                        due.getAndUpdate { it or DUE_SEEN }
                        newer
                    }
                    if (isNew) {
                        fresh = true
                        val body = if (v.size > 2) v.copyOfRange(2, v.size) else ByteArray(0)
                        if (tag == FrameCodec.FIELD_EVERY && body.size >= 4) {
                            val us = FrameCodec.readBE32(body, 0)
                            everyNanos.set(us * 1_000L)
                        }
                        events.addAll(onDeclared(tag, body))
                    } else {
                        repeat = true
                    }
                }
            }
        }
        return ToldResult(events, fresh, repeat)
    }

    private fun updateSeenLocked(tag: Int, ver: Int) {
        val cur = seenBuf.toByteArray()
        var found = false
        var i = 0
        while (i + 3 <= cur.size) {
            if ((cur[i].toInt() and 0xFF) == tag) {
                cur[i + 1] = ((ver ushr 8) and 0xFF).toByte()
                cur[i + 2] = (ver and 0xFF).toByte()
                found = true
                break
            }
            i += 3
        }
        if (found) {
            seenBuf.reset()
            seenBuf.write(cur)
        } else {
            seenBuf.write(tag and 0xFF)
            seenBuf.write((ver ushr 8) and 0xFF)
            seenBuf.write(ver and 0xFF)
        }
    }

    /** Test helper: inspects whether local declaration `tag` has been acknowledged by peer. */
    internal fun isDeclarationSeen(tag: Int): Boolean = lock.withLock {
        val idx = tag - FrameCodec.FIELD_DECL_LO
        idx in 0 until N_DECL && mine[idx].said && mine[idx].seen
    }

    /** Test helper: inspects local declaration version. */
    internal fun declarationVersion(tag: Int): Int = lock.withLock {
        val idx = tag - FrameCodec.FIELD_DECL_LO
        if (idx in 0 until N_DECL) mine[idx].ver else 0
    }
}

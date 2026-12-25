// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

import com.theslugger.tsubasa.fec.FECBlock
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.FECRepair
import com.theslugger.tsubasa.link.PathEstimator
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.abs
import kotlin.random.Random

// MARK: - Public Exceptions, Config & Stats

sealed class StreamException(message: String) : Exception(message) {
    class Closed : StreamException("stream: connection closed")
    class Reset(val code: Int) : StreamException("stream: reset (code=$code)")
    class Timeout : StreamException("stream: read deadline exceeded")
    class AddressTooLong : StreamException("stream: address exceeds 255 bytes")
    class DatagramTooLarge : StreamException("stream: datagram too large for a packet")
    class Unavailable : StreamException("stream: server does not support streams")
}

data class StreamStats(
    val srttMs: Double = 0.0,
    val minRttMs: Double = 0.0,
    val bandwidthBps: Double = 0.0,
    val cwnd: Int = 0,
    val inflight: Int = 0,
    val streams: Int = 0,
    val tailRepairs: Long = 0L,
    val tailRebuilt: Long = 0L,
    val lost: Long = 0L,
    val ptos: Long = 0L,
    val lossRate: Double = -1.0,
    val packetLoss: Double = 0.0,
    val stripes: Long = 0L,
    val stripePackets: Long = 0L,
    val whole: Boolean = false,
    val repairedStripes: Long = 0L,
    val repairsIn: Long = 0L,
    val repairsLate: Long = 0L,
    val repairsOver: Long = 0L,
    val kneeBps: Double = 0.0,
    val mode: String = "startup",
    val filled: Boolean = false
)

class StreamConfig(
    val send: (ByteArray) -> Boolean = { true },
    val maxPacket: () -> Int = { 1200 },
    val sendBatch: ((List<ByteArray>) -> Boolean)? = null,
    val sendWithFiller: ((ByteArray, Boolean) -> Boolean)? = null,
    val sendBatchWithFiller: ((List<ByteArray>, BooleanArray) -> Boolean)? = null,
    val sendOnPath: ((Int, ByteArray, Boolean) -> Boolean)? = null,
    val sendBatchOnPath: ((Int, List<ByteArray>, BooleanArray) -> Boolean)? = null,
    val pathProvider: (() -> PathEstimator)? = null,
    val pathsProvider: (() -> Pair<List<StreamPathDescriptor>, Int>)? = null,
    val reporting: ((Boolean) -> Unit)? = null,
    val reportingOnPath: ((Int, Boolean) -> Unit)? = null,
    val reads312: (() -> Boolean)? = null,
    val reads310: (() -> Boolean)? = null,
    val overhead: Int = 0,
    val resume: CCResume? = null,
    val streamWindow: Long = PROTOCOL_INITIAL_STREAM_WINDOW,
    val connWindow: Long = PROTOCOL_INITIAL_CONN_WINDOW,
    val sendBuffer: Int = DEFAULT_SEND_BUFFER,
    val maxAckDelaySeconds: Double = 0.005,
    val maxStreams: Int = 4096,
    initialRTTSeconds: Double = 0.300,
    initialMSS: Int = 1200,
    val tailRepair: Boolean = true,
    val idleTimeoutSeconds: Double = 120.0,
    val keepaliveSeconds: Double = 20.0,
    val log: ((String) -> Unit)? = null,
    internal val onAccept: ((TsubasaStream) -> Unit)? = null,
    val client: Boolean = (onAccept == null)
) {
    companion object {
        const val PROTOCOL_INITIAL_STREAM_WINDOW: Long = 8L shl 20
        const val PROTOCOL_INITIAL_CONN_WINDOW: Long = 32L shl 20
        const val DEFAULT_SEND_BUFFER: Int = 8 shl 20
    }

    val initialRTTSeconds: Double = if (initialRTTSeconds > 0.0) initialRTTSeconds else 0.300
    val initialMSS: Int = maxOf(1200, initialMSS)
    val streamTop: Long = if (streamWindow == PROTOCOL_INITIAL_STREAM_WINDOW) {
        maxOf(connWindow / 2L, streamWindow)
    } else {
        streamWindow
    }
}

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream + RFC 9221 Datagrams)

class TsubasaStream internal constructor(
    private val conn: StreamConn,
    val id: Long,
    @Volatile var addr: String,
    internal val local: Boolean,
    initialPeerMax: Long
) {
    internal var accepted: Boolean = false

    sealed class NonBlockingReadResult {
        class Data(val bytes: ByteArray) : NonBlockingReadResult()
        object WouldBlock : NonBlockingReadResult()
        object Eof : NonBlockingReadResult()
        class Error(val error: StreamException) : NonBlockingReadResult()
    }

    data class ReadSnapshot(
        val result: NonBlockingReadResult,
        val remainingReadBytes: Int,
        val availableWriteCapacity: Int
    )

    private class OutOfOrderSegment(val off: Long, var data: ByteArray)

    private val lock = ReentrantLock()
    private val cond = lock.newCondition()
    private var waiterCount: Int = 0
    private val sendBufferLimit: Int = conn.cfg.sendBuffer

    // Sending state (`stream.go:30-48`)
    private val sendQ = StreamByteQueue()
    internal var sendNext: Long = 0L
    internal var lately: Long = 0L
    internal var answer: Long = 0L
    internal var unacked: Long = 0L
    internal var writeClosed: Boolean = false
    internal var finSent: Boolean = false
    internal var finAcked: Boolean = false
    internal var fed: Boolean = false
    internal var peerMax: Long = initialPeerMax
    internal var peerTold: Boolean = false
    internal var heardAt: Long = 0L
    internal var openSent: Boolean = false
    internal var openAcked: Boolean = false

    // Receiving state (`stream.go:50-71`)
    private val readQ = StreamByteQueue()
    internal var readClosed: Boolean = false
    internal var consumed: Long = 0L
    internal var recvNext: Long = 0L
    internal var recvHigh: Long = 0L
    internal var recvMax: Long = conn.cfg.streamWindow
    internal var said: Long = 0L
    internal var step: Long = maxOf(conn.cfg.connWindow / StreamConn.CREDIT_STEP, 1L)
    private var pace: Long = conn.cfg.streamWindow
    private var took: Long = 0L
    private var tookAtNanos: Long? = null
    private val segs = ArrayList<OutOfOrderSegment>()
    internal var finRecv: Boolean = false
    internal var recvFinOff: Long = 0L

    // Datagram receive queue
    private val dgIn = ArrayDeque<ByteArray>()

    // Terminal state (`stream.go:73-79`)
    internal var resetSent: Boolean = false
    internal var resetRecv: Boolean = false
    internal var resetAcked: Boolean = false
    internal var wantReset: Boolean = false
    internal var cut: Boolean = false
    internal var stopped: Boolean = false
    internal var resetCode: Int = 0
    internal var streamErr: StreamException? = null

    private var observer: (() -> Unit)? = null

    fun setEventObserver(handler: (() -> Unit)?) {
        val shouldFire = lock.withLock {
            observer = handler
            handler != null && (readQ.count > 0 || (finRecv && uGE(recvNext, recvFinOff)) || streamErr != null)
        }
        if (shouldFire) {
            handler?.invoke()
        }
    }

    private fun signalWaitersLocked() {
        if (waiterCount > 0) {
            cond.signalAll()
        }
    }

    // MARK: - Blocking API

    fun write(data: ByteArray) {
        if (data.isEmpty()) return
        var offset = 0
        val total = data.size
        while (offset < total) {
            var shouldSignal = false
            lock.withLock {
                while (streamErr == null && !writeClosed && sendQ.count >= sendBufferLimit) {
                    waiterCount += 1
                    try {
                        cond.await()
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    } finally {
                        waiterCount -= 1
                    }
                }
                streamErr?.let { throw it }
                if (writeClosed) throw StreamException.Closed()
                val room = maxOf(0, sendBufferLimit - sendQ.count)
                val take = minOf(room, total - offset)
                if (take > 0) {
                    val had = sendQ.count
                    val chunk = if (offset == 0 && take == total) data.copyOf() else data.copyOfRange(offset, offset + take)
                    sendQ.push(chunk)
                    offset += take
                    if (had == 0) {
                        shouldSignal = true
                    }
                }
            }
            if (shouldSignal) {
                conn.signal()
            }
        }
    }

    fun read(maxBytes: Int = 65536, timeoutSeconds: Double? = null): ByteArray {
        val deadlineNanos: Long? = timeoutSeconds?.let { System.nanoTime() + (maxOf(0.0, it) * 1e9).toLong() }
        var needSignal = false
        val out = lock.withLock {
            while (true) {
                if (readQ.count > 0) {
                    val bytes = readQ.read(maxBytes)
                    if (!resetRecv && !resetSent) {
                        consumed += bytes.size.toLong()
                    }
                    if (tellDueLocked()) {
                        needSignal = true
                    }
                    return@withLock bytes
                }
                if (finRecv && uGE(recvNext, recvFinOff)) {
                    return@withLock EMPTY_BYTES
                }
                streamErr?.let { throw it }
                if (readClosed) throw StreamException.Closed()

                if (deadlineNanos != null) {
                    val rem = deadlineNanos - System.nanoTime()
                    if (rem <= 0L) {
                        throw StreamException.Timeout()
                    }
                    waiterCount += 1
                    try {
                        cond.awaitNanos(rem)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    } finally {
                        waiterCount -= 1
                    }
                } else {
                    waiterCount += 1
                    try {
                        cond.await()
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    } finally {
                        waiterCount -= 1
                    }
                }
            }
            @Suppress("UNREACHABLE_CODE")
            EMPTY_BYTES
        }
        if (needSignal) {
            conn.signal()
        }
        return out
    }

    // MARK: - Datagram API

    fun sendDatagram(payload: ByteArray) {
        if (payload.size > conn.maxDatagram()) {
            throw StreamException.DatagramTooLarge()
        }
        lock.withLock {
            streamErr?.let { throw it }
            if (resetSent || resetRecv || writeClosed) {
                throw StreamException.Closed()
            }
        }
        conn.enqueueDatagram(this, payload.copyOf())
    }

    fun readDatagram(timeoutSeconds: Double? = null): ByteArray {
        val deadlineNanos: Long? = timeoutSeconds?.let { System.nanoTime() + (maxOf(0.0, it) * 1e9).toLong() }
        return lock.withLock {
            while (true) {
                if (dgIn.isNotEmpty()) {
                    return@withLock dgIn.removeFirst()
                }
                if (finRecv) return@withLock EMPTY_BYTES
                streamErr?.let { throw it }
                if (readClosed) throw StreamException.Closed()
                if (deadlineNanos != null) {
                    val rem = deadlineNanos - System.nanoTime()
                    if (rem <= 0L) throw StreamException.Timeout()
                    waiterCount += 1
                    try {
                        cond.awaitNanos(rem)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    } finally {
                        waiterCount -= 1
                    }
                } else {
                    waiterCount += 1
                    try {
                        cond.await()
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    } finally {
                        waiterCount -= 1
                    }
                }
            }
            @Suppress("UNREACHABLE_CODE")
            EMPTY_BYTES
        }
    }

    // MARK: - Non-Blocking API (for Event-Driven LocalTCPBridge)

    val availableWriteCapacity: Int
        get() = lock.withLock {
            if (streamErr != null || writeClosed) 0
            else maxOf(0, sendBufferLimit - sendQ.count)
        }

    val bufferedReadBytes: Int
        get() = lock.withLock { readQ.count }

    fun writeNonBlocking(data: ByteArray): Int {
        if (data.isEmpty()) return 0
        var shouldSignal = false
        val take = lock.withLock {
            if (streamErr != null || writeClosed) return@withLock -1
            val room = maxOf(0, sendBufferLimit - sendQ.count)
            val n = minOf(room, data.size)
            if (n > 0) {
                val had = sendQ.count
                sendQ.push(if (n == data.size) data.copyOf() else data.copyOfRange(0, n))
                if (had == 0) shouldSignal = true
            }
            n
        }
        if (shouldSignal) {
            conn.signal()
        }
        return take
    }

    fun readNonBlocking(maxBytes: Int = 32768): NonBlockingReadResult =
        readChunkAndState(maxBytes).result

    fun readChunkAndState(maxBytes: Int = 32768): ReadSnapshot {
        var needSignal = false
        val snap = lock.withLock {
            val writeCap = if (streamErr != null || writeClosed) 0 else maxOf(0, sendBufferLimit - sendQ.count)
            val res = when {
                readQ.count > 0 -> {
                    val out = readQ.read(maxBytes)
                    if (!resetRecv && !resetSent) {
                        consumed += out.size.toLong()
                    }
                    if (tellDueLocked()) {
                        needSignal = true
                    }
                    NonBlockingReadResult.Data(out)
                }
                finRecv && uGE(recvNext, recvFinOff) -> NonBlockingReadResult.Eof
                streamErr != null -> NonBlockingReadResult.Error(streamErr!!)
                readClosed -> NonBlockingReadResult.Error(StreamException.Closed())
                else -> NonBlockingReadResult.WouldBlock
            }
            ReadSnapshot(res, readQ.count, writeCap)
        }
        if (needSignal) {
            conn.signal()
        }
        return snap
    }

    fun closeWrite() {
        lock.withLock {
            writeClosed = true
            signalWaitersLocked()
        }
        conn.signal()
    }

    fun close() {
        lock.withLock {
            writeClosed = true
            readClosed = true
            if (!resetRecv && !resetSent) {
                consumed += readQ.count.toLong()
            }
            readQ.reset()
            dgIn.clear()
            observer = null
            signalWaitersLocked()
        }
        conn.signal()
    }

    fun reset(code: Int = 0) {
        val obs = lock.withLock {
            if (!resetSent && !resetRecv) {
                wantReset = true
                resetCode = code and 0xFF
            }
            if (streamErr == null) {
                streamErr = StreamException.Reset(code and 0xFF)
            }
            val o = observer
            signalWaitersLocked()
            o
        }
        conn.signal()
        obs?.invoke()
    }

    /** Graceful reset after queued written bytes drain (`stream.go:196`). */
    fun cut() {
        val obs = lock.withLock {
            if (!resetSent && !resetRecv && !wantReset) {
                cut = true
                resetCode = StreamConn.RESET_ENDED
            }
            if (streamErr == null) {
                streamErr = StreamException.Reset(StreamConn.RESET_ENDED)
            }
            val o = observer
            signalWaitersLocked()
            o
        }
        conn.signal()
        obs?.invoke()
    }

    // MARK: - Internal Helpers (Called by StreamConn on connExec)

    internal fun fail(err: StreamException) {
        val obs = lock.withLock {
            if (streamErr == null) {
                streamErr = err
            }
            val o = observer
            signalWaitersLocked()
            o
        }
        obs?.invoke()
    }

    internal inline fun <T> withLock(body: TsubasaStream.() -> T): T = lock.withLock { this.body() }

    internal fun sendQLenLocked(): Int = sendQ.count

    internal fun finQueuedLocked(): Boolean = writeClosed && !cut

    internal fun finOffLocked(): Long = sendNext + sendQ.count.toLong()

    /** Paused-stream anti-starvation bound (`stream.go:271`). */
    internal fun sendLimitLocked(left: Long): Long {
        val quarter = heardAt + ((left + sendNext - heardAt) ushr 2)
        return uMin(peerMax, uMin(sendNext + left, quarter))
    }

    internal fun hasSendableLocked(left: Long): Boolean {
        if (resetSent || resetRecv || wantReset) return false
        if (local && !openSent) return true
        val fo = finOffLocked()
        if (uLT(sendNext, fo) && uLT(sendNext, sendLimitLocked(left))) return true
        return finQueuedLocked() && !finSent && sendNext == fo
    }

    internal fun takeBytesLocked(into: StreamByteBuf, n: Long, fedList: MutableList<TsubasaStream>) {
        if (n > 0L) {
            val len = n.toInt()
            sendQ.appendAt(into, 0, len)
            sendQ.discard(len)
            sendNext += n
            unacked += n
        }
        if (!fed) {
            fed = true
            fedList.add(this)
        }
    }

    internal fun wakeWriterLocked(): (() -> Unit)? {
        fed = false
        signalWaitersLocked()
        return if (sendQ.count < sendBufferLimit) observer else null
    }

    internal fun consumedTotalLocked(): Long = consumed

    internal fun writeOffLocked() {
        consumed = uMax(consumed, recvHigh)
        segs.clear()
    }

    /** Hole-aware reader progress (`stream.go:342`). */
    internal fun keptLocked(): Long {
        if (uGE(recvNext - consumed, maxOf(step, 1L))) {
            return consumed
        }
        return consumed + (recvHigh - recvNext)
    }

    internal fun recvLimitLocked(): Long = keptLocked() + windowLocked()

    internal fun tellDueLocked(): Boolean =
        uGE(recvLimitLocked(), recvMax + windowLocked() / StreamConn.WINDOW_STEP) ||
            uGE(keptLocked(), said + step)

    internal fun windowLocked(): Long {
        if (tookAtNanos == null) {
            return conn.cfg.streamWindow
        }
        var w = 4L * pace
        w += w / (StreamConn.WINDOW_STEP - 1L)
        val minFlight = (StreamBBR.FIRST_WINDOW * maxOf(StreamConn.MIN_PACKET_BYTES, conn.cfg.maxPacket())).toLong()
        return minOf(maxOf(w, minFlight), conn.cfg.streamTop)
    }

    internal fun readerPaceLocked(nowNanos: Long, rttNanos: Long) {
        if (rttNanos <= 0L) return
        val prevAt = tookAtNanos
        if (prevAt == null) {
            pace = conn.cfg.streamWindow * (StreamConn.WINDOW_STEP - 1L) / (4L * StreamConn.WINDOW_STEP)
            took = keptLocked()
            tookAtNanos = nowNanos
            return
        }
        val elapsed = nowNanos - prevAt
        if (elapsed < rttNanos) return
        val trips = elapsed / rttNanos
        val k = uMax(keptLocked(), took)
        val decayed = if (trips >= 63L) 0L else (pace ushr trips.toInt())
        pace = maxOf((k - took) / trips, decayed)
        took = k
        tookAtNanos = nowNanos
    }

    internal fun finishedLocked(): Boolean {
        if (resetRecv || (resetSent && resetAcked)) return true
        val sendDone = writeClosed && finAcked && sendQ.count == 0 && unacked == 0L
        val recvDone = finRecv && uGE(recvNext, recvFinOff) && (readClosed || readQ.count == 0)
        return sendDone && recvDone
    }

    internal fun pushDatagram(payload: ByteArray): Boolean {
        var overrun = false
        val obs = lock.withLock {
            if (!resetRecv && !resetSent && !readClosed) {
                if (dgIn.size >= StreamConn.MAX_DATAGRAMS_IN) {
                    dgIn.removeFirst()
                    overrun = true
                }
                dgIn.addLast(payload)
                signalWaitersLocked()
                observer
            } else null
        }
        obs?.invoke()
        return overrun
    }

    internal data class IngestResult(val deltaHigh: Long, val resetCode: Int?, val notify: (() -> Unit)?)

    internal fun ingestData(off: Long, data: ByteArray, fin: Boolean): IngestResult {
        val end = off + data.size.toLong()
        return lock.withLock {
            if (data.isNotEmpty()) {
                answer = 0L
            }
            var deltaHigh = 0L
            if (uGT(end, recvHigh)) {
                deltaHigh = end - recvHigh
                recvHigh = end
            }
            if (resetRecv || resetSent) {
                writeOffLocked()
                return@withLock IngestResult(deltaHigh, null, null)
            }
            val grace = maxOf(StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW, conn.cfg.streamWindow) - conn.cfg.streamWindow
            if (uGT(end, recvMax + grace)) {
                return@withLock IngestResult(deltaHigh, 2, null)
            }
            if (readClosed && uGT(end, recvNext) && data.isNotEmpty()) {
                // Drain written bytes before sending RESET (`conn.go:1089`).
                stopped = true
                if (!cut) {
                    resetCode = StreamConn.RESET_STOPPED
                }
                writeOffLocked()
                return@withLock IngestResult(deltaHigh, null, null)
            }
            if (fin) {
                finRecv = true
                recvFinOff = end
            }
            var delivered = false
            if (uGT(end, recvNext) && data.isNotEmpty()) {
                if (uGT(off, recvNext)) {
                    keepSegmentLocked(off, data)
                } else {
                    val skip = (recvNext - off).toInt()
                    val slice = if (skip == 0) data else data.copyOfRange(skip, data.size)
                    deliverLocked(slice)
                    delivered = true
                    while (segs.isNotEmpty() && uLE(segs[0].off, recvNext)) {
                        val first = segs.removeAt(0)
                        val segEnd = first.off + first.data.size.toLong()
                        if (uGT(segEnd, recvNext)) {
                            val sSkip = (recvNext - first.off).toInt()
                            val tail = if (sSkip == 0) first.data else first.data.copyOfRange(sSkip, first.data.size)
                            deliverLocked(tail)
                        }
                    }
                }
            }
            val notify = if (delivered || fin) observer else null
            signalWaitersLocked()
            IngestResult(deltaHigh, null, notify)
        }
    }

    private fun deliverLocked(chunk: ByteArray) {
        if (chunk.isEmpty()) return
        if (!readClosed) {
            readQ.push(chunk)
        } else {
            consumed += chunk.size.toLong()
        }
        recvNext += chunk.size.toLong()
    }

    private fun keepSegmentLocked(off: Long, data: ByteArray) {
        var lo = 0
        var hi = segs.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uLT(segs[mid].off, off)) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        if (lo < segs.size && segs[lo].off == off) {
            if (segs[lo].data.size < data.size) {
                segs[lo].data = data.copyOf()
            }
            return
        }
        segs.add(lo, OutOfOrderSegment(off, data.copyOf()))
    }
}

// MARK: - StreamConn (v312.25 Multi-Path Lanes, Brief Stripes, Whole-Packet Coding, Haste & Short Frames)

class StreamConn(val cfg: StreamConfig) {
    companion object {
        internal const val ACK_EVERY = 8
        internal const val MAX_PTO_PROBES = 2
        internal const val RESET_ENDED = 3
        internal const val RESET_STOPPED = 4
        private const val MAX_BATCH = 64
        internal const val PACING_QUANTUM_NANOS = 1_000_000L // 1ms
        internal const val MIN_PACKET_BYTES = 256
        private const val NO_PACKET_POLL_NANOS = 20_000_000L
        internal const val WINDOW_STEP = 8L
        internal const val CREDIT_STEP = 32L
        private const val COPY_ROOM = 4
        private const val OLD_NEWS_NANOS = 1_000_000_000L

        internal const val MAX_DATAGRAMS_OUT = 64
        internal const val MAX_DATAGRAMS_IN = 64
        private const val DATAGRAM_MAX_AGE_NANOS = 50_000_000L // 50ms
        private const val PUBLISH_INTERVAL_NANOS = 50_000_000L // 50ms

        private val threadCounter = AtomicInteger(0)

        private fun secondsToNanos(sec: Double): Long = (maxOf(0.0, sec) * 1e9).toLong()

        fun isFarewell(packet: ByteArray): Boolean = StreamWireCodec.isFarewell(packet)

        private fun firstIndexAtOrAbove(list: List<SentPacket>, targetPN: Long): Int {
            var lo = 0
            var hi = list.size
            while (lo < hi) {
                val mid = (lo + hi) ushr 1
                if (uGE(list[mid].pn, targetPN)) {
                    hi = mid
                } else {
                    lo = mid + 1
                }
            }
            return lo
        }

        private fun memberFlags(frames: List<SentFrame>): Pair<Boolean, Boolean> {
            var isMember = false
            var must = false
            for (i in frames.indices) {
                val t = frames[i].type
                if (t != StreamFrameType.PING && t != StreamFrameType.REPAIR) {
                    isMember = true
                    if (t != StreamFrameType.DATAGRAM) {
                        must = true
                    }
                }
            }
            return isMember to must
        }
    }

    private data class CtrlFrame(
        val type: StreamFrameType,
        val id: Long = 0L,
        val max: Long = 0L,
        val off: Long = 0L,
        val code: Int = 0
    )

    internal data class SentFrame(
        val type: StreamFrameType,
        val id: Long = 0L,
        val off: Long = 0L,
        val len: Long = 0L,
        val fin: Boolean = false,
        val max: Long = 0L,
        val code: Int = 0
    )

    internal class SentPacket(
        val pn: Long,
        val atNanos: Long,
        val size: Int,
        val frames: List<SentFrame>,
        val mark: Long = 0L,
        val on: StreamLane
    ) {
        var stripe: SendStripe? = null
        var repair: Boolean = false
        var bytes: ByteArray? = null
        var must: Boolean = false
        var ackedIn: Boolean = false
    }

    internal data class GoneStream(val atNanos: Long, var high: Long)

    private class OutDatagram(
        val stream: TsubasaStream,
        val payload: ByteArray,
        val atNanos: Long
    )

    private val sharedLock = ReentrantLock()
    private val streams = LinkedHashMap<Long, TsubasaStream>()
    private var nextID: Long = if (cfg.client) 1L else 2L
    private var peerWindow: Long = StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW
    private var closed: Boolean = false
    private val dgOut = ArrayDeque<OutDatagram>()
    private val dgWait = AtomicBoolean(false)
    private var dgSent: Long = 0L
    private var dgDropped: Long = 0L
    private var publishedStats = StreamStats()
    private var wakePending: Boolean = false
    private var pingPending: Boolean = false
    private val astrayPending = AtomicBoolean(false)
    private val lossPermille = AtomicInteger(0)

    private val defaultPath = PathEstimator().apply {
        sizes(cfg.initialMSS)
        cfg.resume?.let { resume(it) }
    }
    private val pathsFn: () -> Pair<List<StreamPathDescriptor>, Int> = cfg.pathsProvider ?: run {
        val single = cfg.pathProvider ?: { defaultPath }
        { listOf(StreamPathDescriptor(0, single(), false)) to 1 }
    }

    private val connExec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "yamabiko-stream-conn-${threadCounter.incrementAndGet()}").apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY - 1
        }
    }

    // Everything below is owned strictly by `connExec`.
    private var deadlineFuture: ScheduledFuture<*>? = null
    private var timerGen: Long = 0L

    private val initNow = System.nanoTime()

    // Multi-path lane scoreboard (`lane.go`)
    internal val lanes = ArrayList<StreamLane>(4)
    internal var lane: StreamLane = StreamLane(0).also { lanes.add(it) }
        private set
    private var mainLane: StreamLane? = null
    private var quickLane: StreamLane? = null
    private val trial = LaneTrial()
    private var longFlow: Boolean = false
    private var longFromNanos: Long = 0L
    private var spread: Int = 1
    private var widest: Int = 0
    private var worth: Long = 0L
    private var roomCount: Int = 1
    private var apart: Boolean = false
    private var behind: Boolean = false
    private var owing: SendStripe? = null
    private var behindTail: Boolean = false

    // Compatibility shims for tests accessing single-lane state directly
    internal val path: PathEstimator get() = lane.path ?: defaultPath
    internal val pv: CCView get() = lane.pv
    internal val loss: LossShare get() = lane.loss
    internal var openStripe: SendStripe?
        get() = lane.open
        set(value) { lane.open = value }

    internal var pn: Long = 0L
    internal val unacked = ArrayList<SentPacket>()
    internal var unackedHead: Int = 0
    internal var listed: Int = 0
    internal var settledBytes: Long = 0L

    private var ptoCount: Int = 0
    private var lastElicitingNanos: Long? = null
    internal var probesDue: Int = 0

    private var elicitedNoAck: Int = 0
    private var ackThresh: Int = ACK_EVERY
    private var ackDelayNanos: Long = secondsToNanos(cfg.maxAckDelaySeconds)
    private var peerAfSeq: Long = 0L
    private var afSeq: Long = 0L
    private var afThresh: Int = 0
    private var afDelayNanos: Long = 0L
    private var ackDueNanos: Long? = null
    internal var ackNow: Boolean = false

    internal var connPeerMax: Long = StreamConfig.PROTOCOL_INITIAL_CONN_WINDOW
    private var connTold: Boolean = false
    internal var windowsDue: Boolean =
        cfg.streamWindow != StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW ||
            cfg.connWindow != StreamConfig.PROTOCOL_INITIAL_CONN_WINDOW
    private var connSent: Long = 0L
    private var connRecvMax: Long = cfg.connWindow
    internal var connRecvd: Long = 0L
    internal var connConsumed: Long = 0L
    internal var connConsumedBase: Long = 0L
    private val ctrl = ArrayDeque<CtrlFrame>()
    internal val forgotten = HashMap<Long, GoneStream>()

    private var lastRecvNanos: Long = initNow
    private var lastSendAtNanos: Long = initNow
    private var pingDue: Boolean = false
    private var strange: Boolean = false
    private var most1: Int = 0
    private var most2: Int = 0
    private var mostAtNanos: Long = initNow

    private var outPath: Int = 0
    private val outq = ArrayList<ByteArray>(MAX_BATCH)
    private val outFiller = ArrayList<Boolean>(MAX_BATCH)
    private val fedStreams = ArrayList<TsubasaStream>(8)
    private val rxFrames = ArrayList<StreamWireFrame>(8)
    private val rxHeader = LongArray(2)
    private val rebuiltFrames = ArrayList<StreamWireFrame>(8)
    private val rebuiltHeader = LongArray(2)
    private var headLen: Int = 0
    private var shorts: Boolean = false
    private var lastFramePos: Int = 0

    // Loss & stream scheduling
    private var back = LossShare()
    private var dgRecv: Long = 0L
    private var dgOverrun: Long = 0L
    private var newData: Boolean = false
    private var soonerFlag: Boolean = false
    private var besideFlag: Boolean = false
    private val readyStreams = ArrayList<TsubasaStream>(16)
    private var halvedAtNanos: Long = initNow
    private var busiest: Long = 0L
    private var backlog: Long = 0L
    private var lostCount: Long = 0L
    private var deliveredTotal: Long = 0L
    private var ptoTotal: Long = 0L
    private var sentBytesTotal: Long = 0L
    private var sentPacketsTotal: Long = 0L

    // Stripes — Sender
    internal val stripes = ArrayList<SendStripe?>()
    internal var liveStripes: Int = 0
    private val touchedStripes = ArrayList<SendStripe>()
    internal val supply = ArrayList<SendStripe>()
    private var certify: Boolean = false
    internal var lastMember: Long = 0L
    internal var peerMark: Long = 0L
    internal var markDueNanos: Long? = null
    private var repairsSent: Long = 0L
    private var repairedCount: Long = 0L
    private var stripesClosed: Long = 0L
    private var stripePackets: Long = 0L
    private var lastWhole: Boolean = false

    // Brief stripes (`brief.go`)
    private var lostAgain: Double = 0.0
    private var crowdedNanos: Long = 0L
    internal var openBrief: SendStripe? = null
    private var briefDueNanos: Long? = null
    private var briefAtNanos: Long = 0L
    private var briefGapNanos: Long = 0L
    private val briefs = ArrayList<SendStripe>()
    private var briefOut: Int = 0
    private var briefStale: Boolean = false

    // Stripes — Receiver
    internal val store = RecvStore()
    internal val sets = ArrayList<RecvSet>()
    internal val arr = StreamArrivals()
    private var tellAll: Boolean = false
    private var toldAllNanos: Long = 0L
    internal val far = FarState()
    private val ways = ArrayList<Long>()
    private var tellWhole: Int = 0
    private var retell: Int = 0
    private var news: Boolean = false
    private var repeating: Boolean = false
    private var rebuiltCount: Long = 0L
    private var repairsIn: Long = 0L
    private var repairsLate: Long = 0L
    private var repairsOver: Long = 0L
    private var lastPublishNanos: Long = 0L

    init {
        look()
        cfg.resume?.let { r ->
            lane.path?.resume(r)
            if (lane.loss.seen == 0) {
                lane.loss.remember(maxOf(r.seen, r.loss))
            }
        }
    }

    val isClosed: Boolean get() = sharedLock.withLock { closed }
    val openStreamCount: Int get() = sharedLock.withLock { streams.size }
    val stats: StreamStats
        get() = sharedLock.withLock {
            publishedStats.copy(streams = streams.size)
        }

    fun packetLoss(): Double = lossPermille.get().toDouble() / 1000.0
    fun maxDatagram(): Int = maxOf(0, cfg.maxPacket() - StreamWireConstants.DATAGRAM_OVERHEAD)
    internal val peerStreamWindow: Long get() = sharedLock.withLock { peerWindow }

    internal fun reads312(): Boolean = cfg.reads312?.invoke() == true
    internal fun reads310(): Boolean = reads312() || cfg.reads310?.invoke() == true

    fun wake() = signal()

    fun open(addr: String): TsubasaStream {
        if (addr.toByteArray(Charsets.UTF_8).size > 255) {
            throw StreamException.AddressTooLong()
        }
        val s = sharedLock.withLock {
            if (closed) throw StreamException.Closed()
            val id = nextID
            nextID += 2L
            val stream = TsubasaStream(this, id, addr, local = true, initialPeerMax = peerWindow)
            streams[id] = stream
            stream
        }
        signal()
        return s
    }

    internal fun enqueueDatagram(stream: TsubasaStream, payload: ByteArray) {
        val now = System.nanoTime()
        sharedLock.withLock {
            if (closed) throw StreamException.Closed()
            if (dgOut.size >= MAX_DATAGRAMS_OUT) {
                dgOut.removeFirst()
                dgDropped += 1L
            }
            dgOut.addLast(OutDatagram(stream, payload, now))
            dgWait.set(true)
        }
        signal()
    }

    fun receiveBatch(packets: List<ByteArray>) {
        if (packets.isEmpty() || isClosed) return
        val pairs = ArrayList<Pair<Int, ByteArray>>(packets.size)
        for (i in packets.indices) pairs.add(0 to packets[i])
        receiveBatchOn(pairs)
    }

    fun receive(packet: ByteArray) = receiveOn(0, packet)

    fun receiveOn(path: Int, packet: ByteArray) {
        if (isClosed) return
        try {
            connExec.execute { safeStep(listOf(path to packet)) }
        } catch (_: RejectedExecutionException) {}
    }

    fun receiveBatchOn(packets: List<Pair<Int, ByteArray>>) {
        if (packets.isEmpty() || isClosed) return
        try {
            connExec.execute { safeStep(packets) }
        } catch (_: RejectedExecutionException) {}
    }

    fun ping() {
        val shouldDispatch = sharedLock.withLock {
            if (closed) return@withLock false
            pingPending = true
            if (wakePending) return@withLock false
            wakePending = true
            true
        }
        if (shouldDispatch) {
            try {
                connExec.execute { safeStep(emptyList()) }
            } catch (_: RejectedExecutionException) {}
        }
    }

    fun astray() {
        astrayPending.set(true)
        ping()
    }

    internal fun signal() {
        val shouldDispatch = sharedLock.withLock {
            if (closed) return@withLock false
            if (wakePending) return@withLock false
            wakePending = true
            true
        }
        if (shouldDispatch) {
            try {
                connExec.execute { safeStep(emptyList()) }
            } catch (_: RejectedExecutionException) {}
        }
    }

    fun drop() = endConn(tell = false)

    fun close() = endConn(tell = true)

    private fun endConn(tell: Boolean) {
        val toFail = sharedLock.withLock {
            if (closed) return@withLock null
            closed = true
            dgOut.clear()
            dgWait.set(false)
            val list = ArrayList(streams.values)
            streams.clear()
            list
        } ?: return
        for (s in toFail) {
            s.fail(StreamException.Closed())
        }
        try {
            connExec.execute {
                deadlineFuture?.cancel(false)
                deadlineFuture = null
                if (tell && (pn > 0L || arr.hasArrivals)) {
                    val fw = StreamWireCodec.farewell(1 + Random.nextInt(40))
                    eachLane { sendSingleDirect(lane.id, fw, filler = true) }
                }
            }
        } catch (_: RejectedExecutionException) {}
        connExec.shutdown()
    }

    internal fun <T> runOnLoopForTest(block: () -> T): T =
        connExec.submit(java.util.concurrent.Callable { block() }).get()

    // MARK: - Event Loop Turn (Runs exclusively on `connExec`)

    private fun safeStep(inbound: List<Pair<Int, ByteArray>>) {
        try {
            step(inbound)
        } catch (_: Exception) {}
    }

    private fun step(inbound: List<Pair<Int, ByteArray>>) {
        val (isNowClosed, gotPing) = sharedLock.withLock {
            wakePending = false
            val p = pingPending
            pingPending = false
            closed to p
        }
        if (isNowClosed) {
            deadlineFuture?.cancel(false)
            deadlineFuture = null
            return
        }
        if (gotPing) {
            pingDue = true
            strange = arr.hasArrivals
            if (strange) reportWhole()
            if (astrayPending.getAndSet(false)) {
                for (i in lanes.indices) {
                    val l = lanes[i]
                    while (ways.size <= l.id) ways.add(0L)
                    laneGone(l)
                }
            }
        }
        if (inbound.isNotEmpty()) {
            val rxNow = System.nanoTime()
            for (i in inbound.indices) {
                val (pId, pkt) = inbound[i]
                onPacketOn(pId, pkt, rxNow)
                if (isClosed) return
            }
        }
        val turnNow = System.nanoTime()
        look()
        onTimers(turnNow)
        if (isClosed) return
        sendAll(turnNow)
        if (isClosed) return
        reap(turnNow)
        publish(turnNow)
        rescheduleTimer(System.nanoTime())
    }

    // MARK: - Multi-Path Lane Scoreboard (`lane.go`)

    internal fun look() {
        val (room, maxSpread) = pathsFn()
        if (room.isEmpty()) return
        roomCount = room.size
        spread = maxOf(1, maxSpread)
        for (i in lanes.indices) {
            lanes[i].here = false
        }
        widest = 0
        worth = 0L
        val nowNanos = System.nanoTime()
        for (i in room.indices) {
            val desc = room[i]
            val l = laneOf(desc.id)
            val at = desc.account.changes()
            if (desc.account !== l.path || at != l.changes) {
                l.changes = at
                lookLane(l, desc.account, nowNanos)
            }
            l.here = (room.size == 1) || l.pv.outKnown
            l.doubt = desc.doubt
            widest = maxOf(widest, l.pv.window)
            worth = maxOf(worth, l.pv.bdp.toLong())
        }
        var anyHere = false
        for (i in lanes.indices) {
            if (lanes[i].here) {
                anyHere = true
                break
            }
        }
        if (!anyHere) {
            laneOf(room[0].id).here = true
        }
        var anySure = false
        for (i in lanes.indices) {
            if (lanes[i].here && !lanes[i].doubt) {
                anySure = true
                break
            }
        }
        for (i in lanes.indices) {
            val l = lanes[i]
            l.doubt = l.doubt && anySure
            if (!l.here && l.path != null) {
                laneGone(l)
            }
        }
        if (!lane.here) {
            lane = laneOf(room[0].id)
        }
        listen()
    }

    private fun laneOf(id: Int): StreamLane {
        for (i in lanes.indices) {
            if (lanes[i].id == id) return lanes[i]
        }
        val l = StreamLane(id)
        lanes.add(l)
        return l
    }

    private fun lookLane(l: StreamLane, p: PathEstimator, nowNanos: Long) {
        val v = p.view()
        if (p === l.path) {
            if (uGT(v.delivered, l.pv.delivered)) {
                deliveredTotal += (v.delivered - l.pv.delivered)
                ptoCount = 0
            }
            l.loss.uneven.fates(v.ownFated - l.pv.ownFated, v.ownLost - l.pv.ownLost)
        } else {
            if (l.path != null && arr.hasArrivals) {
                strange = true
            }
            l.path = p
            l.fated = v.fated
            l.lostSeen = v.lost
            l.outN = 0
            val (pLoss, ok) = p.loss()
            if (ok && l.loss.seen == 0) {
                l.loss.remember(pLoss)
            }
        }
        val n = v.fated - l.fated
        if (n > 0L) {
            val dLost = v.lost - l.lostSeen
            l.haste.fates(n.toInt(), dLost.toInt(), v)
            l.loss.fates(n.toInt(), dLost.toInt())
            l.spells.add(n.toDouble(), dLost.toDouble(), nowNanos)
            lostCount += dLost
            l.fated = v.fated
            l.lostSeen = v.lost
        }
        l.pv = v
        l.pvInFlight = v.inFlight
        l.pvSinceNanos = v.sinceNanos
        l.limited = v.limitedUntil > 0L
    }

    private fun laneGone(l: StreamLane) {
        l.path = null
        l.open = null
        l.quietDueNanos = null
        l.outN = 0
        l.helps = false
        l.pinnedNanos = null
        l.tryAtNanos = 0L
        l.tryInNanos = 0L
        while (ways.size <= l.id) ways.add(0L)
        ways[l.id] = pn + 1L
        for (i in stripes.indices) {
            val s = stripes[i] ?: continue
            if (s.done) continue
            if (s.on === l && !s.closed) {
                s.closed = true
                if (openBrief === s) {
                    openBrief = null
                    briefDueNanos = null
                }
                stripesClosed += 1L
                stripePackets += s.members.size.toLong()
            }
            s.fly = flying(s.members)
            s.repFly = flying(s.reps)
            touchStripe(s)
        }
    }

    private fun listen() {
        val m = mainLane ?: return
        if (lanes.size <= 1) return
        val every = maxOf(m.pv.srttNanos / 4L, StreamLane.OUTS_EVERY_NANOS)
        var gotNews = false
        for (i in lanes.indices) {
            val l = lanes[i]
            if (!l.here) continue
            val lastAt = if (l.outN > 0) l.outAt[(l.outN + StreamLane.OUTS_KEPT - 1) % StreamLane.OUTS_KEPT] else 0L
            if (l.outN > 0 && l.pv.atNanos < lastAt) {
                l.outN = 0
            } else if (l.outN > 0 && l.pv.atNanos - lastAt < every) {
                continue
            }
            val slot = l.outN % StreamLane.OUTS_KEPT
            l.outAt[slot] = l.pv.atNanos
            l.outVal[slot] = l.pv.outNanos
            l.outN += 1
            gotNews = true
        }
        if (gotNews) {
            for (i in lanes.indices) {
                val l = lanes[i]
                val (s, a) = l.beside(m)
                l.seen = s
                l.alike = a
            }
        }
    }

    private inline fun eachLane(block: () -> Unit) {
        val was = lane
        for (i in lanes.indices) {
            val l = lanes[i]
            if (l.here) {
                lane = l
                block()
            }
        }
        lane = was
    }

    private fun idleLanes(first: StreamLane, size: Int, nowNanos: Long) {
        eachLane {
            if (lane === first || lane.pvInFlight == 0) return@eachLane
            if (lane.pvInFlight + size > lane.pv.window) {
                quiet(nowNanos, held = true)
            } else if (!gets(lane, first, size, nowNanos)) {
                lane.path?.dry()
                lane.limited = true
                quiet(nowNanos, held = false)
            }
        }
        lane = first
    }

    private fun yields(l: StreamLane): Double {
        if (!l.helps || l === mainLane) return 1.0
        val sh = sharedQueueNanos(l)
        return (1.0 - 4.0 * sh.toDouble() / (l.pv.minRttNanos + 1L).toDouble())
            .coerceIn(StreamLane.YIELDS_MOST, 1.0)
    }

    private fun sharedQueueNanos(l: StreamLane): Long {
        val m = mainLane ?: return 0L
        if (!l.alike) return 0L
        val its = l.pv.stoodNanos
        val mainS = m.pv.stoodNanos
        return minOf(its, mainS) - abs(its - mainS) - l.pv.keepNanos
    }

    private fun quickest(size: Int, nowNanos: Long): StreamLane {
        val w = windowsCount()
        var best = quickLane?.takeIf { it.here }
        var soonest = best?.bring(size, w, nowNanos) ?: Long.MAX_VALUE
        for (i in lanes.indices) {
            val l = lanes[i]
            if (!l.here || l === best) continue
            val t = l.bring(size, w, nowNanos)
            if (best == null || t + (l.pv.rttvarNanos + best.pv.rttvarNanos) / 2L < soonest) {
                best = l
                soonest = t
            }
        }
        quickLane = best ?: lane
        return quickLane!!
    }

    private fun chooseMain(size: Int, nowNanos: Long) {
        val all = minOf(backlog, 1L shl 30).toInt()
        var best = mainLane?.takeIf { it.here }
        if (best != null && !best.doubt) {
            val firstW = if (best.pv.first > 0) best.pv.first else best.pv.window
            if (all <= firstW) return
        }
        fun bringMain(l: StreamLane): Long {
            val (w, rawLate) = l.word(nowNanos)
            val late = if (l === mainLane && l.rested(nowNanos)) 0L else rawLate
            return l.brings(size, 1, nowNanos, w, late)
        }
        for (i in lanes.indices) {
            val l = lanes[i]
            if (!l.here || l === best) continue
            if (best == null) {
                best = l
                continue
            }
            val way = minOf(l.pv.outLeastNanos, best.pv.outLeastNanos)
            val cand = l.surely(size, 1, nowNanos) - way + l.takes(all)
            val cur = bringMain(best) - way + best.done(all)
            if (cand < (cur * 3L) / 4L) {
                val prevHelps = l.helps
                l.helps = false
                best.helps = prevHelps
                best = l
            }
        }
        if (best != null && best !== mainLane) {
            tried()
            mainLane = best
        } else if (mainLane == null) {
            mainLane = lane
        }
    }

    private fun firstLane(size: Int, nowNanos: Long): Pair<StreamLane, Long> {
        apart = false
        val main = mainLane ?: lane
        val waiting = backlog + supply.size.toLong() * size.toLong()
        var ow = stripeOwing(null)
        if (ow != null && !ow.waited() && waits()) {
            ow = null
        }
        owing = ow
        if (lanes.size <= 1) {
            return main to waiting
        }
        if (owing != null || dgWait.get() || probesDue > 0 || readyStreams.isEmpty()) {
            val q = quickest(size, nowNanos)
            if (q === main || (owing != null && !owing!!.waited() && q.loss.seen < StreamStripeConstants.LOSS_HINT)) {
                return main to waiting
            }
            return q to (supply.size.toLong() * size.toLong())
        }
        val s = readyStreams[readyStreams.size - 1]
        val left = s.withLock<Long> { finOffLocked() - sendNext }
        if (uGT(left, widest.toLong())) {
            return main to waiting
        }
        val n = left.toInt()
        val w = windowsCount()
        var best = main
        var soonest = main.bring(size, w, nowNanos) + main.done(n)
        for (i in lanes.indices) {
            val o = lanes[i]
            if (o === main || !o.here || o.pvInFlight + n + size > w * o.pv.window) continue
            val t = o.surely(size, w, nowNanos) + o.takes(n) + (o.pv.rttvarNanos + main.pv.rttvarNanos) / 2L
            if (t < soonest) {
                best = o
                soonest = t
            }
        }
        apart = (best !== main)
        return if (!apart) (best to waiting) else (best to left)
    }

    private fun waits(): Boolean {
        if (readyStreams.isEmpty() || pastSpan()) return false
        val s = readyStreams[readyStreams.size - 1]
        return s.withLock<Boolean> {
            uLT(lately * 2L, busiest) &&
                uLE(finOffLocked() - sendNext, (StreamStripeConstants.AT_ONCE * cfg.maxPacket()).toLong())
        }
    }

    private fun isShort(): Boolean =
        waits() || (backlog > 0L && uLE(backlog, (StreamStripeConstants.AT_ONCE * cfg.maxPacket()).toLong()))

    private fun gets(l: StreamLane, first: StreamLane, size: Int, nowNanos: Long): Boolean {
        val main = mainLane ?: return false
        if (l === first || !l.here || readyStreams.isEmpty() || backlog == 0L || (apart && readyStreams.size == 1) || pastSpan()) {
            return false
        }
        if (l === main) return true
        val (_, late) = main.word(nowNanos)
        if (!l.helps && l !== trial.of && late == 0L) return false
        return l.surely(size, 1, nowNanos) < main.bring(size, 1, nowNanos) + main.done(minOf(backlog, 1L shl 30).toInt())
    }

    private fun anotherLane(first: StreamLane, size: Int, nowNanos: Long): StreamLane? {
        if (lanes.size <= 1) return null
        var best: StreamLane? = null
        var soonest = Long.MAX_VALUE
        for (i in lanes.indices) {
            val l = lanes[i]
            if (!gets(l, first, size, nowNanos) || l.pvInFlight + size > l.pv.window) continue
            if ((l.nextSendNanos - nowNanos) > 2L * PACING_QUANTUM_NANOS) {
                if (l.heldAtNanos == null) l.heldAtNanos = nowNanos
                continue
            }
            val t = l.bring(size, 1, nowNanos)
            if (best == null || t < soonest) {
                best = l
                soonest = t
            }
        }
        return best
    }

    private fun widen(nowNanos: Long) {
        val main = mainLane ?: return
        val t = trial
        longFlow = longFlow || main.done(minOf(backlog, 1L shl 30).toInt()) > StreamBBR.FULL_ROUNDS.toLong() * main.pv.srttNanos
        if (!longFlow) {
            longFromNanos = 0L
        } else if (longFromNanos == 0L) {
            longFromNanos = nowNanos
        }
        if (!longFlow || lanes.size <= 1 || (t.of != null && !t.of!!.here)) {
            tried()
            return
        }
        val (_, mainLate) = main.word(nowNanos)
        var inCount = 0
        var steady = (mainLate == 0L)
        for (i in lanes.indices) {
            val l = lanes[i]
            if (!l.here || (l !== main && !l.helps)) continue
            inCount += 1
            steady = steady && l.pv.steady
            if (yields(l) > StreamLane.YIELDS_MOST) {
                l.pinnedNanos = null
            } else if (l.pinnedNanos == null) {
                l.pinnedNanos = nowNanos
            } else if (nowNanos - l.pinnedNanos!! > StreamBBR.CYCLE_ROUNDS.toLong() * l.pv.srttNanos) {
                main.waits(sharedQueueNanos(l), nowNanos)
                noHelp(l, nowNanos)
            }
        }
        while (inCount < spread) {
            val own = pickLane(nowNanos, own = true) ?: break
            tried()
            own.helps = true
            inCount += 1
            steady = false
        }
        val l = t.of
        when {
            l == null -> {
                if (!steady || inCount >= spread) return
                if ((main.pv.soughtNanos == 0L || main.pv.soughtNanos <= longFromNanos) && main.pv.knee == 0.0) {
                    main.path?.seek(nowNanos)
                } else {
                    val cand = pickLane(nowNanos, own = false)
                    if (cand != null) {
                        t.reset()
                        t.of = cand
                        t.beganNanos = nowNanos
                    }
                }
            }
            t.says() != 0 -> verdict(t.says() > 0, nowNanos)
            t.n == StreamLane.TRY_PAIRS || (nowNanos - t.beganNanos) > StreamLane.TRY_FOR_NANOS -> {
                verdict(t.sum > 0.0 || (!l.alike && l.pv.bandwidth > 0.0), nowNanos)
            }
            !steady -> {
                t.fromNanos = 0L
                t.top = false
            }
            t.fromNanos != 0L -> {
                t.top = ((nowNanos - t.fromNanos) / maxOf(t.tripNanos, 1L)) % 2L == 1L
                weighTrial(nowNanos)
            }
            (l.pv.steady || (!l.pv.filled && l.pv.pacing >= main.pv.bandwidth * StreamLane.TRY_SHARE)) &&
                (l.pvSinceNanos == 0L || l.pvSinceNanos >= t.beganNanos) &&
                (main.pvSinceNanos == 0L || main.pvSinceNanos >= t.beganNanos) -> {
                askTrial(nowNanos)
            }
        }
        if (t.of != null) {
            for (i in lanes.indices) {
                val x = lanes[i]
                if (x.here && (x === main || x.helps || x === t.of)) {
                    x.path?.still(nowNanos + 2L * maxOf(x.pv.srttNanos, t.tripNanos))
                }
            }
        }
    }

    private fun tried() {
        if (trial.of == null) return
        for (i in lanes.indices) {
            lanes[i].path?.still(0L)
        }
        trial.reset()
    }

    private fun pickLane(nowNanos: Long, own: Boolean): StreamLane? {
        val main = mainLane
        var best: StreamLane? = null
        for (i in lanes.indices) {
            val l = lanes[i]
            if (l.here && l !== main && !l.helps && (nowNanos - l.tryAtNanos) >= 0L &&
                (!own || (l.seen && !l.alike)) &&
                (best == null || l.pv.outLeastNanos < best.pv.outLeastNanos)
            ) {
                best = l
            }
        }
        return best
    }

    private fun askTrial(nowNanos: Long) {
        val main = mainLane
        val t = trial
        t.fromNanos = nowNanos
        t.tripNanos = StreamLane.TRY_TRIP_NANOS
        t.top = false
        t.heard.clear()
        for (i in lanes.indices) {
            val l = lanes[i]
            if (l.here && (l === main || l.helps || l === t.of)) {
                t.heard.add(LaneTrial.Heard(l))
                t.tripNanos = maxOf(t.tripNanos, l.pv.minRttNanos)
            }
        }
    }

    private fun weighTrial(nowNanos: Long) {
        val t = trial
        var told = t.gotAll.size
        for (i in t.heard.indices) {
            val h = t.heard[i]
            while (h.ends <= t.gotAll.size) {
                val end = t.fromNanos + h.ends.toLong() * t.tripNanos
                if (nowNanos < end || (h.lane.pvSinceNanos != 0L && h.lane.pvSinceNanos < end)) {
                    break
                }
                if (h.ends > 0 && h.lane.pv.atNanos > h.atNanos) {
                    val dtSec = (h.lane.pv.atNanos - h.atNanos) * 1e-9
                    val rate = (h.lane.pv.delivered - h.thenDelivered).toDouble() / dtSec
                    val slot = h.ends - 1
                    t.gotAll[slot] += rate
                    if (h.lane === t.of) {
                        t.gotIts[slot] = rate
                    }
                }
                h.thenDelivered = h.lane.pv.delivered
                h.atNanos = h.lane.pv.atNanos
                h.ends += 1
            }
            told = minOf(told, h.ends - 1)
        }
        while (2 * t.pairs + 2 <= told && t.n < StreamLane.TRY_PAIRS) {
            val besideIdx = 2 * t.pairs
            val topIdx = 2 * t.pairs + 1
            val more = t.gotAll[topIdx] - t.gotAll[besideIdx] - t.gotIts[topIdx] / 2.0
            t.n += 1
            t.sum += more
            t.sq += more * more
            t.pairs += 1
        }
    }

    private fun verdict(helps: Boolean, nowNanos: Long) {
        val l = trial.of ?: return
        if (helps) {
            l.helps = true
            l.path?.reach(nowNanos)
        } else {
            mainLane?.let { m -> m.paced(trial.loan, m.pv.pacing, nowNanos) }
            noHelp(l, nowNanos)
        }
        tried()
    }

    private fun noHelp(l: StreamLane, nowNanos: Long) {
        l.helps = false
        l.pinnedNanos = null
        l.tryInNanos = minOf(maxOf(2L * l.tryInNanos, StreamLane.TRY_AGAIN_NANOS), StreamLane.TRY_AGAIN_MOST_NANOS)
        l.tryAtNanos = nowNanos + l.tryInNanos
    }

    private fun rttNanos(): Long =
        if (lane.pv.srttNanos > 0L) lane.pv.srttNanos else secondsToNanos(cfg.initialRTTSeconds)

    // MARK: - Receiving (`conn.go:930-1180`)

    internal fun onPacket(packet: ByteArray, nowNanos: Long) = onPacketOn(0, packet, nowNanos)

    internal fun onPacketOn(pathId: Int, packet: ByteArray, nowNanos: Long) {
        if (!StreamWireCodec.parsePacketInto(packet, rxFrames, rxHeader)) {
            rxFrames.clear()
            return
        }
        try {
            val rxPN = rxHeader[0]
            val below = rxHeader[1]
            if (uGT(below, rxPN)) return
            lastRecvNanos = nowNanos
            strange = false

            val allFrames = rxFrames
            var nr = 0
            while (nr < allFrames.size && allFrames[nr].type.isReport) {
                nr += 1
            }
            var isCopy = false
            for (i in 0 until nr) {
                if (allFrames[i].type == StreamFrameType.COPY) {
                    isCopy = true
                    break
                }
            }
            val notifyList = ArrayList<() -> Unit>()
            if (nr > 0) {
                onFrames(allFrames, 0, nr, nowNanos, notifyList)
                if (isClosed) return
            }
            if (rxPN == 0L) {
                fireNotifications(notifyList)
                return
            }

            recvAdvance(rxPN - below)

            var eliciting = false
            var repairFrame: StreamWireFrame? = null
            var memberFirst = 0L
            var memberIndex = 0
            var memberBrief = false
            for (i in nr until allFrames.size) {
                val f = allFrames[i]
                if (memberFirst == 0L && f.type == StreamFrameType.MEMBER &&
                    uLT(f.off, rxPN) && uLT(f.id, StreamStripeConstants.STRIPE_MAX.toLong())
                ) {
                    memberFirst = rxPN - f.off
                    memberIndex = f.id.toInt()
                    memberBrief = f.brief
                }
                when (f.type) {
                    StreamFrameType.TALLY, StreamFrameType.MEMBER -> {}
                    StreamFrameType.REPAIR -> {
                        eliciting = true
                        repairFrame = f
                    }
                    else -> {
                        eliciting = true
                    }
                }
            }
            val isMember = memberFirst != 0L
            val dup = store.got(rxPN)
            var gap = false
            if (!dup) {
                if ((isMember && (store.held > recvCap() || !setFits(memberFirst, rxPN))) ||
                    (repairFrame != null && !isMember && !setFits(repairFrame.off, repairFrame.off + repairFrame.max))
                ) {
                    fireNotifications(notifyList)
                    return
                }
                val keep = if (isMember) StreamWireCodec.ownPart(packet) ?: return else null
                if (!store.put(rxPN, keep, memberFirst, memberIndex) && repairFrame == null) {
                    fireNotifications(notifyList)
                    return
                }
                if (isMember) {
                    setOf(memberFirst, memberBrief).got += 1
                }
            }
            if (isMember && !isCopy) {
                val (pos, found) = findSet(memberFirst)
                if (found) {
                    val set = sets[pos]
                    if (reads312()) {
                        set.path = pathId and 0x1F
                    }
                    gap = memberIndex > set.next
                    set.next = maxOf(set.next, memberIndex + 1)
                }
            }

            val prevTop = arr.top
            val prevSettled = arr.settled
            arr.add(rxPN, nowNanos, !dup)
            arr.addBy(pathId, rxPN, nowNanos, gap)
            if (uGT(rxPN, prevTop) || gap) {
                if (arr.settle(nowNanos, rttNanos())) {
                    ackNow = true
                }
            } else if (eliciting && uLT(rxPN, prevSettled)) {
                ackNow = true
            }
            if (eliciting) {
                news = true
                if (repeating && tellWhole == 0) {
                    ackDueNanos = null
                    repeating = false
                }
                elicitedNoAck += 1
                if (elicitedNoAck >= ackThresh) {
                    ackNow = true
                } else if (ackDueNanos == null) {
                    ackDueNanos = nowNanos + ackDelayNanos
                }
            }
            if (dup) {
                fireNotifications(notifyList)
                return
            }

            onFrames(allFrames, nr, allFrames.size, nowNanos, notifyList)
            if (!isClosed && isMember && sets.isNotEmpty()) {
                setsOnData(memberFirst, nowNanos, notifyList)
            }
            fireNotifications(notifyList)
        } finally {
            rxFrames.clear()
        }
    }

    private fun fireNotifications(notifyList: List<() -> Unit>) {
        for (i in notifyList.indices) {
            notifyList[i]()
        }
    }

    private fun onRebuilt(ownBytes: ByteArray, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        if (!StreamWireCodec.parsePacketInto(ownBytes, rebuiltFrames, rebuiltHeader)) {
            rebuiltFrames.clear()
            return
        }
        try {
            val rebuiltPN = rebuiltHeader[0]
            if (rebuiltPN == 0L || store.got(rebuiltPN) || !store.put(rebuiltPN, null, 0L, 0)) {
                return
            }
            rebuiltCount += 1L
            // Strip stale riding REPAIR frames (`conn.go:971`)
            var writeIdx = 0
            for (i in rebuiltFrames.indices) {
                if (rebuiltFrames[i].type != StreamFrameType.REPAIR) {
                    rebuiltFrames[writeIdx] = rebuiltFrames[i]
                    writeIdx += 1
                }
            }
            while (rebuiltFrames.size > writeIdx) {
                rebuiltFrames.removeAt(rebuiltFrames.size - 1)
            }
            onFrames(rebuiltFrames, 0, rebuiltFrames.size, nowNanos, notifyList)
        } finally {
            rebuiltFrames.clear()
        }
    }

    private fun onFrames(
        frames: List<StreamWireFrame>,
        fromIdx: Int,
        toIdx: Int,
        nowNanos: Long,
        notifyList: MutableList<() -> Unit>
    ) {
        for (i in fromIdx until toIdx) {
            val f = frames[i]
            when (f.type) {
                StreamFrameType.TALLY -> {
                    val t = f.tally
                    if (t != null) {
                        var waysData: ByteArray? = null
                        for (j in (i + 1) until toIdx) {
                            if (frames[j].type == StreamFrameType.WAYS) {
                                waysData = frames[j].data
                            }
                        }
                        onTally(t, waysData, nowNanos, notifyList)
                        if (isClosed) return
                    }
                }

                StreamFrameType.WAYS, StreamFrameType.COPY -> {}

                StreamFrameType.AGAIN -> {
                    lostAgain = minOf(f.id.toDouble() / StreamArrivals.AGAIN_UNIT, 1.0)
                }

                StreamFrameType.GONE -> {
                    cfg.log?.invoke("stream: far end reported GONE -> closing")
                    drop()
                    return
                }

                StreamFrameType.REPAIR -> onRepair(f, nowNanos, notifyList)

                StreamFrameType.DATAGRAM -> {
                    val s = peerStream(f.id)
                    if (s != null) {
                        if (s.pushDatagram(f.data)) {
                            dgOverrun += 1L
                        }
                        dgRecv += 1L
                    }
                }

                StreamFrameType.ACK_FREQ -> {
                    if (uGT(f.id, peerAfSeq)) {
                        peerAfSeq = f.id
                        ackThresh = minOf(maxOf(f.max, 1L), ACK_EVERY.toLong()).toInt()
                        ackDelayNanos = minOf(f.off * 1000L, secondsToNanos(cfg.maxAckDelaySeconds))
                    }
                }

                StreamFrameType.STREAM -> {
                    val s = peerStream(f.id)
                    if (s != null) {
                        val res = s.ingestData(f.off, f.data, f.fin)
                        connRecvd += res.deltaHigh
                        if (res.resetCode != null) {
                            resetStream(s, res.resetCode)
                        }
                        if (res.notify != null) {
                            notifyList.add(res.notify)
                        }
                    } else {
                        lateData(f.id, f.off + f.data.size.toLong())
                    }
                }

                StreamFrameType.OPEN -> {
                    val acceptor = cfg.onAccept
                    if (acceptor != null) {
                        val st = peerStream(f.id)
                        if (st != null) {
                            val announce = st.withLock<Boolean> {
                                val first = st.addr.isEmpty() && !st.accepted
                                st.addr = f.addr
                                st.accepted = st.accepted || first
                                first
                            }
                            if (announce) {
                                notifyList.add { acceptor(st) }
                            }
                        }
                    }
                }

                StreamFrameType.WINDOWS -> {
                    if (!connTold) {
                        connPeerMax = f.max
                    }
                    val snap = sharedLock.withLock {
                        peerWindow = f.id
                        ArrayList(streams.values)
                    }
                    for (s in snap) {
                        s.withLock {
                            if (!s.peerTold) {
                                s.peerMax = f.id
                            }
                        }
                    }
                }

                StreamFrameType.MAX_DATA -> {
                    if (f.id == 0L) {
                        connTold = true
                        if (uGT(f.max, connPeerMax)) connPeerMax = f.max
                    } else {
                        streamFor(f.id)?.withLock {
                            if (uGE(f.max, this.peerMax) || !this.peerTold) {
                                this.peerMax = f.max
                                this.heardAt = this.sendNext
                            }
                            this.peerTold = true
                        }
                    }
                }

                StreamFrameType.RESET -> {
                    val s = streamFor(f.id)
                    if (s != null) {
                        s.withLock {
                            s.resetRecv = true
                            s.writeOffLocked()
                        }
                        s.fail(StreamException.Reset(f.code))
                    } else {
                        givenUp(f.id, nowNanos)
                    }
                }

                else -> {}
            }
        }
    }

    private fun givenUp(id: Long, nowNanos: Long) {
        sharedLock.withLock {
            val isPeer = ((id and 1L) == 1L) != cfg.client
            if (isPeer && !forgotten.containsKey(id)) {
                forgotten[id] = GoneStream(nowNanos, 0L)
            }
        }
    }

    private fun TsubasaStream.withLock(block: TsubasaStream.() -> Unit) {
        this.withLock<Unit> { this.block() }
    }

    private fun streamFor(id: Long): TsubasaStream? = sharedLock.withLock { streams[id] }

    private fun peerStream(id: Long): TsubasaStream? {
        return sharedLock.withLock {
            streams[id]?.let { return@withLock it }
            val peerOdd = !cfg.client
            if (closed || id == 0L || ((id and 1L) == 1L) != peerOdd) {
                return@withLock null
            }
            if (forgotten.containsKey(id)) return@withLock null
            if (cfg.onAccept == null) return@withLock null
            var peerCount = 0
            for (sid in streams.keys) {
                if (((sid and 1L) == 1L) == peerOdd) peerCount += 1
            }
            if (peerCount >= cfg.maxStreams) {
                forgotten[id] = GoneStream(System.nanoTime(), 0L)
                ctrl.addLast(CtrlFrame(StreamFrameType.RESET, id = id, code = 1))
                return@withLock null
            }
            val st = TsubasaStream(this, id, "", local = false, initialPeerMax = peerWindow)
            streams[id] = st
            st
        }
    }

    private fun allStreamsSnapshot(): List<TsubasaStream> = sharedLock.withLock { ArrayList(streams.values) }

    // MARK: - TALLY + WAYS Processing (`tally.go:380-520`)

    private fun sentPacketAt(targetPN: Long): SentPacket? {
        if (unackedHead >= unacked.size) return null
        val firstPN = unacked[unackedHead].pn
        if (uLT(targetPN, firstPN)) return null
        val off = targetPN - firstPN
        val activeLen = (unacked.size - unackedHead).toLong()
        if (uGE(off, activeLen)) return null
        return unacked[unackedHead + off.toInt()]
    }

    private fun gone() {
        cfg.log?.invoke("stream: far end reported packets never sent -> closing")
        close()
    }

    private fun readWays(waysData: ByteArray?, largest: Long) {
        if (waysData == null || waysData.isEmpty()) return
        val r = StreamWireReader(waysData)
        var n = r.readUv()
        while (n > 0L && !r.failed) {
            val pathId = r.readByte()
            val short = r.readUv()
            if (r.failed || uGT(short, largest + 1L)) return
            while (ways.size <= pathId) ways.add(0L)
            ways[pathId] = uMax(ways[pathId], largest + 1L - short)
            n -= 1L
        }
    }

    private fun passed(l: StreamLane?): Long {
        if (l == null) return far.settled
        return if (l.id in ways.indices) uMax(far.settled, ways[l.id]) else far.settled
    }

    private fun flying(ps: List<SentPacket>): Int {
        var n = 0
        var i = ps.size - 1
        while (i >= 0 && uGE(ps[i].pn, far.settled)) {
            if (uGE(ps[i].pn, passed(ps[i].on))) {
                n += 1
            }
            i -= 1
        }
        return n
    }

    private fun onTally(t: StreamTally, waysData: ByteArray?, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        if (uGT(t.largest, pn)) {
            gone()
            return
        }
        val wasLargest = far.largest
        val wasSettled = far.settled
        val wasNext = far.next
        if (uLT(t.settled, wasSettled) || uLT(t.next, wasNext) || uLT(t.largest, wasLargest)) {
            return
        }
        far.largest = t.largest
        far.settled = t.settled
        far.next = t.next
        readWays(waysData, t.largest)

        val p = sentPacketAt(t.largest)
        if (p != null && uGT(t.largest, wasLargest)) {
            markHeard(p.mark)
        }
        settleUnacked(t)
        stripesHeld(t, nowNanos, notifyList)
        briefStale = true
    }

    private fun settleUnacked(t: StreamTally) {
        var n = 0
        var sent = 0
        while (unackedHead + n < unacked.size) {
            val pkt = unacked[unackedHead + n]
            if (!uLT(pkt.pn, uMax(passed(pkt.on), t.next))) break
            sent += pkt.size
            n += 1
        }
        if (n == 0) return
        unackedHead += n
        listed -= sent
        settledBytes += sent.toLong()
        compactUnacked()
    }

    private fun compactUnacked() {
        if (unackedHead >= unacked.size) {
            unacked.clear()
            unackedHead = 0
        } else if (unackedHead >= 256 && unackedHead >= unacked.size - unackedHead) {
            unacked.subList(0, unackedHead).clear()
            unackedHead = 0
        }
    }

    private fun stripesHeld(t: StreamTally, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        val named = t.stripes
        var namedIdx = 0
        val last = if (named.isNotEmpty()) named[named.size - 1].first else 0L
        var past = uMax(t.settled, t.next)
        for (i in ways.indices) {
            past = uMax(past, ways[i])
        }

        for (i in stripes.indices) {
            val s = stripes[i] ?: continue
            if (uGE(s.first, past) && uGT(s.first, last)) {
                break
            }
            if (s.done) continue
            while (namedIdx < named.size && uLT(named[namedIdx].first, s.first)) {
                namedIdx += 1
            }
            while (s.heard < s.members.size && uLT(s.members[s.heard].pn, t.next)) {
                memberIn(s.members[s.heard], notifyList)
                s.heard += 1
            }
            when {
                s.closed && uLT(s.first + s.span, t.next) -> {
                    stripeWhole(s, notifyList)
                }
                namedIdx < named.size && named[namedIdx].first == s.first -> {
                    val hs = named[namedIdx]
                    if (hs.whole) {
                        if (s.closed) {
                            stripeWhole(s, notifyList)
                        }
                    } else {
                        stripeCount(s, hs.packets, hs.repairs, notifyList)
                    }
                }
                uLT(s.first, passed(s.on)) && (!t.more || uLT(s.first, last)) -> {
                    val below = firstIndexAtOrAbove(s.members, t.next)
                    stripeCount(s, below, 0, notifyList)
                }
            }
        }
        if (t.more && t.stripes.isNotEmpty()) {
            stripesReview(nowNanos)
            if (uLT(t.stripes[0].first, watermark(pn + 1L))) {
                pingDue = true
            }
        }
    }

    private fun stripeCount(
        s: SendStripe,
        packets: Int,
        repairs: Int,
        notifyList: MutableList<() -> Unit>
    ) {
        s.got = minOf(packets, s.k)
        s.repGot = repairs
        if (s.got == s.k) {
            stripeWhole(s, notifyList)
            s.repFly = flying(s.reps)
            return
        }
        val settled = passed(s.on)
        s.fly = s.members.size - firstIndexAtOrAbove(s.members, settled)
        s.repFly = flying(s.reps)
        touchStripe(s)
    }

    private fun stripeWhole(s: SendStripe, notifyList: MutableList<() -> Unit>) {
        for (i in s.members.indices) {
            memberIn(s.members[i], notifyList)
        }
        s.got = s.k
        s.fly = 0
        touchStripe(s)
    }

    private fun memberIn(p: SentPacket, notifyList: MutableList<() -> Unit>) {
        if (!p.ackedIn) {
            p.ackedIn = true
            onFramesAcked(p, notifyList)
        }
    }

    private fun onFramesAcked(p: SentPacket, @Suppress("UNUSED_PARAMETER") notifyList: MutableList<() -> Unit>) {
        for (i in p.frames.indices) {
            val f = p.frames[i]
            when (f.type) {
                StreamFrameType.STREAM -> {
                    streamFor(f.id)?.withLock {
                        this.unacked = maxOf(0L, this.unacked - f.len)
                        if (f.fin) this.finAcked = true
                    }
                }
                StreamFrameType.OPEN -> {
                    streamFor(f.id)?.withLock { this.openAcked = true }
                }
                StreamFrameType.RESET -> {
                    streamFor(f.id)?.withLock { this.resetAcked = true }
                }
                else -> {}
            }
        }
    }

    // MARK: - Stripes, Brief Stripes, Whole-Packet Coding & Reports (`stripe.go`, `brief.go`, `tally.go`)

    internal fun sizing(l: StreamLane = lane): LossShare {
        if (l.loss.seen == 0 && arr.passed > 0L) {
            back = LossShare(
                share = arr.gone.toDouble() / arr.passed.toDouble(),
                seen = minOf(arr.passed, StreamStripeConstants.LOSS_SPAN.toLong()).toInt()
            )
            return back
        }
        return l.loss
    }

    private fun appendTallyReport(into: StreamByteBuf, nowNanos: Long) {
        arr.settle(nowNanos, rttNanos())
        val next = recvNext()
        setsBelow(next)
        val n = minOf(sets.size, StreamArrivals.MAX_STRIPES_NAMED)
        tellAll = n < sets.size && (nowNanos - toldAllNanos) >= rttNanos() / 8L && reads310()
        var room = if (tellAll) cfg.maxPacket() - StreamWireConstants.TALLY_ROOM else 0
        val named = ArrayList<HeldStripe>(if (tellAll) minOf(sets.size, StreamArrivals.MAX_STRIPES_ALL) else n)
        for (i in sets.indices) {
            val set = sets[i]
            room -= StreamWireConstants.SHORT_ROOM
            if (set.whole) {
                room += StreamWireConstants.SHORT_ROOM - StreamWireConstants.WHOLE_ROOM
            }
            if (i >= n && (room < 0 || i >= StreamArrivals.MAX_STRIPES_ALL)) {
                break
            }
            named.add(HeldStripe(set.first, set.whole, set.got, set.repairs.size))
        }
        val t = StreamTally(
            largest = arr.top,
            settled = arr.settled,
            next = uMin(next, arr.top + 1L),
            stripes = named,
            more = named.size < sets.size
        )
        StreamWireCodec.appendTally(into, t)
        if (reads310()) {
            StreamWireCodec.appendAgain(into, (arr.lostAgain() * StreamArrivals.AGAIN_UNIT + 0.5).toLong())
        }
        if (reads312()) {
            arr.appendWays(into)
        }
    }

    internal fun recvNext(): Long {
        if (uLT(arr.next, store.base)) {
            arr.next = store.base
        }
        if (arr.next == 0L) {
            arr.next = 1L
        }
        while (uLE(arr.next, arr.top) && store.got(arr.next)) {
            arr.next += 1L
        }
        return arr.next
    }

    internal fun watermark(buildingPN: Long): Long {
        var drop = 0
        while (drop < stripes.size && stripes[drop]?.done == true) {
            stripes[drop] = null
            drop += 1
        }
        if (drop > 0) {
            stripes.subList(0, drop).clear()
        }
        return stripes.firstOrNull()?.first ?: buildingPN
    }

    private fun markHeard(w: Long) {
        peerMark = uMax(peerMark, w)
    }

    private fun unmarked(): Boolean =
        cfg.client && liveStripes == 0 && uGE(lastMember, peerMark + StreamStripeConstants.MARK_LEAST)

    private fun markTimer(nowNanos: Long) {
        val due = markDueNanos ?: return
        if ((nowNanos - due) < 0L) return
        markDueNanos = null
        if (unmarked()) {
            pingDue = true
        }
    }

    private fun stripeSize(): Int {
        val mss = maxOf(1, lane.pv.mss)
        return (lane.pv.bdp / mss).coerceIn(StreamStripeConstants.STRIPE_MIN, StreamStripeConstants.STRIPE_MAX)
    }

    private fun aheadConf(s: SendStripe): Double =
        if (lane.limited || s.sooner) StreamStripeConstants.SURE else StreamStripeConstants.BULK

    private fun whole(l: StreamLane): Boolean =
        l.loss.share > StreamStripeConstants.WHOLE_FROM &&
            l.pv.drops == 0 &&
            l.pv.passes >= (cfg.maxPacket() * 15) / 16 &&
            reads312()

    private fun recordLongest(mp: Int, nowNanos: Long) {
        if ((nowNanos - mostAtNanos) > 1_000_000_000L) {
            most2 = most1
            most1 = 0
            mostAtNanos = nowNanos
        }
        if (mp > most1) most1 = mp
    }

    private fun fits(s: SendStripe): Boolean {
        val n = headLen + StreamWireCodec.repairHead(s.first, shorts) + s.longest
        for (i in lanes.indices) {
            val l = lanes[i]
            if (l.here && l.pv.drops != 0 && n + cfg.overhead >= l.pv.drops) {
                return false
            }
        }
        return n <= maxOf(most1, most2) && ptoCount < 2
    }

    private fun halve(s: SendStripe) {
        val blk = s.block
        if (blk != null) {
            for (i in s.members.indices) {
                if (i < blk.k) {
                    s.members[i].bytes = blk.source(i)
                }
            }
        }
        s.uncut = false
        s.block = null
        s.repGot = 0
        s.reps.clear()
        s.repFly = 0
    }

    private fun stripeFor(curPN: Long, brief: Boolean, nowNanos: Long): Pair<SendStripe?, Int> {
        var s = if (brief || besideFlag) openBrief else lane.open
        if (s != null && (uGE(curPN - s.first, StreamStripeConstants.MAX_STRIPE_SPAN.toLong()) ||
                s.members.size >= StreamStripeConstants.STRIPE_MAX ||
                s.on !== lane)
        ) {
            openClose(s, nowNanos)
            s = null
        }
        return if (s == null) (null to 0) else (s to s.members.size)
    }

    private fun stripeFull(nowNanos: Long) {
        val cand1 = lane.open
        if (cand1 != null) {
            val most = if (cand1.brief) StreamStripeConstants.STRIPE_MAX else stripeSize()
            if (cand1.members.size >= most || uGE(pn + 1L - cand1.first, StreamStripeConstants.MAX_STRIPE_SPAN.toLong())) {
                openClose(cand1, nowNanos)
            }
        }
        val cand2 = openBrief
        if (cand2 != null && cand2 !== cand1) {
            val most = if (cand2.brief) StreamStripeConstants.STRIPE_MAX else stripeSize()
            if (cand2.members.size >= most || uGE(pn + 1L - cand2.first, StreamStripeConstants.MAX_STRIPE_SPAN.toLong())) {
                openClose(cand2, nowNanos)
            }
        }
    }

    private fun openClose(s: SendStripe, nowNanos: Long) {
        when {
            s.brief -> briefClose(nowNanos)
            s.beside -> {
                if (s.size <= (s.members.size * cfg.maxPacket()) / 4) {
                    s.rideByNanos = nowNanos + StreamStripeConstants.BRIEF_SPAN_NANOS
                }
                s.tail = true
                stripeClose(s, nowNanos, s.sure())
            }
            else -> stripeClose(s, nowNanos, aheadConf(s))
        }
    }

    private fun stripeAdd(existing: SendStripe?, p: SentPacket, ownBytes: ByteArray, must: Boolean, brief: Boolean) {
        val s = existing ?: SendStripe(p.pn, on = lane, brief = brief, beganNanos = p.atNanos).also {
            stripes.add(it)
            if (brief) briefs.add(it)
            if (brief || besideFlag) {
                openBrief = it
            } else {
                lane.open = it
            }
            liveStripes += 1
        }
        lastMember = p.pn
        s.sooner = s.sooner || soonerFlag
        s.brief = s.brief || brief
        s.beside = s.beside || besideFlag
        p.stripe = s
        p.bytes = ownBytes
        p.must = must
        s.members.add(p)
        s.k = s.members.size
        s.span = p.pn - s.first
        s.size += ownBytes.size
        s.fly += 1
        if (must) s.must += 1
        s.burst = s.burst || (lane.haste.on && !lane.haste.over)
        if (brief) {
            briefDueNanos = briefEnd(s, p.atNanos)
            briefOut += p.size + cfg.overhead
            return
        }
        if (s.beside) {
            val spanDue = s.beganNanos + lane.pv.srttNanos / 8L
            val quietDue = p.atNanos + StreamStripeConstants.STRIPE_QUIET_NANOS
            val due = if ((quietDue - spanDue) < 0L) quietDue else spanDue
            val cur = briefDueNanos
            if (!s.brief || cur == null || (due - cur) < 0L) {
                briefDueNanos = due
            }
        }
        lane.quietDueNanos = null
        lane.quietDone = false
    }

    private fun stripeClose(s: SendStripe, @Suppress("UNUSED_PARAMETER") nowNanos: Long, conf: Double) {
        if (s.closed) return
        s.closed = true
        if (!s.brief) {
            for (i in s.members.indices) {
                val len = s.members[i].bytes?.size ?: 0
                if (len > s.longest) s.longest = len
            }
            if (!s.beside) {
                s.uncut = s.longest > cfg.maxPacket() / 2 && s.on != null && whole(s.on) && fits(s)
                lastWhole = s.uncut
            }
        }
        stripesClosed += 1L
        stripePackets += s.members.size.toLong()
        if (s.on?.open === s) {
            s.on.open = null
        }
        if (openBrief === s) {
            openBrief = null
            briefDueNanos = null
        }
        if (conf > 0.0) {
            stripeAhead(s, conf)
        }
        touchStripe(s)
    }

    private fun stripeAhead(s: SendStripe, conf: Double) {
        if (!cfg.tailRepair || s.done || s.got == s.k) return
        stripeAim(s, conf, ahead = true)
    }

    private fun stripeAim(s: SendStripe, conf: Double, ahead: Boolean) {
        if (conf > s.aim) {
            s.aim = conf
            s.ahead = s.ahead || ahead
        } else if (!ahead || s.ahead) {
            return
        } else {
            s.ahead = true
        }
        stripeQueue(s)
    }

    private fun stripeQueue(s: SendStripe) {
        if (s.queued || s.done) return
        s.queued = true
        var lo = 0
        var hi = supply.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            val o = supply[mid]
            val after = when {
                o.brief != s.brief -> s.brief
                o.waited() != s.waited() -> s.waited()
                else -> uGT(o.first, s.first)
            }
            if (after) hi = mid else lo = mid + 1
        }
        supply.add(lo, s)
    }

    private fun stripeWants(s: SendStripe): Boolean {
        if (s.done) return false
        if (s.brief && s.uncut && s.longest + 2 * StreamWireConstants.REPAIR_HEADER > cfg.maxPacket()) {
            giveUp(s)
            return false
        }
        if (!s.brief && s.uncut && !fits(s)) {
            halve(s)
        }
        if (stripeGrants(s, s.poke, s.repFly)) return true
        s.aim = 0.0
        s.ahead = false
        return false
    }

    private fun stripeGrants(s: SendStripe, poke: Int, fly: Int): Boolean {
        if (poke > 0) return true
        val onLane = s.on ?: lane
        if (s.aim > 0.0 && fly < 2 * s.cut() * s.members.size + 8) {
            val srcs = if (s.ahead) s.fly else 0
            var p = sizing(onLane).sized(s.tail || s.size <= StreamStripeConstants.SMALL, s.aim >= StreamStripeConstants.CERTAIN)
            if (s.burst && s.aim >= StreamStripeConstants.CERTAIN) {
                p = minOf(maxOf(p, onLane.haste.worst()), StreamStripeConstants.MAX_LOSS)
            }
            if (s.aim < StreamStripeConstants.SURE && onLane.pv.lossKnown) {
                p = minOf(p, onLane.pv.lossBelow)
            }
            if (s.brief) {
                p = maxOf(p, onLane.spells.share())
                val q = maxOf(p, minOf(lostAgain, StreamStripeConstants.MAX_LOSS))
                return StripeMath.coveredSpells(p, q, s.cut(), s.need(), srcs, fly) < s.aim
            }
            if (StripeMath.coveredCut(p, s.cut(), s.need(), srcs, fly) < s.aim) {
                return true
            }
        }
        return false
    }

    private fun touchStripe(s: SendStripe) {
        if (!s.touched && !s.done) {
            s.touched = true
            touchedStripes.add(s)
        }
    }

    private fun stripesReview(nowNanos: Long) {
        var i = 0
        while (i < touchedStripes.size) {
            val s = touchedStripes[i]
            s.touched = false
            stripeReview(s, nowNanos)
            i += 1
        }
        touchedStripes.clear()
    }

    private fun stripeReview(s: SendStripe, nowNanos: Long) {
        if (s.done) return
        if (s.settled()) {
            stripeDone(s)
            if (unmarked()) {
                val jitter = Random.nextLong(StreamStripeConstants.MARK_DELAY_NANOS)
                markDueNanos = nowNanos + StreamStripeConstants.MARK_DELAY_NANOS + jitter
            }
            return
        }
        if (s.must == 0 || s.missing() == 0) return
        if (!s.closed) {
            stripeClose(s, nowNanos, 0.0)
        }
        val need = s.need()
        if (need <= 0) {
            if (s.repFly == 0 && s.fly == 0 && s.aim == 0.0 && s.poke == 0) {
                s.poke = 1
                stripeQueue(s)
            }
            return
        }
        val conf = s.sure()
        val onLane = s.on ?: lane
        if (s.aim < conf && StripeMath.coveredCut(sizing(onLane).sized(false, false), s.cut(), need, 0, s.repFly) < 1.0 - conf) {
            stripeAim(s, conf, ahead = false)
        }
    }

    private fun stripeDone(s: SendStripe) {
        s.done = true
        liveStripes -= 1
        s.aim = 0.0
        s.poke = 0
        for (i in s.members.indices) {
            s.members[i].bytes = null
        }
        s.members.clear()
        s.reps.clear()
        s.block = null
    }

    private fun stripeOwing(l: StreamLane?): SendStripe? {
        var i = 0
        while (i < supply.size) {
            val s = supply[i]
            if (l != null && s.on !== l && s.on?.here == true) {
                i += 1
                continue
            }
            if (stripeWants(s)) {
                return s
            }
            s.queued = false
            behindTail = behindTail || s.tail
            supply.removeAt(i)
            touchStripe(s)
        }
        return null
    }

    private fun stripeProbe(nowNanos: Long): SendStripe? {
        for (i in stripes.indices) {
            val s = stripes[i] ?: continue
            if (s.done || s.must == 0 || s.got == s.k) continue
            if (!s.closed) {
                stripeClose(s, nowNanos, 0.0)
            }
            if (s.uncut && !s.brief && !fits(s)) {
                halve(s)
            }
            if (s.poke == 0) {
                s.poke = 2 * s.cut()
                val onLane = s.on ?: lane
                val target = s.sure()
                val p = sizing(onLane).sized(true, target >= StreamStripeConstants.CERTAIN)
                while (s.poke < 16 && StripeMath.coveredCut(p, s.cut(), s.cut(), 0, s.poke) < target) {
                    s.poke += 1
                }
            }
            stripeQueue(s)
            return s
        }
        return null
    }

    private fun stripeRepair(s: SendStripe): Pair<Int, FECRepair> {
        var blk = s.block
        if (blk == null) {
            val src = ArrayList<ByteArray>(if (s.uncut) s.members.size else 2 * s.members.size)
            for (i in s.members.indices) {
                val b = s.members[i].bytes ?: EMPTY_BYTES
                if (s.uncut) {
                    src.add(b)
                } else {
                    val h = (b.size + 1) / 2
                    src.add(b.copyOfRange(0, h))
                    src.add(b.copyOfRange(h, b.size))
                }
            }
            blk = FECBlock(src)
            s.block = blk
            for (i in s.members.indices) {
                s.members[i].bytes = null
            }
            repairedCount += 1L
        }
        val nth = s.nextR
        val rep = blk.repair(nth)
        s.nextR += 1
        return nth to rep
    }

    // Brief stripes helpers (`brief.go`)
    private fun briefWaits(): Boolean {
        if (supply.isNotEmpty() && supply[0].brief) return true
        if (!reads312()) return false
        return dgWait.get() && !pastSpan()
    }

    private fun briefBorrows(nowNanos: Long): Boolean {
        if ((lane.nextSendNanos - nowNanos) >= StreamStripeConstants.BRIEF_SPAN_NANOS || !briefWaits()) {
            return false
        }
        return datagramHead() > 0 || (supply.isNotEmpty() && !rides(supply[0], nowNanos))
    }

    private fun rides(s: SendStripe, nowNanos: Long): Boolean {
        if (s.rideByNanos == 0L || (nowNanos - s.rideByNanos) >= 0L || pastSpan() ||
            lane.pvInFlight + cfg.maxPacket() + cfg.overhead > lane.pv.window
        ) {
            return false
        }
        val left = creditLeft()
        val snap = allStreamsSnapshot()
        for (i in snap.indices) {
            if (snap[i].withLock<Boolean> { hasSendableLocked(left) }) return true
        }
        return false
    }

    private fun briefFlight(): Int {
        if (!briefStale) return briefOut
        briefOut = 0
        briefStale = false
        for (i in briefs.indices) {
            val s = briefs[i]
            if (s.done) continue
            val mStart = maxOf(s.members.size - s.fly, 0)
            for (j in mStart until s.members.size) {
                briefOut += s.members[j].size + cfg.overhead
            }
            val rStart = maxOf(s.reps.size - s.repFly, 0)
            for (j in rStart until s.reps.size) {
                briefOut += s.reps[j].size + cfg.overhead
            }
        }
        return briefOut
    }

    private fun briefEnd(s: SendStripe, nowNanos: Long): Long {
        val gap = if (briefAtNanos != 0L) {
            minOf(maxOf(0L, nowNanos - briefAtNanos), StreamStripeConstants.BRIEF_SPAN_NANOS)
        } else {
            StreamStripeConstants.BRIEF_SPAN_NANOS
        }
        briefAtNanos = nowNanos
        briefGapNanos = maxOf(gap, briefGapNanos - briefGapNanos / 16L)
        val end = s.beganNanos + StreamStripeConstants.BRIEF_SPAN_NANOS
        if (briefGapNanos >= StreamStripeConstants.BRIEF_SPAN_NANOS || (nowNanos + briefGapNanos - end) > 0L) {
            return nowNanos
        }
        val quiet = nowNanos + 2L * briefGapNanos
        return if ((quiet - end) < 0L) quiet else end
    }

    private fun briefClose(nowNanos: Long) {
        val s = openBrief ?: return
        for (i in s.members.indices) {
            val len = s.members[i].bytes?.size ?: 0
            if (len > s.longest) s.longest = len
        }
        val mp = cfg.maxPacket()
        s.uncut = !s.beside && s.longest + StreamWireConstants.REPAIR_HEADER <= (mp * 7) / 8
        if (s.longest + StreamWireConstants.REPAIR_HEADER <= mp / 4) {
            s.rideByNanos = nowNanos + StreamStripeConstants.BRIEF_SPAN_NANOS
        }
        s.crowded = crowdedNanos != 0L && (nowNanos - crowdedNanos) < rttNanos()
        val conf = if (s.crowded) StreamStripeConstants.BULK else StreamStripeConstants.CERTAIN
        s.tail = !s.crowded
        stripeClose(s, nowNanos, conf)
    }

    private fun briefTimer(nowNanos: Long) {
        val bd = briefDueNanos
        if (openBrief != null && bd != null && (nowNanos - bd) >= 0L) {
            openClose(openBrief!!, nowNanos)
        }
        while (briefs.isNotEmpty() && briefs[0] !== openBrief &&
            (briefs[0].done || (nowNanos - briefs[0].beganNanos) > StreamStripeConstants.DATAGRAM_LIFE_NANOS)
        ) {
            giveUp(briefs[0])
            briefs.removeAt(0)
            briefStale = true
        }
    }

    private fun giveUp(s: SendStripe) {
        if (s.beside) return
        s.must = 0
        s.aim = 0.0
        s.poke = 0
        touchStripe(s)
    }

    private fun quiet(nowNanos: Long, held: Boolean) {
        if (lane.quietDone || stripes.isEmpty()) return
        if (lane.quietDueNanos == null) {
            lane.quietDueNanos = nowNanos + StreamStripeConstants.STRIPE_QUIET_NANOS
            lane.quietHeld = held
        } else if (!held) {
            lane.quietHeld = false
        }
    }

    private fun quietTimer(nowNanos: Long) {
        eachLane {
            val due = lane.quietDueNanos ?: return@eachLane
            if ((nowNanos - due) < 0L) return@eachLane
            lane.quietDueNanos = null
            lane.quietDone = true
            val open = lane.open
            if (open != null) {
                stripeClose(open, nowNanos, 0.0)
            }
            if (!lane.quietHeld) {
                lane.haste.end(lane.pv)
            }
            if (lane.quietHeld) {
                if (open != null) {
                    stripeAhead(open, aheadConf(open))
                    open.tail = true
                }
                return@eachLane
            }
            certify = true
            for (i in stripes.indices) {
                val s = stripes[i] ?: continue
                if (!s.done && s.closed && s.on === lane) {
                    stripeAhead(s, s.sure())
                    s.tail = true
                    touchStripe(s)
                }
            }
        }
    }

    private fun certainty(): Boolean {
        if (!certify) return false
        certify = false
        var any = false
        for (i in stripes.indices) {
            val s = stripes[i] ?: continue
            if (s.tail && !s.done && !s.crowded) {
                stripeAhead(s, StreamStripeConstants.CERTAIN)
                any = true
            }
        }
        return any
    }

    // Receiver stripe helpers (`stripe.go:1080-1350`)
    private fun recvAdvance(w: Long) {
        if (uLE(w, store.base)) return
        store.advance(w)
        var drop = 0
        while (drop < sets.size && uLT(sets[drop].first, w)) {
            drop += 1
        }
        if (drop > 0) {
            sets.subList(0, drop).clear()
        }
    }

    private fun setsBelow(next: Long) {
        var afterNormal = 0
        var afterBrief = 0
        var n = 0
        while (n < sets.size && uLE(sets[n].first, next)) {
            n += 1
        }
        var w = n
        for (i in (n - 1) downTo 0) {
            val s = sets[i]
            val mask = 1 shl (s.path and 0x1F)
            val seenAfter = if (s.brief) (afterBrief and mask) != 0 else (afterNormal and mask) != 0
            if (s.next == 0 || !seenAfter) {
                w -= 1
                sets[w] = s
            } else {
                setFree(s, next - 1L)
            }
            if (s.next > 0) {
                if (s.brief) afterBrief = afterBrief or mask else afterNormal = afterNormal or mask
            }
        }
        if (w > 0) {
            sets.subList(0, w).clear()
        }
    }

    private fun findSet(first: Long): Pair<Int, Boolean> {
        var lo = 0
        var hi = sets.size
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (uGE(sets[mid].first, first)) {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        return lo to (lo < sets.size && sets[lo].first == first)
    }

    private fun setFits(first: Long, last: Long): Boolean {
        if (uGE(last, store.base + StreamStripeConstants.MAX_RECV_SPAN.toLong())) return false
        val (_, ok) = findSet(first)
        if (ok) return true
        return sets.size < StreamStripeConstants.MAX_RECV_SETS || (sets.isNotEmpty() && uLT(first, sets[0].first))
    }

    private fun setOf(first: Long, brief: Boolean): RecvSet {
        val (idx, ok) = findSet(first)
        if (!ok) {
            val ns = RecvSet(first, brief)
            sets.add(idx, ns)
            return ns
        }
        return sets[idx]
    }

    private fun recvCap(): Int =
        ((2L * cfg.connWindow) + (4L shl 20)).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    private fun onRepair(f: StreamWireFrame, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        val first = f.off
        val span = f.max
        val k = f.id.toInt()
        repairsIn += 1L
        if (first != 0L && uLT(first, store.base)) {
            repairsLate += 1L
        }
        if (f.id <= 0L || uGT(f.id, StreamStripeConstants.STRIPE_MAX.toLong()) ||
            uGE(span, StreamStripeConstants.MAX_STRIPE_SPAN.toLong()) ||
            uGT(f.id, span + 1L) || f.data.isEmpty() ||
            uLT(first, store.base) || first == 0L || !setFits(first, first + span)
        ) {
            return
        }
        val (pos, found) = findSet(first)
        if ((!found && uLT(first, recvNext())) || (found && sets[pos].whole)) {
            repairsLate += 1L
            if (f.brief) {
                news = true
            } else {
                reportWhole()
            }
            return
        }
        val set = setOf(first, f.brief)
        if (set.uncut && !f.uncut && !f.brief) {
            set.k = 0
            set.repairs.clear()
        }
        if (set.k == 0) {
            set.span = span
            set.k = k
            set.e = f.data.size
            set.uncut = f.uncut
        }
        if (set.span != span || set.k != k || f.data.size != set.e || set.uncut != f.uncut || set.repairs.size >= 2 * k + 8) {
            return
        }
        set.repairs.add(FECRepair(f.seed, f.data.copyOf()))
        setTry(set, nowNanos, notifyList)
    }

    private fun setsOnData(first: Long, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        val (pos, found) = findSet(first)
        if (found) {
            setTry(sets[pos], nowNanos, notifyList)
        }
    }

    private fun gather(set: RecvSet): Pair<Array<ByteArray?>?, Int> {
        val have = arrayOfNulls<ByteArray>(set.k)
        var missing = set.k
        var cur = set.first
        val end = set.first + set.span
        while (true) {
            val sl = store.slot(cur)
            if (sl != null && sl.got && sl.first == set.first && sl.index in 0 until set.k && have[sl.index] == null) {
                val b = sl.bytes ?: return (null to -1)
                have[sl.index] = b
                missing -= 1
            }
            if (cur == end) break
            cur += 1L
        }
        return have to missing
    }

    private fun setTry(set: RecvSet, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        if (set.k == 0 || set.whole) return
        val cut = if (set.uncut) 1 else 2
        val approxMissing = set.k - set.got
        if (approxMissing > 0 && set.repairs.size < cut * approxMissing) return
        val (have, missing) = gather(set)
        if (missing < 0 || have == null) return
        if (missing == 0) {
            repairsOver += set.repairs.size.toLong()
            setWhole(set)
            return
        }
        if (set.repairs.size < cut * missing) return

        val syms = arrayOfNulls<ByteArray>(cut * set.k)
        for (i in have.indices) {
            val b = have[i] ?: continue
            if (set.uncut) {
                syms[i] = b
            } else {
                val h = (b.size + 1) / 2
                syms[2 * i] = b.copyOfRange(0, h)
                syms[2 * i + 1] = b.copyOfRange(h, b.size)
            }
        }
        val got = FECBlock.rebuild(syms, set.repairs, set.e) ?: return
        val rebuiltList = ArrayList<ByteArray>(missing)
        for (i in have.indices) {
            if (have[i] == null) {
                if (set.uncut) {
                    val wholePkt = got[i] ?: return
                    rebuiltList.add(wholePkt)
                } else {
                    val h0 = got[2 * i] ?: return
                    val h1 = got[2 * i + 1] ?: return
                    val full = ByteArray(h0.size + h1.size)
                    if (h0.isNotEmpty()) System.arraycopy(h0, 0, full, 0, h0.size)
                    if (h1.isNotEmpty()) System.arraycopy(h1, 0, full, h0.size, h1.size)
                    rebuiltList.add(full)
                }
            }
        }
        repairsOver += (set.repairs.size - cut * missing).toLong()
        setWhole(set)
        for (i in rebuiltList.indices) {
            onRebuilt(rebuiltList[i], nowNanos, notifyList)
            if (isClosed) return
        }
    }

    private fun setFree(set: RecvSet, last: Long) {
        val cap = uMin(last, set.first + StreamStripeConstants.MAX_STRIPE_SPAN.toLong())
        var cur = set.first
        while (uLE(cur, cap)) {
            val sl = store.slot(cur)
            if (sl != null && sl.first == set.first) {
                val b = sl.bytes
                if (b != null) {
                    store.held -= b.size
                    sl.bytes = null
                }
            }
            if (cur == cap) break
            cur += 1L
        }
    }

    private fun setWhole(set: RecvSet) {
        setFree(set, set.first + set.span)
        val rebuilt = set.got < set.k
        set.whole = true
        set.repairs.clear()
        if (!set.brief) {
            reportWhole()
        } else if (rebuilt) {
            ackNow = true
            news = true
        }
    }

    private fun reportWhole() {
        tellWhole = StreamStripeConstants.REPORT_REPEAT
        ackNow = true
        news = true
    }

    private fun reportsSent(nowNanos: Long) {
        if (tellAll) {
            tellAll = false
            toldAllNanos = nowNanos
        }
        if (news) {
            news = false
            retell = maxOf(retell, reportTimes())
        }
        repeating = false
        tellWhole = maxOf(tellWhole - 1, 0)
        retell = maxOf(retell - 1, 0)
        if ((tellWhole > 0 || retell > 0) && ackDueNanos == null) {
            ackDueNanos = nowNanos + reportGapNanos()
            repeating = true
        }
    }

    internal fun reportTimes(): Int {
        val p = sizing(lane).sized(true, false)
        var n = 1
        var miss = p
        while (miss > 1.0 - StreamStripeConstants.SURE && n < StreamStripeConstants.REPORT_MOST) {
            miss *= p
            n += 1
        }
        return n
    }

    private fun reportGapNanos(): Long =
        (rttNanos() / 16L).coerceIn(2_000_000L, 20_000_000L)

    // MARK: - Timers & Strictly 0 Hz Sleep Scheduling

    private fun ptoNanos(): Long {
        var srtt = lane.pv.srttNanos
        var v = lane.pv.rttvarNanos
        for (i in lanes.indices) {
            val l = lanes[i]
            if (l.here && l.pvInFlight > 0 && l.pv.srttNanos + 4L * l.pv.rttvarNanos > srtt + 4L * v) {
                srtt = l.pv.srttNanos
                v = l.pv.rttvarNanos
            }
        }
        if (srtt == 0L) {
            srtt = secondsToNanos(cfg.initialRTTSeconds)
            v = srtt / 2L
        }
        if (4L * v < 1_000_000L) v = 250_000L
        val shift = minOf(ptoCount, 10)
        return (srtt + 4L * v + secondsToNanos(cfg.maxAckDelaySeconds)) shl shift
    }

    internal fun keepsAlive(): Boolean =
        cfg.keepaliveSeconds > 0.0 && listed == 0 && openStreamCount > 0

    private fun unanswered(): Boolean =
        listed > 0 || (wantSend() && !windowOpen(cfg.maxPacket()))

    private fun onTimers(nowNanos: Long) {
        if (cfg.idleTimeoutSeconds > 0.0 && (nowNanos - lastRecvNanos) * 1e-9 > cfg.idleTimeoutSeconds) {
            cfg.log?.invoke("stream: idle for ${cfg.idleTimeoutSeconds.toInt()}s -> closing")
            drop()
            return
        }
        if (keepsAlive() && !pingDue && (nowNanos - lastSendAtNanos) * 1e-9 >= cfg.keepaliveSeconds) {
            pingDue = true
        }
        val le = lastElicitingNanos
        if (le != null && (nowNanos - le) >= ptoNanos() && unanswered()) {
            ptoCount = minOf(ptoCount + 1, 10)
            ptoTotal += 1L
            probesDue = MAX_PTO_PROBES
            lastElicitingNanos = nowNanos
        }
        val ad = ackDueNanos
        if (ad != null && (nowNanos - ad) >= 0L) {
            ackNow = true
        }
        val sd = arr.settleDueNanos()
        if (sd != null && (nowNanos - sd) >= 0L && arr.settle(nowNanos, rttNanos())) {
            ackNow = true
            news = true
        }
        quietTimer(nowNanos)
        briefTimer(nowNanos)
        markTimer(nowNanos)
    }

    internal fun nextDeadline(nowNanos: Long): Long? {
        var nextNanos: Long? = null
        fun consider(t: Long?) {
            if (t == null) return
            val cur = nextNanos
            if (cur == null || (t - cur) < 0L) {
                nextNanos = t
            }
        }

        consider(ackDueNanos)
        consider(arr.settleDueNanos())
        if (cfg.idleTimeoutSeconds > 0.0) {
            consider(lastRecvNanos + secondsToNanos(cfg.idleTimeoutSeconds + 0.001))
        }
        if (!pingDue && keepsAlive()) {
            consider(lastSendAtNanos + secondsToNanos(cfg.keepaliveSeconds))
        }
        for (i in lanes.indices) {
            consider(lanes[i].quietDueNanos)
        }
        consider(briefDueNanos)
        if (briefs.isNotEmpty() && briefs[0] !== openBrief) {
            consider(briefs[0].beganNanos + StreamStripeConstants.DATAGRAM_LIFE_NANOS + 1_000_000L)
        }
        consider(markDueNanos)
        val mp = cfg.maxPacket()
        val wants = wantSend()
        val open = wants && windowOpen(mp)
        if (open) {
            consider(paceWakeNanos())
        }
        if ((listed > 0 || (wants && !open)) && lastElicitingNanos != null) {
            consider(lastElicitingNanos!! + ptoNanos())
        }
        for (i in lanes.indices) {
            val l = lanes[i]
            if (gets(l, lane, mp, nowNanos) && l.pvInFlight + mp <= l.pv.window && l.nextSendNanos != 0L) {
                consider(l.nextSendNanos - PACING_QUANTUM_NANOS)
            }
        }
        if (supply.isNotEmpty() && supply[0].rideByNanos != 0L && (nowNanos - supply[0].rideByNanos) < 0L) {
            consider(supply[0].rideByNanos)
        }

        val target = nextNanos ?: return null
        var waitNanos = maxOf(0L, minOf(target - nowNanos, 3_600_000_000_000L))
        if (mp < MIN_PACKET_BYTES && waitNanos < NO_PACKET_POLL_NANOS) {
            waitNanos = NO_PACKET_POLL_NANOS
        }
        return waitNanos
    }

    private fun rescheduleTimer(nowNanos: Long) {
        deadlineFuture?.cancel(false)
        deadlineFuture = null
        timerGen += 1L
        if (isClosed) return

        val waitNanos = nextDeadline(nowNanos) ?: return
        val myGen = timerGen
        deadlineFuture = try {
            connExec.schedule({
                if (timerGen == myGen) {
                    safeStep(emptyList())
                }
            }, waitNanos, TimeUnit.NANOSECONDS)
        } catch (_: RejectedExecutionException) {
            null
        }
    }

    // MARK: - Sending, Multi-Path Striping, Brief & Whole-Packet Coding

    private fun passes(): Boolean =
        if (owing != null) owing!!.tail else (behindTail || waits())

    private fun windowsCount(): Int = if (passes()) 2 else 1

    private fun pastSpan(): Boolean =
        uGE(pn + 1L - watermark(pn + 1L), StreamStripeConstants.MAX_RECV_SPAN.toLong())

    private fun windowOpen(size: Int): Boolean {
        var w = lane.pv.window
        if (briefWaits()) {
            return briefFlight() + size + cfg.overhead <= w
        }
        if (!lane.pv.probeRTT) {
            w *= windowsCount()
        }
        if (owing == null && pastSpan()) return false
        return lane.pvInFlight + size + cfg.overhead <= w
    }

    private fun paceMaySend(nowNanos: Long): Boolean =
        lane.nextSendNanos == 0L || (lane.nextSendNanos - nowNanos) <= 2L * PACING_QUANTUM_NANOS

    private fun paceWakeNanos(): Long =
        if (lane.nextSendNanos == 0L) System.nanoTime() else (lane.nextSendNanos - PACING_QUANTUM_NANOS)

    private fun hasUnsent(): Boolean {
        if (supply.isNotEmpty() || dgWait.get()) return true
        val snap = allStreamsSnapshot()
        for (i in snap.indices) {
            val u = snap[i].withLock<Boolean> { !resetSent && !resetRecv && uLT(sendNext, finOffLocked()) }
            if (u) return true
        }
        return false
    }

    private fun reporting() {
        if (!ackNow && ackDueNanos == null) return
        val again = repeating && !news
        val onPath = cfg.reportingOnPath
        if (onPath != null) {
            onPath(lane.id, again)
        } else {
            cfg.reporting?.invoke(again)
        }
    }

    private fun creditLeft(): Long = connPeerMax - uMin(connSent, connPeerMax)

    private fun freeConnWindow(): Long {
        val held = connRecvd - uMin(connConsumed, connRecvd)
        return cfg.connWindow - uMin(held, cfg.connWindow)
    }

    private fun wantSend(): Boolean {
        if (ctrl.isNotEmpty() || probesDue > 0 || pingDue || supply.isNotEmpty() || dgWait.get()) return true
        val left = creditLeft()
        val snap = allStreamsSnapshot()
        for (i in snap.indices) {
            if (snap[i].withLock<Boolean> { hasSendableLocked(left) }) return true
        }
        return false
    }

    private fun queueAckFrequency() {
        if (lane.pv.srttNanos == 0L) return
        if (afSeq > 0L && listed == 0 && !wantSend()) return
        val mp = maxOf(MIN_PACKET_BYTES, cfg.maxPacket())
        val every = (lane.pv.window / (4 * mp)).coerceIn(1, ACK_EVERY)
        val delayNanos = (lane.pv.srttNanos / 4L).coerceIn(1_000_000L, secondsToNanos(cfg.maxAckDelaySeconds))
        if (every == afThresh && delayNanos > (afDelayNanos * 3L) / 4L && delayNanos < (afDelayNanos * 5L) / 4L) {
            return
        }
        afSeq += 1L
        afThresh = every
        afDelayNanos = delayNanos
        ctrl.addLast(CtrlFrame(StreamFrameType.ACK_FREQ, id = afSeq, max = every.toLong(), off = delayNanos / 1000L))
    }

    private fun queueWindowUpdates(nowNanos: Long) {
        backlog = 0L
        busiest = 0L
        longFlow = false
        val rttN = rttNanos()
        val renew = maxOf(freeConnWindow() / CREDIT_STEP, 1L)
        val trips = minOf(maxOf(0L, nowNanos - halvedAtNanos) / maxOf(rttN, 1_000_000L), 63L)
        if (trips > 0L) {
            halvedAtNanos = nowNanos
        }
        readyStreams.clear()
        val ss = allStreamsSnapshot()
        var consumedSum = 0L
        val resets = ArrayList<Pair<TsubasaStream, Int>>()
        val left = creditLeft()
        for (i in ss.indices) {
            val s = ss[i]
            s.withLock {
                if ((cut || (stopped && finAcked)) && unacked == 0L && uGE(sendNext, uMin(finOffLocked(), peerMax))) {
                    wantReset = true
                }
                if (wantReset && !resetSent) {
                    resets.add(this to resetCode)
                }
                consumedSum += consumedTotalLocked()
                if (!resetSent && !resetRecv) {
                    backlog += (finOffLocked() - sendNext)
                    if (sendQLenLocked() > cfg.sendBuffer / 2) {
                        longFlow = true
                    }
                }
                if (trips > 0L) {
                    lately = lately ushr trips.toInt()
                    val decayAns = trips * (worth / 16L)
                    answer = if (uGT(answer, decayAns)) answer - decayAns else 0L
                }
                busiest = uMax(busiest, lately)
                if (hasSendableLocked(left)) {
                    readyStreams.add(this)
                }
                readerPaceLocked(nowNanos, rttN)
                step = renew
                if (!finRecv && !resetRecv && !resetSent && !stopped && tellDueLocked()) {
                    recvMax = uMax(recvMax, recvLimitLocked())
                    said = keptLocked()
                    ctrl.addLast(CtrlFrame(StreamFrameType.MAX_DATA, id = id, max = recvMax))
                }
            }
        }
        // Sort readyStreams descending by `lately` so least-sent stream is at the tail (O(1) pop)
        readyStreams.sortWith { a, b -> java.lang.Long.compareUnsigned(b.lately, a.lately) }
        for ((s, code) in resets) {
            resetStream(s, code)
        }
        sharedLock.withLock {
            for (d in dgOut) {
                backlog += d.payload.size.toLong()
            }
        }
        connConsumed = connConsumedBase + consumedSum
        val next = connConsumed + cfg.connWindow
        if (uGE(next, connRecvMax + maxOf(freeConnWindow() / CREDIT_STEP, 1L))) {
            connRecvMax = next
            ctrl.addLast(CtrlFrame(StreamFrameType.MAX_DATA, id = 0L, max = connRecvMax))
        }
    }

    private fun waited(s: TsubasaStream): Boolean = uLT(s.answer, worth) && reads312()

    private fun sendAll(initialNow: Long) {
        var now = initialNow
        queueWindowUpdates(now)
        queueAckFrequency()
        try {
            stripesReview(now)
            val mp0 = cfg.maxPacket()
            chooseMain(mp0, now)
            widen(now)
            var (first, waiting) = firstLane(mp0, now)
            lane = first
            if (backlog == 0L && listed > 0) {
                eachLane { quiet(now, held = false) }
            }
            eachLane {
                if (lane.haste.on && (now - lane.haste.atNanos) > rttNanos()) {
                    lane.haste.end(lane.pv)
                }
            }
            eachLane {
                val p = lane.path ?: return@eachLane
                when {
                    lane === first -> lane.limited = p.offer(minOf(waiting, 1L shl 30).toInt(), now)
                    gets(lane, first, mp0, now) -> {
                        lane.limited = p.offer(minOf(backlog, 1L shl 30).toInt(), now)
                        if (yields(lane) < 1.0) {
                            p.still(now + 2L * lane.pv.srttNanos)
                        }
                    }
                    lane.pvInFlight > 0 -> lane.limited = p.offer(0, now)
                }
            }
            if (mp0 < MIN_PACKET_BYTES) return
            recordLongest(mp0, now)
            try {
                for (iter in 0 until 1024) {
                    val fPair = firstLane(mp0, now)
                    first = fPair.first
                    lane = first
                    reporting()
                    val mp = cfg.maxPacket()
                    if (mp < MIN_PACKET_BYTES) return
                    val probe = probesDue > 0
                    val cwndOK = windowOpen(mp)
                    if (!probe && !(cwndOK && (paceMaySend(now) || briefBorrows(now)))) {
                        val alt = anotherLane(first, mp, now)
                        if (alt != null) {
                            lane = alt
                            behind = true
                            val (sentAlt, _) = sendPacket(now, mp, withData = true)
                            behind = false
                            if (sentAlt) {
                                went(now)
                                now = System.nanoTime()
                                continue
                            }
                            lane = first
                        }
                        if (ackNow) {
                            sendPacket(now, mp, withData = false)
                        }
                        if (!wantSend()) {
                            if (certainty()) continue
                            quiet(now, held = false)
                        } else if (!cwndOK) {
                            if (lastElicitingNanos == null) lastElicitingNanos = now
                            quiet(now, held = true)
                        } else if (lane.heldAtNanos == null) {
                            lane.heldAtNanos = now
                        }
                        return
                    }
                    val (sent, eliciting) = sendPacket(now, mp, withData = true)
                    if (!sent) {
                        if (cwndOK && !hasUnsent()) {
                            if (certainty()) continue
                            lane.path?.dry()
                            lane.limited = true
                            quiet(now, held = false)
                        }
                        return
                    }
                    if (probe && eliciting) {
                        probesDue -= 1
                    }
                    if (!eliciting) {
                        if (probe) continue
                        return
                    }
                    went(now)
                    now = System.nanoTime()
                }
            } finally {
                idleLanes(first, mp0, now)
            }
        } finally {
            flushOutq()
            wakeWriters()
        }
    }

    private fun went(nowNanos: Long) {
        val ha = lane.heldAtNanos
        if (ha != null) {
            lane.path?.gap(nowNanos - ha)
            lane.heldAtNanos = null
        }
    }

    internal fun sendPacket(nowNanos: Long, rawMaxPacket: Int, withData: Boolean): Pair<Boolean, Boolean> {
        var allowData = withData
        var maxPacket = rawMaxPacket
        stripeFull(nowNanos)
        pn += 1L
        val curPN = pn
        newData = false
        soonerFlag = false
        besideFlag = false
        shorts = reads312()
        lastFramePos = 0
        val twice = allowData && !behind && owing == null && roomCount > 1 && isShort()
        if (twice) {
            maxPacket -= COPY_ROOM
        }
        val mark = watermark(curPN)
        headLen = StreamWireCodec.uvLen(curPN) + StreamWireCodec.uvLen(curPN - mark)

        var rep: SendStripe? = null
        var ride: SendStripe? = null
        var nth = 0
        var repPair: FECRepair? = null
        if (behind) {
            rep = stripeOwing(lane)
            if (rep != null) {
                val p = stripeRepair(rep)
                nth = p.first
                repPair = p.second
            }
        } else if (allowData) {
            rep = owing
            when {
                rep != null && !rep.brief && briefWaits() -> rep = null
                rep != null && rides(rep, nowNanos) -> {
                    if (datagramHead() > 0) {
                        rep = null
                    } else {
                        ride = rep
                    }
                }
                rep == null && probesDue > 0 -> rep = stripeProbe(nowNanos)
            }
            if (rep != null) {
                val p = stripeRepair(rep)
                nth = p.first
                repPair = p.second
            }
        }

        val need = if (allowData && rep == null && !behind) datagramHead() else 0
        var room = maxPacket - StreamWireConstants.MEMBER_ROOM
        if (whole(lane)) {
            room -= headLen + 1 + StreamWireCodec.repairHead(curPN, shorts)
        }
        fun before(reportBytes: Int): Int =
            1 + StreamWireCodec.uvLen(reportBytes.toLong()) + reportBytes + headLen

        var reports: ByteArray = EMPTY_BYTES
        var hasAck = false
        val ackRides = !ackNow
        if ((ackNow || ((ackDueNanos != null || strange) && allowData)) && arr.hasArrivals && !behind) {
            val ackBuf = StreamByteBuf(128)
            appendTallyReport(ackBuf, nowNanos)
            val ackBytes = ackBuf.toByteArray()
            val n = before(ackBytes.size)
            val symLen = repPair?.coded?.size ?: 0
            if ((rep != null && n + StreamWireConstants.REPAIR_HEADER + symLen > maxPacket - StreamWireConstants.MEMBER_ROOM) ||
                (need > 0 && n + need > room)
            ) {
                if (ackNow) {
                    rep = null
                    ride = null
                    repPair = null
                    allowData = false
                    reports = ackBytes
                    hasAck = true
                }
            } else {
                reports = ackBytes
                hasAck = true
            }
        }

        val b = StreamByteBuf(maxPacket)
        StreamWireCodec.appendReportPart(b, reports)
        val ownOffset = b.size
        StreamWireCodec.appendUvarint(b, curPN)
        StreamWireCodec.appendUvarint(b, curPN - mark)

        val frames = ArrayList<SentFrame>(4)
        var ofStripe: SendStripe? = null
        var isMember = false
        var must = false
        var brief = false

        if (rep != null && repPair != null) {
            val back = curPN - rep.first
            val repBrief = rep.brief || rep.beside
            if (shorts && ride == null && uLT(back, 1L shl 24) && nth < (1 shl 16)) {
                StreamWireCodec.appendLastRepair(b, back, rep.span, rep.k, repBrief, rep.uncut, nth, repPair.coded)
            } else if (reads312()) {
                StreamWireCodec.appendRepairV312(b, rep.first, rep.span, rep.k, repBrief, rep.uncut, nth, repPair.coded)
            } else {
                StreamWireCodec.appendRepair(b, rep.first, rep.span, rep.k, repPair.seed, repPair.coded)
            }
            frames.add(SentFrame(type = StreamFrameType.REPAIR))
        }
        if (allowData && (rep == null || ride != null)) {
            fill(b, room, frames)
            behindTail = false
            if (frames.isEmpty() && (pingDue || probesDue > 0) && !behind) {
                b.appendByte(StreamFrameType.PING.code.toInt())
                frames.add(SentFrame(type = StreamFrameType.PING))
            }
            val mf = memberFlags(frames)
            isMember = mf.first
            must = mf.second
            if (isMember) {
                brief = !must && reads312()
                val (st, index) = stripeFor(curPN, brief, nowNanos)
                ofStripe = st
                val first = st?.first ?: curPN
                if (lastFramePos > 0) {
                    StreamWireCodec.endLast(b, lastFramePos, index, brief || besideFlag, curPN - first)
                } else {
                    StreamWireCodec.appendMember(b, index, curPN - first, brief = brief || besideFlag)
                }
            }
        }

        if (frames.isEmpty() && (!hasAck || ackRides)) {
            pn -= 1L
            return false to false
        }
        if (hasAck) {
            ackNow = false
            ackDueNanos = null
            elicitedNoAck = 0
            reportsSent(nowNanos)
        }
        if (frames.isEmpty()) {
            pn -= 1L
            emit(lane.id, b.sliceUntil(ownOffset), filler = true)
            return true to false
        }

        var carries = rep != null
        if (!carries) {
            for (i in frames.indices) {
                val t = frames[i].type
                if (t == StreamFrameType.STREAM || t == StreamFrameType.DATAGRAM) {
                    carries = true
                    break
                }
            }
        }

        val pktData = b.toByteArray()
        val ownBytes = if (isMember) {
            if (ownOffset == 0) pktData else b.sliceFrom(ownOffset)
        } else EMPTY_BYTES
        emit(lane.id, pktData, filler = !carries)

        pingDue = false
        lastSendAtNanos = nowNanos

        val sp = SentPacket(
            pn = curPN,
            atNanos = nowNanos,
            size = pktData.size,
            frames = frames,
            mark = mark,
            on = lane
        )
        if (rep != null) {
            val rPkt = if (isMember) {
                SentPacket(
                    pn = curPN,
                    atNanos = nowNanos,
                    size = StreamWireConstants.REPAIR_HEADER + (repPair?.coded?.size ?: 0),
                    frames = emptyList(),
                    mark = mark,
                    on = lane
                )
            } else {
                sp
            }
            if (rep.brief) {
                briefOut += rPkt.size + cfg.overhead
            }
            rPkt.stripe = rep
            rPkt.repair = true
            rep.reps.add(rPkt)
            rep.poke = maxOf(rep.poke - 1, 0)
            rep.repFly += 1
            repairsSent += 1L
        }
        if (isMember) {
            stripeAdd(ofStripe, sp, ownBytes, must || brief, brief)
        }

        unacked.add(sp)
        listed += pktData.size
        lastElicitingNanos = nowNanos

        var rate = lane.pv.pacing
        if (lane === trial.of && mainLane != null) {
            rate = minOf(rate, mainLane!!.pv.bandwidth * StreamLane.TRY_SHARE)
        }
        rate *= yields(lane)
        val h = lane.haste
        if (carries && lane.pvInFlight == 0 && !longFlow && (!h.on || h.over)) {
            val firstBurstBytes = minOf(backlog + pktData.size.toLong(), HastePacer.FIRST_BURST.toLong())
            val firstRate = 4.0 * firstBurstBytes.toDouble() / maxOf(0.001, rttNanos() * 1e-9)
            h.begin(rate, firstRate, nowNanos)
        }
        when {
            h.on && !h.over -> {
                rate = h.pace
                h.sent(pktData.size, isMember, nowNanos)
            }
            rep != null && rep.burst && h.rate > 0.0 -> rate = h.rate
            h.held && lane.limited && !lane.pv.filled -> {
                rate = minOf(rate, HastePacer.HASTE_MORE * maxOf(h.rate, lane.pv.bandwidth))
            }
        }
        charge(pktData.size, rate, nowNanos)
        if (twice && isMember && must) {
            sendTwice(curPN, reports, ownBytes, rate, nowNanos)
        }
        return true to true
    }

    private fun charge(size: Int, rate: Double, nowNanos: Long) {
        val wire = size + cfg.overhead
        val firstW = if (lane.pv.first > 0) lane.pv.first else lane.pv.window
        if (lane.wentAtNanos != 0L && (nowNanos - lane.wentAtNanos) > lane.pv.srttNanos && lane.pvInFlight < firstW / 8) {
            lane.runAtNanos = nowNanos
        }
        lane.wentAtNanos = nowNanos
        lane.pvInFlight += wire
        if (lane.pvSinceNanos == 0L) {
            lane.pvSinceNanos = nowNanos
        }
        lane.paced(wire, rate, nowNanos)
        val m = mainLane
        if (m != null && m !== lane && !lane.helps && m.pv.filled) {
            if (lane === trial.of && trial.top) {
                trial.loan += wire
            } else {
                m.paced(wire, m.pv.pacing, nowNanos)
            }
        }
    }

    private fun sendTwice(curPN: Long, reports: ByteArray, ownBytes: ByteArray, rate: Double, nowNanos: Long) {
        val first = lane
        val size = reports.size + ownBytes.size
        var byMask = 1L shl (first.id and 63)
        val at = first.bring(size, 2, nowNanos)
        val trip = first.pv.srttNanos
        val lost = first.pv.ownLoss
        var rem = maxOf(spread, 2) - 1
        while (rem > 0) {
            var best: StreamLane? = null
            var soonest = Long.MAX_VALUE
            for (i in lanes.indices) {
                val o = lanes[i]
                if (o.here && !o.doubt && (byMask and (1L shl (o.id and 63))) == 0L) {
                    val t = o.bring(size, 2, nowNanos)
                    if (best == null || t < soonest) {
                        best = o
                        soonest = t
                    }
                }
            }
            if (best == null) break
            val old = best.pv.heardNanos == 0L || (nowNanos - best.pv.heardNanos) > OLD_NEWS_NANOS
            if (!old && lost * (1.0 - best.pv.ownLoss) * (trip - maxOf(soonest - at, 0L)).toDouble() < best.takes(size).toDouble()) {
                break
            }
            val roomLeft = maxOf(cfg.maxPacket() - size - COPY_ROOM, 0)
            val copies = 1 + if (roomLeft > 0) Random.nextInt(minOf(COPY_ROOM * 8, roomLeft + 1)) else 0
            val copyBuf = StreamByteBuf(size + COPY_ROOM + copies)
            copyBuf.appendByte(0)
            StreamWireCodec.appendUvarint(copyBuf, (reports.size + copies).toLong())
            copyBuf.appendBytes(reports)
            for (c in 0 until copies) StreamWireCodec.appendCopy(copyBuf)
            copyBuf.appendBytes(ownBytes)
            val pkt = copyBuf.toByteArray()
            lane = best
            byMask = byMask or (1L shl (best.id and 63))
            emit(best.id, pkt, filler = true)
            charge(pkt.size, rate, nowNanos)
            if (!old) break
            rem -= 1
        }
        lane = first
    }

    private fun sendSingleDirect(pathId: Int, pkt: ByteArray, filler: Boolean) {
        when {
            cfg.sendOnPath != null -> cfg.sendOnPath.invoke(pathId, pkt, filler)
            cfg.sendWithFiller != null -> cfg.sendWithFiller.invoke(pkt, filler)
            cfg.sendBatchOnPath != null -> cfg.sendBatchOnPath.invoke(pathId, listOf(pkt), booleanArrayOf(filler))
            cfg.sendBatchWithFiller != null -> cfg.sendBatchWithFiller.invoke(listOf(pkt), booleanArrayOf(filler))
            cfg.sendBatch != null -> cfg.sendBatch.invoke(listOf(pkt))
            else -> cfg.send(pkt)
        }
    }

    private fun emit(pathId: Int, pkt: ByteArray, filler: Boolean) {
        sentBytesTotal += pkt.size.toLong()
        sentPacketsTotal += 1L
        val usesBatch = cfg.sendBatchOnPath != null || cfg.sendBatchWithFiller != null || cfg.sendBatch != null
        if (usesBatch) {
            if (outq.isNotEmpty() && outPath != pathId) {
                flushOutq()
            }
            outPath = pathId
            outq.add(pkt)
            outFiller.add(filler)
            if (outq.size >= MAX_BATCH) {
                flushOutq()
            }
        } else {
            sendSingleDirect(pathId, pkt, filler)
        }
    }

    private fun flushOutq() {
        if (outq.isEmpty()) return
        val batchOnPath = cfg.sendBatchOnPath
        val batchWithFiller = cfg.sendBatchWithFiller
        val batchPlain = cfg.sendBatch
        when {
            batchOnPath != null -> {
                val fillers = BooleanArray(outFiller.size) { outFiller[it] }
                batchOnPath(outPath, ArrayList(outq), fillers)
            }
            batchWithFiller != null -> {
                val fillers = BooleanArray(outFiller.size) { outFiller[it] }
                batchWithFiller(ArrayList(outq), fillers)
            }
            batchPlain != null -> {
                batchPlain(ArrayList(outq))
            }
            else -> {
                for (i in outq.indices) sendSingleDirect(outPath, outq[i], outFiller[i])
            }
        }
        outq.clear()
        outFiller.clear()
    }

    private fun wakeWriters() {
        if (fedStreams.isEmpty()) return
        val observers = ArrayList<() -> Unit>(fedStreams.size)
        for (i in fedStreams.indices) {
            val s = fedStreams[i]
            val obs = s.withLock<(() -> Unit)?> { s.wakeWriterLocked() }
            if (obs != null) observers.add(obs)
        }
        fedStreams.clear()
        for (i in observers.indices) {
            observers[i]()
        }
    }

    private fun datagramHead(): Int {
        if (!dgWait.get()) return 0
        return sharedLock.withLock {
            val d = dgOut.firstOrNull() ?: return@withLock 0
            1 + StreamWireCodec.uvLen(d.stream.id) + StreamWireCodec.uvLen(d.payload.size.toLong()) + d.payload.size
        }
    }

    private fun fillDatagrams(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>) {
        if (!dgWait.get()) return
        sharedLock.withLock {
            if (dgOut.isEmpty()) {
                dgWait.set(false)
                return@withLock
            }
            val now = System.nanoTime()
            while (dgOut.isNotEmpty()) {
                val d = dgOut.first()
                if ((now - d.atNanos) > DATAGRAM_MAX_AGE_NANOS) {
                    crowdedNanos = now
                    dgOut.removeFirst()
                    dgDropped += 1L
                    continue
                }
                val startSize = b.size
                StreamWireCodec.appendDatagram(b, d.stream.id, d.payload)
                if (b.size > maxPacket) {
                    val itemLen = b.size - startSize
                    b.truncate(startSize)
                    if (headLen + itemLen > maxPacket) {
                        dgOut.removeFirst()
                        dgDropped += 1L
                        continue
                    }
                    break
                }
                if ((now - d.atNanos) > StreamStripeConstants.BRIEF_SPAN_NANOS) {
                    crowdedNanos = now
                }
                frames.add(SentFrame(type = StreamFrameType.DATAGRAM, id = d.stream.id))
                dgOut.removeFirst()
                dgSent += 1L
                newData = true
            }
            dgWait.set(dgOut.isNotEmpty())
        }
    }

    private fun fill(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>) {
        if (behind) {
            fillBehind(b, maxPacket, frames)
            return
        }
        val before = frames.size
        if (reads312()) {
            fillDatagrams(b, maxPacket, frames)
            if (frames.size > before) return
        }
        if (windowsDue) {
            val startSize = b.size
            StreamWireCodec.appendWindows(b, cfg.streamWindow, cfg.connWindow)
            if (b.size <= maxPacket) {
                frames.add(SentFrame(type = StreamFrameType.WINDOWS))
                windowsDue = false
            } else {
                b.truncate(startSize)
            }
        }
        while (ctrl.isNotEmpty()) {
            val f = ctrl.first()
            val startSize = b.size
            when (f.type) {
                StreamFrameType.MAX_DATA -> StreamWireCodec.appendMaxData(b, f.id, f.max)
                StreamFrameType.RESET -> StreamWireCodec.appendReset(b, f.id, f.code)
                StreamFrameType.ACK_FREQ -> StreamWireCodec.appendAckFreq(b, f.id, f.max, f.off)
                else -> {}
            }
            if (b.size > maxPacket) {
                b.truncate(startSize)
                break
            }
            frames.add(SentFrame(type = f.type, id = f.id, off = f.off, max = f.max, code = f.code))
            ctrl.removeFirst()
        }
        if (!reads312()) {
            fillDatagrams(b, maxPacket, frames)
        }
        val others = frames.size
        while (readyStreams.isNotEmpty()) {
            val n = readyStreams.size
            val s = readyStreams[n - 1]
            if (maxPacket - b.size - StreamWireCodec.streamHead(s.id, s.sendNext, maxPacket) <= 0) {
                break
            }
            val had = b.size
            val sooner = uLT(s.lately * 2L, busiest)
            val beside = sooner && waited(s)
            if (frames.size > others && beside != besideFlag) {
                break
            }
            fillStream(s, b, maxPacket, frames)
            if (b.size > had) {
                soonerFlag = soonerFlag || sooner
                besideFlag = beside
            }
            val more = s.withLock<Boolean> { hasSendableLocked(creditLeft()) }
            if (!more) {
                readyStreams.removeAt(n - 1)
                continue
            }
            if (b.size == had || lastFramePos > 0) {
                break
            }
            var idx = n - 1
            while (idx > 0 && uLT(readyStreams[idx - 1].lately, s.lately)) {
                readyStreams[idx] = readyStreams[idx - 1]
                readyStreams[idx - 1] = s
                idx -= 1
            }
        }
    }

    private fun fillBehind(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>) {
        while (readyStreams.isNotEmpty() && maxPacket - b.size - StreamWireConstants.STREAM_FRAME_OVERHEAD > 0) {
            val s = readyStreams[0]
            val had = b.size
            fillStream(s, b, maxPacket, frames)
            val more = s.withLock<Boolean> { hasSendableLocked(creditLeft()) }
            if (more || lastFramePos > 0) break
            readyStreams.removeAt(0)
            if (b.size == had) continue
        }
    }

    private fun fillStream(
        s: TsubasaStream,
        b: StreamByteBuf,
        maxPacket: Int,
        frames: MutableList<SentFrame>
    ) {
        s.withLock {
            if (this.resetSent || this.resetRecv || this.wantReset) return@withLock
            if (this.local && !this.openSent) {
                val startLen = b.size
                StreamWireCodec.appendOpen(b, this.id, this.addr)
                if (b.size + StreamWireConstants.STREAM_FRAME_OVERHEAD < maxPacket) {
                    frames.add(SentFrame(type = StreamFrameType.OPEN, id = this.id))
                    this.openSent = true
                } else {
                    b.truncate(startLen)
                    return@withLock
                }
            }
            while (true) {
                var room = maxPacket - b.size - StreamWireCodec.streamHead(this.id, this.sendNext, maxPacket)
                if (room <= 0) return@withLock

                val fo = this.finOffLocked()
                val end = uMin(fo, this.sendLimitLocked(creditLeft()))

                val off: Long
                val n: Long
                var fin = false
                if (uGE(this.sendNext, end)) {
                    if (this.finQueuedLocked() && !this.finSent && this.sendNext == fo) {
                        off = this.sendNext
                        n = 0L
                        fin = true
                    } else {
                        return@withLock
                    }
                } else {
                    off = this.sendNext
                    val avail = end - this.sendNext
                    if (uGT(avail, room.toLong())) {
                        if (shorts) {
                            lastFramePos = b.size
                            room += StreamWireConstants.LAST_MORE
                        }
                        n = uMin(avail, room.toLong())
                    } else {
                        n = avail
                    }
                    connSent += n
                    backlog = if (uGT(backlog, n)) backlog - n else 0L
                    this.lately += n
                    this.answer += n
                    newData = true
                }

                if (this.finQueuedLocked() && off + n == fo) {
                    fin = true
                }
                if (lastFramePos > 0) {
                    StreamWireCodec.appendLast(b, this.id, off, fin)
                } else {
                    StreamWireCodec.appendStreamHeader(b, this.id, off, n, fin)
                }
                this.takeBytesLocked(b, n, fedStreams)
                frames.add(SentFrame(type = StreamFrameType.STREAM, id = this.id, off = off, len = n, fin = fin))
                if (fin) {
                    this.finSent = true
                }
                if (n == 0L || lastFramePos > 0) return@withLock
            }
        }
    }

    private fun resetStream(s: TsubasaStream, code: Int) {
        val already = s.withLock<Boolean> {
            val prev = s.resetSent
            s.resetSent = true
            s.writeOffLocked()
            prev
        }
        if (!already) {
            ctrl.addLast(CtrlFrame(type = StreamFrameType.RESET, id = s.id, code = code and 0xFF))
        }
        s.fail(StreamException.Reset(code and 0xFF))
    }

    private fun reap(nowNanos: Long) {
        val snap = sharedLock.withLock {
            if (streams.isEmpty()) emptyList()
            else streams.entries.map { it.key to it.value }
        }
        if (snap.isNotEmpty()) {
            val toRemove = ArrayList<Triple<Long, Long, Long>>()
            for ((id, s) in snap) {
                val (done, consumed, high) = s.withLock<Triple<Boolean, Long, Long>> {
                    Triple(s.finishedLocked(), s.consumedTotalLocked(), s.recvHigh)
                }
                if (done) {
                    toRemove.add(Triple(id, consumed, high))
                }
            }
            if (toRemove.isNotEmpty()) {
                sharedLock.withLock {
                    for ((id, consumed, high) in toRemove) {
                        if (streams.remove(id) != null) {
                            connConsumedBase += consumed
                            forgotten[id] = GoneStream(nowNanos, high)
                        }
                    }
                }
            }
        }
        sharedLock.withLock {
            if (forgotten.size > 1024) {
                val cutoff = nowNanos - 60_000_000_000L
                val it = forgotten.entries.iterator()
                while (it.hasNext()) {
                    if ((it.next().value.atNanos - cutoff) < 0L) {
                        it.remove()
                    }
                }
            }
        }
    }

    internal fun lateData(id: Long, end: Long) {
        sharedLock.withLock {
            val g = forgotten[id]
            if (g != null && uGT(end, g.high)) {
                val delta = end - g.high
                connConsumedBase += delta
                connRecvd += delta
                g.high = end
            }
        }
    }

    private fun publish(nowNanos: Long) {
        val activeLane = mainLane ?: lane
        lossPermille.set((activeLane.loss.share * 1000.0).toInt())
        if (listed > 0 && lastPublishNanos != 0L && (nowNanos - lastPublishNanos) < PUBLISH_INTERVAL_NANOS) {
            return
        }
        lastPublishNanos = nowNanos
        val v = activeLane.pv
        val base = StreamStats(
            srttMs = v.srttSeconds * 1000.0,
            minRttMs = v.minRttSeconds * 1000.0,
            bandwidthBps = v.bandwidth,
            cwnd = v.window,
            inflight = v.inFlight,
            streams = 0,
            tailRepairs = repairsSent,
            tailRebuilt = rebuiltCount,
            lost = lostCount,
            ptos = ptoTotal,
            lossRate = if (v.lossKnown) v.lossBelow else -1.0,
            packetLoss = activeLane.loss.share,
            stripes = stripesClosed,
            stripePackets = stripePackets,
            whole = lastWhole,
            repairedStripes = repairedCount,
            repairsIn = repairsIn,
            repairsLate = repairsLate,
            repairsOver = repairsOver,
            kneeBps = v.knee,
            mode = v.mode,
            filled = v.filled
        )
        sharedLock.withLock {
            publishedStats = base.copy(streams = streams.size)
        }
    }
}

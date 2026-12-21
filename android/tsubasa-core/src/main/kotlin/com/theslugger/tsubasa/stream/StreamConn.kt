package com.theslugger.tsubasa.stream

import com.theslugger.tsubasa.fec.FECBlock
import com.theslugger.tsubasa.fec.FECRepair
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.abs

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
    val spurious: Long = 0L,
    val stripes: Long = 0L,
    val stripePackets: Long = 0L,
    val repairedStripes: Long = 0L,
    val repairsIn: Long = 0L,
    val repairsLate: Long = 0L,
    val repairsOver: Long = 0L,
    val kneeBps: Double = 0.0,
    val mode: String = "startup",
    val filled: Boolean = false
)

class StreamConfig(
    val send: (ByteArray) -> Boolean,
    val maxPacket: () -> Int,
    val sendBatch: ((List<ByteArray>) -> Boolean)? = null,
    val arrived: (() -> Pair<Long, Long>)? = null,
    /** Upstream `rc.3` default per-stream receive window (8 MiB, `conn.go:155`). */
    val streamWindow: Long = PROTOCOL_INITIAL_STREAM_WINDOW,
    /** Upstream `rc.3` default per-connection receive window (32 MiB, `conn.go:156`). */
    val connWindow: Long = PROTOCOL_INITIAL_CONN_WINDOW,
    /** Upstream `rc.3` default per-stream send buffer cap (8 MiB, `conn.go:99`). */
    val sendBuffer: Int = DEFAULT_SEND_BUFFER,
    val maxAckDelaySeconds: Double = 0.005,
    val maxStreams: Int = 1024,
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
        /** Protocol-assumed default windows unless overridden via `fWindows` (`conn.go:154-156`). */
        const val PROTOCOL_INITIAL_STREAM_WINDOW: Long = 8L shl 20
        const val PROTOCOL_INITIAL_CONN_WINDOW: Long = 32L shl 20
        const val DEFAULT_SEND_BUFFER: Int = 8 shl 20
    }

    val initialRTTSeconds: Double = if (initialRTTSeconds > 0.0) initialRTTSeconds else 0.300
    val initialMSS: Int = maxOf(1200, initialMSS)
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

    // Sending state (`stream.go:30-42`): bytes leave `sendQ` once into a stripe member packet!
    private val sendQ = StreamByteQueue()
    internal var sendNext: Long = 0L
    internal var unacked: Long = 0L
    internal var writeClosed: Boolean = false
    internal var finSent: Boolean = false
    internal var finAcked: Boolean = false
    internal var fed: Boolean = false
    internal var peerMax: Long = initialPeerMax
    internal var peerTold: Boolean = false
    internal var openSent: Boolean = false
    internal var openAcked: Boolean = false

    // Receiving state (`stream.go:46-60`)
    private val readQ = StreamByteQueue()
    internal var readClosed: Boolean = false
    internal var consumed: Long = 0L
    internal var recvNext: Long = 0L
    internal var recvHigh: Long = 0L
    internal var recvMax: Long = conn.cfg.streamWindow
    private var pace: Long = conn.cfg.streamWindow
    private var took: Long = 0L
    private var tookAtNanos: Long? = null
    private val segs = ArrayList<OutOfOrderSegment>()
    internal var finRecv: Boolean = false
    internal var recvFinOff: Long = 0L

    // Datagram receive queue (`datagram.go:32, 69`)
    private val dgIn = ArrayDeque<ByteArray>()

    // Terminal state
    internal var resetSent: Boolean = false
    internal var resetRecv: Boolean = false
    internal var resetAcked: Boolean = false
    internal var wantReset: Boolean = false
    internal var resetCode: Int = 0
    internal var streamErr: StreamException? = null

    // Optional non-blocking event observer (for LocalTCPBridge)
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
                    if (!resetRecv && !resetSent) { // a reset stream's was counted when it was reset
                        consumed += bytes.size.toLong()
                    }
                    if (uGE(recvLimitLocked(), recvMax + windowLocked() / StreamConn.WINDOW_STEP)) {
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

    // MARK: - Datagram API (`datagram.go`)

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

    /** Single-lock non-blocking read + state snapshot for `LocalTCPBridge` hot path. */
    fun readChunkAndState(maxBytes: Int = 32768): ReadSnapshot {
        var needSignal = false
        val snap = lock.withLock {
            val writeCap = if (streamErr != null || writeClosed) 0 else maxOf(0, sendBufferLimit - sendQ.count)
            val res = when {
                readQ.count > 0 -> {
                    val out = readQ.read(maxBytes)
                    if (!resetRecv && !resetSent) { // a reset stream's was counted when it was reset
                        consumed += out.size.toLong()
                    }
                    if (uGE(recvLimitLocked(), recvMax + windowLocked() / StreamConn.WINDOW_STEP)) {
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

    internal fun finOffLocked(): Long = sendNext + sendQ.count.toLong()

    internal fun hasSendableLocked(connCredit: Boolean): Boolean {
        if (resetSent || resetRecv) return false
        if (local && !openSent) return true
        val fo = finOffLocked()
        if (uLT(sendNext, fo) && uLT(sendNext, peerMax) && connCredit) return true
        return writeClosed && !finSent && sendNext == fo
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

    /** Takes all that has arrived of a reset stream as read for the connection window, and drops OOO segments (`stream.go:275`). */
    internal fun writeOffLocked() {
        consumed = uMax(consumed, recvHigh)
        segs.clear()
    }

    internal fun recvLimitLocked(): Long =
        consumed + windowLocked() + (recvHigh - recvNext)

    internal fun windowLocked(): Long {
        if (tookAtNanos == null) {
            return conn.cfg.streamWindow
        }
        var w = 4L * pace
        w += w / (StreamConn.WINDOW_STEP - 1L)
        val minFlight = (StreamBBR.INIT_CWND_PACKETS * maxOf(StreamConn.MIN_PACKET_BYTES, conn.cfg.maxPacket())).toLong()
        return minOf(maxOf(w, minFlight), conn.cfg.streamWindow)
    }

    internal fun readerPaceLocked(nowNanos: Long, rttNanos: Long) {
        if (rttNanos <= 0L) return
        val prevAt = tookAtNanos
        if (prevAt == null) {
            pace = conn.cfg.streamWindow
            took = consumed
            tookAtNanos = nowNanos
            return
        }
        val elapsed = nowNanos - prevAt
        if (elapsed < rttNanos) return
        val trips = elapsed / rttNanos
        val decayed = if (trips >= 63L) 0L else (pace ushr trips.toInt())
        pace = maxOf((consumed - took) / trips, decayed)
        took = consumed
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

    /** Ingests received STREAM frame bytes (`conn.go:886`). */
    internal fun ingestData(off: Long, data: ByteArray, fin: Boolean): IngestResult {
        val end = off + data.size.toLong()
        return lock.withLock {
            if (resetRecv || resetSent) {
                // The peer counted what it sent of a stream that is reset against the
                // connection's window: taken as read, it is given back (`conn.go:890-899`).
                var deltaHigh = 0L
                if (uGT(end, recvHigh)) {
                    deltaHigh = end - recvHigh
                    recvHigh = end
                }
                writeOffLocked()
                return@withLock IngestResult(deltaHigh, null, null)
            }
            val grace = maxOf(StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW, conn.cfg.streamWindow) - conn.cfg.streamWindow
            if (uGT(end, recvMax + grace)) {
                return@withLock IngestResult(0L, 2, null) // Peer violated flow control
            }
            if (readClosed && uGT(end, recvNext) && data.isNotEmpty()) {
                return@withLock IngestResult(0L, StreamConn.RESET_STOPPED, null)
            }
            if (fin) {
                finRecv = true
                recvFinOff = end
            }
            var deltaHigh = 0L
            if (uGT(end, recvHigh)) {
                deltaHigh = end - recvHigh
                recvHigh = end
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

// MARK: - StreamConn (`rc.3` Stripes + TALLY/SEEN + BBR + 1ms PacingQuantum + 0 Hz Idle)

class StreamConn(val cfg: StreamConfig) {
    companion object {
        internal const val ACK_EVERY = 8
        internal const val MAX_PTO_PROBES = 2
        internal const val RESET_STOPPED = 4
        private const val MAX_SHORT_BURST = 256 shl 10
        private const val MAX_BATCH = 64
        internal const val PACING_QUANTUM_NANOS = 1_000_000L // 1ms
        internal const val MIN_PACKET_BYTES = 256
        private const val NO_PACKET_POLL_NANOS = 20_000_000L
        internal const val WINDOW_STEP = 8L

        internal const val MAX_DATAGRAMS_OUT = 64
        internal const val MAX_DATAGRAMS_IN = 64
        private const val DATAGRAM_MAX_AGE_NANOS = 50_000_000L // 50ms
        private const val PUBLISH_INTERVAL_NANOS = 50_000_000L // 50ms

        private val threadCounter = AtomicInteger(0)

        private fun secondsToNanos(sec: Double): Long = (maxOf(0.0, sec) * 1e9).toLong()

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
                if (t != StreamFrameType.PING) {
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
        val delivered: Long = 0L,
        val deliveredAtNanos: Long = atNanos,
        val firstSentAtNanos: Long = atNanos,
        val appLimited: Boolean = false,
        val phase: Int = StreamBBR.PHASE_UNCOUNTED,
        val cycle: Int = 0,
        val mark: Long = 0L
    ) {
        var stripe: SendStripe? = null
        var repair: Boolean = false
        var bytes: ByteArray? = null
        var must: Boolean = false
        var ackedIn: Boolean = false
    }

    /** A stream forgotten lately: a peer's is not opened again by a late packet, and what still arrives for any is taken as read (`conn.go:289`). */
    internal data class GoneStream(val atNanos: Long, var high: Long)

    private class OutDatagram(
        val stream: TsubasaStream,
        val payload: ByteArray,
        val atNanos: Long
    )

    private class TunnelCount(var got: Long = 0L, var of: Long = 0L)

    private val sharedLock = ReentrantLock()
    private val streams = LinkedHashMap<Long, TsubasaStream>()
    private var nextID: Long = if (cfg.client) 1L else 2L
    private var peerWindow: Long = StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW
    private var closed: Boolean = false
    private val dgOut = ArrayDeque<OutDatagram>()
    private var dgSent: Long = 0L
    private var dgDropped: Long = 0L
    private var publishedStats = StreamStats()
    private var wakePending: Boolean = false
    private var pingPending: Boolean = false
    private val lossPermille = AtomicInteger(0)

    private val connExec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "yamabiko-stream-conn-${threadCounter.incrementAndGet()}").apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY - 1
        }
    }

    // Everything below is owned strictly by `connExec`.
    private var deadlineFuture: ScheduledFuture<*>? = null
    private var timerGen: Long = 0L

    internal var pn: Long = 0L
    internal val unacked = ArrayList<SentPacket>()
    internal var unackedHead: Int = 0
    internal var listed: Int = 0
    internal var settledBytes: Long = 0L
    internal var inflight: Int = 0

    internal var srtt: Double = 0.0
    private var rttvar: Double = 0.0
    private var latestRTT: Double = 0.0
    internal var minRTT: Double = 0.0
    private var ptoCount: Int = 0
    private var lastElicitingNanos: Long? = null
    internal var probesDue: Int = 0
    private var delivered: Long = 0L
    private val initNow = System.nanoTime()
    private var deliveredAtNanos: Long = initNow
    private var firstSentAtNanos: Long = initNow
    private var appLimitedUntil: Long = 0L
    internal val cc = StreamBBR(cfg.initialMSS, initNow)
    private var nextSendNanos: Long = initNow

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
    private var connConsumed: Long = 0L
    internal var connConsumedBase: Long = 0L
    private val ctrl = ArrayDeque<CtrlFrame>()
    internal val forgotten = HashMap<Long, GoneStream>()

    private var lastRecvNanos: Long = initNow
    private var lastSendAtNanos: Long = initNow
    private var pingDue: Boolean = false
    private val outq = ArrayList<ByteArray>(MAX_BATCH)
    private val fedStreams = ArrayList<TsubasaStream>(8)
    private val rxFrames = ArrayList<StreamWireFrame>(8)
    private val rxHeader = LongArray(2)
    private val rebuiltFrames = ArrayList<StreamWireFrame>(8)
    private val rebuiltHeader = LongArray(2)
    private var headLen: Int = 0

    // Loss & SEEN accounting (`stripe.go:248-295`, `conn.go:232-238`)
    internal val loss = LossShare()
    private var seenSaid: Int = 0
    private var seenOnce: Boolean = false
    internal var told = LossShare()
    private val tunnel = arrayOf(TunnelCount(), TunnelCount())
    private var standIn = LossShare()
    private var spurious: Long = 0L
    private var dgRecv: Long = 0L
    private var dgOverrun: Long = 0L
    private var newData: Boolean = false
    private var backlog: Long = 0L
    private var burstLeft: Int = 0
    private var burstRate: Double = 0.0
    private var lostCount: Long = 0L
    private var lostBytes: Long = 0L
    private var ptoTotal: Long = 0L
    private var sentBytesTotal: Long = 0L
    private var sentPacketsTotal: Long = 0L

    // Stripes — Sender (`conn.go:255-268`)
    internal val stripes = ArrayList<SendStripe?>()
    internal var liveStripes: Int = 0
    internal var openStripe: SendStripe? = null
    private val touchedStripes = ArrayList<SendStripe>()
    internal val supply = ArrayList<SendStripe>()
    internal var quietDueNanos: Long? = null
    private var quietHeld: Boolean = false
    private var quietDone: Boolean = false
    internal var lastMember: Long = 0L
    internal var peerMark: Long = 0L
    internal var markDueNanos: Long? = null
    private var repairsSent: Long = 0L
    private var repairedCount: Long = 0L
    private var stripesClosed: Long = 0L
    private var stripePackets: Long = 0L

    // Stripes — Receiver (`conn.go:273-280`)
    internal val store = RecvStore()
    internal val sets = ArrayList<RecvSet>()
    internal val arr = StreamArrivals()
    internal val far = FarState()
    private var tellWhole: Int = 0
    private var rebuiltCount: Long = 0L
    private var repairsIn: Long = 0L
    private var repairsLate: Long = 0L
    private var repairsOver: Long = 0L
    private var lastPublishNanos: Long = 0L

    val isClosed: Boolean get() = sharedLock.withLock { closed }
    val openStreamCount: Int get() = sharedLock.withLock { streams.size }
    val stats: StreamStats
        get() = sharedLock.withLock {
            publishedStats.copy(streams = streams.size)
        }

    fun packetLoss(): Double = lossPermille.get().toDouble() / 1000.0

    fun maxDatagram(): Int = maxOf(0, cfg.maxPacket() - StreamWireConstants.DATAGRAM_OVERHEAD)

    internal val peerStreamWindow: Long get() = sharedLock.withLock { peerWindow }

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
        }
        signal()
    }

    fun receiveBatch(packets: List<ByteArray>) {
        if (packets.isEmpty() || isClosed) return
        try {
            connExec.execute { safeStep(packets) }
        } catch (_: RejectedExecutionException) {}
    }

    fun receive(packet: ByteArray) {
        if (isClosed) return
        try {
            connExec.execute { safeStep(listOf(packet)) }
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

    fun close() {
        val toFail = sharedLock.withLock {
            if (closed) return@withLock null
            closed = true
            dgOut.clear()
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
            }
        } catch (_: RejectedExecutionException) {}
        connExec.shutdownNow()
    }

    internal fun <T> runOnLoopForTest(block: () -> T): T =
        connExec.submit(java.util.concurrent.Callable { block() }).get()

    // MARK: - Event Loop Turn (Runs exclusively on `connExec`)

    private fun safeStep(inbound: List<ByteArray>) {
        try {
            step(inbound)
        } catch (_: Exception) {}
    }

    private fun step(inbound: List<ByteArray>) {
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
        }
        if (inbound.isNotEmpty()) {
            val rxNow = System.nanoTime()
            for (i in inbound.indices) {
                onPacket(inbound[i], rxNow)
                if (isClosed) return
            }
        }
        val turnNow = System.nanoTime()
        onTimers(turnNow)
        if (isClosed) return
        sendAll(turnNow)
        if (isClosed) return
        reap(turnNow)
        publish(turnNow)
        rescheduleTimer(System.nanoTime())
    }

    // MARK: - Receiving (`conn.go:647-930`)

    internal fun onPacket(packet: ByteArray, nowNanos: Long) {
        if (!StreamWireCodec.parsePacketInto(packet, rxFrames, rxHeader)) {
            rxFrames.clear()
            return
        }
        try {
            val rxPN = rxHeader[0]
            val below = rxHeader[1]
            if (uGT(below, rxPN)) return
            lastRecvNanos = nowNanos

            val allFrames = rxFrames
            var nr = 0
            while (nr < allFrames.size && allFrames[nr].type.isReport) {
                nr += 1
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
            for (i in nr until allFrames.size) {
                val f = allFrames[i]
                if (memberFirst == 0L && f.type == StreamFrameType.MEMBER && uLT(f.off, rxPN) && uLT(f.id, StreamStripeConstants.STRIPE_MAX.toLong())) {
                    memberFirst = rxPN - f.off
                    memberIndex = f.id.toInt()
                }
                when (f.type) {
                    StreamFrameType.TALLY, StreamFrameType.MEMBER, StreamFrameType.SEEN -> {}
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
            if (!dup) {
                if ((isMember && (store.held > recvCap() || !setFits(memberFirst))) ||
                    (repairFrame != null && !setFits(repairFrame.off))
                ) {
                    fireNotifications(notifyList)
                    return
                }
                val keep = if (isMember) StreamWireCodec.ownPart(packet) ?: return else null
                if (!store.put(rxPN, keep, memberFirst, memberIndex)) {
                    fireNotifications(notifyList)
                    return
                }
                if (isMember) {
                    setOf(memberFirst).got += 1
                }
            }

            val prevTop = arr.top
            val prevSettled = arr.settled
            arr.add(rxPN, packet.size, nowNanos, !dup)
            seenSaid += 1
            if (uGT(rxPN, prevTop)) {
                if (arr.settle(nowNanos)) {
                    ackNow = true
                }
            } else if (eliciting && uLT(rxPN, prevSettled)) {
                ackNow = true
            }
            if (eliciting) {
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
                        onTally(t, nowNanos, notifyList)
                        if (isClosed) return
                    }
                }

                StreamFrameType.GONE -> {
                    cfg.log?.invoke("stream: far end reported GONE -> closing")
                    close()
                    return
                }

                StreamFrameType.SEEN -> {
                    if (f.max > 0L) {
                        told = LossShare(
                            share = f.off.toDouble() / f.max.toDouble(),
                            seen = minOf(f.max, StreamStripeConstants.LOSS_SPAN.toLong()).toInt()
                        )
                    }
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
                            val announce = st.withLock {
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
                            if (uGT(f.max, this.peerMax) || !this.peerTold) {
                                this.peerMax = f.max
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
                    }
                }

                StreamFrameType.PING, StreamFrameType.MEMBER -> {}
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
            if (peerCount >= cfg.maxStreams) return@withLock null
            val st = TsubasaStream(this, id, "", local = false, initialPeerMax = peerWindow)
            streams[id] = st
            st
        }
    }

    private fun allStreamsSnapshot(): List<TsubasaStream> = sharedLock.withLock { ArrayList(streams.values) }

    // MARK: - TALLY Processing (`tally.go:320-513`)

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
        cfg.log?.invoke("stream: far end reported packets never sent by this connection -> sending GONE & closing")
        val rep = StreamByteBuf(4)
        StreamWireCodec.appendGone(rep)
        val pkt = StreamByteBuf(8)
        StreamWireCodec.appendReportPart(pkt, rep.toByteArray())
        val raw = pkt.toByteArray()
        if (cfg.sendBatch != null) {
            cfg.sendBatch.invoke(listOf(raw))
        } else {
            cfg.send(raw)
        }
        close()
    }

    private fun onTally(t: StreamTally, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        if (uGT(t.largest, pn)) {
            gone()
            return
        }
        val wasLargest = far.largest
        val wasSettled = far.settled
        val wasNext = far.next
        val wasBytes = far.bytes
        val wasAhead = far.ahead
        val wasMissing = far.missing
        if (uLT(t.bytes, wasBytes) || uLT(t.settled, wasSettled) || uLT(t.next, wasNext) || uLT(t.largest, wasLargest)) {
            return
        }
        far.largest = t.largest
        far.settled = t.settled
        far.next = t.next
        far.bytes = t.bytes
        far.ahead = t.ahead
        far.missing = t.missing

        if (uGT(t.bytes, wasBytes)) {
            delivered = t.bytes
            deliveredAtNanos = nowNanos
            ptoCount = 0
        }

        val rs = StreamBBR.RateSample()
        val p = sentPacketAt(t.largest)
        if (p != null && uGT(t.largest, wasLargest)) {
            markHeard(p.mark)
            val rawSample = (nowNanos - p.atNanos) * 1e-9
            val sample = if (rawSample > 0.0) rawSample else 0.000_001
            updateRTT(sample, t.delay.toDouble() / 1_000_000.0)
            rs.rtt = latestRTT
            firstSentAtNanos = p.atNanos
            val sendInt = (p.atNanos - p.firstSentAtNanos) * 1e-9
            val ackInt = (nowNanos - p.deliveredAtNanos) * 1e-9
            val interval = maxOf(sendInt, ackInt)
            val floor = if (minRTT > 0.0) minRTT else 0.001
            if (interval >= floor / 2.0 && interval > 0.0 && uGT(delivered, p.delivered)) {
                rs.rate = (delivered - p.delivered).toDouble() / interval
            }
            rs.priorDelivered = p.delivered
            rs.appLimited = p.appLimited
        }

        if (appLimitedUntil > 0L && uGT(delivered, appLimitedUntil)) {
            appLimitedUntil = 0L
        }

        settleUnacked(t, wasBytes, wasAhead, wasMissing)
        inflight = maxOf(listed - t.ahead.toInt(), 0)
        stripesHeld(t, nowNanos, notifyList)
        if (uGT(t.bytes, wasBytes) || uGT(t.settled, wasSettled)) {
            cc.onAck(nowNanos, delivered, rs, inflight)
        }
    }

    private fun settleUnacked(t: StreamTally, wasBytes: Long, wasAhead: Long, wasMissing: Long) {
        var n = 0
        var sent = 0
        while (unackedHead + n < unacked.size && uLT(unacked[unackedHead + n].pn, t.settled)) {
            sent += unacked[unackedHead + n].size
            n += 1
        }
        var missingDelta = t.missing - wasMissing
        if (missingDelta < 0L) {
            spurious += (-missingDelta)
            missingDelta = 0L
        }
        lostCount = t.missing
        if (n == 0) return

        val arrived = (t.bytes - t.ahead).toDouble() - (wasBytes - wasAhead).toDouble()
        val share = if (sent > 0) (arrived / sent.toDouble()).coerceIn(0.0, 1.0) else 1.0
        for (i in 0 until n) {
            val pkt = unacked[unackedHead + i]
            val got = pkt.size.toDouble() * share
            val lost = pkt.size.toDouble() - got
            cc.fateOf(pkt.phase, got, lost)
            cc.cycleFateOf(pkt.cycle, pkt.phase, got, lost)
        }
        loss.fates(n, minOf(missingDelta, n.toLong()).toInt())
        unackedHead += n
        listed -= sent
        settledBytes += sent.toLong()
        val arrivedSettled = t.bytes - t.ahead
        lostBytes = settledBytes - uMin(settledBytes, arrivedSettled)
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
        val maxBound = uMax(t.settled, t.next)

        for (i in stripes.indices) {
            val s = stripes[i] ?: continue
            if (uGE(s.first, maxBound) && uGT(s.first, last)) {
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
                        stripeCount(s, hs.packets, hs.repairs, t.settled, notifyList)
                    }
                }
                uLT(s.first, t.settled) && (!t.more || uLT(s.first, last)) -> {
                    val below = firstIndexAtOrAbove(s.members, t.next)
                    stripeCount(s, below, 0, t.settled, notifyList)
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
        settled: Long,
        notifyList: MutableList<() -> Unit>
    ) {
        s.got = minOf(packets, s.k)
        s.repGot = repairs
        if (s.got == s.k) {
            for (i in s.members.indices) {
                memberIn(s.members[i], notifyList)
            }
        }
        s.fly = s.members.size - firstIndexAtOrAbove(s.members, settled)
        s.repFly = s.reps.size - firstIndexAtOrAbove(s.reps, settled)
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

    private fun onFramesAcked(p: SentPacket, notifyList: MutableList<() -> Unit>) {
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

    private fun updateRTT(sample: Double, rawDelay: Double) {
        if (sample <= 0.0) return
        latestRTT = sample
        if (minRTT == 0.0 || sample < minRTT) {
            minRTT = sample
        }
        val delay = minOf(rawDelay, cfg.maxAckDelaySeconds)
        val adj = if (sample - delay >= minRTT) sample - delay else sample
        if (srtt == 0.0) {
            srtt = adj
            rttvar = adj / 2.0
            return
        }
        val diff = abs(srtt - adj)
        rttvar = (3.0 * rttvar + diff) / 4.0
        srtt = (7.0 * srtt + adj) / 8.0
    }

    // MARK: - Stripes Sender & Receiver Logic (`stripe.go`)

    private fun sizing(): LossShare {
        if (told.seen > loss.seen) {
            return told
        }
        val arrivedFn = cfg.arrived
        if (loss.seen == 0 && arrivedFn != null) {
            val (got, n) = arrivedFn()
            if (uGE(n, StreamStripeConstants.LOSS_RECENT.toLong()) && uLT(got, n)) {
                standIn = LossShare(
                    share = (n - got).toDouble() / n.toDouble(),
                    seen = StreamStripeConstants.LOSS_HINT
                )
                return standIn
            }
        }
        return loss
    }

    private fun appendSeenReport(into: StreamByteBuf) {
        val arrivedFn = cfg.arrived ?: return
        val (got, n) = arrivedFn()
        if (uLT(n, tunnel[1].of) || uLT(got, tunnel[1].got)) {
            tunnel[0].got = 0L; tunnel[0].of = 0L
            tunnel[1].got = 0L; tunnel[1].of = 0L
        } else if (uGE(n - tunnel[1].of, StreamStripeConstants.LOSS_SPAN.toLong())) {
            tunnel[0].got = tunnel[1].got
            tunnel[0].of = tunnel[1].of
            tunnel[1].got = got
            tunnel[1].of = n
        }
        val dn = n - tunnel[0].of
        val dg = got - tunnel[0].got
        if (dn == 0L || uGT(dg, dn)) return
        val m = uMin(dn, StreamStripeConstants.LOSS_SPAN.toLong())
        val lostScaled = ((dn - dg).toDouble() / dn.toDouble() * m.toDouble() + 0.5).toLong()
        StreamWireCodec.appendSeen(into, lostScaled, m)
    }

    private fun appendTallyReport(into: StreamByteBuf, nowNanos: Long) {
        arr.settle(nowNanos)
        val next = recvNext()
        val topAt = arr.topAtNanos ?: nowNanos
        val delayUs = maxOf(0L, (nowNanos - topAt) / 1000L)
        setsBelow(next)
        val n = minOf(sets.size, StreamArrivals.MAX_STRIPES_NAMED)
        val named = if (n == 0) emptyList() else ArrayList<HeldStripe>(n).apply {
            for (i in 0 until n) {
                val set = sets[i]
                add(HeldStripe(set.first, set.whole, set.got, set.repairs.size))
            }
        }
        val t = StreamTally(
            largest = arr.top,
            delay = delayUs,
            settled = arr.settled,
            next = uMin(next, arr.top + 1L),
            missing = arr.missing,
            bytes = arr.bytes,
            ahead = arr.ahead,
            stripes = named,
            more = n < sets.size
        )
        StreamWireCodec.appendTally(into, t)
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

    private fun markTimer(nowNanos: Long) {
        val due = markDueNanos ?: return
        if ((nowNanos - due) < 0L) return
        markDueNanos = null // Strictly one-shot: disarms completely after firing!
        if (liveStripes == 0 && uLE(peerMark, lastMember)) {
            pingDue = true
        }
    }

    private fun stripeSize(): Int =
        (cc.bdp() / cc.mss).coerceIn(StreamStripeConstants.STRIPE_MIN, StreamStripeConstants.STRIPE_MAX)

    private fun aheadConf(): Double =
        if (appLimitedUntil > 0L) StreamStripeConstants.SURE else StreamStripeConstants.BULK

    private fun stripeFor(curPN: Long, nowNanos: Long): Pair<SendStripe?, Int> {
        var s = openStripe
        if (s != null && (uGE(curPN - s.first, StreamStripeConstants.MAX_STRIPE_SPAN.toLong()) || s.members.size >= StreamStripeConstants.STRIPE_MAX)) {
            stripeClose(s, nowNanos, aheadConf())
            s = null
        }
        return if (s == null) (null to 0) else (s to s.members.size)
    }

    private fun stripeFull(nowNanos: Long) {
        val s = openStripe ?: return
        if (s.members.size >= stripeSize() || uGE(pn + 1L - s.first, StreamStripeConstants.MAX_STRIPE_SPAN.toLong())) {
            stripeClose(s, nowNanos, aheadConf())
        }
    }

    private fun stripeAdd(existing: SendStripe?, p: SentPacket, ownBytes: ByteArray, must: Boolean) {
        val s = existing ?: SendStripe(p.pn).also {
            stripes.add(it)
            openStripe = it
            liveStripes += 1
        }
        lastMember = p.pn
        p.stripe = s
        p.bytes = ownBytes
        p.must = must
        s.members.add(p)
        s.k = s.members.size
        s.span = p.pn - s.first
        s.size += ownBytes.size
        s.fly += 1
        if (must) s.must += 1
        if (burstLeft > 0) {
            s.burstRate = burstRate
        }
        quietDueNanos = null
        quietDone = false
    }

    private fun stripeClose(s: SendStripe, @Suppress("UNUSED_PARAMETER") nowNanos: Long, conf: Double) {
        if (s.closed) return
        s.closed = true
        stripesClosed += 1L
        stripePackets += s.members.size.toLong()
        if (openStripe === s) {
            openStripe = null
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
            if (uGT(supply[mid].first, s.first)) {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        supply.add(lo, s)
    }

    private fun stripeWants(s: SendStripe): Boolean {
        if (s.done) return false
        if (s.poke > 0) return true
        if (s.aim > 0.0 && s.repFly < 4 * s.members.size + 8) {
            val srcs = if (s.ahead) s.fly else 0
            var p = sizing().sized(s.tail || s.size <= StreamStripeConstants.SMALL)
            if (s.aim < StreamStripeConstants.SURE && cc.fateRuns > 0) {
                p = minOf(p, cc.lossDown)
            }
            if (StripeMath.covered(p, s.need(), srcs, s.repFly) < s.aim) {
                return true
            }
        }
        s.aim = 0.0
        s.ahead = false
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
            if (liveStripes == 0 && uLE(peerMark, lastMember)) {
                markDueNanos = nowNanos + StreamStripeConstants.MARK_DELAY_NANOS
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
        if (s.aim < conf && StripeMath.covered(sizing().sized(false), need, 0, s.repFly) < 1.0 - conf) {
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

    private fun stripeOwing(): SendStripe? {
        while (supply.isNotEmpty()) {
            val s = supply[0]
            if (stripeWants(s)) {
                return s
            }
            s.queued = false
            supply.removeAt(0)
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
            if (s.poke == 0) {
                s.poke = 4
                val p = sizing().sized(true)
                val target = s.sure()
                while (s.poke < 16 && StripeMath.covered(p, 2, 0, s.poke) < target) {
                    s.poke += 1
                }
            }
            stripeQueue(s)
            return s
        }
        return null
    }

    private fun stripeRepair(s: SendStripe): FECRepair {
        var blk = s.block
        if (blk == null) {
            val src = ArrayList<ByteArray>(2 * s.members.size)
            for (i in s.members.indices) {
                val b = s.members[i].bytes ?: EMPTY_BYTES
                val h = (b.size + 1) / 2
                src.add(b.copyOfRange(0, h))
                src.add(b.copyOfRange(h, b.size))
            }
            blk = FECBlock(src)
            s.block = blk
            for (i in s.members.indices) {
                s.members[i].bytes = null
            }
            repairedCount += 1L
        }
        val rep = blk.repair(s.nextR)
        s.nextR += 1
        return rep
    }

    private fun quiet(nowNanos: Long, held: Boolean) {
        if (quietDone || stripes.isEmpty()) return
        if (quietDueNanos == null) {
            quietDueNanos = nowNanos + StreamStripeConstants.STRIPE_QUIET_NANOS
            quietHeld = held
        } else if (!held) {
            quietHeld = false
        }
    }

    private fun quietTimer(nowNanos: Long) {
        val due = quietDueNanos ?: return
        if ((nowNanos - due) < 0L) return
        quietDueNanos = null
        quietDone = true
        val open = openStripe
        if (open != null) {
            stripeClose(open, nowNanos, 0.0)
        }
        if (quietHeld) {
            if (open != null) {
                stripeAhead(open, aheadConf())
                open.tail = true
            }
            return
        }
        for (i in stripes.indices) {
            val s = stripes[i] ?: continue
            if (!s.done && s.closed) {
                stripeAhead(s, s.sure())
                s.tail = true
                touchStripe(s)
            }
        }
    }

    // Receiver stripe helpers (`stripe.go:916-1119`)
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
        var drop = 0
        while (sets.size - drop > 1 && uLE(sets[drop + 1].first, next)) {
            drop += 1
        }
        if (drop > 0) {
            sets.subList(0, drop).clear()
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

    private fun setFits(first: Long): Boolean {
        val (_, ok) = findSet(first)
        return ok || sets.size < StreamStripeConstants.MAX_RECV_SETS
    }

    private fun setOf(first: Long): RecvSet {
        val (idx, ok) = findSet(first)
        if (!ok) {
            val ns = RecvSet(first)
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
            uLT(first, store.base) || first == 0L
        ) {
            return
        }
        val (pos, found) = findSet(first)
        if ((!found && uLT(first, recvNext())) || (found && sets[pos].whole)) {
            repairsLate += 1L
            reportWhole()
            return
        }
        val set = setOf(first)
        if (set.k == 0) {
            set.span = span
            set.k = k
            set.e = f.data.size
        }
        if (set.span != span || set.k != k || f.data.size != set.e || set.repairs.size >= 2 * k + 8) {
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
        val (have, missing) = gather(set)
        if (missing < 0 || have == null) return
        if (missing == 0) {
            repairsOver += set.repairs.size.toLong()
            setWhole(set)
            return
        }
        if (set.repairs.size < 2 * missing) return

        val halves = arrayOfNulls<ByteArray>(2 * set.k)
        for (i in have.indices) {
            val b = have[i] ?: continue
            val h = (b.size + 1) / 2
            halves[2 * i] = b.copyOfRange(0, h)
            halves[2 * i + 1] = b.copyOfRange(h, b.size)
        }
        val got = FECBlock.rebuild(halves, set.repairs, set.e) ?: return
        val rebuiltList = ArrayList<ByteArray>(missing)
        for (i in have.indices) {
            if (have[i] == null) {
                val h0 = got[2 * i] ?: return
                val h1 = got[2 * i + 1] ?: return
                val full = ByteArray(h0.size + h1.size)
                if (h0.isNotEmpty()) System.arraycopy(h0, 0, full, 0, h0.size)
                if (h1.isNotEmpty()) System.arraycopy(h1, 0, full, h0.size, h1.size)
                rebuiltList.add(full)
            }
        }
        repairsOver += (set.repairs.size - 2 * missing).toLong()
        setWhole(set)
        for (i in rebuiltList.indices) {
            onRebuilt(rebuiltList[i], nowNanos, notifyList)
            if (isClosed) return
        }
    }

    private fun setWhole(set: RecvSet) {
        var cur = set.first
        val end = set.first + set.span
        while (true) {
            val sl = store.slot(cur)
            if (sl != null && sl.first == set.first) {
                val b = sl.bytes
                if (b != null) {
                    store.held -= b.size
                    sl.bytes = null
                }
            }
            if (cur == end) break
            cur += 1L
        }
        set.whole = true
        set.repairs.clear()
        reportWhole()
    }

    private fun reportWhole() {
        tellWhole = StreamStripeConstants.REPORT_REPEAT
        ackNow = true
    }

    private fun reportsSent(nowNanos: Long) {
        if (tellWhole == 0) return
        tellWhole -= 1
        if (tellWhole > 0 && ackDueNanos == null) {
            ackDueNanos = nowNanos + reportGapNanos()
        }
    }

    private fun reportGapNanos(): Long {
        val rtt = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
        return secondsToNanos((rtt / 16.0).coerceIn(0.002, 0.020))
    }

    // MARK: - Timers & Strictly 0 Hz Sleep Scheduling (`conn.go:1023-1119`)

    private fun ptoNanos(): Long {
        val s = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
        var v = if (srtt > 0.0) rttvar else cfg.initialRTTSeconds / 2.0
        if (4.0 * v < 0.001) v = 0.00025
        val scale = (1 shl minOf(ptoCount, 10)).toDouble()
        return secondsToNanos((s + 4.0 * v + cfg.maxAckDelaySeconds) * scale)
    }

    internal fun keepsAlive(): Boolean =
        cfg.keepaliveSeconds > 0.0 && inflight == 0 && openStreamCount > 0

    private fun onTimers(nowNanos: Long) {
        if (cfg.idleTimeoutSeconds > 0.0 && (nowNanos - lastRecvNanos) * 1e-9 > cfg.idleTimeoutSeconds) {
            cfg.log?.invoke("stream: idle for ${cfg.idleTimeoutSeconds.toInt()}s -> closing")
            close()
            return
        }
        if (keepsAlive() && !pingDue && (nowNanos - lastSendAtNanos) * 1e-9 >= cfg.keepaliveSeconds) {
            pingDue = true
        }
        if (inflight > 0) {
            val le = lastElicitingNanos
            if (le != null && (nowNanos - le) >= ptoNanos()) {
                ptoCount = minOf(ptoCount + 1, 10)
                ptoTotal += 1L
                probesDue = MAX_PTO_PROBES
                lastElicitingNanos = nowNanos
            }
        }
        val ad = ackDueNanos
        if (ad != null && (nowNanos - ad) >= 0L) {
            ackNow = true
        }
        val sd = arr.settleDueNanos()
        if (sd != null && (nowNanos - sd) >= 0L && arr.settle(nowNanos)) {
            ackNow = true
        }
        quietTimer(nowNanos)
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
        if (keepsAlive()) {
            consider(lastSendAtNanos + secondsToNanos(cfg.keepaliveSeconds))
        }
        consider(quietDueNanos)
        consider(markDueNanos)
        if (inflight > 0) {
            val le = lastElicitingNanos
            if (le != null) {
                consider(le + ptoNanos())
            }
        }
        val mp = cfg.maxPacket()
        if (wantSend() && windowOpen(mp)) {
            consider(paceWakeNanos())
        }

        val target = nextNanos ?: return null // Truly 0 Hz when no deadline armed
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

    // MARK: - Sending, 1ms PacingQuantum Batching & Window Refills (`conn.go:1120-1662`)

    private fun windowOpen(size: Int): Boolean {
        var w = cc.cwnd()
        if (supply.isNotEmpty() && supply[0].tail && cc.mode != StreamBBR.Mode.PROBE_RTT) {
            w *= 2
        }
        return inflight + size <= w
    }

    private fun paceMaySend(nowNanos: Long): Boolean =
        (nextSendNanos - nowNanos) <= 2L * PACING_QUANTUM_NANOS

    private fun paceWakeNanos(): Long =
        nextSendNanos - PACING_QUANTUM_NANOS

    private fun hasUnsent(): Boolean {
        if (supply.isNotEmpty()) return true
        val (hasDg, snap) = sharedLock.withLock {
            dgOut.isNotEmpty() to ArrayList(streams.values)
        }
        if (hasDg) return true
        for (s in snap) {
            val u = s.withLock<Boolean> { !s.resetSent && !s.resetRecv && uLT(s.sendNext, s.finOffLocked()) }
            if (u) return true
        }
        return false
    }

    private fun wantSend(): Boolean {
        if (ctrl.isNotEmpty() || probesDue > 0 || pingDue || supply.isNotEmpty()) return true
        val connCredit = uGT(connPeerMax, connSent)
        val (hasDg, snap) = sharedLock.withLock {
            dgOut.isNotEmpty() to ArrayList(streams.values)
        }
        if (hasDg) return true
        for (s in snap) {
            if (s.withLock<Boolean> { s.hasSendableLocked(connCredit) }) return true
        }
        return false
    }

    private fun queueAckFrequency() {
        if (srtt <= 0.0) return
        val mp = maxOf(MIN_PACKET_BYTES, cfg.maxPacket())
        val every = (cc.cwnd() / (4 * mp)).coerceIn(1, ACK_EVERY)
        val delayNanos = secondsToNanos(srtt / 4.0).coerceIn(1_000_000L, secondsToNanos(cfg.maxAckDelaySeconds))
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
        val rttNanos = secondsToNanos(if (srtt > 0.0) srtt else cfg.initialRTTSeconds)
        val ss = allStreamsSnapshot()
        var consumedSum = 0L
        val resets = ArrayList<Pair<TsubasaStream, Int>>()
        for (s in ss) {
            s.withLock {
                if (this.wantReset && !this.resetSent) {
                    resets.add(this to this.resetCode)
                }
                consumedSum += this.consumedTotalLocked()
                if (!this.resetSent && !this.resetRecv) {
                    backlog += (this.finOffLocked() - this.sendNext)
                }
                this.readerPaceLocked(nowNanos, rttNanos)
                val limit = this.recvLimitLocked()
                if (!this.finRecv && !this.resetRecv && !this.resetSent &&
                    uGE(limit, this.recvMax + this.windowLocked() / WINDOW_STEP)
                ) {
                    this.recvMax = limit
                    ctrl.addLast(CtrlFrame(StreamFrameType.MAX_DATA, id = this.id, max = this.recvMax))
                }
            }
        }
        for ((s, code) in resets) {
            resetStream(s, code)
        }
        sharedLock.withLock {
            for (d in dgOut) {
                backlog += d.payload.size.toLong()
            }
        }
        connConsumed = connConsumedBase + consumedSum
        if (uGE(connConsumed + cfg.connWindow, connRecvMax + cfg.connWindow / WINDOW_STEP)) {
            connRecvMax = connConsumed + cfg.connWindow
            ctrl.addLast(CtrlFrame(StreamFrameType.MAX_DATA, id = 0L, max = connRecvMax))
        }
    }

    private fun sendAll(initialNow: Long) {
        var now = initialNow
        queueWindowUpdates(now)
        queueAckFrequency()
        try {
            stripesReview(now)
            if (backlog == 0L && inflight > 0) {
                quiet(now, held = false)
            }
            if (inflight == 0 && backlog > 0L && uLE(backlog, MAX_SHORT_BURST.toLong()) && burstLeft <= 0) {
                val rtt = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
                burstLeft = backlog.toInt()
                burstRate = backlog.toDouble() / maxOf(0.001, rtt / 4.0)
            }
            val mp0 = maxOf(0, cfg.maxPacket())
            val waiting = backlog + supply.size.toLong() * mp0.toLong()
            val bdp = cc.bdp()
            if ((cc.bandwidth > 0.0 && uLT(inflight.toLong() + waiting, bdp.toLong())) ||
                (cc.bandwidth == 0.0 && uLT(waiting, mp0.toLong()) && inflight < cc.cwnd())
            ) {
                val cand = delivered + inflight.toLong() + waiting + 1L
                appLimitedUntil = uMax(appLimitedUntil, cand)
            }

            for (iter in 0 until 1024) {
                val mp = cfg.maxPacket()
                if (mp < MIN_PACKET_BYTES) return
                val probe = probesDue > 0
                val cwndOK = windowOpen(mp)
                if (!probe && !(cwndOK && paceMaySend(now))) {
                    if (ackNow) {
                        sendPacket(now, mp, withData = false)
                    }
                    if (!wantSend()) {
                        quiet(now, held = false)
                    } else if (!cwndOK) {
                        quiet(now, held = true)
                    }
                    return
                }
                val (sent, eliciting) = sendPacket(now, mp, withData = true)
                if (!sent) {
                    if (cwndOK && !hasUnsent()) {
                        appLimitedUntil = delivered + inflight.toLong() + 1L
                        quiet(now, held = false)
                    }
                    return
                }
                if (probe && eliciting) {
                    probesDue -= 1
                }
                if (!eliciting) {
                    return
                }
                now = System.nanoTime()
            }
        } finally {
            flushOutq()
            wakeWriters()
        }
    }

    internal fun sendPacket(nowNanos: Long, maxPacket: Int, withData: Boolean): Pair<Boolean, Boolean> {
        var allowData = withData
        stripeFull(nowNanos)
        pn += 1L
        val curPN = pn
        newData = false
        val mark = watermark(curPN)
        headLen = StreamWireCodec.uvLen(curPN) + StreamWireCodec.uvLen(curPN - mark)

        var rep: SendStripe? = null
        var repPair: FECRepair? = null
        if (allowData) {
            rep = stripeOwing()
            if (rep == null && probesDue > 0) {
                rep = stripeProbe(nowNanos)
            }
            if (rep != null) {
                repPair = stripeRepair(rep)
            }
        }

        val need = if (allowData && rep == null) datagramHead() else 0
        fun before(reportBytes: Int): Int =
            1 + StreamWireCodec.uvLen(reportBytes.toLong()) + reportBytes + headLen

        var reports: ByteArray = EMPTY_BYTES
        var hasAck = false
        val ackRides = !ackNow
        if ((ackNow || (ackDueNanos != null && allowData)) && arr.hasArrivals) {
            val ackBuf = StreamByteBuf(128)
            appendTallyReport(ackBuf, nowNanos)
            appendSeenReport(ackBuf)
            val ackBytes = ackBuf.toByteArray()
            val n = before(ackBytes.size)
            val symLen = repPair?.coded?.size ?: 0
            if ((rep != null && n + StreamWireConstants.REPAIR_HEADER + symLen > maxPacket) ||
                (need > 0 && n + need > maxPacket - StreamWireConstants.MEMBER_ROOM)
            ) {
                if (ackNow) {
                    rep = null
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

        var saw = hasAck
        val nSeen = before(StreamWireConstants.SEEN_ROOM)
        val symLen = repPair?.coded?.size ?: 0
        if (!hasAck &&
            (seenSaid >= StreamWireConstants.SEEN_EVERY || !seenOnce) &&
            (rep == null || nSeen + StreamWireConstants.REPAIR_HEADER + symLen <= maxPacket) &&
            (need == 0 || nSeen + need <= maxPacket - StreamWireConstants.MEMBER_ROOM)
        ) {
            val seenBuf = StreamByteBuf(16)
            appendSeenReport(seenBuf)
            if (seenBuf.size > 0) {
                reports = seenBuf.toByteArray()
                saw = true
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

        if (rep != null && repPair != null) {
            StreamWireCodec.appendRepair(b, rep.first, rep.span, rep.k, repPair.seed, repPair.coded)
            frames.add(SentFrame(type = StreamFrameType.REPAIR))
        } else if (allowData) {
            fill(b, maxPacket - StreamWireConstants.MEMBER_ROOM, frames)
            if (frames.isEmpty() && (pingDue || probesDue > 0)) {
                b.appendByte(StreamFrameType.PING.code.toInt())
                frames.add(SentFrame(type = StreamFrameType.PING))
            }
            val mf = memberFlags(frames)
            isMember = mf.first
            must = mf.second
            if (isMember) {
                val (st, index) = stripeFor(curPN, nowNanos)
                ofStripe = st
                val first = st?.first ?: curPN
                StreamWireCodec.appendMember(b, index, curPN - first)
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
        if (saw) {
            seenSaid = 0
            seenOnce = true
        }
        if (frames.isEmpty()) {
            // Reports alone: unnumbered, rollback `pn`!
            pn -= 1L
            emit(b.sliceUntil(ownOffset))
            return true to false
        }

        val pktData = b.toByteArray()
        val ownBytes = if (isMember) {
            if (ownOffset == 0) pktData else b.sliceFrom(ownOffset)
        } else EMPTY_BYTES
        emit(pktData)

        pingDue = false
        lastSendAtNanos = nowNanos
        if (inflight == 0) {
            firstSentAtNanos = nowNanos
            deliveredAtNanos = nowNanos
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
        val limited = appLimitedUntil > 0L || !carries || cc.mode == StreamBBR.Mode.PROBE_RTT
        val sp = SentPacket(
            pn = curPN,
            atNanos = nowNanos,
            size = pktData.size,
            frames = frames,
            delivered = delivered,
            deliveredAtNanos = deliveredAtNanos,
            firstSentAtNanos = firstSentAtNanos,
            appLimited = limited,
            phase = cc.phase(limited),
            cycle = cc.cycleID(limited),
            mark = mark
        )
        if (rep != null) {
            sp.stripe = rep
            sp.repair = true
            rep.reps.add(sp)
            rep.poke = maxOf(rep.poke - 1, 0)
            rep.repFly += 1
            repairsSent += 1L
        } else if (isMember) {
            stripeAdd(ofStripe, sp, ownBytes, must)
        }

        unacked.add(sp)
        listed += pktData.size
        inflight += pktData.size
        lastElicitingNanos = nowNanos

        val rtt = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
        var rate = cc.pacingRate(rtt)
        if (burstLeft > 0) {
            rate = maxOf(rate, burstRate)
            burstLeft -= pktData.size
        } else if (rep != null) {
            rate = maxOf(rate, rep.burstRate)
        }
        if (rate > 0.0) {
            val gapNanos = secondsToNanos(pktData.size.toDouble() / rate)
            val floor = nowNanos - 2_000_000L
            if ((nextSendNanos - floor) < 0L) {
                nextSendNanos = floor
            }
            nextSendNanos += gapNanos
        }
        return true to true
    }

    private fun emit(pkt: ByteArray) {
        sentBytesTotal += pkt.size.toLong()
        sentPacketsTotal += 1L
        if (cfg.sendBatch != null) {
            outq.add(pkt)
            if (outq.size >= MAX_BATCH) {
                flushOutq()
            }
        } else {
            cfg.send(pkt)
        }
    }

    private fun flushOutq() {
        if (outq.isEmpty()) return
        val batcher = cfg.sendBatch
        if (batcher != null) {
            batcher(ArrayList(outq))
        } else {
            for (i in outq.indices) {
                cfg.send(outq[i])
            }
        }
        outq.clear()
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

    private fun datagramHead(): Int = sharedLock.withLock {
        val d = dgOut.firstOrNull() ?: return@withLock 0
        1 + StreamWireCodec.uvLen(d.stream.id) + StreamWireCodec.uvLen(d.payload.size.toLong()) + d.payload.size
    }

    private fun fillDatagrams(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>) {
        sharedLock.withLock {
            if (dgOut.isEmpty()) return@withLock
            val now = System.nanoTime()
            while (dgOut.isNotEmpty()) {
                val d = dgOut.first()
                if ((now - d.atNanos) > DATAGRAM_MAX_AGE_NANOS) {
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
                frames.add(SentFrame(type = StreamFrameType.DATAGRAM, id = d.stream.id))
                dgOut.removeFirst()
                dgSent += 1L
                newData = true
            }
        }
    }

    private fun fill(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>) {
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

        fillDatagrams(b, maxPacket, frames)

        val ss = allStreamsSnapshot()
        if (ss.isEmpty()) return
        val n = ss.size
        for (k in 0 until n) {
            val s = ss[Math.floorMod(pn + k.toLong(), n.toLong()).toInt()]
            if (maxPacket - b.size - StreamWireConstants.STREAM_FRAME_OVERHEAD <= 0) {
                return
            }
            fillStream(s, b, maxPacket, frames)
        }
    }

    private fun fillStream(
        s: TsubasaStream,
        b: StreamByteBuf,
        maxPacket: Int,
        frames: MutableList<SentFrame>
    ) {
        s.withLock {
            if (this.resetSent || this.resetRecv) return@withLock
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
                val room = maxPacket - b.size - StreamWireConstants.STREAM_FRAME_OVERHEAD
                if (room <= 0) return@withLock

                val fo = this.finOffLocked()
                var end = fo
                var limit = this.peerMax
                if (uGT(connPeerMax, connSent)) {
                    val cl = this.sendNext + (connPeerMax - connSent)
                    if (uLT(cl, limit)) limit = cl
                } else {
                    limit = this.sendNext
                }
                if (uGT(end, limit)) end = limit

                val off: Long
                val n: Long
                var fin = false
                if (uGE(this.sendNext, end)) {
                    if (this.writeClosed && !this.finSent && this.sendNext == fo) {
                        off = this.sendNext
                        n = 0L
                        fin = true
                    } else {
                        return@withLock
                    }
                } else {
                    off = this.sendNext
                    val avail = end - this.sendNext
                    n = if (uLT(avail, room.toLong())) avail else room.toLong()
                    connSent += n
                    newData = true
                }

                if (this.writeClosed && off + n == fo) {
                    fin = true
                }
                StreamWireCodec.appendStreamHeader(b, this.id, off, n, fin)
                this.takeBytesLocked(b, n, fedStreams)
                frames.add(SentFrame(type = StreamFrameType.STREAM, id = this.id, off = off, len = n, fin = fin))
                if (fin) {
                    this.finSent = true
                }
                if (n == 0L) return@withLock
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

    /** Takes what arrives for a forgotten stream as read so the peer gets the connection window back (`conn.go:1719`). */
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
        lossPermille.set((loss.share * 1000.0).toInt())
        if (inflight > 0 && lastPublishNanos != 0L && (nowNanos - lastPublishNanos) < PUBLISH_INTERVAL_NANOS) {
            return
        }
        lastPublishNanos = nowNanos
        val base = StreamStats(
            srttMs = srtt * 1000.0,
            minRttMs = minRTT * 1000.0,
            bandwidthBps = cc.bandwidth,
            cwnd = cc.cwnd(),
            inflight = inflight,
            streams = 0,
            tailRepairs = repairsSent,
            tailRebuilt = rebuiltCount,
            lost = lostCount,
            ptos = ptoTotal,
            lossRate = if (cc.fateRuns > 0) cc.lossDown else -1.0,
            packetLoss = loss.share,
            spurious = spurious,
            stripes = stripesClosed,
            stripePackets = stripePackets,
            repairedStripes = repairedCount,
            repairsIn = repairsIn,
            repairsLate = repairsLate,
            repairsOver = repairsOver,
            kneeBps = cc.knee,
            mode = cc.mode.wireName,
            filled = cc.filled
        )
        sharedLock.withLock {
            publishedStats = base.copy(streams = streams.size)
        }
    }
}

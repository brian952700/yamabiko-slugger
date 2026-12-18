package com.theslugger.tsubasa.stream

import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECDecoder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.RepairMeta
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.abs
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.ln1p

// MARK: - Public Exceptions, Config & Stats

sealed class StreamException(message: String) : Exception(message) {
    class Closed : StreamException("stream: connection closed")
    class Reset(val code: Int) : StreamException("stream: reset (code=$code)")
    class Timeout : StreamException("stream: read deadline exceeded")
    class AddressTooLong : StreamException("stream: address exceeds 255 bytes")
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
    val lossRate: Double = -1.0
)

class StreamConfig(
    val send: (ByteArray) -> Boolean,
    val maxPacket: () -> Int,
    /** Mobile refill window (6 MiB -> 3 MiB refill headroom); protocol assumes initial 8 MiB. */
    val streamWindow: Long = 6L shl 20,
    /** Mobile connection refill window (16 MiB); protocol assumes initial 32 MiB. */
    val connWindow: Long = 16L shl 20,
    /** Mobile per-stream send buffer cap (2 MiB). */
    val sendBuffer: Int = 2 shl 20,
    val maxAckDelaySeconds: Double = 0.005,
    initialRTTSeconds: Double = 0.250,
    initialMSS: Int = 1200,
    val tailRepair: Boolean = true,
    val idleTimeoutSeconds: Double = 110.0,
    val keepaliveSeconds: Double = 25.0,
    val log: ((String) -> Unit)? = null,
    internal val onAccept: ((TsubasaStream) -> Unit)? = null
) {
    companion object {
        /** Protocol-assumed initial receive windows (must match Go `internal/stream/conn.go` defaults). */
        const val PROTOCOL_INITIAL_STREAM_WINDOW: Long = 8L shl 20
        const val PROTOCOL_INITIAL_CONN_WINDOW: Long = 32L shl 20
    }

    val initialRTTSeconds: Double = if (initialRTTSeconds > 0.0) initialRTTSeconds else 0.250
    val initialMSS: Int = maxOf(1200, initialMSS)
}

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream)

class TsubasaStream internal constructor(
    private val conn: StreamConn,
    val id: Long,
    @Volatile var addr: String,
    internal val local: Boolean
) {
    internal var accepted: Boolean = false
    sealed class NonBlockingReadResult {
        class Data(val bytes: ByteArray) : NonBlockingReadResult()
        object WouldBlock : NonBlockingReadResult()
        object Eof : NonBlockingReadResult()
        class Error(val error: StreamException) : NonBlockingReadResult()
    }

    private class OutOfOrderSegment(val off: Long, val data: ByteArray)

    private val lock = ReentrantLock()
    private val cond = lock.newCondition()
    private val sendBufferLimit: Int = conn.cfg.sendBuffer
    private val refillWindow: Long = conn.cfg.streamWindow
    internal val oooCap: Int = maxOf(StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW, conn.cfg.streamWindow)
        .coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    // Sending state (guarded by `lock`)
    private val sendQ = StreamByteQueue()
    internal var sendBase: Long = 0L
    internal var sendNext: Long = 0L
    internal var writeClosed: Boolean = false
    internal var finSent: Boolean = false
    internal var finAcked: Boolean = false
    internal val retx = StreamRangeSet()
    internal val retxTries = HashMap<Long, Int>()
    internal val acked = StreamRangeSet()
    internal var peerMax: Long = StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW
    internal var openSent: Boolean = false
    internal var openAcked: Boolean = false

    // Receiving state (guarded by `lock`)
    private val readQ = StreamByteQueue()
    internal var readClosed: Boolean = false
    internal var consumed: Long = 0L
    internal var recvNext: Long = 0L
    internal var recvHigh: Long = 0L
    internal var recvMax: Long = StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW
    private val segs = ArrayList<OutOfOrderSegment>()
    private var segBytes: Int = 0
    internal var finRecv: Boolean = false
    internal var recvFinOff: Long = 0L

    // Terminal state (guarded by `lock`)
    internal var resetSent: Boolean = false
    internal var resetRecv: Boolean = false
    internal var resetAcked: Boolean = false
    internal var wantReset: Boolean = false
    internal var resetCode: Int = 0
    internal var streamErr: StreamException? = null

    // Optional non-blocking event observer (for LocalTCPBridge)
    private var observer: (() -> Unit)? = null

    /**
     * Registers an observer invoked (outside locks) whenever new inbound bytes, EOF,
     * reset/error, or outbound send-buffer space becomes available.
     */
    fun setEventObserver(handler: (() -> Unit)?) {
        val shouldFire = lock.withLock {
            observer = handler
            handler != null && (readQ.count > 0 || (finRecv && uGE(recvNext, recvFinOff)) || streamErr != null)
        }
        if (shouldFire) {
            handler?.invoke()
        }
    }

    // MARK: - Blocking API (for Proxy / CLI / Tests)

    fun write(data: ByteArray) {
        if (data.isEmpty()) return
        var offset = 0
        val total = data.size
        while (offset < total) {
            var pushed = false
            lock.withLock {
                while (streamErr == null && !writeClosed && sendQ.count >= sendBufferLimit) {
                    try {
                        cond.await()
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    }
                }
                streamErr?.let { throw it }
                if (writeClosed) throw StreamException.Closed()
                val room = maxOf(0, sendBufferLimit - sendQ.count)
                val take = minOf(room, total - offset)
                if (take > 0) {
                    val chunk = if (offset == 0 && take == total) data.copyOf() else data.copyOfRange(offset, offset + take)
                    sendQ.push(chunk)
                    offset += take
                    pushed = true
                }
            }
            if (pushed) {
                conn.signal()
            }
        }
    }

    /**
     * Reads up to `maxBytes` in order. Returns empty `ByteArray` on clean EOF.
     * When `timeoutSeconds` is provided, throws `StreamException.Timeout` if no data arrives in time.
     */
    fun read(maxBytes: Int = 65536, timeoutSeconds: Double? = null): ByteArray {
        val deadlineNanos: Long? = timeoutSeconds?.let { System.nanoTime() + (maxOf(0.0, it) * 1e9).toLong() }
        var needSignal = false
        val out = lock.withLock {
            while (true) {
                if (readQ.count > 0) {
                    val bytes = readQ.read(maxBytes)
                    consumed += bytes.size.toLong()
                    if (uLT(recvMax - consumed, refillWindow ushr 1)) {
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
                    try {
                        cond.awaitNanos(rem)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
                    }
                } else {
                    try {
                        cond.await()
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw StreamException.Closed()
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

    // MARK: - Non-Blocking API (for Event-Driven LocalTCPBridge)

    val availableWriteCapacity: Int
        get() = lock.withLock {
            if (streamErr != null || writeClosed) 0
            else maxOf(0, sendBufferLimit - sendQ.count)
        }

    val bufferedReadBytes: Int
        get() = lock.withLock { readQ.count }

    /** Queues as many bytes as fit into the send buffer without blocking. Returns bytes accepted, or -1 on error/closed. */
    fun writeNonBlocking(data: ByteArray): Int {
        if (data.isEmpty()) return 0
        val take = lock.withLock {
            if (streamErr != null || writeClosed) return@withLock -1
            val room = maxOf(0, sendBufferLimit - sendQ.count)
            val n = minOf(room, data.size)
            if (n > 0) {
                sendQ.push(if (n == data.size) data.copyOf() else data.copyOfRange(0, n))
            }
            n
        }
        if (take > 0) {
            conn.signal()
        }
        return take
    }

    fun readNonBlocking(maxBytes: Int = 32768): NonBlockingReadResult {
        var needSignal = false
        val result = lock.withLock {
            when {
                readQ.count > 0 -> {
                    val out = readQ.read(maxBytes)
                    consumed += out.size.toLong()
                    if (uLT(recvMax - consumed, refillWindow ushr 1)) {
                        needSignal = true
                    }
                    NonBlockingReadResult.Data(out)
                }
                finRecv && uGE(recvNext, recvFinOff) -> NonBlockingReadResult.Eof
                streamErr != null -> NonBlockingReadResult.Error(streamErr!!)
                readClosed -> NonBlockingReadResult.Error(StreamException.Closed())
                else -> NonBlockingReadResult.WouldBlock
            }
        }
        if (needSignal) {
            conn.signal()
        }
        return result
    }

    fun closeWrite() {
        lock.withLock {
            writeClosed = true
            cond.signalAll()
        }
        conn.signal()
    }

    fun close() {
        lock.withLock {
            writeClosed = true
            readClosed = true
            consumed += readQ.count.toLong()
            readQ.reset()
            segs.clear()
            segBytes = 0
            observer = null
            cond.signalAll()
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
            cond.signalAll()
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
            cond.signalAll()
            o
        }
        obs?.invoke()
    }

    internal inline fun <T> withLock(body: () -> T): T = lock.withLock(body)

    internal fun finOffLocked(): Long = sendBase + sendQ.count.toLong()

    internal fun hasSendableLocked(connCredit: Boolean): Boolean {
        if (resetSent || resetRecv) return false
        if (local && !openSent) return true
        if (!retx.isEmpty) return true
        val fo = finOffLocked()
        if (uLT(sendNext, fo) && uLT(sendNext, peerMax) && connCredit) return true
        return writeClosed && !finSent && sendNext == fo
    }

    internal fun hasLocked(off: Long, length: Long): Boolean =
        uGE(off, sendBase) && uLE(off + length, finOffLocked())

    internal fun appendBytesLocked(into: StreamByteBuf, off: Long, length: Long) {
        sendQ.appendAt(into, (off - sendBase).toInt(), length.toInt())
    }

    /** Releases acknowledged prefix from `sendQ`. Returns observer if buffer freed space. */
    internal fun releaseAckedLocked(): (() -> Unit)? {
        val pref = acked.prefixEnd(sendBase)
        val fo = finOffLocked()
        val end = if (uLT(pref, fo)) pref else fo
        if (!uGT(end, sendBase)) return null
        val wasFull = sendQ.count >= sendBufferLimit
        sendQ.discard((end - sendBase).toInt())
        sendBase = end
        acked.trimBelow(sendBase)
        cond.signalAll()
        return if (wasFull || sendQ.count < sendBufferLimit / 2) observer else null
    }

    internal fun consumedTotalLocked(): Long = if (readClosed) recvHigh else consumed

    internal fun finishedLocked(): Boolean {
        if (resetRecv) return true
        if (resetSent) return resetAcked
        val sendDone = writeClosed && finAcked && sendQ.count == 0
        val recvDone = (finRecv && uGE(recvNext, recvFinOff) && readQ.count == 0) || (readClosed && finRecv)
        return sendDone && recvDone
    }

    internal data class IngestResult(val deltaHigh: Long, val resetCode: Int?, val notify: (() -> Unit)?)

    /** Ingests received STREAM frame bytes. */
    internal fun ingestData(off: Long, data: ByteArray, fin: Boolean): IngestResult {
        val end = off + data.size.toLong()
        return lock.withLock {
            if (resetRecv || resetSent) {
                return@withLock IngestResult(0L, null, null)
            }
            if (uGT(end, recvMax)) {
                return@withLock IngestResult(0L, 2, null) // Peer violated flow control
            }
            if (readClosed && uGT(end, recvNext) && data.isNotEmpty()) {
                return@withLock IngestResult(0L, 4, null) // resetStopped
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
                        segBytes -= first.data.size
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
            cond.signalAll()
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
        val end = off + data.size.toLong()
        if (lo < segs.size && segs[lo].off == off && segs[lo].data.size >= data.size) {
            return
        }
        if (lo > 0 && uGE(segs[lo - 1].off + segs[lo - 1].data.size.toLong(), end)) {
            return
        }
        if (segBytes + data.size > oooCap) {
            return
        }
        val seg = OutOfOrderSegment(off, data)
        segs.add(lo, seg)
        segBytes += data.size
    }
}

// MARK: - StreamConn (BBR + RFC 9002 + SACK + Tail-FEC + 0 Hz Idle Timer)

class StreamConn(val cfg: StreamConfig) {
    companion object {
        private const val ACK_EVERY = 8
        private const val MAX_ACK_RANGES = 32
        private const val MAX_RECV_RANGES = 64
        private const val PACKET_THRESH = 3L
        private const val MAX_PTO_PROBES = 2
        private const val MAX_SHORT_BURST = 256 shl 10
        private const val PACING_QUANTUM_SEC = 0.001
        private const val MIN_PACKET_BYTES = 256
        private const val NO_PACKET_POLL_NANOS = 20_000_000L
        private const val MAX_COPIES = 3
        private const val COPY_SHARE = 8
        private const val COPY_CREDIT_MAX = 64 shl 10

        // Tail-FEC constants (matching `internal/stream/tail.go`)
        private const val TAIL_MAX = 64
        private const val TAIL_SPAN = 64L
        internal const val TAIL_RING_SIZE = 128
        private const val RECV_RING_SIZE = 256
        private const val TAIL_MIN_LOSS = 0.003
        private const val TAIL_FAIL = 0.03
        private const val TAIL_BUDGET_SHARE = 0.50
        private const val TAIL_START_PACKETS = 16.0
        private const val TAIL_TAU_MIN_SEC = 0.001
        private const val TAIL_TAU_START_SEC = 0.002
        private const val MAX_TAIL_SETS = 16
        private const val SMALL_PACKET_BYTES = 512
        private const val SMALL_PER_SEC = 50.0
        private const val LOSS_SPAN = 512
        private const val REBUILT_REPEAT = 3
        private const val MAX_REBUILT_REPS = 8

        private fun secondsToNanos(sec: Double): Long = (maxOf(0.0, sec) * 1e9).toLong()

        private fun tailRepairsFor(p: Double, k: Int): Int {
            if (k <= 1 || p >= 1.0) return maxOf(0, k)
            if (p <= 0.0) return 1
            val lostOfK = binomRow(k, p)
            var lo = 1
            var hi = k
            while (lo < hi) {
                val r = (lo + hi) / 2
                if (roundFailsOf(lostOfK, p, r) <= TAIL_FAIL) {
                    hi = r
                } else {
                    lo = r + 1
                }
            }
            return lo
        }

        private fun roundFailsOf(lostOfK: DoubleArray, p: Double, r: Int): Double {
            val row = binomRow(2 * r, p)
            val more = DoubleArray(2 * r + 1)
            var sum = 0.0
            for (m in (2 * r) downTo 0) {
                more[m] = sum
                sum += row[m]
            }
            var fail = 0.0
            for (d in 1 until lostOfK.size) {
                val pd = lostOfK[d]
                if (pd < 1e-12) continue
                val m = 2 * r - 2 * d
                fail += if (m < 0) pd else pd * more[m]
            }
            return fail
        }

        private fun binomRow(n: Int, p: Double): DoubleArray {
            val row = DoubleArray(n + 1)
            val step = ln(p) - ln1p(-p)
            var lg = n.toDouble() * ln1p(-p)
            row[0] = exp(lg)
            for (i in 0 until n) {
                lg += ln((n - i).toDouble() / (i + 1).toDouble()) + step
                row[i + 1] = exp(lg)
            }
            return row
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
        val code: Int = 0,
        val tries: Int = 0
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
        val copied: Boolean = false,
        val lastCopyAtNanos: Long? = null
    ) {
        var gapSeen: Boolean = false
        var rebuilt: Boolean = false
        var repairedAt: Long = 0L
    }

    private class SentRecord(
        var pn: Long = 0L,
        var bytes: ByteArray? = null,
        var sent: SentPacket? = null
    )

    private class TailRepair(val seed: Long, val coded: ByteArray)

    private class TailSet(val first: Long, val bitmap: Long, val e: Int) {
        val repairs = ArrayList<TailRepair>()

        fun covered(): LongArray {
            val count = bitmap.countOneBits()
            val out = LongArray(count)
            var pos = 0
            for (i in 0 until TAIL_SPAN.toInt()) {
                if ((bitmap and (1L shl i)) != 0L) {
                    out[pos++] = first + i.toLong()
                }
            }
            return out
        }
    }

    private class RebuiltReport(val first: Long, var bitmap: Long, var left: Int)
    private class LaterCopy(val atNanos: Long, val bytes: ByteArray)

    private val sharedLock = ReentrantLock()
    private val streams = LinkedHashMap<Long, TsubasaStream>()
    private var nextID: Long = 1L // client uses odd stream IDs 1, 3, 5...
    private var closed: Boolean = false
    private var publishedStats = StreamStats()
    private var wakePending: Boolean = false
    private var pingPending: Boolean = false

    private val connExec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "yamabiko-stream-conn").apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY - 1
        }
    }

    // Everything below is owned strictly by `connExec`.
    private var deadlineFuture: ScheduledFuture<*>? = null
    private var timerGen: Long = 0L

    private var pn: Long = 0L
    internal val unacked = ArrayList<SentPacket?>()
    internal var unackedHead: Int = 0
    internal var inflight: Int = 0

    internal var largestAcked: Long = 0L
    internal var haveAcked: Boolean = false
    internal var srtt: Double = 0.0
    private var rttvar: Double = 0.0
    private var latestRTT: Double = 0.0
    internal var minRTT: Double = 0.0
    private var lossTimeNanos: Long? = null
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

    private val recvd = StreamRangeSet()
    private var largestRecv: Long = 0L
    private var largestAtNanos: Long? = null
    private var elicitedNoAck: Int = 0
    private var gapAckAt: Long = 0L
    private var lastGapAckNanos: Long? = null
    private var ackThresh: Int = ACK_EVERY
    private var ackDelay: Double = cfg.maxAckDelaySeconds
    private var peerAfSeq: Long = 0L
    private var afSeq: Long = 0L
    private var afThresh: Int = 0
    private var afDelay: Double = 0.0
    private var ackDueNanos: Long? = null
    internal var ackNow: Boolean = false

    private var connPeerMax: Long = StreamConfig.PROTOCOL_INITIAL_CONN_WINDOW
    private var connSent: Long = 0L
    private var connRecvMax: Long = StreamConfig.PROTOCOL_INITIAL_CONN_WINDOW
    private var connRecvd: Long = 0L
    private var connConsumed: Long = 0L
    private var connConsumedBase: Long = 0L
    private val ctrl = ArrayDeque<CtrlFrame>()

    private var lastRecvNanos: Long = initNow
    private var lastSendAtNanos: Long = initNow
    private var pingDue: Boolean = false

    // Tail-FEC sender & receiver state
    private val tailRing = Array(TAIL_RING_SIZE) { SentRecord() }
    private val tailPNs = ArrayDeque<Long>()
    private var tailDueNanos: Long? = null
    private var tailTau: Double = TAIL_TAU_START_SEC
    private var tailSentAtNanos: Long? = null
    private var tailBudget: Double = TAIL_START_PACKETS * cfg.initialMSS.toDouble()
    internal var tailLossEWMA: Double = 0.0
    internal var tailLossSeen: Int = 0
    private var tailRepairsSent: Long = 0L
    private var tailSmall: Double = 0.0
    private var tailSmallAtNanos: Long = initNow

    private val tailSets = ArrayList<TailSet>()
    private val recvRing = Array(RECV_RING_SIZE) { SentRecord() }
    private var tailRebuilt: Long = 0L
    private val rebuiltReports = ArrayList<RebuiltReport>()

    internal val reo = StreamReorderTracker(initNow)
    private val laterCopies = ArrayList<LaterCopy>()
    internal var copyCredit: Int = 0
    private var newData: Boolean = false
    private var backlog: Long = 0L
    private var burstLeft: Int = 0
    private var burstRate: Double = 0.0
    private var lostCount: Long = 0L
    private var ptoTotal: Long = 0L

    val isClosed: Boolean get() = sharedLock.withLock { closed }
    val openStreamCount: Int get() = sharedLock.withLock { streams.size }
    val stats: StreamStats get() = sharedLock.withLock { publishedStats }

    /**
     * Opens a new client stream to `addr` (`"host:port"`). Returns immediately (1-RTT: `OPEN`
     * rides in the very first packet alongside initial application data).
     */
    fun open(addr: String): TsubasaStream {
        if (addr.toByteArray(Charsets.UTF_8).size > 255) {
            throw StreamException.AddressTooLong()
        }
        val s = sharedLock.withLock {
            if (closed) throw StreamException.Closed()
            val id = nextID
            nextID += 2L
            val stream = TsubasaStream(this, id, addr, local = true)
            streams[id] = stream
            stream
        }
        signal()
        return s
    }

    /** Hands a batch of inbound stream-layer packets to this connection. */
    fun receiveBatch(packets: List<ByteArray>) {
        if (packets.isEmpty() || isClosed) return
        try {
            connExec.execute { safeStep(packets) }
        } catch (_: RejectedExecutionException) {}
    }

    /** Hands a single inbound stream-layer packet to this connection. */
    fun receive(packet: ByteArray) {
        if (isClosed) return
        try {
            connExec.execute { safeStep(listOf(packet)) }
        } catch (_: RejectedExecutionException) {}
    }

    /** Sends a PING so the server rebinds this `StreamConn` token to a newly-rehandshaked UDP session. */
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
            if (closed) return@withLock emptyList<TsubasaStream>()
            closed = true
            val list = ArrayList(streams.values)
            streams.clear()
            list
        }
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
        val now = System.nanoTime()
        for (i in inbound.indices) {
            onPacket(inbound[i], now)
        }
        val turnNow = System.nanoTime()
        onTimers(turnNow)
        if (isClosed) return
        sendAll(turnNow)
        reap()
        publish()
        rescheduleTimer(System.nanoTime())
    }

    // MARK: - Inbound Packet Handling

    internal fun onPacket(packet: ByteArray, nowNanos: Long) {
        val parsed = StreamWireCodec.parsePacket(packet) ?: return
        val rxPN = parsed.pn
        val frames = parsed.frames
        lastRecvNanos = nowNanos

        val dup = recvd.contains(rxPN)
        if (!dup) {
            val r = recvRing[(rxPN and (RECV_RING_SIZE - 1).toLong()).toInt()]
            r.pn = rxPN
            r.bytes = packet
            r.sent = null
        }
        recvd.add(rxPN, rxPN + 1L)
        recvd.keepNewest(MAX_RECV_RANGES)

        var eliciting = false
        for (i in frames.indices) {
            val t = frames[i].type
            if (t != StreamFrameType.ACK && t != StreamFrameType.REPAIR && t != StreamFrameType.REBUILT) {
                eliciting = true
            }
        }
        val gapCooldownNanos = secondsToNanos(minOf(maxOf(0.002, srtt / 16.0), cfg.maxAckDelaySeconds))
        fun maybeGapAck() {
            val last = lastGapAckNanos
            if (last == null || (nowNanos - last) >= gapCooldownNanos) {
                ackNow = true
                lastGapAckNanos = nowNanos
            }
        }
        if (largestAtNanos == null || uGT(rxPN, largestRecv)) {
            if (largestAtNanos != null && rxPN != largestRecv + 1L) {
                maybeGapAck()
                val missing = largestRecv + 1L
                if (uLT(rxPN, missing + PACKET_THRESH)) {
                    gapAckAt = missing + PACKET_THRESH
                }
            } else if (gapAckAt != 0L && uGE(rxPN, gapAckAt)) {
                maybeGapAck()
                gapAckAt = 0L
            }
            largestRecv = rxPN
            largestAtNanos = nowNanos
        } else if (eliciting) {
            maybeGapAck()
        }
        if (eliciting) {
            elicitedNoAck += 1
            if (elicitedNoAck >= ackThresh) {
                ackNow = true
            } else if (ackDueNanos == null) {
                ackDueNanos = nowNanos + secondsToNanos(ackDelay)
            }
        }
        if (dup) return

        val notifyList = ArrayList<() -> Unit>()
        for (i in frames.indices) {
            val f = frames[i]
            when (f.type) {
                StreamFrameType.ACK -> onAck(f, nowNanos, notifyList)

                StreamFrameType.REPAIR -> {
                    if (elicitedNoAck > 0) ackNow = true
                    tailOnRepair(f, nowNanos)
                }

                StreamFrameType.REBUILT -> onRebuilt(f.off, f.max)

                StreamFrameType.ACK_FREQ -> {
                    if (uGT(f.id, peerAfSeq)) {
                        peerAfSeq = f.id
                        ackThresh = minOf(maxOf(f.max, 1L), ACK_EVERY.toLong()).toInt()
                        ackDelay = minOf(f.off.toDouble() / 1_000_000.0, cfg.maxAckDelaySeconds)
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
                    }
                }

                StreamFrameType.MAX_DATA -> {
                    if (f.id == 0L) {
                        if (uGT(f.max, connPeerMax)) connPeerMax = f.max
                    } else {
                        val s = streamFor(f.id)
                        s?.withLock {
                            if (uGT(f.max, s.peerMax)) s.peerMax = f.max
                        }
                    }
                }

                StreamFrameType.RESET -> {
                    val s = streamFor(f.id)
                    if (s != null) {
                        s.withLock { s.resetRecv = true }
                        s.fail(StreamException.Reset(f.code))
                    }
                }

                StreamFrameType.OPEN -> {
                    val acceptor = cfg.onAccept
                    if (acceptor != null) {
                        val st = peerStream(f.id)
                        if (st != null) {
                            val announce = st.withLock {
                                val first = !st.accepted
                                st.addr = f.addr
                                st.accepted = true
                                first
                            }
                            if (announce) {
                                notifyList.add { acceptor(st) }
                            }
                        }
                    }
                }

                StreamFrameType.PING, StreamFrameType.DATAGRAM -> {}
            }
        }

        if (tailSets.isNotEmpty()) {
            tailOnData(rxPN, nowNanos)
        }
        for (i in notifyList.indices) {
            notifyList[i]()
        }
    }

    private fun streamFor(id: Long): TsubasaStream? = sharedLock.withLock { streams[id] }

    private fun peerStream(id: Long): TsubasaStream? = sharedLock.withLock {
        streams[id]?.let { return@withLock it }
        if (cfg.onAccept == null || closed || id == 0L || (id and 1L) != 1L) {
            return@withLock null
        }
        val st = TsubasaStream(this, id, "", local = false)
        streams[id] = st
        st
    }

    private fun allStreamsSnapshot(): List<TsubasaStream> = sharedLock.withLock { ArrayList(streams.values) }

    // MARK: - ACK, RTT & RFC 9002 Loss Detection

    private fun onAck(f: StreamWireFrame, nowNanos: Long, notifyList: MutableList<() -> Unit>) {
        if (f.ranges.isEmpty()) return
        val largest = f.ranges[0].hi
        val lowest = f.ranges[f.ranges.size - 1].lo
        reo.acked(f.ranges, nowNanos) { phase, size, copied ->
            cc.undoLost(phase, size)
            if (!copied) {
                tailUndoLost()
            }
            if (lostCount > 0L) {
                lostCount -= 1L
            }
        }

        var newestAcked: SentPacket? = null
        var ackedAny = false

        var idx = unackedHead
        while (idx < unacked.size) {
            val p = unacked[idx]
            idx += 1
            if (p == null) continue
            if (uGT(p.pn, largest)) break
            if (!StreamWireCodec.inRanges(f.ranges, p.pn)) {
                if (uGE(p.pn, lowest)) {
                    p.gapSeen = true
                }
                continue
            }
            unacked[idx - 1] = null
            ackedAny = true
            cc.fateOf(p.phase, p.size, lost = false)
            if (!p.copied) {
                tailOnFate(lost = (p.gapSeen && p.repairedAt != 0L) || p.rebuilt)
            }
            inflight -= p.size
            delivered += p.size.toLong()
            deliveredAtNanos = nowNanos
            if (newestAcked == null || uGT(p.pn, newestAcked.pn)) {
                newestAcked = p
            }
            onFramesAcked(p, notifyList)
        }
        if (!ackedAny) return

        if (!haveAcked || uGT(largest, largestAcked)) {
            largestAcked = largest
            haveAcked = true
        }

        val rs = StreamBBR.RateSample()
        if (newestAcked != null) {
            if (newestAcked.pn == largest) {
                val rawSample = (nowNanos - newestAcked.atNanos) * 1e-9
                val sample = if (rawSample > 0.0) rawSample else 0.000_001
                updateRTT(sample, f.ackDelay.toDouble() / 1_000_000.0)
                rs.rtt = latestRTT
            }
            firstSentAtNanos = newestAcked.atNanos
            val sendInt = (newestAcked.atNanos - newestAcked.firstSentAtNanos) * 1e-9
            val ackInt = (nowNanos - newestAcked.deliveredAtNanos) * 1e-9
            val interval = maxOf(sendInt, ackInt)
            val floor = if (minRTT > 0.0) minRTT else 0.001
            if (interval >= floor / 2.0 && interval > 0.0) {
                rs.rate = (delivered - newestAcked.delivered).toDouble() / interval
            }
            rs.priorDelivered = newestAcked.delivered
            rs.appLimited = newestAcked.appLimited
        }

        if (appLimitedUntil > 0L && uGT(delivered, appLimitedUntil)) {
            appLimitedUntil = 0L
        }
        ptoCount = 0
        detectLost(nowNanos)
        cc.onAck(nowNanos, delivered, rs, inflight)
        compactUnacked()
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

    private fun onFramesAcked(p: SentPacket, notifyList: MutableList<() -> Unit>) {
        for (i in p.frames.indices) {
            val f = p.frames[i]
            when (f.type) {
                StreamFrameType.STREAM -> {
                    val s = streamFor(f.id)
                    if (s != null) {
                        val obs = s.withLock {
                            s.acked.add(f.off, f.off + f.len)
                            s.retx.remove(f.off, f.off + f.len)
                            if (f.fin) s.finAcked = true
                            s.releaseAckedLocked()
                        }
                        if (obs != null) notifyList.add(obs)
                    }
                }
                StreamFrameType.OPEN -> {
                    streamFor(f.id)?.let { s -> s.withLock { s.openAcked = true } }
                }
                StreamFrameType.RESET -> {
                    streamFor(f.id)?.let { s -> s.withLock { s.resetAcked = true } }
                }
                else -> {}
            }
        }
    }

    internal fun detectLost(nowNanos: Long) {
        lossTimeNanos = null
        if (!haveAcked) return
        val rtt = maxOf(latestRTT, srtt)
        val delaySec = maxOf(0.001, rtt * 9.0 / 8.0 + reo.extraSeconds(minRTT))
        val delayNanos = secondsToNanos(delaySec)
        reo.decay(nowNanos, srtt)

        var idx = unackedHead
        while (idx < unacked.size) {
            val p = unacked[idx]
            idx += 1
            if (p == null) continue
            if (uGT(p.pn, largestAcked)) break

            var ref = p.atNanos
            var countOK = reo.countRule
            val repAt = p.repairedAt
            if (repAt != 0L) {
                ref = repAt + secondsToNanos(REBUILT_REPEAT.toDouble() * copyGapSeconds())
                countOK = false
            }
            val lca = p.lastCopyAtNanos
            if (lca != null && (lca - ref) > 0L) {
                ref = lca
                countOK = false
            }
            val ageSec = (nowNanos - ref) * 1e-9
            if ((countOK && uGE(largestAcked, p.pn + PACKET_THRESH)) || ageSec >= delaySec) {
                unacked[idx - 1] = null
                inflight -= p.size
                cc.fateOf(p.phase, p.size, lost = true)
                if (!p.copied) {
                    tailOnFate(lost = true)
                }
                lostCount += 1L
                reo.declared(p.pn, repairable = p.repairedAt != 0L, phase = p.phase, size = p.size, copied = p.copied)
                onLost(p)
                continue
            }
            val due = ref + delayNanos
            val curLT = lossTimeNanos
            if (curLT == null || (due - curLT) < 0L) {
                lossTimeNanos = due
            }
            if (ref == p.atNanos) {
                break
            }
        }
    }

    private fun onLost(p: SentPacket) {
        for (i in p.frames.indices) {
            val f = p.frames[i]
            when (f.type) {
                StreamFrameType.STREAM -> {
                    val s = streamFor(f.id)
                    s?.withLock {
                        if (s.resetSent || s.resetRecv) return@withLock
                        s.retx.add(f.off, f.off + f.len)
                        s.retxTries[f.off] = minOf(f.tries + 1, MAX_COPIES)
                        s.retx.trimBelow(s.sendBase)
                        for (a in s.acked.overlapping(f.off, f.off + f.len)) {
                            s.retx.remove(a.start, a.end)
                        }
                        if (f.fin && !s.finAcked) {
                            s.finSent = false
                        }
                    }
                }
                StreamFrameType.OPEN -> {
                    streamFor(f.id)?.let { s ->
                        s.withLock {
                            if (!s.openAcked) s.openSent = false
                        }
                    }
                }
                StreamFrameType.MAX_DATA, StreamFrameType.RESET -> {
                    ctrl.addLast(CtrlFrame(type = f.type, id = f.id, max = f.max, code = f.code))
                }
                StreamFrameType.ACK_FREQ -> {
                    if (f.id == afSeq) {
                        ctrl.addLast(CtrlFrame(type = StreamFrameType.ACK_FREQ, id = f.id, max = f.max, off = f.off))
                    }
                }
                else -> {}
            }
        }
    }

    private fun compactUnacked() {
        while (unackedHead < unacked.size && unacked[unackedHead] == null) {
            unackedHead += 1
        }
        if (unackedHead > 0 && unackedHead >= unacked.size - unackedHead) {
            unacked.subList(0, unackedHead).clear()
            unackedHead = 0
        }
    }

    // MARK: - Timers & Zero-Hz Sleep Scheduling

    private fun ptoFromNanos(): Long? {
        val le = lastElicitingNanos ?: return null
        val ts = tailSentAtNanos
        return if (ts != null && (ts - le) > 0L) ts else le
    }

    private fun ptoSeconds(): Double {
        val s = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
        var v = if (srtt > 0.0) rttvar else cfg.initialRTTSeconds / 2.0
        if (4.0 * v < 0.001) v = 0.00025
        val scale = (1 shl minOf(ptoCount, 10)).toDouble()
        return (s + 4.0 * v + cfg.maxAckDelaySeconds) * scale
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
        val lt = lossTimeNanos
        if (lt != null && (nowNanos - lt) >= 0L) {
            detectLost(nowNanos)
            compactUnacked()
        }
        if (inflight > 0) {
            val from = ptoFromNanos()
            if (from != null && (nowNanos - from) * 1e-9 >= ptoSeconds()) {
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
        val mp = cfg.maxPacket()
        if (mp >= MIN_PACKET_BYTES) {
            tailOnTimer(nowNanos, mp)
        }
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
        consider(lossTimeNanos)
        if (cfg.idleTimeoutSeconds > 0.0) {
            consider(lastRecvNanos + secondsToNanos(cfg.idleTimeoutSeconds + 0.005))
        }
        if (keepsAlive()) {
            consider(lastSendAtNanos + secondsToNanos(cfg.keepaliveSeconds))
        }
        consider(tailDueNanos)
        if (laterCopies.isNotEmpty()) {
            consider(laterCopies[0].atNanos)
        }
        if (inflight > 0) {
            val from = ptoFromNanos()
            if (from != null) {
                consider(from + secondsToNanos(ptoSeconds()))
            }
        }
        val mp = cfg.maxPacket()
        if (wantSend() && inflight + mp <= cc.cwnd()) {
            consider(nextSendNanos - secondsToNanos(PACING_QUANTUM_SEC))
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

    // MARK: - Sending, Pacing & Dynamic ACKFREQ / MAXDATA

    private fun hasUnsent(): Boolean {
        for (s in allStreamsSnapshot()) {
            val u = s.withLock {
                !s.resetSent && !s.resetRecv && (uLT(s.sendNext, s.finOffLocked()) || !s.retx.isEmpty)
            }
            if (u) return true
        }
        return false
    }

    private fun wantSend(): Boolean {
        if (ctrl.isNotEmpty() || probesDue > 0 || pingDue) return true
        val connCredit = uGT(connPeerMax, connSent)
        for (s in allStreamsSnapshot()) {
            if (s.withLock { s.hasSendableLocked(connCredit) }) return true
        }
        return false
    }

    private fun queueAckFrequency() {
        if (srtt <= 0.0) return
        val mp = maxOf(MIN_PACKET_BYTES, cfg.maxPacket())
        val every = minOf(maxOf(cc.cwnd() / (4 * mp), 1), ACK_EVERY)
        val delay = minOf(maxOf(srtt / 4.0, 0.001), cfg.maxAckDelaySeconds)
        if (every == afThresh && delay > afDelay * 0.75 && delay < afDelay * 1.25) return
        afSeq += 1L
        afThresh = every
        afDelay = delay
        ctrl.addLast(CtrlFrame(StreamFrameType.ACK_FREQ, id = afSeq, max = every.toLong(), off = (delay * 1_000_000.0).toLong()))
    }

    private fun queueWindowUpdates() {
        backlog = 0L
        val ss = allStreamsSnapshot()
        var consumedSum = 0L
        val resets = ArrayList<Pair<TsubasaStream, Int>>()
        for (s in ss) {
            s.withLock {
                if (s.wantReset && !s.resetSent) {
                    resets.add(s to s.resetCode)
                }
                consumedSum += s.consumedTotalLocked()
                if (!s.resetSent && !s.resetRecv) {
                    backlog += (s.finOffLocked() - s.sendNext) + s.retx.totalSize
                }
                if (!s.finRecv && !s.resetRecv && !s.resetSent) {
                    val c = s.consumedTotalLocked()
                    if (uLT(s.recvMax - c, cfg.streamWindow ushr 1)) {
                        s.recvMax = c + cfg.streamWindow
                        ctrl.addLast(CtrlFrame(StreamFrameType.MAX_DATA, id = s.id, max = s.recvMax))
                    }
                }
            }
        }
        for ((s, code) in resets) {
            resetStream(s, code)
        }
        connConsumed = connConsumedBase + consumedSum
        if (uLT(connRecvMax - connConsumed, cfg.connWindow ushr 1)) {
            connRecvMax = connConsumed + cfg.connWindow
            ctrl.addLast(CtrlFrame(StreamFrameType.MAX_DATA, id = 0L, max = connRecvMax))
        }
    }

    private fun sendAll(initialNow: Long) {
        var now = initialNow
        sendCopies(now)
        queueWindowUpdates()
        queueAckFrequency()

        if (backlog == 0L && inflight > 0) {
            tailOnIdle(now)
        }
        if (inflight == 0 && backlog > 0L && uLE(backlog, MAX_SHORT_BURST.toLong()) && burstLeft <= 0) {
            val rtt = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
            burstLeft = backlog.toInt()
            burstRate = backlog.toDouble() / maxOf(0.001, rtt / 4.0)
        }
        val bdp = cc.bdp()
        if ((cc.bandwidth > 0.0 && uLT(inflight.toLong() + backlog, bdp.toLong())) ||
            (cc.bandwidth == 0.0 && uLT(backlog, cfg.maxPacket().toLong()) && inflight < cc.cwnd())
        ) {
            val candidate = delivered + inflight.toLong() + backlog + 1L
            if (uGT(candidate, appLimitedUntil)) appLimitedUntil = candidate
        }

        for (iter in 0 until 1024) {
            val mp = cfg.maxPacket()
            if (mp < MIN_PACKET_BYTES) return
            val probe = probesDue > 0
            val cwndOK = inflight + mp <= cc.cwnd()
            val paceOK = (nextSendNanos - now) * 1e-9 <= PACING_QUANTUM_SEC
            if (!probe && !(cwndOK && paceOK)) {
                if (ackNow) {
                    sendPacket(now, mp, withData = false)
                }
                if (!wantSend()) {
                    tailOnIdle(now)
                }
                return
            }
            val (sent, eliciting) = sendPacket(now, mp, withData = true)
            if (!sent) {
                if (cwndOK && !hasUnsent()) {
                    appLimitedUntil = delivered + inflight.toLong() + 1L
                    tailOnIdle(now)
                }
                return
            }
            if (probe && eliciting) {
                probesDue -= 1
            }
            if (!eliciting) return
            now = System.nanoTime()
        }
    }

    internal fun sendPacket(nowNanos: Long, maxPacket: Int, withData: Boolean): Pair<Boolean, Boolean> {
        pn += 1L
        val curPN = pn
        newData = false

        val b = StreamByteBuf(maxPacket)
        StreamWireCodec.appendUvarint(b, curPN)

        var hasAck = false
        val ackRides = !ackNow
        if (ackNow || (ackDueNanos != null && withData)) {
            val ranges = recvd.ackRanges(MAX_ACK_RANGES)
            if (ranges.isNotEmpty()) {
                // Rebuilt reports MUST precede ACK so peer marks packets rebuilt before processing ACK
                for (i in rebuiltReports.indices) {
                    val r = rebuiltReports[i]
                    StreamWireCodec.appendRebuilt(b, r.first, r.bitmap)
                }
                val la = largestAtNanos
                val delayUs = if (la != null) maxOf(0L, (nowNanos - la) / 1000L) else 0L
                StreamWireCodec.appendAck(b, ranges, delayUs)
                hasAck = true
            }
        }

        val frames = ArrayList<SentFrame>(4)
        if (withData) {
            fill(b, maxPacket, frames)
            if (frames.isEmpty() && pingDue && probesDue == 0) {
                b.appendByte(StreamFrameType.PING.code.toInt())
                frames.add(SentFrame(StreamFrameType.PING))
            }
            if (frames.isEmpty() && probesDue > 0) {
                if (!probeData(b, maxPacket, frames)) {
                    b.appendByte(StreamFrameType.PING.code.toInt())
                    frames.add(SentFrame(StreamFrameType.PING))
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
            lastGapAckNanos = nowNanos
            rebuiltSent()
            if (rebuiltReports.isNotEmpty()) {
                ackDueNanos = nowNanos + secondsToNanos(copyGapSeconds())
            }
        }

        var carriesData = false
        for (i in frames.indices) {
            val t = frames[i].type
            if (t == StreamFrameType.STREAM || t == StreamFrameType.DATAGRAM) {
                carriesData = true
                break
            }
        }
        val pktData = b.toByteArray()
        cfg.send(pktData)

        val copies = copiesFor(frames, pktData.size)
        if (copies > 0) {
            val gapNanos = secondsToNanos(copyGapSeconds())
            for (i in 1..copies) {
                val at = nowNanos + i.toLong() * gapNanos
                val lc = LaterCopy(at, pktData)
                var pos = laterCopies.size
                for (j in laterCopies.indices) {
                    if ((laterCopies[j].atNanos - at) > 0L) {
                        pos = j
                        break
                    }
                }
                laterCopies.add(pos, lc)
            }
        }

        if (frames.isEmpty()) {
            return true to false
        }

        pingDue = false
        lastSendAtNanos = nowNanos
        if (inflight == 0) {
            firstSentAtNanos = nowNanos
            deliveredAtNanos = nowNanos
        }
        val limited = appLimitedUntil > 0L || !carriesData || cc.mode == StreamBBR.Mode.PROBE_RTT
        val phase = if (copies > 0) StreamBBR.PHASE_UNCOUNTED else cc.phase(limited)
        val lastCopyAt = if (copies > 0) nowNanos + secondsToNanos(copies.toDouble() * copyGapSeconds()) else null
        val sp = SentPacket(
            pn = curPN,
            atNanos = nowNanos,
            size = pktData.size,
            frames = frames,
            delivered = delivered,
            deliveredAtNanos = deliveredAtNanos,
            firstSentAtNanos = firstSentAtNanos,
            appLimited = limited,
            phase = phase,
            copied = copies > 0,
            lastCopyAtNanos = lastCopyAt
        )
        unacked.add(sp)
        inflight += pktData.size
        lastElicitingNanos = nowNanos
        if (carriesData) {
            tailOnSent(sp, pktData, newData, nowNanos)
        }

        val rtt = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
        var rate = cc.pacingRate(rtt)
        if (burstLeft > 0) {
            rate = maxOf(rate, burstRate)
            burstLeft -= pktData.size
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

    private fun fill(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>) {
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

        val ss = allStreamsSnapshot()
        if (ss.isEmpty()) return
        val n = ss.size
        for (pass in 0 until 2) {
            val retxPass = (pass == 0)
            for (k in 0 until n) {
                val s = ss[Math.floorMod(pn + k.toLong(), n.toLong()).toInt()]
                if (maxPacket - b.size - StreamWireConstants.STREAM_FRAME_OVERHEAD <= 0) {
                    return
                }
                fillStream(s, b, maxPacket, frames, retxPass)
            }
        }
    }

    private fun fillStream(
        s: TsubasaStream,
        b: StreamByteBuf,
        maxPacket: Int,
        frames: MutableList<SentFrame>,
        retx: Boolean
    ) {
        s.withLock {
            if (s.resetSent || s.resetRecv) return@withLock
            if (s.local && !s.openSent) {
                val startLen = b.size
                StreamWireCodec.appendOpen(b, s.id, s.addr)
                if (b.size + StreamWireConstants.STREAM_FRAME_OVERHEAD < maxPacket) {
                    frames.add(SentFrame(type = StreamFrameType.OPEN, id = s.id))
                    s.openSent = true
                } else {
                    b.truncate(startLen)
                    return@withLock
                }
            }
            while (true) {
                val room = maxPacket - b.size - StreamWireConstants.STREAM_FRAME_OVERHEAD
                if (room <= 0) return@withLock

                var off: Long
                var n: Long
                var tries = 0
                var fin = false
                val fo = s.finOffLocked()

                if (retx) {
                    val r = s.retx.first
                    if (r != null) {
                        off = r.start
                        n = r.end - r.start
                        tries = s.retxTries.remove(off) ?: 0
                        if (uGT(n, room.toLong())) {
                            n = room.toLong()
                            if (tries > 0) {
                                s.retxTries[off + n] = tries
                            }
                        }
                        s.retx.remove(off, off + n)
                    } else if (s.writeClosed && !s.finSent && s.sendNext == fo && s.acked.covers(s.sendBase, fo)) {
                        off = fo
                        n = 0L
                        fin = true
                    } else {
                        return@withLock
                    }
                } else {
                    var end = fo
                    var limit = s.peerMax
                    if (uGT(connPeerMax, connSent)) {
                        val cl = s.sendNext + (connPeerMax - connSent)
                        if (uLT(cl, limit)) limit = cl
                    } else {
                        limit = s.sendNext
                    }
                    if (uGT(end, limit)) end = limit
                    if (uGE(s.sendNext, end)) {
                        if (s.writeClosed && !s.finSent && s.sendNext == fo) {
                            off = s.sendNext
                            n = 0L
                            fin = true
                        } else {
                            return@withLock
                        }
                    } else {
                        off = s.sendNext
                        val avail = end - s.sendNext
                        n = if (uLT(avail, room.toLong())) avail else room.toLong()
                        s.sendNext += n
                        connSent += n
                        newData = true
                    }
                }

                if (s.writeClosed && off + n == fo && !s.finAcked) {
                    fin = true
                }
                if (!s.hasLocked(off, n)) {
                    continue
                }
                StreamWireCodec.appendStreamHeader(b, s.id, off, n, fin)
                if (n > 0L) {
                    s.appendBytesLocked(b, off, n)
                }
                frames.add(SentFrame(type = StreamFrameType.STREAM, id = s.id, off = off, len = n, fin = fin, tries = tries))
                if (fin) {
                    s.finSent = true
                }
                if (n == 0L) return@withLock
            }
        }
    }

    private fun probeData(b: StreamByteBuf, maxPacket: Int, frames: MutableList<SentFrame>): Boolean {
        var idx = unackedHead
        while (idx < unacked.size) {
            val p = unacked[idx]
            idx += 1
            if (p == null) continue
            var added = false
            for (i in p.frames.indices) {
                val f = p.frames[i]
                if (f.type != StreamFrameType.STREAM) continue
                val s = streamFor(f.id) ?: continue
                s.withLock {
                    var probeOff = f.off
                    var probeLen = f.len
                    var ok = s.hasLocked(probeOff, probeLen) && !s.acked.covers(probeOff, probeOff + probeLen)
                    if (!ok && f.fin && !s.finAcked) {
                        probeOff = f.off + f.len
                        probeLen = 0L
                        ok = true
                    }
                    if (ok &&
                        !s.resetSent && !s.resetRecv &&
                        b.size + StreamWireConstants.STREAM_FRAME_OVERHEAD + probeLen.toInt() <= maxPacket
                    ) {
                        StreamWireCodec.appendStreamHeader(b, f.id, probeOff, probeLen, f.fin)
                        if (probeLen > 0L) {
                            s.appendBytesLocked(b, probeOff, probeLen)
                        }
                        frames.add(f.copy(off = probeOff, len = probeLen, tries = minOf(f.tries + 1, MAX_COPIES)))
                        added = true
                    }
                }
            }
            if (added) return true
        }
        return false
    }

    private fun resetStream(s: TsubasaStream, code: Int) {
        val already = s.withLock {
            val prev = s.resetSent
            s.resetSent = true
            prev
        }
        if (!already) {
            ctrl.addLast(CtrlFrame(type = StreamFrameType.RESET, id = s.id, code = code and 0xFF))
        }
        s.fail(StreamException.Reset(code and 0xFF))
    }

    private fun reap() {
        val snap = sharedLock.withLock {
            if (streams.isEmpty()) return
            streams.entries.map { it.key to it.value }
        }
        val toRemove = ArrayList<Pair<Long, Long>>()
        for ((id, s) in snap) {
            val (done, c) = s.withLock { s.finishedLocked() to s.consumedTotalLocked() }
            if (done) {
                toRemove.add(id to c)
            }
        }
        if (toRemove.isEmpty()) return
        var reapedConsumed = 0L
        sharedLock.withLock {
            for ((id, c) in toRemove) {
                if (streams.remove(id) != null) {
                    reapedConsumed += c
                }
            }
        }
        connConsumedBase += reapedConsumed
    }

    private fun publish() {
        val base = StreamStats(
            srttMs = srtt * 1000.0,
            minRttMs = minRTT * 1000.0,
            bandwidthBps = cc.bandwidth,
            cwnd = cc.cwnd(),
            inflight = inflight,
            streams = 0,
            tailRepairs = tailRepairsSent,
            tailRebuilt = tailRebuilt,
            lost = lostCount,
            ptos = ptoTotal,
            lossRate = if (cc.fateRuns > 0) cc.lossDown else -1.0
        )
        sharedLock.withLock {
            publishedStats = base.copy(streams = streams.size)
        }
    }

    // MARK: - Multi-Copy Retransmit Helpers

    private fun copyGapSeconds(): Double {
        val rtt = if (srtt > 0.0) srtt else cfg.initialRTTSeconds
        return minOf(maxOf(rtt / 16.0, 0.002), 0.020)
    }

    private fun sendCopies(nowNanos: Long) {
        var n = 0
        for (i in laterCopies.indices) {
            val lc = laterCopies[i]
            if ((lc.atNanos - nowNanos) > 0L) break
            cfg.send(lc.bytes)
            n += 1
        }
        if (n > 0) {
            laterCopies.subList(0, n).clear()
        }
    }

    internal fun copiesFor(frames: List<SentFrame>, size: Int): Int {
        copyCredit = minOf(copyCredit + size / COPY_SHARE, COPY_CREDIT_MAX)
        val want = packetCopies(frames)
        var got = 0
        while (got < want && copyCredit >= size) {
            copyCredit -= size
            got += 1
        }
        return got
    }

    private fun packetCopies(frames: List<SentFrame>): Int {
        var most = 0
        for (i in frames.indices) {
            val f = frames[i]
            if (f.type == StreamFrameType.STREAM && f.tries > most) {
                most = f.tries
            }
        }
        return maxOf(most - 1, 0)
    }

    // MARK: - Tail-FEC (bit-exact with `internal/stream/tail.go`)

    internal fun tailOnSent(p: SentPacket, bytes: ByteArray, fresh: Boolean, nowNanos: Long) {
        val pktPN = p.pn
        val r = tailRing[(pktPN and (TAIL_RING_SIZE - 1).toLong()).toInt()]
        r.pn = pktPN
        r.bytes = bytes
        r.sent = p
        tailPNs.addLast(pktPN)
        while (tailPNs.size > TAIL_MAX || uGE(pktPN - tailPNs.first(), TAIL_SPAN)) {
            tailPNs.removeFirst()
        }
        tailBudget = minOf(tailBudget + TAIL_BUDGET_SHARE * bytes.size.toDouble(), 64.0 * bytes.size.toDouble())
        if (!fresh) return
        tailDueNanos = null
        val sentAt = tailSentAtNanos
        if (sentAt != null) {
            val quarter = maxOf(srtt / 4.0, 0.002)
            if ((nowNanos - sentAt) * 1e-9 < quarter) {
                tailTau = minOf(2.0 * tailTau, quarter)
            }
            tailSentAtNanos = null
        }
    }

    internal fun tailOnFate(lost: Boolean) {
        val x = if (lost) 1.0 else 0.0
        if (tailLossSeen < LOSS_SPAN) {
            tailLossSeen += 1
        }
        tailLossEWMA += (x - tailLossEWMA) / tailLossSeen.toDouble()
    }

    internal fun tailUndoLost() {
        if (tailLossSeen > 0) {
            tailLossEWMA = maxOf(0.0, tailLossEWMA - 1.0 / tailLossSeen.toDouble())
        }
    }

    private fun tailOnIdle(nowNanos: Long) {
        if (cfg.tailRepair && tailPNs.isNotEmpty() && tailDueNanos == null) {
            tailDueNanos = nowNanos + secondsToNanos(tailTau)
        }
    }

    private fun tailOnTimer(nowNanos: Long, maxPacket: Int) {
        val due = tailDueNanos ?: return
        if ((nowNanos - due) < 0L) return
        tailDueNanos = null
        if (tailSentAtNanos != null) {
            tailTau = maxOf(tailTau / 2.0, TAIL_TAU_MIN_SEC)
        }
        if (tailPNs.isEmpty()) return
        var pns = LongArray(tailPNs.size) { tailPNs[it] }
        tailPNs.clear()
        if (tailLossEWMA < TAIL_MIN_LOSS) return

        val p = tailLossEWMA
        var e = 0
        for (num in pns) {
            val r = tailRing[(num and (TAIL_RING_SIZE - 1).toLong()).toInt()]
            val b = r.bytes
            if (r.pn != num || b == null) return
            e = maxOf(e, (b.size + 1) / 2 + FECConstants.SYM_OVERHEAD)
        }

        tailSmall = minOf(tailSmall + (nowNanos - tailSmallAtNanos) * 1e-9 * SMALL_PER_SEC, SMALL_PER_SEC)
        tailSmallAtNanos = nowNanos

        var k = pns.size
        var n = tailRepairsFor(p, k)
        if (k == 1 && 2 * e <= SMALL_PACKET_BYTES && tailSmall >= 1.0) {
            tailSmall -= 1.0
        } else {
            val afford = (tailBudget / (2.0 * (e + StreamWireConstants.REPAIR_HEADER).toDouble())).toInt()
            if (n > afford) {
                var lo = 0
                var hi = k - 1
                while (lo < hi) {
                    val mid = (lo + hi + 1) / 2
                    if (tailRepairsFor(p, mid) <= afford) {
                        lo = mid
                    } else {
                        hi = mid - 1
                    }
                }
                k = lo
            }
            if (k <= 0) return
            if (k < pns.size) {
                pns = pns.copyOfRange(pns.size - k, pns.size)
            }
            n = tailRepairsFor(p, k)
        }

        val first = pns[0]
        var bitmap = 0L
        val enc = FECEncoder()
        enc.mixed = true
        for (num in pns) {
            val r = tailRing[(num and (TAIL_RING_SIZE - 1).toLong()).toInt()]
            r.sent?.repairedAt = nowNanos
            reo.covered(num)
            val b = r.bytes ?: return
            bitmap = bitmap or (1L shl (num - first).toInt())
            val h = (b.size + 1) / 2
            enc.addSource(b.copyOfRange(0, h))
            enc.addSource(b.copyOfRange(h, b.size))
        }
        val sealed = enc.seal(2 * n)
        for (i in sealed.metas.indices) {
            pn += 1L
            val buf = StreamByteBuf(maxPacket)
            StreamWireCodec.appendUvarint(buf, pn)
            StreamWireCodec.appendRepair(buf, first, bitmap, sealed.metas[i].seed, sealed.coded[i])
            if (buf.size > maxPacket) continue
            tailBudget -= buf.size.toDouble()
            tailRepairsSent += 1L
            cfg.send(buf.toByteArray())
        }
        tailSentAtNanos = nowNanos
    }

    internal fun <T> runOnLoopForTest(block: () -> T): T =
        connExec.submit(java.util.concurrent.Callable { block() }).get()

    private fun tailOnRepair(f: StreamWireFrame, nowNanos: Long) {
        val k = f.max.countOneBits()
        if (k <= 0 || k > TAIL_MAX || f.data.isEmpty() || (f.max and 1L) == 0L) return
        var activeSet: TailSet? = null
        for (i in tailSets.indices) {
            val ts = tailSets[i]
            if (ts.first == f.off && ts.bitmap == f.max) {
                activeSet = ts
                break
            }
        }
        if (activeSet == null) {
            if (tailSets.size >= MAX_TAIL_SETS) {
                tailSets.removeAt(0)
            }
            activeSet = TailSet(f.off, f.max, f.data.size)
            tailSets.add(activeSet)
        }
        if (f.data.size != activeSet.e || activeSet.repairs.size >= 2 * k) return
        activeSet.repairs.add(TailRepair(f.seed, f.data))
        tailDecode(activeSet, nowNanos)
    }

    private fun tailOnData(pn: Long, nowNanos: Long) {
        val snapshot = tailSets.toList()
        for (s in snapshot) {
            if (s.repairs.isNotEmpty() && uGE(pn, s.first) && uLT(pn, s.first + TAIL_SPAN) &&
                (s.bitmap and (1L shl (pn - s.first).toInt())) != 0L
            ) {
                tailDecode(s, nowNanos)
            }
        }
    }

    private fun tailDecode(set: TailSet, nowNanos: Long) {
        val pns = set.covered()
        var missing = 0
        for (num in pns) {
            if (!recvd.contains(num)) {
                missing += 1
            } else {
                val r = recvRing[(num and (RECV_RING_SIZE - 1).toLong()).toInt()]
                if (r.pn != num || r.bytes == null) {
                    dropTailSet(set)
                    return
                }
            }
        }
        if (missing == 0) {
            dropTailSet(set)
            return
        }
        if (set.repairs.size < 2 * missing) return

        val dec = FECDecoder(maxGensInit = 1, maxBytesInit = 0)
        for (i in pns.indices) {
            val num = pns[i]
            if (!recvd.contains(num)) continue
            val b = recvRing[(num and (RECV_RING_SIZE - 1).toLong()).toInt()].bytes ?: continue
            val h = (b.size + 1) / 2
            dec.addSource(0L, 2 * i, b.copyOfRange(0, h))
            dec.addSource(0L, 2 * i + 1, b.copyOfRange(h, b.size))
        }

        val halves = HashMap<Int, Array<ByteArray?>>()
        for (r in set.repairs) {
            val meta = RepairMeta(0L, 2 * pns.size, set.e, r.seed, mixed = true)
            for (got in dec.addRepair(meta, r.coded)) {
                if (!got.reconstructed) continue
                val pair = halves.getOrPut(got.idx / 2) { arrayOfNulls(2) }
                pair[got.idx % 2] = got.payload
            }
        }

        var rebuiltCount = 0
        for (h in halves.values) {
            if (h[0] != null && h[1] != null) rebuiltCount += 1
        }
        if (rebuiltCount == missing) {
            dropTailSet(set)
        }
        for ((i, h) in halves) {
            val h0 = h[0] ?: continue
            val h1 = h[1] ?: continue
            tailRebuilt += 1L
            addRebuiltReport(pns[i])
            val full = ByteArray(h0.size + h1.size)
            System.arraycopy(h0, 0, full, 0, h0.size)
            System.arraycopy(h1, 0, full, h0.size, h1.size)
            onPacket(full, nowNanos)
        }
    }

    private fun dropTailSet(set: TailSet) {
        for (i in tailSets.indices) {
            if (tailSets[i] === set) {
                tailSets.removeAt(i)
                return
            }
        }
    }

    private fun addRebuiltReport(pn: Long) {
        for (i in rebuiltReports.indices) {
            val r = rebuiltReports[i]
            if (uGE(pn, r.first) && uLT(pn, r.first + 64L)) {
                r.bitmap = r.bitmap or (1L shl (pn - r.first).toInt())
                r.left = REBUILT_REPEAT
                return
            }
        }
        if (rebuiltReports.size >= MAX_REBUILT_REPS) {
            rebuiltReports.removeAt(0)
        }
        rebuiltReports.add(RebuiltReport(pn, 1L, REBUILT_REPEAT))
    }

    private fun rebuiltSent() {
        var i = 0
        while (i < rebuiltReports.size) {
            val r = rebuiltReports[i]
            r.left -= 1
            if (r.left <= 0) {
                rebuiltReports.removeAt(i)
            } else {
                i += 1
            }
        }
    }

    private fun onRebuilt(first: Long, bitmap: Long) {
        var idx = unackedHead
        while (idx < unacked.size) {
            val p = unacked[idx]
            idx += 1
            if (p == null) continue
            if (uLT(p.pn, first)) continue
            if (uGE(p.pn, first + 64L)) break
            if ((bitmap and (1L shl (p.pn - first).toInt())) != 0L) {
                p.rebuilt = true
            }
        }
    }
}

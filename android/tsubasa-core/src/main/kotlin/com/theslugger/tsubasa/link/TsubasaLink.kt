// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.MLKEM768
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaPacketHeader
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECDecoder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.RepairMeta
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.wire.AckPayload
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameException
import com.theslugger.tsubasa.wire.FrameType
import com.theslugger.tsubasa.wire.NackEntry
import com.theslugger.tsubasa.wire.ParsedFrame
import com.theslugger.tsubasa.wire.ProbeSpec
import com.theslugger.tsubasa.wire.Reassembler
import com.theslugger.tsubasa.wire.SizingParams
import com.theslugger.tsubasa.wire.SizingPolicy
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/** Application data offered before the post-quantum exchange finishes (`link.ErrNotReady`). */
class LinkNotReadyException : Exception("link: the post-quantum exchange has not finished")

/** Frame arrived under the wrong key phase on a CapPQ session (`link.ErrFirstKeys`). */
class LinkFirstKeysException : Exception("link: frame under the wrong keys for a post-quantum session")

sealed class LinkEvent {
    class Data(val payload: ByteArray, val seq: Long, val ordered: Boolean) : LinkEvent()
    class Stream(val token: Long, val data: ByteArray, val path: Int = 0) : LinkEvent()
    class ProbeReq(val gen: Long, val specs: List<ProbeSpec>) : LinkEvent()
    class Probe(val gen: Long, val size: Int) : LinkEvent()
    class ShapeCfg(val win: DropWindow, val maxWire: Int) : LinkEvent()
    class FecCfg(val redundancy: Int, val lossPPM: Int) : LinkEvent()
    class Nack(val entries: List<NackEntry>) : LinkEvent()
    class Reply(val wires: List<ByteArray>) : LinkEvent()
    class Carry(val carry: Int, val alone: Boolean = false, val few: Boolean = false) : LinkEvent()
    class Ports(val ports: IntArray) : LinkEvent()
    class Addrs(val addrs: List<String>, val six: Boolean) : LinkEvent()
    class Answer(val path: Int) : LinkEvent()
    class Reported(val path: Int) : LinkEvent()
    class Hops(val hops: List<HopStatus>) : LinkEvent()
    class Place(val inPlaceOf: ByteArray) : LinkEvent()
    class Keepalive(val token: Long = 0L) : LinkEvent()
}

data class HARQConfig(
    val deadlineMs: Long = 400L,
    val settleMs: Long = 50L,
    val tries: Int = 3,
    val keepBytes: Int = 4 * 1024 * 1024,
    val decodeMaxBytes: Int = 8 * 1024 * 1024,
    val share: Double = 0.5
)

/**
 * Thread-safe Wire Protocol v2 link binding sizing, framing, piggybacked TLV [LinkFields],
 * GF(256) FEC + HARQ (always emitting `0x08` repairs, never v1 `0x0C`), unified per-path
 * [PathEstimator], statistical `10^-6` failover, and AES-256-GCM AEAD session.
 */
class TsubasaLink(
    val session: TsubasaSession,
    win: DropWindow = DropWindow(),
    maxWire: Int = 1360,
    policy: SizingPolicy = SizingPolicy.AUTO
) {
    companion object {
        private const val FEC_MTU_RESERVE = (FrameCodec.FEC_REPAIR_HDR - FrameCodec.FEC_DATA_HDR) + FECConstants.SYM_OVERHEAD // 8
        private const val HARQ_KEEP_GENS = 512
        private const val HARQ_BURST = 256.0
        private const val HARQ_SPARE_PPM = 30000
        private const val HARQ_COPY_GAP_NANOS = 20_000_000L
        private const val HARQ_MIN_WAIT_SEC = 0.060
        private const val NACK_SCAN_MAX = 64
        private const val NACK_PER_FRAME = 32
        private const val WIDE_GEN = 128
        private const val BUSY_AT = 16.0
        private const val BUSY_FOR_NANOS = 2_000_000_000L
        const val REPORT_EVERY_NANOS = PathSet.REPORT_EVERY_NANOS // 250ms
        private const val REPORT_RESERVE_BYTES = 2 + FrameCodec.ACK_LEN + 2 // 41B

        // Two-step post-quantum KEM exchange constants (`link/pq.go`)
        private const val PQ_FRAME = TsubasaCrypto.HS_PAD_MIN - TsubasaCrypto.OVERHEAD // 100
        private const val PQ_FRAME_MAX = TsubasaCrypto.HS_PAD_MAX - TsubasaCrypto.OVERHEAD // 252
        private const val PQ_SYMBOL = PQ_FRAME - FrameCodec.KEM_HDR - 2 // 89
        private const val PQ_EXTRA = 8

        private fun pqPad(): Int = PQ_FRAME + Random.nextInt(PQ_FRAME_MAX - PQ_FRAME + 1)

        /** Matches Go `relay.pqWait(rtt)`: `clamp(rtt + rtt/4 + 20ms, 60ms, 1000ms)`. */
        fun pqWaitNanos(rttNanos: Long): Long {
            val raw = rttNanos + rttNanos / 4L + 20_000_000L
            return raw.coerceIn(60_000_000L, 1_000_000_000L)
        }

        private fun lossPPMToQ16(ppm: Int): Int {
            if (ppm <= 0) return 0
            if (ppm >= 1_000_000) return 0xFFFF
            return ((ppm.toLong() * 0xFFFFL + 500_000L) / 1_000_000L).toInt()
        }

        private fun lossQ16ToPPM(q16: Int): Int =
            ((q16.toLong() * 1_000_000L + 0x7FFFL) / 0xFFFFL).toInt()
    }

    private class RepairItem(
        val gen: Long,
        val k: Int,
        val e: Int,
        val seed: Long,
        val coded: ByteArray,
        val r: Int = 0
    )

    /** Last 8 stream tokens seen/sent (`link/link.go:tokens`). */
    private class TokenRing {
        private val lock = ReentrantLock()
        private val ring = LongArray(8)
        private var count = 0

        fun has(token: Long): Boolean = lock.withLock {
            for (i in 0 until count) {
                if (ring[i] == token) return@withLock true
            }
            false
        }

        fun add(token: Long) = lock.withLock {
            for (i in 0 until count) {
                if (ring[i] == token) return@withLock
            }
            val limit = minOf(count, ring.size - 1)
            for (i in limit downTo 1) {
                ring[i] = ring[i - 1]
            }
            ring[0] = token
            if (count < ring.size) count += 1
        }

        fun ending(lastByte: Int): Long? = lock.withLock {
            val target = lastByte and 0xFF
            for (i in 0 until count) {
                if ((ring[i].toInt() and 0xFF) == target) return@withLock ring[i]
            }
            null
        }
    }

    private class NackState {
        var tryNum = 0
        var sent = 0
        var lastNanos = System.nanoTime()
    }

    private class PathRecv {
        var high = 0L
        var highAtNanos = 0L
        var pkts = 0L
        var bytes = 0L
        var toldAtNanos = 0L
        var toldPkts = 0L
        var dataAtNanos = 0L
        val inTally = InboundTally()
    }

    private data class ParamsSnapshot(
        val params: SizingParams,
        val baseMaxWire: Int,
        val fecOn: Boolean,
        val obfsOverhead: Int
    )

    private val epochNanos = System.nanoTime()
    internal val estimators = Array(TsubasaCrypto.MAX_PATHS) { PathEstimator(epochNanosInit = epochNanos) }
    internal val pathSet = PathSet()
    internal val ctl = LinkFields()

    private val timed = AtomicBoolean(false)
    private val hsRttNanos = AtomicLong(0L)
    private val onReportCallbacks = CopyOnWriteArrayList<() -> Unit>()
    internal val shortFrames: Boolean =
        session.hasCapability(TsubasaCrypto.CAP_312) && !session.hasCapability(TsubasaCrypto.CAP_CARRY)
    private val saidTokens = TokenRing()
    private val heardTokens = TokenRing()
    private val peerSentSeq = AtomicLong(0L)
    private val vanishedLen = AtomicInteger(0)

    private val paramsLock = ReentrantLock()
    private var params: SizingParams
    private var baseMaxWire = maxWire
    private var fecOn = false
    private var obfsOverhead = 0

    private val sendLock = ReentrantLock()
    private var nextMsgID = 0
    private var sendSeq = 0L
    private var enc: FECEncoder? = null
    private var maxGen = 16
    private var redundancy = 1
    private var egressPPM = 0
    private var harqOn = false
    private var harq = HARQConfig()
    private val answered = HashMap<Long, Int>()
    private var harqTokens = 0.0
    private var nGensSealed = 0L
    private var nSourcesSealed = 0L
    private var nRepairsMade = 0L
    private var nAnswered = 0L
    private var sinceFlush = 0
    private var perFlush = 0.0
    @Volatile private var rest = false
    @Volatile private var wide = false

    private val decodeLock = ReentrantLock()
    private val reassembler = Reassembler()
    private var dec: FECDecoder? = null
    private val nacks = HashMap<Long, NackState>()

    private val recvLock = ReentrantLock()
    private val recvPaths = Array(TsubasaCrypto.MAX_PATHS) { PathRecv() }
    private var retoldMask = 0
    private var useGot = 0L
    private var useOf = 0L

    private class PQSender(blob: ByteArray, sourceKind: Int, repairKind: Int) {
        val n: Int = (blob.size + PQ_SYMBOL - 1) / PQ_SYMBOL
        private val frames: List<ByteArray>
        private var next = 0

        init {
            val padded = ByteArray(n * PQ_SYMBOL)
            System.arraycopy(blob, 0, padded, 0, blob.size)
            val enc = FECEncoder() // mixed = false, gen = 0
            val built = ArrayList<ByteArray>(2 * n + PQ_EXTRA)
            for (i in 0 until n) {
                val src = padded.copyOfRange(i * PQ_SYMBOL, (i + 1) * PQ_SYMBOL)
                enc.addSource(src)
                built.add(FrameCodec.buildKEM(sourceKind, n, i, 0L, src, pqPad()))
            }
            val sealed = enc.seal(n + PQ_EXTRA)
            for (i in sealed.metas.indices) {
                val m = sealed.metas[i]
                built.add(FrameCodec.buildKEM(repairKind, n, 0, m.seed, sealed.coded[i], pqPad()))
            }
            frames = built
        }

        fun take(count: Int): List<ByteArray> {
            val out = ArrayList<ByteArray>(count)
            for (k in 0 until count) {
                out.add(frames[next % frames.size])
                next += 1
            }
            return out
        }
    }

    private class PQReceiver(
        private val size: Int,
        private val sourceKind: Int,
        private val repairKind: Int
    ) {
        val n: Int = (size + PQ_SYMBOL - 1) / PQ_SYMBOL
        private val dec = FECDecoder(maxGensInit = 1)
        private val got = HashMap<Int, ByteArray>()
        private val seen = HashSet<Long>()

        fun add(f: ParsedFrame): Boolean {
            if (f.kemN != n || got.size == n) return got.size == n
            val recovered = when (f.kemKind) {
                sourceKind -> {
                    if (f.data.size != PQ_SYMBOL || f.kemIdx >= n || got.containsKey(f.kemIdx)) {
                        return false
                    }
                    dec.addSource(0L, f.kemIdx, f.data)
                }
                repairKind -> {
                    if (f.data.size != PQ_SYMBOL + 2) return false
                    seen.add(f.kemSeed)
                    dec.addRepair(RepairMeta(0L, n, f.data.size, f.kemSeed, mixed = false), f.data)
                }
                else -> emptyList()
            }
            for (rec in recovered) {
                if (rec.idx < n && rec.payload.size == PQ_SYMBOL) {
                    got[rec.idx] = rec.payload
                }
            }
            return got.size == n
        }

        fun held(): Int = if (got.size == n) n else minOf(got.size + seen.size, n - 1)

        fun blob(): ByteArray {
            val b = ByteArray(n * PQ_SYMBOL)
            for (i in 0 until n) {
                val sym = got[i] ?: continue
                System.arraycopy(sym, 0, b, i * PQ_SYMBOL, PQ_SYMBOL)
            }
            return b.copyOf(size)
        }
    }

    private class PQState {
        val lock = ReentrantLock()
        var initiator = false
        var dk: MLKEM768.DecapsulationKey? = null
        var key: ByteArray? = null
        var tryNum = 0
        var outSender: PQSender? = null
        var inRecv: PQReceiver? = null
        val done = AtomicBoolean(false)
        val confirmed = AtomicBoolean(false)
        var answered: HashSet<Int>? = null
        var failed: Throwable? = null
        @Volatile var lossless = false

        fun flight(): Int {
            val s = outSender ?: return 0
            return if (lossless) s.n else 2 * s.n + Random.nextInt(PQ_EXTRA / 2 + 1)
        }

        fun confirm() {
            if (confirmed.get()) return
            lock.withLock {
                if (done.get()) {
                    outSender = null
                    answered = null
                    confirmed.set(true)
                }
            }
        }
    }

    private val pq: PQState? = if (session.hasCapability(TsubasaCrypto.CAP_PQ) && !session.isUpgraded) PQState() else null

    private val counterLock = ReentrantLock()
    private var peerHARQ = false
    private var nDelivered = 0L
    private var nRecovered = 0L
    private var nRebuilt = 0L
    private var nNacks = 0L
    private var symbolsIn = 0L

    init {
        val p = SizingParams(
            overhead = session.overhead,
            dataHdr = FrameCodec.DATA_HDR,
            fragHdr = FrameCodec.FRAG_HDR,
            maxWire = maxWire,
            win = win,
            policy = policy
        )
        p.validate()
        this.params = p
        for (est in estimators) {
            est.sizes(maxWire)
        }
    }

    /** Returns a datagram length detected as passively vanished (`cc/lengths.go`), clearing it. */
    fun vanished(): Int = vanishedLen.getAndSet(0)

    fun pathBack(path: Int) {
        pathSet.pathBack(path)
    }

    /** Paths and `most` count eligible for multi-path stream striping (`StreamConn` v312). */
    fun streamPaths(): Pair<List<Pair<Int, PathEstimator>>, Int> {
        val (ids, most) = pathSet.streamPaths(session.hasCapability(TsubasaCrypto.CAP_312))
        val out = ArrayList<Pair<Int, PathEstimator>>(ids.size)
        for (id in ids) {
            out.add(id to estimators[id])
        }
        return out to most
    }

    val id: Long get() = session.id
    val isMultipath: Boolean get() = pathSet.isMultipath
    val isResting: Boolean get() = rest
    val isWide: Boolean get() = wide
    val isDue: Boolean get() = ctl.isDue
    val isAsking: Boolean get() = pathSet.isAsking(timed.get())
    val reportsEveryNanos: Long get() = ctl.reportsEveryNanos
    val secured: Boolean get() = session.isUpgraded
    val pqPending: Boolean get() = pq != null && !pq.done.get()

    fun pqErr(): Throwable? {
        val p = pq ?: return null
        return p.lock.withLock { p.failed }
    }

    /** Begins the two-step post-quantum exchange as initiator (`link.PQInitiate`). */
    fun pqInitiate(): List<ByteArray> {
        val p = pq ?: return emptyList()
        val frames = p.lock.withLock {
            if (p.initiator) {
                throw IllegalStateException("link: the post-quantum exchange was begun already")
            }
            val dk = MLKEM768.generateKey()
            val ek = dk.encapsulationKey().bytes()
            p.initiator = true
            p.dk = dk
            p.key = ek
            val sender = PQSender(ek, FrameCodec.KEM_KEY_SOURCE, FrameCodec.KEM_KEY_REPAIR)
            p.outSender = sender
            p.inRecv = PQReceiver(MLKEM768.CIPHERTEXT_SIZE, FrameCodec.KEM_CIPHER_SOURCE, FrameCodec.KEM_CIPHER_REPAIR)
            sender.take(p.flight())
        }
        return sealInitialFrames(frames)
    }

    /** Initiator retry timer tick (`link.PQTick`). */
    fun pqTick(): List<ByteArray> {
        val p = pq ?: return emptyList()
        val frames = p.lock.withLock {
            if (!p.initiator || p.done.get()) return emptyList()
            val list = ArrayList<ByteArray>()
            val held = p.inRecv?.held() ?: 0
            if (held == 0) {
                val out = p.outSender
                if (out != null) {
                    list.addAll(out.take((out.n + 1) / 2))
                }
            }
            p.tryNum = (p.tryNum + 1) and 0xFF
            list.add(FrameCodec.buildKEM(FrameCodec.KEM_HAVE, held, p.tryNum, 0L, ByteArray(0), pqPad()))
            list
        }
        return sealInitialFrames(frames)
    }

    private fun sealInitialFrames(frames: List<ByteArray>): List<ByteArray> =
        frames.map { session.sealInitial(it) }

    private fun pqHandle(f: ParsedFrame): List<ByteArray> {
        val p = pq ?: return emptyList()
        return p.lock.withLock {
            if (p.failed != null) return emptyList()
            when (f.kemKind) {
                FrameCodec.KEM_KEY_SOURCE, FrameCodec.KEM_KEY_REPAIR -> {
                    if (p.initiator || p.done.get()) return emptyList()
                    val recv = p.inRecv ?: PQReceiver(
                        MLKEM768.ENCAPSULATION_KEY_SIZE,
                        FrameCodec.KEM_KEY_SOURCE,
                        FrameCodec.KEM_KEY_REPAIR
                    ).also { p.inRecv = it }
                    if (!recv.add(f)) return emptyList()
                    val keyBytes = recv.blob()
                    val ek = try {
                        MLKEM768.EncapsulationKey.parse(keyBytes)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    }
                    val (shared, ct) = ek.encapsulate()
                    try {
                        session.upgrade(shared, keyBytes + ct)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    } finally {
                        shared.fill(0)
                    }
                    val sender = PQSender(ct, FrameCodec.KEM_CIPHER_SOURCE, FrameCodec.KEM_CIPHER_REPAIR)
                    p.outSender = sender
                    p.inRecv = null
                    p.answered = HashSet()
                    p.done.set(true)
                    sealInitialFrames(sender.take(p.flight()))
                }
                FrameCodec.KEM_HAVE -> {
                    val sender = p.outSender
                    val ans = p.answered
                    if (p.initiator || !p.done.get() || sender == null || ans == null || !ans.add(f.kemIdx)) {
                        return emptyList()
                    }
                    val missing = sender.n - f.kemN
                    if (missing <= 0) return emptyList()
                    sealInitialFrames(sender.take(missing + 2))
                }
                FrameCodec.KEM_CIPHER_SOURCE, FrameCodec.KEM_CIPHER_REPAIR -> {
                    val recv = p.inRecv
                    val dk = p.dk
                    val keyBytes = p.key
                    if (!p.initiator || p.done.get() || recv == null || dk == null || keyBytes == null) {
                        return emptyList()
                    }
                    if (!recv.add(f)) return emptyList()
                    val ct = recv.blob()
                    val shared = try {
                        dk.decapsulate(ct)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    }
                    try {
                        session.upgrade(shared, keyBytes + ct)
                    } catch (e: Throwable) {
                        p.failed = e
                        return emptyList()
                    } finally {
                        shared.fill(0)
                    }
                    dk.destroy()
                    p.dk = null
                    p.outSender = null
                    p.inRecv = null
                    p.done.set(true)
                    listOf(sealWith(pathSet.pick(), FrameCodec.buildNone(1), flags = 0, traffic = false))
                }
                else -> emptyList()
            }
        }
    }

    fun hasCapability(cap: Long): Boolean = session.hasCapability(cap)
    fun peerAnnounced(cap: Long): Boolean = session.peerAnnounced(cap)

    fun arrived(): Pair<Long, Long> {
        if (pathSet.isWatched) {
            return recvLock.withLock { useGot to useOf }
        }
        return session.arrived()
    }

    fun setHandshakeRTT(rttNanos: Long) {
        if (rttNanos <= 0L) return
        hsRttNanos.set(rttNanos)
        estimators[0].seed(rttNanos)
    }

    fun handshakeRTTNanos(): Long = hsRttNanos.get()

    fun setLossless(waitMostNanos: Long) {
        pq?.lossless = true
        pathSet.setLossless(waitMostNanos)
    }

    fun lateness(): Pair<Long, Long> = pathSet.lateness()

    fun seedLateness(late: Long, answers: Long) = pathSet.seedLateness(late, answers)

    /** Declares `FieldEvery` and enables sender-side timing & estimator accounting. */
    fun wantReports(everyNanos: Long = REPORT_EVERY_NANOS) {
        val changed = ctl.wantReports(everyNanos)
        if (changed != null) {
            pathSet.everyNanos.set(changed)
        }
        timed.set(true)
    }

    /** Registers a callback invoked when a non-STREAM-piggybacked `FieldReport` is processed. */
    fun onReport(callback: () -> Unit) {
        onReportCallbacks.add(callback)
    }

    fun reportNow(again: Boolean) {
        reportNow(path = -1, again = again)
    }

    /**
     * Marks paths with new arrivals since their last report (or repeats `retoldMask` when `again == true`)
     * so the next datagram carries `FieldReport` alongside the stream ACK.
     */
    fun reportNow(path: Int, again: Boolean) {
        if (ctl.reportsEveryNanos == 0L) return
        val news = recvLock.withLock {
            var mask = 0
            for (i in recvPaths.indices) {
                val rp = recvPaths[i]
                if (rp.pkts != rp.toldPkts) {
                    mask = mask or (1 shl i)
                }
            }
            if (again) {
                mask = mask or retoldMask
            } else {
                retoldMask = mask
            }
            mask
        }
        if (news != 0) {
            ctl.markOwed(news)
        }
    }

    /** Returns the [PathEstimator] for the steady path dedicated to `StreamConn`. */
    fun steadyEstimator(): PathEstimator = estimators[pathSet.pickSteady()]

    fun estimator(path: Int): PathEstimator = estimators[path]

    fun inheritRate(old: TsubasaLink) {
        var best: CCResume? = null
        for (est in old.estimators) {
            val r = est.retained()
            if (r != null && (best == null || r.bandwidth > best.bandwidth)) {
                best = r
            }
        }
        if (best != null) {
            steadyEstimator().resume(best)
        }
    }

    private fun streamHdr(token: Long): Int =
        if (shortFrames && token != 0L && heardTokens.has(token)) FrameCodec.STREAM_SHORT_HDR else FrameCodec.STREAM_HDR

    fun streamOverhead(token: Long = 0L): Int {
        val p = streamParams()
        return p.overhead + streamHdr(token)
    }

    private fun streamParams(): SizingParams = paramsLock.withLock {
        params.copy(
            maxWire = baseMaxWire,
            overhead = session.overhead + obfsOverhead,
            dataHdr = FrameCodec.STREAM_HDR
        )
    }

    /**
     * Largest stream-layer packet fitting one datagram, reserving 41 bytes (`2 + 37 + 2`)
     * whenever a `FieldReport` is owed so the report rides behind the STREAM frame.
     */
    fun maxStreamPayload(token: Long = 0L): Int {
        val p = streamParams()
        var top = p.maxWire
        if (p.win.isActive && p.win.hi >= top) {
            top = p.win.lo - 1
        }
        if (ctl.hasOwed) {
            top -= REPORT_RESERVE_BYTES
        }
        return maxOf(0, top - p.overhead - streamHdr(token))
    }

    private fun planned(p: SizingParams, shortHdr: Int, n: Int): Pair<List<com.theslugger.tsubasa.wire.SizingChunk>, Boolean> {
        val longHdr = p.dataHdr
        if (shortHdr < longHdr) {
            val sp = p.copy(dataHdr = shortHdr)
            val chunks = sp.plan(n)
            if (chunks.size != 1 || chunks[0].isFrag || chunks[0].padTo == shortHdr + n) {
                return chunks to true
            }
        }
        return p.plan(n) to false
    }

    /**
     * Seals a stream-layer packet onto `path` (defaults to `pickSteady()`), using `TypeStreamShort`
     * (`0x13`) once `Cap312` is active and the peer has used `token`, respecting the drop window
     * and piggybacking any owed `FieldReport` / declarations.
     */
    fun encodeStream(token: Long, packet: ByteArray, filler: Boolean = false, path: Int = pathSet.pickSteady()): ByteArray {
        if (pqPending) throw LinkNotReadyException()
        val p = streamParams()
        val (chunks, useShort) = planned(p, streamHdr(token), packet.size)
        if (chunks.size != 1 || chunks[0].isFrag) {
            throw FrameException("frame: stream packet of ${packet.size} B does not fit one datagram")
        }
        saidTokens.add(token)
        val plain = if (useShort) {
            FrameCodec.buildStreamShort(token, packet)
        } else {
            FrameCodec.buildStream(token, packet, chunks[0].padTo)
        }
        if (!filler && pathSet.isWatched) {
            pathSet.noteDataActivity()
        }
        return sealAs(path, plain, flags = 0, traffic = true, filler = filler)
    }

    fun isSilent(nowNanos: Long = System.nanoTime()): Boolean = pathSet.isSilent(nowNanos)
    fun allPathsDead(nowNanos: Long = System.nanoTime()): Boolean = pathSet.allPathsDead(nowNanos)

    fun ask(): List<ByteArray> = pathSet.openIDs().map { keepaliveOn(it) }

    fun answerTimeNanos(): Long {
        var w = 0L
        for (i in pathSet.openIDs()) {
            val (_, wi) = questionTerms(i)
            if (wi > w) w = wi
        }
        return w
    }

    fun currentParams(): SizingParams = paramsLock.withLock { params.copy() }

    private fun paramsSnap(): ParamsSnapshot = paramsLock.withLock {
        ParamsSnapshot(params.copy(), baseMaxWire, fecOn, obfsOverhead)
    }

    fun enableFEC(rawMaxGen: Int, rawRedundancy: Int) {
        val capMax = if (shortFrames) 256 else FECConstants.MAX_GEN_K
        val mg = if (rawMaxGen < 1) 8 else minOf(rawMaxGen, capMax)
        val red = maxOf(0, minOf(rawRedundancy, mg))
        val fecDataHdr = if (shortFrames) FrameCodec.FEC_DATA_SHORT_HDR else FrameCodec.FEC_DATA_HDR
        paramsLock.withLock {
            fecOn = true
            params.overhead = session.overhead + fecDataHdr + obfsOverhead
            params.maxWire = baseMaxWire - FEC_MTU_RESERVE
        }
        sendLock.withLock {
            enc = FECEncoder()
            maxGen = mg
            redundancy = red
        }
        decodeLock.withLock {
            dec = FECDecoder(maxGensInit = 64, maxBytesInit = 8 * 1024 * 1024)
        }
    }

    fun enableHARQ(cfg: HARQConfig = HARQConfig()) {
        val hasEnc = sendLock.withLock {
            val e = enc ?: return@withLock false
            harqOn = true
            harq = cfg
            e.setRetention(HARQ_KEEP_GENS, cfg.keepBytes, cfg.deadlineMs * 2L)
            answered.clear()
            harqTokens = HARQ_BURST
            true
        }
        if (!hasEnc) return
        decodeLock.withLock {
            dec?.setRetention(HARQ_KEEP_GENS, cfg.deadlineMs, cfg.decodeMaxBytes)
            nacks.clear()
        }
    }

    fun enableObfs(overhead: Int) {
        paramsLock.withLock {
            obfsOverhead = overhead
            params.overhead += overhead
        }
    }

    fun openPaths(n: Int) {
        if (pathSet.openPaths(n)) {
            wantReports(REPORT_EVERY_NANOS)
        }
    }

    fun openPath(): Int? {
        val p = pathSet.openOnePath { idx -> resetEstimatorAndRecv(idx) } ?: return null
        wantReports(REPORT_EVERY_NANOS)
        return p
    }

    fun pathMoved(path: Int) {
        pathSet.resetPath(path) { idx -> resetEstimatorAndRecv(idx) }
    }

    private fun resetEstimatorAndRecv(path: Int) {
        estimators[path].reset()
        for (j in estimators.indices) {
            if (j != path) estimators[j].mark(path)
        }
        recvLock.withLock {
            val rp = recvPaths[path]
            rp.inTally.reset()
            rp.dataAtNanos = 0L
        }
    }

    fun setCarry(n: Int) = pathSet.setCarry(n)

    fun setWindow(win: DropWindow, maxWireNew: Int) {
        paramsLock.withLock {
            val base = if (maxWireNew > 0) maxWireNew else baseMaxWire
            val np = params.copy(win = win, maxWire = if (fecOn) base - FEC_MTU_RESERVE else base)
            np.validate()
            baseMaxWire = base
            params = np
            for (est in estimators) est.sizes(base)
        }
    }

    fun setRedundancy(n: Int) {
        sendLock.withLock {
            redundancy = maxOf(0, minOf(n, maxGen))
        }
    }

    fun setEgressLoss(ppm: Int) {
        sendLock.withLock {
            egressPPM = ppm
        }
    }

    fun inheritFEC(old: TsubasaLink) {
        val (oldRed, oldPpm) = old.sendLock.withLock { old.redundancy to old.egressPPM }
        setRedundancy(oldRed)
        setEgressLoss(oldPpm)
        rest = old.rest
        wide = old.wide
    }

    private fun roomBehind(plainLen: Int): Int {
        val ps = paramsSnap()
        val ov = session.overhead + ps.obfsOverhead
        var room = ps.baseMaxWire - ov - plainLen - 2
        val win = ps.params.win
        if (win.isActive && ov + plainLen < win.lo) {
            room = minOf(room, win.lo - 1 - ov - plainLen - 2)
        }
        return room
    }

    private fun claimReportForPath(path: Int): AckPayload? = recvLock.withLock {
        val rp = recvPaths[path]
        if (rp.pkts <= 0L || !ctl.takeOwedBit(path)) return@withLock null
        val now = System.nanoTime()
        rp.toldAtNanos = now
        rp.toldPkts = rp.pkts
        val recvAt = maxOf(0L, (rp.highAtNanos - epochNanos) / 1000L)
        val hold = ((now - rp.highAtNanos) / 1000L).coerceIn(0L, 0xFFFF_FFFFL)
        AckPayload(
            path = path,
            ctr = rp.high,
            packets = rp.pkts,
            bytes = rp.bytes,
            recvAtMicros = recvAt,
            holdMicros = hold
        )
    }

    private fun seal(payload: ByteArray): ByteArray = sealOn(pathSet.pick(), payload)

    private fun sealOn(path: Int, payload: ByteArray): ByteArray =
        sealWith(path, payload, flags = 0, traffic = true)

    internal fun sealWith(path: Int, payload: ByteArray, flags: Int, traffic: Boolean): ByteArray {
        val ft = if (payload.isNotEmpty()) FrameType.canonical((payload[0].toInt() and FrameCodec.TYPE_BITS).toByte()) else null
        val carries = when (ft) {
            FrameType.DATA,
            FrameType.FRAG,
            FrameType.FEC_DATA,
            FrameType.FEC_REPAIR,
            FrameType.STREAM -> true
            else -> false
        }
        return sealAs(path, payload, flags, traffic, filler = !carries)
    }

    internal fun sealAs(path: Int, payload: ByteArray, flags: Int, traffic: Boolean, filler: Boolean): ByteArray {
        val isTimed = timed.get()
        val now = if (isTimed) System.nanoTime() else 0L
        var pl = payload
        if (traffic) {
            if ((ctl.owed.get() != 0 || ctl.due.get() != 0) && !pqPending) {
                val at = if (isTimed) now else System.nanoTime()
                val room = roomBehind(pl.size)
                if (room > 0) {
                    val fields = ctl.gather(path, at, room, alone = false, hsRttNanos = hsRttNanos.get()) { p ->
                        claimReportForPath(p)
                    }
                    if (fields.isNotEmpty()) {
                        pl = FrameCodec.joinFields(pl, fields)
                    }
                }
            }
        }
        val (wire, ctr) = if (flags != 0) {
            val copy = pl.copyOf()
            copy[0] = ((copy[0].toInt() and 0xFF) or flags).toByte()
            session.sealWithCounter(path, copy)
        } else {
            session.sealWithCounter(path, pl)
        }
        if (!isTimed) {
            if ((flags and FrameCodec.FLAG_WANT) != 0) {
                asked(path, System.nanoTime())
            }
            return wire
        }
        estimators[path].onSend(ctr, wire.size, now, filler = filler)
        if (traffic) {
            pathSet.noteSend(path, now)
        }
        if ((flags and FrameCodec.FLAG_WANT) != 0) {
            asked(path, now)
        }
        return wire
    }

    /**
     * Emits a standalone `FrameType.NONE` datagram carrying fields due on `path`, or `null` if none.
     */
    fun tellOn(path: Int): ByteArray? {
        if (pqPending) return null
        val ps = paramsSnap()
        val ov = session.overhead + ps.obfsOverhead
        val room = ps.baseMaxWire - ov - 1 - 2
        val fields = ctl.gather(path, System.nanoTime(), room, alone = true, hsRttNanos = hsRttNanos.get()) { p ->
            claimReportForPath(p)
        }
        if (fields.isEmpty()) return null
        val win = ps.params.win
        val n = ov + 1 + fields.size + 2
        val body = if (win.isActive && n >= win.lo && n <= win.hi) {
            FrameCodec.buildNone(1 + win.hi + 1 - n)
        } else {
            FrameCodec.buildNone(1)
        }
        return sealWith(path, FrameCodec.joinFields(body, fields), flags = 0, traffic = false)
    }

    /** Emits standalone `FrameType.NONE` datagrams for all owed reports or due declarations. */
    fun tell(): List<ByteArray> {
        val out = ArrayList<ByteArray>()
        var owedBits = ctl.owed.get()
        var path = 0
        while (owedBits != 0 && path < TsubasaCrypto.MAX_PATHS) {
            if ((owedBits and 1) != 0) {
                tellOn(path)?.let { out.add(it) }
            }
            owedBits = owedBits ushr 1
            path += 1
        }
        if (out.isNotEmpty()) return out
        if (ctl.hasDueNonReport(System.nanoTime())) {
            tellOn(pathSet.pick())?.let { out.add(it) }
        }
        return out
    }

    fun hasReceived(): Boolean = recvLock.withLock { recvPaths.any { it.pkts > 0L } }

    fun hasPendingFastWork(): Boolean {
        val hasSend = sendLock.withLock { (enc?.pending ?: 0) > 0 }
        if (hasSend) return true
        val hasDecode = decodeLock.withLock {
            nacks.isNotEmpty() || (dec?.shortfalls(1)?.isNotEmpty() == true)
        }
        if (hasDecode) return true
        return isDue || isAsking
    }

    fun minRTTSeconds(): Double {
        var m = 0.0
        for (id in pathSet.activeIDs()) {
            val r = estimators[id].minRTTSeconds()
            if (r > 0.0 && (m == 0.0 || r < m)) m = r
        }
        return m
    }

    fun lastRTTSeconds(): Double {
        val ids = pathSet.activeIDs()
        return if (ids.isEmpty()) 0.0 else estimators[ids[0]].lastRTTSeconds()
    }

    fun btlBwBytesPerSec(): Double {
        var sum = 0.0
        for (id in pathSet.activeIDs()) sum += estimators[id].btlBwBytesPerSec()
        return sum
    }

    private fun slowestRTTSeconds(): Double {
        var m = 0.0
        for (id in pathSet.activeIDs()) {
            val r = estimators[id].minRTTSeconds()
            if (r > m) m = r
        }
        return m
    }

    fun inboundLoss(): Double = decodeLock.withLock { dec?.loss() ?: 0.0 }
    fun inboundLossSample(): Pair<Double, Int> = decodeLock.withLock { dec?.lossSample() ?: (0.0 to 0) }
    fun peerGenerationSize(): Double = decodeLock.withLock { dec?.sourceK() ?: 0.0 }
    fun deliveryStats(): Pair<Long, Long> = counterLock.withLock { nDelivered to nRecovered }
    fun rebuiltCount(): Long = counterLock.withLock { nRebuilt }
    fun symbolsArrived(): Long = counterLock.withLock { symbolsIn }
    fun sentAtNanos(): Long = pathSet.sentAtNanos()

    data class RepairStats(val gens: Long, val sources: Long, val repairs: Long, val redundancy: Int, val answered: Long)
    fun repairStats(): RepairStats = sendLock.withLock {
        RepairStats(nGensSealed, nSourcesSealed, nRepairsMade, redundancy, nAnswered)
    }

    fun nackCount(): Long = counterLock.withLock { nNacks }

    fun pathsSnapshot(): List<PathStat> {
        val recvCounts = recvLock.withLock { LongArray(recvPaths.size) { recvPaths[it].pkts } }
        return pathSet.snapshot(estimators, recvCounts)
    }

    fun encode(app: ByteArray): List<ByteArray> {
        if (app.size > 0xFFFF) throw FrameException("frame: out of bounds")
        if (pqPending) throw LinkNotReadyException()
        if (pathSet.isWatched) pathSet.noteDataActivity()
        val ps = paramsSnap()
        val dataShortHdr = if (shortFrames) FrameCodec.DATA_SHORT_HDR else FrameCodec.DATA_HDR
        val (chunks, useShortData) = planned(ps.params, dataShortHdr, app.size)

        val seq: Long
        val msgID: Int
        sendLock.withLock {
            seq = sendSeq
            sendSeq = (sendSeq + 1L) and 0xFFFF_FFFFL
            if (chunks.size > 1 || (chunks.size == 1 && chunks[0].isFrag)) {
                msgID = nextMsgID
                nextMsgID = (nextMsgID + 1) and 0xFFFF
            } else {
                msgID = 0
            }
        }

        val inners = ArrayList<ByteArray>(chunks.size)
        if (chunks.size == 1 && !chunks[0].isFrag) {
            inners.add(
                if (useShortData) FrameCodec.buildDataShort(app, seq)
                else FrameCodec.buildData(app, seq, chunks[0].padTo)
            )
        } else {
            for (c in chunks) {
                inners.add(FrameCodec.buildFrag(msgID, seq, c.offset, app.size, app, c.offset, c.length, c.padTo))
            }
        }

        var useFec = ps.fecOn
        var limit = 0
        if (useFec) {
            sendLock.withLock {
                sinceFlush += inners.size
                if (wide) {
                    if (perFlush >= BUSY_AT) {
                        limit = maxOf(WIDE_GEN, maxGen)
                    } else if (rest) {
                        useFec = (enc?.pending ?: 0) > 0
                    }
                }
            }
        }

        if (!useFec) {
            return inners.map { seal(it) }
        }

        val plains = sendLock.withLock {
            val e = enc ?: return@withLock inners
            val genLimit = if (limit == 0) maxGen else limit
            val out = ArrayList<ByteArray>(inners.size + 1)
            for (f in inners) {
                val (g, idx) = e.addSource(f)
                out.add(
                    if (shortFrames && idx <= 0xFF) FrameCodec.buildFecDataShort(g, idx, f)
                    else FrameCodec.buildFecData(g, idx, f)
                )
                if (e.pending >= genLimit) {
                    val items = closeGenLocked(e)
                    for (it in items) out.add(buildRepairPlain(it, ps))
                }
            }
            out
        }
        return plains.map { seal(it) }
    }

    fun flush(): List<ByteArray> {
        val ps = paramsSnap()
        if (!ps.fecOn) return emptyList()
        val plains = sendLock.withLock {
            val e = enc ?: return@withLock emptyList<ByteArray>()
            perFlush += (sinceFlush.toDouble() - perFlush) / 4.0
            sinceFlush = 0
            if (harqOn) e.expire()
            val out = ArrayList<ByteArray>()
            if (e.pending > 0) {
                val items = closeGenLocked(e)
                for (it in items) out.add(buildRepairPlain(it, ps))
            }
            out
        }
        return plains.map { seal(it) }
    }

    /** Keepalive asking for an immediate `FieldReport` (`0x43 = KEEPALIVE | FLAG_WANT`). */
    fun keepalive(): ByteArray = keepaliveOn(pathSet.pick())

    fun keepaliveOn(path: Int): ByteArray =
        sealWith(path, FrameCodec.buildKeepalive(1), flags = FrameCodec.FLAG_WANT, traffic = true)

    fun keepaliveInPlaceOf(old: TsubasaLink): ByteArray {
        sayInPlaceOf(old)
        return keepalive()
    }

    fun pathProbes(nowNanos: Long = System.nanoTime()): List<ByteArray> {
        val (askPaths, probePaths) = pathSet.dueProbes(
            timed = timed.get(),
            estimators = estimators,
            questionWaitFor = { p -> questionTerms(p).second },
            nowNanos = nowNanos
        )
        if (askPaths.isEmpty() && probePaths.isEmpty()) return emptyList()
        val out = ArrayList<ByteArray>(askPaths.size + probePaths.size)
        for (p in askPaths) {
            out.add(keepaliveOn(p))
        }
        if (probePaths.isNotEmpty()) {
            val ka = FrameCodec.buildKeepalive(1)
            for (p in probePaths) {
                out.add(sealOn(p, ka))
            }
        }
        return out
    }

    // --- Declarations (Wire Protocol v2) ---

    fun askFEC(red: Int, lossPPM: Int, flagsRaw: Int): Boolean {
        var flags = flagsRaw
        if (sendLock.withLock { harqOn }) flags = flags or FrameCodec.FEC_CFG_HARQ
        val v = ByteArray(5)
        FrameCodec.putBE16(v, 0, red.coerceIn(0, 0xFFFF))
        FrameCodec.putBE16(v, 2, lossPPMToQ16(lossPPM))
        v[4] = (flags and 0xFF).toByte()
        return ctl.declare(FrameCodec.FIELD_FEC, v)
    }

    fun askShape(win: DropWindow, maxWire: Int): Boolean {
        val v = ByteArray(6)
        FrameCodec.putBE16(v, 0, win.lo.coerceIn(0, 0xFFFF))
        FrameCodec.putBE16(v, 2, win.hi.coerceIn(0, 0xFFFF))
        FrameCodec.putBE16(v, 4, maxWire.coerceIn(0, 0xFFFF))
        return ctl.declare(FrameCodec.FIELD_SHAPE, v)
    }

    fun sayCarry(carry: Int): Boolean =
        ctl.declare(FrameCodec.FIELD_CARRY, byteArrayOf(carry.coerceIn(0, 255).toByte()))

    fun sayPorts(ports: IntArray): Boolean {
        val n = minOf(ports.size, FrameCodec.MAX_PORTS)
        val v = ByteArray(2 * n)
        for (i in 0 until n) FrameCodec.putBE16(v, 2 * i, ports[i] and 0xFFFF)
        return ctl.declare(FrameCodec.FIELD_PORTS, v)
    }

    fun sayAddrs(cidrs: List<String>): Boolean {
        val v4 = ByteArrayOutputStream()
        val v6 = ByteArrayOutputStream()
        for (raw in cidrs) {
            val s = raw.trim()
            if (s.isEmpty()) continue
            val slash = s.indexOf('/')
            val ipStr = if (slash >= 0) s.substring(0, slash).trim() else s
            val bitsOpt = if (slash >= 0) s.substring(slash + 1).trim().toIntOrNull() else null
            val ipBytes = parseNumericIP(ipStr) ?: continue
            if (ipBytes.size == 4) {
                val bits = (bitsOpt ?: 32).coerceIn(0, 32)
                if (v4.size() + 5 <= 250) {
                    v4.write(ipBytes)
                    v4.write(bits)
                }
            } else if (ipBytes.size == 16) {
                val bits = (bitsOpt ?: 128).coerceIn(0, 128)
                if (v6.size() + 17 <= 238) {
                    v6.write(ipBytes)
                    v6.write(bits)
                }
            }
        }
        val c4 = ctl.declare(FrameCodec.FIELD_ADDRS4, v4.toByteArray())
        val c6 = ctl.declare(FrameCodec.FIELD_ADDRS6, v6.toByteArray())
        return c4 || c6
    }

    private fun parseNumericIP(ip: String): ByteArray? {
        if (ip.isEmpty()) return null
        if (!ip.contains(':')) {
            val parts = ip.split('.')
            if (parts.size != 4) return null
            val out = ByteArray(4)
            for (i in 0 until 4) {
                val n = parts[i].toIntOrNull() ?: return null
                if (n !in 0..255) return null
                out[i] = n.toByte()
            }
            return out
        }
        // Validate strict IPv6 literal characters so InetAddress.getByName never performs DNS.
        for (ch in ip) {
            val ok = ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F' || ch == ':' || ch == '.'
            if (!ok) return null
        }
        return try {
            val addr = InetAddress.getByName(ip)
            when (addr) {
                is Inet4Address -> addr.address
                is Inet6Address -> addr.address
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun sayInPlaceOf(old: TsubasaLink): Boolean {
        val moved = old.sealWith(old.pathSet.pick(), FrameCodec.buildKeepMoved(id), flags = 0, traffic = false)
        return ctl.declare(FrameCodec.FIELD_PLACE, moved)
    }

    fun encodeFecCfg(red: Int, lossPPM: Int): ByteArray? =
        if (askFEC(red, lossPPM, 0)) tellOn(pathSet.pick()) else null

    fun encodeFecWide(red: Int, lossPPM: Int): ByteArray? =
        if (askFEC(red, lossPPM, FrameCodec.FEC_CFG_WIDE)) tellOn(pathSet.pick()) else null

    fun encodeFecRest(red: Int): ByteArray? =
        if (askFEC(red, 0, FrameCodec.FEC_CFG_REST)) tellOn(pathSet.pick()) else null

    fun encodeFecKeep(least: Int, wideFlag: Boolean): ByteArray? {
        var flags = FrameCodec.FEC_CFG_KEEP
        if (wideFlag) flags = flags or FrameCodec.FEC_CFG_WIDE
        return if (askFEC(least, 0, flags)) tellOn(pathSet.pick()) else null
    }

    fun encodeShapeCfg(win: DropWindow, maxWire: Int): ByteArray? =
        if (askShape(win, maxWire)) tellOn(pathSet.pick()) else null

    fun encodePortsAsk(carry: Int): ByteArray? =
        if (sayCarry(carry)) tellOn(pathSet.pick()) else null

    fun encodeProbeReq(gen: Long, specs: List<ProbeSpec>): ByteArray =
        seal(FrameCodec.buildProbeReq(gen, specs))

    fun encodeProbe(gen: Long, targetWire: Int): ByteArray? {
        val tw = minOf(0xFFFF, targetWire)
        val ps = paramsSnap()
        val plain = tw - session.overhead - ps.obfsOverhead
        if (plain < 0) return null
        return sealWith(pathSet.pick(), FrameCodec.buildProbe(gen, tw, plain), flags = 0, traffic = false)
    }

    fun askHops(nowNanos: Long = System.nanoTime()): Boolean = ctl.askHops(nowNanos, hsRttNanos.get())
    fun setHopsFrom(fn: (() -> List<HopStatus>)?) = ctl.setHopsFrom(fn)

    fun answerNack(entries: List<NackEntry>): List<ByteArray> {
        val ps = paramsSnap()
        val plains = sendLock.withLock {
            if (!harqOn) return@withLock emptyList<ByteArray>()
            val e = enc ?: return@withLock emptyList<ByteArray>()
            val spare = if (egressPPM >= HARQ_SPARE_PPM) 1 else 0
            val out = ArrayList<ByteArray>()
            for (ent in entries) {
                if (ent.tryNum < (answered[ent.gen] ?: 0)) continue
                val k = e.keptSourceCount(ent.gen) ?: continue
                var n = k - ent.have + spare
                if (ent.tryNum > 0) n += 1
                if (n < 1) n = 1
                val budget = harqTokens.toInt()
                if (n > budget) n = budget
                if (n <= 0) break
                val res = e.moreRepairs(ent.gen, n)
                if (res.metas.isEmpty()) continue
                answered[ent.gen] = ent.tryNum + 1
                harqTokens -= res.metas.size.toDouble()
                nAnswered += res.metas.size.toLong()
                for (i in res.metas.indices) {
                    val m = res.metas[i]
                    out.add(buildRepairPlain(RepairItem(m.gen, m.k, m.e, m.seed, res.coded[i], m.r), ps))
                }
            }
            if (answered.size > HARQ_KEEP_GENS) {
                val it = answered.keys.iterator()
                while (it.hasNext()) {
                    if (e.keptSourceCount(it.next()) == null) it.remove()
                }
            }
            out
        }
        return plains.map { seal(it) }
    }

    fun nackScan(): List<ByteArray> {
        val (hOn, settleSec, tries) = sendLock.withLock { Triple(harqOn, harq.settleMs / 1000.0, harq.tries) }
        val pHarq = counterLock.withLock { peerHARQ }
        if (!hOn || !pHarq) return emptyList()

        val now = System.nanoTime()
        val waitSec = maxOf(HARQ_MIN_WAIT_SEC, 2.0 * slowestRTTSeconds())

        val entries = decodeLock.withLock {
            val d = dec ?: return@withLock emptyList<NackEntry>()
            d.expire()
            val short = d.shortfalls(NACK_SCAN_MAX)
            val (newest, _) = d.newestGen()
            val live = HashSet<Long>(short.size)
            val list = ArrayList<NackEntry>()

            for (s in short) {
                live.add(s.gen)
                if (((newest - s.gen) and 0xFFFF_FFFFL) < 2L && (s.unseen || s.idleSec < settleSec)) {
                    continue
                }
                val st = nacks.getOrPut(s.gen) { NackState() }
                if (st.sent == 1 && (now - st.lastNanos) < HARQ_COPY_GAP_NANOS) {
                    continue
                } else if (st.sent >= 2 && (now - st.lastNanos) * 1e-9 < waitSec) {
                    continue
                } else if (st.sent >= 2) {
                    st.tryNum += 1
                    st.sent = 0
                }
                if (st.tryNum >= tries) continue
                list.add(NackEntry(s.gen, s.have.coerceIn(0, 0xFFFF), st.tryNum))
                st.sent += 1
                st.lastNanos = now
            }
            val it = nacks.keys.iterator()
            while (it.hasNext()) {
                if (!live.contains(it.next())) it.remove()
            }
            list
        }

        if (entries.isEmpty()) return emptyList()
        counterLock.withLock { nNacks += entries.size.toLong() }

        val ps = paramsSnap()
        val out = ArrayList<ByteArray>()
        var idx = 0
        while (idx < entries.size) {
            val end = minOf(idx + NACK_PER_FRAME, entries.size)
            sealNack(entries.subList(idx, end), ps)?.let { out.add(it) }
            idx = end
        }
        return out
    }

    data class DecodedPacket(val events: List<LinkEvent>, val path: Int, val newest: Boolean)

    fun decode(wire: ByteArray): List<LinkEvent> = decodeOn(wire).events

    fun decodeOn(wire: ByteArray): DecodedPacket = decodeLock.withLock {
        val opened = session.openPacket(wire)
        val split = FrameCodec.splitFields(opened.plaintext)
        var parsed = try {
            FrameCodec.parse(split.body)
        } catch (e: FrameException) {
            null
        }
        if (parsed != null) {
            if (!expandShortLocked(parsed)) {
                parsed = null
            } else if (parsed.type == FrameType.STREAM) {
                heardTokens.add(parsed.token)
            }
        }
        val path = opened.header.path
        if (pq != null) {
            val isKEM = parsed != null && parsed.type == FrameType.KEM
            if (isKEM != !opened.header.upgraded) {
                throw LinkFirstKeysException()
            }
            if (isKEM) {
                val reply = pqHandle(parsed!!)
                return DecodedPacket(
                    if (reply.isNotEmpty()) listOf(LinkEvent.Reply(reply)) else emptyList(),
                    path = path,
                    newest = false
                )
            }
            pq.confirm()
        }
        var newest = false
        val now = System.nanoTime()

        if (wire.size >= session.headerSize) {
            val ctr = opened.ctr
            val isTraffic = when (parsed?.type) {
                FrameType.DATA,
                FrameType.FRAG,
                FrameType.FEC_DATA,
                FrameType.FEC_REPAIR,
                FrameType.STREAM -> true
                else -> false
            }
            val multi = pathSet.isWatched
            recvLock.withLock {
                val rp = recvPaths[path]
                var ahead = 0L
                if (rp.pkts == 0L || java.lang.Long.compareUnsigned(ctr, rp.high) > 0) {
                    ahead = if (rp.pkts > 0L) {
                        val curNum = TsubasaPacketHeader.parse(ctr).number
                        val prevNum = TsubasaPacketHeader.parse(rp.high).number
                        maxOf(0L, curNum - prevNum)
                    } else {
                        1L
                    }
                    rp.high = ctr
                    rp.highAtNanos = now
                    newest = true
                }
                rp.pkts += 1L
                rp.bytes += wire.size.toLong()
                val every = ctl.reportsEveryNanos
                // TypeNone NEVER sets owed on periodic interval (prevents idle ping-pong!).
                if (split.want || (every > 0L && parsed != null && parsed.type != FrameType.NONE &&
                        (rp.toldAtNanos == 0L || (now - rp.toldAtNanos) >= every))
                ) {
                    ctl.markOwed(1 shl path)
                }
                rp.inTally.add(TsubasaPacketHeader.parse(rp.high).number, rp.pkts, now)
                if (multi) {
                    if (isTraffic) rp.dataAtNanos = now
                    if (rp.dataAtNanos != 0L && (now - rp.dataAtNanos) < BUSY_FOR_NANOS) {
                        useGot += 1L
                        useOf += ahead
                    }
                }
            }
            if (pathSet.pathHeard(path)) {
                wantReports(REPORT_EVERY_NANOS)
            }
            if (isTraffic && multi) {
                pathSet.noteDataActivity(now)
            }
        }

        val frame = parsed ?: throw FrameException("frame: unknown or truncated")
        val evs = ArrayList<LinkEvent>(routeLocked(frame, path))
        if (split.fields.isNotEmpty() || split.want) {
            val toldRes = ctl.told(
                fields = split.fields,
                path = path,
                nowNanos = System.nanoTime(),
                wake = frame.type != FrameType.STREAM,
                onReport = { ack, ts, wake -> reported(ack, ts, wake) },
                onDeclared = { tag, body -> handleDeclared(tag, body) }
            )
            evs.addAll(toldRes.events)
            if (split.want || toldRes.fresh || (toldRes.repeat && frame.type == FrameType.NONE)) {
                evs.add(LinkEvent.Answer(path))
            }
        }
        DecodedPacket(evs, path, newest)
    }

    private fun nearU32(at: Long, last: Long, bits: Int): Long {
        val shift = 32 - bits
        val diff = (((last - at).toInt()) shl shift) shr shift
        return (at + diff.toLong()) and 0xFFFF_FFFFL
    }

    private fun expandShortLocked(f: ParsedFrame): Boolean {
        if (!f.short) return true
        return when (f.type) {
            FrameType.STREAM -> {
                val tok = saidTokens.ending(f.token.toInt()) ?: return false
                f.token = tok
                true
            }
            FrameType.DATA -> {
                f.seq = nearU32(peerSentSeq.get() and 0xFFFF_FFFFL, f.seq, 24)
                true
            }
            FrameType.FEC_DATA, FrameType.FEC_REPAIR -> {
                val d = dec
                if (d != null) {
                    val newest = d.newestGen().first
                    f.fecGen = nearU32(newest, f.fecGen, 16)
                    if (f.type == FrameType.FEC_REPAIR) {
                        f.fecSeed = FECEncoder.repairSeed(f.fecGen, f.fecIdx)
                    }
                }
                true
            }
            else -> true
        }
    }

    private fun cameSeq(seq: Long) {
        while (true) {
            val cur = peerSentSeq.get()
            val delta = ((seq + 1L) - cur).toInt().toLong()
            if (delta <= 0L) return
            if (peerSentSeq.compareAndSet(cur, cur + delta)) return
        }
    }

    private fun handleDeclared(tag: Int, v: ByteArray): List<LinkEvent> = when (tag) {
        FrameCodec.FIELD_FEC -> {
            if (v.size < 5) emptyList()
            else {
                val red = FrameCodec.readBE16(v, 0)
                val lossQ16 = FrameCodec.readBE16(v, 2)
                val flags = v[4].toInt() and 0xFF
                counterLock.withLock { peerHARQ = (flags and FrameCodec.FEC_CFG_HARQ) != 0 }
                rest = (flags and FrameCodec.FEC_CFG_REST) != 0
                wide = (flags and (FrameCodec.FEC_CFG_REST or FrameCodec.FEC_CFG_WIDE)) != 0
                if ((flags and FrameCodec.FEC_CFG_KEEP) != 0) {
                    sendLock.withLock {
                        if (redundancy < red) redundancy = minOf(red, maxGen)
                    }
                    emptyList()
                } else {
                    listOf(LinkEvent.FecCfg(red, lossQ16ToPPM(lossQ16)))
                }
            }
        }
        FrameCodec.FIELD_SHAPE -> {
            if (v.size < 6) emptyList()
            else listOf(
                LinkEvent.ShapeCfg(
                    win = DropWindow(FrameCodec.readBE16(v, 0), FrameCodec.readBE16(v, 2)),
                    maxWire = FrameCodec.readBE16(v, 4)
                )
            )
        }
        FrameCodec.FIELD_CARRY -> {
            if (v.isEmpty()) emptyList()
            else {
                val b = v[0].toInt() and 0xFF
                listOf(
                    LinkEvent.Carry(
                        carry = b and (FrameCodec.CARRY_ALONE or FrameCodec.CARRY_FEW).inv(),
                        alone = (b and FrameCodec.CARRY_ALONE) != 0,
                        few = (b and FrameCodec.CARRY_FEW) != 0
                    )
                )
            }
        }
        FrameCodec.FIELD_PORTS -> {
            val n = minOf(v.size / 2, FrameCodec.MAX_PORTS)
            val ports = IntArray(n) { i -> FrameCodec.readBE16(v, 2 * i) }
            listOf(LinkEvent.Ports(ports))
        }
        FrameCodec.FIELD_ADDRS4, FrameCodec.FIELD_ADDRS6 -> {
            val isSix = tag == FrameCodec.FIELD_ADDRS6
            val size = if (isSix) 16 else 4
            val addrs = ArrayList<String>()
            var off = 0
            while (off + size + 1 <= v.size) {
                val raw = v.copyOfRange(off, off + size)
                val bits = v[off + size].toInt() and 0xFF
                try {
                    val host = InetAddress.getByAddress(raw).hostAddress
                    if (host != null) addrs.add("$host/$bits")
                } catch (_: Exception) {}
                off += size + 1
            }
            listOf(LinkEvent.Addrs(addrs, isSix))
        }
        FrameCodec.FIELD_PLACE -> listOf(LinkEvent.Place(v.copyOf()))
        else -> emptyList()
    }

    private fun reported(a: AckPayload, nowNanos: Long, wake: Boolean) {
        if (a.path !in 0 until TsubasaCrypto.MAX_PATHS) return
        if (!timed.get()) {
            pathSet.clearAskedOnUntimedReport(a.path)
            return
        }
        val est = estimators[a.path]
        if (pathSet.wasDead(a.path, nowNanos)) {
            est.skipOutage()
        }
        val by = PathSet.answerTimeNanos(est.view())
        val sampled = est.rttSamples()
        val num = TsubasaPacketHeader.parse(a.ctr).number
        val sample = est.onAck(
            PathEstimator.AckReport(a.ctr, num, a.packets, a.bytes, a.recvAtMicros, a.holdMicros),
            nowNanos
        )
        if (sample.vanished > 0) {
            vanishedLen.set(sample.vanished)
        }
        if (pathSet.lossless && est.rttSamples() > sampled) {
            pathSet.noteLosslessAnswer(a.path, sampled > 0L && est.lastRTTNanos() > by)
        }
        pathSet.pathAcked(a.path, estimators, nowNanos)
        if (wake && onReportCallbacks.isNotEmpty()) {
            for (cb in onReportCallbacks) cb()
        }
    }

    private fun asked(path: Int, nowNanos: Long) {
        val (need, waitNanos) = questionTerms(path)
        pathSet.recordAsked(path, need, waitNanos, nowNanos)
    }

    internal fun questionTerms(i: Int): Pair<Int, Long> {
        val open = BooleanArray(TsubasaCrypto.MAX_PATHS)
        pathSet.lock.withLock {
            for (j in open.indices) open[j] = pathSet.send[j].open
        }
        val outWay = PathSet.Way()
        for (j in estimators.indices) {
            val (loss, _) = estimators[j].loss()
            val n = estimators[j].lossSamples()
            outWay.add(j == i, open[j], loss * n, n)
        }
        val backWay = PathSet.Way()
        recvLock.withLock {
            for (j in recvPaths.indices) {
                val res = recvPaths[j].inTally.loss()
                backWay.add(j == i, open[j], res.loss * res.n, res.n)
            }
        }
        val need = when {
            pathSet.lossless -> {
                val (late, answers) = pathSet.lock.withLock {
                    pathSet.send[i].late to pathSet.send[i].answers
                }
                PathSet.lateToDeath(late, answers)
            }
            !timed.get() -> PathSet.questionsToDeath(backWay, backWay)
            else -> PathSet.questionsToDeath(outWay, backWay)
        }
        val v = estimators[i].view()
        val waitNanos = if (v.srttNanos > 0L) {
            PathSet.answerTimeNanos(v)
        } else {
            maxOf(ctl.retellNanos(1, hsRttNanos.get()), 20_000_000L)
        }
        return need to waitNanos
    }

    private fun routeLocked(f: ParsedFrame, path: Int): List<LinkEvent> = when (f.type) {
        FrameType.NONE -> emptyList()
        FrameType.DATA, FrameType.FRAG -> {
            val evs = routeDataLocked(f)
            tally(evs, false)
            evs
        }
        FrameType.PROBE_REQ -> listOf(LinkEvent.ProbeReq(f.gen, f.specs))
        FrameType.PROBE -> listOf(LinkEvent.Probe(f.gen, f.probeSize))
        FrameType.NACK -> listOf(LinkEvent.Nack(f.nacks))
        FrameType.KEEPALIVE -> listOf(LinkEvent.Keepalive(if (f.keep == FrameCodec.KEEP_MOVED) f.token else 0L))
        FrameType.FEC_DATA -> {
            val d = dec
            if (d == null) {
                val evs = routeInnerLocked(f.data)
                tally(evs, false)
                evs
            } else if (f.fecIdx >= FECConstants.MAX_GEN_K) {
                emptyList()
            } else {
                counterLock.withLock { symbolsIn += 1L }
                val out = ArrayList<LinkEvent>()
                for (r in d.addSource(f.fecGen, f.fecIdx, f.data)) {
                    val evs = routeInnerLocked(r.payload)
                    tally(evs, r.reconstructed)
                    out.addAll(evs)
                }
                out
            }
        }
        FrameType.FEC_REPAIR -> {
            val d = dec
            if (d == null || f.fecK > FECConstants.MAX_GEN_K) {
                emptyList()
            } else {
                counterLock.withLock { symbolsIn += 1L }
                val meta = RepairMeta(f.fecGen, f.fecK, f.fecE, f.fecSeed)
                val out = ArrayList<LinkEvent>()
                for (r in d.addRepair(meta, f.data)) {
                    val evs = routeInnerLocked(r.payload)
                    tally(evs, r.reconstructed)
                    out.addAll(evs)
                }
                out
            }
        }
        FrameType.STREAM -> listOf(LinkEvent.Stream(f.token, f.data, path))
        FrameType.KEM -> emptyList()
        FrameType.STREAM_SHORT, FrameType.DATA_SHORT, FrameType.FEC_DATA_SHORT, FrameType.FEC_REPAIR_SHORT -> emptyList()
    }

    private fun routeDataLocked(f: ParsedFrame): List<LinkEvent> {
        cameSeq(f.seq)
        return when (f.type) {
            FrameType.DATA -> listOf(LinkEvent.Data(f.data, f.seq, true))
            FrameType.FRAG -> {
                val msg = reassembler.push(f)
                if (msg != null) listOf(LinkEvent.Data(msg, f.seq, true)) else emptyList()
            }
            else -> emptyList()
        }
    }

    private fun routeInnerLocked(inner: ByteArray): List<LinkEvent> {
        val f = try {
            FrameCodec.parse(inner)
        } catch (_: Exception) {
            return emptyList()
        }
        if (!expandShortLocked(f)) return emptyList()
        return routeDataLocked(f)
    }

    private fun tally(evs: List<LinkEvent>, reconstructed: Boolean) {
        var count = 0L
        for (ev in evs) {
            if (ev is LinkEvent.Data) count += 1L
        }
        if (count > 0L || reconstructed) {
            counterLock.withLock {
                if (reconstructed) nRebuilt += 1L
                nDelivered += count
                if (reconstructed) nRecovered += count
            }
        }
    }

    private fun closeGenLocked(e: FECEncoder): List<RepairItem> {
        val k = e.pending
        val res = e.seal(redundancy)
        if (harqOn) {
            harqTokens = minOf(HARQ_BURST, harqTokens + harq.share * k.toDouble())
        }
        if (res.metas.isEmpty()) return emptyList()
        nGensSealed += 1L
        nSourcesSealed += k.toLong()
        nRepairsMade += res.metas.size.toLong()
        return res.metas.indices.map { i ->
            val m = res.metas[i]
            RepairItem(m.gen, m.k, m.e, m.seed, res.coded[i], m.r)
        }
    }

    private fun buildRepairPlain(item: RepairItem, ps: ParamsSnapshot): ByteArray {
        val rp = SizingParams(
            overhead = session.overhead + ps.obfsOverhead,
            dataHdr = FrameCodec.FEC_REPAIR_HDR,
            fragHdr = FrameCodec.FEC_REPAIR_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        val shortHdr = if (shortFrames && item.r <= 0xFF && item.k <= 256) FrameCodec.FEC_REPAIR_SHORT_HDR else FrameCodec.FEC_REPAIR_HDR
        try {
            val (plan, useShort) = planned(rp, shortHdr, item.e)
            if (useShort) {
                return FrameCodec.buildFecRepairShort(item.gen, item.k, item.r, item.coded)
            }
            val padTo = if (plan.size == 1) plan[0].padTo else FrameCodec.FEC_REPAIR_HDR + item.e
            return FrameCodec.buildFecRepair(item.gen, item.k, item.e, item.seed, item.coded, padTo)
        } catch (_: Exception) {
            return FrameCodec.buildFecRepair(item.gen, item.k, item.e, item.seed, item.coded, FrameCodec.FEC_REPAIR_HDR + item.e)
        }
    }

    private fun sealNack(entries: List<NackEntry>, ps: ParamsSnapshot): ByteArray? {
        val payload = FrameCodec.NACK_ENTRY_LEN * entries.size
        val rp = SizingParams(
            overhead = session.overhead + ps.obfsOverhead,
            dataHdr = FrameCodec.NACK_HDR,
            fragHdr = FrameCodec.NACK_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        var padTo = FrameCodec.NACK_HDR + payload
        try {
            val plan = rp.plan(payload)
            if (plan.size == 1) padTo = plan[0].padTo
        } catch (_: Exception) {
        }
        val pl = try {
            FrameCodec.buildNack(entries, padTo)
        } catch (_: Exception) {
            return null
        }
        return seal(pl)
    }
}

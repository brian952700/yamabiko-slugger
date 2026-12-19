package com.theslugger.tsubasa.link

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaPacketHeader
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECDecoder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.RepairMeta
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
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

sealed class LinkEvent {
    class Data(val payload: ByteArray, val seq: Long, val ordered: Boolean) : LinkEvent()
    class Stream(val token: Long, val data: ByteArray) : LinkEvent()
    class ProbeReq(val gen: Long, val specs: List<ProbeSpec>) : LinkEvent()
    class Probe(val gen: Long, val size: Int) : LinkEvent()
    class ShapeCfg(val win: DropWindow, val maxWire: Int) : LinkEvent()
    class FecCfg(val redundancy: Int, val lossPPM: Int) : LinkEvent()
    class Nack(val entries: List<NackEntry>) : LinkEvent()
    class Ack(val path: Int) : LinkEvent()
    class PortsAsk(val carry: Int) : LinkEvent()
    class Ports(val ports: IntArray) : LinkEvent()
    object Keepalive : LinkEvent()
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
 * Thread-safe protocol link binding sizing, framing, GF(256) FEC + HARQ,
 * multi-path RTT/loss tracking, and AES-256-GCM AEAD session.
 */
class TsubasaLink(
    val session: TsubasaSession,
    win: DropWindow = DropWindow(),
    maxWire: Int = 1360,
    policy: SizingPolicy = SizingPolicy.AUTO
) {
    companion object {
        private const val FEC_MTU_RESERVE = (FrameCodec.FEC_REPAIR_HDR - FrameCodec.FEC_DATA_HDR) + FECConstants.SYM_OVERHEAD // 8
        private const val EMBED_LOSS_THRESHOLD_PPM = 3000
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
        val coded: ByteArray
    )

    private class NackState {
        var tryNum = 0
        var sent = 0
        var lastNanos = System.nanoTime()
    }

    private class PathRecv {
        var high = 0L
        var highAtNanos = System.nanoTime()
        var pkts = 0L
        var bytes = 0L
        var dataAtNanos = 0L
        var owed = false
    }

    private data class ParamsSnapshot(
        val params: SizingParams,
        val baseMaxWire: Int,
        val fecOn: Boolean,
        val obfsOverhead: Int
    )

    private val epochNanos = System.nanoTime()
    private val estimators = Array(TsubasaCrypto.MAX_PATHS) { PathEstimator(minLossPackets = 20.0) }
    private val pathSet = PathSet()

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
    private val pendingRepairs = ArrayDeque<RepairItem>()
    private var embedFEC = false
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
    private var useGot = 0L
    private var useOf = 0L

    private val counterLock = ReentrantLock()
    private var acksOn = false
    private var peerHARQ = false
    private var nDelivered = 0L
    private var nRecovered = 0L
    private var nNacks = 0L

    init {
        val p = SizingParams(
            overhead = TsubasaCrypto.OVERHEAD,
            dataHdr = FrameCodec.DATA_HDR,
            fragHdr = FrameCodec.FRAG_HDR,
            maxWire = maxWire,
            win = win,
            policy = policy
        )
        p.validate()
        this.params = p
    }

    val id: Long get() = session.id
    val isMultipath: Boolean get() = pathSet.isMultipath
    val isResting: Boolean get() = rest
    val isWide: Boolean get() = wide

    fun hasCapability(cap: Long): Boolean = session.hasCapability(cap)

    fun peerAnnounced(cap: Long): Boolean = session.peerAnnounced(cap)

    fun arrived(): Pair<Long, Long> {
        if (pathSet.isMultipath) {
            return recvLock.withLock { useGot to useOf }
        }
        return session.arrived()
    }

    fun streamOverhead(): Int {
        val p = streamParams()
        return p.overhead + FrameCodec.STREAM_HDR
    }

    private fun streamParams(): SizingParams = paramsLock.withLock {
        params.copy(
            maxWire = baseMaxWire,
            overhead = TsubasaCrypto.OVERHEAD + obfsOverhead,
            dataHdr = FrameCodec.STREAM_HDR
        )
    }

    fun maxStreamPayload(): Int {
        val p = streamParams()
        var top = p.maxWire
        if (p.win.isActive && p.win.hi >= top) {
            top = p.win.lo - 1
        }
        return maxOf(0, top - p.overhead - FrameCodec.STREAM_HDR)
    }

    /**
     * Seals a stream-layer packet onto the steady single path, bypassing FEC/reordering
     * while respecting the calibrated forbidden drop-window.
     */
    fun encodeStream(token: Long, packet: ByteArray): ByteArray {
        val p = streamParams()
        val chunks = p.plan(packet.size)
        if (chunks.size != 1 || chunks[0].isFrag) {
            throw FrameException("frame: out of bounds")
        }
        val plain = FrameCodec.buildStream(token, packet, chunks[0].padTo)
        pathSet.noteDataActivity()
        return sealOn(pathSet.pickSteady(), plain)
    }

    /**
     * Seals a stream-layer packet onto [path] (when open and responsive, else steady path)
     * for 4-path per-flow StreamConn sharding.
     */
    fun encodeStreamOn(path: Int, token: Long, packet: ByteArray): ByteArray {
        val p = streamParams()
        val chunks = p.plan(packet.size)
        if (chunks.size != 1 || chunks[0].isFrag) {
            throw FrameException("frame: out of bounds")
        }
        val plain = FrameCodec.buildStream(token, packet, chunks[0].padTo)
        val now = System.nanoTime()
        pathSet.noteDataActivity(now)
        val target = pathSet.resolveStreamPath(path, now)
        return sealOn(target, plain)
    }

    fun allPathsDead(): Boolean = pathSet.allPathsDead()

    fun currentParams(): SizingParams = paramsLock.withLock { params.copy() }

    private fun paramsSnap(): ParamsSnapshot = paramsLock.withLock {
        ParamsSnapshot(params.copy(), baseMaxWire, fecOn, obfsOverhead)
    }

    fun enableFEC(rawMaxGen: Int, rawRedundancy: Int) {
        val mg = if (rawMaxGen < 1) 8 else minOf(rawMaxGen, FECConstants.MAX_GEN_K)
        val red = maxOf(0, minOf(rawRedundancy, mg))
        paramsLock.withLock {
            fecOn = true
            params.overhead = TsubasaCrypto.OVERHEAD + FrameCodec.FEC_DATA_HDR + obfsOverhead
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
        pathSet.openPaths(n)
        if (n > 1) enableAcks()
    }

    fun enableAcks() = counterLock.withLock { acksOn = true }

    fun setWindow(win: DropWindow, maxWireNew: Int) {
        paramsLock.withLock {
            val base = if (maxWireNew > 0) maxWireNew else baseMaxWire
            val np = params.copy(win = win, maxWire = if (fecOn) base - FEC_MTU_RESERVE else base)
            np.validate()
            baseMaxWire = base
            params = np
        }
    }

    fun setRedundancy(n: Int) {
        sendLock.withLock {
            redundancy = maxOf(0, minOf(n, maxGen))
        }
    }

    fun setEgressLoss(ppm: Int) {
        sendLock.withLock {
            embedFEC = ppm > EMBED_LOSS_THRESHOLD_PPM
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

    private fun seal(payload: ByteArray): ByteArray = sealOn(pathSet.pick(), payload)

    private fun sealOn(path: Int, payload: ByteArray): ByteArray {
        val wire = session.seal(path, payload)
        val now = System.nanoTime()
        var ctr = 0L
        for (i in 0 until 8) {
            ctr = (ctr shl 8) or (wire[4 + i].toLong() and 0xFFL)
        }
        estimators[path].onSend(ctr, wire.size, now)
        if (payload.isNotEmpty() && payload[0] != FrameType.ACK.code) {
            val isData = when (payload[0]) {
                FrameType.DATA.code,
                FrameType.FRAG.code,
                FrameType.FEC_DATA.code,
                FrameType.FEC_DATA_R.code,
                FrameType.FEC_REPAIR.code,
                FrameType.STREAM.code -> true
                else -> false
            }
            pathSet.noteSend(path, now, isData)
        }
        return wire
    }

    fun hasReceived(): Boolean = recvLock.withLock { recvPaths.any { it.pkts > 0L } }

    fun hasOwedAcks(): Boolean {
        if (!counterLock.withLock { acksOn }) return false
        return recvLock.withLock { recvPaths.any { it.owed } }
    }

    fun hasPendingFastWork(): Boolean {
        val hasSend = sendLock.withLock {
            (enc?.pending ?: 0) > 0 || pendingRepairs.isNotEmpty()
        }
        if (hasSend) return true
        val hasDecode = decodeLock.withLock {
            nacks.isNotEmpty() || (dec?.shortfalls(1)?.isNotEmpty() == true)
        }
        if (hasDecode) return true
        return hasOwedAcks()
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
        pathSet.noteDataActivity()
        val ps = paramsSnap()
        val chunks = ps.params.plan(app.size)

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
            inners.add(FrameCodec.buildData(app, seq, chunks[0].padTo))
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
                val embedded = tryEmbedPlainLocked(g, idx, f, ps)
                if (embedded != null) {
                    out.add(embedded)
                } else {
                    out.add(FrameCodec.buildFecData(g, idx, f))
                }
                if (e.pending >= genLimit) {
                    val items = closeGenLocked(e)
                    out.addAll(dispatchRepairPlainsLocked(items, ps))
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
                out.addAll(dispatchRepairPlainsLocked(items, ps))
            }
            while (pendingRepairs.isNotEmpty()) {
                out.add(buildRepairPlain(pendingRepairs.removeFirst(), ps))
            }
            out
        }
        return plains.map { seal(it) }
    }

    fun keepalive(): ByteArray = seal(FrameCodec.buildKeepalive(1))

    fun encodeAcks(): List<ByteArray> {
        if (!counterLock.withLock { acksOn }) return emptyList()
        val now = System.nanoTime()
        val acks = recvLock.withLock {
            val list = ArrayList<com.theslugger.tsubasa.wire.AckPayload>()
            for (i in recvPaths.indices) {
                val rp = recvPaths[i]
                if (!rp.owed) continue
                rp.owed = false
                val recvAt = maxOf(0L, (rp.highAtNanos - epochNanos) / 1000L)
                val hold = maxOf(0L, minOf(0xFFFF_FFFFL, (now - rp.highAtNanos) / 1000L))
                list.add(
                    com.theslugger.tsubasa.wire.AckPayload(
                        path = i,
                        ctr = rp.high,
                        packets = rp.pkts,
                        bytes = rp.bytes,
                        recvAtMicros = recvAt,
                        holdMicros = hold
                    )
                )
            }
            list
        }
        return acks.map { sealOn(it.path, FrameCodec.buildAck(it)) }
    }

    fun pathProbes(): List<ByteArray> {
        val due = pathSet.dueProbes(estimators)
        if (due.isEmpty()) return emptyList()
        val ka = FrameCodec.buildKeepalive(1)
        return due.map { sealOn(it, ka) }
    }

    fun encodeFecCfg(red: Int, lossPPM: Int): ByteArray {
        val harqFlag = if (sendLock.withLock { harqOn }) FrameCodec.FEC_CFG_HARQ else 0
        val clamped = maxOf(0, minOf(0xFFFF, red))
        return seal(FrameCodec.buildFecCfg(clamped, lossPPMToQ16(lossPPM), harqFlag))
    }

    fun encodeFecWide(red: Int, lossPPM: Int): ByteArray {
        var flags = FrameCodec.FEC_CFG_WIDE
        if (sendLock.withLock { harqOn }) flags = flags or FrameCodec.FEC_CFG_HARQ
        val clamped = maxOf(0, minOf(0xFFFF, red))
        return seal(FrameCodec.buildFecCfg(clamped, lossPPMToQ16(lossPPM), flags))
    }

    fun encodeFecRest(red: Int): ByteArray {
        var flags = FrameCodec.FEC_CFG_REST
        if (sendLock.withLock { harqOn }) flags = flags or FrameCodec.FEC_CFG_HARQ
        val clamped = maxOf(0, minOf(0xFFFF, red))
        return seal(FrameCodec.buildFecCfg(clamped, 0, flags))
    }

    fun encodeFecKeep(least: Int, wideFlag: Boolean): ByteArray {
        var flags = FrameCodec.FEC_CFG_KEEP
        if (wideFlag) flags = flags or FrameCodec.FEC_CFG_WIDE
        if (sendLock.withLock { harqOn }) flags = flags or FrameCodec.FEC_CFG_HARQ
        val clamped = maxOf(0, minOf(0xFFFF, least))
        return seal(FrameCodec.buildFecCfg(clamped, 0, flags))
    }

    fun encodeProbeReq(gen: Long, specs: List<ProbeSpec>): ByteArray =
        seal(FrameCodec.buildProbeReq(gen, specs))

    fun encodeProbe(gen: Long, targetWire: Int): ByteArray? {
        val tw = minOf(0xFFFF, targetWire)
        val ps = paramsSnap()
        val plain = tw - TsubasaCrypto.OVERHEAD - ps.obfsOverhead
        if (plain < 0) return null
        return seal(FrameCodec.buildProbe(gen, tw, plain))
    }

    fun encodeShapeCfg(win: DropWindow, maxWire: Int): ByteArray =
        seal(
            FrameCodec.buildShapeCfg(
                maxOf(0, minOf(0xFFFF, win.lo)),
                maxOf(0, minOf(0xFFFF, win.hi)),
                maxOf(0, minOf(0xFFFF, maxWire))
            )
        )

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
                    out.add(buildRepairPlain(RepairItem(m.gen, m.k, m.e, m.seed, res.coded[i]), ps))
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
                list.add(NackEntry(s.gen, maxOf(0, minOf(0xFFFF, s.have)), st.tryNum))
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

    fun decode(wire: ByteArray): List<LinkEvent> {
        val opened = session.openPacket(wire)
        val parsed = try {
            FrameCodec.parse(opened.plaintext)
        } catch (_: Exception) {
            null
        }

        if (wire.size >= 12) {
            var ctr = 0L
            for (i in 0 until 8) {
                ctr = (ctr shl 8) or (wire[4 + i].toLong() and 0xFFL)
            }
            val now = System.nanoTime()
            val isAck = parsed?.type == FrameType.ACK
            val isTraffic = when (parsed?.type) {
                FrameType.DATA,
                FrameType.FRAG,
                FrameType.FEC_DATA,
                FrameType.FEC_DATA_R,
                FrameType.FEC_REPAIR,
                FrameType.STREAM -> true
                else -> false
            }
            val multi = pathSet.isMultipath
            recvLock.withLock {
                val rp = recvPaths[opened.header.path]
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
                }
                rp.pkts += 1L
                rp.bytes += wire.size.toLong()
                if (!isAck) rp.owed = true
                if (multi) {
                    if (isTraffic) rp.dataAtNanos = now
                    if (rp.dataAtNanos != 0L && (now - rp.dataAtNanos) < BUSY_FOR_NANOS) {
                        useGot += 1L
                        useOf += ahead
                    }
                }
            }
            if (pathSet.pathHeard(opened.header.path)) enableAcks()
            if (isTraffic) {
                pathSet.noteDataActivity(now)
            }
        }
        val frame = parsed ?: throw FrameException("frame: truncated")
        return route(frame)
    }

    private fun route(f: ParsedFrame): List<LinkEvent> = when (f.type) {
        FrameType.DATA, FrameType.FRAG -> decodeLock.withLock {
            val evs = routeData(f)
            tally(evs, false)
            evs
        }
        FrameType.PROBE_REQ -> listOf(LinkEvent.ProbeReq(f.gen, f.specs))
        FrameType.PROBE -> listOf(LinkEvent.Probe(f.gen, f.probeSize))
        FrameType.SHAPE_CFG -> listOf(LinkEvent.ShapeCfg(DropWindow(f.winLo, f.winHi), f.maxWire))
        FrameType.FEC_CFG -> {
            counterLock.withLock { peerHARQ = (f.fecFlags and FrameCodec.FEC_CFG_HARQ) != 0 }
            rest = (f.fecFlags and FrameCodec.FEC_CFG_REST) != 0
            wide = (f.fecFlags and (FrameCodec.FEC_CFG_REST or FrameCodec.FEC_CFG_WIDE)) != 0
            if ((f.fecFlags and FrameCodec.FEC_CFG_KEEP) != 0) {
                sendLock.withLock {
                    if (redundancy < f.redundancy) {
                        redundancy = minOf(f.redundancy, maxGen)
                    }
                }
                emptyList()
            } else {
                listOf(LinkEvent.FecCfg(f.redundancy, lossQ16ToPPM(f.fecLossQ16)))
            }
        }
        FrameType.NACK -> listOf(LinkEvent.Nack(f.nacks))
        FrameType.KEEPALIVE -> listOf(LinkEvent.Keepalive)
        FrameType.ACK -> {
            val ack = f.ack
            if (ack == null || ack.path >= TsubasaCrypto.MAX_PATHS) {
                emptyList()
            } else {
                val now = System.nanoTime()
                if (pathSet.wasDead(ack.path, now)) estimators[ack.path].skipOutage()
                val num = TsubasaPacketHeader.parse(ack.ctr).number
                estimators[ack.path].onAck(
                    PathEstimator.AckReport(ack.ctr, num, ack.packets, ack.bytes, ack.recvAtMicros, ack.holdMicros),
                    now
                )
                pathSet.pathAcked(ack.path, estimators, now)
                listOf(LinkEvent.Ack(ack.path))
            }
        }
        FrameType.FEC_DATA -> decodeLock.withLock {
            val d = dec
            if (d == null) {
                val evs = routeInner(f.data)
                tally(evs, false)
                return@withLock evs
            }
            if (f.fecIdx >= FECConstants.MAX_GEN_K) return@withLock emptyList()
            val out = ArrayList<LinkEvent>()
            for (r in d.addSource(f.fecGen, f.fecIdx, f.data)) {
                val evs = routeInner(r.payload)
                tally(evs, r.reconstructed)
                out.addAll(evs)
            }
            out
        }
        FrameType.FEC_REPAIR -> decodeLock.withLock {
            val d = dec ?: return@withLock emptyList()
            if (f.fecK > FECConstants.MAX_GEN_K) return@withLock emptyList()
            val meta = RepairMeta(f.fecGen, f.fecK, f.fecE, f.fecSeed)
            val out = ArrayList<LinkEvent>()
            for (r in d.addRepair(meta, f.data)) {
                val evs = routeInner(r.payload)
                tally(evs, r.reconstructed)
                out.addAll(evs)
            }
            out
        }
        FrameType.FEC_DATA_R -> decodeLock.withLock {
            val d = dec
            if (d == null) {
                val evs = routeInner(f.data)
                tally(evs, false)
                return@withLock evs
            }
            if (f.fecIdx >= FECConstants.MAX_GEN_K || f.fecK > FECConstants.MAX_GEN_K) return@withLock emptyList()
            val out = ArrayList<LinkEvent>()
            for (r in d.addSource(f.fecGen, f.fecIdx, f.data)) {
                val evs = routeInner(r.payload)
                tally(evs, r.reconstructed)
                out.addAll(evs)
            }
            val meta = RepairMeta(f.fecRGen, f.fecK, f.fecE, f.fecSeed)
            for (r in d.addRepair(meta, f.repair)) {
                val evs = routeInner(r.payload)
                tally(evs, r.reconstructed)
                out.addAll(evs)
            }
            out
        }
        FrameType.STATUS, FrameType.KEM -> emptyList()
        FrameType.STREAM -> listOf(LinkEvent.Stream(f.token, f.data))
        FrameType.PORTS -> {
            val ps = f.ports
            if (ps == null) listOf(LinkEvent.PortsAsk(f.carry)) else listOf(LinkEvent.Ports(ps))
        }
    }

    private fun routeData(f: ParsedFrame): List<LinkEvent> = when (f.type) {
        FrameType.DATA -> listOf(LinkEvent.Data(f.data, f.seq, true))
        FrameType.FRAG -> {
            val msg = reassembler.push(f)
            if (msg != null) listOf(LinkEvent.Data(msg, f.seq, true)) else emptyList()
        }
        else -> emptyList()
    }

    private fun routeInner(inner: ByteArray): List<LinkEvent> {
        val f = try {
            FrameCodec.parse(inner)
        } catch (_: Exception) {
            return emptyList()
        }
        return routeData(f)
    }

    private fun tally(evs: List<LinkEvent>, reconstructed: Boolean) {
        var del = 0L
        for (ev in evs) {
            if (ev is LinkEvent.Data) del += 1L
        }
        if (del <= 0L) return
        counterLock.withLock {
            nDelivered += del
            if (reconstructed) nRecovered += del
        }
    }

    private fun tryEmbedPlainLocked(gen: Long, idx: Int, inner: ByteArray, ps: ParamsSnapshot): ByteArray? {
        if (!embedFEC || pendingRepairs.isEmpty()) return null
        val ovh = TsubasaCrypto.OVERHEAD + ps.obfsOverhead
        val it = pendingRepairs.first()
        val plain = FrameCodec.FEC_DATA_R_HDR + inner.size + FrameCodec.EMB_REPAIR_HDR + it.coded.size
        val wire = ovh + plain
        if (wire > ps.baseMaxWire) return null
        var padPlain = plain
        if (ps.params.win.isActive && wire >= ps.params.win.lo && wire <= ps.params.win.hi) {
            val padWire = ps.params.win.hi + 1
            if (padWire > ps.baseMaxWire) return null
            padPlain = padWire - ovh
        }
        return try {
            val frame = FrameCodec.buildFecDataR(gen, idx, inner, it.gen, it.k, it.e, it.seed, it.coded, padPlain)
            pendingRepairs.removeFirst()
            frame
        } catch (_: Exception) {
            null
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
            RepairItem(m.gen, m.k, m.e, m.seed, res.coded[i])
        }
    }

    private fun dispatchRepairPlainsLocked(items: List<RepairItem>, ps: ParamsSnapshot): List<ByteArray> {
        if (items.isEmpty()) return emptyList()
        if (!embedFEC) return items.map { buildRepairPlain(it, ps) }
        for (it in items) pendingRepairs.addLast(it)
        val out = ArrayList<ByteArray>()
        while (pendingRepairs.size > 64) {
            out.add(buildRepairPlain(pendingRepairs.removeFirst(), ps))
        }
        return out
    }

    private fun buildRepairPlain(it: RepairItem, ps: ParamsSnapshot): ByteArray {
        val rp = SizingParams(
            overhead = TsubasaCrypto.OVERHEAD + ps.obfsOverhead,
            dataHdr = FrameCodec.FEC_REPAIR_HDR,
            fragHdr = FrameCodec.FEC_REPAIR_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        var padTo = FrameCodec.FEC_REPAIR_HDR + it.e
        try {
            val plan = rp.plan(it.e)
            if (plan.size == 1) padTo = plan[0].padTo
        } catch (_: Exception) {}
        return FrameCodec.buildFecRepair(it.gen, it.k, it.e, it.seed, it.coded, padTo)
    }

    private fun sealNack(entries: List<NackEntry>, ps: ParamsSnapshot): ByteArray? {
        val payloadLen = FrameCodec.NACK_ENTRY_LEN * entries.size
        val rp = SizingParams(
            overhead = TsubasaCrypto.OVERHEAD + ps.obfsOverhead,
            dataHdr = FrameCodec.NACK_HDR,
            fragHdr = FrameCodec.NACK_HDR,
            maxWire = ps.baseMaxWire,
            win = ps.params.win,
            policy = SizingPolicy.PAD_UP
        )
        var padTo = FrameCodec.NACK_HDR + payloadLen
        try {
            val plan = rp.plan(payloadLen)
            if (plan.size == 1) padTo = plan[0].padTo
        } catch (_: Exception) {}
        return try {
            seal(FrameCodec.buildNack(entries, padTo))
        } catch (_: Exception) {
            null
        }
    }
}

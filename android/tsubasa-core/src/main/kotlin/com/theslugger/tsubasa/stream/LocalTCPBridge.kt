// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.stream

import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Event-driven, zero-thread-per-connection local-TUN IPv4 TCP terminator that bridges
 * Android OS TCP sockets directly into `TsubasaStream` (`rc.3` Stripe-Streams + BBRv3) over UDP `CapStream`.
 *
 * Design properties (exact parity with Swift `LocalTCPBridge`):
 * - **Zero threads per TCP flow**: all state transitions run on one serial `ScheduledExecutorService`.
 * - **Zero-Hz idle timer**: timer cancels (`null`) when no connections exist, and relaxes
 *   to 30s idle sweep when all active TCP flows have 0 unacked local segments.
 * - **TUN-safe batching & fair pacing**: hard-caps every `deliverToTUN` burst to `<= 32` packets
 *   and coalesces rapid stream observer notifications across concurrent flows.
 * - **Full modern TCP options**: negotiates MSS, WScale(7), RFC 7323 Timestamps, and
 *   RFC 2018 SACK + RFC 6582 NewReno continuous fast recovery.
 * - **Graceful coexistence**: only intercepts new `SYN` flows (when `streamsAvailable`) and packets
 *   belonging to active bridge flows; pre-existing TCP flows or UDP/ICMP pass straight through to
 *   the classic 4-path GF(256) FEC packet tunnel.
 */
class LocalTCPBridge(
    tunMTU: Int,
    private val virtualDNSIP: Long = 0L,
    private val remoteDNSIP: Long = 0x0101_0101L,
    private val openStream: (String) -> TsubasaStream,
    private val deliverToTUN: (List<ByteArray>) -> Unit,
    private val onByteCount: ((Long, Long) -> Unit)? = null
) {
    companion object {
        private const val FLAG_FIN = 0x01
        private const val FLAG_SYN = 0x02
        private const val FLAG_RST = 0x04
        private const val FLAG_PSH = 0x08
        private const val FLAG_ACK = 0x10

        private const val OUR_WSCALE = 7 // 128x scale -> up to ~8 MiB window in 16-bit field
        private const val MAX_CONNECTIONS = 512
        private const val LOCAL_RECV_WINDOW = 512 * 1024
        private const val MAX_LOCAL_IN_FLIGHT = 512 * 1024
        private const val MAX_DELIVER_BATCH = 32
        private const val MAX_SEGS_PER_FLOW_PER_TURN = 16
        private const val MAX_SEGS_PER_BRIDGE_TURN = 32
        private const val MAX_RETX_PER_BURST = 8
        private const val MIN_SEG_RETX_GAP_SEC = 0.004
        private const val MAX_OUT_OF_ORDER_SEGS = 32
        private const val RETX_INTERVAL_SEC = 0.080
        private const val MAX_RETX_ATTEMPTS = 12
        private const val TIME_WAIT_SEC = 2.0
        private const val IDLE_CONN_SEC = 300.0
        private const val PENDING_RESET_DRAIN_NANOS = 150_000_000L // 150ms grace for OS to ACK queued reply bytes before RST

        private fun seqLT(a: Int, b: Int): Boolean = (a - b) < 0
        private fun seqLE(a: Int, b: Int): Boolean = (a - b) <= 0
        private fun seqGT(a: Int, b: Int): Boolean = (a - b) > 0
        private fun seqGE(a: Int, b: Int): Boolean = (a - b) >= 0

        private fun readU16(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

        private fun readU32Long(b: ByteArray, off: Int): Long =
            ((b[off].toLong() and 0xFFL) shl 24) or
                ((b[off + 1].toLong() and 0xFFL) shl 16) or
                ((b[off + 2].toLong() and 0xFFL) shl 8) or
                (b[off + 3].toLong() and 0xFFL)

        private fun readBE32Int(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 24) or
                ((b[off + 1].toInt() and 0xFF) shl 16) or
                ((b[off + 2].toInt() and 0xFF) shl 8) or
                (b[off + 3].toInt() and 0xFF)

        private fun ipv4String(ip: Long): String =
            "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

        private fun onesComplementChecksum(buf: ByteArray, offset: Int, length: Int, initialSum: Long): Int {
            var sum = initialSum
            var i = offset
            val end = offset + length
            while (i + 1 < end) {
                sum += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)).toLong()
                i += 2
            }
            if (i < end) {
                sum += ((buf[i].toInt() and 0xFF) shl 8).toLong()
            }
            while ((sum ushr 16) != 0L) {
                sum = (sum and 0xFFFFL) + (sum ushr 16)
            }
            return (sum.inv() and 0xFFFFL).toInt()
        }

        private class SackBlock(val left: Int, val right: Int)

        private class QuickTCPHeader(
            val srcIP: Long,
            val dstIP: Long,
            val srcPort: Int,
            val dstPort: Int,
            val flags: Int
        )

        private class ParsedTCP(
            val srcIP: Long,
            val dstIP: Long,
            val srcPort: Int,
            val dstPort: Int,
            val seq: Int,
            val ack: Int,
            val flags: Int,
            val window: Int,
            val mss: Int?,
            val wscale: Int?,
            val sackPermitted: Boolean,
            val tsVal: Int?,
            val sackBlocks: List<SackBlock>,
            val payload: ByteArray
        )

        private fun quickParseIPv4TCPHeader(pkt: ByteArray): QuickTCPHeader? {
            if (pkt.size < 40) return null
            if (((pkt[0].toInt() ushr 4) and 0x0F) != 4 || (pkt[9].toInt() and 0xFF) != 6) return null
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl + 20) return null
            val fragOff = ((pkt[6].toInt() and 0x1F) shl 8) or (pkt[7].toInt() and 0xFF)
            val mf = (pkt[6].toInt() and 0x20) != 0
            if (fragOff != 0 || mf) return null // pass fragmented IPv4 through
            return QuickTCPHeader(
                srcIP = readU32Long(pkt, 12),
                dstIP = readU32Long(pkt, 16),
                srcPort = readU16(pkt, ihl),
                dstPort = readU16(pkt, ihl + 2),
                flags = pkt[ihl + 13].toInt() and 0xFF
            )
        }

        private fun parseIPv4TCP(pkt: ByteArray): ParsedTCP? {
            if (pkt.size < 40) return null
            if (((pkt[0].toInt() ushr 4) and 0x0F) != 4 || (pkt[9].toInt() and 0xFF) != 6) return null
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            val ipTotal = readU16(pkt, 2)
            if (ihl < 20 || ipTotal > pkt.size || ipTotal < ihl + 20) return null
            val tcpHdrLen = ((pkt[ihl + 12].toInt() ushr 4) and 0x0F) * 4
            if (tcpHdrLen < 20 || ihl + tcpHdrLen > ipTotal) return null

            val srcIP = readU32Long(pkt, 12)
            val dstIP = readU32Long(pkt, 16)
            val srcPort = readU16(pkt, ihl)
            val dstPort = readU16(pkt, ihl + 2)
            val seq = readBE32Int(pkt, ihl + 4)
            val ack = readBE32Int(pkt, ihl + 8)
            val flags = pkt[ihl + 13].toInt() and 0xFF
            val window = readU16(pkt, ihl + 14)

            var mss: Int? = null
            var wscale: Int? = null
            var sackPermitted = false
            var tsVal: Int? = null
            var sackBlocks: ArrayList<SackBlock>? = null
            var oi = ihl + 20
            val optEnd = ihl + tcpHdrLen
            while (oi < optEnd) {
                val kind = pkt[oi].toInt() and 0xFF
                if (kind == 0) break
                if (kind == 1) {
                    oi += 1
                    continue
                }
                if (oi + 1 >= optEnd) break
                val len = pkt[oi + 1].toInt() and 0xFF
                if (len < 2 || oi + len > optEnd) break
                when {
                    kind == 2 && len == 4 -> mss = readU16(pkt, oi + 2)
                    kind == 3 && len == 3 -> wscale = pkt[oi + 2].toInt() and 0xFF
                    kind == 4 && len == 2 -> sackPermitted = true
                    kind == 5 && len >= 10 && ((len - 2) and 7) == 0 -> {
                        val list = sackBlocks ?: ArrayList<SackBlock>(4).also { sackBlocks = it }
                        var bi = oi + 2
                        val bEnd = oi + len
                        while (bi + 8 <= bEnd && list.size < 4) {
                            list.add(SackBlock(readBE32Int(pkt, bi), readBE32Int(pkt, bi + 4)))
                            bi += 8
                        }
                    }
                    kind == 8 && len == 10 -> {
                        tsVal = readBE32Int(pkt, oi + 2)
                    }
                }
                oi += len
            }

            val payloadOff = ihl + tcpHdrLen
            val payloadLen = ipTotal - payloadOff
            val payload = if (payloadLen > 0) pkt.copyOfRange(payloadOff, ipTotal) else EMPTY_BYTES
            return ParsedTCP(
                srcIP = srcIP,
                dstIP = dstIP,
                srcPort = srcPort,
                dstPort = dstPort,
                seq = seq,
                ack = ack,
                flags = flags,
                window = window,
                mss = mss,
                wscale = wscale,
                sackPermitted = sackPermitted,
                tsVal = tsVal,
                sackBlocks = sackBlocks ?: emptyList(),
                payload = payload
            )
        }
    }

    private data class FlowKey(
        val srcIP: Long,
        val srcPort: Int,
        val dstIP: Long,
        val dstPort: Int
    )

    private enum class TCPState {
        SYN_RECEIVED,
        ESTABLISHED,
        CLOSE_WAIT,
        FIN_WAIT_1,
        CLOSING,
        LAST_ACK,
        TIME_WAIT
    }

    private class TxSegment(
        val seq: Int,
        val flags: Int,
        val payload: ByteArray,
        val options: ByteArray,
        var sentAtNanos: Long,
        var retries: Int,
        var sacked: Boolean = false
    ) {
        val seqLen: Int
            get() {
                var n = payload.size
                if ((flags and FLAG_SYN) != 0) n += 1
                if ((flags and FLAG_FIN) != 0) n += 1
                return n
            }
    }

    private class OOOSegment(val seq: Int, val data: ByteArray, val fin: Boolean)

    private class TCPConn(
        val key: FlowKey,
        val stream: TsubasaStream,
        iss: Int,
        clientISN: Int,
        val peerMSS: Int,
        val effectiveMSS: Int,
        val peerWScale: Int,
        val wscaleNegotiated: Boolean,
        val sackNegotiated: Boolean,
        val timestampsNegotiated: Boolean,
        var tsRecent: Int,
        initialPeerWnd: Long
    ) {
        var state: TCPState = TCPState.SYN_RECEIVED

        // Local -> OS (downstream from TsubasaStream -> local OS TCP stack)
        var sndUna: Int = iss
        var sndNxt: Int = iss + 1
        var sndWnd: Long = initialPeerWnd
        val txQueue = ArrayList<TxSegment>()
        var txHead: Int = 0
        var txBytes: Int = 0
        var dupAckCount: Int = 0
        var inRecovery: Boolean = false
        var recoverSeq: Int = 0
        var hasSackInfo: Boolean = false
        var highestSackedSeq: Int = 0
        var finQueuedToOS: Boolean = false
        var pendingResetToOS: Boolean = false
        var pendingResetAtNanos: Long = 0L

        val hasTxPending: Boolean get() = txHead < txQueue.size

        fun compactTxIfNeeded() {
            if (txHead >= txQueue.size) {
                txQueue.clear()
                txHead = 0
            } else if (txHead >= 64 && txHead * 2 >= txQueue.size) {
                txQueue.subList(0, txHead).clear()
                txHead = 0
            }
        }

        // OS -> Local (upstream from local OS TCP stack -> TsubasaStream)
        var rcvNxt: Int = clientISN + 1
        var rcvFinSeen: Boolean = false
        val ooo = ArrayList<OOOSegment>()
        var pendingToStream = StreamByteQueue()
        var pendingFinToStream: Boolean = false
        var lastAdvertisedWnd: Int = 0

        var lastActivityNanos: Long = System.nanoTime()
        var closedAtNanos: Long? = null
    }

    private val clampedMTU = tunMTU.coerceIn(576, 1500)
    private val ourMSS = maxOf(536, clampedMTU - 40)
    private val tsEpochNanos = System.nanoTime()

    private val bridgeExec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "yamabiko-tcpbridge").apply {
            isDaemon = true
            priority = Thread.MAX_PRIORITY - 1
        }
    }
    private val activeKeysLock = ReentrantLock()
    private val activeKeys = HashSet<FlowKey>()

    private val pendingEventsLock = ReentrantLock()
    private val pendingEventKeys = LinkedHashSet<FlowKey>()
    private var pendingEventsScheduled = false

    // Owned strictly by `bridgeExec`
    private val conns = HashMap<FlowKey, TCPConn>()
    private var timerFuture: ScheduledFuture<*>? = null
    private var timerGen: Long = 0L
    @Volatile
    private var stopped: Boolean = false
    private var ipIDCounter: Int = Random.nextInt(1, 0x10000)
    private var drainCursor: Int = 0

    fun stop() {
        stopped = true
        activeKeysLock.withLock { activeKeys.clear() }
        pendingEventsLock.withLock {
            pendingEventKeys.clear()
            pendingEventsScheduled = false
        }
        try {
            val f = bridgeExec.submit {
                timerFuture?.cancel(false)
                timerFuture = null
                for (c in conns.values) {
                    c.stream.setEventObserver(null)
                    c.stream.close()
                }
                conns.clear()
            }
            try {
                f.get(1, TimeUnit.SECONDS)
            } catch (_: Exception) {}
        } catch (_: RejectedExecutionException) {}
        bridgeExec.shutdownNow()
    }

    /**
     * Zero-list-allocation fast path for single-packet TUN readers (e.g., Android `YamabikoVpnService`).
     * Returns `true` if the packet was captured by the TCP bridge, `false` if it should pass through
     * to the classic FEC datagram tunnel.
     */
    fun interceptOutboundSingle(pkt: ByteArray, allowNewStreams: Boolean): Boolean {
        if (stopped) return false
        val hdr = quickParseIPv4TCPHeader(pkt) ?: return false
        val key = FlowKey(hdr.srcIP, hdr.srcPort, hdr.dstIP, hdr.dstPort)
        val isSynOnly = (hdr.flags and (FLAG_SYN or FLAG_ACK or FLAG_RST)) == FLAG_SYN
        val capture = activeKeysLock.withLock {
            if (activeKeys.contains(key)) {
                true
            } else if (isSynOnly && allowNewStreams && activeKeys.size < MAX_CONNECTIONS) {
                activeKeys.add(key)
                true
            } else {
                false
            }
        }
        if (!capture) return false
        try {
            bridgeExec.execute { safeProcessInbound(listOf(pkt)) }
        } catch (_: RejectedExecutionException) {
            return false
        }
        return true
    }

    /**
     * Synchronously filters a burst of outbound IPv4 packets from TUN.
     * Returns packets that should continue through the classic FEC datagram tunnel
     * (UDP/ICMP/non-intercepted TCP). Intercepted TCP packets are dispatched asynchronously
     * to `bridgeExec` without blocking the TUN read loop.
     */
    fun interceptOutbound(packets: List<ByteArray>, allowNewStreams: Boolean): List<ByteArray> {
        if (stopped || packets.isEmpty()) return packets
        val passthrough = ArrayList<ByteArray>(packets.size)
        var captured: ArrayList<ByteArray>? = null

        for (i in packets.indices) {
            val pkt = packets[i]
            val hdr = quickParseIPv4TCPHeader(pkt)
            if (hdr == null) {
                passthrough.add(pkt)
                continue
            }
            val key = FlowKey(hdr.srcIP, hdr.srcPort, hdr.dstIP, hdr.dstPort)
            val isSynOnly = (hdr.flags and (FLAG_SYN or FLAG_ACK or FLAG_RST)) == FLAG_SYN
            val capture = activeKeysLock.withLock {
                if (activeKeys.contains(key)) {
                    true
                } else if (isSynOnly && allowNewStreams && activeKeys.size < MAX_CONNECTIONS) {
                    activeKeys.add(key)
                    true
                } else {
                    false
                }
            }
            if (capture) {
                val list = captured ?: ArrayList<ByteArray>().also { captured = it }
                list.add(pkt)
            } else {
                passthrough.add(pkt)
            }
        }

        val batch = captured
        if (batch != null && batch.isNotEmpty()) {
            try {
                bridgeExec.execute { safeProcessInbound(batch) }
            } catch (_: RejectedExecutionException) {}
        }
        return passthrough
    }

    // MARK: - Event Loop (Runs strictly on `bridgeExec`)

    private fun deliverBatched(packets: List<ByteArray>) {
        val count = packets.size
        if (count <= 0) return
        if (count <= MAX_DELIVER_BATCH) {
            deliverToTUN(packets)
            return
        }
        var off = 0
        while (off < count) {
            val end = minOf(off + MAX_DELIVER_BATCH, count)
            deliverToTUN(ArrayList(packets.subList(off, end)))
            off = end
        }
    }

    private fun currentTSVal(nowNanos: Long): Int {
        val ms = (nowNanos - tsEpochNanos) / 1_000_000L
        return maxOf(1L, ms + 1L).toInt()
    }

    private fun safeProcessInbound(packets: List<ByteArray>) {
        try {
            processInboundFromOS(packets)
        } catch (_: Exception) {}
    }

    private fun processInboundFromOS(packets: List<ByteArray>) {
        if (stopped) return
        val now = System.nanoTime()
        val toDeliver = ArrayList<ByteArray>(minOf(MAX_DELIVER_BATCH, packets.size + 4))
        var turnBudget = MAX_SEGS_PER_BRIDGE_TURN

        for (i in packets.indices) {
            val seg = parseIPv4TCP(packets[i]) ?: continue
            val key = FlowKey(seg.srcIP, seg.srcPort, seg.dstIP, seg.dstPort)
            val isSynOnly = (seg.flags and (FLAG_SYN or FLAG_ACK or FLAG_RST)) == FLAG_SYN
            if (isSynOnly) {
                handleSYN(key, seg, now, toDeliver)
                continue
            }
            val conn = conns[key]
            if (conn == null) {
                activeKeysLock.withLock { activeKeys.remove(key) }
                continue
            }
            turnBudget = handleSegment(conn, seg, now, turnBudget, toDeliver)
        }

        if (toDeliver.isNotEmpty()) {
            deliverBatched(toDeliver)
        }
        rescheduleTimer()
    }

    private fun handleSYN(key: FlowKey, seg: ParsedTCP, now: Long, out: MutableList<ByteArray>) {
        val existing = conns[key]
        if (existing != null) {
            if (existing.state == TCPState.SYN_RECEIVED && existing.rcvNxt == seg.seq + 1) {
                if (existing.hasTxPending) {
                    val synAck = existing.txQueue[existing.txHead]
                    out.add(buildSegment(existing, synAck.seq, synAck.flags, synAck.options, EMPTY_BYTES, now))
                }
                return
            }
            tearDown(existing, resetStream = true)
        }

        val targetIP = if (virtualDNSIP != 0L && key.dstIP == virtualDNSIP && key.dstPort == 53) {
            remoteDNSIP
        } else {
            key.dstIP
        }
        val targetAddr = "${ipv4String(targetIP)}:${key.dstPort}"
        val stream = try {
            openStream(targetAddr)
        } catch (_: Exception) {
            activeKeysLock.withLock { activeKeys.remove(key) }
            out.add(
                buildRawRST(
                    srcIP = key.dstIP, srcPort = key.dstPort,
                    dstIP = key.srcIP, dstPort = key.srcPort,
                    seq = 0, ack = seg.seq + 1, ackFlag = true
                )
            )
            return
        }

        val peerMSS = minOf(maxOf(seg.mss ?: ourMSS, 536), ourMSS)
        val wscaleNeg = seg.wscale != null
        val peerWS = minOf(seg.wscale ?: 0, 14)
        val sackNeg = seg.sackPermitted
        val tsNeg = seg.tsVal != null
        val tsRecent = seg.tsVal ?: 0
        val effectiveMSS = if (tsNeg) maxOf(536, minOf(peerMSS, clampedMTU - 52)) else peerMSS
        val iss = Random.nextInt(1, Int.MAX_VALUE)

        val conn = TCPConn(
            key = key,
            stream = stream,
            iss = iss,
            clientISN = seg.seq,
            peerMSS = peerMSS,
            effectiveMSS = effectiveMSS,
            peerWScale = peerWS,
            wscaleNegotiated = wscaleNeg,
            sackNegotiated = sackNeg,
            timestampsNegotiated = tsNeg,
            tsRecent = tsRecent,
            initialPeerWnd = seg.window.toLong()
        )
        conns[key] = conn

        val optBuf = ArrayList<Byte>(24)
        optBuf.add(2); optBuf.add(4)
        optBuf.add(((ourMSS ushr 8) and 0xFF).toByte())
        optBuf.add((ourMSS and 0xFF).toByte())
        if (sackNeg) {
            optBuf.add(4); optBuf.add(2)
        }
        if (tsNeg) {
            val tv = currentTSVal(now)
            optBuf.add(8); optBuf.add(10)
            optBuf.add(((tv ushr 24) and 0xFF).toByte())
            optBuf.add(((tv ushr 16) and 0xFF).toByte())
            optBuf.add(((tv ushr 8) and 0xFF).toByte())
            optBuf.add((tv and 0xFF).toByte())
            optBuf.add(((tsRecent ushr 24) and 0xFF).toByte())
            optBuf.add(((tsRecent ushr 16) and 0xFF).toByte())
            optBuf.add(((tsRecent ushr 8) and 0xFF).toByte())
            optBuf.add((tsRecent and 0xFF).toByte())
        }
        if (wscaleNeg) {
            optBuf.add(1); optBuf.add(3); optBuf.add(3); optBuf.add(OUR_WSCALE.toByte())
        }
        while ((optBuf.size and 3) != 0) {
            optBuf.add(1)
        }
        val synOpts = ByteArray(optBuf.size) { optBuf[it] }

        val tx = TxSegment(iss, FLAG_SYN or FLAG_ACK, EMPTY_BYTES, synOpts, now, 0)
        conn.txQueue.add(tx)
        out.add(buildSegment(conn, tx.seq, tx.flags, tx.options, EMPTY_BYTES, now))

        stream.setEventObserver {
            enqueueStreamEvent(key)
        }
    }

    private fun enqueueStreamEvent(key: FlowKey) {
        if (stopped) return
        val shouldDispatch = pendingEventsLock.withLock {
            pendingEventKeys.add(key)
            if (pendingEventsScheduled) {
                false
            } else {
                pendingEventsScheduled = true
                true
            }
        }
        if (shouldDispatch) {
            try {
                bridgeExec.execute {
                    try {
                        drainStreamEvents()
                    } catch (_: Exception) {}
                }
            } catch (_: RejectedExecutionException) {}
        }
    }

    private fun drainStreamEvents() {
        val keys: List<FlowKey> = pendingEventsLock.withLock {
            val list = ArrayList(pendingEventKeys)
            pendingEventKeys.clear()
            pendingEventsScheduled = false
            list
        }
        if (stopped || keys.isEmpty()) return
        val now = System.nanoTime()
        val out = ArrayList<ByteArray>(MAX_DELIVER_BATCH)

        val nKeys = keys.size
        val start = Math.floorMod(drainCursor, nKeys)
        drainCursor += 1
        var turnBudget = MAX_SEGS_PER_BRIDGE_TURN
        val fairCap = maxOf(4, minOf(MAX_SEGS_PER_FLOW_PER_TURN, MAX_SEGS_PER_BRIDGE_TURN / nKeys))

        for (offset in 0 until nKeys) {
            val key = keys[(start + offset) % nKeys]
            val conn = conns[key] ?: continue

            val prevWnd = conn.lastAdvertisedWnd
            flushPendingToStream(conn)
            val curWnd = advertisedRecvWindow(conn)
            if (prevWnd < ourMSS && curWnd >= LOCAL_RECV_WINDOW / 2) {
                out.add(buildSegment(conn, conn.sndNxt, FLAG_ACK, EMPTY_BYTES, EMPTY_BYTES, now))
            }

            if (turnBudget > 0) {
                val flowBudget = minOf(fairCap, turnBudget)
                val emitted = pumpStreamToOS(conn, now, flowBudget, out)
                turnBudget = maxOf(0, turnBudget - emitted)
            } else {
                enqueueStreamEvent(key)
            }
        }

        if (out.isNotEmpty()) {
            deliverBatched(out)
        }
        rescheduleTimer()
    }

    private fun applySackBlocks(conn: TCPConn, blocks: List<SackBlock>) {
        if (blocks.isEmpty() || !conn.hasTxPending) return
        var highest = if (conn.hasSackInfo) conn.highestSackedSeq else conn.sndUna
        var updatedHighest = conn.hasSackInfo
        for (blk in blocks) {
            if (!seqGT(blk.right, blk.left)) continue
            if (!updatedHighest || seqGT(blk.right, highest)) {
                highest = blk.right
                updatedHighest = true
            }
            var i = conn.txHead
            while (i < conn.txQueue.size) {
                val tx = conn.txQueue[i]
                val txEnd = tx.seq + tx.seqLen
                if (seqGE(tx.seq, blk.right)) break
                if (seqGE(tx.seq, blk.left) && seqLE(txEnd, blk.right)) {
                    tx.sacked = true
                }
                i += 1
            }
        }
        if (updatedHighest) {
            conn.hasSackInfo = true
            conn.highestSackedSeq = highest
        }
    }

    private fun retransmitLostSegments(
        conn: TCPConn,
        now: Long,
        turnBudgetInit: Int,
        forceHead: Boolean,
        out: MutableList<ByteArray>
    ): Int {
        if (!conn.hasTxPending) return turnBudgetInit
        var turnBudget = turnBudgetInit
        val cap = minOf(MAX_RETX_PER_BURST, maxOf(1, turnBudget))
        var sent = 0
        var i = conn.txHead
        while (i < conn.txQueue.size && sent < cap) {
            val tx = conn.txQueue[i]
            val isHead = i == conn.txHead
            if (tx.sacked) {
                i += 1
                continue
            }
            val txEnd = tx.seq + tx.seqLen
            if (!isHead) {
                if (!conn.hasSackInfo || !seqLE(txEnd, conn.highestSackedSeq)) {
                    break
                }
            }
            val ageSec = (now - tx.sentAtNanos) * 1e-9
            if ((isHead && forceHead) || ageSec >= MIN_SEG_RETX_GAP_SEC) {
                tx.sentAtNanos = now
                out.add(buildSegment(conn, tx.seq, tx.flags, tx.options, tx.payload, now))
                sent += 1
                if (turnBudget > 0) turnBudget -= 1
            }
            if (!conn.hasSackInfo) break
            i += 1
        }
        return turnBudget
    }

    private fun handleSegment(
        conn: TCPConn,
        seg: ParsedTCP,
        now: Long,
        turnBudgetInit: Int,
        out: MutableList<ByteArray>
    ): Int {
        var turnBudget = turnBudgetInit
        conn.lastActivityNanos = now

        if ((seg.flags and FLAG_RST) != 0) {
            tearDown(conn, resetStream = true)
            return turnBudget
        }

        if (conn.timestampsNegotiated && seg.tsVal != null && seqLE(seg.seq, conn.rcvNxt)) {
            conn.tsRecent = seg.tsVal
        }

        if ((seg.flags and FLAG_ACK) != 0) {
            val scaledWnd = if (conn.wscaleNegotiated) {
                seg.window.toLong() shl conn.peerWScale
            } else {
                seg.window.toLong()
            }
            conn.sndWnd = scaledWnd

            if (seqGT(seg.ack, conn.sndUna) && seqLE(seg.ack, conn.sndNxt)) {
                conn.sndUna = seg.ack
                conn.dupAckCount = 0
                while (conn.hasTxPending) {
                    val first = conn.txQueue[conn.txHead]
                    val end = first.seq + first.seqLen
                    if (seqLE(end, conn.sndUna)) {
                        conn.txBytes -= first.payload.size
                        conn.txHead += 1
                    } else {
                        break
                    }
                }
                conn.compactTxIfNeeded()
                if (seg.sackBlocks.isNotEmpty()) {
                    applySackBlocks(conn, seg.sackBlocks)
                }
                when {
                    conn.state == TCPState.SYN_RECEIVED && seqGE(conn.sndUna, conn.sndNxt) -> {
                        conn.state = TCPState.ESTABLISHED
                    }
                    conn.state == TCPState.FIN_WAIT_1 && conn.finQueuedToOS && !conn.hasTxPending -> {
                        conn.state = TCPState.TIME_WAIT
                        conn.closedAtNanos = now
                        return turnBudget
                    }
                    conn.state == TCPState.CLOSING && !conn.hasTxPending -> {
                        conn.state = TCPState.TIME_WAIT
                        conn.closedAtNanos = now
                        return turnBudget
                    }
                    conn.state == TCPState.LAST_ACK && !conn.hasTxPending -> {
                        tearDown(conn, resetStream = false)
                        return turnBudget
                    }
                }
                if (conn.pendingResetToOS && !conn.hasTxPending) {
                    out.add(
                        buildRawRST(
                            srcIP = conn.key.dstIP, srcPort = conn.key.dstPort,
                            dstIP = conn.key.srcIP, dstPort = conn.key.srcPort,
                            seq = conn.sndNxt, ack = conn.rcvNxt, ackFlag = true
                        )
                    )
                    tearDown(conn, resetStream = false)
                    return turnBudget
                }
                if (conn.inRecovery) {
                    if (!conn.hasTxPending || seqGE(conn.sndUna, conn.recoverSeq)) {
                        conn.inRecovery = false
                        conn.hasSackInfo = false
                    } else {
                        turnBudget = retransmitLostSegments(conn, now, turnBudget, forceHead = true, out)
                    }
                }
            } else if (seg.ack == conn.sndUna && seg.payload.isEmpty() && conn.hasTxPending) {
                if (seg.sackBlocks.isNotEmpty()) {
                    applySackBlocks(conn, seg.sackBlocks)
                }
                conn.dupAckCount += 1
                if (conn.dupAckCount >= 3 || (conn.inRecovery && seg.sackBlocks.isNotEmpty())) {
                    val entering = !conn.inRecovery
                    if (entering) {
                        conn.inRecovery = true
                        conn.recoverSeq = conn.sndNxt
                    }
                    turnBudget = retransmitLostSegments(
                        conn,
                        now,
                        turnBudget,
                        forceHead = entering || conn.dupAckCount == 3,
                        out
                    )
                }
            }
        }

        // Process inbound payload + FIN from local OS -> TsubasaStream
        val hasFin = (seg.flags and FLAG_FIN) != 0
        var needAck = false

        if (seg.payload.isNotEmpty() || hasFin) {
            val segEnd = seg.seq + seg.payload.size
            if (seqLE(seg.seq, conn.rcvNxt)) {
                if (seqGT(segEnd, conn.rcvNxt)) {
                    val skip = conn.rcvNxt - seg.seq
                    val fresh = if (skip == 0) seg.payload else seg.payload.copyOfRange(skip, seg.payload.size)
                    acceptUpstreamBytes(conn, fresh)
                }
                if (hasFin && segEnd == conn.rcvNxt && !conn.rcvFinSeen) {
                    conn.rcvFinSeen = true
                    conn.rcvNxt += 1
                    conn.pendingFinToStream = true
                }
                drainOutOfOrder(conn)
                flushPendingToStream(conn)
                needAck = true
            } else {
                if (conn.ooo.size < MAX_OUT_OF_ORDER_SEGS) {
                    insertOOO(conn, seg.seq, seg.payload, hasFin)
                }
                needAck = true
            }
        }

        var sentDown = false
        if (turnBudget > 0) {
            val flowBudget = minOf(MAX_SEGS_PER_FLOW_PER_TURN, turnBudget)
            val emitted = pumpStreamToOS(conn, now, flowBudget, out)
            if (emitted > 0) {
                sentDown = true
                turnBudget = maxOf(0, turnBudget - emitted)
            }
        } else if (conn.state == TCPState.ESTABLISHED || conn.state == TCPState.CLOSE_WAIT) {
            enqueueStreamEvent(conn.key)
        }

        if (needAck && !sentDown) {
            out.add(buildSegment(conn, conn.sndNxt, FLAG_ACK, EMPTY_BYTES, EMPTY_BYTES, now))
        }
        return turnBudget
    }

    private fun acceptUpstreamBytes(conn: TCPConn, data: ByteArray) {
        if (data.isEmpty()) return
        conn.rcvNxt += data.size
        onByteCount?.invoke(data.size.toLong(), 0L)
        if (conn.pendingToStream.count == 0) {
            val written = conn.stream.writeNonBlocking(data)
            if (written < 0) return
            if (written < data.size) {
                conn.pendingToStream.push(data.copyOfRange(written, data.size))
            }
        } else {
            conn.pendingToStream.push(data)
        }
    }

    private fun flushPendingToStream(conn: TCPConn) {
        while (conn.pendingToStream.count > 0) {
            val cap = conn.stream.availableWriteCapacity
            if (cap <= 0) break
            val chunk = conn.pendingToStream.read(minOf(cap, 65536))
            val written = conn.stream.writeNonBlocking(chunk)
            if (written < 0) {
                conn.pendingToStream.reset()
                break
            }
            if (written < chunk.size) {
                val rest = StreamByteQueue()
                rest.push(chunk.copyOfRange(written, chunk.size))
                while (conn.pendingToStream.count > 0) {
                    rest.push(conn.pendingToStream.read(65536))
                }
                conn.pendingToStream = rest
                break
            }
        }
        if (conn.pendingFinToStream && conn.pendingToStream.count == 0) {
            conn.pendingFinToStream = false
            conn.stream.closeWrite()
            if (conn.state == TCPState.ESTABLISHED) {
                conn.state = TCPState.CLOSE_WAIT
            } else if (conn.state == TCPState.FIN_WAIT_1) {
                conn.state = TCPState.CLOSING
            }
        }
    }

    private fun insertOOO(conn: TCPConn, seq: Int, data: ByteArray, fin: Boolean) {
        var idx = 0
        while (idx < conn.ooo.size && seqLT(conn.ooo[idx].seq, seq)) {
            idx += 1
        }
        conn.ooo.add(idx, OOOSegment(seq, data, fin))
    }

    private fun drainOutOfOrder(conn: TCPConn) {
        while (conn.ooo.isNotEmpty()) {
            val first = conn.ooo[0]
            if (seqGT(first.seq, conn.rcvNxt)) break
            conn.ooo.removeAt(0)
            val segEnd = first.seq + first.data.size
            if (seqGT(segEnd, conn.rcvNxt)) {
                val skip = conn.rcvNxt - first.seq
                val fresh = if (skip == 0) first.data else first.data.copyOfRange(skip, first.data.size)
                acceptUpstreamBytes(conn, fresh)
            }
            if (first.fin && segEnd == conn.rcvNxt && !conn.rcvFinSeen) {
                conn.rcvFinSeen = true
                conn.rcvNxt += 1
                conn.pendingFinToStream = true
            }
        }
    }

    private fun pumpStreamToOS(conn: TCPConn, now: Long, maxSegs: Int, out: MutableList<ByteArray>): Int {
        if (conn.pendingResetToOS) return 0
        if ((conn.state != TCPState.ESTABLISHED && conn.state != TCPState.CLOSE_WAIT) || maxSegs <= 0) return 0
        var segsThisTurn = 0
        var lastRemainingReadBytes = 0

        while (segsThisTurn < maxSegs) {
            val maxWin = minOf(conn.sndWnd, MAX_LOCAL_IN_FLIGHT.toLong()).toInt()
            val room = maxWin - conn.txBytes
            if (room <= 0) break
            val want = minOf(conn.effectiveMSS, room)
            val snap = conn.stream.readChunkAndState(want)
            lastRemainingReadBytes = snap.remainingReadBytes

            when (val res = snap.result) {
                is TsubasaStream.NonBlockingReadResult.Data -> {
                    val chunk = res.bytes
                    if (chunk.isEmpty()) continue
                    conn.lastActivityNanos = now
                    onByteCount?.invoke(0L, chunk.size.toLong())
                    val seq = conn.sndNxt
                    conn.sndNxt += chunk.size
                    val flags = if (snap.remainingReadBytes == 0) (FLAG_ACK or FLAG_PSH) else FLAG_ACK
                    val tx = TxSegment(seq, flags, chunk, EMPTY_BYTES, now, 0)
                    conn.txQueue.add(tx)
                    conn.txBytes += chunk.size
                    out.add(buildSegment(conn, seq, flags, EMPTY_BYTES, chunk, now, snap.availableWriteCapacity))
                    segsThisTurn += 1
                }

                TsubasaStream.NonBlockingReadResult.Eof -> {
                    if (!conn.finQueuedToOS) {
                        conn.finQueuedToOS = true
                        val seq = conn.sndNxt
                        conn.sndNxt += 1
                        val flags = FLAG_FIN or FLAG_ACK
                        val tx = TxSegment(seq, flags, EMPTY_BYTES, EMPTY_BYTES, now, 0)
                        conn.txQueue.add(tx)
                        out.add(buildSegment(conn, seq, flags, EMPTY_BYTES, EMPTY_BYTES, now, snap.availableWriteCapacity))
                        conn.state = if (conn.state == TCPState.CLOSE_WAIT) TCPState.LAST_ACK else TCPState.FIN_WAIT_1
                        segsThisTurn += 1
                    }
                    return segsThisTurn
                }

                is TsubasaStream.NonBlockingReadResult.Error -> {
                    if (conn.hasTxPending) {
                        // Ordered RST propagation (`Stream.Cut()` semantics): let the local OS ACK
                        // already-queued reply segments briefly before emitting RST so tail bytes are not truncated.
                        conn.pendingResetToOS = true
                        conn.pendingResetAtNanos = now
                        conn.stream.setEventObserver(null)
                        return segsThisTurn
                    }
                    out.add(
                        buildRawRST(
                            srcIP = conn.key.dstIP, srcPort = conn.key.dstPort,
                            dstIP = conn.key.srcIP, dstPort = conn.key.srcPort,
                            seq = conn.sndNxt, ack = conn.rcvNxt, ackFlag = true
                        )
                    )
                    tearDown(conn, resetStream = false)
                    return segsThisTurn + 1
                }

                TsubasaStream.NonBlockingReadResult.WouldBlock -> return segsThisTurn
            }
        }

        if (segsThisTurn == maxSegs && lastRemainingReadBytes > 0) {
            val maxWin = minOf(conn.sndWnd, MAX_LOCAL_IN_FLIGHT.toLong()).toInt()
            if (maxWin - conn.txBytes > 0) {
                enqueueStreamEvent(conn.key)
            }
        }
        return segsThisTurn
    }

    private fun tearDown(conn: TCPConn, resetStream: Boolean) {
        conn.stream.setEventObserver(null)
        if (resetStream) {
            conn.stream.reset(4)
        } else {
            conn.stream.close()
        }
        conns.remove(conn.key)
        activeKeysLock.withLock { activeKeys.remove(conn.key) }
    }

    // MARK: - Maintenance Timer (Retx + Idle Sweep, 0 Hz When Empty)

    private fun onMaintenanceTick() {
        if (stopped) return
        val now = System.nanoTime()
        val out = ArrayList<ByteArray>(MAX_DELIVER_BATCH)
        val toDrop = ArrayList<TCPConn>()

        for (conn in conns.values) {
            if (conn.pendingResetToOS && (!conn.hasTxPending || (now - conn.pendingResetAtNanos) >= PENDING_RESET_DRAIN_NANOS)) {
                out.add(
                    buildRawRST(
                        srcIP = conn.key.dstIP, srcPort = conn.key.dstPort,
                        dstIP = conn.key.srcIP, dstPort = conn.key.srcPort,
                        seq = conn.sndNxt, ack = conn.rcvNxt, ackFlag = true
                    )
                )
                toDrop.add(conn)
                continue
            }
            if (conn.state == TCPState.TIME_WAIT) {
                val at = conn.closedAtNanos
                if (at != null && (now - at) * 1e-9 >= TIME_WAIT_SEC) {
                    toDrop.add(conn)
                }
                continue
            }
            if ((now - conn.lastActivityNanos) * 1e-9 >= IDLE_CONN_SEC) {
                toDrop.add(conn)
                continue
            }
            if (conn.hasTxPending) {
                var retxForConn = 0
                var i = conn.txHead
                while (i < conn.txQueue.size && retxForConn < MAX_RETX_PER_BURST && out.size < MAX_DELIVER_BATCH) {
                    val seg = conn.txQueue[i]
                    if (seg.sacked) {
                        i += 1
                        continue
                    }
                    if ((now - seg.sentAtNanos) * 1e-9 < RETX_INTERVAL_SEC) {
                        break
                    }
                    if (seg.retries >= MAX_RETX_ATTEMPTS) {
                        toDrop.add(conn)
                        break
                    }
                    seg.retries += 1
                    seg.sentAtNanos = now
                    conn.inRecovery = true
                    conn.recoverSeq = conn.sndNxt
                    out.add(buildSegment(conn, seg.seq, seg.flags, seg.options, seg.payload, now))
                    retxForConn += 1
                    i += 1
                }
            }
        }

        for (c in toDrop) {
            tearDown(c, resetStream = c.state != TCPState.TIME_WAIT && !c.pendingResetToOS)
        }
        if (out.isNotEmpty()) {
            deliverBatched(out)
        }
        rescheduleTimer()
    }

    private fun rescheduleTimer() {
        timerFuture?.cancel(false)
        timerFuture = null
        timerGen += 1L
        if (stopped || conns.isEmpty()) return // Truly 0 Hz when empty

        var needFast = false
        for (c in conns.values) {
            if (c.hasTxPending || c.pendingResetToOS || c.state == TCPState.TIME_WAIT || c.state == TCPState.SYN_RECEIVED) {
                needFast = true
                break
            }
        }
        val delayMs = if (needFast) 80L else 30_000L
        val myGen = timerGen
        timerFuture = try {
            bridgeExec.schedule({
                if (timerGen == myGen) {
                    try {
                        onMaintenanceTick()
                    } catch (_: Exception) {}
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) {
            null
        }
    }

    // MARK: - IPv4 + TCP Packet Codec

    private fun advertisedRecvWindow(conn: TCPConn, cachedStreamWriteCap: Int? = null): Int {
        val streamRoom = cachedStreamWriteCap ?: conn.stream.availableWriteCapacity
        val pending = conn.pendingToStream.count
        val avail = minOf(LOCAL_RECV_WINDOW, maxOf(0, streamRoom - pending))
        conn.lastAdvertisedWnd = avail
        return avail
    }

    private fun buildSegment(
        conn: TCPConn,
        seq: Int,
        flags: Int,
        options: ByteArray,
        payload: ByteArray,
        nowNanos: Long = System.nanoTime(),
        cachedStreamWriteCap: Int? = null
    ): ByteArray {
        val rawWnd = advertisedRecvWindow(conn, cachedStreamWriteCap)
        val isSyn = (flags and FLAG_SYN) != 0
        val scaled = if (isSyn || !conn.wscaleNegotiated) {
            minOf(rawWnd, 65535)
        } else {
            minOf(rawWnd ushr OUR_WSCALE, 65535)
        }
        val emitInlineTS = !isSyn && conn.timestampsNegotiated
        return buildIPv4TCP(
            srcIP = conn.key.dstIP,
            srcPort = conn.key.dstPort,
            dstIP = conn.key.srcIP,
            dstPort = conn.key.srcPort,
            seq = seq,
            ack = conn.rcvNxt,
            flags = flags,
            window = scaled,
            hasTS = emitInlineTS,
            tsVal = if (emitInlineTS) currentTSVal(nowNanos) else 0,
            tsEcr = if (emitInlineTS) conn.tsRecent else 0,
            options = options,
            payload = payload
        )
    }

    private fun buildRawRST(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        seq: Int,
        ack: Int,
        ackFlag: Boolean
    ): ByteArray = buildIPv4TCP(
        srcIP = srcIP,
        srcPort = srcPort,
        dstIP = dstIP,
        dstPort = dstPort,
        seq = seq,
        ack = ack,
        flags = FLAG_RST or (if (ackFlag) FLAG_ACK else 0),
        window = 0,
        hasTS = false,
        tsVal = 0,
        tsEcr = 0,
        options = EMPTY_BYTES,
        payload = EMPTY_BYTES
    )

    private fun buildIPv4TCP(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        seq: Int,
        ack: Int,
        flags: Int,
        window: Int,
        hasTS: Boolean,
        tsVal: Int,
        tsEcr: Int,
        options: ByteArray,
        payload: ByteArray
    ): ByteArray {
        val tsBytes = if (hasTS) 12 else 0
        val optPaddedLen = (tsBytes + options.size + 3) and 3.inv()
        val tcpHdrLen = 20 + optPaddedLen
        val tcpLen = tcpHdrLen + payload.size
        val totalLen = 20 + tcpLen
        val buf = ByteArray(totalLen)

        // IPv4 Header (20 B)
        buf[0] = 0x45
        buf[2] = ((totalLen ushr 8) and 0xFF).toByte()
        buf[3] = (totalLen and 0xFF).toByte()
        ipIDCounter = (ipIDCounter + 1) and 0xFFFF
        val ipID = ipIDCounter
        buf[4] = ((ipID ushr 8) and 0xFF).toByte()
        buf[5] = (ipID and 0xFF).toByte()
        buf[6] = 0x40 // DF
        buf[8] = 64   // TTL
        buf[9] = 6    // TCP
        buf[12] = ((srcIP ushr 24) and 0xFF).toByte()
        buf[13] = ((srcIP ushr 16) and 0xFF).toByte()
        buf[14] = ((srcIP ushr 8) and 0xFF).toByte()
        buf[15] = (srcIP and 0xFF).toByte()
        buf[16] = ((dstIP ushr 24) and 0xFF).toByte()
        buf[17] = ((dstIP ushr 16) and 0xFF).toByte()
        buf[18] = ((dstIP ushr 8) and 0xFF).toByte()
        buf[19] = (dstIP and 0xFF).toByte()
        val ipCS = onesComplementChecksum(buf, 0, 20, 0L)
        buf[10] = ((ipCS ushr 8) and 0xFF).toByte()
        buf[11] = (ipCS and 0xFF).toByte()

        // TCP Header
        buf[20] = ((srcPort ushr 8) and 0xFF).toByte()
        buf[21] = (srcPort and 0xFF).toByte()
        buf[22] = ((dstPort ushr 8) and 0xFF).toByte()
        buf[23] = (dstPort and 0xFF).toByte()
        buf[24] = ((seq ushr 24) and 0xFF).toByte()
        buf[25] = ((seq ushr 16) and 0xFF).toByte()
        buf[26] = ((seq ushr 8) and 0xFF).toByte()
        buf[27] = (seq and 0xFF).toByte()
        buf[28] = ((ack ushr 24) and 0xFF).toByte()
        buf[29] = ((ack ushr 16) and 0xFF).toByte()
        buf[30] = ((ack ushr 8) and 0xFF).toByte()
        buf[31] = (ack and 0xFF).toByte()
        buf[32] = ((tcpHdrLen / 4) shl 4).toByte()
        buf[33] = (flags and 0xFF).toByte()
        buf[34] = ((window ushr 8) and 0xFF).toByte()
        buf[35] = (window and 0xFF).toByte()

        var optOff = 40
        if (hasTS) {
            buf[optOff] = 1
            buf[optOff + 1] = 1
            buf[optOff + 2] = 8
            buf[optOff + 3] = 10
            buf[optOff + 4] = ((tsVal ushr 24) and 0xFF).toByte()
            buf[optOff + 5] = ((tsVal ushr 16) and 0xFF).toByte()
            buf[optOff + 6] = ((tsVal ushr 8) and 0xFF).toByte()
            buf[optOff + 7] = (tsVal and 0xFF).toByte()
            buf[optOff + 8] = ((tsEcr ushr 24) and 0xFF).toByte()
            buf[optOff + 9] = ((tsEcr ushr 16) and 0xFF).toByte()
            buf[optOff + 10] = ((tsEcr ushr 8) and 0xFF).toByte()
            buf[optOff + 11] = (tsEcr and 0xFF).toByte()
            optOff += 12
        }
        if (options.isNotEmpty()) {
            System.arraycopy(options, 0, buf, optOff, options.size)
        }
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, buf, 20 + tcpHdrLen, payload.size)
        }

        var pseudo = 0L
        pseudo += (srcIP ushr 16) and 0xFFFFL
        pseudo += srcIP and 0xFFFFL
        pseudo += (dstIP ushr 16) and 0xFFFFL
        pseudo += dstIP and 0xFFFFL
        pseudo += 6L
        pseudo += tcpLen.toLong()
        val tcpCS = onesComplementChecksum(buf, 20, tcpLen, pseudo)
        buf[36] = ((tcpCS ushr 8) and 0xFF).toByte()
        buf[37] = (tcpCS and 0xFF).toByte()
        return buf
    }
}

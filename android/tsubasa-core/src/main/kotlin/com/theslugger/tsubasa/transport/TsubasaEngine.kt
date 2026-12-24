// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.link.HARQConfig
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.PathEstimator
import com.theslugger.tsubasa.link.ReorderBuffer
import com.theslugger.tsubasa.link.SizeWindowCalibrator
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.WireShaper
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.stream.LocalTCPBridge
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.StreamException
import com.theslugger.tsubasa.stream.StreamStats
import com.theslugger.tsubasa.stream.TsubasaStream
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.ProbeSpec
import com.theslugger.tsubasa.wire.SizingParams
import com.theslugger.tsubasa.wire.SizingPolicy
import java.net.DatagramSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Pure Kotlin `tsubasa-stealth` (**Wire Protocol v2**, upstream `v310.29`) VPN Tunnel Engine
 * for Android `VpnService` & JVM.
 *
 * - Hard-cut Wire v2 (`Version = 2`, `MinVersion = 2`) with clear `UnsupportedVersion` surfacing
 * - Piggybacked TLV `LinkFields` (`FieldReport`, `FieldSeen`, `FieldFEC`, `FieldShape`, `FieldEvery`, etc.)
 * - Unified per-path `PathEstimator` (receiver-clock delivery rate, OWD queue, BBR + Careful Resume)
 * - 4 Stream <-> Link contracts (`wantReports(250ms)`, `reportNow`, `wake=false` on STREAM, `filler=true`)
 * - 256-slot power-of-2 `ReorderBuffer` + statistical `10^-6` failover + strict **0 Hz** idle silence
 * - Async TCP/TLS `streamPulse` (`setLossless(5s)` + immediate reconnect when `sessionAge >= 200ms`)
 * - QUIC / DTLS / TLS / Plain AES-256-CTR obfuscation + make-before-break port hopping + Android Doze support
 */
class TsubasaEngine(
    logSink: ((String) -> Unit)? = null,
    private val udpProtector: ((DatagramSocket) -> Boolean)? = null,
    private val tcpProtector: ((Socket) -> Boolean)? = null
) {
    companion object {
        const val ENGINE_VERSION = "3.2.0-kotlin"
        private const val IDLE_QUIET_SECONDS = 5.5
        private const val STREAM_IDLE_SECONDS = 120.0
        private const val STREAM_KEEPALIVE_SECONDS = 20.0

        internal fun findUnsupportedVersion(t: Throwable?): TsubasaCryptoException.UnsupportedVersion? {
            var cur = t
            while (cur != null) {
                if (cur is TsubasaCryptoException.UnsupportedVersion) return cur
                cur = cur.cause
            }
            return null
        }

        internal fun formatVersionMismatch(u: TsubasaCryptoException.UnsupportedVersion): String =
            "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）"
    }

    private sealed class ActiveTransport(val wireName: String) {
        object None : ActiveTransport("none")
        class Udp(val wire: UDPMultiPath) : ActiveTransport("udp")
        class Stream(val stream: TCPTLSStream) : ActiveTransport("tcp/tls")
    }

    private val stateLock = ReentrantLock()
    private val reorderLock = ReentrantLock()
    private val deliverRef = AtomicReference<((List<ByteArray>) -> Unit)?>(null)
    private val fallbackEstimator = PathEstimator()

    private var scheduler: ScheduledExecutorService? = null
    private val reconnectExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "yamabiko-reconnect").apply { isDaemon = true }
    }
    private val logger = RingLogger(RingLogger.DEFAULT_CAPACITY, logSink)

    // Core mutable state guarded by stateLock
    private var running = false
    private var stopping = false
    private var config: TunnelConfig? = null
    private var endpoint: ServerEndpoint? = null
    private var psk: ByteArray? = null
    private var shaper: WireShaper? = null
    private var hopRange: IntRange? = null
    private var hopIntervalSec = 120.0
    private var keepaliveSec = 15.0

    private var transport: ActiveTransport = ActiveTransport.None
    private var link: TsubasaLink? = null
    private var reorder: ReorderBuffer? = null
    private var calibrator: SizeWindowCalibrator? = null

    // Single StreamConn per tunnel session (`relay/streams.go`)
    private var streamConn: StreamConn? = null
    private var streamToken: Long = 0L
    private var streamServer: String = ""
    private var tcpBridge: LocalTCPBridge? = null

    // TCP/TLS lossless lateness memory across reconnects
    private var streamLate: Long = 0L
    private var streamAnswers: Long = 0L

    private var haveCalib = false
    private var calibWin = DropWindow()
    private var calibMaxWire = 1360
    private var startedAtMs = 0L
    private var lastRXNanos = 0L
    private var lastProgressRXNanos = 0L
    private var lastTXNanos: Long? = null
    private var txUnansweredSinceNanos: Long? = null
    private var lastHSNanos = 0L
    private var allDeadSinceNanos: Long? = null
    private var consecutiveDeadUDPs = 0
    private var reconnecting = false
    private var pendingPathChange = false
    private var pathGeneration = 0L
    private var announcedHARQLinkID = -1L

    private var bytesUp = 0L
    private var bytesDown = 0L

    private var fastFuture: ScheduledFuture<*>? = null
    private var keepaliveFuture: ScheduledFuture<*>? = null
    private var fastTickCount = 0
    private var lastDataActivityNanos = 0L
    private var lastDataActivityReason = "init"
    private var lastFecAdaptDataNanos = -1L
    private var fecAdaptRounds = 0
    private var fecLastR = 0
    private var fecLogLinkID = -1L
    private var fecLogGens = 0L
    private var fecLogSources = 0L
    private var fecLogRepairs = 0L
    private var lastPathsDesc = ""

    fun start(rawConfig: TunnelConfig, deliverPackets: (List<ByteArray>) -> Unit) {
        stop()

        val cfg = normalized(rawConfig)
        val ep = ServerEndpoint.parse(cfg.server)
            ?: throw TsubasaEngineException("服务器地址无效: ${cfg.server}")
        val key = ConfigParsers.decodeHex(cfg.pskHex)
            ?: throw TsubasaEngineException("psk_hex 格式无效")
        if (key.size != TsubasaCrypto.PSK_SIZE) {
            throw TsubasaEngineException("psk_hex 必须为 32 字节十六进制字符串")
        }
        val hr = ConfigParsers.parsePortRange(cfg.portHop)
        val hi = ConfigParsers.parseDurationSeconds(cfg.portHopInterval, 120.0)
        val rawKa = ConfigParsers.parseDurationSeconds(cfg.keepalive, 15.0)
        val ka = if (rawKa > 0.0) maxOf(25.0, rawKa) else 0.0
        val lookMode = cfg.look.trim().lowercase()
        val effectiveLookName = cfg.lookName.trim().ifEmpty { cfg.tcpSNI.trim() }
        if (lookMode.isNotEmpty() && lookMode != "quic" && lookMode != "tls") {
            throw TsubasaEngineException("不支持的拟态模式: $lookMode")
        }
        if (lookMode.isNotEmpty() && effectiveLookName.isEmpty()) {
            throw TsubasaEngineException("启用浏览器拟态 (-look $lookMode) 需要配置伪装域名 (SNI / look_name)")
        }
        val wireShaper: WireShaper? = when {
            lookMode == "quic" -> MimicDataShaper(key, client = true)
            lookMode == "tls" -> null
            cfg.obfsEnabled -> Obfuscator(key, ObfsMode.fromWireName(cfg.obfsPrefix))
            else -> null
        }

        val sched = Executors.newScheduledThreadPool(2) { r ->
            Thread(r, "yamabiko-timer").apply { isDaemon = true }
        }
        deliverRef.set(deliverPackets)
        val nowNanos = System.nanoTime()
        stateLock.withLock {
            scheduler = sched
            config = cfg
            endpoint = ep
            psk = key
            shaper = wireShaper
            hopRange = hr
            hopIntervalSec = hi
            keepaliveSec = ka
            running = true
            stopping = false
            bytesUp = 0L
            bytesDown = 0L
            startedAtMs = System.currentTimeMillis()
            lastRXNanos = nowNanos
            lastProgressRXNanos = nowNanos
            lastDataActivityNanos = nowNanos
            lastFecAdaptDataNanos = -1L
            lastTXNanos = null
            txUnansweredSinceNanos = null
            lastHSNanos = nowNanos
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            haveCalib = false
            calibWin = DropWindow()
            calibMaxWire = cfg.maxWire
            reconnecting = false
            announcedHARQLinkID = -1L
            fastTickCount = 0
            fecAdaptRounds = 0
            fecLastR = 0
            lastPathsDesc = ""
            streamLate = 0L
            streamAnswers = 0L
        }

        val rawMode = cfg.transport.lowercase()
        val mode = when (rawMode) {
            "faketcp" -> {
                logger.log("notice: non-root Android VpnService lacks CAP_NET_RAW for Fake-TCP -> falling back to TCP/TLS${if (lookMode.isNotEmpty()) " (-look tls)" else ""}")
                "tcp"
            }
            "faketcp-auto" -> {
                logger.log("notice: non-root Android VpnService lacks CAP_NET_RAW for Fake-TCP -> falling back to auto (UDP + TCP/TLS)")
                "auto"
            }
            else -> rawMode
        }
        if (lookMode == "tls" && mode == "udp") {
            throw TsubasaEngineException("look=tls 仅适用于 TCP 流传输；UDP 请使用 look=quic")
        }
        val disguiseDesc = if (lookMode.isNotEmpty()) "look=$lookMode($effectiveLookName)" else "obfs=${if (cfg.obfsEnabled) cfg.obfsPrefix else "off"}"
        logger.log("--- connecting ${cfg.server} (transport=$mode $disguiseDesc pq=${cfg.pqEnabled} hop=${cfg.portHop} paths=${cfg.paths} mtu=${cfg.tunMTU} engine=$ENGINE_VERSION wire=v2) ---")

        try {
            when {
                mode == "tcp" || lookMode == "tls" -> establishStream(ep, key, cfg, sched)
                mode == "udp" -> establishUDP(ep, key, cfg, wireShaper, hr, hi, 6.0, sched)
                else -> {
                    try {
                        establishUDP(ep, key, cfg, wireShaper, hr, hi, 6.0, sched)
                    } catch (e: Exception) {
                        if (isStopped()) throw e
                        findUnsupportedVersion(e)?.let { u ->
                            logger.log("Wire v2 handshake rejected: ${formatVersionMismatch(u)}")
                            throw TsubasaEngineException(formatVersionMismatch(u), u)
                        }
                        logger.log("auto -> UDP failed (${e.message}), falling back to TCP/TLS")
                        establishStream(ep, key, cfg, sched)
                    }
                }
            }
            installTimers(sched)
        } catch (e: Exception) {
            stop()
            throw e
        }
    }

    fun stop() {
        val oldTransport: ActiveTransport
        val oldCalib: SizeWindowCalibrator?
        val oldStreamConn: StreamConn?
        val oldBridge: LocalTCPBridge?
        val oldSched: ScheduledExecutorService?
        val oldFast: ScheduledFuture<*>?
        val oldKA: ScheduledFuture<*>?
        stateLock.withLock {
            stopping = true
            running = false
            reconnecting = false
            oldTransport = transport
            oldCalib = calibrator
            oldStreamConn = streamConn
            oldBridge = tcpBridge
            oldSched = scheduler
            oldFast = fastFuture
            oldKA = keepaliveFuture
            transport = ActiveTransport.None
            link = null
            calibrator = null
            streamConn = null
            streamToken = 0L
            streamServer = ""
            tcpBridge = null
            scheduler = null
            fastFuture = null
            keepaliveFuture = null
        }
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCalib?.stop()
        reorderLock.withLock { reorder = null }
        deliverRef.set(null)
        oldFast?.cancel(false)
        oldKA?.cancel(false)
        oldSched?.shutdownNow()
        when (oldTransport) {
            is ActiveTransport.Udp -> oldTransport.wire.close()
            is ActiveTransport.Stream -> oldTransport.stream.close()
            ActiveTransport.None -> {}
        }
    }

    /** Reports whether the active UDP session negotiated `CAP_STREAM` (`1 << 3`). */
    val streamsAvailable: Boolean
        get() = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock false
            val lk = link ?: return@withLock false
            lk.hasCapability(TsubasaCrypto.CAP_STREAM)
        }

    /** Reports whether the active session is encrypted under post-quantum ML-KEM-768 phase-1 keys. */
    val pqSecured: Boolean
        get() = stateLock.withLock {
            if (!running || stopping) return@withLock false
            link?.secured == true
        }

    internal fun hasActiveStreamConn(): Boolean {
        val sc = stateLock.withLock { streamConn }
        return sc != null && !sc.isClosed
    }

    internal fun activeStreamToken(): Long = stateLock.withLock {
        val sc = streamConn
        if (sc != null && !sc.isClosed) streamToken else 0L
    }

    internal val isFastTimerArmed: Boolean
        get() = stateLock.withLock { fastFuture != null }

    internal fun fastTimerDebugState(): String {
        val now = System.nanoTime()
        return stateLock.withLock {
            val lk = link
            val dataAge = (now - lastDataActivityNanos) * 1e-9
            val hsAge = (now - lastHSNanos) * 1e-9
            val rbPending = reorderLock.withLock { reorder?.pendingCount ?: 0 }
            val dueStr = if (lk != null) {
                val owed = lk.ctl.owed.get()
                val due = lk.ctl.due.get()
                val dueFrom = lk.pathSet.send.mapIndexedNotNull { i, s ->
                    val d = s.dueFromNanos.get()
                    val a = s.asked
                    if (d != 0L || a > 0) "p$i(due=${if (d != 0L) "%.2fs".format((now - d) * 1e-9) else "0"},asked=$a,dead=${s.dead})" else null
                }
                "isDue=${lk.isDue}(owed=$owed,due=$due) isAsking=${lk.isAsking}$dueFrom hasPending=${lk.hasPendingFastWork()}"
            } else "no-link"
            "armed=${fastFuture != null} dataAge=${"%.2f".format(dataAge)}s($lastDataActivityReason) hsAge=${"%.2f".format(hsAge)}s rb=$rbPending $dueStr"
        }
    }

    fun openStream(addr: String): TsubasaStream {
        val conn = ensureStreamConn() ?: throw StreamException.Unavailable()
        return try {
            conn.open(addr)
        } catch (_: StreamException.Closed) {
            val fresh = ensureStreamConn() ?: throw StreamException.Unavailable()
            fresh.open(addr)
        }
    }

    fun streamStats(): StreamStats? {
        val sc = stateLock.withLock { streamConn } ?: return null
        return if (sc.isClosed) null else sc.stats
    }

    private fun wakeStreamConn() {
        val sc = stateLock.withLock { if (running && !stopping) streamConn else null }
        if (sc != null && !sc.isClosed) {
            sc.wake()
        }
    }

    private fun currentSteadyEstimator(): PathEstimator {
        val lk = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null else link
        }
        return lk?.steadyEstimator() ?: fallbackEstimator
    }

    private fun currentLinkReportNow(again: Boolean) {
        val lk = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null else link
        }
        lk?.reportNow(again)
    }

    /**
     * Refuses to create new [StreamConn] instances once [stopping] or `!running`.
     */
    private fun ensureStreamConn(): StreamConn? {
        val fast = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            if (!lk.hasCapability(TsubasaCrypto.CAP_STREAM)) return@withLock null
            val server = config?.server ?: return@withLock null
            val cur = if (streamServer == server) streamConn else null
            Triple(lk, server, cur to streamToken)
        } ?: return null

        val fastCur = fast.third.first
        if (fastCur != null && !fastCur.isClosed) {
            return fastCur
        }

        val lk = fast.first
        val server = fast.second
        val prevToken = fast.third.second
        val rawRttSec = lk.minRTTSeconds().takeIf { it > 0.0 } ?: (lk.handshakeRTTNanos() * 1e-9)
        val initRTT = if (rawRttSec > 0.0) rawRttSec.coerceIn(0.020, 0.300) else 0.300
        val initMSS = lk.maxStreamPayload()
        var token = Random.nextLong(1L, 0x1_0000_0000L)
        if (token == 0L || token == prevToken) {
            token = ((token + 1L) and 0xFFFF_FFFFL).let { if (it == 0L) 1L else it }
        }
        val candidate = StreamConn(
            StreamConfig(
                sendWithFiller = { pkt, filler -> sendStreamPacket(token, pkt, filler) },
                sendBatchWithFiller = { pkts, fillers -> sendStreamBatch(token, pkts, fillers) },
                maxPacket = { maxStreamPacket() },
                pathProvider = { currentSteadyEstimator() },
                reporting = { again -> currentLinkReportNow(again) },
                overhead = lk.streamOverhead(),
                streamWindow = StreamConfig.PROTOCOL_INITIAL_STREAM_WINDOW,
                connWindow = StreamConfig.PROTOCOL_INITIAL_CONN_WINDOW,
                sendBuffer = StreamConfig.DEFAULT_SEND_BUFFER,
                initialRTTSeconds = initRTT,
                initialMSS = if (initMSS > 0) initMSS else 1200,
                idleTimeoutSeconds = STREAM_IDLE_SECONDS,
                keepaliveSeconds = STREAM_KEEPALIVE_SECONDS,
                log = { msg -> logger.log(msg) }
            )
        )

        var chosen: StreamConn? = null
        var staleToClose: StreamConn? = null
        stateLock.withLock {
            val curLink = link
            if (!running || stopping || transport !is ActiveTransport.Udp || curLink == null ||
                !curLink.hasCapability(TsubasaCrypto.CAP_STREAM) || config?.server != server
            ) {
                staleToClose = candidate
                return@withLock
            }
            val existing = streamConn
            if (streamServer == server && existing != null && existing !== fastCur && !existing.isClosed) {
                chosen = existing
                staleToClose = candidate
                return@withLock
            }
            if (existing != null) {
                staleToClose = existing
            }
            streamConn = candidate
            streamToken = token
            streamServer = server
            chosen = candidate
        }
        staleToClose?.close()
        return chosen
    }

    private fun maxStreamPacket(): Int {
        val lk = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) null else link
        }
        return lk?.maxStreamPayload() ?: 0
    }

    private fun noteOutboundTXLocked(now: Long, byteCount: Long): UDPMultiPath? {
        val prevTX = lastTXNanos
        if (txUnansweredSinceNanos == null || (prevTX != null && (now - prevTX) * 1e-9 >= 5.0)) {
            txUnansweredSinceNanos = now
        }
        lastTXNanos = now
        lastDataActivityNanos = now
        lastDataActivityReason = "tx-bytes=$byteCount"
        bytesUp += byteCount
        return wakeFastTimerLocked(resumePortHop = true)
    }

    private fun sendStreamPacket(token: Long, pkt: ByteArray, filler: Boolean): Boolean {
        val now = System.nanoTime()
        val existingConn = if (filler) stateLock.withLock { streamConn } else null
        val noOpenStreams = filler && (existingConn == null || existingConn.openStreamCount == 0)
        val snap = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val wakeWire = if (noOpenStreams && fastFuture == null) {
                // Pure stream-layer housekeeping (e.g. ACK to peer's idle ACK_FREQ) while zero
                // streams are open and the engine is in 0 Hz idle mode: transmit normally without
                // re-arming the 40 Hz UDP fast timer or resetting idle quiet age.
                bytesUp += pkt.size.toLong()
                null
            } else {
                noteOutboundTXLocked(now, pkt.size.toLong())
            }
            Triple(lk, transport as ActiveTransport.Udp, wakeWire)
        } ?: return false
        snap.third?.setIdle(false)
        val sealed = try {
            snap.first.encodeStream(token, pkt, filler = filler)
        } catch (_: Exception) {
            return false
        }
        return snap.second.wire.send(sealed)
    }

    private fun sendStreamBatch(token: Long, pkts: List<ByteArray>, fillers: BooleanArray): Boolean {
        if (pkts.isEmpty()) return true
        var totalPayload = 0L
        var allFiller = true
        for (i in pkts.indices) {
            totalPayload += pkts[i].size.toLong()
            if (i >= fillers.size || !fillers[i]) allFiller = false
        }
        val now = System.nanoTime()
        val existingConn = if (allFiller) stateLock.withLock { streamConn } else null
        val noOpenStreams = allFiller && (existingConn == null || existingConn.openStreamCount == 0)
        val snap = stateLock.withLock {
            if (!running || stopping || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val wakeWire = if (noOpenStreams && fastFuture == null) {
                bytesUp += totalPayload
                null
            } else {
                noteOutboundTXLocked(now, totalPayload)
            }
            Triple(lk, transport as ActiveTransport.Udp, wakeWire)
        } ?: return false
        snap.third?.setIdle(false)
        val lk = snap.first
        val wire = snap.second.wire
        var sent = 0
        for (i in pkts.indices) {
            val f = if (i < fillers.size) fillers[i] else false
            val sealed = try {
                lk.encodeStream(token, pkts[i], filler = f)
            } catch (_: Exception) {
                break
            }
            if (!wire.send(sealed)) break
            sent += 1
        }
        return sent == pkts.size
    }

    fun pushPacket(pkt: ByteArray) {
        if (pkt.isEmpty() || pkt.size > 4096 || ((pkt[0].toInt() ushr 4) and 0x0F) != 4) return
        val (bridge, streamsAvail) = stateLock.withLock {
            if (!running || stopping) return
            val lk = link
            val avail = transport is ActiveTransport.Udp && lk != null && lk.hasCapability(TsubasaCrypto.CAP_STREAM)
            tcpBridge to avail
        }
        if (bridge != null && bridge.interceptOutboundSingle(pkt, allowNewStreams = streamsAvail)) {
            return
        }

        val now = System.nanoTime()
        val lk: TsubasaLink
        val tr: ActiveTransport
        val wakeWire: UDPMultiPath?
        stateLock.withLock {
            if (!running || stopping) return
            lk = link ?: return
            tr = transport
            wakeWire = noteOutboundTXLocked(now, pkt.size.toLong())
        }
        wakeWire?.setIdle(false)
        val wires = try {
            lk.encode(pkt)
        } catch (_: Exception) {
            return
        }
        for (w in wires) sendWire(w, tr)
    }

    fun pushPackets(packets: List<ByteArray>) {
        if (packets.isEmpty()) return
        val (bridge, streamsAvail) = stateLock.withLock {
            if (!running || stopping) return
            val lk = link
            val avail = transport is ActiveTransport.Udp && lk != null && lk.hasCapability(TsubasaCrypto.CAP_STREAM)
            tcpBridge to avail
        }
        val forward = if (bridge != null) {
            val rest = bridge.interceptOutbound(packets, allowNewStreams = streamsAvail)
            if (rest.isEmpty()) return
            rest
        } else {
            packets
        }

        val now = System.nanoTime()
        val lk: TsubasaLink
        val tr: ActiveTransport
        val wakeWire: UDPMultiPath?
        stateLock.withLock {
            if (!running || stopping) return
            lk = link ?: return
            tr = transport
            wakeWire = noteOutboundTXLocked(now, 0L)
        }
        wakeWire?.setIdle(false)
        var totalBytes = 0L
        for (pkt in forward) {
            if (pkt.isEmpty() || pkt.size > 4096 || ((pkt[0].toInt() ushr 4) and 0x0F) != 4) continue
            totalBytes += pkt.size.toLong()
            val wires = try {
                lk.encode(pkt)
            } catch (_: Exception) {
                continue
            }
            for (w in wires) sendWire(w, tr)
        }
        if (totalBytes > 0L) {
            stateLock.withLock { bytesUp += totalBytes }
        }
    }

    /** Called by Android `ConnectivityManager` on Wi-Fi <-> 5G transition. */
    fun handleNetworkPathChange() {
        val shouldStart = stateLock.withLock {
            if (!running || stopping) return@withLock false
            pathGeneration += 1L
            if (reconnecting) {
                pendingPathChange = true
                return@withLock false
            }
            true
        }
        if (!shouldStart) {
            logger.log("network path changed during reconnect -> interrupting stale attempt")
            return
        }
        logger.log("network path changed -> make-before-break reconnect")
        triggerReconnect("network path transition", preferStream = false, settleMs = 250L)
    }

    fun telemetrySnapshot(): TelemetrySnapshot {
        val (logCount, logSeq, logCap) = logger.meta()
        val snap = stateLock.withLock {
            val lk = link
            if (!running || lk == null) return@withLock null
            val up = maxOf(0, ((System.currentTimeMillis() - startedAtMs) / 1000L).toInt())
            val trName = if (transport is ActiveTransport.Udp && lk.hasCapability(TsubasaCrypto.CAP_STREAM)) {
                "udp+bbr"
            } else {
                transport.wireName
            }
            TelemetryStateSnap(config?.name ?: "", trName, up, lk, bytesUp, bytesDown, streamConn)
        } ?: return TelemetrySnapshot(
            running = false,
            logSeq = logSeq,
            logCount = logCount,
            logCap = logCap
        )

        val lk = snap.link
        val (del, rec) = lk.deliveryStats()
        val rep = lk.repairStats()
        val sc = snap.streamConn
        val sStats = if (sc != null && !sc.isClosed) sc.stats else null
        val linkRttMs = lk.lastRTTSeconds() * 1000.0
        val linkMinRttMs = lk.minRTTSeconds() * 1000.0
        val linkBwMbps = lk.btlBwBytesPerSec() * 8.0 / 1_000_000.0
        val streamBwMbps = (sStats?.bandwidthBps ?: 0.0) * 8.0 / 1_000_000.0
        val rttMs = if (linkRttMs > 0.0) linkRttMs else (sStats?.srttMs ?: 0.0)
        val minRttMs = if (linkMinRttMs > 0.0) linkMinRttMs else (sStats?.minRttMs ?: 0.0)
        val btlBwMbps = maxOf(linkBwMbps, streamBwMbps)
        val linkLossPct = lk.inboundLoss() * 100.0
        val streamLossPct = if (sStats != null && sStats.lossRate >= 0.0) sStats.lossRate * 100.0 else 0.0
        val lossPct = if (linkLossPct > 0.0) linkLossPct else streamLossPct
        val stats = TunnelStatsSnapshot(
            rttMs = rttMs,
            minRttMs = minRttMs,
            btlBwMbps = btlBwMbps,
            lossPct = lossPct,
            maxWire = lk.currentParams().maxWire,
            delivered = del,
            recovered = rec + (sStats?.tailRebuilt ?: 0L),
            bytesUp = snap.bytesUp,
            bytesDown = snap.bytesDown,
            harqNacks = lk.nackCount(),
            harqAnswered = rep.answered
        )
        return TelemetrySnapshot(
            running = true,
            active = snap.active,
            transport = snap.transport,
            pqSecured = lk.secured,
            uptimeSeconds = snap.uptimeSeconds,
            engineVersion = ENGINE_VERSION,
            stats = stats,
            paths = lk.pathsSnapshot(),
            logSeq = logSeq,
            logCount = logCount,
            logCap = logCap
        )
    }

    fun logsSnapshot(): LogsSnapshot = logger.snapshot()
    fun clearLogs() = logger.clear()

    private fun establishUDP(
        ep: ServerEndpoint,
        key: ByteArray,
        cfg: TunnelConfig,
        wireShaper: WireShaper?,
        hr: IntRange?,
        hi: Double,
        timeoutSec: Double,
        sched: ScheduledExecutorService,
        cancelCheck: (() -> Boolean)? = null
    ) {
        val effectiveCancel: () -> Boolean = cancelCheck ?: { isStopped() }
        val (savedWin, savedMaxWire, prevLink) = stateLock.withLock {
            val win = if (haveCalib) calibWin else DropWindow()
            val mw = if (haveCalib) calibMaxWire else cfg.maxWire
            Triple(win, mw, link)
        }
        val effectiveLookName = cfg.lookName.trim().ifEmpty { cfg.tcpSNI.trim() }

        val res = UDPMultiPath.dialAndHandshake(
            endpoint = ep,
            psk = key,
            paths = cfg.paths,
            shaper = wireShaper,
            look = cfg.look,
            lookName = effectiveLookName,
            pqEnabled = cfg.pqEnabled,
            hopRange = hr,
            hopIntervalSeconds = hi,
            timeoutSeconds = timeoutSec,
            isCancelled = effectiveCancel,
            protector = udpProtector,
            scheduler = sched,
            logger = logger,
            makeLink = { sess, rttNanos ->
                TsubasaLink(sess, savedWin, savedMaxWire, SizingPolicy.AUTO).apply {
                    setHandshakeRTT(rttNanos)
                    if (wireShaper != null) enableObfs(wireShaper.overhead)
                }
            },
            onDatagram = { wire -> handleInboundDatagram(wire, isStream = false) }
        )

        val lk = res.link
        if (cfg.fecEnabled) {
            lk.enableFEC(cfg.fecGen, cfg.fecMin)
            if (cfg.fecHARQ) lk.enableHARQ(HARQConfig())
            if (prevLink != null) lk.inheritFEC(prevLink)
        }
        if (res.wire.pathCount > 1) lk.openPaths(res.wire.pathCount)
        // Contract #1 & #3: declare FieldEvery(250ms) and wire non-STREAM FieldReport wakeup.
        lk.wantReports(TsubasaLink.REPORT_EVERY_NANOS)
        lk.onReport { wakeStreamConn() }
        if (prevLink != null) {
            lk.inheritRate(prevLink)
        }
        if (cfg.tunAddr.isNotBlank()) {
            lk.sayAddrs(listOf(cfg.tunAddr))
        }
        if (prevLink != null) {
            lk.sayInPlaceOf(prevLink)
        }

        val needReorder = cfg.reorder || res.wire.pathCount > 1
        val rb = if (needReorder) {
            ReorderBuffer(0L, 256, 40L).apply { acceptLate(1000L) }
        } else null

        val cal = SizeWindowCalibrator(
            maxWireInit = cfg.maxWire,
            sendReq = { g, specs -> sendCalibrationProbeReq(g, specs) },
            onResult = { w, mw -> applyCalibration(w, mw) },
            shouldRunPeriodic = { isActiveForPeriodicWork() },
            log = { msg -> logger.log(msg) }
        )

        val hasStreams = lk.hasCapability(TsubasaCrypto.CAP_STREAM)
        val vdnsIP = if (cfg.isRuleMode) {
            SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(cfg.tunAddr)) ?: 0L
        } else 0L
        val remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.firstOrNull() ?: "1.1.1.1") ?: 0x0101_0101L

        var streamToPing: StreamConn? = null
        var streamToClose: StreamConn? = null
        var bridgeToStop: LocalTCPBridge? = null
        val (oldTr, oldCal) = stateLock.withLock {
            val prev = transport
            val prevC = calibrator
            val now = System.nanoTime()
            transport = ActiveTransport.Udp(res.wire)
            link = lk
            calibrator = cal
            lastHSNanos = now
            lastRXNanos = now
            lastProgressRXNanos = now
            txUnansweredSinceNanos = null
            lastDataActivityNanos = now
            lastFecAdaptDataNanos = -1L
            allDeadSinceNanos = null
            announcedHARQLinkID = -1L
            fastTickCount = 0
            wakeFastTimerLocked(resumePortHop = false)

            if (hasStreams) {
                if (tcpBridge == null) {
                    tcpBridge = LocalTCPBridge(
                        tunMTU = cfg.tunMTU,
                        virtualDNSIP = vdnsIP,
                        remoteDNSIP = remoteDNSIP,
                        openStream = { addr -> openStream(addr) },
                        deliverToTUN = { pkts -> deliverFromBridge(pkts) }
                    )
                }
                val cur = streamConn
                if (cur != null) {
                    if (streamServer == cfg.server && !cur.isClosed) {
                        streamToPing = cur
                    } else {
                        streamToClose = cur
                        streamConn = null
                        streamToken = 0L
                        streamServer = cfg.server
                    }
                } else {
                    streamServer = cfg.server
                }
            } else {
                bridgeToStop = tcpBridge
                tcpBridge = null
                streamToClose = streamConn
                streamConn = null
                streamToken = 0L
                streamServer = ""
            }
            prev to prevC
        }
        bridgeToStop?.stop()
        oldCal?.stop()
        streamToClose?.close()
        reorderLock.withLock { reorder = rb }
        retireOldTransport(oldTr, sched)

        val streamDesc = if (hasStreams) "on(v2)" else "off(ip-over-udp)"
        val pqDesc = if (lk.secured) "mlkem768" else "off"
        val disguiseLabel = if (cfg.look.isNotBlank()) "look=${cfg.look}(ov=${wireShaper?.overhead ?: 0}B)" else "obfs=${if (wireShaper != null) cfg.obfsPrefix else "off"}"
        logger.log("UDP connected v${res.session.version} session=${lk.id} rtt=${res.rttMs}ms paths=${res.wire.pathCount} $disguiseLabel pq=$pqDesc maxWire=$savedMaxWire streams=$streamDesc")
        lk.encodeShapeCfg(savedWin, savedMaxWire)?.let { res.wire.send(it) }
        if (cfg.fecEnabled && cfg.fecHARQ) {
            val initFecCfg = if (prevLink != null) {
                lk.encodeFecKeep(cfg.fecMin, prevLink.isWide)
            } else {
                lk.encodeFecCfg(cfg.fecMin, 0)
            }
            initFecCfg?.let { res.wire.send(it) }
            stateLock.withLock { announcedHARQLinkID = lk.id }
        }
        if (prevLink != null) {
            res.wire.send(lk.keepalive())
        }
        // Flush any pending declarations (e.g. FieldEvery, FieldAddrs4, FieldPlace) right away.
        for (w in lk.tell()) res.wire.send(w)
        streamToPing?.ping()
        cal.start()
    }

    private fun establishStream(
        ep: ServerEndpoint,
        key: ByteArray,
        cfg: TunnelConfig,
        sched: ScheduledExecutorService
    ) {
        val streamHolder = AtomicReference<TCPTLSStream?>(null)
        val linkHolder = AtomicReference<TsubasaLink?>(null)
        val (savedLate, savedAnswers) = stateLock.withLock { streamLate to streamAnswers }
        val effectiveLookName = cfg.lookName.trim().ifEmpty { cfg.tcpSNI.trim() }
        val res = TCPTLSStream.dialAndHandshake(
            endpoint = ep,
            psk = key,
            sni = cfg.tcpSNI,
            insecure = cfg.tcpInsecure,
            look = cfg.look,
            lookName = effectiveLookName,
            pqEnabled = cfg.pqEnabled,
            protector = tcpProtector,
            makeLink = { sess, rttNanos ->
                TsubasaLink(sess, DropWindow(), SizingParams.MAX_UDP_PAYLOAD, SizingPolicy.AUTO).apply {
                    setHandshakeRTT(rttNanos)
                    setLossless(TCPTLSStream.STREAM_BEAT_NANOS)
                    wantReports(TsubasaLink.REPORT_EVERY_NANOS)
                    seedLateness(savedLate, savedAnswers)
                }
            },
            onMessage = { msg -> handleInboundDatagram(msg, isStream = true) },
            onDisconnect = { reason ->
                val curStream = streamHolder.get()
                val curLink = linkHolder.get()
                val ageNanos = curStream?.sessionAgeNanos ?: 0L
                if (curLink != null) {
                    val (late, ans) = curLink.lateness()
                    stateLock.withLock {
                        streamLate = late
                        streamAnswers = ans
                    }
                }
                val immediate = ageNanos >= TCPTLSStream.RECONNECT_IMMEDIATE_THRESHOLD_NANOS
                logger.log("TCP/TLS disconnected ($reason, age=${ageNanos / 1_000_000L}ms, immediate=$immediate)")
                triggerReconnect(reason, preferStream = false, settleMs = if (immediate) 0L else 200L)
            }
        )
        streamHolder.set(res.stream)

        val lk = res.link
        if (cfg.tunAddr.isNotBlank()) {
            lk.sayAddrs(listOf(cfg.tunAddr))
        }
        linkHolder.set(lk)

        var oldStreamConn: StreamConn? = null
        var oldBridge: LocalTCPBridge? = null
        val (oldTr, oldCal) = stateLock.withLock {
            val prev = transport
            val prevC = calibrator
            oldStreamConn = streamConn
            oldBridge = tcpBridge
            val now = System.nanoTime()
            transport = ActiveTransport.Stream(res.stream)
            link = lk
            calibrator = null
            streamConn = null
            streamToken = 0L
            streamServer = ""
            tcpBridge = null
            lastHSNanos = now
            lastRXNanos = now
            lastProgressRXNanos = now
            txUnansweredSinceNanos = null
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            prev to prevC
        }
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCal?.stop()
        reorderLock.withLock { reorder = null }
        retireOldTransport(oldTr, sched)

        res.stream.startPulse(lk, TCPTLSStream.STREAM_BEAT_MS)
        res.stream.signalPulse()
        val pqDesc = if (lk.secured) "mlkem768" else "off"
        val modeLabel = if (cfg.look.isNotBlank()) "look=${cfg.look}($effectiveLookName)" else "sni=${cfg.tcpSNI.ifEmpty { "none" }}"
        logger.log("TCP/TLS connected v${res.session.version} session=${lk.id} $modeLabel pq=$pqDesc")
    }

    private fun retireOldTransport(old: ActiveTransport, sched: ScheduledExecutorService) {
        when (old) {
            ActiveTransport.None -> {}
            is ActiveTransport.Udp -> {
                try {
                    sched.schedule({ old.wire.close() }, 2000L, TimeUnit.MILLISECONDS)
                } catch (_: Exception) {
                    old.wire.close()
                }
            }
            is ActiveTransport.Stream -> old.stream.close()
        }
    }

    private fun sendCalibrationProbeReq(gen: Long, specs: List<ProbeSpec>): Boolean {
        val (lk, tr, run) = stateLock.withLock { Triple(link, transport, running) }
        if (!run || lk == null || tr !is ActiveTransport.Udp) return false
        return try {
            tr.wire.send(lk.encodeProbeReq(gen, specs))
        } catch (_: Exception) {
            false
        }
    }

    private fun applyCalibration(win: DropWindow, maxWire: Int) {
        val (lk, tr) = stateLock.withLock {
            haveCalib = true
            calibWin = win
            calibMaxWire = maxWire
            link to transport
        }
        if (lk == null) return
        try { lk.setWindow(win, maxWire) } catch (_: Exception) {}
        if (tr is ActiveTransport.Udp) {
            lk.encodeShapeCfg(win, maxWire)?.let { tr.wire.send(it) }
        }
        logger.log("calibrated: shaping wire [${win.lo},${win.hi}] maxWire=$maxWire")
    }

    private fun handleInboundDatagram(wire: ByteArray, isStream: Boolean) {
        val snap = stateLock.withLock {
            if (!running) return
            val lk = link ?: return
            InboundSnap(lk, transport, calibrator)
        }
        val lk = snap.link
        val tr = snap.transport
        val cal = snap.calibrator

        val events = try {
            lk.decode(wire)
        } catch (_: Exception) {
            return
        }

        val now = System.nanoTime()
        var sawProgress = false
        var sawData = false
        var streamPackets: ArrayList<Pair<Long, ByteArray>>? = null
        val toDeliver = ArrayList<ByteArray>()

        for (ev in events) {
            when (ev) {
                is LinkEvent.Data -> {
                    sawProgress = true
                    sawData = true
                    if (!isStream && ev.ordered) {
                        val ready = reorderLock.withLock {
                            val rb = reorder ?: return@withLock listOf(ev.payload)
                            val list = ArrayList<ByteArray>()
                            list.addAll(rb.push(ev.seq, ev.payload, now))
                            list.addAll(rb.release(now))
                            list
                        }
                        toDeliver.addAll(ready)
                    } else {
                        toDeliver.add(ev.payload)
                    }
                }
                is LinkEvent.Stream -> {
                    sawProgress = true
                    val list = streamPackets ?: ArrayList<Pair<Long, ByteArray>>(1).also { streamPackets = it }
                    list.add(ev.token to ev.data)
                }
                is LinkEvent.FecCfg -> {
                    lk.setRedundancy(ev.redundancy)
                    lk.setEgressLoss(ev.lossPPM)
                }
                is LinkEvent.Nack -> {
                    sawProgress = true
                    if (!isStream) {
                        for (w in lk.answerNack(ev.entries)) sendWire(w, tr)
                    }
                }
                is LinkEvent.ProbeReq -> {
                    sawProgress = true
                    if (!isStream) {
                        for (sp in ev.specs) {
                            for (i in 0 until sp.count) {
                                lk.encodeProbe(ev.gen, sp.size)?.let { sendWire(it, tr) }
                            }
                        }
                    }
                }
                is LinkEvent.ShapeCfg -> {
                    sawProgress = true
                    try { lk.setWindow(ev.win, ev.maxWire) } catch (_: Exception) {}
                }
                is LinkEvent.Reported -> {
                    sawProgress = true
                }
                is LinkEvent.Answer -> {
                    // UDP: answer FlagWant / fresh declarations immediately;
                    // TCP/TLS stream: NEVER write inside readLoop — async pulse handles via heard(events)!
                    if (!isStream) {
                        lk.tellOn(ev.path)?.let { sendWire(it, tr) }
                    }
                }
                is LinkEvent.Keepalive -> {
                    // Keepalive with FlagWant triggers LinkEvent.Answer above; do not mask dead UDP uplink.
                }
                is LinkEvent.Probe -> {
                    sawProgress = true
                    cal?.onProbe(ev.gen, ev.size)
                }
                is LinkEvent.Reply -> {
                    for (w in ev.wires) sendWire(w, tr)
                }
                is LinkEvent.Ports, is LinkEvent.Carry, is LinkEvent.Addrs, is LinkEvent.Hops, is LinkEvent.Place -> {
                    sawProgress = true
                }
            }
        }

        // Strict 0 Hz idle preservation: when the fast timer is already disarmed and a peer's
        // background multipath keepalive (e.g. Go server 5s probeIdle without FlagWant) or idle
        // stream control frame (e.g. ACK_FREQ after 10s minRTT window rollover) marks an owed
        // FieldReport/FieldSeen, flush it directly on the RX thread instead of re-arming the 40 Hz
        // fast timer just to emit a standalone TypeNone 25ms later.
        val hasOpenStreams = if (streamPackets != null) {
            val sc = stateLock.withLock { streamConn }
            sc != null && sc.openStreamCount > 0
        } else false
        if (!isStream && !sawData && !hasOpenStreams && lk.isDue && !isFastTimerArmed) {
            for (w in lk.tell()) sendWire(w, tr)
        }

        val stillDue = !isStream && lk.isDue
        var targetConn: StreamConn? = null
        var matchedStreamPackets: ArrayList<ByteArray>? = null
        val wakeWire: UDPMultiPath? = stateLock.withLock {
            lastRXNanos = now
            val sp = streamPackets
            val sc = streamConn
            if (sp != null && sc != null) {
                val tok = streamToken
                var validBytes = 0L
                for (i in sp.indices) {
                    val item = sp[i]
                    if (item.first == tok) {
                        val out = matchedStreamPackets ?: ArrayList<ByteArray>(sp.size).also { matchedStreamPackets = it }
                        out.add(item.second)
                        validBytes += item.second.size.toLong()
                    }
                }
                if (matchedStreamPackets != null) {
                    targetConn = sc
                    bytesDown += validBytes
                }
            }
            if (sawProgress) {
                lastProgressRXNanos = now
                txUnansweredSinceNanos = null
                allDeadSinceNanos = null
            }
            val activeStreamRx = matchedStreamPackets != null && (hasOpenStreams || fastFuture != null)
            if (sawData || activeStreamRx) {
                consecutiveDeadUDPs = 0
                lastDataActivityNanos = now
                lastDataActivityReason = "rx-stream=${streamPackets?.size ?: 0}-data=${toDeliver.size}"
                wakeFastTimerLocked(resumePortHop = true)
            } else if (stillDue) {
                wakeFastTimerLocked(resumePortHop = false)
                null
            } else {
                null
            }
        }
        wakeWire?.setIdle(false)
        val tc = targetConn
        val mp = matchedStreamPackets
        if (tc != null && mp != null && mp.isNotEmpty()) {
            tc.receiveBatch(mp)
        }
        if (isStream && tr is ActiveTransport.Stream) {
            tr.stream.heard(events)
        }
        if (toDeliver.isNotEmpty()) deliverDown(toDeliver)
    }

    private fun deliverDown(packets: List<ByteArray>) {
        val valid = ArrayList<ByteArray>(packets.size)
        var bytes = 0L
        for (p in packets) {
            if (p.isEmpty() || p.size > 4096 || ((p[0].toInt() ushr 4) and 0x0F) != 4) continue
            valid.add(p)
            bytes += p.size.toLong()
        }
        if (valid.isEmpty()) return
        stateLock.withLock { bytesDown += bytes }
        deliverRef.get()?.invoke(valid)
    }

    private fun deliverFromBridge(packets: List<ByteArray>) {
        if (packets.isEmpty()) return
        deliverRef.get()?.invoke(packets)
    }

    private fun sendWire(wire: ByteArray, tr: ActiveTransport) {
        when (tr) {
            is ActiveTransport.Udp -> tr.wire.send(wire)
            is ActiveTransport.Stream -> tr.stream.send(wire)
            ActiveTransport.None -> {}
        }
    }

    private fun wakeFastTimerLocked(resumePortHop: Boolean): UDPMultiPath? {
        if (!running || stopping) return null
        val sched = scheduler ?: return null
        if (fastFuture != null) return null
        fastFuture = try {
            sched.scheduleAtFixedRate({ safeRun { onConsolidatedFastTick() } }, 25, 25, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            null
        }
        return if (resumePortHop && transport is ActiveTransport.Udp) {
            (transport as ActiveTransport.Udp).wire
        } else null
    }

    private fun isActiveForPeriodicWork(): Boolean {
        val now = System.nanoTime()
        return stateLock.withLock {
            running && fastFuture != null && (now - lastDataActivityNanos) * 1e-9 < 30.0
        }
    }

    internal fun jitteredKeepaliveDelayMs(baseSec: Double): Long =
        maxOf(1000L, (baseSec * 1000.0 * Random.nextDouble(0.7, 1.3)).toLong())

    private fun scheduleNextKeepalive(sched: ScheduledExecutorService, kaSec: Double): ScheduledFuture<*>? {
        if (kaSec <= 0.0) return null
        val delayMs = jitteredKeepaliveDelayMs(kaSec)
        return try {
            sched.schedule({
                safeRun { onKeepaliveTick() }
                var cancelNew: ScheduledFuture<*>? = null
                stateLock.withLock {
                    if (running && scheduler === sched && keepaliveSec > 0.0) {
                        keepaliveFuture = scheduleNextKeepalive(sched, keepaliveSec)
                    } else {
                        cancelNew = keepaliveFuture
                        keepaliveFuture = null
                    }
                }
                cancelNew?.cancel(false)
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            null
        }
    }

    private fun installTimers(sched: ScheduledExecutorService) {
        val (cfg, kaSec) = stateLock.withLock { config to keepaliveSec }
        if (cfg == null) return

        val fast = sched.scheduleAtFixedRate({ safeRun { onConsolidatedFastTick() } }, 25, 25, TimeUnit.MILLISECONDS)
        val ka = scheduleNextKeepalive(sched, kaSec)

        var oldFast: ScheduledFuture<*>? = null
        var oldKA: ScheduledFuture<*>? = null
        val installed = stateLock.withLock {
            if (!running) return@withLock false
            oldFast = fastFuture
            oldKA = keepaliveFuture
            fastFuture = fast
            keepaliveFuture = ka
            fastTickCount = 0
            true
        }
        oldFast?.cancel(false)
        oldKA?.cancel(false)
        if (!installed) {
            fast.cancel(false)
            ka?.cancel(false)
        }
    }

    private fun safeRun(block: () -> Unit) {
        try {
            block()
        } catch (_: Exception) {}
    }

    private fun onConsolidatedFastTick() {
        val now = System.nanoTime()
        val snap = stateLock.withLock {
            if (!running) return
            fastTickCount += 1
            FastTickSnap(link, transport, config, announcedHARQLinkID, fastTickCount, lastDataActivityNanos, lastHSNanos)
        }
        val lk = snap.link ?: return
        val cfg = snap.cfg ?: return
        val tr = snap.transport as? ActiveTransport.Udp ?: return
        val tick = snap.tick

        // 1. FEC flush + HARQ announce + HARQ NACK scan (25ms)
        if (cfg.fecEnabled) {
            for (w in lk.flush()) tr.wire.send(w)
            if (cfg.fecHARQ && snap.announcedID != lk.id) {
                lk.encodeFecCfg(cfg.fecMin, 0)?.let { tr.wire.send(it) }
                stateLock.withLock { announcedHARQLinkID = lk.id }
            }
            for (w in lk.nackScan()) tr.wire.send(w)
        }

        // 2. Reorder buffer hold release (25ms, exact deadline checked)
        val (flushed, reorderPending) = reorderLock.withLock {
            val rb = reorder ?: return@withLock emptyList<ByteArray>() to 0
            val out = rb.release(now)
            out to rb.pendingCount
        }
        if (flushed.isNotEmpty()) deliverDown(flushed)

        // 3. Wire v2 standalone TLV fields (owed reports & backoff declarations) + active-probe failover
        if (lk.isDue) {
            for (w in lk.tell()) tr.wire.send(w)
        }
        for (w in lk.pathProbes(now)) tr.wire.send(w)

        // 4. Failover watchdog every 40 ticks (~1.0s)
        if (tick % 40 == 0) onFailoverTick()

        // 5. Adaptive FEC feedback every 80 ticks (~2.0s)
        val dataAge = (now - snap.lastDataNanos) * 1e-9
        val hsAge = (now - snap.lastHSNanos) * 1e-9
        if (cfg.fecEnabled && tick % 80 == 0) {
            onFECAdaptTick(lk, tr.wire, cfg, dataAge, snap.lastDataNanos)
        }

        // 6. Path summary log every 400 ticks (~10s)
        if (lk.isMultipath && tick % 400 == 0) {
            val desc = lk.pathsSnapshot().joinToString(" | ") { p ->
                val star = if (p.active) "*" else ""
                when {
                    p.dead -> "${p.id}$star dead"
                    p.loss != null -> "%d%s %.1f%% %dms".format(p.id, star, p.loss * 100.0, p.rttMs)
                    else -> "${p.id}$star measuring"
                }
            }
            val changed = stateLock.withLock {
                if (lastPathsDesc == desc) false
                else {
                    lastPathsDesc = desc
                    true
                }
            }
            if (changed) logger.log("paths: $desc")
        }

        // 7. Auto-shift to strict 0 Hz IDLE gear once quiet >= 5.5s & queues/fields/asks drained
        if (dataAge >= IDLE_QUIET_SECONDS &&
            hsAge >= IDLE_QUIET_SECONDS &&
            reorderPending == 0 &&
            !lk.hasPendingFastWork() &&
            !lk.isDue &&
            !lk.isAsking &&
            (!cfg.fecEnabled || !cfg.fecHARQ || snap.announcedID == lk.id)
        ) {
            var toCancel: ScheduledFuture<*>? = null
            var idleWire: UDPMultiPath? = null
            stateLock.withLock {
                if (!running || fastFuture == null) return@withLock
                val freshAge = (System.nanoTime() - lastDataActivityNanos) * 1e-9
                if (freshAge < IDLE_QUIET_SECONDS || lk.isDue || lk.isAsking) return@withLock
                toCancel = fastFuture
                fastFuture = null
                if (transport is ActiveTransport.Udp) {
                    idleWire = (transport as ActiveTransport.Udp).wire
                }
            }
            toCancel?.cancel(false)
            idleWire?.setIdle(true)
        }
    }

    private fun onFECAdaptTick(
        lk: TsubasaLink,
        wire: UDPMultiPath,
        cfg: TunnelConfig,
        dataAge: Double,
        lastDataNanos: Long
    ) {
        val (loss, symbols) = lk.inboundLossSample()
        val peerK = (lk.peerGenerationSize() + 0.5).toInt()
        val k = if (peerK >= 1) minOf(peerK, FECConstants.MAX_GEN_K) else cfg.fecGen

        val r = when {
            symbols < 8 -> cfg.fecMin
            symbols < 32 -> FECMath.repairsFor(loss, k, cfg.fecTarget, cfg.fecMin, minOf(2, cfg.fecMax))
            else -> {
                val p = FECMath.wilsonUpper(loss, symbols, 1.645)
                FECMath.repairsFor(p, k, cfg.fecTarget, cfg.fecMin, cfg.fecMax)
            }
        }
        val shouldSend = stateLock.withLock {
            if (dataAge >= 5.0 && fecLastR == r && lastFecAdaptDataNanos == lastDataNanos) {
                false
            } else {
                lastFecAdaptDataNanos = lastDataNanos
                true
            }
        }
        if (!shouldSend) return

        val cfgFrame = if (symbols >= 128 && loss == 0.0) {
            lk.encodeFecWide(r, 0)
        } else {
            lk.encodeFecCfg(r, (loss * 1_000_000.0).toInt())
        }
        cfgFrame?.let { wire.send(it) }

        val logLine = stateLock.withLock {
            fecAdaptRounds += 1
            if (r == fecLastR && fecAdaptRounds < 10) return@withLock null
            fecLastR = r
            fecAdaptRounds = 0
            if (fecLogLinkID != lk.id) {
                fecLogLinkID = lk.id
                fecLogGens = 0L; fecLogSources = 0L; fecLogRepairs = 0L
            }
            val rep = lk.repairStats()
            val ds = rep.sources - fecLogSources
            val dr = rep.repairs - fecLogRepairs
            fecLogGens = rep.gens; fecLogSources = rep.sources; fecLogRepairs = rep.repairs
            val overhead = if (ds > 0L) 100.0 * dr.toDouble() / ds.toDouble() else 0.0
            "fec: inbound %.2f%% (%d syms, ~%d/gen) -> ask %d/gen | egress overhead %.1f%% (peer asks %d) | harq: %d nacks, %d ans"
                .format(loss * 100.0, symbols, k, r, overhead, rep.redundancy, lk.nackCount(), rep.answered)
        }
        if (logLine != null) logger.log(logLine)
    }

    private fun onKeepaliveTick() {
        val now = System.nanoTime()
        val pair = stateLock.withLock {
            if (!running) return@withLock null
            if (keepaliveSec > 0.0 && (now - lastDataActivityNanos) * 1e-9 < keepaliveSec * 0.6) {
                return@withLock null
            }
            link to transport
        } ?: return
        val lk = pair.first ?: return
        val tr = pair.second as? ActiveTransport.Udp ?: return
        tr.wire.send(lk.keepalive())
        // Wake fast timer briefly so late-answer follow-up runs; once FieldReport arrives it disarms back to 0 Hz.
        stateLock.withLock {
            if (running && !stopping) {
                wakeFastTimerLocked(resumePortHop = false)
            }
        }
    }

    private fun onFailoverTick() {
        val now = System.nanoTime()
        val action: Pair<String, Boolean>? = stateLock.withLock {
            if (!running || reconnecting) return@withLock null
            if (transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val cfg = config ?: return@withLock null

            var reason: String? = null
            if (lk.isSilent(now)) {
                if (allDeadSinceNanos == null) allDeadSinceNanos = now
                val since = allDeadSinceNanos!!
                if ((now - since) * 1e-9 >= 4.0 || !lk.isMultipath) {
                    reason = if (lk.isMultipath) "all UDP paths silent >= 4s" else "UDP path silent (10^-6 failover)"
                }
            } else {
                allDeadSinceNanos = null
            }

            val tx = lastTXNanos
            if (reason == null && tx != null && (now - tx) * 1e-9 < 5.0) {
                val unansweredSince = txUnansweredSinceNanos
                val unansweredFor = if (unansweredSince != null) (now - unansweredSince) * 1e-9 else 0.0
                val progressSilent = (now - lastProgressRXNanos) * 1e-9
                if (unansweredFor > 8.0 && progressSilent > 8.0) {
                    reason = "UDP uplink silent %.1fs (ignoring keepalives)".format(unansweredFor)
                }
            }

            if (reason == null) return@withLock null

            consecutiveDeadUDPs = if ((now - lastHSNanos) * 1e-9 > 30.0) 1 else consecutiveDeadUDPs + 1
            allDeadSinceNanos = null
            val escalate = cfg.transport.equals("auto", ignoreCase = true) && consecutiveDeadUDPs >= 2
            reason to escalate
        }

        if (action != null) {
            if (action.second) {
                logger.log("${action.first} (repeat in auto mode) -> escalating to TCP/TLS")
                triggerReconnect(action.first, preferStream = true)
            } else {
                logger.log("${action.first} -> make-before-break UDP reconnect")
                triggerReconnect(action.first, preferStream = false)
            }
        }
    }

    private fun triggerReconnect(reason: String, preferStream: Boolean, settleMs: Long = 0L) {
        val snap = stateLock.withLock {
            if (!running || stopping || reconnecting) return@withLock null
            val cfg = config ?: return@withLock null
            val ep = endpoint ?: return@withLock null
            val key = psk ?: return@withLock null
            val sched = scheduler ?: return@withLock null
            reconnecting = true
            pendingPathChange = false
            ReconnectSnap(cfg, ep, key, shaper, hopRange, hopIntervalSec, sched, pathGeneration)
        } ?: return

        reconnectExec.execute {
            try {
                if (settleMs > 0L) {
                    try { Thread.sleep(settleMs) } catch (_: InterruptedException) { return@execute }
                }
                var curGen = snap.initialGen
                var backoffMs = 200L
                val lookMode = snap.cfg.look.trim().lowercase()
                val rawMode = snap.cfg.transport.lowercase()
                val mode = when (rawMode) {
                    "faketcp" -> "tcp"
                    "faketcp-auto" -> "auto"
                    else -> rawMode
                }
                var tryStreamFirst = preferStream && mode == "auto"
                var udpFails = 0

                while (!isStopped()) {
                    val latestGen = stateLock.withLock {
                        pendingPathChange = false
                        pathGeneration
                    }
                    if (latestGen != curGen) {
                        curGen = latestGen
                        backoffMs = 200L
                        udpFails = 0
                        tryStreamFirst = false
                        try { Thread.sleep(250L) } catch (_: InterruptedException) { return@execute }
                    }

                    val attemptGen = curGen
                    val cancelled: () -> Boolean = {
                        stateLock.withLock { !running || stopping || pathGeneration != attemptGen }
                    }

                    try {
                        when {
                            mode == "tcp" || lookMode == "tls" -> establishStream(snap.ep, snap.key, snap.cfg, snap.sched)
                            mode == "udp" -> establishUDP(snap.ep, snap.key, snap.cfg, snap.shaper, snap.hr, snap.hi, 3.5, snap.sched, cancelled)
                            else -> {
                                if (tryStreamFirst) {
                                    try {
                                        establishStream(snap.ep, snap.key, snap.cfg, snap.sched)
                                    } catch (e: Exception) {
                                        if (isStopped()) return@execute
                                        if (findUnsupportedVersion(e) != null) throw e
                                        logger.log("reconnect: TCP/TLS escalation failed (${e.message}), retrying UDP")
                                        tryStreamFirst = false
                                        establishUDP(snap.ep, snap.key, snap.cfg, snap.shaper, snap.hr, snap.hi, 3.5, snap.sched, cancelled)
                                    }
                                } else {
                                    try {
                                        establishUDP(snap.ep, snap.key, snap.cfg, snap.shaper, snap.hr, snap.hi, 3.5, snap.sched, cancelled)
                                    } catch (e: Exception) {
                                        if (isStopped()) return@execute
                                        if (findUnsupportedVersion(e) != null) throw e
                                        if (cancelled()) continue
                                        udpFails += 1
                                        if (udpFails >= 2 && (snap.cfg.tcpSNI.isNotBlank() || snap.cfg.look.isNotBlank())) {
                                            logger.log("reconnect: UDP failed (${e.message}), trying TCP/TLS")
                                            establishStream(snap.ep, snap.key, snap.cfg, snap.sched)
                                        } else {
                                            throw e
                                        }
                                    }
                                }
                            }
                        }
                        val needsAnotherPass = stateLock.withLock { pendingPathChange || pathGeneration != attemptGen }
                        if (needsAnotherPass) {
                            logger.log("path changed during handshake -> refreshing on newest interface")
                            continue
                        }
                        logger.log("reconnected ($reason)")
                        return@execute
                    } catch (e: Exception) {
                        if (isStopped()) return@execute
                        findUnsupportedVersion(e)?.let { u ->
                            logger.log("reconnect aborted (Wire v2 version mismatch): ${formatVersionMismatch(u)}")
                            return@execute
                        }
                        if (cancelled()) {
                            backoffMs = 200L
                            continue
                        }
                        logger.log("reconnect retry failed: ${e.message}")
                        var rem = backoffMs
                        while (rem > 0L && !isStopped() && !cancelled()) {
                            val step = minOf(100L, rem)
                            try { Thread.sleep(step) } catch (_: InterruptedException) { return@execute }
                            rem -= step
                        }
                        backoffMs = minOf(backoffMs * 2L, 2000L)
                    }
                }
            } finally {
                stateLock.withLock {
                    reconnecting = false
                    pendingPathChange = false
                }
            }
        }
    }

    private fun isStopped(): Boolean = stateLock.withLock { !running || stopping }

    private fun normalized(raw: TunnelConfig): TunnelConfig {
        val server = raw.server.trim()
        val name = raw.name.trim().ifEmpty { server }
        val paths = if (raw.paths in 1..TsubasaCrypto.MAX_PATHS) raw.paths else 4
        val fecGen = if (raw.fecGen > 0) raw.fecGen else 16
        val fecMin = if (raw.fecMin > 0) raw.fecMin else 1
        val fecMax = if (raw.fecMax in 1..fecGen) raw.fecMax else minOf(4, fecGen)
        val fecTarget = if (raw.fecTarget > 0.0) raw.fecTarget else 0.001
        val obfsPrefix = raw.obfsPrefix.ifEmpty { "quic" }
        val look = raw.look.trim().lowercase()
        val lookName = raw.lookName.trim()
        val transport = raw.transport.ifEmpty { "auto" }
        val maxWire = if (raw.maxWire > 0) raw.maxWire else 1360
        return raw.copy(
            name = name,
            server = server,
            paths = paths,
            fecGen = fecGen,
            fecMin = fecMin,
            fecMax = fecMax,
            fecTarget = fecTarget,
            obfsEnabled = if (look.isNotEmpty()) false else raw.obfsEnabled,
            obfsPrefix = obfsPrefix,
            look = look,
            lookName = lookName,
            transport = transport,
            maxWire = maxWire
        )
    }

    private class TelemetryStateSnap(
        val active: String,
        val transport: String,
        val uptimeSeconds: Int,
        val link: TsubasaLink,
        val bytesUp: Long,
        val bytesDown: Long,
        val streamConn: StreamConn?
    )

    private class InboundSnap(
        val link: TsubasaLink,
        val transport: ActiveTransport,
        val calibrator: SizeWindowCalibrator?
    )

    private data class FastTickSnap(
        val link: TsubasaLink?,
        val transport: ActiveTransport,
        val cfg: TunnelConfig?,
        val announcedID: Long,
        val tick: Int,
        val lastDataNanos: Long,
        val lastHSNanos: Long
    )

    private data class ReconnectSnap(
        val cfg: TunnelConfig,
        val ep: ServerEndpoint,
        val key: ByteArray,
        val shaper: WireShaper?,
        val hr: IntRange?,
        val hi: Double,
        val sched: ScheduledExecutorService,
        val initialGen: Long
    )
}

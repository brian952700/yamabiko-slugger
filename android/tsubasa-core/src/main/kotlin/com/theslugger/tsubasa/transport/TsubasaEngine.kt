package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.fec.FECConstants
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.link.HARQConfig
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.ReorderBuffer
import com.theslugger.tsubasa.link.SizeWindowCalibrator
import com.theslugger.tsubasa.link.TsubasaLink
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
 * Pure Kotlin `tsubasa-stealth` VPN Tunnel Engine for Android `VpnService` & JVM.
 *
 * Full feature parity with Swift `TsubasaEngine`:
 * - 1-RTT X25519+PSK authenticated session (AES-256-GCM)
 * - QUIC / DTLS / TLS / Plain AES-256-CTR obfuscation
 * - Multi-path UDP (5G/CGNAT staggered probing) + make-before-break port hopping
 * - Immediate `SHAPECFG(1360)` + in-band `SizeWindowCalibrator`
 * - GF(256) Random Linear FEC + HARQ NACK + `FECDATAR` piggybacking + ReorderBuffer
 * - `auto` mode with 6s UDP timeout + `allPathsDead >= 4s` make-before-break reconnect & TCP/TLS escalation
 * - Android `VpnService.protect` socket hooks & Wi-Fi <-> 5G `handleNetworkPathChange()`
 */
class TsubasaEngine(
    logSink: ((String) -> Unit)? = null,
    private val udpProtector: ((DatagramSocket) -> Boolean)? = null,
    private val tcpProtector: ((Socket) -> Boolean)? = null
) {
    companion object {
        const val ENGINE_VERSION = "2.2.6-kotlin"
        private const val IDLE_QUIET_SECONDS = 5.5
    }

    private sealed class ActiveTransport(val wireName: String) {
        object None : ActiveTransport("none")
        class Udp(val wire: UDPMultiPath) : ActiveTransport("udp")
        class Stream(val stream: TCPTLSStream) : ActiveTransport("tcp/tls")
    }

    private val stateLock = ReentrantLock()
    private val reorderLock = ReentrantLock()
    private val deliverRef = AtomicReference<((List<ByteArray>) -> Unit)?>(null)

    private var scheduler: ScheduledExecutorService? = null
    private var reconnectExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "yamabiko-reconnect").apply { isDaemon = true }
    }
    private val logger = RingLogger(RingLogger.DEFAULT_CAPACITY, logSink)

    // Core mutable state guarded by stateLock
    private var running = false
    private var config: TunnelConfig? = null
    private var endpoint: ServerEndpoint? = null
    private var psk: ByteArray? = null
    private var obfuscator: Obfuscator? = null
    private var hopRange: IntRange? = null
    private var hopIntervalSec = 120.0
    private var keepaliveSec = 15.0

    private var transport: ActiveTransport = ActiveTransport.None
    private var link: TsubasaLink? = null
    private var reorder: ReorderBuffer? = null
    private var calibrator: SizeWindowCalibrator? = null
    private var streamConn: StreamConn? = null
    private var streamToken: Long = 0L
    private var streamServer: String = ""
    private var tcpBridge: LocalTCPBridge? = null
    private var haveCalib = false
    private var calibWin = DropWindow()
    private var calibMaxWire = 1360
    private var startedAtMs = 0L
    private var lastRXNanos = 0L
    private var lastProgressRXNanos = 0L
    private var lastTXNanos: Long? = null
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
        val obf = if (cfg.obfsEnabled) Obfuscator(key, ObfsMode.fromWireName(cfg.obfsPrefix)) else null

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
            obfuscator = obf
            hopRange = hr
            hopIntervalSec = hi
            keepaliveSec = ka
            running = true
            bytesUp = 0L
            bytesDown = 0L
            startedAtMs = System.currentTimeMillis()
            lastRXNanos = nowNanos
            lastProgressRXNanos = nowNanos
            lastDataActivityNanos = nowNanos
            lastFecAdaptDataNanos = -1L
            lastTXNanos = null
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
        }

        val mode = cfg.transport.lowercase()
        logger.log("--- connecting ${cfg.server} (transport=$mode obfs=${cfg.obfsPrefix} hop=${cfg.portHop} paths=${cfg.paths} mtu=${cfg.tunMTU} engine=kotlin) ---")

        try {
            when (mode) {
                "tcp" -> establishStream(ep, key, cfg, sched)
                "udp" -> establishUDP(ep, key, cfg, obf, hr, hi, 6.0, sched)
                else -> {
                    try {
                        establishUDP(ep, key, cfg, obf, hr, hi, 6.0, sched)
                    } catch (e: Exception) {
                        if (isStopped()) throw e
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

    /** Reports whether the active UDP session negotiated `CapStream` (BBR + Tail-FEC reliable streams). */
    val streamsAvailable: Boolean
        get() = stateLock.withLock {
            if (!running || transport !is ActiveTransport.Udp) return@withLock false
            val lk = link ?: return@withLock false
            lk.hasCapability(TsubasaCrypto.CAP_STREAM)
        }

    /**
     * Opens a reliable BBR + Tail-FEC stream directly to `addr` (`"host:port"`).
     * Returns immediately (1-RTT: `OPEN` rides in the first data packet).
     */
    fun openStream(addr: String): TsubasaStream {
        val conn = ensureStreamConn() ?: throw StreamException.Unavailable()
        return conn.open(addr)
    }

    fun streamStats(): StreamStats? = stateLock.withLock { streamConn?.stats }

    private fun ensureStreamConn(): StreamConn? {
        val (conn, oldToClose) = stateLock.withLock {
            if (!running || transport !is ActiveTransport.Udp) return@withLock (null to null)
            val lk = link ?: return@withLock (null to null)
            if (!lk.hasCapability(TsubasaCrypto.CAP_STREAM)) return@withLock (null to null)
            val server = config?.server ?: return@withLock (null to null)
            val cur = streamConn
            if (cur != null && !cur.isClosed && streamServer == server) {
                return@withLock (cur to null)
            }
            val old = streamConn
            var rawToken = Random.nextLong(1L, 0x1_0000_0000L)
            if (rawToken == streamToken) {
                rawToken = (rawToken + 1L) and 0xFFFF_FFFFL
                if (rawToken == 0L) rawToken = 1L
            }
            val token = rawToken
            val initRTT = lk.minRTTSeconds()
            val initMSS = lk.maxStreamPayload()
            val sc = StreamConn(
                StreamConfig(
                    send = { pkt -> sendStreamPacket(token, pkt) },
                    maxPacket = { maxStreamPacket() },
                    initialRTTSeconds = if (initRTT > 0.0) initRTT else 0.250,
                    initialMSS = if (initMSS > 0) initMSS else 1200,
                    tailRepair = true,
                    idleTimeoutSeconds = 110.0,
                    keepaliveSeconds = 25.0,
                    log = { msg -> logger.log(msg) }
                )
            )
            streamConn = sc
            streamToken = token
            streamServer = server
            sc to old
        }
        oldToClose?.close()
        return conn
    }

    private fun maxStreamPacket(): Int = stateLock.withLock {
        if (!running || transport !is ActiveTransport.Udp) return@withLock 0
        link?.maxStreamPayload() ?: 0
    }

    private fun sendStreamPacket(token: Long, pkt: ByteArray): Boolean {
        val now = System.nanoTime()
        val snap = stateLock.withLock {
            if (!running || transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            lastTXNanos = now
            lastDataActivityNanos = now
            bytesUp += pkt.size.toLong()
            val wakeWire = wakeFastTimerLocked(resumePortHop = true)
            Triple(lk, transport as ActiveTransport.Udp, wakeWire)
        } ?: return false
        snap.third?.setIdle(false)
        val sealed = try {
            snap.first.encodeStream(token, pkt)
        } catch (_: Exception) {
            return false
        }
        return snap.second.wire.send(sealed)
    }

    fun pushPacket(pkt: ByteArray) {
        if (pkt.isEmpty() || pkt.size > 4096 || ((pkt[0].toInt() ushr 4) and 0x0F) != 4) return
        val (bridge, streamsAvail) = stateLock.withLock {
            if (!running) return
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
            if (!running) return
            lastTXNanos = now
            lastDataActivityNanos = now
            wakeWire = wakeFastTimerLocked(resumePortHop = true)
            lk = link ?: return
            tr = transport
        }
        wakeWire?.setIdle(false)
        val wires = try {
            lk.encode(pkt)
        } catch (_: Exception) {
            return
        }
        for (w in wires) sendWire(w, tr)
        stateLock.withLock { bytesUp += pkt.size.toLong() }
    }

    fun pushPackets(packets: List<ByteArray>) {
        if (packets.isEmpty()) return
        val (bridge, streamsAvail) = stateLock.withLock {
            if (!running) return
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
            if (!running) return
            lastTXNanos = now
            lastDataActivityNanos = now
            wakeWire = wakeFastTimerLocked(resumePortHop = true)
            lk = link ?: return
            tr = transport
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
            if (!running) return@withLock false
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
            TelemetryStateSnap(config?.name ?: "", trName, up, lk, bytesUp, bytesDown, streamConn?.stats)
        } ?: return TelemetrySnapshot(
            running = false,
            logSeq = logSeq,
            logCount = logCount,
            logCap = logCap
        )

        val lk = snap.link
        val (del, rec) = lk.deliveryStats()
        val rep = lk.repairStats()
        val sStats = snap.streamStats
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
        obf: Obfuscator?,
        hr: IntRange?,
        hi: Double,
        timeoutSec: Double,
        sched: ScheduledExecutorService,
        cancelCheck: (() -> Boolean)? = null
    ) {
        val effectiveCancel: () -> Boolean = cancelCheck ?: { isStopped() }
        val res = UDPMultiPath.dialAndHandshake(
            endpoint = ep,
            psk = key,
            paths = cfg.paths,
            obfuscator = obf,
            hopRange = hr,
            hopIntervalSeconds = hi,
            timeoutSeconds = timeoutSec,
            isCancelled = effectiveCancel,
            protector = udpProtector,
            scheduler = sched,
            logger = logger,
            onDatagram = { wire -> handleInboundDatagram(wire, isStream = false) }
        )

        val (savedWin, savedMaxWire) = stateLock.withLock {
            if (haveCalib) calibWin to calibMaxWire else DropWindow() to cfg.maxWire
        }
        val lk = TsubasaLink(res.session, savedWin, savedMaxWire, SizingPolicy.AUTO)
        if (cfg.fecEnabled) {
            lk.enableFEC(cfg.fecGen, cfg.fecMin)
            if (cfg.fecHARQ) lk.enableHARQ(HARQConfig())
        }
        if (obf != null) lk.enableObfs(Obfuscator.OVERHEAD)
        if (res.wire.pathCount > 1) lk.openPaths(res.wire.pathCount)
        lk.enableAcks()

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
            lastDataActivityNanos = now
            lastFecAdaptDataNanos = -1L
            allDeadSinceNanos = null
            announcedHARQLinkID = -1L
            fastTickCount = 0
            wakeFastTimerLocked(resumePortHop = false)

            if (hasStreams && tcpBridge == null) {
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
                if (hasStreams && !cur.isClosed && streamServer == cfg.server) {
                    streamToPing = cur
                } else {
                    streamToClose = cur
                    streamConn = null
                    streamToken = 0L
                    streamServer = ""
                }
            }
            prev to prevC
        }
        oldCal?.stop()
        streamToClose?.close()
        reorderLock.withLock { reorder = rb }
        retireOldTransport(oldTr, sched)

        logger.log("UDP connected session=${lk.id} rtt=${res.rttMs}ms paths=${res.wire.pathCount} obfs=${cfg.obfsPrefix} maxWire=$savedMaxWire streams=${if (hasStreams) "on" else "off"}")
        res.wire.send(lk.encodeShapeCfg(savedWin, savedMaxWire))
        if (cfg.fecEnabled && cfg.fecHARQ) {
            res.wire.send(lk.encodeFecCfg(cfg.fecMin, 0))
            stateLock.withLock { announcedHARQLinkID = lk.id }
        }
        // Rebind surviving StreamConn token to the new UDP session immediately.
        streamToPing?.ping()
        cal.start()
    }

    private fun establishStream(
        ep: ServerEndpoint,
        key: ByteArray,
        cfg: TunnelConfig,
        sched: ScheduledExecutorService
    ) {
        val res = TCPTLSStream.dialAndHandshake(
            endpoint = ep,
            psk = key,
            sni = cfg.tcpSNI,
            insecure = cfg.tcpInsecure,
            protector = tcpProtector,
            scheduler = sched,
            onMessage = { msg -> handleInboundDatagram(msg, isStream = true) },
            onDisconnect = { reason ->
                logger.log("TCP/TLS disconnected ($reason)")
                triggerReconnect(reason, preferStream = false)
            }
        )

        val lk = TsubasaLink(res.session, DropWindow(), SizingParams.MAX_UDP_PAYLOAD, SizingPolicy.AUTO)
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
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            prev to prevC
        }
        oldBridge?.stop()
        oldStreamConn?.close()
        oldCal?.stop()
        reorderLock.withLock { reorder = null }
        retireOldTransport(oldTr, sched)

        res.stream.startPulse { lk.keepalive() }
        logger.log("TCP/TLS connected session=${lk.id} sni=${cfg.tcpSNI.ifEmpty { "none" }}")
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
            tr.wire.send(lk.encodeShapeCfg(win, maxWire))
        }
        logger.log("calibrated: shaping wire [${win.lo},${win.hi}] maxWire=$maxWire")
    }

    private fun handleInboundDatagram(wire: ByteArray, isStream: Boolean) {
        val snap = stateLock.withLock {
            if (!running) return
            val lk = link ?: return
            InboundSnap(lk, transport, calibrator, streamConn, streamToken)
        }
        val lk = snap.link
        val tr = snap.transport
        val cal = snap.calibrator
        val activeStreamConn = snap.streamConn
        val activeStreamToken = snap.streamToken

        val events = try {
            lk.decode(wire)
        } catch (_: Exception) {
            return
        }

        val now = System.nanoTime()
        var sawProgress = false
        var sawData = false
        var sawStreamKA = false
        var streamBytesDown = 0L
        var streamPackets: ArrayList<ByteArray>? = null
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
                            list.addAll(rb.flush(now))
                            list
                        }
                        toDeliver.addAll(ready)
                    } else {
                        toDeliver.add(ev.payload)
                    }
                }
                is LinkEvent.Stream -> {
                    sawProgress = true
                    sawData = true
                    if (activeStreamConn != null && ev.token == activeStreamToken) {
                        streamBytesDown += ev.data.size.toLong()
                        val list = streamPackets ?: ArrayList<ByteArray>(1).also { streamPackets = it }
                        list.add(ev.data)
                    }
                }
                is LinkEvent.FecCfg -> {
                    lk.setRedundancy(ev.redundancy)
                    lk.setEgressLoss(ev.lossPPM)
                }
                is LinkEvent.Nack -> {
                    sawProgress = true
                    for (w in lk.answerNack(ev.entries)) sendWire(w, tr)
                }
                is LinkEvent.ProbeReq -> {
                    sawProgress = true
                    for (sp in ev.specs) {
                        for (i in 0 until sp.count) {
                            lk.encodeProbe(ev.gen, sp.size)?.let { sendWire(it, tr) }
                        }
                    }
                }
                is LinkEvent.ShapeCfg -> {
                    sawProgress = true
                    try { lk.setWindow(ev.win, ev.maxWire) } catch (_: Exception) {}
                }
                is LinkEvent.Ack -> {
                    sawProgress = true
                }
                LinkEvent.Keepalive -> {
                    if (isStream) sawStreamKA = true
                }
                is LinkEvent.Probe -> {
                    sawProgress = true
                    cal?.onProbe(ev.gen, ev.size)
                }
            }
        }

        val needsFastAck = !isStream && lk.hasOwedAcks()
        val wakeWire: UDPMultiPath? = stateLock.withLock {
            lastRXNanos = now
            if (streamBytesDown > 0L) {
                bytesDown += streamBytesDown
            }
            if (sawProgress) {
                lastProgressRXNanos = now
                allDeadSinceNanos = null
            }
            if (sawData) {
                consecutiveDeadUDPs = 0
                lastDataActivityNanos = now
                wakeFastTimerLocked(resumePortHop = true)
            } else if (needsFastAck) {
                wakeFastTimerLocked(resumePortHop = false)
                null
            } else {
                null
            }
        }
        wakeWire?.setIdle(false)
        val sp = streamPackets
        if (sp != null && sp.isNotEmpty() && activeStreamConn != null) {
            activeStreamConn.receiveBatch(sp)
        }
        if (isStream && tr is ActiveTransport.Stream) {
            tr.stream.noteAuthenticated(sawStreamKA)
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

    /**
     * Delivers synthetic TCP segments from `LocalTCPBridge` to TUN without double-counting `bytesDown`
     * (stream payload bytes are already tallied on inbound `LinkEvent.Stream` frames).
     */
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
        if (!running) return null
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

    private fun installTimers(sched: ScheduledExecutorService) {
        val (cfg, kaSec) = stateLock.withLock { config to keepaliveSec }
        if (cfg == null) return

        val fast = sched.scheduleAtFixedRate({ safeRun { onConsolidatedFastTick() } }, 25, 25, TimeUnit.MILLISECONDS)
        val ka = if (kaSec > 0.0) {
            val ms = maxOf(1000L, (kaSec * 1000.0).toLong())
            sched.scheduleAtFixedRate({ safeRun { onKeepaliveTick() } }, ms, ms, TimeUnit.MILLISECONDS)
        } else null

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
                tr.wire.send(lk.encodeFecCfg(cfg.fecMin, 0))
                stateLock.withLock { announcedHARQLinkID = lk.id }
            }
            for (w in lk.nackScan()) tr.wire.send(w)
        }

        // 2. Reorder buffer hold flush (25ms)
        val (flushed, reorderPending) = reorderLock.withLock {
            val rb = reorder ?: return@withLock emptyList<ByteArray>() to 0
            val out = rb.flush(now)
            out to rb.pendingCount
        }
        if (flushed.isNotEmpty()) deliverDown(flushed)

        // 3. Multi-path probes (active/initial only)
        for (w in lk.pathProbes()) tr.wire.send(w)

        // 4. ACKs every 10 ticks (~250ms), or immediately on idle ACK wake
        val dataAge = (now - snap.lastDataNanos) * 1e-9
        val hsAge = (now - snap.lastHSNanos) * 1e-9
        val idleAckFlush = dataAge >= IDLE_QUIET_SECONDS && lk.hasOwedAcks()
        if ((tick % 10 == 0 || idleAckFlush) && lk.hasReceived()) {
            for (w in lk.encodeAcks()) tr.wire.send(w)
        }

        // 5. Failover watchdog every 40 ticks (~1.0s)
        if (tick % 40 == 0) onFailoverTick()

        // 6. Adaptive FEC feedback every 80 ticks (~2.0s)
        if (cfg.fecEnabled && tick % 80 == 0) {
            onFECAdaptTick(lk, tr.wire, cfg, dataAge, snap.lastDataNanos)
        }

        // 7. Path summary log every 400 ticks (~10s)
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

        // 8. Auto-shift to 0 Hz IDLE gear once quiet >= 5.5s & queues drained
        if (dataAge >= IDLE_QUIET_SECONDS &&
            hsAge >= IDLE_QUIET_SECONDS &&
            reorderPending == 0 &&
            !lk.hasPendingFastWork() &&
            (!cfg.fecEnabled || !cfg.fecHARQ || snap.announcedID == lk.id)
        ) {
            var toCancel: ScheduledFuture<*>? = null
            var idleWire: UDPMultiPath? = null
            stateLock.withLock {
                if (!running || fastFuture == null) return@withLock
                val freshAge = (System.nanoTime() - lastDataActivityNanos) * 1e-9
                if (freshAge < IDLE_QUIET_SECONDS) return@withLock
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

        wire.send(lk.encodeFecCfg(r, (loss * 1_000_000.0).toInt()))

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
    }

    private fun onFailoverTick() {
        val now = System.nanoTime()
        val action: Pair<String, Boolean>? = stateLock.withLock {
            if (!running || reconnecting) return@withLock null
            if (transport !is ActiveTransport.Udp) return@withLock null
            val lk = link ?: return@withLock null
            val cfg = config ?: return@withLock null
            val tx = lastTXNanos ?: return@withLock null

            if ((now - tx) * 1e-9 >= 5.0) {
                allDeadSinceNanos = null
                return@withLock null
            }

            val progressSilent = (now - lastProgressRXNanos) * 1e-9
            var reason: String? = null
            if (progressSilent > 8.0) {
                reason = "UDP uplink silent %.1fs (ignoring keepalives)".format(progressSilent)
            }
            if (lk.isMultipath && lk.allPathsDead()) {
                if (allDeadSinceNanos == null) allDeadSinceNanos = now
                val since = allDeadSinceNanos!!
                if ((now - since) * 1e-9 >= 4.0 && reason == null) {
                    reason = "all UDP tracks dead >= 4s"
                }
            } else {
                allDeadSinceNanos = null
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
            if (!running || reconnecting) return@withLock null
            val cfg = config ?: return@withLock null
            val ep = endpoint ?: return@withLock null
            val key = psk ?: return@withLock null
            val sched = scheduler ?: return@withLock null
            reconnecting = true
            pendingPathChange = false
            ReconnectSnap(cfg, ep, key, obfuscator, hopRange, hopIntervalSec, sched, pathGeneration)
        } ?: return

        reconnectExec.execute {
            try {
                if (settleMs > 0L) {
                    try { Thread.sleep(settleMs) } catch (_: InterruptedException) { return@execute }
                }
                var curGen = snap.initialGen
                var backoffMs = 200L
                val mode = snap.cfg.transport.lowercase()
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
                        stateLock.withLock { !running || pathGeneration != attemptGen }
                    }

                    try {
                        when (mode) {
                            "tcp" -> establishStream(snap.ep, snap.key, snap.cfg, snap.sched)
                            "udp" -> establishUDP(snap.ep, snap.key, snap.cfg, snap.obf, snap.hr, snap.hi, 3.5, snap.sched, cancelled)
                            else -> {
                                if (tryStreamFirst) {
                                    try {
                                        establishStream(snap.ep, snap.key, snap.cfg, snap.sched)
                                    } catch (e: Exception) {
                                        if (isStopped()) return@execute
                                        logger.log("reconnect: TCP/TLS escalation failed (${e.message}), retrying UDP")
                                        tryStreamFirst = false
                                        establishUDP(snap.ep, snap.key, snap.cfg, snap.obf, snap.hr, snap.hi, 3.5, snap.sched, cancelled)
                                    }
                                } else {
                                    try {
                                        establishUDP(snap.ep, snap.key, snap.cfg, snap.obf, snap.hr, snap.hi, 3.5, snap.sched, cancelled)
                                    } catch (e: Exception) {
                                        if (isStopped()) return@execute
                                        if (cancelled()) continue
                                        udpFails += 1
                                        if (udpFails >= 2 && snap.cfg.tcpSNI.isNotBlank()) {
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

    private fun isStopped(): Boolean = stateLock.withLock { !running }

    private fun normalized(raw: TunnelConfig): TunnelConfig {
        val server = raw.server.trim()
        val name = raw.name.trim().ifEmpty { server }
        val paths = if (raw.paths in 1..TsubasaCrypto.MAX_PATHS) raw.paths else 4
        val fecGen = if (raw.fecGen > 0) raw.fecGen else 16
        val fecMin = if (raw.fecMin > 0) raw.fecMin else 1
        val fecMax = if (raw.fecMax in 1..fecGen) raw.fecMax else minOf(4, fecGen)
        val fecTarget = if (raw.fecTarget > 0.0) raw.fecTarget else 0.001
        val obfsPrefix = raw.obfsPrefix.ifEmpty { "quic" }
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
            obfsPrefix = obfsPrefix,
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
        val streamStats: StreamStats?
    )

    private class InboundSnap(
        val link: TsubasaLink,
        val transport: ActiveTransport,
        val calibrator: SizeWindowCalibrator?,
        val streamConn: StreamConn?,
        val streamToken: Long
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
        val obf: Obfuscator?,
        val hr: IntRange?,
        val hi: Double,
        val sched: ScheduledExecutorService,
        val initialGen: Long
    )
}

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
        const val ENGINE_VERSION = "2.0.0-kotlin"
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

    private val timers = ArrayList<ScheduledFuture<*>>()
    private var ackTickCount = 0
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
        val ka = ConfigParsers.parseDurationSeconds(cfg.keepalive, 15.0)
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
            lastTXNanos = null
            lastHSNanos = nowNanos
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            haveCalib = false
            calibWin = DropWindow()
            calibMaxWire = cfg.maxWire
            reconnecting = false
            announcedHARQLinkID = -1L
            ackTickCount = 0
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
        val oldSched: ScheduledExecutorService?
        val oldTimers: List<ScheduledFuture<*>>
        stateLock.withLock {
            running = false
            reconnecting = false
            oldTransport = transport
            oldCalib = calibrator
            oldSched = scheduler
            oldTimers = ArrayList(timers)
            transport = ActiveTransport.None
            link = null
            calibrator = null
            scheduler = null
            timers.clear()
        }
        oldCalib?.stop()
        reorderLock.withLock { reorder = null }
        deliverRef.set(null)
        for (t in oldTimers) t.cancel(false)
        oldSched?.shutdownNow()
        when (oldTransport) {
            is ActiveTransport.Udp -> oldTransport.wire.close()
            is ActiveTransport.Stream -> oldTransport.stream.close()
            ActiveTransport.None -> {}
        }
    }

    fun pushPacket(pkt: ByteArray) {
        if (pkt.isEmpty() || pkt.size > 4096 || ((pkt[0].toInt() ushr 4) and 0x0F) != 4) return
        val lk: TsubasaLink
        val tr: ActiveTransport
        stateLock.withLock {
            if (!running) return
            lastTXNanos = System.nanoTime()
            lk = link ?: return
            tr = transport
        }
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
        val lk: TsubasaLink
        val tr: ActiveTransport
        stateLock.withLock {
            if (!running) return
            lastTXNanos = System.nanoTime()
            lk = link ?: return
            tr = transport
        }
        var totalBytes = 0L
        for (pkt in packets) {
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
            if (!running || link == null) return@withLock null
            val up = maxOf(0, ((System.currentTimeMillis() - startedAtMs) / 1000L).toInt())
            Triple(Triple(config?.name ?: "", transport.wireName, up), link!!, bytesUp to bytesDown)
        } ?: return TelemetrySnapshot(
            running = false,
            logSeq = logSeq,
            logCount = logCount,
            logCap = logCap
        )

        val (meta, lk, bytes) = snap
        val (del, rec) = lk.deliveryStats()
        val rep = lk.repairStats()
        val stats = TunnelStatsSnapshot(
            rttMs = lk.lastRTTSeconds() * 1000.0,
            minRttMs = lk.minRTTSeconds() * 1000.0,
            btlBwMbps = lk.btlBwBytesPerSec() * 8.0 / 1_000_000.0,
            lossPct = lk.inboundLoss() * 100.0,
            maxWire = lk.currentParams().maxWire,
            delivered = del,
            recovered = rec,
            bytesUp = bytes.first,
            bytesDown = bytes.second,
            harqNacks = lk.nackCount(),
            harqAnswered = rep.answered
        )
        return TelemetrySnapshot(
            running = true,
            active = meta.first,
            transport = meta.second,
            uptimeSeconds = meta.third,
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
            log = { msg -> logger.log(msg) }
        )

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
            allDeadSinceNanos = null
            announcedHARQLinkID = -1L
            prev to prevC
        }
        oldCal?.stop()
        reorderLock.withLock { reorder = rb }
        retireOldTransport(oldTr, sched)

        logger.log("UDP connected session=${lk.id} rtt=${res.rttMs}ms paths=${res.wire.pathCount} obfs=${cfg.obfsPrefix} maxWire=$savedMaxWire")
        res.wire.send(lk.encodeShapeCfg(savedWin, savedMaxWire))
        if (cfg.fecEnabled && cfg.fecHARQ) {
            res.wire.send(lk.encodeFecCfg(cfg.fecMin, 0))
            stateLock.withLock { announcedHARQLinkID = lk.id }
        }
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
        val (oldTr, oldCal) = stateLock.withLock {
            val prev = transport
            val prevC = calibrator
            val now = System.nanoTime()
            transport = ActiveTransport.Stream(res.stream)
            link = lk
            calibrator = null
            lastHSNanos = now
            lastRXNanos = now
            lastProgressRXNanos = now
            allDeadSinceNanos = null
            consecutiveDeadUDPs = 0
            prev to prevC
        }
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
        val (lk, tr, cal) = stateLock.withLock {
            if (!running) return
            Triple(link ?: return, transport, calibrator)
        }
        val events = try {
            lk.decode(wire)
        } catch (_: Exception) {
            return
        }

        val now = System.nanoTime()
        var sawProgress = false
        var sawData = false
        var sawStreamKA = false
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

        stateLock.withLock {
            lastRXNanos = now
            if (sawProgress) {
                lastProgressRXNanos = now
                allDeadSinceNanos = null
            }
            if (sawData) consecutiveDeadUDPs = 0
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

    private fun sendWire(wire: ByteArray, tr: ActiveTransport) {
        when (tr) {
            is ActiveTransport.Udp -> tr.wire.send(wire)
            is ActiveTransport.Stream -> tr.stream.send(wire)
            ActiveTransport.None -> {}
        }
    }

    private fun installTimers(sched: ScheduledExecutorService) {
        val (cfg, kaSec) = stateLock.withLock { config to keepaliveSec }
        if (cfg == null) return
        val created = ArrayList<ScheduledFuture<*>>()

        if (cfg.fecEnabled || cfg.reorder || cfg.paths > 1) {
            created.add(sched.scheduleAtFixedRate({ safeRun { onFastTick() } }, 25, 25, TimeUnit.MILLISECONDS))
        }
        if (cfg.fecEnabled) {
            created.add(sched.scheduleAtFixedRate({ safeRun { onFECAdaptTick() } }, 2000, 2000, TimeUnit.MILLISECONDS))
        }
        created.add(sched.scheduleAtFixedRate({ safeRun { onAckAndProbeTick() } }, 25, 25, TimeUnit.MILLISECONDS))
        if (kaSec > 0.0) {
            val ms = maxOf(1000L, (kaSec * 1000.0).toLong())
            created.add(sched.scheduleAtFixedRate({ safeRun { onKeepaliveTick() } }, ms, ms, TimeUnit.MILLISECONDS))
        }
        created.add(sched.scheduleAtFixedRate({ safeRun { onFailoverTick() } }, 1000, 1000, TimeUnit.MILLISECONDS))

        stateLock.withLock {
            if (running) {
                timers.addAll(created)
            } else {
                for (f in created) f.cancel(false)
            }
        }
    }

    private fun safeRun(block: () -> Unit) {
        try {
            block()
        } catch (_: Exception) {}
    }

    private fun onFastTick() {
        val (lk, tr, cfg, annID) = stateLock.withLock {
            if (!running) return
            Quad(link, transport, config, announcedHARQLinkID)
        }
        if (lk == null || cfg == null || tr !is ActiveTransport.Udp) return
        if (cfg.fecEnabled) {
            for (w in lk.flush()) tr.wire.send(w)
            if (cfg.fecHARQ && annID != lk.id) {
                tr.wire.send(lk.encodeFecCfg(cfg.fecMin, 0))
                stateLock.withLock { announcedHARQLinkID = lk.id }
            }
            for (w in lk.nackScan()) tr.wire.send(w)
        }
        val flushed = reorderLock.withLock { reorder?.flush() ?: emptyList() }
        if (flushed.isNotEmpty()) deliverDown(flushed)
    }

    private fun onFECAdaptTick() {
        val (lk, tr, cfg) = stateLock.withLock {
            if (!running) return
            Triple(link, transport, config)
        }
        if (lk == null || cfg == null || tr !is ActiveTransport.Udp) return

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
        tr.wire.send(lk.encodeFecCfg(r, (loss * 1_000_000.0).toInt()))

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

    private fun onAckAndProbeTick() {
        val (lk, tr, tick) = stateLock.withLock {
            if (!running) return
            ackTickCount += 1
            Triple(link, transport, ackTickCount)
        }
        if (lk == null || tr !is ActiveTransport.Udp) return

        for (w in lk.pathProbes()) tr.wire.send(w)
        if (tick % 10 == 0 && lk.hasReceived()) {
            for (w in lk.encodeAcks()) tr.wire.send(w)
        }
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
    }

    private fun onKeepaliveTick() {
        val (lk, tr) = stateLock.withLock { link to transport }
        if (lk != null && tr is ActiveTransport.Udp) tr.wire.send(lk.keepalive())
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

    private data class Quad<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)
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

// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.WireShaper
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.roundToInt
import kotlin.random.Random

/** Abstraction for a single UDP path slot (standard socket or `CapBack` browser-lifecycle flow). */
internal interface UDPPathSlot {
    val pathIndex: Int
    val port: Int
    fun send(sealed: ByteArray): Boolean
    fun close()
    fun isOver(): Boolean = false
    fun isWaitingHello(): Boolean = false
    fun leftMs(): Long = Long.MAX_VALUE
    fun bornWallMs(): Long = 0L
    fun endFlow() {}
    fun wake() {}
}

/**
 * Connected reader-thread UDP socket slot with optional `VpnService.protect` hook
 * and pluggable [WireShaper] (`Obfuscator` 17B, `ObfuscatorShort` 0B/5B, or Chrome 158 `MimicDataShaper` 9B/1B).
 */
internal class UDPSocketSlot(
    val socket: DatagramSocket,
    override val port: Int,
    override val pathIndex: Int,
    private val shaper: WireShaper?,
    private val onDatagram: (ByteArray) -> Unit
) : UDPPathSlot {
    private val closed = AtomicBoolean(false)
    private val readerThread = Thread({ readLoop() }, "yamabiko-udp-rx-$pathIndex-$port").apply {
        isDaemon = true
        priority = Thread.MAX_PRIORITY - 1
    }

    init {
        readerThread.start()
    }

    private fun readLoop() {
        val buf = ByteArray(4096)
        val pkt = DatagramPacket(buf, buf.size)
        try {
            socket.soTimeout = 0
        } catch (_: Exception) {}
        while (!closed.get()) {
            try {
                pkt.length = buf.size
                socket.receive(pkt)
                val len = pkt.length
                if (len <= 0) continue
                val inner = if (shaper != null) {
                    shaper.unwrap(buf, 0, len) ?: continue
                } else {
                    buf.copyOf(len)
                }
                onDatagram(inner)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                if (closed.get()) break
            }
        }
    }

    override fun send(sealed: ByteArray): Boolean {
        if (closed.get()) return false
        return try {
            val wire = shaper?.wrap(sealed) ?: sealed
            socket.send(DatagramPacket(wire, wire.size))
            true
        } catch (_: Exception) {
            false
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            try {
                socket.close()
            } catch (_: Exception) {}
        }
    }

    companion object {
        fun dialRaw(
            addr: InetAddress,
            port: Int,
            protector: ((DatagramSocket) -> Boolean)?
        ): DatagramSocket {
            val sock = DatagramSocket()
            try {
                protector?.invoke(sock)
                for (sz in intArrayOf(1 shl 20, 512 shl 10, 256 shl 10)) {
                    try {
                        sock.receiveBufferSize = sz
                        break
                    } catch (_: Exception) {}
                }
                for (sz in intArrayOf(1 shl 20, 512 shl 10, 256 shl 10)) {
                    try {
                        sock.sendBufferSize = sz
                        break
                    } catch (_: Exception) {}
                }
                sock.connect(InetSocketAddress(addr, port))
                return sock
            } catch (e: Exception) {
                try { sock.close() } catch (_: Exception) {}
                throw TsubasaEngineException("UDP 套接字连接失败: ${e.message}", e)
            }
        }
    }
}

/**
 * Browser-lifecycle QUIC mimicry flow slot (`CapBack`, bit 12) matching `relay/lookflow.go` + `relay/rest.go`:
 * - Silent idle flow retirement after `flowOverMs` (`29s` default, 0 packets sent while resting).
 * - On next outbound traffic after retirement, dials a fresh UDP source port, sends a Chrome 158
 *   QUIC returning ClientHello (`PathJoin(sid, path, back=true)` + `pre_shared_key` + `early_data`),
 *   derives per-flow CID shaper (`hs.shaper(short)`), and immediately transmits packets as `0xd0`
 *   0-RTT early-data behind the hello!
 * - Reads `fieldHere` from the server's handshake reply; if `gone == true` (server dropped session),
 *   invokes [onSessionGone] to establish a fresh session cleanly.
 */
internal class LookFlowSlot(
    private val remoteAddr: InetAddress,
    override val port: Int,
    override val pathIndex: Int,
    private val psk: ByteArray,
    private val serverName: String,
    private val caps: Long,
    private val session: TsubasaSession,
    private val link: TsubasaLink,
    private val flowOverMs: Long,
    private val protector: ((DatagramSocket) -> Boolean)?,
    private val scheduler: ScheduledExecutorService,
    private val onDatagram: (ByteArray) -> Unit,
    private val onSessionGone: ((TsubasaLink) -> Unit)?,
    private val onFlowBack: (() -> Unit)?,
    initialSocket: DatagramSocket?,
    initialShaper: MimicDataShaper?
) : UDPPathSlot {
    companion object {
        private const val MAX_HELD = 64
        private const val LOOK_RESEND_MS = 300L
    }

    private class LookConnState(
        val socket: DatagramSocket,
        val shaper: MimicDataShaper,
        var hello: MimicClientHandshake? = null,
        var tries: Int = 0,
        val held: ArrayDeque<ByteArray> = ArrayDeque()
    )

    private val lock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private val cur = AtomicReference<LookConnState?>(null)
    private val lastWallMs = AtomicLong(0L)
    private val bornWallMs = AtomicLong(0L)
    private val waitingHello = AtomicBoolean(false)

    private val readerThread = Thread({ readLoop() }, "yamabiko-lookflow-rx-$pathIndex-$port").apply {
        isDaemon = true
        priority = Thread.MAX_PRIORITY - 1
    }

    init {
        if (initialSocket != null && initialShaper != null) {
            val nowMs = System.currentTimeMillis()
            cur.set(LookConnState(initialSocket, initialShaper))
            lastWallMs.set(nowMs)
            bornWallMs.set(nowMs)
        } else {
            lock.withLock {
                beginLocked()
            }
        }
        readerThread.start()
    }

    override fun leftMs(): Long {
        val last = lastWallMs.get()
        if (last == 0L) return 0L
        val silent = System.currentTimeMillis() - last
        if (silent < -1000L) return 0L
        return flowOverMs - silent
    }

    override fun isOver(): Boolean = leftMs() <= 0L

    override fun isWaitingHello(): Boolean = waitingHello.get()

    override fun bornWallMs(): Long = bornWallMs.get()

    override fun endFlow() {
        lastWallMs.set(0L)
    }

    private fun crossed(): Boolean {
        if (isOver()) return false
        lastWallMs.set(System.currentTimeMillis())
        return true
    }

    private fun writeAll(sock: DatagramSocket, datagrams: List<ByteArray>): Boolean {
        for (d in datagrams) {
            try {
                sock.send(DatagramPacket(d, d.size))
            } catch (_: Exception) {
                return false
            }
        }
        return true
    }

    private fun beginLocked(): Boolean {
        val sock = try {
            UDPSocketSlot.dialRaw(remoteAddr, port, protector)
        } catch (_: Exception) {
            return false
        }
        val (hs, flight) = try {
            MimicClientHandshake.start(
                psk = psk,
                serverName = serverName,
                caps = caps,
                pathJoin = PathJoin(session.id, pathIndex, back = true),
                returns = true
            )
        } catch (_: Exception) {
            try { sock.close() } catch (_: Exception) {}
            return false
        }
        val flowShaper = hs.shaper(short = session.hasCapability(TsubasaCrypto.CAP_312))
        if (!writeAll(sock, flight)) {
            hs.destroy()
            try { sock.close() } catch (_: Exception) {}
            return false
        }
        val nextState = LookConnState(sock, flowShaper, hello = hs)
        val prev = cur.getAndSet(nextState)
        if (prev != null) {
            prev.hello?.destroy()
            try { prev.socket.close() } catch (_: Exception) {}
        }
        val nowMs = System.currentTimeMillis()
        waitingHello.set(true)
        bornWallMs.set(nowMs)
        lastWallMs.set(nowMs)
        scheduleResendLocked(nextState)
        onFlowBack?.invoke()
        return true
    }

    private fun scheduleResendLocked(state: LookConnState) {
        val delayMs = LOOK_RESEND_MS shl minOf(state.tries, 4)
        try {
            scheduler.schedule({
                lock.withLock {
                    if (closed.get() || cur.get() !== state) return@withLock
                    val hs = state.hello ?: return@withLock
                    state.tries += 1
                    if (state.tries > 3) {
                        answeredLocked(state)
                        return@withLock
                    }
                    try {
                        writeAll(state.socket, hs.resend())
                    } catch (_: Exception) {}
                    scheduleResendLocked(state)
                }
            }, delayMs, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {}
    }

    private fun answeredLocked(state: LookConnState) {
        state.hello?.destroy()
        state.hello = null
        waitingHello.set(false)
        while (state.held.isNotEmpty()) {
            val pkt = state.held.removeFirst()
            try {
                val wire = state.shaper.wrap(pkt)
                state.socket.send(DatagramPacket(wire, wire.size))
            } catch (_: Exception) {}
        }
    }

    private fun comeBackLocked(): Boolean {
        if (!beginLocked()) return false
        link.pathBack(pathIndex)
        val ka = try {
            link.keepaliveOn(pathIndex)
        } catch (_: Exception) {
            return true
        }
        return putLocked(ka)
    }

    override fun wake() {
        lock.withLock {
            if (!closed.get() && isOver()) {
                comeBackLocked()
            }
        }
    }

    override fun send(sealed: ByteArray): Boolean {
        return lock.withLock {
            if (closed.get()) return@withLock false
            if (!crossed()) {
                if (!comeBackLocked()) return@withLock false
            }
            putLocked(sealed)
        }
    }

    private fun putLocked(p: ByteArray): Boolean {
        val c = cur.get() ?: return false
        val hs = c.hello
        return when {
            hs == null -> {
                try {
                    val wire = c.shaper.wrap(p)
                    c.socket.send(DatagramPacket(wire, wire.size))
                    true
                } catch (_: Exception) {
                    false
                }
            }
            p.size + MimicDataShaper.DATA_OVERHEAD_CLIENT + MimicDataShaper.EARLY_OVERHEAD <= MimicClientHandshake.DEFAULT_DATAGRAM_SIZE -> {
                try {
                    val early = hs.early(c.shaper, p)
                    c.socket.send(DatagramPacket(early, early.size))
                    true
                } catch (_: Exception) {
                    false
                }
            }
            c.held.size < MAX_HELD -> {
                c.held.addLast(p.copyOf())
                true
            }
            else -> false
        }
    }

    private fun hear(state: LookConnState, raw: ByteArray) {
        var sessionGone = false
        lock.withLock {
            if (closed.get() || cur.get() !== state) return
            val hs = state.hello ?: return
            var err = false
            val sess = try {
                hs.receive(raw)
            } catch (_: Exception) {
                err = true
                null
            }
            if (sess == null && !err) return
            if (!err) {
                try {
                    val second = hs.secondFlight()
                    if (second.isNotEmpty()) writeAll(state.socket, second)
                } catch (_: Exception) {}
            }
            sessionGone = err || hs.gone
            answeredLocked(state)
        }
        if (sessionGone) {
            onSessionGone?.let { cb ->
                Thread({ cb(link) }, "yamabiko-capback-gone").apply {
                    isDaemon = true
                    start()
                }
            }
        }
    }

    private fun readLoop() {
        val buf = ByteArray(4096)
        val pkt = DatagramPacket(buf, buf.size)
        while (!closed.get()) {
            val c = cur.get()
            if (c == null) {
                try { Thread.sleep(20L) } catch (_: InterruptedException) { break }
                continue
            }
            try {
                c.socket.soTimeout = 0
                pkt.length = buf.size
                c.socket.receive(pkt)
                val len = pkt.length
                if (len <= 0) continue
                crossed()
                if ((buf[0].toInt() and 0x80) != 0) {
                    hear(c, buf.copyOf(len))
                    continue
                }
                val inner = c.shaper.unwrap(buf, 0, len) ?: continue
                onDatagram(inner)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                if (closed.get()) break
                if (cur.get() !== c) continue
            }
        }
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            val c = lock.withLock {
                val old = cur.getAndSet(null)
                old?.hello?.destroy()
                old?.held?.clear()
                old
            }
            try { c?.socket?.close() } catch (_: Exception) {}
        }
    }
}

/**
 * Multi-path UDP wire with:
 * - `Cap312` 8-byte short-header + `obfs.Short` (0B/5B) & `MimicDataShaper.short()` (9B) support
 * - `CapBack` browser-lifecycle QUIC flows (29s silent idle retirement + 0-RTT `0xd0` early-data resume)
 * - `also=` multi-address path dialing (`CarryFew`)
 * - Zero-drop make-before-break background port hopping (default 15m under `look`, `"0"` disables)
 * - Synchronous path-0 two-step `CapPQ` upgrade
 */
internal class UDPMultiPath private constructor(
    private val baseAddr: InetAddress,
    private val hopRange: IntRange?,
    private val hopIntervalSeconds: Double,
    private val shaper: WireShaper?,
    private val lookQuic: Boolean,
    private val capBack: Boolean,
    private val psk: ByteArray,
    private val lookName: String,
    private val session: TsubasaSession,
    private val link: TsubasaLink,
    private val caps: Long,
    private val flowOverMs: Long,
    private val initialRttNanos: Long,
    private val protector: ((DatagramSocket) -> Boolean)?,
    private val scheduler: ScheduledExecutorService,
    private val logger: RingLogger,
    private val onDatagram: (ByteArray) -> Unit,
    private val onSessionGone: ((TsubasaLink) -> Unit)?,
    private val onFlowBack: (() -> Unit)?,
    val hasAlso: Boolean,
    initialSlots: MutableList<UDPPathSlot>
) {
    private val lock = ReentrantLock()
    private val slots: MutableList<UDPPathSlot> = initialSlots
    private val draining = ArrayList<UDPPathSlot>()
    private var closed = false
    private var idle = false
    private var lastHopNanos = System.nanoTime()
    private var hopFuture: ScheduledFuture<*>? = null
    private var nextHopPath = 0

    init {
        if (hopRange != null && hopIntervalSeconds > 0.0) {
            scheduleNextHop()
        }
    }

    val pathCount: Int get() = lock.withLock { slots.size }
    val hasLookFlows: Boolean get() = capBack

    fun behindHello(): Boolean {
        if (!capBack) return false
        return lock.withLock {
            if (slots.isEmpty()) return@withLock false
            var overCount = 0
            for (s in slots) {
                if (s.isWaitingHello()) return@withLock true
                if (s.isOver()) overCount += 1
            }
            overCount > 0 && overCount == slots.size
        }
    }

    fun isResting(): Boolean {
        if (!capBack) return false
        return lock.withLock {
            slots.isNotEmpty() && slots.all { it.isOver() }
        }
    }

    fun pathOver(path: Int): Boolean {
        if (!capBack) return false
        return lock.withLock {
            path in slots.indices && slots[path].isOver()
        }
    }

    fun endFlows(): Boolean {
        if (!capBack) return false
        lock.withLock {
            if (slots.isEmpty()) return false
            for (s in slots) s.endFlow()
            return true
        }
    }

    fun newFlowWithin(windowMs: Long): Boolean {
        if (!capBack) return false
        val nowMs = System.currentTimeMillis()
        return lock.withLock {
            if (slots.isEmpty()) return@withLock false
            if (slots.all { it.isOver() }) return@withLock true
            slots.any { it.bornWallMs() != 0L && (nowMs - it.bornWallMs()) < windowMs }
        }
    }

    fun send(sealed: ByteArray): Boolean {
        val slot = lock.withLock {
            if (closed || slots.isEmpty()) return false
            var path = 0
            if (sealed.size >= 8) {
                val nonZero = (sealed[0].toInt() or sealed[1].toInt() or sealed[2].toInt() or sealed[3].toInt()) != 0
                if (nonZero) {
                    val p = sealed[4].toInt() and 0x7F
                    if (p < slots.size) path = p
                }
            }
            slots[path]
        }
        return slot.send(sealed)
    }

    fun close() {
        val toClose: List<UDPPathSlot>
        val fut: ScheduledFuture<*>?
        lock.withLock {
            closed = true
            toClose = ArrayList<UDPPathSlot>(slots.size + draining.size).apply {
                addAll(slots)
                addAll(draining)
            }
            slots.clear()
            draining.clear()
            fut = hopFuture
            hopFuture = null
        }
        fut?.cancel(false)
        for (s in toClose) s.close()
    }

    fun setIdle(nowIdle: Boolean) {
        var toCancel: ScheduledFuture<*>? = null
        var needSchedule = false
        lock.withLock {
            if (closed || idle == nowIdle) return
            idle = nowIdle
            if (idle) {
                toCancel = hopFuture
                hopFuture = null
            } else if (hopFuture == null && hopRange != null && hopIntervalSeconds > 0.0) {
                needSchedule = true
            }
        }
        toCancel?.cancel(false)
        if (needSchedule) scheduleNextHop()
    }

    private fun scheduleNextHop() {
        val range = hopRange ?: return
        val jitter = Random.nextDouble(0.75, 1.25)
        val targetMs = maxOf(5000L, (hopIntervalSeconds * jitter * 1000.0).toLong())
        val elapsedMs = lock.withLock { (System.nanoTime() - lastHopNanos) / 1_000_000L }
        val waitMs = maxOf(5000L, targetMs - minOf(elapsedMs, targetMs - 5000L))
        lock.withLock {
            if (closed || idle) return
            hopFuture?.cancel(false)
            hopFuture = scheduler.schedule({ performHop(range) }, waitMs, TimeUnit.MILLISECONDS)
        }
    }

    private fun performHop(range: IntRange) {
        val targetPath = lock.withLock {
            if (closed || idle || slots.isEmpty()) return
            nextHopPath % slots.size
        }
        val newPort = randomPort(range)
        var sock: DatagramSocket? = null
        try {
            val newSlot: UDPPathSlot = if (capBack && lookQuic) {
                LookFlowSlot(
                    remoteAddr = baseAddr,
                    port = newPort,
                    pathIndex = targetPath,
                    psk = psk,
                    serverName = lookName,
                    caps = caps,
                    session = session,
                    link = link,
                    flowOverMs = flowOverMs,
                    protector = protector,
                    scheduler = scheduler,
                    onDatagram = onDatagram,
                    onSessionGone = onSessionGone,
                    onFlowBack = onFlowBack,
                    initialSocket = null,
                    initialShaper = null
                )
            } else {
                sock = UDPSocketSlot.dialRaw(baseAddr, newPort, protector)
                if (lookQuic && lookName.isNotEmpty()) {
                    val withinSec = maxOf(0.3, (2.0 * initialRttNanos * 1e-9) + 0.3)
                    try {
                        performMimicHandshake(
                            sock = sock,
                            psk = psk,
                            serverName = lookName,
                            caps = caps,
                            timeoutSeconds = withinSec,
                            isCancelled = { lock.withLock { closed } },
                            pathJoin = PathJoin(session.id, targetPath)
                        )
                    } catch (_: Exception) {}
                    try { sock.soTimeout = 0 } catch (_: Exception) {}
                }
                val s = UDPSocketSlot(sock, newPort, targetPath, shaper, onDatagram)
                sock = null
                s
            }
            val swapped = lock.withLock {
                if (closed || slots.isEmpty()) return@withLock null
                val idx = targetPath % slots.size
                nextHopPath += 1
                lastHopNanos = System.nanoTime()
                val old = slots[idx]
                slots[idx] = newSlot
                draining.add(old)
                old to idx
            }
            if (swapped != null) {
                logger.log("port-hop: path ${swapped.second} -> :$newPort")
                scheduler.schedule({
                    swapped.first.close()
                    lock.withLock { draining.remove(swapped.first) }
                }, 2000L, TimeUnit.MILLISECONDS)
            } else {
                newSlot.close()
                return
            }
        } catch (_: Exception) {
            try { sock?.close() } catch (_: Exception) {}
        }
        scheduleNextHop()
    }

    companion object {
        const val FLOW_SAYS_MS = 27_000L
        const val FLOW_OVER_MS = 29_000L
        const val KEYS_FOR_MS = 24L * 3600_000L
        private const val PQ_TIMEOUT_NANOS = 8_000_000_000L
        private const val LOOK_RESEND_MS = 300L

        data class DialResult(
            val session: TsubasaSession,
            val link: TsubasaLink,
            val wire: UDPMultiPath,
            val activeShaper: WireShaper?,
            val rttMs: Int,
            val rttNanos: Long
        )

        private fun resolvePreferIPv4(host: String): InetAddress {
            val all = try {
                InetAddress.getAllByName(host)
            } catch (e: Exception) {
                throw TsubasaEngineException("DNS 解析失败: $host (${e.message})", e)
            }
            return all.firstOrNull { it is Inet4Address } ?: all.first()
        }

        private fun randomPort(range: IntRange): Int =
            if (range.last > range.first) Random.nextInt(range.first, range.last + 1) else range.first

        fun dialAndHandshake(
            endpoint: ServerEndpoint,
            psk: ByteArray,
            paths: Int,
            shaper: WireShaper?,
            look: String = "",
            lookName: String = "",
            pqEnabled: Boolean = true,
            allowCapBack: Boolean = true,
            flowOverMs: Long = FLOW_OVER_MS,
            extraEndpoints: List<ServerEndpoint> = emptyList(),
            hopRange: IntRange?,
            hopIntervalSeconds: Double,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            protector: ((DatagramSocket) -> Boolean)?,
            scheduler: ScheduledExecutorService,
            logger: RingLogger,
            makeLink: (TsubasaSession, Long, WireShaper?) -> TsubasaLink,
            onDatagram: (ByteArray) -> Unit,
            onSessionGone: ((TsubasaLink) -> Unit)? = null,
            onFlowBack: (() -> Unit)? = null
        ): DialResult {
            val baseAddr = resolvePreferIPv4(endpoint.host)
            val firstPort = hopRange?.let { randomPort(it) } ?: endpoint.port
            val firstSock = UDPSocketSlot.dialRaw(baseAddr, firstPort, protector)
            val isLookQuic = look.equals("quic", ignoreCase = true)

            // CRITICAL: obfs.Short supports ModePlain (0B) and ModeTLS (5B) ONLY.
            // Withhold Cap312 when legacy obfs=quic/dtls is active so v312.25 server keeps legacy Obfuscator!
            val allowCap312 = isLookQuic || shaper == null ||
                (shaper is Obfuscator && (shaper.mode == ObfsMode.PLAIN || shaper.mode == ObfsMode.TLS))

            var announcedCaps = (if (pqEnabled) TsubasaCrypto.CAP_PQ else 0L) or
                TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM or TsubasaCrypto.CAP_310
            if (allowCap312) announcedCaps = announcedCaps or TsubasaCrypto.CAP_312
            if (isLookQuic && allowCapBack) announcedCaps = announcedCaps or TsubasaCrypto.CAP_BACK

            try {
                val (session, rttNanos) = if (isLookQuic) {
                    if (lookName.isBlank()) {
                        throw TsubasaEngineException("启用 QUIC 浏览器拟态需要配置伪装域名 (SNI / look_name)")
                    }
                    performMimicHandshake(
                        sock = firstSock,
                        psk = psk,
                        serverName = lookName.trim(),
                        caps = announcedCaps,
                        timeoutSeconds = timeoutSeconds,
                        isCancelled = isCancelled,
                        pathJoin = null
                    )
                } else {
                    performHandshake(
                        sock = firstSock,
                        psk = psk,
                        shaper = shaper,
                        caps = announcedCaps,
                        timeoutSeconds = timeoutSeconds,
                        isCancelled = isCancelled
                    )
                }
                val rttMs = maxOf(1, (rttNanos * 1e-6).roundToInt())

                val isShort = session.hasCapability(TsubasaCrypto.CAP_312)
                val activeShaper: WireShaper? = when {
                    isLookQuic -> {
                        val ds = (shaper as? MimicDataShaper) ?: MimicDataShaper(psk, client = true)
                        if (isShort) ds.short() else ds
                    }
                    shaper is Obfuscator -> if (isShort) shaper.short() else shaper
                    else -> shaper
                }

                val link = makeLink(session, rttNanos, activeShaper)

                // Synchronous two-step CapPQ upgrade on path-0 BEFORE opening extra paths or reader threads.
                if (link.pqPending) {
                    upgradeLinkUDP(firstSock, activeShaper, link, rttNanos, isCancelled)
                }

                // Resolve `also=` extra server addresses cleanly (skipping duplicates/unresolvable hosts).
                val resolvedAlso = ArrayList<Pair<InetAddress, Int>>()
                for (extra in extraEndpoints) {
                    try {
                        val addr = resolvePreferIPv4(extra.host)
                        if (addr == baseAddr && extra.port == endpoint.port) continue
                        if (resolvedAlso.none { it.first == addr && it.second == extra.port }) {
                            resolvedAlso.add(addr to extra.port)
                        }
                    } catch (_: Exception) {}
                }

                val requestedPaths = maxOf(1, minOf(paths, TsubasaCrypto.MAX_PATHS))
                val totalPaths = maxOf(requestedPaths, minOf(1 + resolvedAlso.size, TsubasaCrypto.MAX_PATHS))
                val extraTargets = ArrayList<Pair<InetAddress, Int>>(maxOf(0, totalPaths - 1))
                for (target in resolvedAlso) {
                    if (extraTargets.size >= totalPaths - 1) break
                    extraTargets.add(target)
                }
                while (extraTargets.size < totalPaths - 1) {
                    val p = hopRange?.let { randomPort(it) } ?: endpoint.port
                    extraTargets.add(baseAddr to p)
                }

                val useCapBack = isLookQuic && allowCapBack && session.hasCapability(TsubasaCrypto.CAP_BACK)
                val slots = ArrayList<UDPPathSlot>(1 + extraTargets.size)

                if (useCapBack) {
                    val path0Shaper = (activeShaper as? MimicDataShaper)
                        ?: MimicDataShaper(psk, client = true).let { if (isShort) it.short() else it }
                    slots.add(
                        LookFlowSlot(
                            remoteAddr = baseAddr,
                            port = firstPort,
                            pathIndex = 0,
                            psk = psk.copyOf(),
                            serverName = lookName.trim(),
                            caps = announcedCaps,
                            session = session,
                            link = link,
                            flowOverMs = flowOverMs,
                            protector = protector,
                            scheduler = scheduler,
                            onDatagram = onDatagram,
                            onSessionGone = onSessionGone,
                            onFlowBack = onFlowBack,
                            initialSocket = firstSock,
                            initialShaper = path0Shaper
                        )
                    )
                    for (idx in extraTargets.indices) {
                        val (targetAddr, targetPort) = extraTargets[idx]
                        val pathIdx = idx + 1
                        try {
                            slots.add(
                                LookFlowSlot(
                                    remoteAddr = targetAddr,
                                    port = targetPort,
                                    pathIndex = pathIdx,
                                    psk = psk.copyOf(),
                                    serverName = lookName.trim(),
                                    caps = announcedCaps,
                                    session = session,
                                    link = link,
                                    flowOverMs = flowOverMs,
                                    protector = protector,
                                    scheduler = scheduler,
                                    onDatagram = onDatagram,
                                    onSessionGone = onSessionGone,
                                    onFlowBack = onFlowBack,
                                    initialSocket = null,
                                    initialShaper = null
                                )
                            )
                        } catch (_: Exception) {
                            break
                        }
                    }
                } else {
                    val extraSocks = ArrayList<Triple<DatagramSocket, Int, Int>>(extraTargets.size)
                    for (idx in extraTargets.indices) {
                        val (targetAddr, targetPort) = extraTargets[idx]
                        try {
                            val s = UDPSocketSlot.dialRaw(targetAddr, targetPort, protector)
                            extraSocks.add(Triple(s, targetPort, idx + 1))
                        } catch (_: Exception) {
                            continue
                        }
                    }
                    if (isLookQuic && extraSocks.isNotEmpty()) {
                        val withinSec = maxOf(0.3, (2.0 * rttNanos * 1e-9) + 0.3)
                        val latch = CountDownLatch(extraSocks.size)
                        for ((extraSock, _, pathIdx) in extraSocks) {
                            Thread({
                                try {
                                    performMimicHandshake(
                                        sock = extraSock,
                                        psk = psk,
                                        serverName = lookName.trim(),
                                        caps = announcedCaps,
                                        timeoutSeconds = withinSec,
                                        isCancelled = isCancelled,
                                        pathJoin = PathJoin(session.id, pathIdx)
                                    )
                                } catch (_: Exception) {
                                } finally {
                                    try { extraSock.soTimeout = 0 } catch (_: Exception) {}
                                    latch.countDown()
                                }
                            }, "yamabiko-pathjoin-$pathIdx").apply {
                                isDaemon = true
                                start()
                            }
                        }
                        latch.await((withinSec * 1000.0).toLong() + 500L, TimeUnit.MILLISECONDS)
                    }

                    slots.add(UDPSocketSlot(firstSock, firstPort, 0, activeShaper, onDatagram))
                    for ((s, p, pathIdx) in extraSocks) {
                        slots.add(UDPSocketSlot(s, p, pathIdx, activeShaper, onDatagram))
                    }
                }

                val wire = UDPMultiPath(
                    baseAddr = baseAddr,
                    hopRange = hopRange,
                    hopIntervalSeconds = hopIntervalSeconds,
                    shaper = activeShaper,
                    lookQuic = isLookQuic,
                    capBack = useCapBack,
                    psk = psk.copyOf(),
                    lookName = lookName.trim(),
                    session = session,
                    link = link,
                    caps = announcedCaps,
                    flowOverMs = flowOverMs,
                    initialRttNanos = rttNanos,
                    protector = protector,
                    scheduler = scheduler,
                    logger = logger,
                    onDatagram = onDatagram,
                    onSessionGone = onSessionGone,
                    onFlowBack = onFlowBack,
                    hasAlso = resolvedAlso.isNotEmpty(),
                    initialSlots = slots
                )
                return DialResult(session, link, wire, activeShaper, rttMs, rttNanos)
            } catch (e: Exception) {
                try { firstSock.close() } catch (_: Exception) {}
                throw e
            }
        }

        private fun upgradeLinkUDP(
            sock: DatagramSocket,
            shaper: WireShaper?,
            link: TsubasaLink,
            rttNanos: Long,
            isCancelled: () -> Boolean
        ) {
            val first = link.pqInitiate()
            if (!link.pqPending) return

            fun sendAll(wires: List<ByteArray>) {
                for (w in wires) {
                    val out = shaper?.wrap(w) ?: w
                    try {
                        sock.send(DatagramPacket(out, out.size))
                    } catch (e: Exception) {
                        throw TsubasaEngineException("后量子交换 UDP 发送失败: ${e.message}", e)
                    }
                }
            }

            sendAll(first)

            val waitNanos = TsubasaLink.pqWaitNanos(rttNanos)
            val start = System.nanoTime()
            val endNanos = start + PQ_TIMEOUT_NANOS
            var nextTickNanos = start + waitNanos
            val recvBuf = ByteArray(2048)
            val rxPkt = DatagramPacket(recvBuf, recvBuf.size)

            while (link.pqPending) {
                if (isCancelled()) throw TsubasaEngineException("连接已取消")
                link.pqErr()?.let { err ->
                    throw TsubasaEngineException("后量子密钥交换失败: ${err.message}", err)
                }
                val now = System.nanoTime()
                if (now >= endNanos) {
                    throw TsubasaEngineException("后量子密钥交换超时（未在 8s 内收到完整密文）")
                }
                if (now >= nextTickNanos) {
                    sendAll(link.pqTick())
                    nextTickNanos = now + waitNanos
                }
                val untilNanos = minOf(nextTickNanos, endNanos)
                val remMs = maxOf(1, minOf(60, ((untilNanos - System.nanoTime()) / 1_000_000L).toInt()))
                try {
                    sock.soTimeout = remMs
                    rxPkt.length = recvBuf.size
                    sock.receive(rxPkt)
                } catch (_: SocketTimeoutException) {
                    continue
                } catch (e: Exception) {
                    throw TsubasaEngineException("后量子交换 UDP 接收失败: ${e.message}", e)
                }
                val len = rxPkt.length
                if (len <= 0) continue
                val inner = if (shaper != null) {
                    shaper.unwrap(recvBuf, 0, len) ?: continue
                } else {
                    recvBuf.copyOf(len)
                }
                val evs = try {
                    link.decode(inner)
                } catch (_: Exception) {
                    continue
                }
                for (ev in evs) {
                    if (ev is LinkEvent.Reply) {
                        sendAll(ev.wires)
                    }
                }
            }
        }

        private fun performMimicHandshake(
            sock: DatagramSocket,
            psk: ByteArray,
            serverName: String,
            caps: Long,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            pathJoin: PathJoin?
        ): Pair<TsubasaSession, Long> {
            val (hs, initialFlight) = MimicClientHandshake.start(
                psk = psk,
                serverName = serverName,
                caps = caps,
                pathJoin = pathJoin
            )
            try {
                fun sendFlight(ds: List<ByteArray>) {
                    for (d in ds) {
                        try {
                            sock.send(DatagramPacket(d, d.size))
                        } catch (e: Exception) {
                            throw TsubasaEngineException("QUIC 拟态握手发送失败: ${e.message}", e)
                        }
                    }
                }

                val startNanos = System.nanoTime()
                val endNanos = startNanos + (timeoutSeconds * 1_000_000_000.0).toLong()
                sendFlight(initialFlight)

                var waitMs = LOOK_RESEND_MS
                var nextRetryNanos = startNanos + waitMs * 1_000_000L
                val recvBuf = ByteArray(2048)
                val rxPkt = DatagramPacket(recvBuf, recvBuf.size)

                while (true) {
                    if (isCancelled()) throw TsubasaEngineException("连接已取消")
                    val now = System.nanoTime()
                    if (now >= endNanos) {
                        throw TsubasaEngineException("QUIC 拟态握手超时，服务器无响应")
                    }
                    if (now >= nextRetryNanos) {
                        sendFlight(hs.resend())
                        waitMs *= 2L
                        nextRetryNanos = System.nanoTime() + waitMs * 1_000_000L
                    }
                    val targetNanos = minOf(nextRetryNanos, endNanos)
                    val remMs = maxOf(1, minOf(60, ((targetNanos - System.nanoTime()) / 1_000_000L).toInt()))
                    try {
                        sock.soTimeout = remMs
                        rxPkt.length = recvBuf.size
                        sock.receive(rxPkt)
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (e: Exception) {
                        throw TsubasaEngineException("QUIC 拟态握手接收失败: ${e.message}", e)
                    }
                    val len = rxPkt.length
                    if (len <= 0) continue
                    val sess = try {
                        hs.receive(recvBuf.copyOf(len))
                    } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                        throw TsubasaEngineException(
                            "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                            u
                        )
                    } catch (e: Exception) {
                        throw TsubasaEngineException("QUIC 拟态握手失败: ${e.message}", e)
                    }
                    if (sess != null) {
                        val rttNanos = maxOf(1_000L, System.nanoTime() - startNanos)
                        try {
                            val second = hs.secondFlight()
                            if (second.isNotEmpty()) sendFlight(second)
                        } catch (_: Exception) {}
                        return sess to rttNanos
                    }
                }
            } finally {
                hs.destroy()
            }
        }

        private fun performHandshake(
            sock: DatagramSocket,
            psk: ByteArray,
            shaper: WireShaper?,
            caps: Long,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean
        ): Pair<TsubasaSession, Long> {
            val deadlineNanos = System.nanoTime() + (timeoutSeconds * 1_000_000_000.0).toLong()
            var retryWaitMs = 250L
            val attempts = ArrayList<Pair<TsubasaInitiator, Long>>()
            val recvBuf = ByteArray(2048)
            val rxPkt = DatagramPacket(recvBuf, recvBuf.size)

            while (System.nanoTime() < deadlineNanos) {
                if (isCancelled()) throw TsubasaEngineException("连接已取消")
                val initiator = TsubasaInitiator(psk, caps = caps)
                val hello = initiator.makeHello()
                val wireHello = shaper?.wrap(hello) ?: hello
                try {
                    sock.send(DatagramPacket(wireHello, wireHello.size))
                } catch (e: Exception) {
                    throw TsubasaEngineException("UDP 发送失败: ${e.message}", e)
                }
                val sentAt = System.nanoTime()
                attempts.add(initiator to sentAt)

                val nextRetryNanos = minOf(deadlineNanos, sentAt + retryWaitMs * 1_000_000L)
                retryWaitMs = minOf(retryWaitMs * 2L, 2000L)

                while (System.nanoTime() < nextRetryNanos) {
                    if (isCancelled()) throw TsubasaEngineException("连接已取消")
                    val remMs = maxOf(1, minOf(60, ((nextRetryNanos - System.nanoTime()) / 1_000_000L).toInt()))
                    try {
                        sock.soTimeout = remMs
                        rxPkt.length = recvBuf.size
                        sock.receive(rxPkt)
                    } catch (_: SocketTimeoutException) {
                        continue
                    } catch (e: Exception) {
                        throw TsubasaEngineException("UDP 接收失败: ${e.message}", e)
                    }
                    val len = rxPkt.length
                    if (len <= 0) continue
                    val resp = if (shaper != null) {
                        shaper.unwrap(recvBuf, 0, len) ?: continue
                    } else {
                        recvBuf.copyOf(len)
                    }

                    for (i in attempts.indices.reversed()) {
                        val (att, attSentAt) = attempts[i]
                        try {
                            val sess = att.finish(resp)
                            val rttNanos = maxOf(1_000L, System.nanoTime() - attSentAt)
                            return sess to rttNanos
                        } catch (_: TsubasaCryptoException.AuthFailed) {
                            continue
                        } catch (_: TsubasaCryptoException.ShortPacket) {
                            continue
                        } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                            throw TsubasaEngineException(
                                "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                                u
                            )
                        } catch (e: Exception) {
                            throw TsubasaEngineException("握手失败: ${e.message}", e)
                        }
                    }
                }
            }
            throw TsubasaEngineException("握手超时，服务器无响应")
        }
    }
}

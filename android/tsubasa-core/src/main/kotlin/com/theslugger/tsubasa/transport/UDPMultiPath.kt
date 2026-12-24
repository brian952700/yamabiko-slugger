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
import com.theslugger.tsubasa.mimic.WireShaper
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
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.roundToInt
import kotlin.random.Random

/**
 * Connected non-blocking/reader-thread UDP socket slot with optional `VpnService.protect` hook
 * and pluggable [WireShaper] (`Obfuscator` 17B or Chrome 158 `MimicDataShaper` 9B/1B).
 */
internal class UDPSocketSlot(
    val socket: DatagramSocket,
    val port: Int,
    private val shaper: WireShaper?,
    private val onDatagram: (ByteArray) -> Unit
) {
    private val closed = AtomicBoolean(false)
    private val readerThread = Thread({ readLoop() }, "yamabiko-udp-rx-$port").apply {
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

    fun send(sealed: ByteArray): Boolean {
        if (closed.get()) return false
        return try {
            val wire = shaper?.wrap(sealed) ?: sealed
            socket.send(DatagramPacket(wire, wire.size))
            true
        } catch (_: Exception) {
            false
        }
    }

    fun close() {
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
 * Multi-path UDP wire with zero-drop make-before-break background port hopping,
 * synchronous path-0 two-step `CapPQ` upgrade, and Chrome 158 `-look quic` 1-RTT & `PathJoin`.
 */
internal class UDPMultiPath private constructor(
    private val baseAddr: InetAddress,
    private val hopRange: IntRange?,
    private val hopIntervalSeconds: Double,
    private val shaper: WireShaper?,
    private val lookQuic: Boolean,
    private val psk: ByteArray,
    private val lookName: String,
    private val sessionID: Long,
    private val initialRttNanos: Long,
    private val protector: ((DatagramSocket) -> Boolean)?,
    private val scheduler: ScheduledExecutorService,
    private val logger: RingLogger,
    private val onDatagram: (ByteArray) -> Unit,
    initialSlots: MutableList<UDPSocketSlot>
) {
    private val lock = ReentrantLock()
    private val slots: MutableList<UDPSocketSlot> = initialSlots
    private val draining = ArrayList<UDPSocketSlot>()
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

    fun send(sealed: ByteArray): Boolean {
        val slot = lock.withLock {
            if (closed || slots.isEmpty()) return false
            var path = 0
            if (sealed.size >= 12) {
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
        val toClose: List<UDPSocketSlot>
        val fut: ScheduledFuture<*>?
        lock.withLock {
            closed = true
            toClose = ArrayList<UDPSocketSlot>(slots.size + draining.size).apply {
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
            sock = UDPSocketSlot.dialRaw(baseAddr, newPort, protector)
            if (lookQuic && lookName.isNotEmpty()) {
                val withinSec = maxOf(0.3, (2.0 * initialRttNanos * 1e-9) + 0.3)
                try {
                    performMimicHandshake(
                        sock = sock,
                        psk = psk,
                        serverName = lookName,
                        timeoutSeconds = withinSec,
                        isCancelled = { lock.withLock { closed } },
                        pathJoin = PathJoin(sessionID, targetPath)
                    )
                } catch (_: Exception) {
                    // Best-effort PathJoin: socket still carries authenticated short-header roaming traffic.
                }
                try { sock.soTimeout = 0 } catch (_: Exception) {}
            }
            val newSlot = UDPSocketSlot(sock, newPort, shaper, onDatagram)
            sock = null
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
        private const val PQ_TIMEOUT_NANOS = 8_000_000_000L
        private const val LOOK_RESEND_MS = 300L

        data class DialResult(
            val session: TsubasaSession,
            val link: TsubasaLink,
            val wire: UDPMultiPath,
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
            hopRange: IntRange?,
            hopIntervalSeconds: Double,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            protector: ((DatagramSocket) -> Boolean)?,
            scheduler: ScheduledExecutorService,
            logger: RingLogger,
            makeLink: (TsubasaSession, Long) -> TsubasaLink,
            onDatagram: (ByteArray) -> Unit
        ): DialResult {
            val baseAddr = resolvePreferIPv4(endpoint.host)
            val firstPort = hopRange?.let { randomPort(it) } ?: endpoint.port
            val firstSock = UDPSocketSlot.dialRaw(baseAddr, firstPort, protector)
            val isLookQuic = look.equals("quic", ignoreCase = true)

            try {
                val (session, rttNanos) = if (isLookQuic) {
                    if (lookName.isBlank()) {
                        throw TsubasaEngineException("启用 QUIC 浏览器拟态需要配置伪装域名 (SNI / look_name)")
                    }
                    performMimicHandshake(
                        sock = firstSock,
                        psk = psk,
                        serverName = lookName.trim(),
                        timeoutSeconds = timeoutSeconds,
                        isCancelled = isCancelled,
                        pathJoin = null
                    )
                } else {
                    performHandshake(
                        sock = firstSock,
                        psk = psk,
                        shaper = shaper,
                        pqEnabled = pqEnabled,
                        timeoutSeconds = timeoutSeconds,
                        isCancelled = isCancelled
                    )
                }
                val rttMs = maxOf(1, (rttNanos * 1e-6).roundToInt())

                val link = makeLink(session, rttNanos)

                // Synchronous two-step CapPQ upgrade on path-0 BEFORE opening paths 1..N or reader threads.
                if (link.pqPending) {
                    upgradeLinkUDP(firstSock, shaper, link, rttNanos, isCancelled)
                }

                // Dial extra paths 1..N-1. Under `-look quic`, run parallel PathJoin handshakes.
                val nPaths = maxOf(1, minOf(paths, TsubasaCrypto.MAX_PATHS))
                val extraSocks = ArrayList<Pair<DatagramSocket, Int>>(maxOf(0, nPaths - 1))
                for (i in 1 until nPaths) {
                    val p = hopRange?.let { randomPort(it) } ?: endpoint.port
                    try {
                        val s = UDPSocketSlot.dialRaw(baseAddr, p, protector)
                        extraSocks.add(s to p)
                    } catch (_: Exception) {
                        break
                    }
                }

                if (isLookQuic && extraSocks.isNotEmpty()) {
                    val withinSec = maxOf(0.3, (2.0 * rttNanos * 1e-9) + 0.3)
                    val latch = CountDownLatch(extraSocks.size)
                    for (idx in extraSocks.indices) {
                        val extraSock = extraSocks[idx].first
                        val pathIdx = idx + 1
                        Thread({
                            try {
                                performMimicHandshake(
                                    sock = extraSock,
                                    psk = psk,
                                    serverName = lookName.trim(),
                                    timeoutSeconds = withinSec,
                                    isCancelled = isCancelled,
                                    pathJoin = PathJoin(session.id, pathIdx)
                                )
                            } catch (_: Exception) {
                                // Unanswered PathJoin still carries roaming short-header traffic.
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

                val slots = ArrayList<UDPSocketSlot>(1 + extraSocks.size)
                slots.add(UDPSocketSlot(firstSock, firstPort, shaper, onDatagram))
                for ((s, p) in extraSocks) {
                    slots.add(UDPSocketSlot(s, p, shaper, onDatagram))
                }

                val wire = UDPMultiPath(
                    baseAddr = baseAddr,
                    hopRange = hopRange,
                    hopIntervalSeconds = hopIntervalSeconds,
                    shaper = shaper,
                    lookQuic = isLookQuic,
                    psk = psk.copyOf(),
                    lookName = lookName.trim(),
                    sessionID = session.id,
                    initialRttNanos = rttNanos,
                    protector = protector,
                    scheduler = scheduler,
                    logger = logger,
                    onDatagram = onDatagram,
                    initialSlots = slots
                )
                return DialResult(session, link, wire, rttMs, rttNanos)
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
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            pathJoin: PathJoin?
        ): Pair<TsubasaSession, Long> {
            val (hs, initialFlight) = MimicClientHandshake.start(
                psk = psk,
                serverName = serverName,
                caps = TsubasaCrypto.CAPABILITIES,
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
            pqEnabled: Boolean,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean
        ): Pair<TsubasaSession, Long> {
            val deadlineNanos = System.nanoTime() + (timeoutSeconds * 1_000_000_000.0).toLong()
            var retryWaitMs = 250L
            val attempts = ArrayList<Pair<TsubasaInitiator, Long>>()
            val recvBuf = ByteArray(2048)
            val rxPkt = DatagramPacket(recvBuf, recvBuf.size)
            val caps = (if (pqEnabled) TsubasaCrypto.CAP_PQ else 0L) or
                TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM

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

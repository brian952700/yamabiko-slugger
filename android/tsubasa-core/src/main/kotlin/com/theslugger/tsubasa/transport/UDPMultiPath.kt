// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.obfs.Obfuscator
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.roundToInt
import kotlin.random.Random

/**
 * Connected non-blocking/reader-thread UDP socket slot with optional `VpnService.protect` hook.
 */
internal class UDPSocketSlot(
    val socket: DatagramSocket,
    val port: Int,
    private val obfuscator: Obfuscator?,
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
                val inner = if (obfuscator != null) {
                    obfuscator.unwrap(buf, 0, len) ?: continue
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
            val wire = obfuscator?.wrap(sealed) ?: sealed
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
 * matching Swift `UDPMultiPath`.
 */
internal class UDPMultiPath private constructor(
    private val baseAddr: InetAddress,
    private val hopRange: IntRange?,
    private val hopIntervalSeconds: Double,
    private val obfuscator: Obfuscator?,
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
        if (lock.withLock { closed || idle }) return
        val newPort = randomPort(range)
        try {
            val sock = UDPSocketSlot.dialRaw(baseAddr, newPort, protector)
            val newSlot = UDPSocketSlot(sock, newPort, obfuscator, onDatagram)
            val swapped = lock.withLock {
                if (closed || slots.isEmpty()) return@withLock null
                val idx = nextHopPath % slots.size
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
        } catch (_: Exception) {}
        scheduleNextHop()
    }

    companion object {
        data class DialResult(
            val session: TsubasaSession,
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
            obfuscator: Obfuscator?,
            hopRange: IntRange?,
            hopIntervalSeconds: Double,
            timeoutSeconds: Double,
            isCancelled: () -> Boolean,
            protector: ((DatagramSocket) -> Boolean)?,
            scheduler: ScheduledExecutorService,
            logger: RingLogger,
            onDatagram: (ByteArray) -> Unit
        ): DialResult {
            val baseAddr = resolvePreferIPv4(endpoint.host)
            val firstPort = hopRange?.let { randomPort(it) } ?: endpoint.port
            val firstSock = UDPSocketSlot.dialRaw(baseAddr, firstPort, protector)

            try {
                val (session, rttNanos) = performHandshake(
                    sock = firstSock,
                    psk = psk,
                    obfuscator = obfuscator,
                    timeoutSeconds = timeoutSeconds,
                    isCancelled = isCancelled
                )
                val rttMs = maxOf(1, ((rttNanos * 1e-6).roundToInt()))

                val slots = ArrayList<UDPSocketSlot>(maxOf(1, paths))
                slots.add(UDPSocketSlot(firstSock, firstPort, obfuscator, onDatagram))

                val nPaths = maxOf(1, minOf(paths, TsubasaCrypto.MAX_PATHS))
                for (i in 1 until nPaths) {
                    val p = hopRange?.let { randomPort(it) } ?: endpoint.port
                    try {
                        val s = UDPSocketSlot.dialRaw(baseAddr, p, protector)
                        slots.add(UDPSocketSlot(s, p, obfuscator, onDatagram))
                    } catch (_: Exception) {
                        break
                    }
                }

                val wire = UDPMultiPath(
                    baseAddr = baseAddr,
                    hopRange = hopRange,
                    hopIntervalSeconds = hopIntervalSeconds,
                    obfuscator = obfuscator,
                    protector = protector,
                    scheduler = scheduler,
                    logger = logger,
                    onDatagram = onDatagram,
                    initialSlots = slots
                )
                return DialResult(session, wire, rttMs, rttNanos)
            } catch (e: Exception) {
                try { firstSock.close() } catch (_: Exception) {}
                throw e
            }
        }

        private fun performHandshake(
            sock: DatagramSocket,
            psk: ByteArray,
            obfuscator: Obfuscator?,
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
                val initiator = TsubasaInitiator(
                    psk,
                    caps = TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM
                )
                val hello = initiator.makeHello()
                val wireHello = obfuscator?.wrap(hello) ?: hello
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
                    val resp = if (obfuscator != null) {
                        obfuscator.unwrap(recvBuf, 0, len) ?: continue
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

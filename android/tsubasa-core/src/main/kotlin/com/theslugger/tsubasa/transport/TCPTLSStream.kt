// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaSession
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.MimicTLSClient
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Length-delimited TCP / TLS stream transport matching Go `tsubasa/relay/stream.go` (v310.34):
 * - Supports Chrome 158 TLS 1.3 mimicry (`-look quic`/`-look tls`, raw TCP + AES-256-CTR records)
 * - Supports lossless two-step `CapPQ` upgrade (`14 + 13 + confirm`) over standard TLS/TCP
 * - Async `streamPulse` writer + timer threads (NEVER writes synchronously inside `readLoop()`)
 * - Uses `link.setLossless(5s)` + `link.tell()` + `link.pathProbes()` + `link.ask()` + `link.isSilent()`
 * - Tracks `connectedAtNanos` so sessions lasting >= 200ms reconnect immediately.
 */
internal class TCPTLSStream private constructor(
    private val socket: Socket,
    private val out: OutputStream,
    private val inp: DataInputStream,
    val connectedAtNanos: Long,
    private val onMessage: (ByteArray) -> Unit,
    private val onDisconnect: (String) -> Unit
) {
    companion object {
        const val STREAM_BEAT_MS = 5_000L
        const val STREAM_BEAT_NANOS = STREAM_BEAT_MS * 1_000_000L
        const val RECONNECT_IMMEDIATE_THRESHOLD_NANOS = 200_000_000L // 200ms
        private const val PATH_TICK_MS = 10L
        private const val PATH_ACK_INTERVAL_MS = 250L
        private const val JITTER_SPREAD = 0.20
        private const val HANDSHAKE_TIMEOUT_MS = 10_000

        data class DialResult(
            val session: TsubasaSession,
            val link: TsubasaLink,
            val stream: TCPTLSStream,
            val rttNanos: Long
        )

        private fun jitteredNanos(baseNanos: Long): Long {
            val factor = Random.nextDouble(1.0 - JITTER_SPREAD, 1.0 + JITTER_SPREAD)
            return maxOf(10_000_000L, (baseNanos.toDouble() * factor).toLong())
        }

        private fun containsUnsupportedVersion(t: Throwable?): TsubasaCryptoException.UnsupportedVersion? {
            var cur = t
            while (cur != null) {
                if (cur is TsubasaCryptoException.UnsupportedVersion) return cur
                cur = cur.cause
            }
            return null
        }

        fun dialAndHandshake(
            endpoint: ServerEndpoint,
            psk: ByteArray,
            sni: String,
            insecure: Boolean,
            look: String = "",
            lookName: String = "",
            pqEnabled: Boolean = true,
            protector: ((Socket) -> Boolean)?,
            makeLink: (TsubasaSession, Long) -> TsubasaLink,
            onMessage: (ByteArray) -> Unit,
            onDisconnect: (String) -> Unit,
            connectTimeoutMs: Int = HANDSHAKE_TIMEOUT_MS
        ): DialResult {
            val all = try {
                InetAddress.getAllByName(endpoint.host)
            } catch (e: Exception) {
                throw TsubasaEngineException("DNS 解析失败: ${endpoint.host}", e)
            }
            val addr = all.firstOrNull { it is Inet4Address } ?: all.first()

            if (look.isNotBlank()) {
                val effectiveName = lookName.trim().ifEmpty { sni.trim() }
                if (effectiveName.isEmpty()) {
                    throw TsubasaEngineException("启用 TLS 浏览器拟态需要配置伪装域名 (SNI / look_name)")
                }
                return dialMimicTLS(
                    addr = addr,
                    port = endpoint.port,
                    psk = psk,
                    serverName = effectiveName,
                    protector = protector,
                    makeLink = makeLink,
                    onMessage = onMessage,
                    onDisconnect = onDisconnect,
                    connectTimeoutMs = connectTimeoutMs
                )
            }

            val trimmedSNI = sni.trim()
            if (trimmedSNI.isNotEmpty()) {
                return dialOnce(
                    addr, endpoint.port, psk, useTLS = true, sni = trimmedSNI, insecure = insecure,
                    pqEnabled = pqEnabled, protector = protector, makeLink = makeLink,
                    onMessage = onMessage, onDisconnect = onDisconnect, connectTimeoutMs = connectTimeoutMs
                )
            }
            return try {
                dialOnce(
                    addr, endpoint.port, psk, useTLS = true, sni = "", insecure = true,
                    pqEnabled = pqEnabled, protector = protector, makeLink = makeLink,
                    onMessage = onMessage, onDisconnect = onDisconnect, connectTimeoutMs = connectTimeoutMs
                )
            } catch (e: Exception) {
                if (containsUnsupportedVersion(e) != null) throw e
                dialOnce(
                    addr, endpoint.port, psk, useTLS = false, sni = "", insecure = false,
                    pqEnabled = pqEnabled, protector = protector, makeLink = makeLink,
                    onMessage = onMessage, onDisconnect = onDisconnect, connectTimeoutMs = connectTimeoutMs
                )
            }
        }

        private fun dialMimicTLS(
            addr: InetAddress,
            port: Int,
            psk: ByteArray,
            serverName: String,
            protector: ((Socket) -> Boolean)?,
            makeLink: (TsubasaSession, Long) -> TsubasaLink,
            onMessage: (ByteArray) -> Unit,
            onDisconnect: (String) -> Unit,
            connectTimeoutMs: Int = HANDSHAKE_TIMEOUT_MS
        ): DialResult {
            val raw = Socket()
            try {
                protector?.invoke(raw)
                raw.tcpNoDelay = true
                raw.keepAlive = true
                try { raw.receiveBufferSize = 1 shl 20 } catch (_: Throwable) {}
                try { raw.sendBufferSize = 1 shl 20 } catch (_: Throwable) {}
                raw.connect(InetSocketAddress(addr, port), connectTimeoutMs)
                raw.soTimeout = connectTimeoutMs

                val hsStart = System.nanoTime()
                val res = try {
                    MimicTLSClient.handshake(raw, psk, serverName)
                } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                    throw TsubasaEngineException(
                        "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                        u
                    )
                }
                val now = System.nanoTime()
                val rttNanos = maxOf(1_000L, now - hsStart)
                val link = makeLink(res.session, rttNanos)

                val out = BufferedOutputStream(res.outputStream, 65536)
                val inp = DataInputStream(BufferedInputStream(res.inputStream, 131072))
                raw.soTimeout = 0
                val stream = TCPTLSStream(raw, out, inp, now, onMessage, onDisconnect)
                return DialResult(res.session, link, stream, rttNanos)
            } catch (e: Exception) {
                try { raw.close() } catch (_: Exception) {}
                if (e is TsubasaEngineException) throw e
                throw TsubasaEngineException("TLS 拟态连接失败: ${e.message}", e)
            }
        }

        private fun dialOnce(
            addr: InetAddress,
            port: Int,
            psk: ByteArray,
            useTLS: Boolean,
            sni: String,
            insecure: Boolean,
            pqEnabled: Boolean,
            protector: ((Socket) -> Boolean)?,
            makeLink: (TsubasaSession, Long) -> TsubasaLink,
            onMessage: (ByteArray) -> Unit,
            onDisconnect: (String) -> Unit,
            connectTimeoutMs: Int = HANDSHAKE_TIMEOUT_MS
        ): DialResult {
            val raw = Socket()
            try {
                protector?.invoke(raw)
                raw.tcpNoDelay = true
                raw.keepAlive = true
                try { raw.receiveBufferSize = 1 shl 20 } catch (_: Throwable) {}
                try { raw.sendBufferSize = 1 shl 20 } catch (_: Throwable) {}
                raw.connect(InetSocketAddress(addr, port), connectTimeoutMs)
                raw.soTimeout = connectTimeoutMs

                val activeSock: Socket = if (useTLS) {
                    val factory: SSLSocketFactory = if (insecure || sni.isEmpty()) {
                        val ctx = SSLContext.getInstance("TLS")
                        ctx.init(null, arrayOf<TrustManager>(TrustAllManager), SecureRandom())
                        ctx.socketFactory
                    } else {
                        SSLSocketFactory.getDefault() as SSLSocketFactory
                    }
                    val ssl = factory.createSocket(raw, sni.ifEmpty { addr.hostAddress ?: "" }, port, true) as SSLSocket
                    val sslParams = SSLParameters().apply {
                        if (sni.isNotEmpty()) {
                            serverNames = listOf(SNIHostName(sni))
                            if (!insecure) endpointIdentificationAlgorithm = "HTTPS"
                        }
                        try {
                            applicationProtocols = arrayOf("http/1.1")
                        } catch (_: Throwable) {}
                    }
                    ssl.sslParameters = sslParams
                    ssl.startHandshake()
                    ssl
                } else {
                    raw
                }

                val out = BufferedOutputStream(activeSock.getOutputStream(), 65536)
                val inp = DataInputStream(BufferedInputStream(activeSock.getInputStream(), 131072))

                val caps = (if (pqEnabled) TsubasaCrypto.CAP_PQ else 0L) or
                    TsubasaCrypto.CAP_310 or TsubasaCrypto.CAP_312
                val initiator = TsubasaInitiator(psk, caps = caps)
                val hello = initiator.makeHello()
                val hsSent = System.nanoTime()
                writeFramed(out, hello)

                val resp = readFramed(inp)
                val session = try {
                    initiator.finish(resp)
                } catch (u: TsubasaCryptoException.UnsupportedVersion) {
                    throw TsubasaEngineException(
                        "协议版本不兼容：服务端支持 v${u.peerMin}..v${u.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）",
                        u
                    )
                }
                val now = System.nanoTime()
                val rttNanos = maxOf(1_000L, now - hsSent)
                val link = makeLink(session, rttNanos)

                // Synchronous lossless two-step CapPQ exchange (14 key sources -> 13 ct sources -> 1 confirm)
                // bounded by activeSock.soTimeout = HANDSHAKE_TIMEOUT_MS, BEFORE starting readerThread!
                if (link.pqPending) {
                    upgradeLinkStream(inp, out, link)
                }

                activeSock.soTimeout = 0
                val stream = TCPTLSStream(activeSock, out, inp, System.nanoTime(), onMessage, onDisconnect)
                return DialResult(session, link, stream, rttNanos)
            } catch (e: Exception) {
                try { raw.close() } catch (_: Exception) {}
                if (e is TsubasaEngineException) throw e
                throw TsubasaEngineException("TCP/TLS 连接失败: ${e.message}", e)
            }
        }

        private fun upgradeLinkStream(inp: DataInputStream, out: OutputStream, link: TsubasaLink) {
            val first = link.pqInitiate()
            if (!link.pqPending) return
            for (w in first) writeFramed(out, w)
            while (link.pqPending) {
                link.pqErr()?.let { err ->
                    throw TsubasaEngineException("流式后量子交换失败: ${err.message}", err)
                }
                val msg = readFramed(inp)
                val evs = try {
                    link.decode(msg)
                } catch (_: Exception) {
                    continue
                }
                for (ev in evs) {
                    if (ev is LinkEvent.Reply) {
                        for (w in ev.wires) writeFramed(out, w)
                    }
                }
            }
        }

        private fun writeFramed(out: OutputStream, msg: ByteArray) {
            val framed = ByteArray(2 + msg.size)
            framed[0] = (msg.size ushr 8).toByte()
            framed[1] = msg.size.toByte()
            System.arraycopy(msg, 0, framed, 2, msg.size)
            out.write(framed)
            out.flush()
        }

        private fun readFramed(inp: DataInputStream): ByteArray {
            val len = inp.readUnsignedShort()
            if (len <= 0) throw TsubasaEngineException("invalid stream frame len=$len")
            val buf = ByteArray(len)
            inp.readFully(buf)
            return buf
        }

        private object TrustAllManager : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
    }

    private val writeLock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private val lastRXNanos = AtomicLong(connectedAtNanos)
    private val pulseStarted = AtomicBoolean(false)

    // Async pulse signaling + bounded outbound control queue (`relay/stream.go:80-171`).
    private val pulseLock = ReentrantLock()
    private val pulseCond = pulseLock.newCondition()
    private var sayPending = false
    private val pulseOutQueue = LinkedBlockingQueue<List<ByteArray>>(16)

    @Volatile private var pulseLink: TsubasaLink? = null
    private var pulseWriterThread: Thread? = null
    private var pulseTimerThread: Thread? = null

    private val readerThread = Thread({ readLoop() }, "yamabiko-tcp-rx").apply {
        isDaemon = true
        priority = Thread.MAX_PRIORITY - 1
    }

    init {
        readerThread.start()
    }

    val sessionAgeNanos: Long get() = maxOf(0L, System.nanoTime() - connectedAtNanos)

    private fun readLoop() {
        try {
            while (!closed.get()) {
                val msg = readFramed(inp)
                onMessage(msg)
            }
        } catch (e: Exception) {
            if (!closed.get()) {
                triggerDisconnect("stream read: ${e.message}")
            }
        }
    }

    /**
     * Starts async `streamPulse` (matching Go `startStreamPulse` in `relay/stream.go:93-171`).
     * Both writer and timer run on separate threads from `readLoop` so synchronous writes never
     * occur inside `readLoop`, eliminating bidirectional full-buffer deadlocks.
     */
    fun startPulse(link: TsubasaLink, beatMs: Long = STREAM_BEAT_MS) {
        if (!pulseStarted.compareAndSet(false, true) || closed.get()) return
        pulseLink = link
        val beatNanos = maxOf(100L, beatMs) * 1_000_000L

        val writer = Thread({
            try {
                while (!closed.get()) {
                    val batch = pulseOutQueue.poll(250, TimeUnit.MILLISECONDS) ?: continue
                    for (w in batch) {
                        if (closed.get()) return@Thread
                        send(w)
                    }
                }
            } catch (_: InterruptedException) {
            }
        }, "yamabiko-tcp-pulse-tx").apply {
            isDaemon = true
        }
        pulseWriterThread = writer
        writer.start()

        val timer = Thread({
            val began = connectedAtNanos
            var keepNanos = jitteredNanos(beatNanos)
            try {
                while (!closed.get()) {
                    val now = System.nanoTime()
                    val sentRaw = link.sentAtNanos()
                    val sentAt = if (sentRaw != 0L) sentRaw else began

                    val ws = ArrayList<ByteArray>()
                    ws.addAll(link.tell())
                    ws.addAll(link.pathProbes(now))
                    if (!link.isAsking && (now - sentAt) >= keepNanos) {
                        keepNanos = jitteredNanos(beatNanos)
                        ws.addAll(link.ask())
                    }
                    if (ws.isNotEmpty()) {
                        // Non-blocking enqueue: a stuck TCP writer must never hide silence detection!
                        pulseOutQueue.offer(ws)
                    }
                    if (link.isSilent(now)) {
                        triggerDisconnect("stream silent: peer unanswered")
                        return@Thread
                    }

                    val nextNanos = when {
                        link.isAsking || link.isDue -> PATH_TICK_MS * 1_000_000L
                        else -> {
                            val rem = maxOf(PATH_TICK_MS * 1_000_000L, keepNanos - (now - sentAt))
                            minOf(PATH_ACK_INTERVAL_MS * 1_000_000L, rem)
                        }
                    }

                    pulseLock.withLock {
                        if (closed.get()) return@Thread
                        if (sayPending) {
                            sayPending = false
                        } else {
                            pulseCond.awaitNanos(nextNanos)
                            sayPending = false
                        }
                    }
                }
            } catch (_: InterruptedException) {
            }
        }, "yamabiko-tcp-pulse").apply {
            isDaemon = true
        }
        pulseTimerThread = timer
        timer.start()
    }

    /**
     * Called from `readLoop` after decoding a message (`relay/stream.go:188`).
     * NEVER writes to the socket synchronously; only wakes async `streamPulse` when `EventAnswer` is present.
     */
    fun heard(events: List<LinkEvent>) {
        lastRXNanos.set(System.nanoTime())
        for (ev in events) {
            if (ev is LinkEvent.Answer) {
                signalPulse()
                return
            }
        }
    }

    fun signalPulse() {
        pulseLock.withLock {
            sayPending = true
            pulseCond.signalAll()
        }
    }

    fun send(msg: ByteArray) {
        if (closed.get() || msg.isEmpty() || msg.size > 0xFFFF) return
        try {
            writeLock.withLock {
                if (closed.get()) return
                writeFramed(out, msg)
            }
        } catch (e: Exception) {
            triggerDisconnect("stream write: ${e.message}")
        }
    }

    fun close() {
        if (closed.compareAndSet(false, true)) {
            stopPulseThreads()
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun stopPulseThreads() {
        pulseLock.withLock {
            sayPending = true
            pulseCond.signalAll()
        }
        pulseTimerThread?.interrupt()
        pulseWriterThread?.interrupt()
        pulseOutQueue.clear()
    }

    private fun triggerDisconnect(reason: String) {
        if (closed.compareAndSet(false, true)) {
            stopPulseThreads()
            try { socket.close() } catch (_: Exception) {}
            onDisconnect(reason)
        }
    }
}

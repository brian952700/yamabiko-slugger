package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaSession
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
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.withLock

/**
 * Length-delimited TCP / TLS stream transport matching Swift `TCPTLSStream` and
 * Go `tsubasa/streamconn`: `[uint16_be len][message bytes]`.
 */
internal class TCPTLSStream private constructor(
    private val socket: Socket,
    private val out: OutputStream,
    private val inp: DataInputStream,
    private val scheduler: ScheduledExecutorService,
    private val onMessage: (ByteArray) -> Unit,
    private val onDisconnect: (String) -> Unit
) {
    companion object {
        private const val STREAM_BEAT_MS = 5000L
        private const val STREAM_DEAD_SEC = 20.0
        private const val HANDSHAKE_TIMEOUT_MS = 10_000

        data class DialResult(val session: TsubasaSession, val stream: TCPTLSStream)

        fun dialAndHandshake(
            endpoint: ServerEndpoint,
            psk: ByteArray,
            sni: String,
            insecure: Boolean,
            protector: ((Socket) -> Boolean)?,
            scheduler: ScheduledExecutorService,
            onMessage: (ByteArray) -> Unit,
            onDisconnect: (String) -> Unit
        ): DialResult {
            val all = try {
                InetAddress.getAllByName(endpoint.host)
            } catch (e: Exception) {
                throw TsubasaEngineException("DNS 解析失败: ${endpoint.host}", e)
            }
            val addr = all.firstOrNull { it is Inet4Address } ?: all.first()

            val trimmedSNI = sni.trim()
            if (trimmedSNI.isNotEmpty()) {
                return dialOnce(addr, endpoint.port, psk, useTLS = true, sni = trimmedSNI, insecure = insecure, protector = protector, scheduler = scheduler, onMessage = onMessage, onDisconnect = onDisconnect)
            }
            return try {
                dialOnce(addr, endpoint.port, psk, useTLS = true, sni = "", insecure = true, protector = protector, scheduler = scheduler, onMessage = onMessage, onDisconnect = onDisconnect)
            } catch (e: Exception) {
                dialOnce(addr, endpoint.port, psk, useTLS = false, sni = "", insecure = false, protector = protector, scheduler = scheduler, onMessage = onMessage, onDisconnect = onDisconnect)
            }
        }

        private fun dialOnce(
            addr: InetAddress,
            port: Int,
            psk: ByteArray,
            useTLS: Boolean,
            sni: String,
            insecure: Boolean,
            protector: ((Socket) -> Boolean)?,
            scheduler: ScheduledExecutorService,
            onMessage: (ByteArray) -> Unit,
            onDisconnect: (String) -> Unit
        ): DialResult {
            val raw = Socket()
            try {
                protector?.invoke(raw)
                raw.tcpNoDelay = true
                raw.keepAlive = true
                try { raw.receiveBufferSize = 1 shl 20 } catch (_: Throwable) {}
                try { raw.sendBufferSize = 1 shl 20 } catch (_: Throwable) {}
                raw.connect(InetSocketAddress(addr, port), HANDSHAKE_TIMEOUT_MS)
                raw.soTimeout = HANDSHAKE_TIMEOUT_MS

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

                val initiator = TsubasaInitiator(psk, caps = 0L)
                val hello = initiator.makeHello()
                writeFramed(out, hello)

                val resp = readFramed(inp)
                val session = initiator.finish(resp)

                activeSock.soTimeout = 0
                val stream = TCPTLSStream(activeSock, out, inp, scheduler, onMessage, onDisconnect)
                return DialResult(session, stream)
            } catch (e: Exception) {
                try { raw.close() } catch (_: Exception) {}
                if (e is TsubasaEngineException) throw e
                throw TsubasaEngineException("TCP/TLS 连接失败: ${e.message}", e)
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
    private val stateLock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private var lastRXNanos = System.nanoTime()
    private var peerArmed = false
    private var pulseFuture: ScheduledFuture<*>? = null

    private val readerThread = Thread({ readLoop() }, "yamabiko-tcp-rx").apply {
        isDaemon = true
        priority = Thread.MAX_PRIORITY - 1
    }

    init {
        readerThread.start()
    }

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

    fun startPulse(makeKeepalive: () -> ByteArray) {
        stateLock.withLock {
            if (closed.get()) return
            pulseFuture?.cancel(false)
            pulseFuture = scheduler.scheduleAtFixedRate({
                val silentDead = stateLock.withLock {
                    if (closed.get()) false
                    else peerArmed && (System.nanoTime() - lastRXNanos) * 1e-9 > STREAM_DEAD_SEC
                }
                if (silentDead) {
                    triggerDisconnect("stream silent > ${STREAM_DEAD_SEC.toInt()}s")
                } else {
                    send(makeKeepalive())
                }
            }, STREAM_BEAT_MS, STREAM_BEAT_MS, TimeUnit.MILLISECONDS)
        }
    }

    fun noteAuthenticated(sawKeepalive: Boolean) {
        stateLock.withLock {
            lastRXNanos = System.nanoTime()
            if (sawKeepalive) peerArmed = true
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
            stateLock.withLock {
                pulseFuture?.cancel(false)
                pulseFuture = null
            }
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun triggerDisconnect(reason: String) {
        if (closed.compareAndSet(false, true)) {
            stateLock.withLock {
                pulseFuture?.cancel(false)
                pulseFuture = null
            }
            try { socket.close() } catch (_: Exception) {}
            onDisconnect(reason)
        }
    }
}

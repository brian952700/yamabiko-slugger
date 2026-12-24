// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

import java.security.SecureRandom
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.withLock

sealed class TsubasaCryptoException(message: String) : Exception(message) {
    class ShortPacket : TsubasaCryptoException("crypto: short packet")
    class NotInit : TsubasaCryptoException("crypto: not a handshake-init")
    class AuthFailed : TsubasaCryptoException("crypto: authentication failed")
    class StaleTimestamp : TsubasaCryptoException("crypto: stale handshake timestamp")
    class ReplayDuplicate : TsubasaCryptoException("crypto: replayed packet")
    class ReplayTooOld : TsubasaCryptoException("crypto: packet counter older than replay window")
    class WrongSession : TsubasaCryptoException("crypto: wrong session id")
    class MalformedHandshake : TsubasaCryptoException("crypto: malformed handshake")
    class InvalidPSKLength : TsubasaCryptoException("crypto: PSK must be 32 bytes")
    class UnsupportedVersion(
        val peerMin: Int,
        val peerMax: Int,
        val localMin: Int = TsubasaCrypto.MIN_PROTOCOL_VERSION.toInt() and 0xFF,
        val localMax: Int = TsubasaCrypto.PROTOCOL_VERSION.toInt() and 0xFF,
        val refusalResponse: ByteArray? = null
    ) : TsubasaCryptoException(
        "crypto: protocol version mismatch (peer speaks v$peerMin..v$peerMax, local requires v$localMin..v$localMax)"
    )
    class InvalidPublicKey : TsubasaCryptoException("crypto: invalid X25519 public key")
}

object TsubasaCrypto {
    const val OVERHEAD = 28 // sid(4) + counter(8) + GCM tag(16)
    const val HS_PAD_MIN = 128
    const val HS_PAD_MAX = 280
    const val PSK_SIZE = 32
    const val MAX_PATHS = 16
    const val PROTOCOL_VERSION: Byte = 2
    const val MIN_PROTOCOL_VERSION: Byte = 2

    const val CAP_PQ: Long = 1L shl 0
    const val CAP_STREAM: Long = 1L shl 3
    const val CAP_DATAGRAM: Long = 1L shl 4
    const val CAP_CARRY: Long = 1L shl 5
    const val CAP_HOPS: Long = 1L shl 6

    internal const val PUB_SIZE = 32
    internal const val NONCE_SIZE = 12
    internal const val TAG_SIZE = 16
    internal const val MAX_SKEW_SECONDS = 120L

    internal const val HS_INIT_HEAD = 4 + PUB_SIZE + NONCE_SIZE // 48
    internal const val HS_RESP_HEAD = PUB_SIZE + NONCE_SIZE     // 44
    const val HS_INIT_MIN = HS_INIT_HEAD + 8 + TAG_SIZE         // 72
    const val HS_RESP_MIN = HS_RESP_HEAD + 8 + 4 + TAG_SIZE     // 72

    internal const val PHASE_BIT: Long = Long.MIN_VALUE // 1UL << 63
    internal const val PATH_SHIFT = 56
    internal const val NUMBER_MASK: Long = (1L shl 56) - 1L

    private const val FIELD_END: Byte = 0
    private const val FIELD_VERSIONS: Byte = 1
    private const val FIELD_CAPS: Byte = 2

    private val rng = SecureRandom()
    internal val gcmCipherTL = ThreadLocal.withInitial { Cipher.getInstance("AES/GCM/NoPadding") }

    /** Matches Go's `hkdf.Expand(sha256.New, prk, info, length)` directly (NO Extract step). */
    fun hkdfExpandSHA256(prk: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        require(length <= 255 * 32)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var pos = 0
        var prev = ByteArray(0)
        var counter = 1
        while (pos < length) {
            mac.reset()
            if (prev.isNotEmpty()) mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            val block = mac.doFinal()
            prev = block
            val need = minOf(block.size, length - pos)
            System.arraycopy(block, 0, out, pos, need)
            pos += need
            counter += 1
        }
        return out
    }

    /** Matches Go's `hkdf.Extract(sha256.New, secret, salt)`. */
    fun hkdfExtractSHA256(secret: ByteArray, salt: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        return mac.doFinal(secret)
    }

    /** Matches Go's `handshakeKey(psk, bind)`. */
    fun handshakeKey(psk: ByteArray, bind: ByteArray): SecretKeySpec {
        val prefix = "tsubasa-handshake-v1|".toByteArray(Charsets.UTF_8)
        val info = ByteArray(prefix.size + bind.size)
        System.arraycopy(prefix, 0, info, 0, prefix.size)
        System.arraycopy(bind, 0, info, prefix.size, bind.size)
        return SecretKeySpec(hkdfExpandSHA256(psk, info, 32), "AES")
    }

    fun randomBytes(count: Int): ByteArray = ByteArray(count).also { rng.nextBytes(it) }

    internal fun randHandshakeLen(): Int {
        val span = HS_PAD_MAX - HS_PAD_MIN + 1
        val limit = (65536 / span) * span
        val rb = ByteArray(2)
        while (true) {
            rng.nextBytes(rb)
            val v = ((rb[0].toInt() and 0xFF) shl 8) or (rb[1].toInt() and 0xFF)
            if (v < limit) {
                return HS_PAD_MIN + (v % span)
            }
        }
    }

    internal fun randSessionID(): Long {
        val rb = ByteArray(4)
        while (true) {
            rng.nextBytes(rb)
            val sid = ((rb[0].toLong() and 0xFFL) shl 24) or
                ((rb[1].toLong() and 0xFFL) shl 16) or
                ((rb[2].toLong() and 0xFFL) shl 8) or
                (rb[3].toLong() and 0xFFL)
            if (sid != 0L) return sid
        }
    }

    internal fun putFields(buf: ByteArray, offset: Int, versions: ByteArray, caps: Long) {
        var off = offset
        buf[off] = FIELD_VERSIONS
        buf[off + 1] = versions.size.toByte()
        off += 2
        for (b in versions) {
            buf[off] = b
            off += 1
        }
        buf[off] = FIELD_CAPS
        buf[off + 1] = 8
        off += 2
        for (i in 0 until 8) {
            buf[off + i] = ((caps ushr (i * 8)) and 0xFFL).toByte()
        }
    }

    internal data class ParsedFields(val versions: ByteArray, val caps: Long, val ok: Boolean)

    internal fun parseFields(buf: ByteArray, start: Int, end: Int): ParsedFields {
        var versions = ByteArray(0)
        var caps = 0L
        var idx = start
        while (end - idx >= 2 && buf[idx] != FIELD_END) {
            val t = buf[idx]
            val l = buf[idx + 1].toInt() and 0xFF
            if (idx + 2 + l > end) return ParsedFields(ByteArray(0), 0L, false)
            val vStart = idx + 2
            when (t) {
                FIELD_VERSIONS -> {
                    versions = buf.copyOfRange(vStart, vStart + l)
                }
                FIELD_CAPS -> {
                    var val64 = 0L
                    val copyN = minOf(8, l)
                    for (i in 0 until copyN) {
                        val64 = val64 or ((buf[vStart + i].toLong() and 0xFFL) shl (i * 8))
                    }
                    caps = val64
                }
            }
            idx = vStart + l
        }
        return ParsedFields(versions, caps, true)
    }

    fun isInit(pkt: ByteArray): Boolean =
        pkt.size >= 4 && pkt[0] == 0.toByte() && pkt[1] == 0.toByte() &&
            pkt[2] == 0.toByte() && pkt[3] == 0.toByte()
}

data class TsubasaPacketHeader(
    val path: Int,
    val upgraded: Boolean,
    val number: Long
) {
    companion object {
        fun parse(counter: Long): TsubasaPacketHeader = TsubasaPacketHeader(
            path = ((counter ushr TsubasaCrypto.PATH_SHIFT) and 0x7FL).toInt(),
            upgraded = (counter and TsubasaCrypto.PHASE_BIT) != 0L,
            number = counter and TsubasaCrypto.NUMBER_MASK
        )
    }
}

/** RFC 6479 sliding 8128-counter anti-replay ring buffer. */
class ReplayWindow {
    companion object {
        private const val BLOCK_BITS = 64L
        private const val RING_BLOCKS = 128
        private const val WINDOW_SIZE = (RING_BLOCKS - 1) * BLOCK_BITS // 8128
    }

    enum class Verdict { ACCEPTED, DUPLICATE, TOO_OLD }

    private var last = 0L
    private val ring = LongArray(RING_BLOCKS)
    private var initialized = false
    internal var got: Long = 0L
        private set

    internal val isInit: Boolean get() = initialized
    internal val lastCounter: Long get() = last

    fun admit(ctr: Long): Verdict {
        if (!initialized) {
            initialized = true
            last = ctr
            mark(ctr)
            got += 1L
            return Verdict.ACCEPTED
        }
        if (ctr > last) {
            val cur = last / BLOCK_BITS
            val next = ctr / BLOCK_BITS
            var b = cur + 1L
            var cleared = 0
            while (b <= next && cleared < RING_BLOCKS) {
                ring[(b % RING_BLOCKS.toLong()).toInt()] = 0L
                b += 1L
                cleared += 1
            }
            last = ctr
            mark(ctr)
            got += 1L
            return Verdict.ACCEPTED
        }
        if (last - ctr >= WINDOW_SIZE) {
            return Verdict.TOO_OLD
        }
        val idx = ((ctr / BLOCK_BITS) % RING_BLOCKS.toLong()).toInt()
        val bit = 1L shl (ctr % BLOCK_BITS).toInt()
        if ((ring[idx] and bit) != 0L) {
            return Verdict.DUPLICATE
        }
        ring[idx] = ring[idx] or bit
        got += 1L
        return Verdict.ACCEPTED
    }

    private fun mark(ctr: Long) {
        val idx = ((ctr / BLOCK_BITS) % RING_BLOCKS.toLong()).toInt()
        ring[idx] = ring[idx] or (1L shl (ctr % BLOCK_BITS).toInt())
    }
}

class TsubasaSession internal constructor(
    psk: ByteArray,
    dh: ByteArray,
    ephC: ByteArray,
    ephS: ByteArray,
    val id: Long, // UInt32 stored in low 32 bits
    val isInitiator: Boolean,
    val version: Int,
    val caps: Long,
    val peerCaps: Long = caps
) {
    private val sendKey: SecretKeySpec
    private val recvKey: SecretKeySpec

    private val lock = ReentrantLock()
    private val sendNum = LongArray(TsubasaCrypto.MAX_PATHS)
    private val windows = arrayOfNulls<ReplayWindow>(TsubasaCrypto.MAX_PATHS)

    init {
        val prk = TsubasaCrypto.hkdfExtractSHA256(dh, psk)
        val transcript = ByteArray(ephC.size + ephS.size + 1)
        System.arraycopy(ephC, 0, transcript, 0, ephC.size)
        System.arraycopy(ephS, 0, transcript, ephC.size, ephS.size)
        transcript[ephC.size + ephS.size] = version.toByte()

        val c2sPrefix = "tsubasa key c2s v0|".toByteArray(Charsets.UTF_8)
        val s2cPrefix = "tsubasa key s2c v0|".toByteArray(Charsets.UTF_8)
        val c2sInfo = c2sPrefix + transcript
        val s2cInfo = s2cPrefix + transcript

        val kC2S = SecretKeySpec(TsubasaCrypto.hkdfExpandSHA256(prk, c2sInfo, 32), "AES")
        val kS2C = SecretKeySpec(TsubasaCrypto.hkdfExpandSHA256(prk, s2cInfo, 32), "AES")

        sendKey = if (isInitiator) kC2S else kS2C
        recvKey = if (isInitiator) kS2C else kC2S
    }

    fun hasCapability(cap: Long): Boolean = (caps and cap) == cap

    fun peerAnnounced(cap: Long): Boolean = (peerCaps and cap) != 0L

    /**
     * Counts the peer's packets admitted across all paths, and how many numbers the peer
     * had used up to the highest admitted packet on each path (`crypto.Session.Arrived`).
     */
    fun arrived(): Pair<Long, Long> = lock.withLock {
        var got = 0L
        var of = 0L
        for (w in windows) {
            if (w != null && w.isInit) {
                got += w.got
                of += (w.lastCounter + 1L)
            }
        }
        got to of
    }

    fun seal(path: Int = 0, plaintext: ByteArray): ByteArray {
        require(path in 0 until TsubasaCrypto.MAX_PATHS) { "crypto: path out of range" }
        val num = lock.withLock {
            val n = sendNum[path]
            sendNum[path] = n + 1L
            n
        }
        require(num <= TsubasaCrypto.NUMBER_MASK) { "crypto: packet numbers exhausted" }
        val ctr = (path.toLong() shl TsubasaCrypto.PATH_SHIFT) or num

        val header = ByteArray(12)
        header[0] = (id ushr 24).toByte()
        header[1] = (id ushr 16).toByte()
        header[2] = (id ushr 8).toByte()
        header[3] = id.toByte()
        for (i in 0 until 8) {
            header[4 + i] = (ctr ushr ((7 - i) * 8)).toByte()
        }

        val nonce = ByteArray(12)
        System.arraycopy(header, 4, nonce, 4, 8)

        val cipher = TsubasaCrypto.gcmCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, sendKey, GCMParameterSpec(128, nonce))
        cipher.updateAAD(header)
        val ctAndTag = cipher.doFinal(plaintext)

        val out = ByteArray(12 + ctAndTag.size)
        System.arraycopy(header, 0, out, 0, 12)
        System.arraycopy(ctAndTag, 0, out, 12, ctAndTag.size)
        return out
    }

    data class OpenedPacket(val plaintext: ByteArray, val header: TsubasaPacketHeader)

    fun openPacket(wire: ByteArray, offset: Int = 0, length: Int = wire.size - offset): OpenedPacket {
        if (length < 12 + TsubasaCrypto.TAG_SIZE) {
            throw TsubasaCryptoException.ShortPacket()
        }
        val pktID = ((wire[offset].toLong() and 0xFFL) shl 24) or
            ((wire[offset + 1].toLong() and 0xFFL) shl 16) or
            ((wire[offset + 2].toLong() and 0xFFL) shl 8) or
            (wire[offset + 3].toLong() and 0xFFL)
        if (pktID != id) {
            throw TsubasaCryptoException.WrongSession()
        }
        var ctr = 0L
        for (i in 0 until 8) {
            ctr = (ctr shl 8) or (wire[offset + 4 + i].toLong() and 0xFFL)
        }
        val pk = TsubasaPacketHeader.parse(ctr)
        if (pk.upgraded || pk.path >= TsubasaCrypto.MAX_PATHS) {
            throw TsubasaCryptoException.AuthFailed()
        }

        val nonce = ByteArray(12)
        System.arraycopy(wire, offset + 4, nonce, 4, 8)

        val pt = try {
            val cipher = TsubasaCrypto.gcmCipherTL.get()
            cipher.init(Cipher.DECRYPT_MODE, recvKey, GCMParameterSpec(128, nonce))
            cipher.updateAAD(wire, offset, 12)
            cipher.doFinal(wire, offset + 12, length - 12)
        } catch (_: AEADBadTagException) {
            throw TsubasaCryptoException.AuthFailed()
        } catch (_: Exception) {
            throw TsubasaCryptoException.AuthFailed()
        }

        val verdict = lock.withLock {
            val w = windows[pk.path] ?: ReplayWindow().also { windows[pk.path] = it }
            w.admit(pk.number)
        }
        return when (verdict) {
            ReplayWindow.Verdict.ACCEPTED -> OpenedPacket(pt, pk)
            ReplayWindow.Verdict.DUPLICATE -> throw TsubasaCryptoException.ReplayDuplicate()
            ReplayWindow.Verdict.TOO_OLD -> throw TsubasaCryptoException.ReplayTooOld()
        }
    }
}

/** 1-RTT X25519 + PSK Handshake Initiator (Client). */
class TsubasaInitiator(
    private val psk: ByteArray,
    private val caps: Long = TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM,
    private val minVer: Byte = TsubasaCrypto.MIN_PROTOCOL_VERSION,
    private val maxVer: Byte = TsubasaCrypto.PROTOCOL_VERSION
) {
    private val privKey: ByteArray
    private val pubKey: ByteArray

    init {
        if (psk.size != TsubasaCrypto.PSK_SIZE) {
            throw TsubasaCryptoException.InvalidPSKLength()
        }
        privKey = X25519.generatePrivateKey()
        pubKey = X25519.publicFromPrivate(privKey)
    }

    fun makeHello(nowUnix: Long = System.currentTimeMillis() / 1000L): ByteArray {
        val key = TsubasaCrypto.handshakeKey(psk, pubKey)
        val nonce = TsubasaCrypto.randomBytes(TsubasaCrypto.NONCE_SIZE)

        val targetLen = TsubasaCrypto.randHandshakeLen()
        val ptLen = targetLen - TsubasaCrypto.HS_INIT_HEAD - TsubasaCrypto.TAG_SIZE
        val pt = ByteArray(ptLen)
        for (i in 0 until 8) {
            pt[i] = (nowUnix ushr ((7 - i) * 8)).toByte()
        }
        TsubasaCrypto.putFields(pt, 8, byteArrayOf(minVer, maxVer), caps)

        val cipher = TsubasaCrypto.gcmCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        cipher.updateAAD(pubKey)
        val ctAndTag = cipher.doFinal(pt)

        val out = ByteArray(targetLen)
        // out[0..3] = 0
        System.arraycopy(pubKey, 0, out, 4, TsubasaCrypto.PUB_SIZE)
        System.arraycopy(nonce, 0, out, 4 + TsubasaCrypto.PUB_SIZE, TsubasaCrypto.NONCE_SIZE)
        System.arraycopy(ctAndTag, 0, out, TsubasaCrypto.HS_INIT_HEAD, ctAndTag.size)
        return out
    }

    fun finish(resp: ByteArray, nowUnix: Long = System.currentTimeMillis() / 1000L): TsubasaSession {
        if (resp.size < TsubasaCrypto.HS_RESP_MIN) {
            throw TsubasaCryptoException.ShortPacket()
        }
        val ephS = resp.copyOfRange(0, TsubasaCrypto.PUB_SIZE)
        val nonce = resp.copyOfRange(TsubasaCrypto.PUB_SIZE, TsubasaCrypto.HS_RESP_HEAD)

        val bind = ByteArray(pubKey.size + ephS.size)
        System.arraycopy(pubKey, 0, bind, 0, pubKey.size)
        System.arraycopy(ephS, 0, bind, pubKey.size, ephS.size)
        val key = TsubasaCrypto.handshakeKey(psk, bind)

        val pt = try {
            val cipher = TsubasaCrypto.gcmCipherTL.get()
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
            cipher.updateAAD(ephS)
            cipher.doFinal(resp, TsubasaCrypto.HS_RESP_HEAD, resp.size - TsubasaCrypto.HS_RESP_HEAD)
        } catch (_: Exception) {
            throw TsubasaCryptoException.AuthFailed()
        }

        if (pt.size < 12) throw TsubasaCryptoException.MalformedHandshake()
        var ts = 0L
        for (i in 0 until 8) {
            ts = (ts shl 8) or (pt[i].toLong() and 0xFFL)
        }
        if (ts < 0 || ts < nowUnix - TsubasaCrypto.MAX_SKEW_SECONDS || ts > nowUnix + TsubasaCrypto.MAX_SKEW_SECONDS) {
            throw TsubasaCryptoException.StaleTimestamp()
        }

        val sid = ((pt[8].toLong() and 0xFFL) shl 24) or
            ((pt[9].toLong() and 0xFFL) shl 16) or
            ((pt[10].toLong() and 0xFFL) shl 8) or
            (pt[11].toLong() and 0xFFL)
        val parsed = TsubasaCrypto.parseFields(pt, 12, pt.size)
        if (!parsed.ok) throw TsubasaCryptoException.MalformedHandshake()
        if (sid == 0L) {
            if (parsed.versions.size == 2) {
                throw TsubasaCryptoException.UnsupportedVersion(
                    peerMin = parsed.versions[0].toInt() and 0xFF,
                    peerMax = parsed.versions[1].toInt() and 0xFF,
                    localMin = minVer.toInt() and 0xFF,
                    localMax = maxVer.toInt() and 0xFF
                )
            }
            throw TsubasaCryptoException.MalformedHandshake()
        }
        if (parsed.versions.size != 1) throw TsubasaCryptoException.MalformedHandshake()
        val negotiated = parsed.versions[0].toInt() and 0xFF
        if (negotiated < (minVer.toInt() and 0xFF) || negotiated > (maxVer.toInt() and 0xFF)) {
            throw TsubasaCryptoException.MalformedHandshake()
        }

        val dh = X25519.sharedSecret(privKey, ephS)
        return TsubasaSession(
            psk = psk,
            dh = dh,
            ephC = pubKey,
            ephS = ephS,
            id = sid,
            isInitiator = true,
            version = negotiated,
            caps = caps and parsed.caps,
            peerCaps = parsed.caps
        )
    }
}

/** 1-RTT X25519 + PSK Handshake Responder (Server / Test Peer, matching Go `crypto.Responder`). */
class TsubasaResponder(
    private val psk: ByteArray,
    private val caps: Long = TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM,
    private val minVer: Int = TsubasaCrypto.MIN_PROTOCOL_VERSION.toInt() and 0xFF,
    private val maxVer: Int = TsubasaCrypto.PROTOCOL_VERSION.toInt() and 0xFF
) {
    private val lock = ReentrantLock()
    private val seen = HashMap<String, Long>()

    init {
        if (psk.size != TsubasaCrypto.PSK_SIZE) {
            throw TsubasaCryptoException.InvalidPSKLength()
        }
    }

    data class AcceptResult(val response: ByteArray, val session: TsubasaSession)

    fun accept(pkt: ByteArray, nowUnix: Long = System.currentTimeMillis() / 1000L): AcceptResult {
        if (pkt.size < TsubasaCrypto.HS_INIT_MIN) throw TsubasaCryptoException.ShortPacket()
        if (!TsubasaCrypto.isInit(pkt)) throw TsubasaCryptoException.NotInit()

        val ephC = pkt.copyOfRange(4, 4 + TsubasaCrypto.PUB_SIZE)
        val nonce = pkt.copyOfRange(4 + TsubasaCrypto.PUB_SIZE, TsubasaCrypto.HS_INIT_HEAD)
        val key = TsubasaCrypto.handshakeKey(psk, ephC)

        val pt = try {
            val cipher = TsubasaCrypto.gcmCipherTL.get()
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
            cipher.updateAAD(ephC)
            cipher.doFinal(pkt, TsubasaCrypto.HS_INIT_HEAD, pkt.size - TsubasaCrypto.HS_INIT_HEAD)
        } catch (_: Exception) {
            throw TsubasaCryptoException.AuthFailed()
        }

        if (pt.size < 8) throw TsubasaCryptoException.MalformedHandshake()
        var ts = 0L
        for (i in 0 until 8) {
            ts = (ts shl 8) or (pt[i].toLong() and 0xFFL)
        }
        if (ts < 0 || ts < nowUnix - TsubasaCrypto.MAX_SKEW_SECONDS || ts > nowUnix + TsubasaCrypto.MAX_SKEW_SECONDS) {
            throw TsubasaCryptoException.StaleTimestamp()
        }
        val parsed = TsubasaCrypto.parseFields(pt, 8, pt.size)
        if (!parsed.ok || parsed.versions.size != 2) throw TsubasaCryptoException.MalformedHandshake()
        val peerMin = parsed.versions[0].toInt() and 0xFF
        val peerMax = parsed.versions[1].toInt() and 0xFF
        if (peerMin > peerMax) throw TsubasaCryptoException.MalformedHandshake()

        val ephHex = ephC.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        lock.withLock {
            val it = seen.entries.iterator()
            while (it.hasNext()) {
                if (nowUnix - it.next().value > 2 * TsubasaCrypto.MAX_SKEW_SECONDS) it.remove()
            }
            if (seen.containsKey(ephHex)) throw TsubasaCryptoException.ReplayDuplicate()
            seen[ephHex] = nowUnix
        }

        val version = minOf(peerMax, maxVer)
        if (version < peerMin || version < minVer) {
            val none = TsubasaCrypto.randomBytes(TsubasaCrypto.PUB_SIZE)
            val refusal = buildResponse(ephC, none, nowUnix, 0L, byteArrayOf(minVer.toByte(), maxVer.toByte()))
            throw TsubasaCryptoException.UnsupportedVersion(
                peerMin = peerMin,
                peerMax = peerMax,
                localMin = minVer,
                localMax = maxVer,
                refusalResponse = refusal
            )
        }

        val privS = X25519.generatePrivateKey()
        val ephS = X25519.publicFromPrivate(privS)
        val dh = X25519.sharedSecret(privS, ephC)
        val sid = TsubasaCrypto.randSessionID()

        val session = TsubasaSession(
            psk = psk,
            dh = dh,
            ephC = ephC,
            ephS = ephS,
            id = sid,
            isInitiator = false,
            version = version,
            caps = caps and parsed.caps,
            peerCaps = parsed.caps
        )

        val resp = buildResponse(ephC, ephS, nowUnix, sid, byteArrayOf(version.toByte()))
        return AcceptResult(resp, session)
    }

    private fun buildResponse(
        ephC: ByteArray,
        ephS: ByteArray,
        nowUnix: Long,
        sid: Long,
        versions: ByteArray
    ): ByteArray {
        val respNonce = TsubasaCrypto.randomBytes(TsubasaCrypto.NONCE_SIZE)
        val targetLen = TsubasaCrypto.randHandshakeLen()
        val respPt = ByteArray(targetLen - TsubasaCrypto.HS_RESP_HEAD - TsubasaCrypto.TAG_SIZE)
        for (i in 0 until 8) {
            respPt[i] = (nowUnix ushr ((7 - i) * 8)).toByte()
        }
        respPt[8] = (sid ushr 24).toByte()
        respPt[9] = (sid ushr 16).toByte()
        respPt[10] = (sid ushr 8).toByte()
        respPt[11] = sid.toByte()
        TsubasaCrypto.putFields(respPt, 12, versions, caps)

        val bind = ByteArray(ephC.size + ephS.size)
        System.arraycopy(ephC, 0, bind, 0, ephC.size)
        System.arraycopy(ephS, 0, bind, ephC.size, ephS.size)
        val respKey = TsubasaCrypto.handshakeKey(psk, bind)

        val cipher = TsubasaCrypto.gcmCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, respKey, GCMParameterSpec(128, respNonce))
        cipher.updateAAD(ephS)
        val ctAndTag = cipher.doFinal(respPt)

        val resp = ByteArray(targetLen)
        System.arraycopy(ephS, 0, resp, 0, TsubasaCrypto.PUB_SIZE)
        System.arraycopy(respNonce, 0, resp, TsubasaCrypto.PUB_SIZE, TsubasaCrypto.NONCE_SIZE)
        System.arraycopy(ctAndTag, 0, resp, TsubasaCrypto.HS_RESP_HEAD, ctAndTag.size)
        return resp
    }
}

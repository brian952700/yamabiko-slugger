// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

import java.security.MessageDigest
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
    class NoUpgrade : TsubasaCryptoException("crypto: the session takes no upgrade")
    class UnsupportedVersion(
        val peerMin: Int,
        val peerMax: Int,
        val localMin: Int = TsubasaCrypto.MIN_PROTOCOL_VERSION.toInt() and 0xFF,
        val localMax: Int = TsubasaCrypto.PROTOCOL_VERSION.toInt() and 0xFF,
        val refusalResponse: ByteArray? = null,
        val hybridRefusal: HybridReply? = null
    ) : TsubasaCryptoException(
        "crypto: protocol version mismatch (peer speaks v$peerMin..v$peerMax, local requires v$localMin..v$localMax)"
    )
    class InvalidPublicKey : TsubasaCryptoException("crypto: invalid X25519 public key")
}

object TsubasaCrypto {
    const val HEADER_SIZE = 12 // sid(4) + counter(8)
    const val SHORT_HEADER = 8 // sid(4) + ctr[0] + ctr[5..7] (Cap312)
    const val OVERHEAD = HEADER_SIZE + 16 // 28
    const val SHORT_OVERHEAD = SHORT_HEADER + 16 // 24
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
    const val CAP_310: Long = (1L shl 7) or (1L shl 8)
    const val CAP_BACK: Long = 1L shl 12
    const val CAP_312: Long = 1L shl 15

    const val CAPABILITIES: Long = CAP_PQ or CAP_STREAM or CAP_DATAGRAM or CAP_310 or CAP_BACK or CAP_312

    internal const val PUB_SIZE = 32
    internal const val NONCE_SIZE = 12
    internal const val TAG_SIZE = 16
    internal const val MAX_SKEW_SECONDS = 120L

    // 1-RTT Hybrid handshake constants (`crypto/hybrid.go`)
    const val HYBRID_KEM_KEY_SIZE = MLKEM768.ENCAPSULATION_KEY_SIZE   // 1184
    const val HYBRID_KEM_CIPHER_SIZE = MLKEM768.CIPHERTEXT_SIZE       // 1088
    const val HYBRID_INIT_MIN = 8 + 16 + TAG_SIZE                     // 40
    const val HYBRID_REPLY_MIN = 8 + 4 + 16 + TAG_SIZE                // 44
    const val HYBRID_LABEL = "tsubasa-hybrid-v1|"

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
    internal const val FIELD_PATH: Byte = 3
    internal const val FIELD_HERE: Byte = 4

    /**
     * Reconstructs the 56-bit packet number closest to `next` whose low 24 bits are `low`
     * (RFC 9000 A.3 style, matching `crypto/crypto.go:nearest`).
     */
    internal fun nearest(next: Long, low: Long): Long {
        val win = 1L shl 24
        val half = win ushr 1
        val mask = win - 1L
        val cand = (next and mask.inv()) or (low and mask)
        return when {
            cand + half <= next && cand < (1L shl 56) - win -> cand + win
            cand > next + half && cand >= win -> cand - win
            else -> cand
        }
    }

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

    fun hybridInitKey(psk: ByteArray, ephC: ByteArray): SecretKeySpec {
        val prefix = (HYBRID_LABEL + "init|").toByteArray(Charsets.UTF_8)
        return handshakeKey(psk, concat(prefix, ephC))
    }

    fun hybridReplyKey(psk: ByteArray, ephC: ByteArray, ephS: ByteArray): SecretKeySpec {
        val prefix = (HYBRID_LABEL + "reply|").toByteArray(Charsets.UTF_8)
        return handshakeKey(psk, concat(prefix, concat(ephC, ephS)))
    }

    internal fun concat(a: ByteArray, b: ByteArray): ByteArray {
        val out = ByteArray(a.size + b.size)
        System.arraycopy(a, 0, out, 0, a.size)
        System.arraycopy(b, 0, out, a.size, b.size)
        return out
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

    internal data class ParsedFields(
        val versions: ByteArray,
        val caps: Long,
        val pathJoin: PathJoin?,
        val here: Int?,
        val ok: Boolean
    )

    internal fun parseFields(buf: ByteArray, start: Int, end: Int): ParsedFields {
        var versions = ByteArray(0)
        var caps = 0L
        var pathJoin: PathJoin? = null
        var here: Int? = null
        var idx = start
        while (end - idx >= 2 && buf[idx] != FIELD_END) {
            val t = buf[idx]
            val l = buf[idx + 1].toInt() and 0xFF
            if (idx + 2 + l > end) return ParsedFields(ByteArray(0), 0L, null, null, false)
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
                FIELD_PATH -> {
                    val back = l == 6 && buf[vStart + 5] == 1.toByte()
                    if (l == 5 || back) {
                        val sid = ((buf[vStart].toLong() and 0xFFL) shl 24) or
                            ((buf[vStart + 1].toLong() and 0xFFL) shl 16) or
                            ((buf[vStart + 2].toLong() and 0xFFL) shl 8) or
                            (buf[vStart + 3].toLong() and 0xFFL)
                        val p = buf[vStart + 4].toInt() and 0xFF
                        pathJoin = PathJoin(sid, p, back)
                    }
                }
                FIELD_HERE -> {
                    if (l == 1) {
                        here = buf[vStart].toInt() and 0xFF
                    }
                }
            }
            idx = vStart + l
        }
        return ParsedFields(versions, caps, pathJoin, here, true)
    }

    fun isInit(pkt: ByteArray): Boolean =
        pkt.size >= 4 && pkt[0] == 0.toByte() && pkt[1] == 0.toByte() &&
            pkt[2] == 0.toByte() && pkt[3] == 0.toByte()
}

data class PathJoin(val sid: Long, val path: Int, val back: Boolean = false)

class HybridInit(
    val x25519: ByteArray, // 32 bytes
    val kemKey: ByteArray, // 1184 bytes
    val nonce: ByteArray,  // 12 bytes
    val sealed: ByteArray
)

class HybridReply(
    val x25519: ByteArray,    // 32 bytes
    val kemCipher: ByteArray, // 1088 bytes
    val nonce: ByteArray,     // 12 bytes
    val sealed: ByteArray
)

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
    private class PhaseKeys(val sendKey: SecretKeySpec, val recvKey: SecretKeySpec)

    private val lock = ReentrantLock()
    private val phase = arrayOfNulls<PhaseKeys>(2)
    private val sendNum = Array(2) { LongArray(TsubasaCrypto.MAX_PATHS) }
    private val windows = Array(2) { arrayOfNulls<ReplayWindow>(TsubasaCrypto.MAX_PATHS) }
    private var chain: ByteArray? = null
    private var upgraded: Boolean = false

    init {
        val prk = TsubasaCrypto.hkdfExtractSHA256(dh, psk)
        val transcript = ByteArray(ephC.size + ephS.size + 1)
        System.arraycopy(ephC, 0, transcript, 0, ephC.size)
        System.arraycopy(ephS, 0, transcript, ephC.size, ephS.size)
        transcript[ephC.size + ephS.size] = version.toByte()

        phase[0] = deriveDirectionalKeys(prk, "v0|".toByteArray(Charsets.UTF_8) + transcript, isInitiator)
        if ((caps and TsubasaCrypto.CAP_PQ) != 0L) {
            val capsLE = ByteArray(8)
            for (i in 0 until 8) {
                capsLE[i] = ((caps ushr (i * 8)) and 0xFFL).toByte()
            }
            val chainInfo = "tsubasa chain v1|".toByteArray(Charsets.UTF_8) + transcript + capsLE
            chain = TsubasaCrypto.hkdfExpandSHA256(prk, chainInfo, 32)
        }
        prk.fill(0)
    }

    companion object {
        private fun deriveDirectionalKeys(prk: ByteArray, context: ByteArray, initiator: Boolean): PhaseKeys {
            val c2sInfo = "tsubasa key c2s ".toByteArray(Charsets.UTF_8) + context
            val s2cInfo = "tsubasa key s2c ".toByteArray(Charsets.UTF_8) + context
            val kC2S = SecretKeySpec(TsubasaCrypto.hkdfExpandSHA256(prk, c2sInfo, 32), "AES")
            val kS2C = SecretKeySpec(TsubasaCrypto.hkdfExpandSHA256(prk, s2cInfo, 32), "AES")
            return if (initiator) PhaseKeys(kC2S, kS2C) else PhaseKeys(kS2C, kC2S)
        }

        internal fun hybridSession(
            psk: ByteArray,
            dh: ByteArray,
            ephC: ByteArray,
            ephS: ByteArray,
            sid: Long,
            initiator: Boolean,
            version: Int,
            mine: Long,
            peer: Long,
            shared: ByteArray,
            kemKey: ByteArray,
            kemCipher: ByteArray
        ): TsubasaSession {
            val effMine = mine or TsubasaCrypto.CAP_PQ
            val effPeer = peer or TsubasaCrypto.CAP_PQ
            val s = TsubasaSession(
                psk = psk,
                dh = dh,
                ephC = ephC,
                ephS = ephS,
                id = sid,
                isInitiator = initiator,
                version = version,
                caps = effMine and effPeer,
                peerCaps = effPeer
            )
            val transcript = TsubasaCrypto.concat(
                TsubasaCrypto.HYBRID_LABEL.toByteArray(Charsets.UTF_8),
                TsubasaCrypto.concat(kemKey, kemCipher)
            )
            s.upgrade(shared, transcript)
            s.dropInitialKeys()
            return s
        }
    }

    val isUpgraded: Boolean get() = lock.withLock { upgraded }

    val shortHeaders: Boolean get() = (caps and TsubasaCrypto.CAP_312) == TsubasaCrypto.CAP_312
    val headerSize: Int get() = if (shortHeaders) TsubasaCrypto.SHORT_HEADER else TsubasaCrypto.HEADER_SIZE
    val overhead: Int get() = headerSize + TsubasaCrypto.TAG_SIZE

    fun hasCapability(cap: Long): Boolean = (caps and cap) == cap

    fun peerAnnounced(cap: Long): Boolean = (peerCaps and cap) != 0L

    /**
     * Counts the peer's packets admitted across all paths and both key phases,
     * and how many numbers the peer had used up to the highest admitted packet on each.
     */
    fun arrived(): Pair<Long, Long> = lock.withLock {
        var got = 0L
        var of = 0L
        for (ph in 0 until 2) {
            for (w in windows[ph]) {
                if (w != null && w.isInit) {
                    got += w.got
                    of += (w.lastCounter + 1L)
                }
            }
        }
        got to of
    }

    /**
     * Upgrades the session to phase-1 post-quantum keys derived from the chain key and `shared`,
     * bound to `SHA-256(transcript)`. Succeeds at most once; throws [TsubasaCryptoException.NoUpgrade] otherwise.
     */
    fun upgrade(shared: ByteArray, transcript: ByteArray) {
        lock.withLock {
            val ch = chain ?: throw TsubasaCryptoException.NoUpgrade()
            val prk2 = TsubasaCrypto.hkdfExtractSHA256(shared, ch)
            val h = MessageDigest.getInstance("SHA-256").digest(transcript)
            val k = deriveDirectionalKeys(prk2, "pq v1|".toByteArray(Charsets.UTF_8) + h, isInitiator)
            prk2.fill(0)
            ch.fill(0)
            phase[1] = k
            upgraded = true
            chain = null
        }
    }

    internal fun dropInitialKeys() {
        lock.withLock {
            phase[0] = null
        }
    }

    fun seal(path: Int = 0, plaintext: ByteArray): ByteArray = sealInternal(path, initial = false, plaintext).first

    fun sealWithCounter(path: Int = 0, plaintext: ByteArray): Pair<ByteArray, Long> =
        sealInternal(path, initial = false, plaintext)

    /** Seals under phase-0 (handshake) keys on path 0, even after upgrade (for two-step KEM exchange). */
    fun sealInitial(plaintext: ByteArray): ByteArray = sealInternal(path = 0, initial = true, plaintext).first

    private fun sealInternal(path: Int, initial: Boolean, plaintext: ByteArray): Pair<ByteArray, Long> {
        require(path in 0 until TsubasaCrypto.MAX_PATHS) { "crypto: path out of range" }
        val ph: Int
        val k: PhaseKeys
        val num: Long
        lock.withLock {
            ph = if (upgraded && !initial) 1 else 0
            k = phase[ph] ?: throw IllegalStateException("crypto: the session has no keys of that phase")
            num = sendNum[ph][path]
            sendNum[ph][path] = num + 1L
        }
        require(num <= TsubasaCrypto.NUMBER_MASK) { "crypto: packet numbers exhausted" }
        val ctr = (if (ph == 1) TsubasaCrypto.PHASE_BIT else 0L) or
            (path.toLong() shl TsubasaCrypto.PATH_SHIFT) or num

        val hdrLen = headerSize
        val header = ByteArray(hdrLen)
        header[0] = (id ushr 24).toByte()
        header[1] = (id ushr 16).toByte()
        header[2] = (id ushr 8).toByte()
        header[3] = id.toByte()
        if (shortHeaders) {
            header[4] = (ctr ushr TsubasaCrypto.PATH_SHIFT).toByte()
            header[5] = (ctr ushr 16).toByte()
            header[6] = (ctr ushr 8).toByte()
            header[7] = ctr.toByte()
        } else {
            for (i in 0 until 8) {
                header[4 + i] = (ctr ushr ((7 - i) * 8)).toByte()
            }
        }

        val nonce = ByteArray(12)
        for (i in 0 until 8) {
            nonce[4 + i] = (ctr ushr ((7 - i) * 8)).toByte()
        }

        val cipher = TsubasaCrypto.gcmCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, k.sendKey, GCMParameterSpec(128, nonce))
        cipher.updateAAD(header)
        val ctAndTag = cipher.doFinal(plaintext)

        val out = ByteArray(hdrLen + ctAndTag.size)
        System.arraycopy(header, 0, out, 0, hdrLen)
        System.arraycopy(ctAndTag, 0, out, hdrLen, ctAndTag.size)
        return out to ctr
    }

    data class OpenedPacket(val plaintext: ByteArray, val header: TsubasaPacketHeader, val ctr: Long)

    fun openPacket(wire: ByteArray, offset: Int = 0, length: Int = wire.size - offset): OpenedPacket {
        val hdrLen = headerSize
        if (length < hdrLen + TsubasaCrypto.TAG_SIZE) {
            throw TsubasaCryptoException.ShortPacket()
        }
        val pktID = ((wire[offset].toLong() and 0xFFL) shl 24) or
            ((wire[offset + 1].toLong() and 0xFFL) shl 16) or
            ((wire[offset + 2].toLong() and 0xFFL) shl 8) or
            (wire[offset + 3].toLong() and 0xFFL)
        if (pktID != id) {
            throw TsubasaCryptoException.WrongSession()
        }
        val ctr: Long
        val pk: TsubasaPacketHeader
        val ph: Int
        val k: PhaseKeys?
        if (shortHeaders) {
            val top = wire[offset + 4].toInt() and 0xFF
            ph = (top ushr 7) and 1
            val path = top and 0x7F
            if (path >= TsubasaCrypto.MAX_PATHS) throw TsubasaCryptoException.AuthFailed()
            val low24 = ((wire[offset + 5].toLong() and 0xFFL) shl 16) or
                ((wire[offset + 6].toLong() and 0xFFL) shl 8) or
                (wire[offset + 7].toLong() and 0xFFL)
            val pair = lock.withLock {
                val w = windows[ph][path]
                val next = if (w != null && w.isInit) w.lastCounter + 1L else 0L
                phase[ph] to next
            }
            k = pair.first
            val num = TsubasaCrypto.nearest(pair.second, low24)
            ctr = (if (ph == 1) TsubasaCrypto.PHASE_BIT else 0L) or
                (path.toLong() shl TsubasaCrypto.PATH_SHIFT) or num
            pk = TsubasaPacketHeader(path = path, upgraded = ph == 1, number = num)
        } else {
            var fullCtr = 0L
            for (i in 0 until 8) {
                fullCtr = (fullCtr shl 8) or (wire[offset + 4 + i].toLong() and 0xFFL)
            }
            ctr = fullCtr
            pk = TsubasaPacketHeader.parse(ctr)
            ph = if (pk.upgraded) 1 else 0
            k = lock.withLock { phase[ph] }
        }
        if (k == null || pk.path >= TsubasaCrypto.MAX_PATHS) {
            throw TsubasaCryptoException.AuthFailed()
        }

        val nonce = ByteArray(12)
        for (i in 0 until 8) {
            nonce[4 + i] = (ctr ushr ((7 - i) * 8)).toByte()
        }

        val pt = try {
            val cipher = TsubasaCrypto.gcmCipherTL.get()
            cipher.init(Cipher.DECRYPT_MODE, k.recvKey, GCMParameterSpec(128, nonce))
            cipher.updateAAD(wire, offset, hdrLen)
            cipher.doFinal(wire, offset + hdrLen, length - hdrLen)
        } catch (_: AEADBadTagException) {
            throw TsubasaCryptoException.AuthFailed()
        } catch (_: Exception) {
            throw TsubasaCryptoException.AuthFailed()
        }

        val verdict = lock.withLock {
            val w = windows[ph][pk.path] ?: ReplayWindow().also { windows[ph][pk.path] = it }
            w.admit(pk.number)
        }
        return when (verdict) {
            ReplayWindow.Verdict.ACCEPTED -> OpenedPacket(pt, pk, ctr)
            ReplayWindow.Verdict.DUPLICATE -> throw TsubasaCryptoException.ReplayDuplicate()
            ReplayWindow.Verdict.TOO_OLD -> throw TsubasaCryptoException.ReplayTooOld()
        }
    }
}

/** 1-RTT X25519 + PSK Handshake Initiator (Client). */
class TsubasaInitiator(
    private val psk: ByteArray,
    private val caps: Long = TsubasaCrypto.CAPABILITIES,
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

        val bind = TsubasaCrypto.concat(pubKey, ephS)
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

/** 1-RTT Hybrid (X25519 + ML-KEM-768 + PSK) Initiator matching Go `crypto.HybridInitiator`. */
class HybridInitiator(
    private val psk: ByteArray,
    private val caps: Long = TsubasaCrypto.CAPABILITIES,
    private val minVer: Byte = TsubasaCrypto.MIN_PROTOCOL_VERSION,
    private val maxVer: Byte = TsubasaCrypto.PROTOCOL_VERSION,
    private val pathJoin: PathJoin? = null
) {
    private val privKey: ByteArray
    val pubKey: ByteArray
    private val dk: MLKEM768.DecapsulationKey
    val ekBytes: ByteArray
    var gone: Boolean = false
        private set

    init {
        if (psk.size != TsubasaCrypto.PSK_SIZE) {
            throw TsubasaCryptoException.InvalidPSKLength()
        }
        privKey = X25519.generatePrivateKey()
        pubKey = X25519.publicFromPrivate(privKey)
        dk = MLKEM768.generateKey()
        ekBytes = dk.encapsulationKey().bytes()
    }

    fun init(sealedLen: Int, nowUnix: Long = System.currentTimeMillis() / 1000L): HybridInit {
        if (sealedLen < TsubasaCrypto.HYBRID_INIT_MIN) {
            throw TsubasaCryptoException.MalformedHandshake()
        }
        val key = TsubasaCrypto.hybridInitKey(psk, pubKey)
        val nonce = TsubasaCrypto.randomBytes(TsubasaCrypto.NONCE_SIZE)
        val pt = ByteArray(sealedLen - TsubasaCrypto.TAG_SIZE)
        for (i in 0 until 8) {
            pt[i] = (nowUnix ushr ((7 - i) * 8)).toByte()
        }
        TsubasaCrypto.putFields(pt, 8, byteArrayOf(minVer, maxVer), caps)
        if (pathJoin != null) {
            val at = 8 + 4 + 10 // 22
            if (pt.size < at + 8) throw TsubasaCryptoException.MalformedHandshake()
            pt[at] = TsubasaCrypto.FIELD_PATH
            pt[at + 1] = if (pathJoin.back) 6 else 5
            pt[at + 2] = (pathJoin.sid ushr 24).toByte()
            pt[at + 3] = (pathJoin.sid ushr 16).toByte()
            pt[at + 4] = (pathJoin.sid ushr 8).toByte()
            pt[at + 5] = pathJoin.sid.toByte()
            pt[at + 6] = (pathJoin.path and 0xFF).toByte()
            if (pathJoin.back) {
                pt[at + 7] = 1
            }
        }
        val aad = TsubasaCrypto.concat(pubKey, ekBytes)
        val cipher = TsubasaCrypto.gcmCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val sealed = cipher.doFinal(pt)
        return HybridInit(
            x25519 = pubKey.copyOf(),
            kemKey = ekBytes.copyOf(),
            nonce = nonce,
            sealed = sealed
        )
    }

    fun finish(reply: HybridReply, nowUnix: Long = System.currentTimeMillis() / 1000L): TsubasaSession {
        if (reply.x25519.size != TsubasaCrypto.PUB_SIZE ||
            reply.kemCipher.size != TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE ||
            reply.nonce.size != TsubasaCrypto.NONCE_SIZE ||
            reply.sealed.size < TsubasaCrypto.HYBRID_REPLY_MIN
        ) {
            throw TsubasaCryptoException.ShortPacket()
        }
        val key = TsubasaCrypto.hybridReplyKey(psk, pubKey, reply.x25519)
        val aad = TsubasaCrypto.concat(reply.x25519, reply.kemCipher)
        val pt = try {
            val cipher = TsubasaCrypto.gcmCipherTL.get()
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, reply.nonce))
            cipher.updateAAD(aad)
            cipher.doFinal(reply.sealed)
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
        gone = parsed.here == 0
        val dh = X25519.sharedSecret(privKey, reply.x25519)
        val shared = try {
            dk.decapsulate(reply.kemCipher)
        } catch (_: Exception) {
            throw TsubasaCryptoException.AuthFailed()
        }
        return try {
            TsubasaSession.hybridSession(
                psk = psk,
                dh = dh,
                ephC = pubKey,
                ephS = reply.x25519,
                sid = sid,
                initiator = true,
                version = negotiated,
                mine = caps,
                peer = parsed.caps,
                shared = shared,
                kemKey = ekBytes,
                kemCipher = reply.kemCipher
            )
        } finally {
            dh.fill(0)
            shared.fill(0)
        }
    }

    fun destroy() {
        privKey.fill(0)
        dk.destroy()
    }
}

/** 1-RTT X25519 + PSK (+ Hybrid ML-KEM-768) Handshake Responder (Server / Test Peer). */
class TsubasaResponder(
    private val psk: ByteArray,
    private val caps: Long = TsubasaCrypto.CAPABILITIES,
    private val minVer: Int = TsubasaCrypto.MIN_PROTOCOL_VERSION.toInt() and 0xFF,
    private val maxVer: Int = TsubasaCrypto.PROTOCOL_VERSION.toInt() and 0xFF,
    var hereCheck: ((Long) -> Boolean)? = null
) {
    private val lock = ReentrantLock()
    private val seen = HashMap<String, Long>()

    init {
        if (psk.size != TsubasaCrypto.PSK_SIZE) {
            throw TsubasaCryptoException.InvalidPSKLength()
        }
    }

    data class AcceptResult(val response: ByteArray, val session: TsubasaSession)
    data class AcceptHybridResult(val reply: HybridReply, val session: TsubasaSession, val pathJoin: PathJoin?)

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

        val parsed = vetInit(ephC, pt, nowUnix)
        val peerMin = parsed.versions[0].toInt() and 0xFF
        val peerMax = parsed.versions[1].toInt() and 0xFF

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

    fun acceptHybrid(
        init: HybridInit,
        replyLen: Int,
        nowUnix: Long = System.currentTimeMillis() / 1000L
    ): AcceptHybridResult {
        if (init.x25519.size != TsubasaCrypto.PUB_SIZE ||
            init.kemKey.size != TsubasaCrypto.HYBRID_KEM_KEY_SIZE ||
            init.nonce.size != TsubasaCrypto.NONCE_SIZE ||
            init.sealed.size < TsubasaCrypto.HYBRID_INIT_MIN
        ) {
            throw TsubasaCryptoException.ShortPacket()
        }
        if (replyLen < TsubasaCrypto.HYBRID_REPLY_MIN) {
            throw TsubasaCryptoException.MalformedHandshake()
        }
        val key = TsubasaCrypto.hybridInitKey(psk, init.x25519)
        val aad = TsubasaCrypto.concat(init.x25519, init.kemKey)
        val pt = try {
            val cipher = TsubasaCrypto.gcmCipherTL.get()
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, init.nonce))
            cipher.updateAAD(aad)
            cipher.doFinal(init.sealed)
        } catch (_: Exception) {
            throw TsubasaCryptoException.AuthFailed()
        }

        val parsed = vetInit(init.x25519, pt, nowUnix)
        val peerMin = parsed.versions[0].toInt() and 0xFF
        val peerMax = parsed.versions[1].toInt() and 0xFF
        val version = minOf(peerMax, maxVer)
        if (version < peerMin || version < minVer) {
            val noneEph = TsubasaCrypto.randomBytes(TsubasaCrypto.PUB_SIZE)
            val noneCT = TsubasaCrypto.randomBytes(TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE)
            val refusal = buildHybridReply(
                init.x25519, noneEph, noneCT, nowUnix, 0L,
                byteArrayOf(minVer.toByte(), maxVer.toByte()), replyLen
            )
            throw TsubasaCryptoException.UnsupportedVersion(
                peerMin = peerMin,
                peerMax = peerMax,
                localMin = minVer,
                localMax = maxVer,
                hybridRefusal = refusal
            )
        }

        val ek = try {
            MLKEM768.EncapsulationKey.parse(init.kemKey)
        } catch (_: Exception) {
            throw TsubasaCryptoException.MalformedHandshake()
        }
        val privS = X25519.generatePrivateKey()
        val ephS = X25519.publicFromPrivate(privS)
        val dh = X25519.sharedSecret(privS, init.x25519)
        val (shared, ct) = ek.encapsulate()
        val sid = TsubasaCrypto.randSessionID()
        val sess = TsubasaSession.hybridSession(
            psk = psk,
            dh = dh,
            ephC = init.x25519,
            ephS = ephS,
            sid = sid,
            initiator = false,
            version = version,
            mine = caps,
            peer = parsed.caps,
            shared = shared,
            kemKey = init.kemKey,
            kemCipher = ct
        )
        dh.fill(0)
        shared.fill(0)
        val hereVal: Int? = parsed.pathJoin?.let { pj ->
            if (pj.back && hereCheck != null) {
                if (hereCheck!!.invoke(pj.sid)) 1 else 0
            } else null
        }
        val reply = buildHybridReply(init.x25519, ephS, ct, nowUnix, sid, byteArrayOf(version.toByte()), replyLen, hereVal)
        return AcceptHybridResult(reply, sess, parsed.pathJoin)
    }

    private fun vetInit(ephC: ByteArray, pt: ByteArray, nowUnix: Long): TsubasaCrypto.ParsedFields {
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
        return parsed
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

        val bind = TsubasaCrypto.concat(ephC, ephS)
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

    private fun buildHybridReply(
        ephC: ByteArray,
        ephS: ByteArray,
        ct: ByteArray,
        nowUnix: Long,
        sid: Long,
        versions: ByteArray,
        replyLen: Int,
        hereVal: Int? = null
    ): HybridReply {
        val nonce = TsubasaCrypto.randomBytes(TsubasaCrypto.NONCE_SIZE)
        val pt = ByteArray(replyLen - TsubasaCrypto.TAG_SIZE)
        for (i in 0 until 8) {
            pt[i] = (nowUnix ushr ((7 - i) * 8)).toByte()
        }
        pt[8] = (sid ushr 24).toByte()
        pt[9] = (sid ushr 16).toByte()
        pt[10] = (sid ushr 8).toByte()
        pt[11] = sid.toByte()
        TsubasaCrypto.putFields(pt, 12, versions, caps)
        if (hereVal != null) {
            val at = 12 + 2 + versions.size + 2 + 8
            if (at + 3 <= pt.size) {
                pt[at] = TsubasaCrypto.FIELD_HERE
                pt[at + 1] = 1
                pt[at + 2] = hereVal.toByte()
            }
        }

        val key = TsubasaCrypto.hybridReplyKey(psk, ephC, ephS)
        val aad = TsubasaCrypto.concat(ephS, ct)
        val cipher = TsubasaCrypto.gcmCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val sealed = cipher.doFinal(pt)
        return HybridReply(ephS, ct, nonce, sealed)
    }
}

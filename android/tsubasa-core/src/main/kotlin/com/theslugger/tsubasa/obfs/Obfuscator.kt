// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.obfs

import com.theslugger.tsubasa.mimic.WireShaper
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class ObfsMode(val wireName: String) {
    QUIC("quic"),
    DTLS("dtls"),
    TLS("tls"),
    PLAIN("none");

    companion object {
        fun fromWireName(raw: String): ObfsMode = when (raw.trim().lowercase()) {
            "quic" -> QUIC
            "dtls" -> DTLS
            "tls" -> TLS
            "none", "plain", "" -> PLAIN
            else -> QUIC
        }
    }
}

/**
 * Outer datagram obfuscation matching `tsubasa/internal/obfs` and Swift `Obfuscator` bit-for-bit.
 * Layout (constant 17-byte overhead): `[prefix: 5][nonce: 12][body XOR AES-256-CTR(key, nonce || 0x00000000)]`.
 */
class Obfuscator(psk: ByteArray, initialMode: ObfsMode = ObfsMode.QUIC) : WireShaper {
    companion object {
        const val PREFIX_LEN = 5
        const val NONCE_LEN = 12
        const val OVERHEAD = PREFIX_LEN + NONCE_LEN // 17

        private val rng = SecureRandom()
        private val ctrCipherTL = ThreadLocal.withInitial { Cipher.getInstance("AES/CTR/NoPadding") }
    }

    override val overhead: Int get() = OVERHEAD

    private val keySpec: SecretKeySpec
    private val cidMask = ByteArray(4)
    private val modeRef = AtomicReference(initialMode)

    init {
        val sha = MessageDigest.getInstance("SHA-256")
        sha.update("tsubasa-obfs-v1\u0000".toByteArray(Charsets.UTF_8))
        sha.update(psk)
        keySpec = SecretKeySpec(sha.digest(), "AES")

        sha.reset()
        sha.update("tsubasa-cid-v1\u0000".toByteArray(Charsets.UTF_8))
        sha.update(psk)
        val cidHash = sha.digest()
        System.arraycopy(cidHash, 0, cidMask, 0, 4)
    }

    var mode: ObfsMode
        get() = modeRef.get()
        set(value) = modeRef.set(value)

    /** Returns an [ObfuscatorShort] sharing this obfuscator's key & mode for `Cap312` short-header packets. */
    fun short(): ObfuscatorShort = ObfuscatorShort(this)

    /** Masks the first 8 bytes (`ShortHeader`) using `AES-256(key, sealed[0..12] || 0x00000000)`. */
    internal fun maskShortHeader(pkt: ByteArray, offset: Int): ByteArray {
        val iv = ByteArray(16)
        System.arraycopy(pkt, offset + ObfuscatorShort.HEAD_LEN, iv, 0, NONCE_LEN)
        val cipher = ctrCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, IvParameterSpec(iv))
        val out = ByteArray(ObfuscatorShort.HEAD_LEN)
        cipher.doFinal(pkt, offset, ObfuscatorShort.HEAD_LEN, out, 0)
        return out
    }

    override fun wrap(pkt: ByteArray): ByteArray {
        val cur = modeRef.get()
        val out = ByteArray(OVERHEAD + pkt.size)
        val nonce = ByteArray(NONCE_LEN)

        when (cur) {
            ObfsMode.TLS -> {
                val rlen = NONCE_LEN + pkt.size
                out[0] = 0x17
                out[1] = 0x03
                out[2] = 0x03
                out[3] = (rlen ushr 8).toByte()
                out[4] = rlen.toByte()
                rng.nextBytes(nonce)
                System.arraycopy(nonce, 0, out, PREFIX_LEN, NONCE_LEN)
            }
            ObfsMode.QUIC -> {
                val head = ByteArray(OVERHEAD)
                rng.nextBytes(head)
                head[0] = (0x40 or (head[0].toInt() and 0x3F)).toByte()
                if (pkt.size >= 4 && ((pkt[0].toInt() or pkt[1].toInt() or pkt[2].toInt() or pkt[3].toInt()) != 0)) {
                    head[1] = (pkt[0].toInt() xor cidMask[0].toInt()).toByte()
                    head[2] = (pkt[1].toInt() xor cidMask[1].toInt()).toByte()
                    head[3] = (pkt[2].toInt() xor cidMask[2].toInt()).toByte()
                    head[4] = (pkt[3].toInt() xor cidMask[3].toInt()).toByte()
                }
                System.arraycopy(head, 0, out, 0, OVERHEAD)
                System.arraycopy(head, PREFIX_LEN, nonce, 0, NONCE_LEN)
            }
            ObfsMode.DTLS -> {
                out[0] = 0x17
                out[1] = 0xFE.toByte()
                out[2] = 0xFD.toByte()
                out[3] = 0x00
                out[4] = 0x01
                rng.nextBytes(nonce)
                System.arraycopy(nonce, 0, out, PREFIX_LEN, NONCE_LEN)
            }
            ObfsMode.PLAIN -> {
                val head = ByteArray(OVERHEAD)
                rng.nextBytes(head)
                System.arraycopy(head, 0, out, 0, OVERHEAD)
                System.arraycopy(head, PREFIX_LEN, nonce, 0, NONCE_LEN)
            }
        }

        if (pkt.isNotEmpty()) {
            aesCtrXor(nonce, pkt, 0, pkt.size, out, OVERHEAD)
        }
        return out
    }

    /** Mode-agnostic unwrap: strips 5-byte prefix and 12-byte nonce and XORs body. */
    override fun unwrap(pkt: ByteArray, offset: Int, length: Int): ByteArray? {
        if (length < OVERHEAD) return null
        val bodyLen = length - OVERHEAD
        val out = ByteArray(bodyLen)
        if (bodyLen == 0) return out
        val nonce = ByteArray(NONCE_LEN)
        System.arraycopy(pkt, offset + PREFIX_LEN, nonce, 0, NONCE_LEN)
        aesCtrXor(nonce, pkt, offset + OVERHEAD, bodyLen, out, 0)
        return out
    }

    private fun aesCtrXor(
        nonce12: ByteArray,
        src: ByteArray,
        srcOff: Int,
        len: Int,
        dst: ByteArray,
        dstOff: Int
    ) {
        val iv = ByteArray(16)
        System.arraycopy(nonce12, 0, iv, 0, NONCE_LEN)
        val cipher = ctrCipherTL.get()
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, IvParameterSpec(iv))
        cipher.doFinal(src, srcOff, len, dst, dstOff)
    }
}

/**
 * Zero-overhead (plain) / 5-byte (TLS) header-only obfuscator for `Cap312` 8-byte short-header
 * packets, matching `third_party/tsubasa/internal/obfs/short.go` bit-for-bit.
 *
 * **Interop Note**: `behind()` ONLY strips TLS ApplicationData (`0x17 0x03 0x03 len16`) prefixes,
 * NOT legacy `obfs=quic` or `obfs=dtls` prefixes! Callers MUST withhold `Cap312` when legacy
 * `obfs=quic`/`dtls` is active so the server falls back to 17-byte [Obfuscator].
 */
class ObfuscatorShort internal constructor(private val base: Obfuscator) : WireShaper {
    companion object {
        const val HEAD_LEN = 8
        const val LEAST_SHORT = HEAD_LEN + 16 // 24
    }

    override val overhead: Int
        get() = if (base.mode == ObfsMode.TLS) Obfuscator.PREFIX_LEN else 0

    override fun wrap(pkt: ByteArray): ByteArray {
        require(pkt.size >= LEAST_SHORT) { "obfs: short packet shorter than header and tag" }
        val maskedHead = base.maskShortHeader(pkt, 0)
        val tls = base.mode == ObfsMode.TLS
        val extra = if (tls) Obfuscator.PREFIX_LEN else 0
        val out = ByteArray(extra + pkt.size)
        if (tls) {
            out[0] = 0x17
            out[1] = 0x03
            out[2] = 0x03
            out[3] = (pkt.size ushr 8).toByte()
            out[4] = pkt.size.toByte()
        }
        System.arraycopy(maskedHead, 0, out, extra, HEAD_LEN)
        System.arraycopy(pkt, HEAD_LEN, out, extra + HEAD_LEN, pkt.size - HEAD_LEN)
        return out
    }

    override fun unwrap(pkt: ByteArray, offset: Int, length: Int): ByteArray? {
        var off = offset
        var len = length
        if (len > Obfuscator.PREFIX_LEN &&
            pkt[off] == 0x17.toByte() &&
            pkt[off + 1] == 0x03.toByte() &&
            pkt[off + 2] == 0x03.toByte()
        ) {
            val rlen = ((pkt[off + 3].toInt() and 0xFF) shl 8) or (pkt[off + 4].toInt() and 0xFF)
            if (rlen == len - Obfuscator.PREFIX_LEN) {
                off += Obfuscator.PREFIX_LEN
                len -= Obfuscator.PREFIX_LEN
            }
        }
        if (len < LEAST_SHORT) return null
        val unmaskedHead = base.maskShortHeader(pkt, off)
        val out = ByteArray(len)
        System.arraycopy(unmaskedHead, 0, out, 0, HEAD_LEN)
        System.arraycopy(pkt, off + HEAD_LEN, out, HEAD_LEN, len - HEAD_LEN)
        return out
    }

    fun peekSID(pkt: ByteArray, offset: Int = 0, length: Int = pkt.size - offset): Long? {
        var off = offset
        var len = length
        if (len > Obfuscator.PREFIX_LEN &&
            pkt[off] == 0x17.toByte() &&
            pkt[off + 1] == 0x03.toByte() &&
            pkt[off + 2] == 0x03.toByte()
        ) {
            val rlen = ((pkt[off + 3].toInt() and 0xFF) shl 8) or (pkt[off + 4].toInt() and 0xFF)
            if (rlen == len - Obfuscator.PREFIX_LEN) {
                off += Obfuscator.PREFIX_LEN
                len -= Obfuscator.PREFIX_LEN
            }
        }
        if (len < LEAST_SHORT) return null
        val head = base.maskShortHeader(pkt, off)
        return ((head[0].toLong() and 0xFFL) shl 24) or
            ((head[1].toLong() and 0xFFL) shl 16) or
            ((head[2].toLong() and 0xFFL) shl 8) or
            (head[3].toLong() and 0xFFL)
    }
}

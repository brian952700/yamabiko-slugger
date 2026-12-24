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

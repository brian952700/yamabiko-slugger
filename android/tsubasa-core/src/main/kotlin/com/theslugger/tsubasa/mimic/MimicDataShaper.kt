// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mimic

import com.theslugger.tsubasa.crypto.MLKEM768
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Asymmetric QUIC short-header data shaper matching `third_party/tsubasa/internal/mimic/shortheader.go`:
 * - Client -> Server (`overhead = 9` B): `[0x40 | rand6][ConnID(8B)][(sid||ctr) XOR mask(12B)][sealed]`
 * - Server -> Client (`overhead = 1` B): `[0x40 | rand6][(sid||ctr) XOR mask(12B)][sealed]`
 *
 * Uses per-instance `ThreadLocal<Cipher>` (`AES/ECB/NoPadding`) for zero-allocation, thread-safe masking.
 */
class MimicDataShaper(
    psk: ByteArray,
    private val client: Boolean = true
) : WireShaper {
    companion object {
        const val DATA_OVERHEAD_CLIENT = 9 // 1 + 8
        const val DATA_OVERHEAD_SERVER = 1
        const val CONN_ID_LEN = 8
        const val SHORT_HDR_INNER = 12 // sid(4) + counter(8)
        const val SHORT_SAMPLE = 16    // first 16 bytes of AEAD ciphertext+tag

        private val rng = SecureRandom()

        fun connID(psk: ByteArray, sid: Long, path: Int): ByteArray {
            val shaper = MimicDataShaper(psk, client = false)
            val hdr = byteArrayOf(
                (sid ushr 24).toByte(),
                (sid ushr 16).toByte(),
                (sid ushr 8).toByte(),
                sid.toByte(),
                (path and 0x7F).toByte()
            )
            return shaper.computeConnID(hdr, 0)
        }
    }

    private val hpKeySpec: SecretKeySpec
    private val cidKeySpec: SecretKeySpec

    private val hpCipherTL: ThreadLocal<Cipher>
    private val cidCipherTL: ThreadLocal<Cipher>

    init {
        val hpKey = TsubasaCrypto.hkdfExpandSHA256(psk, "tsubasa quic data hp v1".toByteArray(Charsets.UTF_8), 16)
        val cidKey = TsubasaCrypto.hkdfExpandSHA256(psk, "tsubasa quic data cid v1".toByteArray(Charsets.UTF_8), 16)
        hpKeySpec = SecretKeySpec(hpKey, "AES")
        cidKeySpec = SecretKeySpec(cidKey, "AES")
        hpCipherTL = ThreadLocal.withInitial {
            Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, hpKeySpec) }
        }
        cidCipherTL = ThreadLocal.withInitial {
            Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, cidKeySpec) }
        }
    }

    override val overhead: Int
        get() = if (client) DATA_OVERHEAD_CLIENT else DATA_OVERHEAD_SERVER

    private fun headerAt(): Int = if (client) 1 else 1 + CONN_ID_LEN

    internal fun computeConnID(hdr: ByteArray, offset: Int): ByteArray {
        val block = ByteArray(16)
        block[0] = hdr[offset]
        block[1] = hdr[offset + 1]
        block[2] = hdr[offset + 2]
        block[3] = hdr[offset + 3]
        // Mask off key-phase bit (bit 7 of byte 4 = bit 63 of counter)
        block[4] = (hdr[offset + 4].toInt() and 0x7F).toByte()
        val enc = ByteArray(16)
        cidCipherTL.get().doFinal(block, 0, 16, enc, 0)
        return enc.copyOf(CONN_ID_LEN)
    }

    private fun computeMask(sample: ByteArray, offset: Int): ByteArray {
        val out = ByteArray(16)
        hpCipherTL.get().doFinal(sample, offset, SHORT_SAMPLE, out, 0)
        return out
    }

    override fun wrap(pkt: ByteArray): ByteArray {
        require(pkt.size >= SHORT_HDR_INNER + SHORT_SAMPLE) {
            "mimic: data packet shorter than header and tag"
        }
        val extra = overhead
        val out = ByteArray(extra + pkt.size)
        val fb = ByteArray(1)
        rng.nextBytes(fb)
        out[0] = (0x40 or (fb[0].toInt() and 0x3F)).toByte()
        if (client) {
            val id = computeConnID(pkt, 0)
            System.arraycopy(id, 0, out, 1, CONN_ID_LEN)
        }
        System.arraycopy(pkt, 0, out, extra, pkt.size)
        val mask = computeMask(out, extra + SHORT_HDR_INNER)
        for (i in 0 until SHORT_HDR_INNER) {
            out[extra + i] = ((out[extra + i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        return out
    }

    override fun unwrap(pkt: ByteArray, offset: Int, length: Int): ByteArray? {
        val at = headerAt()
        if (length < at + SHORT_HDR_INNER + SHORT_SAMPLE) return null
        if ((pkt[offset].toInt() and 0xC0) != 0x40) return null
        val outLen = length - at
        val out = ByteArray(outLen)
        System.arraycopy(pkt, offset + at, out, 0, outLen)
        val mask = computeMask(out, SHORT_HDR_INNER)
        for (i in 0 until SHORT_HDR_INNER) {
            out[i] = ((out[i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        if (!client) {
            val expectedID = computeConnID(out, 0)
            val wireID = pkt.copyOfRange(offset + 1, offset + 1 + CONN_ID_LEN)
            if (MLKEM768.ctEquals(expectedID, wireID) != 1) return null
        }
        return out
    }

    fun peekSID(pkt: ByteArray, offset: Int = 0, length: Int = pkt.size - offset): Long? {
        val at = headerAt()
        if (length < at + SHORT_HDR_INNER + SHORT_SAMPLE) return null
        if ((pkt[offset].toInt() and 0xC0) != 0x40) return null
        val mask = computeMask(pkt, offset + at + SHORT_HDR_INNER)
        val hdr = ByteArray(5)
        for (i in 0 until 5) {
            hdr[i] = ((pkt[offset + at + i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        if (!client) {
            val expectedID = computeConnID(hdr, 0)
            val wireID = pkt.copyOfRange(offset + 1, offset + 1 + CONN_ID_LEN)
            if (MLKEM768.ctEquals(expectedID, wireID) != 1) return null
        }
        return ((hdr[0].toLong() and 0xFFL) shl 24) or
            ((hdr[1].toLong() and 0xFFL) shl 16) or
            ((hdr[2].toLong() and 0xFFL) shl 8) or
            (hdr[3].toLong() and 0xFFL)
    }
}

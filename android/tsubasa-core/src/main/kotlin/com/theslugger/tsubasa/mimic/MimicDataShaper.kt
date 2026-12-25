// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mimic

import com.theslugger.tsubasa.crypto.MLKEM768
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Asymmetric QUIC short-header data shaper matching `third_party/tsubasa/internal/mimic/shortheader.go`:
 * - Client -> Server (`overhead = 9` B): `[0x40 | (m[inner] & 0x3f)][ConnID(8B)][hdr XOR mask(inner)][sealed]`
 * - Server -> Client (`overhead = 1` B): `[0x40 | (m[inner] & 0x3f)][hdr XOR mask(inner)][sealed]`
 * - 0-RTT Early Data (`EARLY_OVERHEAD = 8` B over client short-header):
 *   `[0xd0 | (m[inner] & 0x0f)][0x00000001][0x08][dcid(8)][0x00][0x4000 | len16][hdr XOR mask(inner)][sealed]`
 *
 * Supports both 12-byte legacy headers (`inner = 12`) and `Cap312` 8-byte short headers (`short()`, `inner = 8`),
 * as well as `CapBack` per-flow connection IDs (`flow = flowID(psk, x25519)`).
 */
class MimicDataShaper private constructor(
    private val hpKeySpec: SecretKeySpec,
    private val cidKeySpec: SecretKeySpec,
    private val client: Boolean,
    private val inner: Int,
    private val flow: ByteArray?
) : WireShaper {
    companion object {
        const val DATA_OVERHEAD_CLIENT = 9 // 1 + 8
        const val DATA_OVERHEAD_SERVER = 1
        const val CONN_ID_LEN = 8
        const val SHORT_HDR_INNER = 12     // legacy sid(4) + counter(8)
        const val SHORT_SAMPLE = 16        // first 16 bytes of AEAD ciphertext+tag
        const val EARLY_HEADER = 1 + 4 + 1 + CONN_ID_LEN + 1 + 2 // 17
        const val EARLY_OVERHEAD = EARLY_HEADER - DATA_OVERHEAD_CLIENT // 8

        fun flowID(psk: ByteArray, x25519: ByteArray): ByteArray {
            val info = TsubasaCrypto.concat("tsubasa quic flow|".toByteArray(Charsets.UTF_8), x25519)
            return TsubasaCrypto.hkdfExpandSHA256(psk, info, 4)
        }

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

        fun pathConnID(psk: ByteArray, x25519: ByteArray, sid: Long, path: Int): ByteArray {
            val shaper = MimicDataShaper(psk, client = false)
            val hdr = byteArrayOf(
                (sid ushr 24).toByte(),
                (sid ushr 16).toByte(),
                (sid ushr 8).toByte(),
                sid.toByte(),
                (path and 0x7F).toByte()
            )
            return shaper.computeFlowConnID(flowID(psk, x25519), hdr, 0)
        }

        fun isEarly(b: ByteArray, offset: Int = 0, length: Int = b.size - offset): Boolean {
            if (length <= EARLY_HEADER) return false
            if ((b[offset].toInt() and 0xF0) != 0xD0) return false
            if (b[offset + 1] != 0.toByte() || b[offset + 2] != 0.toByte() ||
                b[offset + 3] != 0.toByte() || b[offset + 4] != 1.toByte()
            ) return false
            if ((b[offset + 5].toInt() and 0xFF) != CONN_ID_LEN) return false
            if (b[offset + 6 + CONN_ID_LEN] != 0.toByte()) return false
            val wireLen = ((b[offset + EARLY_HEADER - 2].toInt() and 0xFF) shl 8) or
                (b[offset + EARLY_HEADER - 1].toInt() and 0xFF)
            return wireLen == (0x4000 or (length - EARLY_HEADER))
        }
    }

    constructor(
        psk: ByteArray,
        client: Boolean = true,
        short: Boolean = false,
        flow: ByteArray? = null
    ) : this(
        hpKeySpec = SecretKeySpec(
            TsubasaCrypto.hkdfExpandSHA256(psk, "tsubasa quic data hp v1".toByteArray(Charsets.UTF_8), 16),
            "AES"
        ),
        cidKeySpec = SecretKeySpec(
            TsubasaCrypto.hkdfExpandSHA256(psk, "tsubasa quic data cid v1".toByteArray(Charsets.UTF_8), 16),
            "AES"
        ),
        client = client,
        inner = if (short) TsubasaCrypto.SHORT_HEADER else SHORT_HDR_INNER,
        flow = flow?.copyOf()
    )

    private val hpCipherTL: ThreadLocal<Cipher> = ThreadLocal.withInitial {
        Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, hpKeySpec) }
    }
    private val cidCipherTL: ThreadLocal<Cipher> = ThreadLocal.withInitial {
        Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, cidKeySpec) }
    }

    /** Returns a copy configured for `Cap312` 8-byte short headers (preserving `flow` and `client`). */
    fun short(): MimicDataShaper =
        MimicDataShaper(hpKeySpec, cidKeySpec, client, TsubasaCrypto.SHORT_HEADER, flow?.copyOf())

    /** Returns a copy bound to a per-flow 4-byte ID for `CapBack` returning flows. */
    fun withFlow(flowId: ByteArray): MimicDataShaper =
        MimicDataShaper(hpKeySpec, cidKeySpec, client, inner, flowId.copyOf())

    override val overhead: Int
        get() = if (client) DATA_OVERHEAD_CLIENT else DATA_OVERHEAD_SERVER

    private fun headerAt(b: ByteArray, offset: Int, length: Int): Int {
        var at = 1
        when {
            !client && isEarly(b, offset, length) -> at = EARLY_HEADER
            length <= 0 || (b[offset].toInt() and 0xC0) != 0x40 -> return 0
            !client -> at += CONN_ID_LEN
        }
        return if (length < at + inner + SHORT_SAMPLE) 0 else at
    }

    private fun idBlock(hdr: ByteArray, offset: Int, flowBytes: ByteArray?): ByteArray {
        val block = ByteArray(16)
        block[0] = hdr[offset]
        block[1] = hdr[offset + 1]
        block[2] = hdr[offset + 2]
        block[3] = hdr[offset + 3]
        // Mask off key-phase bit (bit 7 of byte 4 = bit 63 of counter)
        block[4] = (hdr[offset + 4].toInt() and 0x7F).toByte()
        if (flowBytes != null) {
            block[5] = 1
            System.arraycopy(flowBytes, 0, block, 6, minOf(flowBytes.size, 10))
        }
        val enc = ByteArray(16)
        cidCipherTL.get().doFinal(block, 0, 16, enc, 0)
        return enc
    }

    internal fun computeConnID(hdr: ByteArray, offset: Int): ByteArray =
        idBlock(hdr, offset, null).copyOf(CONN_ID_LEN)

    internal fun computeFlowConnID(flowBytes: ByteArray, hdr: ByteArray, offset: Int): ByteArray {
        val enc = idBlock(hdr, offset, flowBytes)
        val id = ByteArray(CONN_ID_LEN)
        val n = minOf(flowBytes.size, CONN_ID_LEN)
        System.arraycopy(flowBytes, 0, id, 0, n)
        System.arraycopy(enc, 0, id, n, CONN_ID_LEN - n)
        return id
    }

    private fun known(wireId: ByteArray, hdr: ByteArray): Boolean {
        val a = computeConnID(hdr, 0)
        val b = computeFlowConnID(wireId.copyOf(4), hdr, 0)
        return (MLKEM768.ctEquals(a, wireId) or MLKEM768.ctEquals(b, wireId)) == 1
    }

    private fun computeMask(sample: ByteArray, offset: Int): ByteArray {
        val out = ByteArray(16)
        hpCipherTL.get().doFinal(sample, offset, SHORT_SAMPLE, out, 0)
        return out
    }

    override fun wrap(pkt: ByteArray): ByteArray {
        require(pkt.size >= inner + SHORT_SAMPLE) {
            "mimic: data packet shorter than header and tag"
        }
        val extra = overhead
        val out = ByteArray(extra + pkt.size)
        if (client) {
            val id = if (flow != null) computeFlowConnID(flow, pkt, 0) else computeConnID(pkt, 0)
            System.arraycopy(id, 0, out, 1, CONN_ID_LEN)
        }
        System.arraycopy(pkt, 0, out, extra, pkt.size)
        val mask = computeMask(out, extra + inner)
        for (i in 0 until inner) {
            out[extra + i] = ((out[extra + i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        out[0] = (0x40 or (mask[inner].toInt() and 0x3F)).toByte()
        return out
    }

    /** Wraps `pkt` as a QUIC v1 0-RTT packet (`0xd0`) going behind a returning ClientHello to `dcid`. */
    fun wrapEarly(dcid: ByteArray, pkt: ByteArray): ByteArray {
        require(dcid.size == CONN_ID_LEN) { "mimic: early DCID must be 8 bytes" }
        require(pkt.size >= inner + SHORT_SAMPLE) { "mimic: early packet shorter than header and tag" }
        val out = ByteArray(EARLY_HEADER + pkt.size)
        out[1] = 0; out[2] = 0; out[3] = 0; out[4] = 1
        out[5] = CONN_ID_LEN.toByte()
        System.arraycopy(dcid, 0, out, 6, CONN_ID_LEN)
        out[6 + CONN_ID_LEN] = 0
        val encLen = 0x4000 or pkt.size
        out[EARLY_HEADER - 2] = (encLen ushr 8).toByte()
        out[EARLY_HEADER - 1] = encLen.toByte()
        System.arraycopy(pkt, 0, out, EARLY_HEADER, pkt.size)
        val mask = computeMask(out, EARLY_HEADER + inner)
        for (i in 0 until inner) {
            out[EARLY_HEADER + i] = ((out[EARLY_HEADER + i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        out[0] = (0xD0 or (mask[inner].toInt() and 0x0F)).toByte()
        return out
    }

    override fun unwrap(pkt: ByteArray, offset: Int, length: Int): ByteArray? {
        val at = headerAt(pkt, offset, length)
        if (at == 0) return null
        val outLen = length - at
        val out = ByteArray(outLen)
        System.arraycopy(pkt, offset + at, out, 0, outLen)
        val mask = computeMask(out, inner)
        for (i in 0 until inner) {
            out[i] = ((out[i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        if (at == DATA_OVERHEAD_CLIENT) {
            val wireID = pkt.copyOfRange(offset + 1, offset + 1 + CONN_ID_LEN)
            if (!known(wireID, out)) return null
        }
        return out
    }

    fun peekSID(pkt: ByteArray, offset: Int = 0, length: Int = pkt.size - offset): Long? {
        val at = headerAt(pkt, offset, length)
        if (at == 0) return null
        val mask = computeMask(pkt, offset + at + inner)
        val hdr = ByteArray(inner)
        for (i in 0 until inner) {
            hdr[i] = ((pkt[offset + at + i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)).toByte()
        }
        if (at == DATA_OVERHEAD_CLIENT) {
            val wireID = pkt.copyOfRange(offset + 1, offset + 1 + CONN_ID_LEN)
            if (!known(wireID, hdr)) return null
        }
        return ((hdr[0].toLong() and 0xFFL) shl 24) or
            ((hdr[1].toLong() and 0xFFL) shl 16) or
            ((hdr[2].toLong() and 0xFFL) shl 8) or
            (hdr[3].toLong() and 0xFFL)
    }
}

/**
 * TLS ApplicationData record shaper (`internal/mimic/tlsseg.go:RecordShaper`) supporting both
 * 12-byte legacy headers and `Cap312` 8-byte short headers (`short()`).
 */
class MimicRecordShaper private constructor(
    private val hpKeySpec: SecretKeySpec,
    private val inner: Int
) : WireShaper {
    companion object {
        const val RECORD_OVERHEAD = 5
        private const val REC_APPLICATION_DATA: Byte = 23
        private const val SHORT_SAMPLE = 16
    }

    constructor(psk: ByteArray, short: Boolean = false) : this(
        hpKeySpec = SecretKeySpec(
            TsubasaCrypto.hkdfExpandSHA256(psk, "tsubasa tls record hp v1".toByteArray(Charsets.UTF_8), 16),
            "AES"
        ),
        inner = if (short) TsubasaCrypto.SHORT_HEADER else MimicDataShaper.SHORT_HDR_INNER
    )

    private val hpCipherTL: ThreadLocal<Cipher> = ThreadLocal.withInitial {
        Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, hpKeySpec) }
    }

    fun short(): MimicRecordShaper = MimicRecordShaper(hpKeySpec, TsubasaCrypto.SHORT_HEADER)

    override val overhead: Int get() = RECORD_OVERHEAD

    private fun mask(sample: ByteArray, offset: Int): ByteArray {
        val m = ByteArray(16)
        hpCipherTL.get().doFinal(sample, offset, SHORT_SAMPLE, m, 0)
        return m
    }

    override fun wrap(pkt: ByteArray): ByteArray {
        require(pkt.size >= inner + SHORT_SAMPLE) { "mimic: record packet shorter than header and tag" }
        val out = ByteArray(RECORD_OVERHEAD + pkt.size)
        out[0] = REC_APPLICATION_DATA
        out[1] = 3
        out[2] = 3
        out[3] = (pkt.size ushr 8).toByte()
        out[4] = pkt.size.toByte()
        System.arraycopy(pkt, 0, out, RECORD_OVERHEAD, pkt.size)
        val m = mask(out, RECORD_OVERHEAD + inner)
        for (i in 0 until inner) {
            out[RECORD_OVERHEAD + i] = ((out[RECORD_OVERHEAD + i].toInt() and 0xFF) xor (m[i].toInt() and 0xFF)).toByte()
        }
        return out
    }

    override fun unwrap(pkt: ByteArray, offset: Int, length: Int): ByteArray? {
        if (length < RECORD_OVERHEAD + inner + SHORT_SAMPLE) return null
        if (pkt[offset] != REC_APPLICATION_DATA || pkt[offset + 1] != 3.toByte()) return null
        val size = ((pkt[offset + 3].toInt() and 0xFF) shl 8) or (pkt[offset + 4].toInt() and 0xFF)
        if (size != length - RECORD_OVERHEAD) return null
        val out = ByteArray(size)
        System.arraycopy(pkt, offset + RECORD_OVERHEAD, out, 0, size)
        val m = mask(out, inner)
        for (i in 0 until inner) {
            out[i] = ((out[i].toInt() and 0xFF) xor (m[i].toInt() and 0xFF)).toByte()
        }
        return out
    }
}

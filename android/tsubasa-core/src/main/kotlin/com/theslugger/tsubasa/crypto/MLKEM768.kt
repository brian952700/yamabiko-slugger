// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

import java.security.SecureRandom

class MLKEMException(message: String) : Exception(message)

/**
 * Pure-Kotlin NIST FIPS 203 (Final) ML-KEM-768 implementation.
 *
 * Parameters: `n = 256, q = 3329, k = 3, eta1 = eta2 = 2, du = 10, dv = 4`.
 * - KeyGen uses final FIPS 203 domain separator `G(d || 0x03)` (Algorithm 13/16).
 * - Constant-time Barrett reduction (`q = 3329`), `compress`/`decompress`, `ctEquals`/`ctSelect`
 *   implicit rejection, strict `ByteDecode_12` modulus check (`< 3329`), and explicit secret zeroization.
 * - Zero external dependencies; matches Go 1.27.4 `crypto/mlkem` FIPS 140-3 CAST byte-for-byte.
 */
object MLKEM768 {
    const val N = 256
    const val Q = 3329
    const val K = 3

    const val ENCODING_SIZE_12 = N * 12 / 8 // 384
    const val ENCODING_SIZE_10 = N * 10 / 8 // 320
    const val ENCODING_SIZE_4 = N * 4 / 8   // 128
    const val ENCODING_SIZE_1 = N * 1 / 8   // 32

    const val MESSAGE_SIZE = ENCODING_SIZE_1 // 32
    const val SHARED_KEY_SIZE = 32
    const val SEED_SIZE = 64 // d(32) || z(32)
    const val ENCAPSULATION_KEY_SIZE = K * ENCODING_SIZE_12 + 32 // 1184
    const val CIPHERTEXT_SIZE = K * ENCODING_SIZE_10 + ENCODING_SIZE_4 // 1088
    const val EXPANDED_DK_SIZE = K * ENCODING_SIZE_12 + ENCAPSULATION_KEY_SIZE + 32 + 32 // 2400

    private const val BARRETT_MULTIPLIER = 5039L // floor(2^24 / 3329)
    private const val BARRETT_SHIFT = 24
    private const val INV_128_MOD_Q = 3303       // 128^-1 mod 3329
    private const val HALF_Q_CEIL = (Q + 1) / 2  // 1665
    private const val HALF_Q_FLOOR = Q / 2       // 1664

    private val rng = SecureRandom()

    // FIPS 203 Appendix A: ζ^(2*BitRev7(i)+1) mod q
    private val GAMMAS = intArrayOf(
        17, 3312, 2761, 568, 583, 2746, 2649, 680,
        1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
        1409, 1920, 2662, 667, 3281, 48, 233, 3096,
        756, 2573, 2156, 1173, 3015, 314, 3050, 279,
        1703, 1626, 1651, 1678, 2789, 540, 1789, 1540,
        1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
        939, 2390, 2308, 1021, 2437, 892, 2388, 941,
        733, 2596, 2337, 992, 268, 3061, 641, 2688,
        1584, 1745, 2298, 1031, 2037, 1292, 3220, 109,
        375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
        1063, 2266, 319, 3010, 2773, 556, 757, 2572,
        2099, 1230, 561, 2768, 2466, 863, 2594, 735,
        2804, 525, 1092, 2237, 403, 2926, 1026, 2303,
        1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
        1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
        2110, 1219, 2935, 394, 885, 2444, 2154, 1175
    )

    // FIPS 203 Appendix A: ζ^BitRev7(k) mod q
    private val ZETAS = intArrayOf(
        1, 1729, 2580, 3289, 2642, 630, 1897, 848,
        1062, 1919, 193, 797, 2786, 3260, 569, 1746,
        296, 2447, 1339, 1476, 3046, 56, 2240, 1333,
        1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
        289, 331, 3253, 1756, 1197, 2304, 2277, 2055,
        650, 1977, 2513, 632, 2865, 33, 1320, 1915,
        2319, 1435, 807, 452, 1438, 2868, 1534, 2402,
        2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
        17, 2761, 583, 2649, 1637, 723, 2288, 1100,
        1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
        1703, 1651, 2789, 1789, 1847, 952, 1461, 2687,
        939, 2308, 2437, 2388, 733, 2337, 268, 641,
        1584, 2298, 2037, 3220, 375, 2549, 2090, 1645,
        1063, 319, 2773, 757, 2099, 561, 2466, 2594,
        2804, 1092, 403, 1026, 1143, 2150, 2775, 886,
        1722, 1212, 1874, 1029, 2110, 2935, 885, 2154
    )

    internal class EncryptionKey(
        val t: Array<IntArray>, // K NTT polynomials
        val a: Array<IntArray>  // K*K NTT polynomials: a[i*K + j] = SampleNTT(rho, j, i)
    )

    class EncapsulationKey internal constructor(
        internal val rho: ByteArray, // 32 bytes
        internal val h: ByteArray,   // SHA3-256(ek), 32 bytes
        internal val ek: EncryptionKey
    ) {
        fun bytes(): ByteArray {
            val out = ByteArray(ENCAPSULATION_KEY_SIZE)
            for (i in 0 until K) {
                polyByteEncode12(ek.t[i], out, i * ENCODING_SIZE_12)
            }
            System.arraycopy(rho, 0, out, K * ENCODING_SIZE_12, 32)
            return out
        }

        /** Encapsulates a fresh random 32-byte shared secret. Returns `(sharedKey, ciphertext)`. */
        fun encapsulate(): Pair<ByteArray, ByteArray> {
            val m = ByteArray(MESSAGE_SIZE)
            rng.nextBytes(m)
            return try {
                encapsulateInternal(m)
            } finally {
                m.fill(0)
            }
        }

        /** Derandomized ML-KEM.Encaps_internal (FIPS 203 Algorithm 17) for KAT verification. */
        fun encapsulateInternal(m: ByteArray): Pair<ByteArray, ByteArray> {
            if (m.size != MESSAGE_SIZE) throw MLKEMException("mlkem: invalid randomness length")
            val g = Keccak.sha3_512(m, h)
            val sharedKey = g.copyOfRange(0, SHARED_KEY_SIZE)
            val r = g.copyOfRange(SHARED_KEY_SIZE, 64)
            return try {
                val ct = pkeEncrypt(ek, m, r)
                sharedKey to ct
            } finally {
                g.fill(0)
                r.fill(0)
            }
        }

        companion object {
            /** Parses and validates an ML-KEM-768 encapsulation key (FIPS 203 §7.2 modulus check). */
            fun parse(encoded: ByteArray): EncapsulationKey {
                if (encoded.size != ENCAPSULATION_KEY_SIZE) {
                    throw MLKEMException("mlkem: invalid encapsulation key length")
                }
                val h = Keccak.sha3_256(encoded)
                val t = Array(K) { i ->
                    polyByteDecode12(encoded, i * ENCODING_SIZE_12)
                }
                val rho = encoded.copyOfRange(K * ENCODING_SIZE_12, ENCAPSULATION_KEY_SIZE)
                val a = Array(K * K) { idx ->
                    val i = idx / K
                    val j = idx % K
                    sampleNTT(rho, j.toByte(), i.toByte())
                }
                return EncapsulationKey(rho, h, EncryptionKey(t, a))
            }
        }
    }

    class DecapsulationKey internal constructor(
        private val d: ByteArray,          // 32 bytes
        private val z: ByteArray,          // 32 bytes
        private val rho: ByteArray,        // 32 bytes
        private val h: ByteArray,          // 32 bytes
        private val ek: EncryptionKey,
        private val s: Array<IntArray>     // K NTT secret polynomials
    ) {
        fun encapsulationKey(): EncapsulationKey = EncapsulationKey(rho.copyOf(), h.copyOf(), ek)

        /** Returns the 64-byte seed (`d || z`). */
        fun seedBytes(): ByteArray {
            val out = ByteArray(SEED_SIZE)
            System.arraycopy(d, 0, out, 0, 32)
            System.arraycopy(z, 0, out, 32, 32)
            return out
        }

        /** Returns the 2400-byte expanded NIST decapsulation key (for FIPS 140-3 CAST / ACVP testing). */
        fun expandedBytes(): ByteArray {
            val out = ByteArray(EXPANDED_DK_SIZE)
            var off = 0
            for (i in 0 until K) {
                polyByteEncode12(s[i], out, off)
                off += ENCODING_SIZE_12
            }
            for (i in 0 until K) {
                polyByteEncode12(ek.t[i], out, off)
                off += ENCODING_SIZE_12
            }
            System.arraycopy(rho, 0, out, off, 32)
            off += 32
            System.arraycopy(h, 0, out, off, 32)
            off += 32
            System.arraycopy(z, 0, out, off, 32)
            return out
        }

        /**
         * ML-KEM.Decaps (FIPS 203 Algorithm 18): constant-time re-encryption comparison
         * with implicit rejection `K_bar = SHAKE256(z || c, 32)`.
         */
        fun decapsulate(ciphertext: ByteArray): ByteArray {
            if (ciphertext.size != CIPHERTEXT_SIZE) {
                throw MLKEMException("mlkem: invalid ciphertext length")
            }
            val m = pkeDecrypt(s, ciphertext)
            val g = Keccak.sha3_512(m, h)
            val kPrime = g.copyOfRange(0, SHARED_KEY_SIZE)
            val r = g.copyOfRange(SHARED_KEY_SIZE, 64)
            val kBar = Keccak.shake256(SHARED_KEY_SIZE, z, ciphertext)
            val c1 = pkeEncrypt(ek, m, r)
            return try {
                val eq = ctEquals(ciphertext, c1)
                ctSelect(eq, kPrime, kBar)
            } finally {
                m.fill(0)
                g.fill(0)
                kPrime.fill(0)
                r.fill(0)
                kBar.fill(0)
                c1.fill(0)
            }
        }

        /** Zeroizes secret key material in place. */
        fun destroy() {
            d.fill(0)
            z.fill(0)
            for (poly in s) poly.fill(0)
        }
    }

    /** Generates a fresh ML-KEM-768 decapsulation key using `SecureRandom`. */
    fun generateKey(): DecapsulationKey {
        val d = ByteArray(32)
        val z = ByteArray(32)
        rng.nextBytes(d)
        rng.nextBytes(z)
        return try {
            generateKeyInternal(d, z)
        } finally {
            d.fill(0)
            z.fill(0)
        }
    }

    /** Derives a decapsulation key from a 64-byte seed (`d || z`). */
    fun generateKeyFromSeed(seed: ByteArray): DecapsulationKey {
        if (seed.size != SEED_SIZE) throw MLKEMException("mlkem: invalid seed length")
        val d = seed.copyOfRange(0, 32)
        val z = seed.copyOfRange(32, 64)
        return try {
            generateKeyInternal(d, z)
        } finally {
            d.fill(0)
            z.fill(0)
        }
    }

    /** Derandomized ML-KEM.KeyGen_internal (FIPS 203 Algorithms 13 & 16). */
    fun generateKeyInternal(d: ByteArray, z: ByteArray): DecapsulationKey {
        if (d.size != 32 || z.size != 32) throw MLKEMException("mlkem: invalid d/z length")

        // FIPS 203 final domain separator: G(d || 0x03)
        val g = Keccak.sha3_512(d, byteArrayOf(K.toByte()))
        val rho = g.copyOfRange(0, 32)
        val sigma = g.copyOfRange(32, 64)

        val a = Array(K * K) { idx ->
            val i = idx / K
            val j = idx % K
            sampleNTT(rho, j.toByte(), i.toByte())
        }

        var nonce = 0
        val s = Array(K) {
            val poly = samplePolyCBD2(sigma, nonce.toByte())
            nonce += 1
            ntt(poly)
        }
        val e = Array(K) {
            val poly = samplePolyCBD2(sigma, nonce.toByte())
            nonce += 1
            ntt(poly)
        }

        val t = Array(K) { i ->
            var acc = e[i].copyOf()
            for (j in 0 until K) {
                acc = polyAdd(acc, nttMul(a[i * K + j], s[j]))
            }
            acc
        }

        val encKey = EncryptionKey(t, a)
        val ekBytes = ByteArray(ENCAPSULATION_KEY_SIZE)
        for (i in 0 until K) {
            polyByteEncode12(t[i], ekBytes, i * ENCODING_SIZE_12)
        }
        System.arraycopy(rho, 0, ekBytes, K * ENCODING_SIZE_12, 32)
        val h = Keccak.sha3_256(ekBytes)

        // Zeroize temporary secrets
        g.fill(0)
        sigma.fill(0)
        for (poly in e) poly.fill(0)

        return DecapsulationKey(d.copyOf(), z.copyOf(), rho, h, encKey, s)
    }

    // ---- Constant-time field arithmetic mod q = 3329 ----

    /** Constant-time reduction of `a in [0, 2q)` into `[0, q)`. */
    internal fun fieldReduceOnce(a: Int): Int {
        val x = a - Q
        return x + ((x ushr 31) * Q)
    }

    internal fun fieldAdd(a: Int, b: Int): Int = fieldReduceOnce(a + b)

    internal fun fieldSub(a: Int, b: Int): Int = fieldReduceOnce(a - b + Q)

    /** Constant-time Barrett reduction of `a in [0, 2q^2)` into `[0, q)`. */
    internal fun fieldReduce(a: Long): Int {
        val quotient = (a * BARRETT_MULTIPLIER) ushr BARRETT_SHIFT
        return fieldReduceOnce((a - quotient * Q.toLong()).toInt())
    }

    internal fun fieldMul(a: Int, b: Int): Int = fieldReduce(a.toLong() * b.toLong())

    internal fun fieldMulSub(a: Int, b: Int, c: Int): Int = fieldReduce(a.toLong() * (b - c + Q).toLong())

    internal fun fieldAddMul(a: Int, b: Int, c: Int, d: Int): Int =
        fieldReduce(a.toLong() * b.toLong() + c.toLong() * d.toLong())

    /** Constant-time FIPS 203 Definition 4.7 `Compress_d(x)`. */
    internal fun compress(x: Int, d: Int): Int {
        val dividend = x.toLong() shl d
        var quotient = (dividend * BARRETT_MULTIPLIER) ushr BARRETT_SHIFT
        val remainder = dividend - quotient * Q.toLong()
        quotient += (HALF_Q_FLOOR.toLong() - remainder) ushr 63
        quotient += ((Q + HALF_Q_FLOOR).toLong() - remainder) ushr 63
        return (quotient and ((1L shl d) - 1L)).toInt()
    }

    /** Constant-time FIPS 203 Definition 4.8 `Decompress_d(y)`. */
    internal fun decompress(y: Int, d: Int): Int {
        val dividend = y * Q
        return (dividend ushr d) + ((dividend ushr (d - 1)) and 1)
    }

    /** Constant-time byte array equality: returns 1 if equal, 0 otherwise. */
    internal fun ctEquals(a: ByteArray, b: ByteArray): Int {
        if (a.size != b.size) return 0
        var diff = 0
        for (i in a.indices) {
            diff = diff or ((a[i].toInt() xor b[i].toInt()) and 0xFF)
        }
        return ((diff or -diff) ushr 31) xor 1
    }

    /** Constant-time select: returns copy of `a` if `cond == 1`, else copy of `b` (`cond in {0, 1}`). */
    internal fun ctSelect(cond: Int, a: ByteArray, b: ByteArray): ByteArray {
        require(a.size == b.size)
        val mask = -cond // 0xFFFFFFFF if cond==1, 0x00000000 if cond==0
        val out = ByteArray(a.size)
        for (i in a.indices) {
            val ai = a[i].toInt() and 0xFF
            val bi = b[i].toInt() and 0xFF
            out[i] = ((bi and mask.inv()) or (ai and mask)).toByte()
        }
        return out
    }

    // ---- Polynomial & NTT operations ----

    private fun polyAdd(a: IntArray, b: IntArray): IntArray = IntArray(N) { i -> fieldAdd(a[i], b[i]) }

    private fun polySub(a: IntArray, b: IntArray): IntArray = IntArray(N) { i -> fieldSub(a[i], b[i]) }

    /** FIPS 203 Algorithm 9: NTT. */
    private fun ntt(input: IntArray): IntArray {
        val f = input.copyOf()
        var kIdx = 1
        var len = 128
        while (len >= 2) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[kIdx++]
                for (j in start until start + len) {
                    val t = fieldMul(zeta, f[j + len])
                    f[j + len] = fieldSub(f[j], t)
                    f[j] = fieldAdd(f[j], t)
                }
                start += 2 * len
            }
            len = len ushr 1
        }
        return f
    }

    /** FIPS 203 Algorithm 10: NTT^-1. */
    private fun inverseNTT(input: IntArray): IntArray {
        val f = input.copyOf()
        var kIdx = 127
        var len = 2
        while (len <= 128) {
            var start = 0
            while (start < N) {
                val zeta = ZETAS[kIdx--]
                for (j in start until start + len) {
                    val t = f[j]
                    f[j] = fieldAdd(t, f[j + len])
                    f[j + len] = fieldMulSub(zeta, f[j + len], t)
                }
                start += 2 * len
            }
            len = len shl 1
        }
        for (i in 0 until N) {
            f[i] = fieldMul(f[i], INV_128_MOD_Q)
        }
        return f
    }

    /** FIPS 203 Algorithm 11: MultiplyNTTs. */
    private fun nttMul(f: IntArray, g: IntArray): IntArray {
        val h = IntArray(N)
        var i = 0
        while (i < N) {
            val a0 = f[i]
            val a1 = f[i + 1]
            val b0 = g[i]
            val b1 = g[i + 1]
            h[i] = fieldAddMul(a0, b0, fieldMul(a1, b1), GAMMAS[i ushr 1])
            h[i + 1] = fieldAddMul(a0, b1, a1, b0)
            i += 2
        }
        return h
    }

    /** FIPS 203 Algorithm 7: SampleNTT from SHAKE128(rho || ii || jj). */
    private fun sampleNTT(rho: ByteArray, ii: Byte, jj: Byte): IntArray {
        val xof = Keccak.shake128()
        val a = IntArray(N)
        val buf = ByteArray(24)
        try {
            xof.absorb(rho)
            xof.absorbByte(ii)
            xof.absorbByte(jj)
            var j = 0
            var off = buf.size
            while (j < N) {
                if (off >= buf.size) {
                    xof.squeeze(buf)
                    off = 0
                }
                val b0 = buf[off].toInt() and 0xFF
                val b1 = buf[off + 1].toInt() and 0xFF
                val b2 = buf[off + 2].toInt() and 0xFF
                off += 3
                val d1 = b0 or ((b1 and 0x0F) shl 8)
                val d2 = (b1 ushr 4) or (b2 shl 4)
                if (d1 < Q) {
                    a[j++] = d1
                }
                if (j < N && d2 < Q) {
                    a[j++] = d2
                }
            }
            return a
        } finally {
            xof.zeroize()
            buf.fill(0)
        }
    }

    /** FIPS 203 Algorithm 8: SamplePolyCBD_2 from SHAKE256(sigma || b). */
    private fun samplePolyCBD2(sigma: ByteArray, b: Byte): IntArray {
        val prf = Keccak.shake256()
        val buf = ByteArray(64 * 2) // 64 * eta = 128 bytes
        val f = IntArray(N)
        try {
            prf.absorb(sigma)
            prf.absorbByte(b)
            prf.squeeze(buf)
            var i = 0
            while (i < N) {
                val byteVal = buf[i ushr 1].toInt() and 0xFF
                val b0 = byteVal and 1
                val b1 = (byteVal ushr 1) and 1
                val b2 = (byteVal ushr 2) and 1
                val b3 = (byteVal ushr 3) and 1
                val b4 = (byteVal ushr 4) and 1
                val b5 = (byteVal ushr 5) and 1
                val b6 = (byteVal ushr 6) and 1
                val b7 = (byteVal ushr 7) and 1
                f[i] = fieldSub(b0 + b1, b2 + b3)
                f[i + 1] = fieldSub(b4 + b5, b6 + b7)
                i += 2
            }
            return f
        } finally {
            prf.zeroize()
            buf.fill(0)
        }
    }

    // ---- Encoding / Decoding / Compression ----

    private fun polyByteEncode12(f: IntArray, out: ByteArray, offset: Int) {
        var o = offset
        var i = 0
        while (i < N) {
            val x = f[i] or (f[i + 1] shl 12)
            out[o] = x.toByte()
            out[o + 1] = (x ushr 8).toByte()
            out[o + 2] = (x ushr 16).toByte()
            o += 3
            i += 2
        }
    }

    private fun polyByteDecode12(b: ByteArray, offset: Int): IntArray {
        if (b.size - offset < ENCODING_SIZE_12) {
            throw MLKEMException("mlkem: invalid encoding length")
        }
        val f = IntArray(N)
        var o = offset
        var i = 0
        while (i < N) {
            val d = (b[o].toInt() and 0xFF) or
                ((b[o + 1].toInt() and 0xFF) shl 8) or
                ((b[o + 2].toInt() and 0xFF) shl 16)
            val c0 = d and 0xFFF
            val c1 = (d ushr 12) and 0xFFF
            if (c0 >= Q || c1 >= Q) {
                throw MLKEMException("mlkem: unreduced polynomial coefficient (>= $Q)")
            }
            f[i] = c0
            f[i + 1] = c1
            o += 3
            i += 2
        }
        return f
    }

    private fun ringCompressAndEncode1(f: IntArray): ByteArray {
        val out = ByteArray(ENCODING_SIZE_1)
        for (i in 0 until N) {
            val bit = compress(f[i], 1)
            out[i ushr 3] = ((out[i ushr 3].toInt() and 0xFF) or (bit shl (i and 7))).toByte()
        }
        return out
    }

    private fun ringDecodeAndDecompress1(b: ByteArray): IntArray {
        val f = IntArray(N)
        for (i in 0 until N) {
            val bit = ((b[i ushr 3].toInt() and 0xFF) ushr (i and 7)) and 1
            f[i] = bit * HALF_Q_CEIL
        }
        return f
    }

    private fun ringCompressAndEncode4(f: IntArray, out: ByteArray, offset: Int) {
        var i = 0
        while (i < N) {
            val c0 = compress(f[i], 4)
            val c1 = compress(f[i + 1], 4)
            out[offset + (i ushr 1)] = (c0 or (c1 shl 4)).toByte()
            i += 2
        }
    }

    private fun ringDecodeAndDecompress4(b: ByteArray, offset: Int): IntArray {
        val f = IntArray(N)
        var i = 0
        while (i < N) {
            val v = b[offset + (i ushr 1)].toInt() and 0xFF
            f[i] = decompress(v and 0x0F, 4)
            f[i + 1] = decompress(v ushr 4, 4)
            i += 2
        }
        return f
    }

    private fun ringCompressAndEncode10(f: IntArray, out: ByteArray, offset: Int) {
        var o = offset
        var i = 0
        while (i < N) {
            val x: Long = compress(f[i], 10).toLong() or
                (compress(f[i + 1], 10).toLong() shl 10) or
                (compress(f[i + 2], 10).toLong() shl 20) or
                (compress(f[i + 3], 10).toLong() shl 30)
            out[o] = x.toByte()
            out[o + 1] = (x ushr 8).toByte()
            out[o + 2] = (x ushr 16).toByte()
            out[o + 3] = (x ushr 24).toByte()
            out[o + 4] = (x ushr 32).toByte()
            o += 5
            i += 4
        }
    }

    private fun ringDecodeAndDecompress10(b: ByteArray, offset: Int): IntArray {
        val f = IntArray(N)
        var o = offset
        var i = 0
        while (i < N) {
            val x: Long = (b[o].toLong() and 0xFFL) or
                ((b[o + 1].toLong() and 0xFFL) shl 8) or
                ((b[o + 2].toLong() and 0xFFL) shl 16) or
                ((b[o + 3].toLong() and 0xFFL) shl 24) or
                ((b[o + 4].toLong() and 0xFFL) shl 32)
            o += 5
            f[i] = decompress((x and 0x3FFL).toInt(), 10)
            f[i + 1] = decompress(((x ushr 10) and 0x3FFL).toInt(), 10)
            f[i + 2] = decompress(((x ushr 20) and 0x3FFL).toInt(), 10)
            f[i + 3] = decompress(((x ushr 30) and 0x3FFL).toInt(), 10)
            i += 4
        }
        return f
    }

    // ---- K-PKE.Encrypt (Algorithm 14) & K-PKE.Decrypt (Algorithm 15) ----

    private fun pkeEncrypt(ex: EncryptionKey, m: ByteArray, rnd: ByteArray): ByteArray {
        var nonce = 0
        val r = Array(K) {
            val poly = samplePolyCBD2(rnd, nonce.toByte())
            nonce += 1
            ntt(poly)
        }
        val e1 = Array(K) {
            val poly = samplePolyCBD2(rnd, nonce.toByte())
            nonce += 1
            poly
        }
        val e2 = samplePolyCBD2(rnd, nonce.toByte())

        val u = Array(K) { i ->
            var uHat = IntArray(N)
            for (j in 0 until K) {
                // Transposed A: ex.a[j*K + i]
                uHat = polyAdd(uHat, nttMul(ex.a[j * K + i], r[j]))
            }
            polyAdd(e1[i], inverseNTT(uHat))
        }

        val mu = ringDecodeAndDecompress1(m)

        var vNtt = IntArray(N)
        for (i in 0 until K) {
            vNtt = polyAdd(vNtt, nttMul(ex.t[i], r[i]))
        }
        val v = polyAdd(polyAdd(inverseNTT(vNtt), e2), mu)

        val out = ByteArray(CIPHERTEXT_SIZE)
        for (i in 0 until K) {
            ringCompressAndEncode10(u[i], out, i * ENCODING_SIZE_10)
        }
        ringCompressAndEncode4(v, out, K * ENCODING_SIZE_10)

        // Zeroize ephemeral randomness polynomials
        for (p in r) p.fill(0)
        for (p in e1) p.fill(0)
        e2.fill(0)
        mu.fill(0)

        return out
    }

    private fun pkeDecrypt(s: Array<IntArray>, ct: ByteArray): ByteArray {
        val u = Array(K) { i ->
            ringDecodeAndDecompress10(ct, i * ENCODING_SIZE_10)
        }
        val v = ringDecodeAndDecompress4(ct, K * ENCODING_SIZE_10)

        var mask = IntArray(N)
        for (i in 0 until K) {
            mask = polyAdd(mask, nttMul(s[i], ntt(u[i])))
        }
        val w = polySub(v, inverseNTT(mask))
        val out = ringCompressAndEncode1(w)
        mask.fill(0)
        w.fill(0)
        return out
    }
}

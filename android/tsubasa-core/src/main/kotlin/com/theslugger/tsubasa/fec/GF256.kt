// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.fec

/**
 * GF(256) arithmetic with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1),
 * matching `tsubasa/internal/fec/gf.go` bit-for-bit with a flat 64 KiB `mulTable`
 * and 8-byte loop-unrolled `addMul` / `scale` kernels.
 */
internal object GF256 {
    private val expTable = ByteArray(512).apply {
        var x = 1
        for (i in 0 until 255) {
            this[i] = x.toByte()
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) {
            this[i] = this[i - 255]
        }
    }

    private val logTable = ByteArray(256).apply {
        var x = 1
        for (i in 0 until 255) {
            this[x] = i.toByte()
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
    }

    /** Flat 256 x 256 multiplication table: `mulTable[(a << 8) | b] = a * b` in GF(256). */
    val mulTable = ByteArray(65536).apply {
        for (a in 1 until 256) {
            val la = logTable[a].toInt() and 0xFF
            val row = a shl 8
            for (b in 1 until 256) {
                this[row or b] = expTable[la + (logTable[b].toInt() and 0xFF)]
            }
        }
    }

    fun mul(a: Int, b: Int): Int =
        mulTable[((a and 0xFF) shl 8) or (b and 0xFF)].toInt() and 0xFF

    fun inv(a: Int): Int {
        val ua = a and 0xFF
        require(ua != 0)
        return expTable[255 - (logTable[ua].toInt() and 0xFF)].toInt() and 0xFF
    }

    /** `dst[i] ^= src[i] * c` over GF(256). */
    fun addMul(dst: ByteArray, src: ByteArray, c: Int) {
        addMul(dst, 0, src, 0, dst.size, c)
    }

    /** `dst[dstOff + i] ^= src[srcOff + i] * c` for `i in 0 until len`, 8-byte loop-unrolled. */
    fun addMul(dst: ByteArray, dstOff: Int, src: ByteArray, srcOff: Int, len: Int, c: Int) {
        val uc = c and 0xFF
        if (uc == 0 || len <= 0) return
        if (uc == 1) {
            var i = 0
            val limit = len - 7
            while (i < limit) {
                val d = dstOff + i
                val s = srcOff + i
                dst[d] = (dst[d].toInt() xor src[s].toInt()).toByte()
                dst[d + 1] = (dst[d + 1].toInt() xor src[s + 1].toInt()).toByte()
                dst[d + 2] = (dst[d + 2].toInt() xor src[s + 2].toInt()).toByte()
                dst[d + 3] = (dst[d + 3].toInt() xor src[s + 3].toInt()).toByte()
                dst[d + 4] = (dst[d + 4].toInt() xor src[s + 4].toInt()).toByte()
                dst[d + 5] = (dst[d + 5].toInt() xor src[s + 5].toInt()).toByte()
                dst[d + 6] = (dst[d + 6].toInt() xor src[s + 6].toInt()).toByte()
                dst[d + 7] = (dst[d + 7].toInt() xor src[s + 7].toInt()).toByte()
                i += 8
            }
            while (i < len) {
                val d = dstOff + i
                dst[d] = (dst[d].toInt() xor src[srcOff + i].toInt()).toByte()
                i += 1
            }
            return
        }
        val row = uc shl 8
        val tbl = mulTable
        var i = 0
        val limit = len - 7
        while (i < limit) {
            val d = dstOff + i
            val s = srcOff + i
            dst[d] = (dst[d].toInt() xor tbl[row or (src[s].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 1] = (dst[d + 1].toInt() xor tbl[row or (src[s + 1].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 2] = (dst[d + 2].toInt() xor tbl[row or (src[s + 2].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 3] = (dst[d + 3].toInt() xor tbl[row or (src[s + 3].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 4] = (dst[d + 4].toInt() xor tbl[row or (src[s + 4].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 5] = (dst[d + 5].toInt() xor tbl[row or (src[s + 5].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 6] = (dst[d + 6].toInt() xor tbl[row or (src[s + 6].toInt() and 0xFF)].toInt()).toByte()
            dst[d + 7] = (dst[d + 7].toInt() xor tbl[row or (src[s + 7].toInt() and 0xFF)].toInt()).toByte()
            i += 8
        }
        while (i < len) {
            val d = dstOff + i
            dst[d] = (dst[d].toInt() xor tbl[row or (src[srcOff + i].toInt() and 0xFF)].toInt()).toByte()
            i += 1
        }
    }

    fun scale(buf: ByteArray, c: Int) {
        scale(buf, 0, buf.size, c)
    }

    /** `buf[off + i] *= c` in place over GF(256), 8-byte loop-unrolled. */
    fun scale(buf: ByteArray, off: Int, len: Int, c: Int) {
        val uc = c and 0xFF
        if (uc == 1 || len <= 0) return
        if (uc == 0) {
            buf.fill(0, off, off + len)
            return
        }
        val row = uc shl 8
        val tbl = mulTable
        var i = 0
        val limit = len - 7
        while (i < limit) {
            val p = off + i
            buf[p] = tbl[row or (buf[p].toInt() and 0xFF)]
            buf[p + 1] = tbl[row or (buf[p + 1].toInt() and 0xFF)]
            buf[p + 2] = tbl[row or (buf[p + 2].toInt() and 0xFF)]
            buf[p + 3] = tbl[row or (buf[p + 3].toInt() and 0xFF)]
            buf[p + 4] = tbl[row or (buf[p + 4].toInt() and 0xFF)]
            buf[p + 5] = tbl[row or (buf[p + 5].toInt() and 0xFF)]
            buf[p + 6] = tbl[row or (buf[p + 6].toInt() and 0xFF)]
            buf[p + 7] = tbl[row or (buf[p + 7].toInt() and 0xFF)]
            i += 8
        }
        while (i < len) {
            val p = off + i
            buf[p] = tbl[row or (buf[p].toInt() and 0xFF)]
            i += 1
        }
    }

    /** Deterministically derives `n` non-zero GF(256) coefficients from `seed`. */
    fun genCoeffs(seed: Long, n: Int): ByteArray {
        var s = ((seed and 0xFFFF_FFFFL) shl 1) or 1L
        val out = ByteArray(n)
        for (i in 0 until n) {
            s = s xor (s shl 13)
            s = s xor (s ushr 7)
            s = s xor (s shl 17)
            val c = (s and 0xFFL).toInt()
            out[i] = (if (c == 0) 1 else c).toByte()
        }
        return out
    }

    /**
     * Deterministically derives `n` non-zero GF(256) coefficients via SplitMix64,
     * eliminating xorshift's GF(2) linear dependence limit, matching Go's `genCoeffsMixed`.
     */
    fun genCoeffsMixed(seed: Long, n: Int): ByteArray {
        var x: ULong = (seed.toULong() and 0xFFFF_FFFFuL) * 0x9e3779b97f4a7c15uL
        val out = ByteArray(n)
        var i = 0
        while (i < n) {
            x += 0x9e3779b97f4a7c15uL
            var z = x
            z = (z xor (z shr 30)) * 0xbf58476d1ce4e5b9uL
            z = (z xor (z shr 27)) * 0x94d049bb133111ebuL
            z = z xor (z shr 31)
            var j = 0
            while (j < 8 && i + j < n) {
                val c = ((z shr (8 * j)) and 0xFFuL).toInt()
                out[i + j] = (if (c == 0) 1 else c).toByte()
                j += 1
            }
            i += 8
        }
        return out
    }

    fun coeffsFor(seed: Long, n: Int, mixed: Boolean): ByteArray =
        if (mixed) genCoeffsMixed(seed, n) else genCoeffs(seed, n)
}

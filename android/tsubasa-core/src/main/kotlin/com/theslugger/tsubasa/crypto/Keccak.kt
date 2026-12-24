// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

/**
 * Pure-Kotlin FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
 * Zero external dependencies; compatible with Android API 26–35 and JVM 17+.
 */
object Keccak {
    const val SHA3_256_RATE = 136 // (1600 - 2*256) / 8
    const val SHA3_512_RATE = 72  // (1600 - 2*512) / 8
    const val SHAKE128_RATE = 168 // (1600 - 2*128) / 8
    const val SHAKE256_RATE = 136 // (1600 - 2*256) / 8

    private const val DOMAIN_SHA3: Byte = 0x06
    private const val DOMAIN_SHAKE: Byte = 0x1F

    private val RC = longArrayOf(
        0x0000000000000001UL.toLong(),
        0x0000000000008082UL.toLong(),
        0x800000000000808aUL.toLong(),
        0x8000000080008000UL.toLong(),
        0x000000000000808bUL.toLong(),
        0x0000000080000001UL.toLong(),
        0x8000000080008081UL.toLong(),
        0x8000000000008009UL.toLong(),
        0x000000000000008aUL.toLong(),
        0x0000000000000088UL.toLong(),
        0x0000000080008009UL.toLong(),
        0x000000008000000aUL.toLong(),
        0x000000008000808bUL.toLong(),
        0x800000000000008bUL.toLong(),
        0x8000000000008089UL.toLong(),
        0x8000000000008003UL.toLong(),
        0x8000000000008002UL.toLong(),
        0x8000000000000080UL.toLong(),
        0x000000000000800aUL.toLong(),
        0x800000008000000aUL.toLong(),
        0x8000000080008081UL.toLong(),
        0x8000000000008080UL.toLong(),
        0x0000000080000001UL.toLong(),
        0x8000000080008008UL.toLong()
    )

    private val PI_LANES = intArrayOf(
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    )

    private val RHO_OFFSETS = intArrayOf(
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    )

    internal fun permute(a: LongArray) {
        val c = LongArray(5)
        for (round in 0 until 24) {
            // Theta
            for (x in 0 until 5) {
                c[x] = a[x] xor a[x + 5] xor a[x + 10] xor a[x + 15] xor a[x + 20]
            }
            for (x in 0 until 5) {
                val d = c[(x + 4) % 5] xor java.lang.Long.rotateLeft(c[(x + 1) % 5], 1)
                a[x] = a[x] xor d
                a[x + 5] = a[x + 5] xor d
                a[x + 10] = a[x + 10] xor d
                a[x + 15] = a[x + 15] xor d
                a[x + 20] = a[x + 20] xor d
            }

            // Rho and Pi
            var current = a[1]
            for (i in 0 until 24) {
                val j = PI_LANES[i]
                val next = a[j]
                a[j] = java.lang.Long.rotateLeft(current, RHO_OFFSETS[i])
                current = next
            }

            // Chi
            var y = 0
            while (y < 25) {
                val t0 = a[y]
                val t1 = a[y + 1]
                val t2 = a[y + 2]
                val t3 = a[y + 3]
                val t4 = a[y + 4]
                a[y] = t0 xor (t1.inv() and t2)
                a[y + 1] = t1 xor (t2.inv() and t3)
                a[y + 2] = t2 xor (t3.inv() and t4)
                a[y + 3] = t3 xor (t4.inv() and t0)
                a[y + 4] = t4 xor (t0.inv() and t1)
                y += 5
            }

            // Iota
            a[0] = a[0] xor RC[round]
        }
    }

    class Sponge(
        private val rate: Int,
        private val domainSep: Byte
    ) {
        private val state = LongArray(25)
        private var pos = 0
        private var squeezing = false

        fun absorb(data: ByteArray, offset: Int = 0, length: Int = data.size - offset) {
            require(!squeezing) { "keccak: cannot absorb after squeeze" }
            var off = offset
            var rem = length
            while (rem > 0) {
                if (pos == 0 && rem >= rate) {
                    val lanes = rate ushr 3
                    for (i in 0 until lanes) {
                        val bOff = off + (i shl 3)
                        state[i] = state[i] xor readLE64(data, bOff)
                    }
                    permute(state)
                    off += rate
                    rem -= rate
                } else {
                    val take = minOf(rem, rate - pos)
                    for (i in 0 until take) {
                        xorByte(pos, data[off + i])
                        pos += 1
                    }
                    off += take
                    rem -= take
                    if (pos == rate) {
                        permute(state)
                        pos = 0
                    }
                }
            }
        }

        fun absorbByte(b: Byte) {
            require(!squeezing) { "keccak: cannot absorb after squeeze" }
            xorByte(pos, b)
            pos += 1
            if (pos == rate) {
                permute(state)
                pos = 0
            }
        }

        private fun finishAbsorb() {
            if (squeezing) return
            xorByte(pos, domainSep)
            xorByte(rate - 1, 0x80.toByte())
            permute(state)
            pos = 0
            squeezing = true
        }

        fun squeeze(out: ByteArray, offset: Int = 0, length: Int = out.size - offset) {
            if (!squeezing) finishAbsorb()
            var off = offset
            var rem = length
            while (rem > 0) {
                if (pos == rate) {
                    permute(state)
                    pos = 0
                }
                if (pos == 0 && rem >= rate) {
                    val lanes = rate ushr 3
                    for (i in 0 until lanes) {
                        writeLE64(out, off + (i shl 3), state[i])
                    }
                    off += rate
                    rem -= rate
                    pos = rate
                } else {
                    val take = minOf(rem, rate - pos)
                    for (i in 0 until take) {
                        val lane = state[pos ushr 3]
                        out[off + i] = ((lane ushr ((pos and 7) shl 3)) and 0xFFL).toByte()
                        pos += 1
                    }
                    off += take
                    rem -= take
                }
            }
        }

        fun squeeze(length: Int): ByteArray = ByteArray(length).also { squeeze(it, 0, length) }

        fun zeroize() {
            state.fill(0L)
            pos = 0
        }

        private fun xorByte(byteIdx: Int, v: Byte) {
            val laneIdx = byteIdx ushr 3
            val shift = (byteIdx and 7) shl 3
            state[laneIdx] = state[laneIdx] xor ((v.toLong() and 0xFFL) shl shift)
        }
    }

    fun sha3_256(vararg parts: ByteArray): ByteArray {
        val sp = Sponge(SHA3_256_RATE, DOMAIN_SHA3)
        try {
            for (p in parts) sp.absorb(p)
            return sp.squeeze(32)
        } finally {
            sp.zeroize()
        }
    }

    fun sha3_512(vararg parts: ByteArray): ByteArray {
        val sp = Sponge(SHA3_512_RATE, DOMAIN_SHA3)
        try {
            for (p in parts) sp.absorb(p)
            return sp.squeeze(64)
        } finally {
            sp.zeroize()
        }
    }

    fun shake128(): Sponge = Sponge(SHAKE128_RATE, DOMAIN_SHAKE)

    fun shake256(): Sponge = Sponge(SHAKE256_RATE, DOMAIN_SHAKE)

    fun shake128(outLen: Int, vararg parts: ByteArray): ByteArray {
        val sp = shake128()
        try {
            for (p in parts) sp.absorb(p)
            return sp.squeeze(outLen)
        } finally {
            sp.zeroize()
        }
    }

    fun shake256(outLen: Int, vararg parts: ByteArray): ByteArray {
        val sp = shake256()
        try {
            for (p in parts) sp.absorb(p)
            return sp.squeeze(outLen)
        } finally {
            sp.zeroize()
        }
    }

    private fun readLE64(b: ByteArray, off: Int): Long =
        (b[off].toLong() and 0xFFL) or
            ((b[off + 1].toLong() and 0xFFL) shl 8) or
            ((b[off + 2].toLong() and 0xFFL) shl 16) or
            ((b[off + 3].toLong() and 0xFFL) shl 24) or
            ((b[off + 4].toLong() and 0xFFL) shl 32) or
            ((b[off + 5].toLong() and 0xFFL) shl 40) or
            ((b[off + 6].toLong() and 0xFFL) shl 48) or
            ((b[off + 7].toLong() and 0xFFL) shl 56)

    private fun writeLE64(b: ByteArray, off: Int, v: Long) {
        b[off] = v.toByte()
        b[off + 1] = (v ushr 8).toByte()
        b[off + 2] = (v ushr 16).toByte()
        b[off + 3] = (v ushr 24).toByte()
        b[off + 4] = (v ushr 32).toByte()
        b[off + 5] = (v ushr 40).toByte()
        b[off + 6] = (v ushr 48).toByte()
        b[off + 7] = (v ushr 56).toByte()
    }
}

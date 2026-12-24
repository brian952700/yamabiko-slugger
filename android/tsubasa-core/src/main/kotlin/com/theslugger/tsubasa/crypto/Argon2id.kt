// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.crypto

import java.io.ByteArrayOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors

/**
 * Pure Kotlin RFC 9106 Argon2id + RFC 7693 BLAKE2b implementation, bit-for-bit compatible
 * with Go `golang.org/x/crypto/argon2.IDKey`, `tsubasa/crypto.DerivePSK`, and Swift `Argon2id`.
 */
object Argon2id {
    const val PSK_SIZE = 32
    private const val PSK_TIME = 3
    private const val PSK_MEMORY_KIB = 64 * 1024 // 64 MiB
    private const val PSK_THREADS = 4
    private val PSK_SALT = byteArrayOf(
        't'.code.toByte(), 's'.code.toByte(), 'u'.code.toByte(), 'b'.code.toByte(),
        'a'.code.toByte(), 's'.code.toByte(), 'a'.code.toByte(), '-'.code.toByte(),
        'p'.code.toByte(), 's'.code.toByte(), 'k'.code.toByte(), '-'.code.toByte(),
        'v'.code.toByte(), '1'.code.toByte(), 0, 0
    )

    fun derivePSK(password: String): ByteArray =
        idKey(
            password = password.toByteArray(Charsets.UTF_8),
            salt = PSK_SALT,
            time = PSK_TIME,
            memoryKiB = PSK_MEMORY_KIB,
            threads = PSK_THREADS,
            keyLength = PSK_SIZE
        )

    fun derivePSKHex(password: String): String {
        val raw = derivePSK(password)
        val sb = StringBuilder(raw.size * 2)
        for (b in raw) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    private const val HEX_CHARS = "0123456789abcdef"

    /** RFC 9106 Argon2id (version 0x13, type 2). */
    fun idKey(
        password: ByteArray,
        salt: ByteArray,
        time: Int,
        memoryKiB: Int,
        threads: Int,
        keyLength: Int
    ): ByteArray {
        require(time >= 1 && threads >= 1 && keyLength >= 4)
        val lanes = threads
        val syncPoints = 4
        var mPrime = memoryKiB
        if (mPrime < 8 * lanes) {
            mPrime = 8 * lanes
        }
        val segLen = mPrime / (lanes * syncPoints)
        val laneLen = segLen * syncPoints
        val totalBlocks = laneLen * lanes

        // H0 = BLAKE2b-512(p || T || m || t || v || y || len(P) || P || len(S) || S || len(K) || len(X))
        val h0Out = ByteArrayOutputStream(40 + password.size + salt.size)
        writeLE32(h0Out, lanes)
        writeLE32(h0Out, keyLength)
        writeLE32(h0Out, memoryKiB)
        writeLE32(h0Out, time)
        writeLE32(h0Out, 0x13) // Argon2 v1.3
        writeLE32(h0Out, 2)    // Argon2id
        writeLE32(h0Out, password.size)
        h0Out.write(password)
        writeLE32(h0Out, salt.size)
        h0Out.write(salt)
        writeLE32(h0Out, 0) // secret len
        writeLE32(h0Out, 0) // associated data len
        val h0 = Blake2b.hash(h0Out.toByteArray(), 64)

        val wordsPerBlock = 128
        val mem = LongArray(totalBlocks * wordsPerBlock)

        // Initialize first two blocks in each lane: B[i][0], B[i][1]
        val seed = ByteArray(72)
        System.arraycopy(h0, 0, seed, 0, 64)
        for (lane in 0 until lanes) {
            for (idx in 0 until 2) {
                putLE32(seed, 64, idx)
                putLE32(seed, 68, lane)
                val blockBytes = blake2bLong(seed, 1024)
                val base = (lane * laneLen + idx) * wordsPerBlock
                for (w in 0 until wordsPerBlock) {
                    mem[base + w] = readLE64(blockBytes, w * 8)
                }
            }
        }

        val pool = if (lanes > 1) Executors.newFixedThreadPool(lanes) else null
        try {
            for (pass in 0 until time) {
                for (slice in 0 until syncPoints) {
                    if (pool == null) {
                        fillSegment(mem, pass, 0, slice, lanes, laneLen, segLen, totalBlocks, time)
                    } else {
                        val latch = CountDownLatch(lanes)
                        var firstErr: Throwable? = null
                        for (lane in 0 until lanes) {
                            pool.execute {
                                try {
                                    fillSegment(mem, pass, lane, slice, lanes, laneLen, segLen, totalBlocks, time)
                                } catch (t: Throwable) {
                                    firstErr = t
                                } finally {
                                    latch.countDown()
                                }
                            }
                        }
                        latch.await()
                        firstErr?.let { throw it }
                    }
                }
            }

            // Final block = XOR of last block of each lane
            val finalBlock = LongArray(wordsPerBlock)
            for (lane in 0 until lanes) {
                val base = (lane * laneLen + laneLen - 1) * wordsPerBlock
                for (w in 0 until wordsPerBlock) {
                    finalBlock[w] = finalBlock[w] xor mem[base + w]
                }
            }
            val finalBytes = ByteArray(1024)
            for (w in 0 until wordsPerBlock) {
                val v = finalBlock[w]
                val off = w * 8
                finalBytes[off] = v.toByte()
                finalBytes[off + 1] = (v ushr 8).toByte()
                finalBytes[off + 2] = (v ushr 16).toByte()
                finalBytes[off + 3] = (v ushr 24).toByte()
                finalBytes[off + 4] = (v ushr 32).toByte()
                finalBytes[off + 5] = (v ushr 40).toByte()
                finalBytes[off + 6] = (v ushr 48).toByte()
                finalBytes[off + 7] = (v ushr 56).toByte()
            }
            return blake2bLong(finalBytes, keyLength)
        } finally {
            pool?.shutdownNow()
            mem.fill(0L)
        }
    }

    private fun fillSegment(
        mem: LongArray,
        pass: Int,
        lane: Int,
        slice: Int,
        lanes: Int,
        laneLen: Int,
        segLen: Int,
        totalBlocks: Int,
        time: Int
    ) {
        val wordsPerBlock = 128
        val dataIndependent = (pass == 0 && slice < 2)

        val addrInput = LongArray(wordsPerBlock)
        val addrBlock = LongArray(wordsPerBlock)
        val zeroBlock = LongArray(wordsPerBlock)
        val rScratch = LongArray(wordsPerBlock)
        val tmpScratch = LongArray(wordsPerBlock)

        if (dataIndependent) {
            addrInput[0] = pass.toLong()
            addrInput[1] = lane.toLong()
            addrInput[2] = slice.toLong()
            addrInput[3] = totalBlocks.toLong()
            addrInput[4] = time.toLong()
            addrInput[5] = 2L // Argon2id
        }

        val startIdx = if (pass == 0 && slice == 0) 2 else 0
        var curOffset = lane * laneLen + slice * segLen + startIdx
        var prevOffset = if (curOffset % laneLen == 0) (curOffset + laneLen - 1) else (curOffset - 1)

        if (dataIndependent && startIdx == 2) {
            addrInput[6] = 1L
            compressArrays(tmpScratch, 0, zeroBlock, 0, addrInput, 0, rScratch, false)
            compressArrays(addrBlock, 0, zeroBlock, 0, tmpScratch, 0, rScratch, false)
        }

        for (idx in startIdx until segLen) {
            val pseudo: Long
            if (dataIndependent) {
                val slot = idx % wordsPerBlock
                if (slot == 0) {
                    addrInput[6] += 1L
                    compressArrays(tmpScratch, 0, zeroBlock, 0, addrInput, 0, rScratch, false)
                    compressArrays(addrBlock, 0, zeroBlock, 0, tmpScratch, 0, rScratch, false)
                }
                pseudo = addrBlock[slot]
            } else {
                pseudo = mem[prevOffset * wordsPerBlock]
            }

            val j1 = pseudo and 0xFFFF_FFFFL
            val j2 = pseudo ushr 32

            var refLane = (j2 % lanes.toLong()).toInt()
            if (pass == 0 && slice == 0) {
                refLane = lane
            }

            val sameLane = (refLane == lane)
            val refAreaSize = if (pass == 0) {
                when {
                    slice == 0 -> idx - 1
                    sameLane -> slice * segLen + idx - 1
                    else -> slice * segLen + if (idx == 0) -1 else 0
                }
            } else {
                if (sameLane) {
                    laneLen - segLen + idx - 1
                } else {
                    laneLen - segLen + if (idx == 0) -1 else 0
                }
            }

            var relPos = (j1 * j1) ushr 32
            relPos = refAreaSize.toLong() - 1L - ((refAreaSize.toLong() * relPos) ushr 32)

            val startPos = if (pass != 0) {
                if (slice == 3) 0 else (slice + 1) * segLen
            } else {
                0
            }
            val refIndex = ((startPos.toLong() + relPos) % laneLen.toLong()).toInt()
            val refOffset = refLane * laneLen + refIndex

            compressArrays(
                dst = mem,
                dstOff = curOffset * wordsPerBlock,
                x = mem,
                xOff = prevOffset * wordsPerBlock,
                y = mem,
                yOff = refOffset * wordsPerBlock,
                z = rScratch,
                xorWithDst = (pass != 0)
            )

            prevOffset = curOffset
            curOffset += 1
        }
    }

    private fun compressArrays(
        dst: LongArray,
        dstOff: Int,
        x: LongArray,
        xOff: Int,
        y: LongArray,
        yOff: Int,
        z: LongArray,
        xorWithDst: Boolean
    ) {
        for (i in 0 until 128) {
            z[i] = x[xOff + i] xor y[yOff + i]
        }
        if (xorWithDst) {
            for (i in 0 until 128) {
                dst[dstOff + i] = dst[dstOff + i] xor z[i]
            }
        } else {
            System.arraycopy(z, 0, dst, dstOff, 128)
        }

        // Row-wise P (8 rows of 16 words)
        for (row in 0 until 8) {
            val b = row * 16
            permute16(
                z,
                b, b + 1, b + 2, b + 3,
                b + 4, b + 5, b + 6, b + 7,
                b + 8, b + 9, b + 10, b + 11,
                b + 12, b + 13, b + 14, b + 15
            )
        }

        // Column-wise P (8 pairs of columns)
        for (col in 0 until 8) {
            val c = col * 2
            permute16(
                z,
                c, c + 1, c + 16, c + 17,
                c + 32, c + 33, c + 48, c + 49,
                c + 64, c + 65, c + 80, c + 81,
                c + 96, c + 97, c + 112, c + 113
            )
        }

        for (i in 0 until 128) {
            dst[dstOff + i] = dst[dstOff + i] xor z[i]
        }
    }

    private fun blamkaG(v: LongArray, a: Int, b: Int, c: Int, d: Int) {
        var va = v[a]
        var vb = v[b]
        var vc = v[c]
        var vd = v[d]

        va = va + vb + 2L * (va and 0xFFFF_FFFFL) * (vb and 0xFFFF_FFFFL)
        vd = java.lang.Long.rotateRight(vd xor va, 32)
        vc = vc + vd + 2L * (vc and 0xFFFF_FFFFL) * (vd and 0xFFFF_FFFFL)
        vb = java.lang.Long.rotateRight(vb xor vc, 24)
        va = va + vb + 2L * (va and 0xFFFF_FFFFL) * (vb and 0xFFFF_FFFFL)
        vd = java.lang.Long.rotateRight(vd xor va, 16)
        vc = vc + vd + 2L * (vc and 0xFFFF_FFFFL) * (vd and 0xFFFF_FFFFL)
        vb = java.lang.Long.rotateRight(vb xor vc, 63)

        v[a] = va
        v[b] = vb
        v[c] = vc
        v[d] = vd
    }

    private fun permute16(
        v: LongArray,
        i0: Int, i1: Int, i2: Int, i3: Int,
        i4: Int, i5: Int, i6: Int, i7: Int,
        i8: Int, i9: Int, i10: Int, i11: Int,
        i12: Int, i13: Int, i14: Int, i15: Int
    ) {
        blamkaG(v, i0, i4, i8, i12)
        blamkaG(v, i1, i5, i9, i13)
        blamkaG(v, i2, i6, i10, i14)
        blamkaG(v, i3, i7, i11, i15)
        blamkaG(v, i0, i5, i10, i15)
        blamkaG(v, i1, i6, i11, i12)
        blamkaG(v, i2, i7, i8, i13)
        blamkaG(v, i3, i4, i9, i14)
    }

    private fun blake2bLong(input: ByteArray, outLen: Int): ByteArray {
        val prefixed = ByteArray(4 + input.size)
        putLE32(prefixed, 0, outLen)
        System.arraycopy(input, 0, prefixed, 4, input.size)

        if (outLen <= 64) {
            return Blake2b.hash(prefixed, outLen)
        }
        val out = ByteArray(outLen)
        var v = Blake2b.hash(prefixed, 64)
        System.arraycopy(v, 0, out, 0, 32)
        var pos = 32
        var remaining = outLen - 32
        while (remaining > 64) {
            v = Blake2b.hash(v, 64)
            System.arraycopy(v, 0, out, pos, 32)
            pos += 32
            remaining -= 32
        }
        val last = Blake2b.hash(v, remaining)
        System.arraycopy(last, 0, out, pos, remaining)
        return out
    }

    private fun writeLE32(out: ByteArrayOutputStream, v: Int) {
        out.write(v and 0xFF)
        out.write((v ushr 8) and 0xFF)
        out.write((v ushr 16) and 0xFF)
        out.write((v ushr 24) and 0xFF)
    }

    private fun putLE32(dst: ByteArray, off: Int, v: Int) {
        dst[off] = (v and 0xFF).toByte()
        dst[off + 1] = ((v ushr 8) and 0xFF).toByte()
        dst[off + 2] = ((v ushr 16) and 0xFF).toByte()
        dst[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }

    private fun readLE64(src: ByteArray, off: Int): Long =
        (src[off].toLong() and 0xFFL) or
            ((src[off + 1].toLong() and 0xFFL) shl 8) or
            ((src[off + 2].toLong() and 0xFFL) shl 16) or
            ((src[off + 3].toLong() and 0xFFL) shl 24) or
            ((src[off + 4].toLong() and 0xFFL) shl 32) or
            ((src[off + 5].toLong() and 0xFFL) shl 40) or
            ((src[off + 6].toLong() and 0xFFL) shl 48) or
            ((src[off + 7].toLong() and 0xFFL) shl 56)
}

/** RFC 7693 BLAKE2b (unkeyed, 1..64 byte digest). */
internal object Blake2b {
    private val IV = longArrayOf(
        0x6a09e667f3bcc908L, -0x4498517a7b3558c5L, // 0xbb67ae8584caa73b
        0x3c6ef372fe94f82bL, -0x5ab00ac5a0e2c90fL, // 0xa54ff53a5f1d36f1
        0x510e527fade682d1L, -0x64fa9773d4c193e1L, // 0x9b05688c2b3e6c1f
        0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L
    )

    private val SIGMA = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
        intArrayOf(11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
        intArrayOf(7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
        intArrayOf(9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
        intArrayOf(2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
        intArrayOf(12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
        intArrayOf(13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
        intArrayOf(6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
        intArrayOf(10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        intArrayOf(14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3)
    )

    fun hash(data: ByteArray, outLen: Int): ByteArray {
        require(outLen in 1..64)
        val h = IV.copyOf()
        h[0] = h[0] xor (0x0101_0000L xor outLen.toLong())

        var offset = 0
        var t0 = 0L
        var t1 = 0L
        val block = ByteArray(128)
        val m = LongArray(16)
        val v = LongArray(16)

        while (data.size - offset > 128) {
            val prev = t0
            t0 += 128L
            if (java.lang.Long.compareUnsigned(t0, prev) < 0) t1 += 1L
            compress(h, data, offset, t0, t1, false, m, v)
            offset += 128
        }

        val rem = data.size - offset
        val prev = t0
        t0 += rem.toLong()
        if (java.lang.Long.compareUnsigned(t0, prev) < 0) t1 += 1L
        System.arraycopy(data, offset, block, 0, rem)
        compress(h, block, 0, t0, t1, true, m, v)

        val out = ByteArray(outLen)
        for (i in 0 until outLen) {
            out[i] = (h[i ushr 3] ushr ((i and 7) * 8)).toByte()
        }
        return out
    }

    private fun mixG(v: LongArray, a: Int, b: Int, c: Int, d: Int, x: Long, y: Long) {
        var va = v[a] + v[b] + x
        var vd = java.lang.Long.rotateRight(v[d] xor va, 32)
        var vc = v[c] + vd
        var vb = java.lang.Long.rotateRight(v[b] xor vc, 24)
        va = va + vb + y
        vd = java.lang.Long.rotateRight(vd xor va, 16)
        vc += vd
        vb = java.lang.Long.rotateRight(vb xor vc, 63)
        v[a] = va; v[b] = vb; v[c] = vc; v[d] = vd
    }

    private fun compress(
        h: LongArray,
        src: ByteArray,
        offset: Int,
        t0: Long,
        t1: Long,
        last: Boolean,
        m: LongArray,
        v: LongArray
    ) {
        for (i in 0 until 16) {
            val b = offset + i * 8
            m[i] = (src[b].toLong() and 0xFFL) or
                ((src[b + 1].toLong() and 0xFFL) shl 8) or
                ((src[b + 2].toLong() and 0xFFL) shl 16) or
                ((src[b + 3].toLong() and 0xFFL) shl 24) or
                ((src[b + 4].toLong() and 0xFFL) shl 32) or
                ((src[b + 5].toLong() and 0xFFL) shl 40) or
                ((src[b + 6].toLong() and 0xFFL) shl 48) or
                ((src[b + 7].toLong() and 0xFFL) shl 56)
        }
        for (i in 0 until 8) {
            v[i] = h[i]
            v[i + 8] = IV[i]
        }
        v[12] = v[12] xor t0
        v[13] = v[13] xor t1
        if (last) v[14] = v[14].inv()

        for (r in 0 until 12) {
            val s = SIGMA[r]
            mixG(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            mixG(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            mixG(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            mixG(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            mixG(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            mixG(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            mixG(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            mixG(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }
        for (i in 0 until 8) {
            h[i] = h[i] xor v[i] xor v[i + 8]
        }
    }
}

// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.fec

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.ln1p
import kotlin.math.sqrt

object FECConstants {
    const val SYM_LEN_HDR = 2
    const val SYM_OVERHEAD = SYM_LEN_HDR
    const val MAX_GEN_K = 1024
    const val MAX_SYM_E = 65535
}

data class RepairMeta(
    val gen: Long,  // UInt32
    val k: Int,     // UInt16
    val e: Int,     // UInt16
    val seed: Long, // UInt32
    val mixed: Boolean = false,
    val r: Int = 0
)

data class RecoveredSymbol(
    val gen: Long,
    val idx: Int,
    val payload: ByteArray,
    val reconstructed: Boolean
)

data class FECShortfall(
    val gen: Long,
    val have: Int,
    val k: Int,
    val ageSec: Double,
    val idleSec: Double,
    val unseen: Boolean
)

/** Repair symbol of a `FECBlock`: `seed` (UInt32 in low 32 bits) and `coded` bytes. */
data class FECRepair(
    val seed: Long,
    val coded: ByteArray
)

internal class RepairRow(
    val seed: Long,
    val mixed: Boolean,
    val coded: ByteArray
)

/**
 * Fixed set of sources laid out for incremental GF(256) repair generation & missing-only `m × m`
 * reconstruction, matching `tsubasa/internal/fec/block.go` & `fec.go:873` (`rc.3`) bit-for-bit.
 */
class FECBlock(src: List<ByteArray>) {
    val k: Int = src.size
    val e: Int = run {
        var maxE = 0
        for (s in src) {
            val l = s.size + FECConstants.SYM_LEN_HDR
            if (l > maxE) maxE = l
        }
        maxE
    }
    private val syms = ByteArray(k * e)

    init {
        for (i in 0 until k) {
            val s = src[i]
            val off = i * e
            val len = s.size
            syms[off] = (len ushr 8).toByte()
            syms[off + 1] = len.toByte()
            if (len > 0) {
                System.arraycopy(s, 0, syms, off + FECConstants.SYM_LEN_HDR, len)
            }
        }
    }

    /** Returns a copy of source symbol `i`, used when halving an uncut stripe (`stripe.go:halve`). */
    fun source(i: Int): ByteArray {
        val off = i * e
        val len = ((syms[off].toInt() and 0xFF) shl 8) or (syms[off + 1].toInt() and 0xFF)
        if (len <= 0) return ByteArray(0)
        return syms.copyOfRange(off + FECConstants.SYM_LEN_HDR, off + FECConstants.SYM_LEN_HDR + len)
    }

    /** Generates repair `r` (`repairSeed(0, r)` + `genCoeffsMixed`), matching Go `Block.Repair(r)`. */
    fun repair(r: Int): FECRepair {
        val seed = FECEncoder.repairSeed(0L, r)
        val coeffs = GF256.genCoeffsMixed(seed, k)
        val coded = ByteArray(e)
        for (i in 0 until k) {
            GF256.addMul(coded, 0, syms, i * e, e, coeffs[i].toInt() and 0xFF)
        }
        return FECRepair(seed, coded)
    }

    companion object {
        /**
         * Reconstructs ONLY the missing sources (`have[i] == null`) by selecting `m` linearly
         * independent repairs on the `m` missing columns, subtracting arrived sources from those
         * `m` rows, and running `m × m` Gauss-Jordan elimination (`fec.go:873`).
         */
        fun rebuild(have: Array<ByteArray?>, repairs: List<FECRepair>, e: Int): Map<Int, ByteArray>? {
            val rows = ArrayList<RepairRow>(repairs.size)
            for (i in repairs.indices) {
                val r = repairs[i]
                rows.add(RepairRow(seed = r.seed, mixed = true, coded = r.coded))
            }
            return rebuildRows(have, rows, e)
        }

        internal fun rebuildRows(have: Array<ByteArray?>, reps: List<RepairRow>, e: Int): Map<Int, ByteArray>? {
            var missingCount = 0
            for (p in have) {
                if (p == null) missingCount += 1
            }
            if (missingCount == 0 || reps.size < missingCount) {
                return null
            }
            val missing = IntArray(missingCount)
            var pos = 0
            for (i in have.indices) {
                if (have[i] == null) {
                    missing[pos++] = i
                }
            }
            val m = missingCount
            val picked = ArrayList<RepairRow>(m)
            val a = arrayOfNulls<ByteArray>(m)
            val basis = ArrayList<ByteArray>(m)
            val lead = IntArray(m)

            for (idx in reps.indices) {
                val rp = reps[idx]
                if (rp.coded.size != e) continue
                val c = GF256.coeffsFor(rp.seed, have.size, rp.mixed)
                val row = ByteArray(m)
                for (t in 0 until m) {
                    row[t] = c[missing[t]]
                }
                val red = row.copyOf()
                for (j in 0 until basis.size) {
                    val f = red[lead[j]].toInt() and 0xFF
                    if (f != 0) {
                        GF256.addMul(red, basis[j], f)
                    }
                }
                var col = -1
                for (t in 0 until m) {
                    if (red[t] != 0.toByte()) {
                        col = t
                        break
                    }
                }
                if (col < 0) continue // linearly dependent on already-picked rows
                GF256.scale(red, GF256.inv(red[col].toInt() and 0xFF))
                val curIdx = picked.size
                basis.add(red)
                lead[curIdx] = col
                picked.add(rp)
                a[curIdx] = row
                if (picked.size == m) break
            }
            if (picked.size < m) {
                return null
            }

            val matA = Array(m) { a[it]!! }
            val matB = Array(m) { ByteArray(0) }
            val hdr = ByteArray(FECConstants.SYM_LEN_HDR)
            for (j in 0 until m) {
                val rp = picked[j]
                val c = GF256.coeffsFor(rp.seed, have.size, rp.mixed)
                val rhs = rp.coded.copyOf()
                for (i in have.indices) {
                    val p = have[i] ?: continue
                    val f = c[i].toInt() and 0xFF
                    if (f == 0) continue
                    val plen = p.size
                    hdr[0] = (plen ushr 8).toByte()
                    hdr[1] = plen.toByte()
                    GF256.addMul(rhs, 0, hdr, 0, FECConstants.SYM_LEN_HDR, f)
                    val n = minOf(plen, e - FECConstants.SYM_LEN_HDR)
                    if (n > 0) {
                        GF256.addMul(rhs, FECConstants.SYM_LEN_HDR, p, 0, n, f)
                    }
                }
                matB[j] = rhs
            }

            for (col in 0 until m) {
                var sel = col
                while (matA[sel][col] == 0.toByte()) {
                    sel += 1
                }
                if (sel != col) {
                    val tmpA = matA[col]; matA[col] = matA[sel]; matA[sel] = tmpA
                    val tmpB = matB[col]; matB[col] = matB[sel]; matB[sel] = tmpB
                }
                val inv = GF256.inv(matA[col][col].toInt() and 0xFF)
                GF256.scale(matA[col], inv)
                GF256.scale(matB[col], inv)
                val pivotA = matA[col]
                val pivotB = matB[col]
                for (i in 0 until m) {
                    if (i == col) continue
                    val f = matA[i][col].toInt() and 0xFF
                    if (f != 0) {
                        GF256.addMul(matA[i], pivotA, f)
                        GF256.addMul(matB[i], pivotB, f)
                    }
                }
            }

            val out = HashMap<Int, ByteArray>(m * 2)
            for (t in 0 until m) {
                val bt = matB[t]
                val n = ((bt[0].toInt() and 0xFF) shl 8) or (bt[1].toInt() and 0xFF)
                if (FECConstants.SYM_LEN_HDR + n > bt.size) {
                    return null
                }
                out[missing[t]] = bt.copyOfRange(FECConstants.SYM_LEN_HDR, FECConstants.SYM_LEN_HDR + n)
            }
            return out
        }
    }
}

object FECMath {
    private val LANCZOS = doubleArrayOf(
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7
    )

    internal fun lgamma(xIn: Double): Double {
        val x = xIn - 1.0
        var sum = LANCZOS[0]
        for (i in 1 until LANCZOS.size) {
            sum += LANCZOS[i] / (x + i)
        }
        val t = x + 7.5
        return 0.5 * ln(2.0 * Math.PI) + (x + 0.5) * ln(t) - t + ln(sum)
    }

    fun residualLoss(p: Double, k: Int, r: Int): Double {
        if (k <= 0 || p <= 0.0) return 0.0
        val rr = maxOf(0, r)
        if (p >= 1.0) return 1.0
        val n = k + rr
        val lp = ln(p)
        val lq = ln1p(-p)
        val lgN = lgamma(n + 1.0)
        var s = 0.0
        if (rr + 1 <= n) {
            for (j in (rr + 1)..n) {
                val exponent = lgN - lgamma(j + 1.0) - lgamma(n - j + 1.0) + j * lp + (n - j) * lq
                s += exp(exponent) * j
            }
        }
        return s / n.toDouble()
    }

    fun repairsFor(p: Double, k: Int, target: Double, minR: Int, maxR: Int): Int {
        val hiBound = maxOf(0, maxR)
        val loBound = maxOf(0, minOf(minR, hiBound))
        var lo = loBound
        var hi = hiBound
        while (lo < hi) {
            val mid = lo + (hi - lo) / 2
            if (residualLoss(p, k, mid) <= target) {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        return lo
    }

    fun wilsonUpper(rawP: Double, n: Int, z: Double = 1.645): Double {
        if (n <= 0) return rawP
        val p = minOf(1.0, maxOf(0.0, rawP))
        val nf = n.toDouble()
        val z2 = z * z
        val centre = p + z2 / (2.0 * nf)
        val margin = z * sqrt(p * (1.0 - p) / nf + z2 / (4.0 * nf * nf))
        return minOf(1.0, (centre + margin) / (1.0 + z2 / nf))
    }
}

class FECEncoder {
    private class SealedGen(
        val gen: Long,
        val src: List<ByteArray>,
        val e: Int,
        var nextR: Int,
        val bytes: Int,
        val atNanos: Long
    )

    private var gen: Long = 0L
    private var cur = ArrayList<ByteArray>()
    var mixed: Boolean = false
    private var keepGens = 0
    private var keepBytes = 0
    private var keepAgeNanos = 0L
    private val kept = ArrayDeque<SealedGen>()
    private var keptBytes = 0

    fun setRetention(gens: Int, maxBytes: Int, maxAgeMs: Long) {
        if (gens <= 0) {
            keepGens = 0
            keepBytes = 0
            keepAgeNanos = 0L
            kept.clear()
            keptBytes = 0
            return
        }
        keepGens = gens
        keepBytes = maxBytes
        keepAgeNanos = maxAgeMs * 1_000_000L
        trimKept()
    }

    fun expire() = trimKept()

    val pending: Int get() = cur.size

    fun addSource(payload: ByteArray): Pair<Long, Int> {
        val g = gen
        val idx = cur.size
        cur.add(payload)
        return g to idx
    }

    data class SealResult(val metas: List<RepairMeta>, val coded: List<ByteArray>)

    fun seal(repairsRaw: Int): SealResult {
        val k = cur.size
        if (k == 0) return SealResult(emptyList(), emptyList())
        val n = maxOf(0, repairsRaw)
        val e = symbolSize(cur)

        val metas = ArrayList<RepairMeta>(n)
        val coded = ArrayList<ByteArray>(n)
        if (n > 0) {
            for (r in 0 until n) {
                val (m, c) = encodeRepair(gen, r, cur, e)
                metas.add(m)
                coded.add(c)
            }
        }

        if (keepGens > 0) {
            var total = 0
            for (s in cur) total += s.size
            kept.addLast(SealedGen(gen, cur, e, n, total, System.nanoTime()))
            keptBytes += total
            cur = ArrayList()
            trimKept()
        } else {
            cur.clear()
        }
        gen = (gen + 1L) and 0xFFFF_FFFFL
        return SealResult(metas, coded)
    }

    fun keptSourceCount(targetGen: Long): Int? {
        val sg = findKept(targetGen) ?: return null
        return sg.src.size
    }

    fun moreRepairs(targetGen: Long, countRaw: Int): SealResult {
        trimKept()
        val sg = findKept(targetGen) ?: return SealResult(emptyList(), emptyList())
        val room = sg.src.size + 8 - sg.nextR
        val n = minOf(countRaw, room)
        if (n <= 0) return SealResult(emptyList(), emptyList())

        val metas = ArrayList<RepairMeta>(n)
        val coded = ArrayList<ByteArray>(n)
        for (i in 0 until n) {
            val (m, c) = encodeRepair(sg.gen, sg.nextR, sg.src, sg.e)
            sg.nextR += 1
            metas.add(m)
            coded.add(c)
        }
        return SealResult(metas, coded)
    }

    private fun findKept(targetGen: Long): SealedGen? {
        if (kept.isEmpty()) return null
        val oldest = kept.first()
        val off = (targetGen - oldest.gen) and 0xFFFF_FFFFL
        if (off >= kept.size.toLong()) return null
        val sg = kept[off.toInt()]
        if (keepAgeNanos > 0L && (System.nanoTime() - sg.atNanos) > keepAgeNanos) return null
        return sg
    }

    private fun trimKept() {
        val now = System.nanoTime()
        while (kept.isNotEmpty()) {
            val sg = kept.first()
            val tooMany = kept.size > keepGens
            val tooBig = keepBytes > 0 && keptBytes > keepBytes
            val tooOld = keepAgeNanos > 0L && (now - sg.atNanos) > keepAgeNanos
            if (!tooMany && !tooBig && !tooOld) break
            keptBytes -= sg.bytes
            kept.removeFirst()
        }
    }

    private fun symbolSize(src: List<ByteArray>): Int {
        var e = 0
        for (s in src) {
            val l = s.size + FECConstants.SYM_LEN_HDR
            if (l > e) e = l
        }
        return e
    }

    companion object {
        /**
         * SplitMix64 finalizer (matching Go `internal/fec/fec.go` & Swift `FECEncoder.repairSeed`):
         * eliminates GF(2) arithmetic-progression linear dependence between consecutive repair seeds.
         */
        fun repairSeed(gen: Long, r: Int): Long {
            var z: ULong = ((gen.toULong() and 0xFFFF_FFFFuL) shl 32) or (r.toUInt().toULong() and 0xFFFF_FFFFuL)
            z = (z xor (z shr 33)) * 0xff51afd7ed558ccduL
            z = (z xor (z shr 33)) * 0xc4ceb9fe1a85ec53uL
            z = z xor (z shr 33)
            return (z and 0xFFFF_FFFFuL).toLong()
        }
    }

    private fun encodeRepair(
        g: Long,
        r: Int,
        src: List<ByteArray>,
        e: Int
    ): Pair<RepairMeta, ByteArray> {
        val k = src.size
        val seed = repairSeed(g, r)
        val c = ByteArray(e)
        val coeffs = GF256.coeffsFor(seed, k, mixed)
        for (i in 0 until k) {
            val coeff = coeffs[i].toInt() and 0xFF
            if (coeff == 0) continue
            val s = src[i]
            val sLen = s.size
            c[0] = ((c[0].toInt() and 0xFF) xor GF256.mul(coeff, (sLen ushr 8) and 0xFF)).toByte()
            c[1] = ((c[1].toInt() and 0xFF) xor GF256.mul(coeff, sLen and 0xFF)).toByte()
            if (sLen > 0) {
                GF256.addMul(c, FECConstants.SYM_LEN_HDR, s, 0, sLen, coeff)
            }
        }
        return RepairMeta(g, k, e, seed, mixed, r) to c
    }
}

class FECDecoder(
    maxGensInit: Int = 64,
    maxBytesInit: Int = 6 * 1024 * 1024
) {
    private class GenState(nowNanos: Long) {
        var k = 0
        var e = 0
        var known = false
        val have = HashMap<Int, ByteArray>()
        val repairs = ArrayList<RepairRow>()
        val repairIDs = HashSet<Long>()
        val delivered = HashSet<Int>()
        var bytesHeld = 0
        var solved = false
        var recovered = false
        var counted = false
        var arrived = 0
        val seen = ArrayList<Long>()
        var nRepairs = 0
        var solvedAtNanos = nowNanos
        var openedNanos = nowNanos
        var lastNanos = nowNanos

        fun arrive(idx: Int) {
            val w = idx / 64
            while (seen.size <= w) seen.add(0L)
            val bit = 1L shl (idx % 64)
            if ((seen[w] and bit) == 0L) {
                seen[w] = seen[w] or bit
                arrived += 1
            }
        }

        fun release(): Int {
            val freed = bytesHeld
            bytesHeld = 0
            have.clear()
            repairs.clear()
            repairIDs.clear()
            delivered.clear()
            return freed
        }
    }

    private class RetiredGen(val all: Boolean = false) {
        var k = 0
        val delivered = ArrayList<Long>()

        fun take(idx: Int): Boolean {
            if (all || idx < 0 || (k > 0 && idx >= k)) return false
            val w = idx / 64
            while (delivered.size <= w) delivered.add(0L)
            val bit = 1L shl (idx % 64)
            if ((delivered[w] and bit) != 0L) return false
            delivered[w] = delivered[w] or bit
            return true
        }
    }

    companion object {
        private val RETIRED_SOLVED = RetiredGen(all = true)
        private const val LATE_GRACE_NANOS = 200_000_000L
    }

    private val gens = HashMap<Long, GenState>()
    private val order = ArrayDeque<Long>()
    private var maxGens = if (maxGensInit > 0) maxGensInit else 64
    private var maxBytes = maxBytesInit
    private var heldBytes = 0
    private var maxAgeNanos = 0L

    private val retired = HashMap<Long, RetiredGen>()
    private val retiredList = ArrayDeque<Long>()
    private var newest = 0L
    private var seenAny = false
    private val rebuilt = ArrayDeque<GenState>()

    private val lossLock = ReentrantLock()
    private var lossExp = 0
    private var lossRcv = 0
    private var avgK = 0.0
    private var avgK2 = 0.0

    fun setRetention(maxGens: Int, maxAgeMs: Long, maxBytes: Int? = null) {
        this.maxGens = if (maxGens > 0) maxGens else 64
        this.maxAgeNanos = maxAgeMs * 1_000_000L
        if (maxBytes != null) this.maxBytes = maxBytes
        retireOld(System.nanoTime())
    }

    fun expire() {
        val now = System.nanoTime()
        sweep(now)
        retireOld(now)
    }

    fun newestGen(): Pair<Long, Boolean> = newest to seenAny

    fun loss(): Double = lossLock.withLock {
        if (lossExp <= 0) 0.0 else maxOf(0.0, 1.0 - lossRcv.toDouble() / lossExp.toDouble())
    }

    fun lossSample(): Pair<Double, Int> = lossLock.withLock {
        if (lossExp <= 0) 0.0 to 0
        else maxOf(0.0, 1.0 - lossRcv.toDouble() / lossExp.toDouble()) to lossExp
    }

    fun sourceK(): Double = lossLock.withLock {
        if (avgK <= 0.0) 0.0 else avgK2 / avgK
    }

    fun shortfalls(countMax: Int): List<FECShortfall> {
        if (countMax <= 0 || order.isEmpty()) return emptyList()
        val now = System.nanoTime()
        var low = newest
        for (g in order) {
            if (g < low) low = g
        }
        val span = (4 * maxGens).toLong()
        if (((newest - low) and 0xFFFF_FFFFL) > span) {
            low = (newest - span) and 0xFFFF_FFFFL
        }
        val out = ArrayList<FECShortfall>()
        var g = low
        while (out.size < countMax) {
            val gs = gens[g]
            if (gs != null) {
                if (!gs.solved) {
                    out.add(
                        FECShortfall(
                            gen = g,
                            have = gs.have.size + gs.repairs.size,
                            k = gs.k,
                            ageSec = (now - gs.openedNanos) * 1e-9,
                            idleSec = (now - gs.lastNanos) * 1e-9,
                            unseen = false
                        )
                    )
                }
            } else if (!retired.containsKey(g)) {
                out.add(FECShortfall(g, 0, 0, 0.0, 0.0, true))
            }
            if (g == newest) break
            g = (g + 1L) and 0xFFFF_FFFFL
        }
        return out
    }

    fun addSource(gen: Long, idx: Int, payload: ByteArray): List<RecoveredSymbol> {
        if (idx < 0 || idx >= FECConstants.MAX_GEN_K) return emptyList()
        val now = System.nanoTime()
        sweep(now)
        val gs = openGen(gen, now) ?: run {
            val rg = retired[gen]
            return if (rg != null && rg.take(idx)) {
                listOf(RecoveredSymbol(gen, idx, payload, false))
            } else emptyList()
        }
        if (gs.known && idx >= gs.k) return emptyList()
        if (gs.solved) {
            gs.arrive(idx)
            return emptyList()
        }
        gs.lastNanos = now
        val out = ArrayList<RecoveredSymbol>()
        if (gs.delivered.add(idx)) {
            gs.arrive(idx)
            val stored = payload.copyOf()
            gs.have[idx] = stored
            gs.bytesHeld += stored.size
            heldBytes += stored.size
            out.add(RecoveredSymbol(gen, idx, stored, false))
        }
        out.addAll(trySolve(gen, gs, now))
        if (maxBytes > 0 && heldBytes > maxBytes) retireOld(now)
        return out
    }

    fun addRepair(m: RepairMeta, coded: ByteArray): List<RecoveredSymbol> {
        val k = m.k
        val e = m.e
        if (k <= 0 || k > FECConstants.MAX_GEN_K || e <= 0 || e > FECConstants.MAX_SYM_E || coded.size != e) {
            return emptyList()
        }
        val now = System.nanoTime()
        sweep(now)
        val gs = openGen(m.gen, now) ?: return emptyList()
        if (gs.solved) return emptyList()
        if (gs.known && (k != gs.k || e != gs.e)) return emptyList()
        if (!gs.repairIDs.add(m.seed)) return emptyList()
        if (gs.repairs.size >= k + 8) return emptyList()

        if (!gs.known) observeK(k)
        gs.known = true
        gs.k = k
        gs.e = e

        val it = gs.have.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (entry.key >= k) {
                gs.bytesHeld -= entry.value.size
                heldBytes -= entry.value.size
                it.remove()
            }
        }
        val stored = coded.copyOf()
        gs.repairs.add(RepairRow(m.seed, m.mixed, stored))
        gs.bytesHeld += stored.size
        heldBytes += stored.size
        gs.lastNanos = now

        val out = trySolve(m.gen, gs, now)
        if (maxBytes > 0 && heldBytes > maxBytes) retireOld(now)
        return out
    }

    private fun openGen(g: Long, now: Long): GenState? {
        gens[g]?.let { return it }
        if (retired.containsKey(g)) return null
        val gs = GenState(now)
        gens[g] = gs
        order.addLast(g)
        if (!seenAny || g > newest) {
            newest = g
            seenAny = true
        }
        retireOld(now)
        return gs
    }

    private fun sweep(now: Long) {
        while (rebuilt.isNotEmpty()) {
            val first = rebuilt.first()
            if (now - first.solvedAtNanos < LATE_GRACE_NANOS) break
            finalizeGen(first)
            rebuilt.removeFirst()
        }
    }

    private fun finalizeGen(gs: GenState) {
        if (gs.counted) return
        gs.counted = true
        if (!gs.known) {
            lossLock.withLock {
                val k = (avgK + 0.5).toInt()
                if (k > 0) {
                    val charge = maxOf(k, gs.arrived)
                    lossExp += charge
                    lossRcv += gs.arrived
                    if (lossExp > 4096) {
                        lossExp /= 2
                        lossRcv /= 2
                    }
                }
            }
            return
        }
        lossLock.withLock {
            lossExp += gs.k
            lossRcv += minOf(gs.arrived, gs.k)
            if (lossExp > 4096) {
                lossExp /= 2
                lossRcv /= 2
            }
        }
    }

    private fun observeK(k: Int) {
        val kf = k.toDouble()
        lossLock.withLock {
            if (avgK == 0.0) {
                avgK = kf
                avgK2 = kf * kf
            } else {
                avgK += (kf - avgK) / 64.0
                avgK2 += (kf * kf - avgK2) / 64.0
            }
        }
    }

    private fun retireOld(now: Long) {
        val retiredCap = 4 * maxGens
        while (order.isNotEmpty()) {
            val live = order.size
            val old = order.first()
            val gs = gens[old]
            val stale = maxAgeNanos > 0L && gs != null && (now - gs.openedNanos) > maxAgeNanos
            val overBytes = maxBytes > 0 && heldBytes > maxBytes && live > 1
            if (live <= maxGens && !stale && !overBytes) break
            order.removeFirst()
            if (gs != null) {
                finalizeGen(gs)
                heldBytes = maxOf(0, heldBytes - gs.release())
                gens.remove(old)
            }
            retired[old] = makeRetired(gs)
            retiredList.addLast(old)
            while (retiredList.size > retiredCap) {
                retired.remove(retiredList.removeFirst())
            }
        }
    }

    private fun makeRetired(gs: GenState?): RetiredGen {
        if (gs == null) return RetiredGen()
        if (gs.solved) return RETIRED_SOLVED
        val rg = RetiredGen()
        if (gs.known) rg.k = gs.k
        for (idx in gs.delivered) rg.take(idx)
        return rg
    }

    private fun trySolve(gen: Long, gs: GenState, now: Long): List<RecoveredSymbol> {
        if (!gs.known || gs.solved) return emptyList()
        if (gs.have.size >= gs.k) {
            gs.solved = true
            finalizeGen(gs)
            heldBytes = maxOf(0, heldBytes - gs.release())
            return emptyList()
        }
        if (gs.have.size + gs.repairs.size < gs.k) return emptyList()

        val haveArr = arrayOfNulls<ByteArray>(gs.k)
        for ((idx, payload) in gs.have) {
            if (idx < gs.k) {
                haveArr[idx] = payload
            }
        }
        val sol = FECBlock.rebuildRows(haveArr, gs.repairs, gs.e) ?: return emptyList()
        gs.solved = true
        gs.recovered = true
        gs.nRepairs = gs.repairs.size
        gs.solvedAtNanos = now
        rebuilt.addLast(gs)

        val out = ArrayList<RecoveredSymbol>()
        for (idx in 0 until gs.k) {
            val payload = sol[idx] ?: continue
            if (!gs.delivered.add(idx)) continue
            out.add(RecoveredSymbol(gen, idx, payload, true))
        }
        heldBytes = maxOf(0, heldBytes - gs.release())
        return out
    }
}

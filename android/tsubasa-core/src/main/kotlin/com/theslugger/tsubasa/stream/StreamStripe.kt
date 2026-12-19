package com.theslugger.tsubasa.stream

import com.theslugger.tsubasa.fec.FECBlock
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.fec.FECRepair
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.ln1p
import kotlin.math.sqrt

// MARK: - rc.3 Stripes, LossShare & Receiver Store (bit-exact with `tsubasa/internal/stream/stripe.go`)

internal object StreamStripeConstants {
    const val STRIPE_MIN = StreamWireConstants.STRIPE_MIN         // 64
    const val STRIPE_MAX = StreamWireConstants.STRIPE_MAX         // 256
    const val MAX_STRIPE_SPAN = StreamWireConstants.MAX_STRIPE_SPAN // 1024
    const val STRIPE_QUIET_NANOS = 2_000_000L                     // 2ms
    const val BULK = 0.5
    const val SURE = 0.97
    const val DOUBT = 1.0 - SURE                                  // 0.03
    const val SMALL = 512
    const val CERTAIN = 0.999
    const val MAX_LOSS = 0.8
    const val REPORT_REPEAT = 3
    const val MARK_DELAY_NANOS = 1_000_000_000L                   // 1s

    const val MAX_RECV_SPAN = 1 shl 18                            // 262,144 packet numbers
    const val MAX_RECV_SETS = 1 shl 12                            // 4096 sets

    const val LOSS_SPAN = 512
    const val LOSS_RECENT = 64
    const val LOSS_HINT = 64
}

/**
 * Rolling 512-packet loss estimator with 64-packet 3-sigma regime-change reset,
 * matching `tsubasa/internal/stream/stripe.go:lossShare` bit-for-bit.
 */
internal class LossShare(
    var share: Double = 0.0,
    var seen: Int = 0
) {
    private var recent: Long = 0L
    private var filled: Int = 0
    private var settle: Int = 0

    fun fates(n: Int, lost: Int) {
        if (n <= 0) return
        for (i in 0 until n) {
            fate(lost > 0 && ((i + 1) * lost) / n > (i * lost) / n)
        }
    }

    fun fate(lost: Boolean) {
        val x = if (lost) 1.0 else 0.0
        if (seen < StreamStripeConstants.LOSS_SPAN) {
            seen += 1
        }
        share += (x - share) / seen.toDouble()
        recent = (recent shl 1) or (if (lost) 1L else 0L)
        if (filled < StreamStripeConstants.LOSS_RECENT) {
            filled += 1
        }
        if (filled < StreamStripeConstants.LOSS_RECENT) {
            return
        }
        val late = recent.countOneBits().toDouble() / StreamStripeConstants.LOSS_RECENT.toDouble()
        if (settle > 0) {
            settle -= 1
            if (settle == 0) {
                share = late
                seen = StreamStripeConstants.LOSS_RECENT
            }
            return
        }
        if (seen > StreamStripeConstants.LOSS_RECENT) {
            val minP = 1.0 / StreamStripeConstants.LOSS_RECENT.toDouble()
            val p = share.coerceIn(minP, 1.0 - minP)
            val d = late - share
            if (d * d > 9.0 * p * (1.0 - p) / StreamStripeConstants.LOSS_RECENT.toDouble()) {
                share = late
                seen = StreamStripeConstants.LOSS_RECENT
                settle = StreamStripeConstants.LOSS_RECENT
            }
        }
    }

    fun remember(loss: Double) {
        if (loss > 0.0 && seen == 0) {
            share = minOf(loss, 1.0)
            seen = StreamStripeConstants.LOSS_HINT
        }
    }

    fun sized(margin: Boolean): Double {
        var p = share
        if (margin && seen > 0 && p > 0.0 && p < 1.0) {
            p += sqrt(p * (1.0 - p) / seen.toDouble())
        }
        return minOf(p, StreamStripeConstants.MAX_LOSS)
    }
}

internal object StripeMath {
    /**
     * Probability that a stripe short of `need` half-packet symbols receives enough from
     * `reps` in-flight repairs and `srcs` in-flight member packets under packet loss `p` (`stripe.go:764`).
     */
    fun covered(p: Double, need: Int, srcs: Int, reps: Int): Double {
        if (need <= 0 && srcs == 0) return 1.0
        if (p <= 0.0) {
            return if (reps >= need) 1.0 else 0.0
        }
        if (reps < need) return 0.0
        if (p >= 1.0) return 0.0

        val atLeast = binomRow(reps, 1.0 - p)
        var sum = 0.0
        for (m in reps downTo 0) {
            sum += atLeast[m]
            atLeast[m] = sum
        }
        fun at(m: Int): Double = when {
            m <= 0 -> 1.0
            m > reps -> 0.0
            else -> atLeast[m]
        }
        if (srcs == 0) {
            return at(need)
        }
        var chance = 0.0
        val srcLost = binomRow(srcs, p)
        for (y in srcLost.indices) {
            val py = srcLost[y]
            if (py > 0.0) {
                chance += py * at(need + 2 * y)
            }
        }
        return chance
    }

    /** Mode-outward binomial PMF preventing underflow on long rows (`stripe.go:808`). */
    fun binomRow(n: Int, q: Double): DoubleArray {
        val row = DoubleArray(n + 1)
        if (n == 0) {
            row[0] = 1.0
            return row
        }
        if (q <= 0.0) {
            row[0] = 1.0
            return row
        }
        if (q >= 1.0) {
            row[n] = 1.0
            return row
        }
        val mode = minOf(n, ((n + 1).toDouble() * q).toInt())
        fun lg(x: Int): Double = FECMath.lgamma(x.toDouble() + 1.0)
        row[mode] = exp(
            lg(n) - lg(mode) - lg(n - mode) +
                mode.toDouble() * ln(q) +
                (n - mode).toDouble() * ln1p(-q)
        )
        val odds = q / (1.0 - q)
        for (i in mode until n) {
            row[i + 1] = row[i] * (n - i).toDouble() / (i + 1).toDouble() * odds
        }
        for (i in mode downTo 1) {
            row[i - 1] = row[i] * i.toDouble() / (n - i + 1).toDouble() / odds
        }
        return row
    }
}

/** Sender-side stripe state (`stripe.go:300`). */
internal class SendStripe(val first: Long) {
    var span: Long = 0L
    var k: Int = 0
    var members: ArrayList<StreamConn.SentPacket> = ArrayList()
    var size: Int = 0
    var reps: ArrayList<StreamConn.SentPacket> = ArrayList()
    var heard: Int = 0
    var closed: Boolean = false
    var done: Boolean = false
    var touched: Boolean = false

    var block: FECBlock? = null
    var nextR: Int = 0

    var fly: Int = 0
    var must: Int = 0
    var repFly: Int = 0
    var got: Int = 0
    var repGot: Int = 0

    var aim: Double = 0.0
    var ahead: Boolean = false
    var poke: Int = 0
    var queued: Boolean = false
    var tail: Boolean = false

    var burstRate: Double = 0.0

    fun missing(): Int = maxOf(k - fly - got, 0)

    fun need(): Int = 2 * missing() - repGot

    fun sure(): Double =
        if (size <= StreamStripeConstants.SMALL) StreamStripeConstants.CERTAIN else StreamStripeConstants.SURE

    fun settled(): Boolean {
        if (!closed || fly > 0) return false
        if (missing() == 0) return true
        return must == 0 && repFly == 0 && aim == 0.0 && poke == 0
    }
}

internal class RecvSlot(
    val got: Boolean,
    var bytes: ByteArray?,
    val first: Long,
    val index: Int
)

/** Receiver-side packet store at and above the peer's watermark (`stripe.go:834`). */
internal class RecvStore(
    private val maxSpan: Int = StreamStripeConstants.MAX_RECV_SPAN
) {
    var base: Long = 0L
        private set
    private val slots = ArrayList<RecvSlot?>()
    private var head: Int = 0
    var held: Int = 0
        internal set

    val trackedCount: Int get() = slots.size - head

    fun advance(w: Long) {
        if (uLE(w, base)) return
        val avail = (slots.size - head).toLong()
        val n = minOf(w - base, avail).toInt()
        for (i in 0 until n) {
            val sl = slots[head + i]
            if (sl != null) {
                held -= (sl.bytes?.size ?: 0)
                slots[head + i] = null
            }
        }
        head += n
        if (head >= slots.size) {
            slots.clear()
            head = 0
        } else if (head >= 256 && head >= slots.size - head) {
            slots.subList(0, head).clear()
            head = 0
        }
        base = w
    }

    fun got(pn: Long): Boolean {
        if (uLT(pn, base)) return true
        val off = pn - base
        val avail = (slots.size - head).toLong()
        return uLT(off, avail) && slots[head + off.toInt()]?.got == true
    }

    fun put(pn: Long, bytes: ByteArray?, first: Long, index: Int): Boolean {
        if (uLT(pn, base)) return true
        val off = pn - base
        if (uGE(off, maxSpan.toLong())) return false
        val idx = off.toInt()
        while (slots.size - head <= idx) {
            slots.add(null)
        }
        val cur = slots[head + idx]
        if (cur == null || !cur.got) {
            slots[head + idx] = RecvSlot(got = true, bytes = bytes, first = first, index = index)
            if (bytes != null) {
                held += bytes.size
            }
        }
        return true
    }

    fun slot(pn: Long): RecvSlot? {
        if (uLT(pn, base)) return null
        val off = pn - base
        val avail = (slots.size - head).toLong()
        if (uGE(off, avail)) return null
        return slots[head + off.toInt()]
    }
}

/** Receiver-side stripe assembly & repairs (`stripe.go:902`). */
internal class RecvSet(val first: Long) {
    var span: Long = 0L
    var k: Int = 0
    var e: Int = 0
    var got: Int = 0
    var whole: Boolean = false
    var repairs: ArrayList<FECRepair> = ArrayList()
}

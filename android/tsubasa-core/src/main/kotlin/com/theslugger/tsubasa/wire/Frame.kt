package com.theslugger.tsubasa.wire

enum class FrameType(val code: Byte) {
    DATA(0x01),
    FRAG(0x02),
    KEEPALIVE(0x03),
    PROBE_REQ(0x04),
    PROBE(0x05),
    SHAPE_CFG(0x06),
    FEC_DATA(0x07),
    FEC_REPAIR(0x08),
    FEC_CFG(0x09),
    ACK(0x0A),
    STATUS(0x0B),
    FEC_DATA_R(0x0C),
    NACK(0x0D),
    KEM(0x0E),
    STREAM(0x0F),
    PORTS(0x10);

    companion object {
        private val byCode = entries.associateBy { it.code }
        fun fromCode(b: Byte): FrameType? = byCode[b]
    }
}

class FrameException(message: String) : Exception(message)

data class ProbeSpec(val size: Int, val count: Int)
data class NackEntry(val gen: Long, val have: Int, val tryNum: Int)

data class AckPayload(
    val path: Int,
    val ctr: Long,
    val packets: Long,
    val bytes: Long,
    val recvAtMicros: Long,
    val holdMicros: Long
)

class ParsedFrame(val type: FrameType) {
    var data: ByteArray = ByteArray(0)
    var seq: Long = 0L // UInt32
    var msgID: Int = 0
    var off: Int = 0
    var total: Int = 0

    var gen: Long = 0L
    var probeSize: Int = 0
    var specs: List<ProbeSpec> = emptyList()
    var winLo: Int = 0
    var winHi: Int = 0
    var maxWire: Int = 0

    var fecGen: Long = 0L
    var fecIdx: Int = 0
    var fecK: Int = 0
    var fecE: Int = 0
    var fecSeed: Long = 0L
    var fecRGen: Long = 0L
    var repair: ByteArray = ByteArray(0)
    var redundancy: Int = 0
    var fecLossQ16: Int = 0
    var fecFlags: Int = 0
    var nacks: List<NackEntry> = emptyList()

    var ack: AckPayload? = null

    var token: Long = 0L // UInt32
    var keep: Int = 0
    var ports: IntArray? = null
    var carry: Int = 0
}

object FrameCodec {
    const val DATA_HDR = 7
    const val FRAG_HDR = 13
    const val PROBE_REQ_HDR = 6
    const val PROBE_HDR = 7
    const val SHAPE_CFG_LEN = 7
    const val FEC_DATA_HDR = 7
    const val FEC_REPAIR_HDR = 13
    const val FEC_CFG_LEN = 5
    const val FEC_CFG_FLAGS_LEN = 6
    const val ACK_LEN = 38
    const val STATUS_LEN = 14
    const val FEC_DATA_R_HDR = 9
    const val EMB_REPAIR_HDR = 12
    const val NACK_HDR = 2
    const val NACK_ENTRY_LEN = 7
    const val KEM_HDR = 9
    const val STREAM_HDR = 7

    const val FEC_CFG_HARQ = 1 shl 0
    const val FEC_CFG_REST = 1 shl 1
    const val FEC_CFG_KEEP = 1 shl 2
    const val FEC_CFG_WIDE = 1 shl 3

    const val KEEP_MOVED = 1
    const val KEEP_IN_PLACE = 2
    const val MAX_PORTS = 64

    fun buildData(data: ByteArray, seq: Long, padTo: Int = 0): ByteArray {
        if (data.size > 0xFFFF) throw FrameException("frame: out of bounds")
        val need = DATA_HDR + data.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.DATA.code
        putBE16(out, 1, data.size)
        putBE32(out, 3, seq)
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, DATA_HDR, data.size)
        return out
    }

    fun buildFrag(
        msgID: Int,
        seq: Long,
        off: Int,
        total: Int,
        data: ByteArray,
        dataOff: Int = 0,
        dataLen: Int = data.size - dataOff,
        padTo: Int = 0
    ): ByteArray {
        if (dataLen > 0xFFFF || off + dataLen > total) throw FrameException("frame: out of bounds")
        val need = FRAG_HDR + dataLen
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.FRAG.code
        putBE16(out, 1, msgID)
        putBE32(out, 3, seq)
        putBE16(out, 7, off)
        putBE16(out, 9, total)
        putBE16(out, 11, dataLen)
        if (dataLen > 0) System.arraycopy(data, dataOff, out, FRAG_HDR, dataLen)
        return out
    }

    fun buildKeepalive(padTo: Int = 1): ByteArray {
        val out = ByteArray(maxOf(1, padTo))
        out[0] = FrameType.KEEPALIVE.code
        return out
    }

    fun buildPortsAsk(carry: Int): ByteArray =
        byteArrayOf(FrameType.PORTS.code, 0, (carry and 0xFF).toByte())

    fun buildPorts(ports: IntArray): ByteArray {
        val n = minOf(ports.size, MAX_PORTS)
        val out = ByteArray(2 + 2 * n)
        out[0] = FrameType.PORTS.code
        out[1] = n.toByte()
        for (i in 0 until n) {
            putBE16(out, 2 + 2 * i, ports[i] and 0xFFFF)
        }
        return out
    }

    fun buildKeepMoved(sid: Long): ByteArray {
        val out = ByteArray(6)
        out[0] = FrameType.KEEPALIVE.code
        out[1] = KEEP_MOVED.toByte()
        putBE32(out, 2, sid)
        return out
    }

    fun buildKeepInPlace(datagram: ByteArray): ByteArray {
        if (datagram.size > 0xFFFF) throw FrameException("frame: out of bounds")
        val out = ByteArray(4 + datagram.size)
        out[0] = FrameType.KEEPALIVE.code
        out[1] = KEEP_IN_PLACE.toByte()
        putBE16(out, 2, datagram.size)
        if (datagram.isNotEmpty()) System.arraycopy(datagram, 0, out, 4, datagram.size)
        return out
    }

    fun buildProbeReq(gen: Long, specs: List<ProbeSpec>, padTo: Int = 0): ByteArray {
        if (specs.size > 255) throw FrameException("frame: out of bounds")
        val need = PROBE_REQ_HDR + 3 * specs.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.PROBE_REQ.code
        putBE32(out, 1, gen)
        out[5] = specs.size.toByte()
        for (i in specs.indices) {
            val o = PROBE_REQ_HDR + 3 * i
            putBE16(out, o, specs[i].size)
            out[o + 2] = specs[i].count.toByte()
        }
        return out
    }

    fun buildProbe(gen: Long, size: Int, padTo: Int = 0): ByteArray {
        val out = ByteArray(maxOf(padTo, PROBE_HDR))
        out[0] = FrameType.PROBE.code
        putBE32(out, 1, gen)
        putBE16(out, 5, size)
        return out
    }

    fun buildShapeCfg(winLo: Int, winHi: Int, maxWire: Int, padTo: Int = 0): ByteArray {
        val out = ByteArray(maxOf(padTo, SHAPE_CFG_LEN))
        out[0] = FrameType.SHAPE_CFG.code
        putBE16(out, 1, winLo)
        putBE16(out, 3, winHi)
        putBE16(out, 5, maxWire)
        return out
    }

    fun buildFecData(gen: Long, idx: Int, inner: ByteArray): ByteArray {
        val out = ByteArray(FEC_DATA_HDR + inner.size)
        out[0] = FrameType.FEC_DATA.code
        putBE32(out, 1, gen)
        putBE16(out, 5, idx)
        if (inner.isNotEmpty()) System.arraycopy(inner, 0, out, FEC_DATA_HDR, inner.size)
        return out
    }

    fun buildFecRepair(
        gen: Long,
        k: Int,
        e: Int,
        seed: Long,
        coded: ByteArray,
        padTo: Int = 0
    ): ByteArray {
        val need = FEC_REPAIR_HDR + coded.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.FEC_REPAIR.code
        putBE32(out, 1, gen)
        putBE16(out, 5, k)
        putBE16(out, 7, e)
        putBE32(out, 9, seed)
        if (coded.isNotEmpty()) System.arraycopy(coded, 0, out, FEC_REPAIR_HDR, coded.size)
        return out
    }

    fun buildFecDataR(
        gen: Long,
        idx: Int,
        inner: ByteArray,
        rGen: Long,
        rK: Int,
        rE: Int,
        rSeed: Long,
        coded: ByteArray,
        padTo: Int = 0
    ): ByteArray {
        if (inner.size > 0xFFFF || coded.size != rE) throw FrameException("frame: out of bounds")
        val off = FEC_DATA_R_HDR + inner.size
        val need = off + EMB_REPAIR_HDR + coded.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.FEC_DATA_R.code
        putBE32(out, 1, gen)
        putBE16(out, 5, idx)
        putBE16(out, 7, inner.size)
        if (inner.isNotEmpty()) System.arraycopy(inner, 0, out, FEC_DATA_R_HDR, inner.size)
        putBE32(out, off, rGen)
        putBE16(out, off + 4, rK)
        putBE16(out, off + 6, rE)
        putBE32(out, off + 8, rSeed)
        if (coded.isNotEmpty()) System.arraycopy(coded, 0, out, off + EMB_REPAIR_HDR, coded.size)
        return out
    }

    fun buildAck(a: AckPayload, padTo: Int = 0): ByteArray {
        val out = ByteArray(maxOf(padTo, ACK_LEN))
        out[0] = FrameType.ACK.code
        out[1] = a.path.toByte()
        putBE64(out, 2, a.ctr)
        putBE64(out, 10, a.packets)
        putBE64(out, 18, a.bytes)
        putBE64(out, 26, a.recvAtMicros)
        putBE32(out, 34, a.holdMicros)
        return out
    }

    fun buildFecCfg(redundancy: Int, lossQ16: Int, flags: Int, padTo: Int = 0): ByteArray {
        val out = ByteArray(maxOf(padTo, FEC_CFG_FLAGS_LEN))
        out[0] = FrameType.FEC_CFG.code
        putBE16(out, 1, redundancy)
        putBE16(out, 3, lossQ16)
        out[5] = flags.toByte()
        return out
    }

    fun buildNack(entries: List<NackEntry>, padTo: Int = 0): ByteArray {
        if (entries.size > 255) throw FrameException("frame: out of bounds")
        val need = NACK_HDR + NACK_ENTRY_LEN * entries.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.NACK.code
        out[1] = entries.size.toByte()
        for (i in entries.indices) {
            val o = NACK_HDR + NACK_ENTRY_LEN * i
            putBE32(out, o, entries[i].gen)
            putBE16(out, o + 4, entries[i].have)
            out[o + 6] = entries[i].tryNum.toByte()
        }
        return out
    }

    fun buildStream(token: Long, data: ByteArray, padTo: Int = 0): ByteArray {
        if (data.size > 0xFFFF) throw FrameException("frame: out of bounds")
        val need = STREAM_HDR + data.size
        val out = ByteArray(maxOf(padTo, need))
        out[0] = FrameType.STREAM.code
        putBE16(out, 1, data.size)
        putBE32(out, 3, token)
        if (data.isNotEmpty()) System.arraycopy(data, 0, out, STREAM_HDR, data.size)
        return out
    }

    fun parse(plain: ByteArray): ParsedFrame {
        val count = plain.size
        if (count < 1) throw FrameException("frame: truncated")
        val ft = FrameType.fromCode(plain[0])
            ?: throw FrameException("frame: unknown type 0x%02x".format(plain[0].toInt() and 0xFF))

        return when (ft) {
            FrameType.DATA -> {
                if (count < DATA_HDR) throw FrameException("frame: truncated")
                val n = readBE16(plain, 1)
                if (DATA_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.DATA).apply {
                    seq = readBE32(plain, 3)
                    data = plain.copyOfRange(DATA_HDR, DATA_HDR + n)
                }
            }
            FrameType.FRAG -> {
                if (count < FRAG_HDR) throw FrameException("frame: truncated")
                val msgID = readBE16(plain, 1)
                val seq = readBE32(plain, 3)
                val off = readBE16(plain, 7)
                val total = readBE16(plain, 9)
                val n = readBE16(plain, 11)
                if (FRAG_HDR + n > count || off + n > total) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.FRAG).apply {
                    this.msgID = msgID
                    this.seq = seq
                    this.off = off
                    this.total = total
                    this.data = plain.copyOfRange(FRAG_HDR, FRAG_HDR + n)
                }
            }
            FrameType.KEEPALIVE -> ParsedFrame(FrameType.KEEPALIVE).apply {
                if (count >= 6 && (plain[1].toInt() and 0xFF) == KEEP_MOVED) {
                    keep = KEEP_MOVED
                    token = readBE32(plain, 2)
                } else if (count >= 4 && (plain[1].toInt() and 0xFF) == KEEP_IN_PLACE) {
                    val n = readBE16(plain, 2)
                    if (4 + n <= count) {
                        keep = KEEP_IN_PLACE
                        data = plain.copyOfRange(4, 4 + n)
                    }
                }
            }
            FrameType.PROBE_REQ -> {
                if (count < PROBE_REQ_HDR) throw FrameException("frame: truncated")
                val gen = readBE32(plain, 1)
                val n = plain[5].toInt() and 0xFF
                if (PROBE_REQ_HDR + 3 * n > count) throw FrameException("frame: out of bounds")
                val list = ArrayList<ProbeSpec>(n)
                for (i in 0 until n) {
                    val o = PROBE_REQ_HDR + 3 * i
                    list.add(ProbeSpec(readBE16(plain, o), plain[o + 2].toInt() and 0xFF))
                }
                ParsedFrame(FrameType.PROBE_REQ).apply {
                    this.gen = gen
                    this.specs = list
                }
            }
            FrameType.PROBE -> {
                if (count < PROBE_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.PROBE).apply {
                    gen = readBE32(plain, 1)
                    probeSize = readBE16(plain, 5)
                }
            }
            FrameType.SHAPE_CFG -> {
                if (count < SHAPE_CFG_LEN) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.SHAPE_CFG).apply {
                    winLo = readBE16(plain, 1)
                    winHi = readBE16(plain, 3)
                    maxWire = readBE16(plain, 5)
                }
            }
            FrameType.FEC_DATA -> {
                if (count < FEC_DATA_HDR) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.FEC_DATA).apply {
                    fecGen = readBE32(plain, 1)
                    fecIdx = readBE16(plain, 5)
                    data = plain.copyOfRange(FEC_DATA_HDR, count)
                }
            }
            FrameType.FEC_DATA_R -> {
                if (count < FEC_DATA_R_HDR) throw FrameException("frame: truncated")
                val innerLen = readBE16(plain, 7)
                val off = FEC_DATA_R_HDR + innerLen
                if (off + EMB_REPAIR_HDR > count) throw FrameException("frame: out of bounds")
                val rE = readBE16(plain, off + 6)
                if (off + EMB_REPAIR_HDR + rE > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.FEC_DATA_R).apply {
                    fecGen = readBE32(plain, 1)
                    fecIdx = readBE16(plain, 5)
                    data = plain.copyOfRange(FEC_DATA_R_HDR, off)
                    fecRGen = readBE32(plain, off)
                    fecK = readBE16(plain, off + 4)
                    fecE = rE
                    fecSeed = readBE32(plain, off + 8)
                    repair = plain.copyOfRange(off + EMB_REPAIR_HDR, off + EMB_REPAIR_HDR + rE)
                }
            }
            FrameType.FEC_REPAIR -> {
                if (count < FEC_REPAIR_HDR) throw FrameException("frame: truncated")
                val e = readBE16(plain, 7)
                if (FEC_REPAIR_HDR + e > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.FEC_REPAIR).apply {
                    fecGen = readBE32(plain, 1)
                    fecK = readBE16(plain, 5)
                    fecE = e
                    fecSeed = readBE32(plain, 9)
                    data = plain.copyOfRange(FEC_REPAIR_HDR, FEC_REPAIR_HDR + e)
                }
            }
            FrameType.FEC_CFG -> {
                if (count < FEC_CFG_LEN) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.FEC_CFG).apply {
                    redundancy = readBE16(plain, 1)
                    fecLossQ16 = readBE16(plain, 3)
                    if (count >= FEC_CFG_FLAGS_LEN) {
                        fecFlags = plain[5].toInt() and 0xFF
                    }
                }
            }
            FrameType.NACK -> {
                if (count < NACK_HDR) throw FrameException("frame: truncated")
                val n = plain[1].toInt() and 0xFF
                if (NACK_HDR + NACK_ENTRY_LEN * n > count) throw FrameException("frame: out of bounds")
                val list = ArrayList<NackEntry>(n)
                for (i in 0 until n) {
                    val o = NACK_HDR + NACK_ENTRY_LEN * i
                    list.add(NackEntry(readBE32(plain, o), readBE16(plain, o + 4), plain[o + 6].toInt() and 0xFF))
                }
                ParsedFrame(FrameType.NACK).apply { nacks = list }
            }
            FrameType.ACK -> {
                if (count < ACK_LEN) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.ACK).apply {
                    ack = AckPayload(
                        path = plain[1].toInt() and 0xFF,
                        ctr = readBE64(plain, 2),
                        packets = readBE64(plain, 10),
                        bytes = readBE64(plain, 18),
                        recvAtMicros = readBE64(plain, 26),
                        holdMicros = readBE32(plain, 34)
                    )
                }
            }
            FrameType.STATUS -> {
                if (count < STATUS_LEN) throw FrameException("frame: truncated")
                ParsedFrame(FrameType.STATUS)
            }
            FrameType.KEM -> {
                if (count < KEM_HDR) throw FrameException("frame: truncated")
                val n = plain[8].toInt() and 0xFF
                if (KEM_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.KEM)
            }
            FrameType.STREAM -> {
                if (count < STREAM_HDR) throw FrameException("frame: truncated")
                val n = readBE16(plain, 1)
                if (STREAM_HDR + n > count) throw FrameException("frame: out of bounds")
                ParsedFrame(FrameType.STREAM).apply {
                    token = readBE32(plain, 3)
                    data = plain.copyOfRange(STREAM_HDR, STREAM_HDR + n)
                }
            }
            FrameType.PORTS -> {
                if (count < 3) throw FrameException("frame: truncated")
                val n = plain[1].toInt() and 0xFF
                if (n == 0) {
                    ParsedFrame(FrameType.PORTS).apply {
                        carry = plain[2].toInt() and 0xFF
                    }
                } else {
                    if (n > MAX_PORTS || 2 + 2 * n > count) throw FrameException("frame: out of bounds")
                    val arr = IntArray(n) { i -> readBE16(plain, 2 + 2 * i) }
                    ParsedFrame(FrameType.PORTS).apply {
                        ports = arr
                    }
                }
            }
        }
    }

    private fun putBE16(p: ByteArray, off: Int, v: Int) {
        p[off] = (v ushr 8).toByte()
        p[off + 1] = v.toByte()
    }

    private fun putBE32(p: ByteArray, off: Int, v: Long) {
        p[off] = (v ushr 24).toByte()
        p[off + 1] = (v ushr 16).toByte()
        p[off + 2] = (v ushr 8).toByte()
        p[off + 3] = v.toByte()
    }

    private fun putBE64(p: ByteArray, off: Int, v: Long) {
        p[off] = (v ushr 56).toByte()
        p[off + 1] = (v ushr 48).toByte()
        p[off + 2] = (v ushr 40).toByte()
        p[off + 3] = (v ushr 32).toByte()
        p[off + 4] = (v ushr 24).toByte()
        p[off + 5] = (v ushr 16).toByte()
        p[off + 6] = (v ushr 8).toByte()
        p[off + 7] = v.toByte()
    }

    private fun readBE16(d: ByteArray, off: Int): Int =
        ((d[off].toInt() and 0xFF) shl 8) or (d[off + 1].toInt() and 0xFF)

    private fun readBE32(d: ByteArray, off: Int): Long =
        ((d[off].toLong() and 0xFFL) shl 24) or
            ((d[off + 1].toLong() and 0xFFL) shl 16) or
            ((d[off + 2].toLong() and 0xFFL) shl 8) or
            (d[off + 3].toLong() and 0xFFL)

    private fun readBE64(d: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = (v shl 8) or (d[off + i].toLong() and 0xFFL)
        }
        return v
    }
}

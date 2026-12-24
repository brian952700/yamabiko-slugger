// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.routing

/**
 * IPv6 fast-fail responder matching `tsubasa/tun/refuse6.go` (v310.29):
 * - TCPv6 segments receive an immediate RFC 9293 TCP RST (unthrottled).
 * - UDPv6 receives ICMPv6 Type 1 Code 4 (Port Unreachable); other non-TCP IPv6 protocols receive
 *   ICMPv6 Type 1 Code 0 (No Route to Destination), RFC 4443 1280B MTU cap, rate-limited by a
 *   64 pkt/s token bucket (burst 64).
 */
class Refuser6 {
    companion object {
        const val BURST = 64.0
        const val MAX_UNREACHABLE6 = 1280
        private const val IPV6_HDR = 40
        private const val ICMPV6_HDR = 8
        private const val TCP_HDR = 20
        private const val PROTO_TCP = 6
        private const val PROTO_UDP = 17
        private const val PROTO_ICMPV6 = 58
        private const val TCP_FIN = 0x01
        private const val TCP_SYN = 0x02
        private const val TCP_RST = 0x04
        private const val TCP_ACK = 0x10

        /**
         * Builds an RFC 9293 TCPv6 RST for [pkt], or `null` if [pkt] is not a well-formed
         * unicast IPv6 TCP segment or already has RST set.
         */
        fun reset6(pkt: ByteArray): ByteArray? {
            if (pkt.size < IPV6_HDR + TCP_HDR) return null
            if (((pkt[0].toInt() ushr 4) and 0x0F) != 6) return null
            val payloadLen = be16(pkt, 4)
            if (IPV6_HDR + payloadLen != pkt.size) return null
            if ((pkt[6].toInt() and 0xFF) != PROTO_TCP) return null
            if (isMulticast(pkt, 24) || isMulticast(pkt, 8) || isAllZero(pkt, 8, 16)) return null

            val segLen = pkt.size - IPV6_HDR
            val dataOff = ((pkt[IPV6_HDR + 12].toInt() ushr 4) and 0x0F) * 4
            val flags = pkt[IPV6_HDR + 13].toInt() and 0xFF
            if (dataOff < TCP_HDR || dataOff > segLen || (flags and TCP_RST) != 0) return null

            val out = ByteArray(IPV6_HDR + TCP_HDR)
            out[0] = 0x60.toByte()
            putBE16(out, 4, TCP_HDR)
            out[6] = PROTO_TCP.toByte()
            out[7] = 64.toByte()
            System.arraycopy(pkt, 24, out, 8, 16)  // src = original dst
            System.arraycopy(pkt, 8, out, 24, 16)  // dst = original src

            // Swap ports
            out[IPV6_HDR] = pkt[IPV6_HDR + 2]
            out[IPV6_HDR + 1] = pkt[IPV6_HDR + 3]
            out[IPV6_HDR + 2] = pkt[IPV6_HDR]
            out[IPV6_HDR + 3] = pkt[IPV6_HDR + 1]

            if ((flags and TCP_ACK) != 0) {
                System.arraycopy(pkt, IPV6_HDR + 8, out, IPV6_HDR + 4, 4)
                out[IPV6_HDR + 13] = TCP_RST.toByte()
            } else {
                var n = (segLen - dataOff).toLong()
                if ((flags and TCP_SYN) != 0) n += 1L
                if ((flags and TCP_FIN) != 0) n += 1L
                val ackNum = (be32(pkt, IPV6_HDR + 4) + n) and 0xFFFF_FFFFL
                putBE32(out, IPV6_HDR + 8, ackNum)
                out[IPV6_HDR + 13] = (TCP_RST or TCP_ACK).toByte()
            }
            out[IPV6_HDR + 12] = ((TCP_HDR / 4) shl 4).toByte()

            var sum = sum16(out, 8, 32, 0L) + TCP_HDR.toLong() + PROTO_TCP.toLong()
            sum = sum16(out, IPV6_HDR, TCP_HDR, sum)
            putBE16(out, IPV6_HDR + 16, fold(sum))
            return out
        }

        /**
         * Builds an RFC 4443 ICMPv6 Destination Unreachable (Type 1; Code 4 for UDP, Code 0 otherwise),
         * or `null` if [pkt] is malformed, multicast/unspecified, or an ICMPv6 error itself.
         */
        fun unreachable6(pkt: ByteArray): ByteArray? {
            if (pkt.size < IPV6_HDR) return null
            if (((pkt[0].toInt() ushr 4) and 0x0F) != 6) return null
            val payloadLen = be16(pkt, 4)
            if (IPV6_HDR + payloadLen != pkt.size) return null
            if (isMulticast(pkt, 24) || isMulticast(pkt, 8) || isAllZero(pkt, 8, 16)) return null
            val nextHdr = pkt[6].toInt() and 0xFF
            if (nextHdr == PROTO_ICMPV6 && pkt.size > IPV6_HDR && (pkt[IPV6_HDR].toInt() and 0xFF) < 128) {
                return null
            }

            val quoteLen = minOf(pkt.size, MAX_UNREACHABLE6 - IPV6_HDR - ICMPV6_HDR)
            val icmpLen = ICMPV6_HDR + quoteLen
            val out = ByteArray(IPV6_HDR + icmpLen)
            out[0] = 0x60.toByte()
            putBE16(out, 4, icmpLen)
            out[6] = PROTO_ICMPV6.toByte()
            out[7] = 64.toByte()
            System.arraycopy(pkt, 24, out, 8, 16)
            System.arraycopy(pkt, 8, out, 24, 16)

            out[IPV6_HDR] = 1.toByte() // Destination Unreachable
            out[IPV6_HDR + 1] = if (nextHdr == PROTO_UDP) 4.toByte() else 0.toByte()
            System.arraycopy(pkt, 0, out, IPV6_HDR + ICMPV6_HDR, quoteLen)

            var sum = sum16(out, 8, 32, 0L) + icmpLen.toLong() + PROTO_ICMPV6.toLong()
            sum = sum16(out, IPV6_HDR, icmpLen, sum)
            putBE16(out, IPV6_HDR + 2, fold(sum))
            return out
        }

        private fun isMulticast(pkt: ByteArray, off: Int): Boolean =
            (pkt[off].toInt() and 0xFF) == 0xFF

        private fun isAllZero(pkt: ByteArray, off: Int, len: Int): Boolean {
            for (i in 0 until len) {
                if (pkt[off + i] != 0.toByte()) return false
            }
            return true
        }

        private fun sum16(b: ByteArray, off: Int, len: Int, init: Long): Long {
            var s = init
            var i = 0
            while (i + 1 < len) {
                val hi = b[off + i].toLong() and 0xFFL
                val lo = b[off + i + 1].toLong() and 0xFFL
                s += (hi shl 8) or lo
                i += 2
            }
            if (i < len) {
                s += (b[off + i].toLong() and 0xFFL) shl 8
            }
            return s
        }

        private fun fold(sum: Long): Int {
            var s = sum
            while ((s ushr 16) != 0L) {
                s = (s and 0xFFFFL) + (s ushr 16)
            }
            return (s.inv() and 0xFFFFL).toInt()
        }

        private fun be16(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

        private fun be32(b: ByteArray, off: Int): Long =
            ((b[off].toLong() and 0xFFL) shl 24) or
                ((b[off + 1].toLong() and 0xFFL) shl 16) or
                ((b[off + 2].toLong() and 0xFFL) shl 8) or
                (b[off + 3].toLong() and 0xFFL)

        private fun putBE16(b: ByteArray, off: Int, v: Int) {
            b[off] = (v ushr 8).toByte()
            b[off + 1] = v.toByte()
        }

        private fun putBE32(b: ByteArray, off: Int, v: Long) {
            b[off] = (v ushr 24).toByte()
            b[off + 1] = (v ushr 16).toByte()
            b[off + 2] = (v ushr 8).toByte()
            b[off + 3] = v.toByte()
        }
    }

    private var tokens: Double = 0.0
    private var lastNanos: Long = 0L
    private var hasLast: Boolean = false

    @Synchronized
    fun refuse(pkt: ByteArray, nowNanos: Long = System.nanoTime()): ByteArray? {
        reset6(pkt)?.let { return it }
        if (!hasLast) {
            tokens = BURST
            hasLast = true
        } else {
            val dtSec = maxOf(0.0, (nowNanos - lastNanos) * 1e-9)
            tokens = minOf(BURST, tokens + BURST * dtSec)
        }
        lastNanos = nowNanos
        val reply = unreachable6(pkt) ?: return null
        if (tokens < 1.0) return null
        tokens -= 1.0
        return reply
    }
}

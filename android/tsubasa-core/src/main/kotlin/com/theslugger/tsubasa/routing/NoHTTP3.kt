// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.routing

/**
 * Stateless RFC 9000 §17.2.1 QUIC Version Negotiation responder (`noHTTP3`), ported from
 * upstream `yamabiko/internal/yamabiko/http3.go`.
 *
 * When TCP goes over streams and `allowHTTP3 == false`, replying to outbound UDP:443 QUIC
 * Initials with a synthetic Version Negotiation packet carrying reserved version `0x1a2a3a4a`
 * (or `0x5a6a7a8a` if the client offered `0x1a2a3a4a`) causes RFC 9000 §6.2 clients/browsers
 * to immediately abandon HTTP/3 and use TCP (carried over Tsubasa BBR streams) without waiting
 * out a 300ms UDP blackhole timeout.
 */
object NoHTTP3 {
    const val RESERVED_VERSION_A: Long = 0x1a2a3a4aL
    const val RESERVED_VERSION_B: Long = 0x5a6a7a8aL

    /**
     * Inspects an outbound raw IPv4 or IPv6 packet from TUN. If it is a UDP:443 QUIC Initial
     * long-header packet (`len >= 1200`, `p[0] & 0xc0 == 0xc0`, `version != 0`, `dcidLen in 8..20`,
     * `scidLen <= 20`), returns the synthesized inbound Version Negotiation IP packet ready to
     * inject back into TUN; otherwise returns `null`.
     */
    fun refuse(pkt: ByteArray): ByteArray? {
        if (pkt.isEmpty()) return null
        val version = (pkt[0].toInt() ushr 4) and 0x0F
        val head: Int
        when (version) {
            4 -> {
                if (pkt.size < 20 || (pkt[9].toInt() and 0xFF) != 17) return null
                val ihl = (pkt[0].toInt() and 0x0F) * 4
                if (ihl < 20) return null
                // Ignore non-zero IPv4 fragment offset (keep MF bit check consistent with upstream &0x1fff)
                val frag = ((pkt[6].toInt() and 0x1F) shl 8) or (pkt[7].toInt() and 0xFF)
                if (frag != 0) return null
                head = ihl
            }
            6 -> {
                if (pkt.size < 40 || (pkt[6].toInt() and 0xFF) != 17) return null
                head = 40
            }
            else -> return null
        }

        if (pkt.size < head + 8) return null
        val srcPort = ((pkt[head].toInt() and 0xFF) shl 8) or (pkt[head + 1].toInt() and 0xFF)
        val dstPort = ((pkt[head + 2].toInt() and 0xFF) shl 8) or (pkt[head + 3].toInt() and 0xFF)
        if (dstPort != 443) return null

        val pOff = head + 8
        val pLen = pkt.size - pOff
        // RFC 9000 §14.1, §7.2: long header, non-zero version, >= 1200B payload, DCID 8..20 bytes
        if (pLen < 1200) return null
        val first = pkt[pOff].toInt() and 0xFF
        if ((first and 0xc0) != 0xc0) return null
        val clientVer = readBE32(pkt, pOff + 1)
        if (clientVer == 0L) return null
        val dcidLen = pkt[pOff + 5].toInt() and 0xFF
        if (dcidLen < 8 || dcidLen > 20) return null
        val scidLenOff = pOff + 6 + dcidLen
        if (scidLenOff >= pkt.size) return null
        val scidLen = pkt[scidLenOff].toInt() and 0xFF
        if (scidLen > 20 || scidLenOff + 1 + scidLen > pkt.size) return null

        val none = if (clientVer == RESERVED_VERSION_A) RESERVED_VERSION_B else RESERVED_VERSION_A
        val ipHdrLen = if (version == 6) 40 else 20
        val udpPayloadLen = 1 + 4 + 1 + scidLen + 1 + dcidLen + 4
        val udpLen = 8 + udpPayloadLen
        val totalLen = ipHdrLen + udpLen
        val out = ByteArray(totalLen)

        if (version == 6) {
            out[0] = 0x60
            out[4] = ((udpLen ushr 8) and 0xFF).toByte()
            out[5] = (udpLen and 0xFF).toByte()
            out[6] = 17 // UDP
            out[7] = 64 // Hop limit
            // Swap src/dst IPv6 addresses
            System.arraycopy(pkt, 24, out, 8, 16)
            System.arraycopy(pkt, 8, out, 24, 16)
        } else {
            out[0] = 0x45
            out[2] = ((totalLen ushr 8) and 0xFF).toByte()
            out[3] = (totalLen and 0xFF).toByte()
            out[8] = 64 // TTL
            out[9] = 17 // UDP
            // Swap src/dst IPv4 addresses
            System.arraycopy(pkt, 16, out, 12, 4)
            System.arraycopy(pkt, 12, out, 16, 4)
            val ipCs = onesSum(out, 0, 20, 0L)
            out[10] = ((ipCs ushr 8) and 0xFF).toByte()
            out[11] = (ipCs and 0xFF).toByte()
        }

        // UDP header (swap ports)
        var o = ipHdrLen
        out[o] = ((dstPort ushr 8) and 0xFF).toByte()
        out[o + 1] = (dstPort and 0xFF).toByte()
        out[o + 2] = ((srcPort ushr 8) and 0xFF).toByte()
        out[o + 3] = (srcPort and 0xFF).toByte()
        out[o + 4] = ((udpLen ushr 8) and 0xFF).toByte()
        out[o + 5] = (udpLen and 0xFF).toByte()
        // out[o+6..o+7] checksum filled below
        o += 8

        // QUIC Version Negotiation payload:
        // [0xc0][version=0x00000000][dcidLen=scidLen][scid][scidLen=dcidLen][dcid][reservedVersion]
        out[o++] = 0xc0.toByte()
        o += 4 // version = 0
        out[o++] = scidLen.toByte()
        if (scidLen > 0) {
            System.arraycopy(pkt, scidLenOff + 1, out, o, scidLen)
            o += scidLen
        }
        out[o++] = dcidLen.toByte()
        System.arraycopy(pkt, pOff + 6, out, o, dcidLen)
        o += dcidLen
        out[o++] = ((none ushr 24) and 0xFFL).toByte()
        out[o++] = ((none ushr 16) and 0xFFL).toByte()
        out[o++] = ((none ushr 8) and 0xFFL).toByte()
        out[o] = (none and 0xFFL).toByte()

        // UDP checksum covering IP pseudo-header (addresses sit right before UDP header) + UDP datagram
        val addrBytes = if (version == 6) 32 else 8
        var sum = onesSum(out, ipHdrLen - addrBytes, addrBytes + udpLen, udpLen.toLong() + 17L)
        if (sum == 0) sum = 0xFFFF
        out[ipHdrLen + 6] = ((sum ushr 8) and 0xFF).toByte()
        out[ipHdrLen + 7] = (sum and 0xFF).toByte()

        return out
    }

    private fun readBE32(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    private fun onesSum(buf: ByteArray, offset: Int, length: Int, initial: Long): Int {
        var s = initial
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            s += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) {
            s += ((buf[i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((s ushr 16) != 0L) {
            s = (s and 0xFFFFL) + (s ushr 16)
        }
        return (s.inv() and 0xFFFFL).toInt()
    }
}

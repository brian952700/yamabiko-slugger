// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.routing

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.random.Random

/**
 * Pure Kotlin Layer-3 UDP:53 Smart-DNS interceptor for Android `VpnService` Rule Mode,
 * 1:1 parity with Swift `PacketDNSInterceptor`.
 */
class PacketDNSInterceptor(
    virtualDNS: String,
    remoteDNS: String = "1.1.1.1",
    domesticDNS: List<String> = SplitRules.domesticDNSServers,
    private val suppressHTTPSSVCB: Boolean = true,
    private val strictPrivacyDNS: Boolean = false,
    private val udpProtector: ((DatagramSocket) -> Boolean)? = null,
    private val sendToTunnel: (ByteArray) -> Unit,
    private val deliverToTUN: (List<ByteArray>) -> Unit
) {
    private data class CacheKey(val qname: String, val qtype: Int)
    private data class CacheEntry(val dnsPayload: ByteArray, val expiresAtNanos: Long)
    private data class PendingKey(val srcIP: Long, val srcPort: Int, val txID: Int)

    private class PendingQuery(
        val key: PendingKey,
        val qname: String,
        val qtype: Int,
        val createdAtNanos: Long = System.nanoTime()
    ) {
        var resolved = false
        var domesticFinished = false
        var bufferedRemoteDNS: ByteArray? = null
    }

    private val virtualDNSIP: Long = SplitRules.parseIPv4HostOrder(virtualDNS) ?: 0x0A09_00FEL
    private val remoteDNSIP: Long = SplitRules.parseIPv4HostOrder(remoteDNS) ?: 0x0101_0101L
    private val domesticDNSAddrs: List<InetAddress> = domesticDNS.mapNotNull {
        try { InetAddress.getByName(it) } catch (_: Exception) { null }
    }.ifEmpty {
        listOf(InetAddress.getByName("223.5.5.5"), InetAddress.getByName("119.29.29.29"))
    }

    private val lock = ReentrantLock()
    private var stopped = false
    private val cache = HashMap<CacheKey, CacheEntry>()
    private val pending = HashMap<PendingKey, PendingQuery>()

    private val dnsExec = Executors.newCachedThreadPool { r ->
        Thread(r, "yamabiko-smartdns").apply { isDaemon = true }
    }
    private val timerExec: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "yamabiko-smartdns-tmr").apply { isDaemon = true }
    }

    fun stop() {
        lock.withLock {
            stopped = true
            pending.clear()
            cache.clear()
        }
        dnsExec.shutdownNow()
        timerExec.shutdownNow()
    }

    /** Returns `true` if the packet was intercepted (handled as virtual DNS); `false` if it should go to tunnel. */
    fun interceptOutboundSingle(pkt: ByteArray): Boolean {
        if (lock.withLock { stopped }) return false
        if (!isVirtualDNSQuery(pkt)) return false
        handleOutboundDNS(pkt)
        return true
    }

    /** Filters inbound packets from `TsubasaEngine`: rewrites matching remote DNS replies and drops duplicates. */
    fun interceptInbound(packets: List<ByteArray>): List<ByteArray> {
        if (lock.withLock { stopped }) return packets
        val out = ArrayList<ByteArray>(packets.size)
        for (pkt in packets) {
            if (!isRemoteDNSReply(pkt)) {
                out.add(pkt)
                continue
            }
            val rewritten = handleInboundRemoteDNS(pkt)
            if (rewritten != null) out.add(rewritten)
        }
        return out
    }

    private fun isVirtualDNSQuery(pkt: ByteArray): Boolean {
        if (pkt.size < 40) return false
        if (((pkt[0].toInt() ushr 4) and 0x0F) != 4) return false
        if ((pkt[9].toInt() and 0xFF) != 17) return false
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || pkt.size < ihl + 20) return false
        val dstIP = readU32(pkt, 16)
        if (dstIP != virtualDNSIP) return false
        val dstPort = readU16(pkt, ihl + 2)
        return dstPort == 53
    }

    private fun isRemoteDNSReply(pkt: ByteArray): Boolean {
        if (pkt.size < 40) return false
        if (((pkt[0].toInt() ushr 4) and 0x0F) != 4) return false
        if ((pkt[9].toInt() and 0xFF) != 17) return false
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        if (ihl < 20 || pkt.size < ihl + 20) return false
        val srcIP = readU32(pkt, 12)
        if (srcIP != remoteDNSIP) return false
        val srcPort = readU16(pkt, ihl)
        return srcPort == 53
    }

    private fun handleOutboundDNS(pkt: ByteArray) {
        val parsed = parseIPv4UDP(pkt) ?: return
        val dns = parsed.payload
        if (dns.size < 12) return
        val txID = readU16(dns, 0)
        val question = parseDNSQuestion(dns)
        if (question == null) {
            forwardInBandToRemote(parsed.srcIP, parsed.srcPort, txID, "", 0, dns, waitForDomestic = false)
            return
        }

        val qname = question.first
        val qtype = question.second

        // Fast synthetic empty NOERROR for AAAA (28), and SVCB (64) / HTTPS (65) when enabled
        // (unified across Apple, Android, and Windows to avoid IPv6 hints & HTTP/3 bypass on IPv4-only VPN).
        if (qtype == 28 || (suppressHTTPSSVCB && (qtype == 64 || qtype == 65))) {
            val empty = buildEmptyNoErrorResponse(dns) ?: return
            deliverToTUN(listOf(buildIPv4UDP(virtualDNSIP, 53, parsed.srcIP, parsed.srcPort, empty)))
            return
        }

        val cKey = CacheKey(qname, qtype)
        val now = System.nanoTime()
        val hit = lock.withLock {
            val e = cache[cKey]
            if (e != null && e.expiresAtNanos > now) e.dnsPayload.copyOf() else null
        }
        if (hit != null) {
            if (hit.size >= 2) {
                hit[0] = ((txID ushr 8) and 0xFF).toByte()
                hit[1] = (txID and 0xFF).toByte()
            }
            deliverToTUN(listOf(buildIPv4UDP(virtualDNSIP, 53, parsed.srcIP, parsed.srcPort, hit)))
            return
        }

        // Known overseas/proxy domain fast-path: route exclusively through encrypted tunnel DNS
        // with zero plaintext domestic UDP:53 query.
        if (SplitRules.matchesProxyDomain(qname)) {
            forwardInBandToRemote(parsed.srcIP, parsed.srcPort, txID, qname, qtype, dns, waitForDomestic = false)
            return
        }

        val isKnownDirect = SplitRules.isDirectDomain(qname)
        val key = PendingKey(parsed.srcIP, parsed.srcPort, txID)

        if (isKnownDirect) {
            try {
                dnsExec.execute {
                    if (lock.withLock { stopped }) return@execute
                    val resp = queryDomesticDNS(dns, timeoutMs = 700)
                    if (resp != null) {
                        cacheResponse(qname, qtype, resp)
                        deliverToTUN(listOf(buildIPv4UDP(virtualDNSIP, 53, parsed.srcIP, parsed.srcPort, resp)))
                    } else {
                        forwardInBandToRemote(parsed.srcIP, parsed.srcPort, txID, qname, qtype, dns, waitForDomestic = false)
                    }
                }
            } catch (_: Exception) {}
            return
        }

        if (strictPrivacyDNS) {
            // Strict Privacy DNS: never send unknown domains to plaintext domestic DNS.
            forwardInBandToRemote(parsed.srcIP, parsed.srcPort, txID, qname, qtype, dns, waitForDomestic = false)
            return
        }

        if (qtype == 1) {
            // Concurrent Smart-DNS race for unknown A queries.
            val pq = forwardInBandToRemote(parsed.srcIP, parsed.srcPort, txID, qname, qtype, dns, waitForDomestic = true)
            try {
                dnsExec.execute {
                    if (lock.withLock { stopped }) return@execute
                    val domResp = queryDomesticDNS(dns, timeoutMs = 450)
                    val acceptDomestic = if (domResp != null) {
                        val (rcode, ips) = extractARecords(domResp)
                        rcode == 0 && ips.isNotEmpty() && ips.all { SplitRules.isDirectPublicIPv4(it) }
                    } else false

                    var toDeliver: ByteArray? = null
                    lock.withLock {
                        if (stopped) return@withLock
                        val cur = pending[key]
                        if (cur !== pq) return@withLock
                        if (cur.resolved) {
                            pending.remove(key)
                            return@withLock
                        }
                        cur.domesticFinished = true
                        if (acceptDomestic && domResp != null) {
                            cur.resolved = true
                            pending.remove(key)
                            toDeliver = domResp
                        } else if (cur.bufferedRemoteDNS != null) {
                            cur.resolved = true
                            val r = cur.bufferedRemoteDNS
                            cur.bufferedRemoteDNS = null
                            pending.remove(key)
                            toDeliver = r
                        }
                    }
                    val finalResp = toDeliver
                    if (finalResp != null) {
                        cacheResponse(qname, qtype, finalResp)
                        deliverToTUN(listOf(buildIPv4UDP(virtualDNSIP, 53, parsed.srcIP, parsed.srcPort, finalResp)))
                    }
                }
            } catch (_: Exception) {}
            return
        }

        forwardInBandToRemote(parsed.srcIP, parsed.srcPort, txID, qname, qtype, dns, waitForDomestic = false)
    }

    private fun forwardInBandToRemote(
        srcIP: Long,
        srcPort: Int,
        txID: Int,
        qname: String,
        qtype: Int,
        dnsPayload: ByteArray,
        waitForDomestic: Boolean
    ): PendingQuery {
        val key = PendingKey(srcIP, srcPort, txID)
        val pq = PendingQuery(key, qname, qtype).apply { domesticFinished = !waitForDomestic }
        lock.withLock {
            if (pending.size > 128) {
                val cutoff = System.nanoTime() - 6_000_000_000L
                pending.entries.removeIf { it.value.createdAtNanos < cutoff }
            }
            pending[key] = pq
        }
        sendToTunnel(buildIPv4UDP(srcIP, srcPort, remoteDNSIP, 53, dnsPayload))
        return pq
    }

    private fun handleInboundRemoteDNS(pkt: ByteArray): ByteArray? {
        val parsed = parseIPv4UDP(pkt) ?: return pkt
        val dns = parsed.payload
        if (dns.size < 12) return pkt
        val txID = readU16(dns, 0)
        val key = PendingKey(parsed.dstIP, parsed.dstPort, txID)

        var deferPq: PendingQuery? = null
        var deliverNow = false
        var qname = ""
        var qtype = 0
        var belongsToUs = false

        lock.withLock {
            val pq = pending[key] ?: return@withLock
            belongsToUs = true
            if (pq.resolved) {
                pending.remove(key)
                return@withLock
            }
            if (pq.domesticFinished) {
                pq.resolved = true
                pending.remove(key)
                deliverNow = true
                qname = pq.qname
                qtype = pq.qtype
            } else {
                pq.bufferedRemoteDNS = dns
                deferPq = pq
            }
        }

        if (!belongsToUs) return pkt
        if (deliverNow) {
            if (qname.isNotEmpty()) cacheResponse(qname, qtype, dns)
            return buildIPv4UDP(virtualDNSIP, 53, parsed.dstIP, parsed.dstPort, dns)
        }
        val pq = deferPq ?: return null
        try {
            timerExec.schedule({
                var sendResp: Triple<ByteArray, String, Int>? = null
                lock.withLock {
                    if (stopped) return@withLock
                    val cur = pending[key]
                    if (cur === pq && !cur.resolved && cur.bufferedRemoteDNS != null) {
                        cur.resolved = true
                        val buf = cur.bufferedRemoteDNS!!
                        cur.bufferedRemoteDNS = null
                        pending.remove(key)
                        sendResp = Triple(buf, cur.qname, cur.qtype)
                    }
                }
                val item = sendResp ?: return@schedule
                if (item.second.isNotEmpty()) cacheResponse(item.second, item.third, item.first)
                deliverToTUN(listOf(buildIPv4UDP(virtualDNSIP, 53, parsed.dstIP, parsed.dstPort, item.first)))
            }, 60L, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {}
        return null
    }

    private fun queryDomesticDNS(query: ByteArray, timeoutMs: Int): ByteArray? {
        for (addr in domesticDNSAddrs) {
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket()
                udpProtector?.invoke(sock)
                sock.soTimeout = timeoutMs
                sock.send(DatagramPacket(query, query.size, addr, 53))
                val buf = ByteArray(1232)
                val rx = DatagramPacket(buf, buf.size)
                sock.receive(rx)
                val n = rx.length
                if (n >= 12 && buf[0] == query[0] && buf[1] == query[1]) {
                    return buf.copyOf(n)
                }
            } catch (_: Exception) {
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
        }
        return null
    }

    private fun cacheResponse(qname: String, qtype: Int, resp: ByteArray) {
        if (resp.size < 12) return
        // Skip caching truncated UDP replies (TC=1, header byte 2 bit 0x02) so resolvers retry cleanly over TCP.
        if ((resp[2].toInt() and 0x02) != 0) return
        val (rcode, _) = extractARecords(resp)
        if (rcode != 0) return
        val ttlSec = extractMinTTL(resp).coerceIn(30, 300)
        val exp = System.nanoTime() + ttlSec * 1_000_000_000L
        lock.withLock {
            if (cache.size >= 512) cache.clear()
            cache[CacheKey(qname, qtype)] = CacheEntry(resp.copyOf(), exp)
        }
    }

    private data class ParsedUDP(
        val srcIP: Long,
        val srcPort: Int,
        val dstIP: Long,
        val dstPort: Int,
        val payload: ByteArray
    )

    companion object {
        private fun readU16(b: ByteArray, off: Int): Int =
            ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

        private fun readU32(b: ByteArray, off: Int): Long =
            ((b[off].toLong() and 0xFF) shl 24) or
                ((b[off + 1].toLong() and 0xFF) shl 16) or
                ((b[off + 2].toLong() and 0xFF) shl 8) or
                (b[off + 3].toLong() and 0xFF)

        private fun parseIPv4UDP(pkt: ByteArray): ParsedUDP? {
            if (pkt.size < 28) return null
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || pkt.size < ihl + 8) return null
            val udpLen = readU16(pkt, ihl + 4)
            if (udpLen < 8 || ihl + udpLen > pkt.size) return null
            return ParsedUDP(
                srcIP = readU32(pkt, 12),
                srcPort = readU16(pkt, ihl),
                dstIP = readU32(pkt, 16),
                dstPort = readU16(pkt, ihl + 2),
                payload = pkt.copyOfRange(ihl + 8, ihl + udpLen)
            )
        }

        fun parseDNSQuestion(dns: ByteArray): Pair<String, Int>? {
            if (dns.size < 17) return null
            if (readU16(dns, 4) < 1) return null
            var idx = 12
            val labels = ArrayList<String>()
            while (idx < dns.size) {
                val len = dns[idx].toInt() and 0xFF
                if (len == 0) {
                    idx += 1
                    break
                }
                if ((len and 0xC0) != 0) return null
                idx += 1
                if (idx + len > dns.size) return null
                labels.add(String(dns, idx, len, Charsets.UTF_8).lowercase())
                idx += len
                if (labels.size > 64) return null
            }
            if (idx + 4 > dns.size) return null
            val qtype = readU16(dns, idx)
            return labels.joinToString(".") to qtype
        }

        fun extractARecords(dns: ByteArray): Pair<Int, List<Long>> {
            if (dns.size < 12) return -1 to emptyList()
            val rcode = dns[3].toInt() and 0x0F
            val qd = readU16(dns, 4)
            val an = readU16(dns, 6)
            var off = 12
            for (i in 0 until qd) {
                val next = skipDNSName(dns, off) ?: return rcode to emptyList()
                if (next + 4 > dns.size) return rcode to emptyList()
                off = next + 4
            }
            val ips = ArrayList<Long>()
            for (i in 0 until an) {
                val nameEnd = skipDNSName(dns, off) ?: break
                if (nameEnd + 10 > dns.size) break
                val rtype = readU16(dns, nameEnd)
                val rclass = readU16(dns, nameEnd + 2)
                val rdLen = readU16(dns, nameEnd + 8)
                val rdStart = nameEnd + 10
                if (rdStart + rdLen > dns.size) break
                if (rtype == 1 && rclass == 1 && rdLen == 4) {
                    ips.add(readU32(dns, rdStart))
                }
                off = rdStart + rdLen
            }
            return rcode to ips
        }

        private fun extractMinTTL(dns: ByteArray): Int {
            if (dns.size < 12) return 60
            val qd = readU16(dns, 4)
            val an = readU16(dns, 6)
            var off = 12
            for (i in 0 until qd) {
                val next = skipDNSName(dns, off) ?: return 60
                if (next + 4 > dns.size) return 60
                off = next + 4
            }
            var minTTL = 120
            var found = false
            for (i in 0 until an) {
                val nameEnd = skipDNSName(dns, off) ?: break
                if (nameEnd + 10 > dns.size) break
                val ttl = readU32(dns, nameEnd + 4).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                val rdLen = readU16(dns, nameEnd + 8)
                if (!found || ttl < minTTL) {
                    minTTL = ttl
                    found = true
                }
                off = nameEnd + 10 + rdLen
            }
            return if (found) minTTL else 60
        }

        private fun skipDNSName(b: ByteArray, start: Int): Int? {
            var i = start
            var jumps = 0
            while (i < b.size) {
                val len = b[i].toInt() and 0xFF
                if (len == 0) return i + 1
                if ((len and 0xC0) == 0xC0) return if (i + 2 <= b.size) i + 2 else null
                i += 1 + len
                jumps += 1
                if (jumps > 128) return null
            }
            return null
        }

        private fun buildEmptyNoErrorResponse(req: ByteArray): ByteArray? {
            if (req.size < 17) return null
            val qEnd = skipDNSName(req, 12) ?: return null
            val total = qEnd + 4
            if (total > req.size) return null
            val resp = ByteArray(total)
            resp[0] = req[0]
            resp[1] = req[1]
            resp[2] = 0x81.toByte()
            resp[3] = 0x80.toByte()
            resp[4] = 0x00
            resp[5] = 0x01
            System.arraycopy(req, 12, resp, 12, total - 12)
            return resp
        }

        fun buildIPv4UDP(srcIP: Long, srcPort: Int, dstIP: Long, dstPort: Int, payload: ByteArray): ByteArray {
            val udpLen = 8 + payload.size
            val totalLen = 20 + udpLen
            val buf = ByteArray(totalLen)
            buf[0] = 0x45
            buf[2] = ((totalLen ushr 8) and 0xFF).toByte()
            buf[3] = (totalLen and 0xFF).toByte()
            val id = Random.nextInt(1, 65535)
            buf[4] = ((id ushr 8) and 0xFF).toByte()
            buf[5] = (id and 0xFF).toByte()
            buf[8] = 64
            buf[9] = 17
            buf[12] = ((srcIP ushr 24) and 0xFF).toByte()
            buf[13] = ((srcIP ushr 16) and 0xFF).toByte()
            buf[14] = ((srcIP ushr 8) and 0xFF).toByte()
            buf[15] = (srcIP and 0xFF).toByte()
            buf[16] = ((dstIP ushr 24) and 0xFF).toByte()
            buf[17] = ((dstIP ushr 16) and 0xFF).toByte()
            buf[18] = ((dstIP ushr 8) and 0xFF).toByte()
            buf[19] = (dstIP and 0xFF).toByte()
            val ipSum = onesComplementChecksum(buf, 0, 20, 0L)
            buf[10] = ((ipSum ushr 8) and 0xFF).toByte()
            buf[11] = (ipSum and 0xFF).toByte()

            buf[20] = ((srcPort ushr 8) and 0xFF).toByte()
            buf[21] = (srcPort and 0xFF).toByte()
            buf[22] = ((dstPort ushr 8) and 0xFF).toByte()
            buf[23] = (dstPort and 0xFF).toByte()
            buf[24] = ((udpLen ushr 8) and 0xFF).toByte()
            buf[25] = (udpLen and 0xFF).toByte()
            System.arraycopy(payload, 0, buf, 28, payload.size)

            var pseudo = 0L
            pseudo += (srcIP ushr 16) and 0xFFFF
            pseudo += srcIP and 0xFFFF
            pseudo += (dstIP ushr 16) and 0xFFFF
            pseudo += dstIP and 0xFFFF
            pseudo += 17L
            pseudo += udpLen.toLong()
            val uSum = onesComplementChecksum(buf, 20, udpLen, pseudo)
            val finalU = if (uSum == 0) 0xFFFF else uSum
            buf[26] = ((finalU ushr 8) and 0xFF).toByte()
            buf[27] = (finalU and 0xFF).toByte()
            return buf
        }

        private fun onesComplementChecksum(buf: ByteArray, offset: Int, length: Int, init: Long): Int {
            var sum = init
            var i = offset
            val end = offset + length
            while (i + 1 < end) {
                sum += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)).toLong()
                i += 2
            }
            if (i < end) {
                sum += ((buf[i].toInt() and 0xFF) shl 8).toLong()
            }
            while ((sum ushr 16) != 0L) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            return (sum.inv() and 0xFFFF).toInt()
        }
    }
}

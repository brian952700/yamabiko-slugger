// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.routing.IPv4CIDR
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.SplitRuleData
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.transport.TunnelConfig
import org.junit.jupiter.api.Test
import java.io.ByteArrayOutputStream
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SecurityAndRoutingTest {

    @Test
    fun tunnelConfigToStringRedactsPskHex() {
        val secretPsk = "deadbeefcafebabe0123456789abcdef0123456789abcdefdeadbeefcafebabe"
        val cfg = TunnelConfig(
            name = "Tokyo-01",
            server = "203.0.113.10:443",
            pskHex = secretPsk,
            tcpSNI = "example.com"
        )
        val str = cfg.toString()
        assertFalse(str.contains(secretPsk), "TunnelConfig.toString() leaked pskHex!")
        assertTrue(str.contains("pskHex=***"), "TunnelConfig.toString() should contain pskHex=***")
        assertTrue(str.contains("Tokyo-01"))
        assertTrue(str.contains("203.0.113.10:443"))
    }

    @Test
    fun ruleUpdateURLsUseGaoyifanChinaOperatorIpMit() {
        assertTrue(SplitRules.ruleUpdateURLs.isNotEmpty())
        for (url in SplitRules.ruleUpdateURLs) {
            assertFalse(url.contains("Loyalsoldier", ignoreCase = true), "Must not reference Loyalsoldier: $url")
            assertTrue(url.contains("gaoyifan/china-operator-ip"), "Expected gaoyifan/china-operator-ip URL: $url")
            assertTrue(url.endsWith("/china.txt"), "Expected china.txt endpoint: $url")
        }
    }

    @Test
    fun matchesProxyDomainCanonical61SuffixesAndBoundaries() {
        assertEquals(61, SplitRules.proxyDomainSuffixes.size)
        val directSet = SplitRuleData.directDomainSuffixes.map { it.lowercase() }.toSet()
        for (d in SplitRules.proxyDomainSuffixes) {
            assertFalse(directSet.contains(d.lowercase()), "Proxy domain $d must not overlap directDomainSuffixes")
            assertTrue(SplitRules.matchesProxyDomain(d), "Exact proxy domain should match: $d")
            assertTrue(SplitRules.matchesProxyDomain("sub.$d"), "Subdomain should match: sub.$d")
            assertTrue(SplitRules.matchesProxyDomain("API.${d.uppercase()}."), "Case/trailing dot should match: $d")
        }

        // Label-boundary safety: suffixes must not match arbitrary string endings
        assertFalse(SplitRules.matchesProxyDomain("notgoogle.com"))
        assertFalse(SplitRules.matchesProxyDomain("myx.com"))
        assertFalse(SplitRules.matchesProxyDomain("fakegithub.com"))
        assertFalse(SplitRules.matchesProxyDomain("www.taobao.com"))
        assertFalse(SplitRules.matchesProxyDomain(""))
        assertFalse(SplitRules.matchesProxyDomain("   "))
    }

    @Test
    fun remoteCidrValidationRejectsPrefixLt8AndPrivateRanges() {
        // Every bundled CIDR must satisfy the safe public CIDR invariant
        assertTrue(SplitRules.allCIDRs.all { SplitRules.isSafeRemoteCIDR(it) })

        // Individual dangerous CIDRs rejected
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(0L, 0)))                                       // 0.0.0.0/0
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(0L, 1)))                                       // 0.0.0.0/1
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("128.0.0.0")!!, 1))) // 128.0.0.0/1
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("2.0.0.0")!!, 7)))   // /7 < /8
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("10.0.0.0")!!, 8)))  // RFC 1918
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("172.16.0.0")!!, 12)))
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("192.168.1.0")!!, 24)))
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("127.0.0.0")!!, 8))) // loopback
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("169.254.0.0")!!, 16))) // link-local
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("100.64.0.0")!!, 10))) // CGNAT
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("192.0.0.0")!!, 8))) // overlaps 192.168/16
        assertFalse(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("224.0.0.0")!!, 4))) // multicast

        // Valid public CN blocks accepted
        assertTrue(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("223.5.5.0")!!, 24)))
        assertTrue(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("114.114.114.0")!!, 24)))
        assertTrue(SplitRules.isSafeRemoteCIDR(IPv4CIDR(SplitRules.parseIPv4HostOrder("1.0.1.0")!!, 24)))

        // Build 2,500 valid public /24 CIDRs under 11.x.y.0/24
        val validLines = buildString {
            var count = 0
            for (b in 0..255) {
                for (c in 0..255) {
                    if (count >= 2500) break
                    append("11.$b.$c.0/24\n")
                    count++
                }
                if (count >= 2500) break
            }
        }

        val ok = SplitRules.parseAndPackCIDRText(validLines)
        assertNotNull(ok)
        assertEquals(2500, ok.second)

        // Injecting prefix < 8 (0.0.0.0/1, 128.0.0.0/1, 0.0.0.0/0, 1.0.0.0/7) must fail-closed -> null
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "0.0.0.0/1\n"))
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "128.0.0.0/1\n"))
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "0.0.0.0/0\n"))
        assertNull(SplitRules.parseAndPackCIDRText(validLines + "1.0.0.0/7\n"))

        // Injecting RFC 1918 / loopback / link-local / CGNAT must strip all private ranges
        val withPrivate = validLines +
            "10.0.0.0/8\n" +
            "172.16.0.0/12\n" +
            "192.168.0.0/16\n" +
            "127.0.0.0/8\n" +
            "169.254.0.0/16\n" +
            "100.64.0.0/10\n"
        val stripped = SplitRules.parseAndPackCIDRText(withPrivate)
        assertNotNull(stripped)
        assertEquals(2500, stripped.second, "All RFC1918/loopback/link-local/CGNAT ranges must be excluded")
    }

    @Test
    fun dnsInterceptorSuppressesSvcbAndHttpsWhenEnabled() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val domesticProbes = AtomicInteger(0)

        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            suppressHTTPSSVCB = true,
            udpProtector = {
                domesticProbes.incrementAndGet()
                true
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )

        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!

            for ((idx, qtype) in listOf(28, 64, 65).withIndex()) {
                val txId = 0x1000 + idx
                val query = buildDnsQuery(txId, "example.com", qtype)
                val pkt = PacketDNSInterceptor.buildIPv4UDP(clientIP, 54000 + idx, vdnsIP, 53, query)
                assertTrue(interceptor.interceptOutboundSingle(pkt))
            }

            assertEquals(0, tunnelOut.size, "AAAA/SVCB/HTTPS must not be forwarded to tunnel when suppressed")
            assertEquals(0, domesticProbes.get(), "AAAA/SVCB/HTTPS must not probe domestic DNS when suppressed")
            assertEquals(3, tunIn.size, "Expected synthetic empty NOERROR replies for AAAA(28), SVCB(64), HTTPS(65)")

            for ((idx, replyPkt) in tunIn.withIndex()) {
                val dns = extractUdpPayload(replyPkt)
                assertEquals(0x1000 + idx, ((dns[0].toInt() and 0xFF) shl 8) or (dns[1].toInt() and 0xFF))
                assertEquals(0, dns[3].toInt() and 0x0F, "Expected RCODE=NOERROR")
                assertEquals(0, ((dns[6].toInt() and 0xFF) shl 8) or (dns[7].toInt() and 0xFF), "Expected ANCOUNT=0")
            }
        } finally {
            interceptor.stop()
        }
    }

    @Test
    fun dnsInterceptorForwardsSvcbAndHttpsWhenSuppressionDisabled() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()

        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            suppressHTTPSSVCB = false,
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )

        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!

            // AAAA (28) still suppressed on IPv4-only VPN
            assertTrue(
                interceptor.interceptOutboundSingle(
                    PacketDNSInterceptor.buildIPv4UDP(clientIP, 54100, vdnsIP, 53, buildDnsQuery(0x2001, "google.com", 28))
                )
            )
            assertEquals(1, tunIn.size)
            assertEquals(0, tunnelOut.size)

            // SVCB (64) and HTTPS (65) forwarded when suppressHTTPSSVCB=false
            assertTrue(
                interceptor.interceptOutboundSingle(
                    PacketDNSInterceptor.buildIPv4UDP(clientIP, 54101, vdnsIP, 53, buildDnsQuery(0x2002, "google.com", 64))
                )
            )
            assertTrue(
                interceptor.interceptOutboundSingle(
                    PacketDNSInterceptor.buildIPv4UDP(clientIP, 54102, vdnsIP, 53, buildDnsQuery(0x2003, "google.com", 65))
                )
            )
            assertEquals(2, tunnelOut.size)
            assertEquals(1, tunIn.size)
        } finally {
            interceptor.stop()
        }
    }

    @Test
    fun dnsInterceptorRoutesProxyDomainsAndStrictPrivacyWithoutDomesticQuery() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()
        val domesticProbes = AtomicInteger(0)

        // Default mode (strictPrivacyDNS = false): proxy domain must skip domestic DNS completely
        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            strictPrivacyDNS = false,
            udpProtector = {
                domesticProbes.incrementAndGet()
                true
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )
        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            val pkt = PacketDNSInterceptor.buildIPv4UDP(
                clientIP, 54200, vdnsIP, 53, buildDnsQuery(0x3001, "api.openai.com", 1)
            )
            assertTrue(interceptor.interceptOutboundSingle(pkt))
            Thread.sleep(60)
            assertEquals(1, tunnelOut.size, "Proxy domain should go straight to tunnel DNS")
            assertEquals(0, domesticProbes.get(), "Proxy domain must NEVER probe plaintext domestic DNS")
        } finally {
            interceptor.stop()
        }

        // Strict Privacy DNS mode (strictPrivacyDNS = true): unknown domain must also skip domestic DNS
        tunnelOut.clear()
        domesticProbes.set(0)
        val strictInterceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            strictPrivacyDNS = true,
            udpProtector = {
                domesticProbes.incrementAndGet()
                true
            },
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )
        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            val pkt = PacketDNSInterceptor.buildIPv4UDP(
                clientIP, 54201, vdnsIP, 53, buildDnsQuery(0x3002, "unknown-sensitive.example", 1)
            )
            assertTrue(strictInterceptor.interceptOutboundSingle(pkt))
            Thread.sleep(60)
            assertEquals(1, tunnelOut.size, "Unknown domain in strictPrivacyDNS must go straight to tunnel DNS")
            assertEquals(0, domesticProbes.get(), "Unknown domain in strictPrivacyDNS must NEVER probe domestic DNS")
        } finally {
            strictInterceptor.stop()
        }
    }

    @Test
    fun dnsInterceptorSkipsCachingTruncatedRepliesAndCachesNormalReplies() {
        val tunnelOut = CopyOnWriteArrayList<ByteArray>()
        val tunIn = CopyOnWriteArrayList<ByteArray>()

        val interceptor = PacketDNSInterceptor(
            virtualDNS = "10.9.0.254",
            remoteDNS = "1.1.1.1",
            sendToTunnel = { tunnelOut.add(it) },
            deliverToTUN = { tunIn.addAll(it) }
        )

        try {
            val clientIP = SplitRules.parseIPv4HostOrder("10.9.0.42")!!
            val vdnsIP = SplitRules.parseIPv4HostOrder("10.9.0.254")!!
            val remoteIP = SplitRules.parseIPv4HostOrder("1.1.1.1")!!

            // 1. Query proxy domain -> forwarded to tunnel
            val q1 = buildDnsQuery(0x4001, "google.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55001, vdnsIP, 53, q1)))
            assertEquals(1, tunnelOut.size)

            // 2. Deliver a TRUNCATED reply (TC=1, header byte 2 = 0x83 -> 0x80 QR | 0x02 TC | 0x01 RD)
            val truncatedReply = buildDnsAReply(0x4001, "google.com", 0x8EFA_BE4EL, ttl = 120, truncated = true)
            val in1 = interceptor.interceptInbound(
                listOf(PacketDNSInterceptor.buildIPv4UDP(remoteIP, 53, clientIP, 55001, truncatedReply))
            )
            assertEquals(1, in1.size, "Truncated reply should still be delivered to client so it retries over TCP")

            // 3. Repeat query for google.com -> MUST NOT hit cache because TC=1 reply was skipped
            val q2 = buildDnsQuery(0x4002, "google.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55002, vdnsIP, 53, q2)))
            assertEquals(2, tunnelOut.size, "TC=1 reply must not be cached; second query must forward to tunnel")
            assertEquals(0, tunIn.size)

            // 4. Now deliver a normal non-truncated reply (TC=0)
            val normalReply = buildDnsAReply(0x4002, "google.com", 0x8EFA_BE4EL, ttl = 120, truncated = false)
            val in2 = interceptor.interceptInbound(
                listOf(PacketDNSInterceptor.buildIPv4UDP(remoteIP, 53, clientIP, 55002, normalReply))
            )
            assertEquals(1, in2.size)

            // 5. Third query for google.com -> MUST hit cache (served directly to TUN, no extra tunnel packet)
            val q3 = buildDnsQuery(0x4003, "google.com", 1)
            assertTrue(interceptor.interceptOutboundSingle(PacketDNSInterceptor.buildIPv4UDP(clientIP, 55003, vdnsIP, 53, q3)))
            assertEquals(2, tunnelOut.size, "Normal TC=0 reply should be cached")
            assertEquals(1, tunIn.size, "Cached reply should be delivered immediately to TUN")
            val cachedDns = extractUdpPayload(tunIn[0])
            assertEquals(0x4003, ((cachedDns[0].toInt() and 0xFF) shl 8) or (cachedDns[1].toInt() and 0xFF))
        } finally {
            interceptor.stop()
        }
    }

    private fun buildDnsQuery(txId: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0
        for (label in domain.split(".")) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS=IN
        return out.toByteArray()
    }

    private fun buildDnsAReply(txId: Int, domain: String, ipv4: Long, ttl: Int, truncated: Boolean): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(if (truncated) 0x83 else 0x81) // QR=1, RD=1, optional TC=1 (0x02)
        out.write(0x80) // RA=1, RCODE=0
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x01) // ANCOUNT=1
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        for (label in domain.split(".")) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
        out.write(0x00); out.write(0x01) // QTYPE=A
        out.write(0x00); out.write(0x01) // QCLASS=IN
        // Answer section: compression pointer to offset 12 (0xC00C)
        out.write(0xC0); out.write(0x0C)
        out.write(0x00); out.write(0x01) // TYPE=A
        out.write(0x00); out.write(0x01) // CLASS=IN
        out.write((ttl ushr 24) and 0xFF)
        out.write((ttl ushr 16) and 0xFF)
        out.write((ttl ushr 8) and 0xFF)
        out.write(ttl and 0xFF)
        out.write(0x00); out.write(0x04) // RDLENGTH=4
        out.write(((ipv4 ushr 24) and 0xFF).toInt())
        out.write(((ipv4 ushr 16) and 0xFF).toInt())
        out.write(((ipv4 ushr 8) and 0xFF).toInt())
        out.write((ipv4 and 0xFF).toInt())
        return out.toByteArray()
    }

    private fun extractUdpPayload(pkt: ByteArray): ByteArray {
        val ihl = (pkt[0].toInt() and 0x0F) * 4
        val udpLen = ((pkt[ihl + 4].toInt() and 0xFF) shl 8) or (pkt[ihl + 5].toInt() and 0xFF)
        return pkt.copyOfRange(ihl + 8, ihl + udpLen)
    }
}

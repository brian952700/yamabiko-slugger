package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.Argon2id
import com.theslugger.tsubasa.crypto.ReplayWindow
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.X25519
import com.theslugger.tsubasa.fec.FECDecoder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.fec.FECMath
import com.theslugger.tsubasa.link.ReorderBuffer
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import com.theslugger.tsubasa.transport.ConfigParsers
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameType
import com.theslugger.tsubasa.wire.NackEntry
import com.theslugger.tsubasa.wire.ProbeSpec
import com.theslugger.tsubasa.wire.Reassembler
import com.theslugger.tsubasa.wire.SizingParams
import com.theslugger.tsubasa.wire.SizingPolicy
import org.junit.jupiter.api.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class TsubasaCoreTest {
    private fun hex(s: String): ByteArray = ConfigParsers.decodeHex(s)!!
    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    @Test
    fun x25519Rfc7748TestVectors() {
        // RFC 7748 Section 6.1 test vector
        val alicePriv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePubExpected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        val bobPriv = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPubExpected = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        val sharedExpected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

        val alicePub = X25519.publicFromPrivate(alicePriv)
        val bobPub = X25519.publicFromPrivate(bobPriv)
        assertEquals(alicePubExpected, toHex(alicePub))
        assertEquals(bobPubExpected, toHex(bobPub))
        assertEquals(sharedExpected, toHex(X25519.sharedSecret(alicePriv, bobPub)))
        assertEquals(sharedExpected, toHex(X25519.sharedSecret(bobPriv, alicePub)))
    }

    @Test
    fun argon2idGoldenVectorsMatchGoAndSwift() {
        val cases = listOf(
            "" to "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b",
            "yamabiko-test-secret" to "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039",
            "你好世界-tsubasa-2026!" to "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878"
        )
        for ((pw, expectedHex) in cases) {
            assertEquals(expectedHex, Argon2id.derivePSKHex(pw), "Mismatch for password: $pw")
        }
    }

    @Test
    fun hkdfObfsAndFecGoldenVectorsMatchGoAndSwift() {
        val psk = hex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")
        val bind = "0123456789abcdef0123456789abcdef".toByteArray(Charsets.UTF_8)
        val hsKey = TsubasaCrypto.handshakeKey(psk, bind).encoded
        assertEquals("e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139", toHex(hsKey))

        val expectedInner = hex("12345678aabbccdd0102030405060708090a")
        val goWrapped = hex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47")
        val obf = Obfuscator(psk, ObfsMode.QUIC)
        assertContentEquals(expectedInner, obf.unwrap(goWrapped))

        val enc = FECEncoder()
        val s0 = "packet-zero-hello".toByteArray(Charsets.UTF_8)
        val s1 = "packet-one-world-longer-payload!".toByteArray(Charsets.UTF_8)
        val s2 = "pkt2".toByteArray(Charsets.UTF_8)
        enc.addSource(s0)
        enc.addSource(s1)
        enc.addSource(s2)
        val sealed = enc.seal(2)
        assertEquals("00e6b2bc4db965742d2b60ba3c9c1cad6c323cde8547db428ad6136d8fde856d80a7", toHex(sealed.coded[0]))
        assertEquals("0099d618a786f1813bf78ef71efe8102afc71e86919cf9e310ec0ad76f8691d7eeb0", toHex(sealed.coded[1]))

        val dec = FECDecoder()
        dec.addSource(0L, 1, s1)
        dec.addRepair(sealed.metas[0], sealed.coded[0])
        val rec = dec.addRepair(sealed.metas[1], sealed.coded[1])
        assertEquals(2, rec.size)
    }

    @Test
    fun obfsAllModesRoundTrip() {
        val psk = TsubasaCrypto.randomBytes(32)
        val payload = byteArrayOf(0x11, 0x22, 0x33, 0x44) + "hello-tsubasa-android".toByteArray()
        for (mode in ObfsMode.entries) {
            val sender = Obfuscator(psk, mode)
            val receiver = Obfuscator(psk, ObfsMode.PLAIN) // mode-agnostic unwrap!
            val wire = sender.wrap(payload)
            assertEquals(payload.size + Obfuscator.OVERHEAD, wire.size)
            when (mode) {
                ObfsMode.QUIC -> assertEquals(0x40, wire[0].toInt() and 0xC0)
                ObfsMode.DTLS -> assertEquals(0x17, wire[0].toInt() and 0xFF)
                ObfsMode.TLS -> assertEquals(0x17, wire[0].toInt() and 0xFF)
                ObfsMode.PLAIN -> {}
            }
            val unwrapped = receiver.unwrap(wire)
            assertNotNull(unwrapped)
            assertContentEquals(payload, unwrapped)
        }
    }

    @Test
    fun frameCodecRoundTrip() {
        val data = FrameCodec.buildData("payload".toByteArray(), seq = 42L, padTo = 64)
        val pData = FrameCodec.parse(data)
        assertEquals(FrameType.DATA, pData.type)
        assertEquals(42L, pData.seq)
        assertContentEquals("payload".toByteArray(), pData.data)

        val shape = FrameCodec.buildShapeCfg(200, 400, 1360)
        val pShape = FrameCodec.parse(shape)
        assertEquals(FrameType.SHAPE_CFG, pShape.type)
        assertEquals(200, pShape.winLo)
        assertEquals(400, pShape.winHi)
        assertEquals(1360, pShape.maxWire)

        val req = FrameCodec.buildProbeReq(7L, listOf(ProbeSpec(64, 3), ProbeSpec(1360, 3)))
        val pReq = FrameCodec.parse(req)
        assertEquals(7L, pReq.gen)
        assertEquals(2, pReq.specs.size)
        assertEquals(1360, pReq.specs[1].size)

        val nack = FrameCodec.buildNack(listOf(NackEntry(99L, 12, 1)))
        val pNack = FrameCodec.parse(nack)
        assertEquals(1, pNack.nacks.size)
        assertEquals(99L, pNack.nacks[0].gen)
    }

    @Test
    fun fecRecoversFourLostSourcesOutOfSixteen() {
        val enc = FECEncoder()
        val dec = FECDecoder()
        val sources = (0 until 16).map { i -> "packet-$i-".repeat(20 + i).toByteArray() }
        val genIdx = sources.map { enc.addSource(it) }
        val sealed = enc.seal(4)
        assertEquals(4, sealed.metas.size)

        // Drop 4 sources (indices 1, 5, 9, 14) and deliver remaining 12 + 4 repairs
        val dropped = setOf(1, 5, 9, 14)
        val recovered = HashMap<Int, ByteArray>()
        for (i in sources.indices) {
            if (i in dropped) continue
            val (g, idx) = genIdx[i]
            for (r in dec.addSource(g, idx, sources[i])) {
                recovered[r.idx] = r.payload
            }
        }
        for (rIdx in sealed.metas.indices) {
            for (r in dec.addRepair(sealed.metas[rIdx], sealed.coded[rIdx])) {
                recovered[r.idx] = r.payload
            }
        }
        assertEquals(16, recovered.size)
        for (i in sources.indices) {
            assertContentEquals(sources[i], recovered[i])
        }
        assertTrue(FECMath.residualLoss(0.10, 16, 4) < 0.02)
    }

    @Test
    fun sizingAndReassemblerAvoidDropWindow() {
        val sp = SizingParams(
            overhead = 45,
            dataHdr = FrameCodec.DATA_HDR,
            fragHdr = FrameCodec.FRAG_HDR,
            maxWire = 1360,
            win = DropWindow(300, 600),
            policy = SizingPolicy.AUTO
        )
        sp.validate()
        // Payload that would land in [300, 600] must pad up to 601
        val plan = sp.plan(400)
        assertEquals(1, plan.size)
        assertEquals(601, sp.wireLength(plan[0].padTo))

        // Large payload fragments cleanly & reassembles bit-for-bit
        val big = ByteArray(2500) { (it * 31).toByte() }
        val chunks = sp.plan(big.size)
        assertTrue(chunks.size >= 2)
        val reasm = Reassembler()
        var rebuilt: ByteArray? = null
        for (c in chunks) {
            val f = FrameCodec.parse(FrameCodec.buildFrag(7, 100L, c.offset, big.size, big, c.offset, c.length, c.padTo))
            rebuilt = reasm.push(f)
        }
        assertNotNull(rebuilt)
        assertContentEquals(big, rebuilt)
    }

    @Test
    fun reorderAndReplayWindow() {
        val rb = ReorderBuffer(0L, 64, 40L)
        assertTrue(rb.push(2L, byteArrayOf(2)).isEmpty())
        assertTrue(rb.push(1L, byteArrayOf(1)).isEmpty())
        val out = rb.push(0L, byteArrayOf(0))
        assertEquals(3, out.size)
        assertEquals(0.toByte(), out[0][0])
        assertEquals(2.toByte(), out[2][0])

        val rw = ReplayWindow()
        assertEquals(ReplayWindow.Verdict.ACCEPTED, rw.admit(10L))
        assertEquals(ReplayWindow.Verdict.DUPLICATE, rw.admit(10L))
        assertEquals(ReplayWindow.Verdict.ACCEPTED, rw.admit(5L))
        assertEquals(ReplayWindow.Verdict.ACCEPTED, rw.admit(9000L))
        assertEquals(ReplayWindow.Verdict.TOO_OLD, rw.admit(1L))
    }

    @Test
    fun endpointAndPortRangeParsing() {
        val ep = ServerEndpoint.parse("203.0.113.10:15300")
        assertEquals(ServerEndpoint("203.0.113.10", 15300), ep)
        val v6 = ServerEndpoint.parse("[2001:db8::1]:15300")
        assertEquals(ServerEndpoint("2001:db8::1", 15300), v6)
        assertEquals(15000..15999, ConfigParsers.parsePortRange("15000-15999"))
    }

    @Test
    fun liveInteropIfConfigured() {
        val server = System.getenv("YAMABIKO_LIVE_SERVER") ?: return
        val password = System.getenv("YAMABIKO_LIVE_PASSWORD") ?: return
        val hop = System.getenv("YAMABIKO_LIVE_HOP") ?: "15000-15999"
        val pskHex = Argon2id.derivePSKHex(password)

        val cfg = com.theslugger.tsubasa.transport.TunnelConfig(
            name = "live-test",
            server = server,
            pskHex = pskHex,
            tunAddr = "10.9.0.223/24",
            tunMTU = 1280,
            transport = "udp",
            portHop = hop,
            paths = 4,
            obfsEnabled = true,
            obfsPrefix = "quic",
            fecEnabled = true,
            fecGen = 16,
            fecMin = 1,
            fecMax = 4,
            fecHARQ = true,
            reorder = true
        )
        val rxCount = java.util.concurrent.atomic.AtomicInteger(0)
        val eng = com.theslugger.tsubasa.transport.TsubasaEngine(logSink = { println("  [LIVE] $it") })
        try {
            eng.start(cfg) { pkts -> rxCount.addAndGet(pkts.size) }
            // Send 20 ICMP echo requests to 1.1.1.1 over 4 seconds
            for (seq in 1..20) {
                val pkt = ByteArray(28)
                pkt[0] = 0x45; pkt[3] = 28
                pkt[4] = (seq ushr 8).toByte(); pkt[5] = seq.toByte()
                pkt[8] = 64; pkt[9] = 1
                pkt[12] = 10; pkt[13] = 9; pkt[14] = 0; pkt[15] = 223.toByte()
                pkt[16] = 1; pkt[17] = 1; pkt[18] = 1; pkt[19] = 1
                var sum = 0
                for (i in 0 until 20 step 2) sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
                while (sum > 0xFFFF) sum = (sum and 0xFFFF) + (sum ushr 16)
                val ipcs = sum.inv() and 0xFFFF
                pkt[10] = (ipcs ushr 8).toByte(); pkt[11] = ipcs.toByte()
                pkt[20] = 8; pkt[24] = 0x12; pkt[25] = 0x34
                pkt[26] = (seq ushr 8).toByte(); pkt[27] = seq.toByte()
                var csum = 0
                for (i in 20 until 28 step 2) csum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
                while (csum > 0xFFFF) csum = (csum and 0xFFFF) + (csum ushr 16)
                val ics = csum.inv() and 0xFFFF
                pkt[22] = (ics ushr 8).toByte(); pkt[23] = ics.toByte()
                eng.pushPacket(pkt)
                Thread.sleep(200)
            }
            Thread.sleep(600)
            val snap = eng.telemetrySnapshot()
            println("LIVE RESULT: rx=${rxCount.get()} del=${snap.stats.delivered} rtt=${snap.stats.rttMs}ms paths=${snap.paths}")
            assertTrue(rxCount.get() >= 5, "Expected >=5 ICMP replies, got ${rxCount.get()}")
            assertTrue(snap.paths.any { !it.dead }, "Expected at least one alive path")
        } finally {
            eng.stop()
        }
    }

    @Test
    fun splitRulesAndComplementTest() {
        val rules = com.theslugger.tsubasa.routing.SplitRules
        assertTrue(rules.cidrCount >= 3500, "Expected >=3500 merged CN CIDRs, got ${rules.cidrCount}")
        // Known mainland China public IPs
        assertTrue(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("223.5.5.5")!!))
        assertTrue(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("119.29.29.29")!!))
        assertTrue(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("114.114.114.114")!!))
        // Known overseas public IPs
        assertFalse(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("1.1.1.1")!!))
        assertFalse(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("8.8.8.8")!!))
        assertFalse(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("142.250.190.78")!!))
        // Private/loopback/unspecified must NEVER be treated as trusted direct public CN IPs
        assertFalse(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("0.0.0.0")!!))
        assertFalse(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("127.0.0.1")!!))
        assertFalse(rules.isDirectPublicIPv4(rules.parseIPv4HostOrder("192.168.1.1")!!))
        // Domains
        assertTrue(rules.isDirectDomain("www.taobao.com"))
        assertTrue(rules.isDirectDomain("api.bilibili.com"))
        assertTrue(rules.isDirectDomain("foo.bar.cn."))
        assertFalse(rules.isDirectDomain("www.google.com"))
        assertFalse(rules.isDirectDomain("api.github.com"))
        // Domestic DNS must always be covered even with /18 cutoff
        val p18 = rules.bypassCIDRs(maxPrefixLen = 18)
        val ali = rules.parseIPv4HostOrder("223.5.5.5")!!
        assertTrue(p18.any { ali in it.start..it.end })
        // Complement CIDR check for API 26–32
        val comp = rules.complementCIDRs(listOf(
            com.theslugger.tsubasa.routing.IPv4CIDR(rules.parseIPv4HostOrder("10.0.0.0")!!, 8),
            com.theslugger.tsubasa.routing.IPv4CIDR(ali, 32)
        ))
        val cf = rules.parseIPv4HostOrder("1.1.1.1")!!
        val lan = rules.parseIPv4HostOrder("10.9.0.1")!!
        assertTrue(comp.any { cf in it.start..it.end })
        assertFalse(comp.any { lan in it.start..it.end })
        assertFalse(comp.any { ali in it.start..it.end })
    }
}

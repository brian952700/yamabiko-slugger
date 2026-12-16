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
        assertEquals(0L, sealed.metas[0].seed)
        assertEquals(885_181_228L, sealed.metas[1].seed)
        assertFalse(sealed.metas[0].mixed)
        assertEquals("004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89", toHex(sealed.coded[0]))
        assertEquals("00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037", toHex(sealed.coded[1]))

        val dec = FECDecoder()
        dec.addSource(0L, 1, s1)
        dec.addRepair(sealed.metas[0], sealed.coded[0])
        val rec = dec.addRepair(sealed.metas[1], sealed.coded[1])
        assertEquals(2, rec.size)
        val byIdx = rec.associateBy { it.idx }
        assertContentEquals(s0, byIdx[0]?.payload)
        assertContentEquals(s2, byIdx[2]?.payload)

        // SplitMix64 mixed coefficients (used by Tail-FEC in Streams)
        val encMixed = FECEncoder().apply { mixed = true }
        encMixed.addSource(s0)
        encMixed.addSource(s1)
        encMixed.addSource(s2)
        val sealedMixed = encMixed.seal(2)
        assertTrue(sealedMixed.metas[0].mixed)
        assertEquals("00614e40f2988e821c76e2c6d7dc179bdbfdd780ca07ec6b7e60f9781280ca78a655", toHex(sealedMixed.coded[0]))
        assertEquals("0009c329485f6f8e80c57a35b05bfbf216c7b09256e187f469e31a127c92561243d4", toHex(sealedMixed.coded[1]))
        val decMixed = FECDecoder()
        decMixed.addSource(0L, 2, s2)
        decMixed.addRepair(sealedMixed.metas[0], sealedMixed.coded[0])
        val recMixed = decMixed.addRepair(sealedMixed.metas[1], sealedMixed.coded[1])
        assertEquals(2, recMixed.size)
        val byIdxM = recMixed.associateBy { it.idx }
        assertContentEquals(s0, byIdxM[0]?.payload)
        assertContentEquals(s1, byIdxM[1]?.payload)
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

        val streamFrame = FrameCodec.buildStream(0xDEADBEEFL, "stream-bytes".toByteArray(), padTo = 32)
        val pStream = FrameCodec.parse(streamFrame)
        assertEquals(FrameType.STREAM, pStream.type)
        assertEquals(0xDEADBEEFL, pStream.token)
        assertContentEquals("stream-bytes".toByteArray(), pStream.data)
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

    @Test
    fun streamWireAndRangeSetRoundTrip() {
        val buf = com.theslugger.tsubasa.stream.StreamByteBuf(256)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendUvarint(buf, 42L)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendOpen(buf, 1L, "1.1.1.1:443")
        val payload = "hello-stream-wire".toByteArray()
        com.theslugger.tsubasa.stream.StreamWireCodec.appendStreamHeader(buf, 1L, 0L, payload.size.toLong(), true)
        buf.appendBytes(payload)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendMaxData(buf, 0L, 16L shl 20)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendReset(buf, 3L, 4)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendAckFreq(buf, 2L, 4L, 2500L)
        // Exercise bit 63 in 64-bit bitmaps to ensure unsigned LEB128 & BE64 handling!
        val highBitMask = (1L shl 63) or 0x05L
        com.theslugger.tsubasa.stream.StreamWireCodec.appendRebuilt(buf, 100L, highBitMask)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendRepair(buf, 100L, highBitMask, 0xCAFEBABEL, byteArrayOf(1, 2, 3, 4))
        val ranges = listOf(
            com.theslugger.tsubasa.stream.StreamAckRange(10L, 15L),
            com.theslugger.tsubasa.stream.StreamAckRange(5L, 7L),
            com.theslugger.tsubasa.stream.StreamAckRange(1L, 1L)
        )
        com.theslugger.tsubasa.stream.StreamWireCodec.appendAck(buf, ranges, 1234L)
        buf.appendByte(com.theslugger.tsubasa.stream.StreamFrameType.PING.code.toInt())

        val parsed = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(buf.toByteArray())
        assertNotNull(parsed)
        assertEquals(42L, parsed.pn)
        assertEquals(9, parsed.frames.size)
        assertEquals("1.1.1.1:443", parsed.frames[0].addr)
        assertEquals(1L, parsed.frames[1].id)
        assertTrue(parsed.frames[1].fin)
        assertContentEquals(payload, parsed.frames[1].data)
        assertEquals(16L shl 20, parsed.frames[2].max)
        assertEquals(4, parsed.frames[3].code)
        assertEquals(2500L, parsed.frames[4].off)
        assertEquals(highBitMask, parsed.frames[5].max)
        assertEquals(highBitMask, parsed.frames[6].max)
        assertEquals(0xCAFEBABEL, parsed.frames[6].seed)
        assertContentEquals(byteArrayOf(1, 2, 3, 4), parsed.frames[6].data)
        assertEquals(ranges, parsed.frames[7].ranges)
        assertEquals(1234L, parsed.frames[7].ackDelay)
        assertEquals(com.theslugger.tsubasa.stream.StreamFrameType.PING, parsed.frames[8].type)

        // StreamRangeSet merge, split, prefixEnd, ackRanges
        val rs = com.theslugger.tsubasa.stream.StreamRangeSet()
        rs.add(10L, 20L)
        rs.add(0L, 5L)
        rs.add(5L, 10L)
        assertEquals(1, rs.ranges.size)
        assertEquals(20L, rs.prefixEnd(0L))
        assertTrue(rs.covers(2L, 18L))
        rs.remove(8L, 12L)
        assertEquals(2, rs.ranges.size)
        assertEquals(8L, rs.prefixEnd(0L))
        assertFalse(rs.contains(10L))
        assertTrue(rs.contains(12L))
        val acks = rs.ackRanges(8)
        assertEquals(
            listOf(
                com.theslugger.tsubasa.stream.StreamAckRange(12L, 19L),
                com.theslugger.tsubasa.stream.StreamAckRange(0L, 7L)
            ),
            acks
        )
    }

    @Test
    fun streamBBRTransitionsAndRandomLossCompensation() {
        var now = 1_000_000_000L
        val bbr = com.theslugger.tsubasa.stream.StreamBBR(1200, now)
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.STARTUP, bbr.mode)
        var delivered = 0L
        val bw = 10_000_000.0 // 10 MB/s
        for (round in 0 until 6) {
            now += 20_000_000L // 20ms
            val prior = delivered
            delivered += 200_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = bw,
                    priorDelivered = prior,
                    appLimited = false,
                    rtt = 0.020
                ),
                inflight = 150_000
            )
        }
        assertTrue(bbr.filled, "BBR should exit startup after 3 flat bandwidth rounds")
        assertTrue(
            bbr.mode == com.theslugger.tsubasa.stream.StreamBBR.Mode.DRAIN ||
                bbr.mode == com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW
        )
        // Random loss during phase 0 (appLimited / drain / gain<1) -> compensates by 1/(1-p)
        // Interleave packet-sized samples so foldFate() sees true 10% random loss across the 64 KiB window.
        for (i in 0 until 70) {
            bbr.fateOf(0, 1000, lost = (i % 10 == 0))
        }
        assertTrue(bbr.lossFactor() > 1.09 && bbr.lossFactor() < 1.13, "Expected ~1.111 loss factor, got ${bbr.lossFactor()}")
        assertTrue(bbr.cwnd() >= 4 * 1200)
        assertTrue(bbr.pacingRate(0.020) > bw)
    }

    @Test
    fun streamConnLoopbackOverArtificialLossAndLocalTCPBridge() {
        // 1. In-memory loopback StreamConn pair with deterministic 12.5% packet loss
        lateinit var clientConn: com.theslugger.tsubasa.stream.StreamConn
        lateinit var serverConn: com.theslugger.tsubasa.stream.StreamConn
        val c2sCount = java.util.concurrent.atomic.AtomicInteger(0)
        val s2cCount = java.util.concurrent.atomic.AtomicInteger(0)

        serverConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt ->
                    if (s2cCount.incrementAndGet() % 8 != 3) clientConn.receive(pkt)
                    true
                },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.020,
                tailRepair = true,
                onAccept = { stream ->
                    Thread {
                        try {
                            while (true) {
                                val chunk = stream.read(maxBytes = 16384, timeoutSeconds = 5.0)
                                if (chunk.isEmpty()) break
                                stream.write(chunk)
                            }
                            stream.closeWrite()
                        } catch (_: Exception) {
                        } finally {
                            stream.close()
                        }
                    }.apply { isDaemon = true }.start()
                }
            )
        )
        clientConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt ->
                    if (c2sCount.incrementAndGet() % 8 != 5) serverConn.receive(pkt)
                    true
                },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.020,
                tailRepair = true
            )
        )

        try {
            val payload = ByteArray(128 * 1024) { ((it * 31 + 7) and 0xFF).toByte() }
            val s = clientConn.open("echo.test:443")
            val writer = Thread {
                s.write(payload)
                s.closeWrite()
            }.apply { start() }

            val out = java.io.ByteArrayOutputStream(payload.size)
            while (out.size() < payload.size) {
                val chunk = s.read(maxBytes = 32768, timeoutSeconds = 8.0)
                if (chunk.isEmpty()) break
                out.write(chunk)
            }
            writer.join(3000)
            s.close()
            assertContentEquals(payload, out.toByteArray())

            // 2. LocalTCPBridge over loopback StreamConn: SYN -> SYN-ACK -> PSH+FIN -> echoed back via TUN!
            val synLatch = java.util.concurrent.CountDownLatch(1)
            val dataLatch = java.util.concurrent.CountDownLatch(1)
            val srvSeq = java.util.concurrent.atomic.AtomicInteger(0)
            val echoed = java.io.ByteArrayOutputStream()
            val expected = "LocalTCPBridge-Android-Kotlin-BBR-Stream-Test!".toByteArray()
            val openedAddr = java.util.concurrent.atomic.AtomicReference<String>("")

            val bridge = com.theslugger.tsubasa.stream.LocalTCPBridge(
                tunMTU = 1280,
                virtualDNSIP = 0x0A09_00FEL, // 10.9.0.254
                remoteDNSIP = 0x0101_0101L,  // 1.1.1.1
                openStream = { addr ->
                    openedAddr.set(addr)
                    clientConn.open(addr)
                },
                deliverToTUN = { pkts ->
                    for (p in pkts) {
                        if (p.size < 40 || (p[9].toInt() and 0xFF) != 6) continue
                        val ihl = (p[0].toInt() and 0x0F) * 4
                        val tcpHdr = ((p[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                        val flags = p[ihl + 13].toInt() and 0xFF
                        val seq = ((p[ihl + 4].toInt() and 0xFF) shl 24) or
                            ((p[ihl + 5].toInt() and 0xFF) shl 16) or
                            ((p[ihl + 6].toInt() and 0xFF) shl 8) or
                            (p[ihl + 7].toInt() and 0xFF)
                        val ipTotal = ((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF)
                        if ((flags and 0x12) == 0x12) {
                            srvSeq.set(seq)
                            synLatch.countDown()
                        }
                        val payOff = ihl + tcpHdr
                        if (ipTotal > payOff) {
                            synchronized(echoed) {
                                echoed.write(p, payOff, ipTotal - payOff)
                                if (echoed.size() >= expected.size) dataLatch.countDown()
                            }
                        }
                    }
                }
            )
            try {
                // UDP packet must NOT be intercepted
                val udpPkt = ByteArray(40).apply { this[0] = 0x45; this[3] = 40; this[9] = 17 }
                assertFalse(bridge.interceptOutboundSingle(udpPkt, allowNewStreams = true))

                // SYN to virtualDNSIP:53 must rewrite target to 1.1.1.1:53
                val syn = buildSyntheticTCP(0x0A09_002AL, 51234, 0x0A09_00FEL, 53, 1000, 0, 0x02, ByteArray(0))
                assertTrue(bridge.interceptOutboundSingle(syn, allowNewStreams = true))
                assertTrue(synLatch.await(3, java.util.concurrent.TimeUnit.SECONDS), "Expected SYN-ACK")
                assertEquals("1.1.1.1:53", openedAddr.get())

                // Send ACK + PSH + FIN with payload
                val dataPkt = buildSyntheticTCP(0x0A09_002AL, 51234, 0x0A09_00FEL, 53, 1001, srvSeq.get() + 1, 0x19, expected)
                assertTrue(bridge.interceptOutboundSingle(dataPkt, allowNewStreams = true))
                assertTrue(dataLatch.await(5, java.util.concurrent.TimeUnit.SECONDS), "Expected echoed TCP payload")
                assertContentEquals(expected, echoed.toByteArray())
            } finally {
                bridge.stop()
            }
        } finally {
            clientConn.close()
            serverConn.close()
        }
    }

    @Test
    fun liveGoInteropServerIfAvailable() {
        val tsubasaDir = listOf("../../third_party/tsubasa", "../third_party/tsubasa", "third_party/tsubasa")
            .map { java.io.File(it).canonicalFile }
            .firstOrNull { java.io.File(it, "tools/interopserver/main.go").exists() }
            ?: return
        val goPath = listOf("/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/bin/go")
            .firstOrNull { java.io.File(it).canExecute() }
            ?: return

        val proc = ProcessBuilder(goPath, "run", "./tools/interopserver", "-password", "yamabiko-test-secret", "-drop-every", "7")
            .directory(tsubasaDir)
            .start()
        try {
            val reader = proc.inputStream.bufferedReader()
            val lineFuture = java.util.concurrent.CompletableFuture.supplyAsync { reader.readLine() }
            val jsonLine = lineFuture.get(25, java.util.concurrent.TimeUnit.SECONDS)
            assertNotNull(jsonLine, "Go interopserver failed to emit ports JSON")

            val jsonObj = kotlinx.serialization.json.Json.parseToJsonElement(jsonLine) as kotlinx.serialization.json.JsonObject
            val udpPort = (jsonObj["udp_port"] as kotlinx.serialization.json.JsonPrimitive).content.toInt()
            val lossyPort = (jsonObj["lossy_port"] as kotlinx.serialization.json.JsonPrimitive).content.toInt()
            val tcpEchoAddr = (jsonObj["tcp_echo_addr"] as kotlinx.serialization.json.JsonPrimitive).content
            val tcpBulkAddr = (jsonObj["tcp_bulk_addr"] as kotlinx.serialization.json.JsonPrimitive).content
            val pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"

            // A. Native Kotlin Streams (BBR + Tail-FEC) <-> Real Go rc.2.1 over 14% Loss Proxy!
            val eng = com.theslugger.tsubasa.transport.TsubasaEngine()
            try {
                val cfg = com.theslugger.tsubasa.transport.TunnelConfig(
                    name = "Go-Streams-Lossy",
                    server = "127.0.0.1:$lossyPort",
                    pskHex = pskHex,
                    transport = "udp",
                    portHop = "",
                    paths = 1,
                    obfsEnabled = true,
                    obfsPrefix = "quic",
                    fecEnabled = true,
                    fecGen = 8,
                    fecMin = 2,
                    fecMax = 4,
                    fecHARQ = true,
                    reorder = true
                )
                eng.start(cfg) {}
                assertTrue(eng.streamsAvailable, "CapStream must be negotiated against Go server")
                assertEquals("udp+bbr", eng.telemetrySnapshot().transport)

                // A1. 1-RTT echo over 14% loss
                val echoStream = eng.openStream(tcpEchoAddr)
                val msg = "hello-kotlin-rc21-streams-over-14pct-loss!".toByteArray()
                echoStream.write(msg)
                echoStream.closeWrite()
                val echoed = java.io.ByteArrayOutputStream()
                while (true) {
                    val chunk = echoStream.read(maxBytes = 4096, timeoutSeconds = 5.0)
                    if (chunk.isEmpty()) break
                    echoed.write(chunk)
                }
                echoStream.close()
                assertContentEquals(msg, echoed.toByteArray())

                // A2. 2 MiB bulk download over 14% loss
                val bulkSize = 2 * 1024 * 1024
                val bulkStream = eng.openStream(tcpBulkAddr)
                val hdr = byteArrayOf(
                    ((bulkSize ushr 24) and 0xFF).toByte(),
                    ((bulkSize ushr 16) and 0xFF).toByte(),
                    ((bulkSize ushr 8) and 0xFF).toByte(),
                    (bulkSize and 0xFF).toByte()
                )
                val t0 = System.nanoTime()
                bulkStream.write(hdr)
                bulkStream.closeWrite()
                val rx = java.io.ByteArrayOutputStream(bulkSize)
                while (rx.size() < bulkSize) {
                    val chunk = bulkStream.read(maxBytes = 65536, timeoutSeconds = 12.0)
                    if (chunk.isEmpty()) break
                    rx.write(chunk)
                }
                val elapsedMs = maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
                bulkStream.close()

                val got = rx.toByteArray()
                assertEquals(bulkSize, got.size, "Expected 2 MiB bulk download")
                for (i in 0 until bulkSize) {
                    val exp = ((i * 31 + 17) and 0xFF).toByte()
                    if (got[i] != exp) {
                        throw AssertionError("Bulk byte mismatch at index $i")
                    }
                }
                val st = eng.streamStats()
                val mbps = (got.size * 8.0) / (elapsedMs * 1000.0)
                println("  [GO-INTEROP] 2 MiB Streams over 14% loss: ${got.size} B in ${elapsedMs}ms (${"%.1f".format(mbps)} Mbps, rebuilt=${st?.tailRebuilt}, lost=${st?.lost})")
            } finally {
                eng.stop()
            }

            // B. LocalTCPBridge Raw IPv4 TCP -> TsubasaEngine.pushPacket -> Real Go rc.2.1 Echo Server!
            val parts = tcpEchoAddr.split(":")
            val dstIP = com.theslugger.tsubasa.routing.SplitRules.parseIPv4HostOrder(parts[0])!!
            val dstPort = parts[1].toInt()
            val bridgeEng = com.theslugger.tsubasa.transport.TsubasaEngine()
            try {
                val synLatch = java.util.concurrent.CountDownLatch(1)
                val dataLatch = java.util.concurrent.CountDownLatch(1)
                val srvSeq = java.util.concurrent.atomic.AtomicInteger(0)
                val rxBuf = java.io.ByteArrayOutputStream()
                val expected = "LocalTCPBridge-TUN-to-BBR-Stream-100%-Native-Kotlin!".toByteArray()

                val cfg = com.theslugger.tsubasa.transport.TunnelConfig(
                    name = "Go-TCPBridge",
                    server = "127.0.0.1:$udpPort",
                    pskHex = pskHex,
                    transport = "udp",
                    portHop = "",
                    paths = 2,
                    obfsEnabled = true,
                    obfsPrefix = "quic",
                    fecEnabled = true,
                    fecGen = 8,
                    fecMin = 1,
                    fecMax = 4,
                    fecHARQ = true,
                    reorder = true
                )
                bridgeEng.start(cfg) { pkts ->
                    for (p in pkts) {
                        if (p.size < 40 || (p[9].toInt() and 0xFF) != 6) continue
                        val ihl = (p[0].toInt() and 0x0F) * 4
                        val tcpHdr = ((p[ihl + 12].toInt() ushr 4) and 0x0F) * 4
                        val flags = p[ihl + 13].toInt() and 0xFF
                        val seq = ((p[ihl + 4].toInt() and 0xFF) shl 24) or
                            ((p[ihl + 5].toInt() and 0xFF) shl 16) or
                            ((p[ihl + 6].toInt() and 0xFF) shl 8) or
                            (p[ihl + 7].toInt() and 0xFF)
                        val ipTotal = ((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF)
                        if ((flags and 0x12) == 0x12) {
                            srvSeq.set(seq)
                            synLatch.countDown()
                        }
                        val payOff = ihl + tcpHdr
                        if (ipTotal > payOff) {
                            synchronized(rxBuf) {
                                rxBuf.write(p, payOff, ipTotal - payOff)
                                if (rxBuf.size() >= expected.size) dataLatch.countDown()
                            }
                        }
                    }
                }
                val syn = buildSyntheticTCP(0x0A09_002AL, 54321, dstIP, dstPort, 1000, 0, 0x02, ByteArray(0))
                bridgeEng.pushPacket(syn)
                assertTrue(synLatch.await(3, java.util.concurrent.TimeUnit.SECONDS), "Expected SYN-ACK from LocalTCPBridge")

                val dataPkt = buildSyntheticTCP(0x0A09_002AL, 54321, dstIP, dstPort, 1001, srvSeq.get() + 1, 0x19, expected)
                bridgeEng.pushPacket(dataPkt)
                assertTrue(dataLatch.await(5, java.util.concurrent.TimeUnit.SECONDS), "Expected echoed payload via Go Streams")
                assertContentEquals(expected, rxBuf.toByteArray())
                println("  [GO-INTEROP] LocalTCPBridge raw IPv4 TCP -> TsubasaStream -> Go rc.2.1: ${rxBuf.size()} B byte-exact!")
            } finally {
                bridgeEng.stop()
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)
        }
    }

    private fun buildSyntheticTCP(
        srcIP: Long,
        srcPort: Int,
        dstIP: Long,
        dstPort: Int,
        seq: Int,
        ack: Int,
        flags: Int,
        payload: ByteArray
    ): ByteArray {
        val totalLen = 40 + payload.size
        val b = ByteArray(totalLen)
        b[0] = 0x45
        b[2] = ((totalLen ushr 8) and 0xFF).toByte()
        b[3] = (totalLen and 0xFF).toByte()
        b[8] = 64
        b[9] = 6
        b[12] = ((srcIP ushr 24) and 0xFF).toByte()
        b[13] = ((srcIP ushr 16) and 0xFF).toByte()
        b[14] = ((srcIP ushr 8) and 0xFF).toByte()
        b[15] = (srcIP and 0xFF).toByte()
        b[16] = ((dstIP ushr 24) and 0xFF).toByte()
        b[17] = ((dstIP ushr 16) and 0xFF).toByte()
        b[18] = ((dstIP ushr 8) and 0xFF).toByte()
        b[19] = (dstIP and 0xFF).toByte()
        b[20] = ((srcPort ushr 8) and 0xFF).toByte()
        b[21] = (srcPort and 0xFF).toByte()
        b[22] = ((dstPort ushr 8) and 0xFF).toByte()
        b[23] = (dstPort and 0xFF).toByte()
        b[24] = ((seq ushr 24) and 0xFF).toByte()
        b[25] = ((seq ushr 16) and 0xFF).toByte()
        b[26] = ((seq ushr 8) and 0xFF).toByte()
        b[27] = (seq and 0xFF).toByte()
        b[28] = ((ack ushr 24) and 0xFF).toByte()
        b[29] = ((ack ushr 16) and 0xFF).toByte()
        b[30] = ((ack ushr 8) and 0xFF).toByte()
        b[31] = (ack and 0xFF).toByte()
        b[32] = 0x50
        b[33] = (flags and 0xFF).toByte()
        b[34] = 0xFF.toByte()
        b[35] = 0xFF.toByte()
        if (payload.isNotEmpty()) System.arraycopy(payload, 0, b, 40, payload.size)
        return b
    }
}

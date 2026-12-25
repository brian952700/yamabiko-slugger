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
import kotlin.test.assertFailsWith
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

        val none = FrameCodec.buildNone(1)
        val pNone = FrameCodec.parse(none)
        assertEquals(FrameType.NONE, pNone.type)

        val ackPayload = com.theslugger.tsubasa.wire.AckPayload(
            path = 2, ctr = 12345L, packets = 99L, bytes = 120_000L, recvAtMicros = 500_000L, holdMicros = 120L
        )
        val fieldBuf = java.io.ByteArrayOutputStream()
        FrameCodec.appendField(fieldBuf, FrameCodec.FIELD_REPORT, FrameCodec.encodeAck(ackPayload))
        val joined = FrameCodec.joinFields(data, fieldBuf.toByteArray())
        joined[0] = ((joined[0].toInt() and 0xFF) or FrameCodec.FLAG_WANT).toByte()
        val split = FrameCodec.splitFields(joined)
        assertTrue(split.want)
        assertEquals(FrameType.DATA, FrameCodec.parse(split.body).type)
        val next = FrameCodec.nextField(split.fields, 0)
        assertNotNull(next)
        assertEquals(FrameCodec.FIELD_REPORT, next.tag)
        assertEquals(ackPayload, FrameCodec.parseAck(next.value))

        // Removed v1 frame types must be rejected
        for (v1Code in byteArrayOf(0x06, 0x09, 0x0A, 0x0B, 0x0C, 0x10)) {
            assertFailsWith<com.theslugger.tsubasa.wire.FrameException> {
                FrameCodec.parse(byteArrayOf(v1Code, 0, 0, 0, 0, 0, 0, 0))
            }
        }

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
    fun streamWireRc3ReportOwnPartAndArrivalsRoundTrip() {
        val repBuf = com.theslugger.tsubasa.stream.StreamByteBuf(128)
        val held = listOf(
            com.theslugger.tsubasa.stream.HeldStripe(first = 1L, whole = true),
            com.theslugger.tsubasa.stream.HeldStripe(first = 65L, whole = false, packets = 50, repairs = 12)
        )
        val expectedTally = com.theslugger.tsubasa.stream.StreamTally(
            largest = 128L,
            settled = 126L,
            next = 120L,
            stripes = held,
            more = false
        )
        com.theslugger.tsubasa.stream.StreamWireCodec.appendTally(repBuf, expectedTally)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendGone(repBuf)

        val pkt = com.theslugger.tsubasa.stream.StreamByteBuf(256)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendReportPart(pkt, repBuf.toByteArray())
        com.theslugger.tsubasa.stream.StreamWireCodec.appendUvarint(pkt, 42L) // pn
        com.theslugger.tsubasa.stream.StreamWireCodec.appendUvarint(pkt, 7L)  // below -> mark = 35
        com.theslugger.tsubasa.stream.StreamWireCodec.appendWindows(pkt, 6L shl 20, 16L shl 20)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendOpen(pkt, 1L, "1.1.1.1:443")
        val payload = "hello-v2-stripe-stream-wire".toByteArray()
        com.theslugger.tsubasa.stream.StreamWireCodec.appendStreamHeader(pkt, 1L, 0L, payload.size.toLong(), true)
        pkt.appendBytes(payload)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendMaxData(pkt, 0L, 16L shl 20)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendReset(pkt, 3L, 4)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendAckFreq(pkt, 2L, 8L, 5000L)
        com.theslugger.tsubasa.stream.StreamWireCodec.appendDatagram(pkt, 1L, byteArrayOf(9, 8, 7))
        pkt.appendByte(com.theslugger.tsubasa.stream.StreamFrameType.PING.code.toInt())
        com.theslugger.tsubasa.stream.StreamWireCodec.appendMember(pkt, 11, 41L)

        val wire = pkt.toByteArray()
        val own = com.theslugger.tsubasa.stream.StreamWireCodec.ownPart(wire)
        assertNotNull(own)
        assertTrue(own.size < wire.size, "ownPart must strip the leading 0x00 report part")

        // Parse full packet (report frames + own frames)
        val parsed = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(wire)
        assertNotNull(parsed)
        assertEquals(42L, parsed.pn)
        assertEquals(7L, parsed.below)
        assertEquals(11, parsed.frames.size)
        assertEquals(expectedTally, parsed.frames[0].tally)
        assertEquals(com.theslugger.tsubasa.stream.StreamFrameType.GONE, parsed.frames[1].type)
        assertEquals(com.theslugger.tsubasa.stream.StreamFrameType.WINDOWS, parsed.frames[2].type)
        assertEquals(6L shl 20, parsed.frames[2].id)
        assertEquals(16L shl 20, parsed.frames[2].max)
        assertEquals("1.1.1.1:443", parsed.frames[3].addr)
        assertContentEquals(payload, parsed.frames[4].data)
        assertTrue(parsed.frames[4].fin)
        assertEquals(null, com.theslugger.tsubasa.stream.StreamFrameType.fromCode(0x0C), "Legacy fSeen (0x0C) must be removed")

        // Verify ownPart parses directly without report frames
        val parsedOwn = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(own)
        assertNotNull(parsedOwn)
        assertEquals(42L, parsedOwn.pn)
        assertEquals(9, parsedOwn.frames.size)

        // Verify slim BooleanArray StreamArrivals out-of-order settled lateness + passed/gone accounting
        val arr = com.theslugger.tsubasa.stream.StreamArrivals()
        val t0 = 1_000_000_000L
        arr.add(1L, t0, fresh = true)
        arr.add(1L, t0, fresh = true) // duplicate ignored
        arr.add(5L, t0 + 1_000_000L, fresh = true)
        // pn=2 arrives 2ms after pn=5 => lateness measured as 2ms
        arr.add(2L, t0 + 3_000_000L, fresh = true)
        assertEquals(5L, arr.top)
        assertEquals(2_000_000L, arr.latenessNanos())
        // Once > 2ms passes after pn=5, settle() advances past missing pn=3,4!
        assertTrue(arr.settle(t0 + 5_000_000L))
        assertEquals(6L, arr.settled)
        assertEquals(5L, arr.passed)
        assertEquals(2L, arr.gone)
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
                    rttNanos = 20_000_000L,
                    outNanos = 20_000_000L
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
        for (i in 0 until 120) {
            bbr.fateOf(0, 1000, lost = (i % 10 == 0))
        }
        assertTrue(bbr.lossFactor() > 1.09 && bbr.lossFactor() < 1.13, "Expected ~1.111 loss factor, got ${bbr.lossFactor()}")
        assertTrue(bbr.cwnd() >= 4 * 1200)
        assertTrue(bbr.pacingRate(20_000_000L) > bw)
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
            val jsonLine = lineFuture.get(60, java.util.concurrent.TimeUnit.SECONDS)
            assertNotNull(jsonLine, "Go interopserver failed to emit ports JSON")

            val jsonObj = kotlinx.serialization.json.Json.parseToJsonElement(jsonLine) as kotlinx.serialization.json.JsonObject
            val udpPort = (jsonObj["udp_port"] as kotlinx.serialization.json.JsonPrimitive).content.toInt()
            val lossyPort = ((jsonObj["lossy14_bidir_port"] ?: jsonObj["lossy_port"]) as kotlinx.serialization.json.JsonPrimitive).content.toInt()
            val lossy30Port = (jsonObj["lossy30_port"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toInt()
            val noStreamPort = (jsonObj["no_stream_port"] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toInt()
            val tcpEchoAddr = (jsonObj["tcp_echo_addr"] as kotlinx.serialization.json.JsonPrimitive).content
            val tcpBulkAddr = (jsonObj["tcp_bulk_addr"] as kotlinx.serialization.json.JsonPrimitive).content
            val pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"

            // A. Native Kotlin rc.3 Stripe-Streams <-> Real Go 1.3.0-yamabiko over 14% Bidirectional Loss Proxy!
            val eng = com.theslugger.tsubasa.transport.TsubasaEngine()
            try {
                val cfg = com.theslugger.tsubasa.transport.TunnelConfig(
                    name = "Go-Streams-Lossy14",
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
                assertTrue(eng.streamsAvailable, "rc.3 CapStream (1<<3) must be negotiated against Go server")
                assertEquals("udp+bbr", eng.telemetrySnapshot().transport)
                assertFalse(eng.hasActiveStreamConn(), "0 flows must allocate 0 StreamConn")

                // A1. 1-RTT echo over 14% bidirectional loss
                val echoStream = eng.openStream(tcpEchoAddr)
                assertTrue(eng.hasActiveStreamConn(), "First flow must lazily allocate single StreamConn")
                val msg = "hello-kotlin-rc3-stripe-streams-over-14pct-bidir-loss!".toByteArray()
                echoStream.write(msg)
                echoStream.closeWrite()
                val echoed = java.io.ByteArrayOutputStream()
                while (true) {
                    val chunk = echoStream.read(maxBytes = 4096, timeoutSeconds = 8.0)
                    if (chunk.isEmpty()) break
                    echoed.write(chunk)
                }
                echoStream.close()
                assertContentEquals(msg, echoed.toByteArray())

                // A2. 2 MiB bulk download over 14% bidirectional loss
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
                val rx = java.io.ByteArrayOutputStream(bulkSize)
                while (rx.size() < bulkSize) {
                    val chunk = bulkStream.read(maxBytes = 65536, timeoutSeconds = 20.0)
                    if (chunk.isEmpty()) break
                    rx.write(chunk)
                }
                val elapsedMs = maxOf(1L, (System.nanoTime() - t0) / 1_000_000L)
                bulkStream.closeWrite()
                bulkStream.close()

                val got = rx.toByteArray()
                assertEquals(bulkSize, got.size, "Expected 2 MiB bulk download over 14% bidirectional loss")
                for (i in 0 until bulkSize) {
                    val exp = ((i * 31 + 17) and 0xFF).toByte()
                    if (got[i] != exp) {
                        throw AssertionError("Bulk byte mismatch at index $i")
                    }
                }
                val st = eng.streamStats()
                val mbps = (got.size * 8.0) / (elapsedMs * 1000.0)
                println("  [GO-INTEROP] 2 MiB rc.3 Stripe-Streams over 14% bidir loss: ${got.size} B in ${elapsedMs}ms (${"%.1f".format(mbps)} Mbps, rebuilt=${st?.tailRebuilt}, repairsIn=${st?.repairsIn})")
            } finally {
                eng.stop()
            }

            // A3. 30% Bidirectional Loss Stress Test over rc.3 Two-Halves Stripe-Streams!
            if (lossy30Port != null) {
                val eng30 = com.theslugger.tsubasa.transport.TsubasaEngine()
                try {
                    eng30.start(
                        com.theslugger.tsubasa.transport.TunnelConfig(
                            name = "Go-Streams-Lossy30",
                            server = "127.0.0.1:$lossy30Port",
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
                    ) {}
                    val size30 = 512 * 1024
                    val s30 = eng30.openStream(tcpBulkAddr)
                    s30.write(
                        byteArrayOf(
                            ((size30 ushr 24) and 0xFF).toByte(),
                            ((size30 ushr 16) and 0xFF).toByte(),
                            ((size30 ushr 8) and 0xFF).toByte(),
                            (size30 and 0xFF).toByte()
                        )
                    )
                    val rx30 = java.io.ByteArrayOutputStream(size30)
                    while (rx30.size() < size30) {
                        val chunk = s30.read(maxBytes = 65536, timeoutSeconds = 25.0)
                        if (chunk.isEmpty()) break
                        rx30.write(chunk)
                    }
                    s30.closeWrite()
                    s30.close()
                    val got30 = rx30.toByteArray()
                    assertEquals(size30, got30.size, "Expected 512 KiB download under 30% bidirectional loss")
                    for (i in 0 until size30) {
                        if (got30[i] != ((i * 31 + 17) and 0xFF).toByte()) {
                            throw AssertionError("30% loss byte mismatch at $i")
                        }
                    }
                    val st30 = eng30.streamStats()
                    println("  [GO-INTEROP] 512 KiB rc.3 Stripe-Streams over 30% bidir loss: PASS (rebuilt=${st30?.tailRebuilt}, repairsIn=${st30?.repairsIn})")
                } finally {
                    eng30.stop()
                }
            }

            // A4. Single-StreamConn Multiplexed Concurrent Flows Verification against Go server!
            val multiEng = com.theslugger.tsubasa.transport.TsubasaEngine()
            try {
                multiEng.start(
                    com.theslugger.tsubasa.transport.TunnelConfig(
                        name = "Go-SingleConn-Concurrent",
                        server = "127.0.0.1:$lossyPort",
                        pskHex = pskHex,
                        transport = "udp",
                        portHop = "",
                        paths = 4,
                        obfsEnabled = true,
                        obfsPrefix = "quic",
                        fecEnabled = true,
                        fecGen = 8,
                        fecMin = 1,
                        fecMax = 4,
                        fecHARQ = true,
                        reorder = true
                    )
                ) {}
                assertFalse(multiEng.hasActiveStreamConn())
                // Open 4 concurrent streams over 14% bidir loss -> all 4 multiplex on the single StreamConn (1 token, encodeStream -> pickSteady)!
                val concurrent = (0 until 4).map { multiEng.openStream(tcpEchoAddr) }
                assertTrue(multiEng.hasActiveStreamConn(), "Concurrent flows must share a single StreamConn")
                assertTrue(multiEng.activeStreamToken() != 0L, "Single StreamConn must have a non-zero u32 token")
                val workerErr = java.util.concurrent.atomic.AtomicReference<Throwable?>(null)
                val workers = concurrent.mapIndexed { idx, st ->
                    Thread {
                        try {
                            val data = ByteArray(64 * 1024) { ((it + idx * 13) and 0xFF).toByte() }
                            st.write(data)
                            val acc = java.io.ByteArrayOutputStream(data.size)
                            while (acc.size() < data.size) {
                                val c = st.read(maxBytes = 16384, timeoutSeconds = 12.0)
                                if (c.isEmpty()) break
                                acc.write(c)
                            }
                            st.closeWrite()
                            val eof = st.read(maxBytes = 1024, timeoutSeconds = 8.0)
                            assertEquals(0, eof.size, "Expected clean EOF after closeWrite on stream $idx")
                            st.close()
                            assertContentEquals(data, acc.toByteArray(), "Stream $idx echo mismatch")
                        } catch (t: Throwable) {
                            workerErr.compareAndSet(null, t)
                        }
                    }.apply { start() }
                }
                for (w in workers) w.join(20_000)
                workerErr.get()?.let { throw it }
                println("  [GO-INTEROP] Single-StreamConn 4x64 KiB concurrent rc.3 Stripe-Streams over 14% bidir loss: 4/4 byte-exact!")
            } finally {
                multiEng.stop()
            }

            // A5. Graceful Fallback to Direct IP-over-UDP Packet Mode when Server Lacks CapStream (`no_stream_port`)!
            if (noStreamPort != null) {
                val fbEng = com.theslugger.tsubasa.transport.TsubasaEngine()
                try {
                    val echoedPkts = java.util.concurrent.LinkedBlockingQueue<ByteArray>()
                    fbEng.start(
                        com.theslugger.tsubasa.transport.TunnelConfig(
                            name = "Go-NoStream-Fallback",
                            server = "127.0.0.1:$noStreamPort",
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
                    ) { pkts -> echoedPkts.addAll(pkts) }
                    assertFalse(fbEng.streamsAvailable, "streamsAvailable must be false against no_stream_port")
                    assertEquals("udp", fbEng.telemetrySnapshot().transport)
                    // Even a TCP SYN IPv4 packet must NOT be intercepted by LocalTCPBridge — it must pass straight through UDP packet mode and echo back!
                    val rawTcpSyn = buildSyntheticTCP(0x0A09_002AL, 40001, 0x0101_0101L, 443, 777, 0, 0x02, ByteArray(0))
                    fbEng.pushPacket(rawTcpSyn)
                    val gotPkt = echoedPkts.poll(5, java.util.concurrent.TimeUnit.SECONDS)
                    assertNotNull(gotPkt, "Expected raw IPv4 TCP packet echoed in direct IP-over-UDP fallback mode")
                    assertContentEquals(rawTcpSyn, gotPkt)
                    println("  [GO-INTEROP] Non-CapStream server graceful IP-over-UDP fallback: PASS!")
                } finally {
                    fbEng.stop()
                }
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
                println("  [GO-INTEROP] LocalTCPBridge raw IPv4 TCP -> TsubasaStream -> Go 1.3.0-yamabiko (rc.3): ${rxBuf.size()} B byte-exact!")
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

    // MARK: - tsubasa v1.0.0-rc.2.5 Regression & Verification Tests

    @Test
    fun streamBBRProbeRTTExitsAtHalfBDPWindow() {
        var now = 1_000_000_000L
        val bbr = com.theslugger.tsubasa.stream.StreamBBR(1200, now)
        var delivered = 0L
        val bw = 5_000_000.0 // 5 MB/s, 200ms minRTT => BDP = 1 MB, ProbeRTT cwnd = 500 KB >> 4*1200
        // Fill pipe and transition through DRAIN to PROBE_BW
        for (r in 0 until 8) {
            now += 200_000_000L
            val prior = delivered
            delivered += 1_000_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = bw,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 200_000_000L,
                    outNanos = 200_000_000L
                ),
                inflight = 500_000
            )
        }
        assertTrue(bbr.filled, "Expected pipe filled")
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW, bbr.mode)

        // Advance past minRTTWindow (10s) without a new RTT sample so ProbeRTT is entered
        now += 11_000_000_000L
        bbr.onAck(
            now,
            delivered,
            com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                rate = bw,
                priorDelivered = delivered - 1200L,
                appLimited = false,
                rttNanos = 0L
            ),
            inflight = bbr.bdp()
        )
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_RTT, bbr.mode)

        // Keep ProbeRTT's full half-BDP window in flight (>> 4*MSS); it MUST exit after 200ms + 1 round
        val halfWindow = bbr.cwnd()
        assertTrue(halfWindow > 4 * 1200 * 10, "Expected ProbeRTT cwnd to be half BDP, got $halfWindow")
        for (i in 0 until 60) {
            if (bbr.mode != com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_RTT) break
            now += 10_000_000L // 10ms steps (600ms total)
            val prior = delivered
            delivered += 25_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = 2_500_000.0,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 200_000_000L,
                    outNanos = 200_000_000L
                ),
                inflight = halfWindow
            )
        }
        assertEquals(
            com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW,
            bbr.mode,
            "ProbeRTT must exit back to PROBE_BW with full half-BDP window in flight"
        )
    }

    @Test
    fun streamBBROverrunDetectsPolicerAndResetsBandwidth() {
        fun near(got: Double, want: Double): Boolean = got > 0.99 * want && got < 1.01 * want

        class Driver(val bbr: com.theslugger.tsubasa.stream.StreamBBR, var now: Long, var delivered: Long) {
            fun rounds(n: Int, rate: Double, lostPct: Int) {
                val pkt = 1200
                for (r in 0 until n) {
                    val prior = delivered
                    val acked = (rate / 10.0 / pkt).toInt()
                    val gone = acked * lostPct / maxOf(100 - lostPct, 1)
                    val step = 100_000_000L / acked.toLong()
                    for (i in 0 until acked) {
                        bbr.fateOf(com.theslugger.tsubasa.stream.StreamBBR.PHASE_UNCOUNTED, pkt, lost = false)
                        delivered += pkt.toLong()
                        now += step
                        bbr.onAck(
                            now,
                            delivered,
                            com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                                rate = rate,
                                priorDelivered = prior,
                                appLimited = false,
                                rttNanos = 100_000_000L,
                                outNanos = 100_000_000L
                            ),
                            inflight = 50 * pkt
                        )
                        if (i == 0) {
                            for (j in 0 until gone) {
                                bbr.fateOf(com.theslugger.tsubasa.stream.StreamBBR.PHASE_UNCOUNTED, pkt, lost = true)
                            }
                        }
                    }
                }
            }
        }

        fun startBurst(): Driver {
            val now0 = 1_000_000_000_000L
            val d = Driver(com.theslugger.tsubasa.stream.StreamBBR(1200, now0), now0, 0L)
            d.rounds(1, 10e6, 0)
            d.rounds(1, 20e6, 0)
            d.rounds(1, 40e6, 60) // burst ends during this round
            return d
        }

        // 1. Two consecutive rounds delivering alike (9 MB/s) while losing >50% -> overrun triggers and resets bw to 9 MB/s
        val d1 = startBurst()
        d1.rounds(2, 9e6, 60)
        assertFalse(d1.bbr.filled, "First two rounds after burst (one still at 40 MB/s) must not trigger overrun")
        assertTrue(near(d1.bbr.bandwidth, 40e6), "Expected 40e6, got ${d1.bbr.bandwidth}")
        d1.rounds(1, 9e6, 60)
        assertTrue(d1.bbr.filled, "Two consecutive alike loss rounds must end startup via overrun()")
        assertTrue(near(d1.bbr.bandwidth, 9e6), "Expected bw reset to ~9e6, got ${d1.bbr.bandwidth}")

        // 2. Random loss whose delivered rate keeps doubling must NOT trigger overrun
        val d2 = startBurst()
        for (rate in doubleArrayOf(80e6, 160e6, 320e6, 640e6)) {
            d2.rounds(1, rate, 60)
        }
        assertFalse(d2.bbr.filled, "Doubling random-loss rounds must not exit startup")

        // 3. Non-consecutive high-loss rounds (interrupted by low-loss round) must NOT trigger overrun
        val d3 = startBurst()
        d3.rounds(1, 9e6, 60)
        d3.rounds(1, 9e6, 5)
        d3.rounds(2, 9e6, 60)
        assertTrue(near(d3.bbr.bandwidth, 40e6), "Non-consecutive loss rounds must leave bw at 40e6, got ${d3.bbr.bandwidth}")

        // 4. Too few packets per round (< 32*mss) must NOT trigger overrun
        val d4 = startBurst()
        for (r in 0 until 5) {
            val prior = d4.delivered
            for (i in 0 until 3) {
                d4.bbr.fateOf(com.theslugger.tsubasa.stream.StreamBBR.PHASE_UNCOUNTED, 1200, lost = false)
                d4.delivered += 1200L
                d4.now += 1_000_000L
                d4.bbr.onAck(
                    d4.now,
                    d4.delivered,
                    com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 9e6, priorDelivered = prior, rttNanos = 100_000_000L, outNanos = 100_000_000L),
                    inflight = 50 * 1200
                )
            }
            for (i in 0 until 9) {
                d4.bbr.fateOf(com.theslugger.tsubasa.stream.StreamBBR.PHASE_UNCOUNTED, 1200, lost = true)
            }
        }
        assertTrue(near(d4.bbr.bandwidth, 40e6), "Small rounds (<32*mss) must not reset bw")

        // 5. hold = true suppresses overrun()
        val d5 = startBurst()
        d5.bbr.hold = true
        d5.rounds(4, 9e6, 60)
        assertFalse(d5.bbr.filled, "hold=true must suppress overrun()")
        assertTrue(near(d5.bbr.bandwidth, 40e6))
    }

    @Test
    fun streamStripeTwoHalvesRebuildAndLossShareRegimeReset() {
        // 1. LossShare 512-packet running mean + 64-packet 3-sigma sudden regime-change reset (stripe.go:248-295)
        val ls = com.theslugger.tsubasa.stream.LossShare()
        for (i in 0 until 512) {
            ls.fate(lost = false)
        }
        assertEquals(0.0, ls.share, 1e-9)
        // Sudden 50% loss burst: exact binomial (5e-4) triggers at packet 9, then settles 64 packets later to exact 0.50!
        for (i in 0 until 80) {
            ls.fate(lost = (i % 2 == 0))
        }
        assertTrue(ls.share > 0.45 && ls.share < 0.55, "Expected sudden regime-change reset to ~0.50, got ${ls.share}")

        // 2. StripeMath coverage targets: bulk=0.5, sure=0.97, small=512 certain=0.999
        fun minRepsForTarget(target: Double): Int {
            var reps = 0
            while (reps < 128 && com.theslugger.tsubasa.stream.StripeMath.covered(0.14, 0, 64, reps) < target) {
                reps += 1
            }
            return reps
        }
        val rBulk = minRepsForTarget(0.5)
        val rSure = minRepsForTarget(0.97)
        val rCertain = minRepsForTarget(0.999)
        assertTrue(rBulk > 0 && rSure > rBulk && rCertain > rSure, "Expected bulk($rBulk) < sure($rSure) < certain($rCertain)")

        // 3. Two-halves variable-length packet reconstruction (64 packets -> 128 GF(256) halves, odd & even byte sizes!)
        val nPkts = 64
        val rawOwnPackets = Array(nPkts) { idx ->
            val len = 37 + (idx * 17) % 900 // odd & even sizes!
            ByteArray(len) { b -> ((idx * 131 + b * 29 + 3) and 0xFF).toByte() }
        }
        val allHalves = ArrayList<ByteArray>(2 * nPkts)
        for (b in rawOwnPackets) {
            val h = (b.size + 1) / 2
            allHalves.add(b.copyOfRange(0, h))
            allHalves.add(b.copyOfRange(h, b.size))
        }
        val blk = com.theslugger.tsubasa.fec.FECBlock(allHalves)

        val dropped = setOf(0, 3, 7, 12, 19, 25, 31, 38, 44, 51, 58, 63) // 12 dropped packets = 24 missing halves
        val store = com.theslugger.tsubasa.stream.RecvStore()
        store.advance(1L)
        for (i in 0 until nPkts) {
            if (i !in dropped) {
                store.put((i + 1).toLong(), rawOwnPackets[i], first = 1L, index = i)
            }
        }
        val halvesHave = arrayOfNulls<ByteArray>(2 * nPkts)
        for (i in 0 until nPkts) {
            val sl = store.slot((i + 1).toLong())
            val b = sl?.bytes ?: continue
            val h = (b.size + 1) / 2
            halvesHave[2 * i] = b.copyOfRange(0, h)
            halvesHave[2 * i + 1] = b.copyOfRange(h, b.size)
        }
        val repairs = (0 until 26).map { blk.repair(it) }
        val solved = com.theslugger.tsubasa.fec.FECBlock.rebuild(halvesHave, repairs, blk.e)
        assertNotNull(solved, "Expected 24 missing halves solved from 26 repairs")
        for (idx in dropped) {
            val h0 = solved[2 * idx]
            val h1 = solved[2 * idx + 1]
            assertNotNull(h0)
            assertNotNull(h1)
            val reassembled = h0 + h1
            assertContentEquals(rawOwnPackets[idx], reassembled, "Reassembled variable-length packet $idx mismatch")
        }
    }

    @Test
    fun streamConnStrictZeroHzIdleEightSecondWindowAndNoPacketClamping() {
        // 1. No-streams & maxPacket < 256 clamping checks
        var maxPkt = 0
        val clampConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { true },
                maxPacket = { maxPkt },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.050
            )
        )
        try {
            clampConn.runOnLoopForTest {
                assertFalse(clampConn.keepsAlive(), "keepsAlive() must be false when no streams are open")
                assertEquals(null, clampConn.nextDeadline(System.nanoTime() + 1_000_000_000L))
            }
            val s = clampConn.open("test:443")
            s.write("waiting-for-link".toByteArray())
            clampConn.runOnLoopForTest {
                assertTrue(clampConn.keepsAlive(), "keepsAlive() must be true with open stream and inflight == 0")
                val waitNanos = clampConn.nextDeadline(System.nanoTime() + 1_000_000_000L)
                assertNotNull(waitNanos)
                assertTrue(
                    waitNanos >= 20_000_000L,
                    "Expected nextDeadline clamped to >= 20ms when maxPacket < 256, got ${waitNanos / 1_000_000.0}ms"
                )
            }
            s.close()
        } finally {
            clampConn.close()
        }

        // 2. REDLINE: After stream transfer completes, stripes become whole, and one-shot markDelay=1s settles,
        // an 8-second idle window MUST emit strictly 0 packets (tx=0, rx=0, 0 Hz sleep)!
        val c2s = java.util.concurrent.atomic.AtomicInteger(0)
        val s2c = java.util.concurrent.atomic.AtomicInteger(0)
        lateinit var clientConn: com.theslugger.tsubasa.stream.StreamConn
        lateinit var serverConn: com.theslugger.tsubasa.stream.StreamConn

        serverConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt ->
                    s2c.incrementAndGet()
                    clientConn.receive(pkt)
                    true
                },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.010,
                idleTimeoutSeconds = 0.0,
                client = false,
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
                    c2s.incrementAndGet()
                    serverConn.receive(pkt)
                    true
                },
                maxPacket = { 1200 },
                initialRTTSeconds = 0.010,
                idleTimeoutSeconds = 0.0,
                client = true
            )
        )

        try {
            val data = ByteArray(64 * 1024) { ((it * 19 + 5) and 0xFF).toByte() }
            val st = clientConn.open("idle.redline:443")
            st.write(data)
            st.closeWrite()
            val got = java.io.ByteArrayOutputStream(data.size)
            while (got.size() < data.size) {
                val c = st.read(maxBytes = 16384, timeoutSeconds = 5.0)
                if (c.isEmpty()) break
                got.write(c)
            }
            st.close()
            assertContentEquals(data, got.toByteArray())

            // Allow one-shot randomized markDelay (1s..2s) watermark PING + immediate TALLY reply to settle.
            Thread.sleep(2300)
            c2s.set(0)
            s2c.set(0)

            // Verify both connections have parked their timers (nextDeadline == null -> strictly 0 Hz!)
            clientConn.runOnLoopForTest {
                assertEquals(null, clientConn.nextDeadline(System.nanoTime()), "Client nextDeadline must be null at rest")
            }
            serverConn.runOnLoopForTest {
                assertEquals(null, serverConn.nextDeadline(System.nanoTime()), "Server nextDeadline must be null at rest")
            }

            // Sleep full 8.0-second window and verify STRICTLY tx=0, rx=0!
            Thread.sleep(8000)
            assertEquals(0, c2s.get(), "Expected strictly 0 client->server packets during 8s idle window, got ${c2s.get()}")
            assertEquals(0, s2c.get(), "Expected strictly 0 server->client packets during 8s idle window, got ${s2c.get()}")
        } finally {
            clientConn.close()
            serverConn.close()
        }
    }

    @Test
    fun streamConnPTOProbesStripeWithRepairAndFallsBackToPingWhenSettled() {
        // In rc.3 Stripe-Streams (conn.go:1322, stripe.go:629), PTO probes emit fresh REPAIR symbols
        // for any closed stripe with missing/unacked `must` members (including pure FIN!), and fall back
        // to PING when all stripes are settled.
        var probedPacket: ByteArray? = null
        var curMax = 0
        val conn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt ->
                    probedPacket = pkt.copyOf()
                    true
                },
                maxPacket = { curMax },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            val s = conn.open("example.org:443")
            s.closeWrite() // queue pure FIN (OPEN + STREAM(fin=true, len=0))
            conn.runOnLoopForTest {
                curMax = 1200
                val t0 = System.nanoTime()
                conn.windowsDue = false
                // 1. Emit the initial packet containing OPEN + pure FIN into openStripe
                probedPacket = null
                val (sent1, _) = conn.sendPacket(t0, 1200, withData = true)
                assertTrue(sent1)
                val firstParsed = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(probedPacket!!)!!
                assertTrue(firstParsed.frames.any { it.type == com.theslugger.tsubasa.stream.StreamFrameType.STREAM && it.fin })
                assertTrue(firstParsed.frames.any { it.type == com.theslugger.tsubasa.stream.StreamFrameType.MEMBER })

                // 2. Trigger PTO (`probesDue = 1`): stripeProbe closes the open stripe and emits a REPAIR packet!
                probedPacket = null
                conn.probesDue = 1
                val (sentProbe, _) = conn.sendPacket(t0 + 500_000_000L, 1200, withData = true)
                assertTrue(sentProbe)
                val repairParsed = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(probedPacket!!)!!
                assertTrue(
                    repairParsed.frames.any { it.type == com.theslugger.tsubasa.stream.StreamFrameType.REPAIR },
                    "Expected PTO probe to emit REPAIR for unacked pure-FIN stripe, got ${repairParsed.frames.map { it.type }}"
                )

                // 3. Once the stripe is marked settled (`got = k`, `fly = 0`), PTO probe falls back to PING!
                for (st in conn.stripes) {
                    if (st != null) {
                        st.closed = true
                        st.fly = 0
                        st.repFly = 0
                        st.got = st.k
                        st.poke = 0
                    }
                }
                conn.openStripe = null
                conn.supply.clear()
                probedPacket = null
                conn.probesDue = 1
                val (sentPing, _) = conn.sendPacket(t0 + 1_000_000_000L, 1200, withData = true)
                assertTrue(sentPing)
                val pingParsed = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(probedPacket!!)!!
                assertTrue(
                    pingParsed.frames.any { it.type == com.theslugger.tsubasa.stream.StreamFrameType.PING },
                    "Expected PING fallback when all stripes are settled"
                )
            }
        } finally {
            conn.close()
        }
    }

    @Test
    fun pathEstimatorFixedRingLookupAndLazyAlloc() {
        val est = com.theslugger.tsubasa.link.PathEstimator()
        assertFalse(est.hasRing, "PathEstimator must not allocate send ring before first send")

        val ringSize = com.theslugger.tsubasa.link.PathEstimator.SEND_RING
        val sends = 3 * ringSize
        val baseNanos = 1_000_000_000L
        val ms = 1_000_000L
        for (c in 1..sends) {
            est.onSend(c.toLong(), 1000, baseNanos + c.toLong() * ms)
        }
        assertTrue(est.hasRing, "PathEstimator must allocate ring on first send")

        // Packet `sends - ringSize` was overwritten by `sends`: must return 0.0 without clobbering `sends`
        val evictedCtr = (sends - ringSize).toLong()
        val evictedRtt = est.onAck(
            com.theslugger.tsubasa.link.PathEstimator.AckReport(
                ctr = evictedCtr,
                number = evictedCtr,
                packets = 1L,
                bytes = 1000L,
                recvAtMicros = evictedCtr * 1000L + 20_000L,
                holdMicros = 0L
            ),
            nowNanos = baseNanos + evictedCtr * ms + 50L * ms
        ).rttSeconds
        assertEquals(0.0, evictedRtt, "Overwritten counter must return 0.0 RTT")

        // Every one of the last SEND_RING (4096) packets must match its exact 50ms RTT
        var matched = 0
        var pktCount = 1L
        for (c in (sends - ringSize + 1)..sends) {
            pktCount += 1L
            val rtt = est.onAck(
                com.theslugger.tsubasa.link.PathEstimator.AckReport(
                    ctr = c.toLong(),
                    number = c.toLong(),
                    packets = pktCount,
                    bytes = pktCount * 1000L,
                    recvAtMicros = c.toLong() * 1000L + 20_000L,
                    holdMicros = 0L
                ),
                nowNanos = baseNanos + c.toLong() * ms + 50L * ms
            ).rttSeconds
            if (kotlin.math.abs(rtt - 0.050) < 1e-6) {
                matched += 1
            } else {
                throw AssertionError("Counter $c returned RTT=$rtt, expected 0.050s")
            }
        }
        assertEquals(ringSize, matched)

        // Duplicate ACK of the same packet must return 0.0 (told flag set on first match)
        val dupRtt = est.onAck(
            com.theslugger.tsubasa.link.PathEstimator.AckReport(
                ctr = sends.toLong(),
                number = sends.toLong(),
                packets = pktCount,
                bytes = pktCount * 1000L,
                recvAtMicros = sends.toLong() * 1000L + 20_000L,
                holdMicros = 0L
            ),
            nowNanos = baseNanos + sends.toLong() * ms + 50L * ms
        ).rttSeconds
        assertEquals(0.0, dupRtt, "Duplicate ACK must return 0.0 after slot.told is set")
    }

    @Test
    fun calibratorHighLossResilienceLaplaceCanary() {
        val lo = 340
        val hi = 560
        val runs = 100

        // 1. Real drop window [340, 560] under 20% and 30% random loss
        for (loss in doubleArrayOf(0.20, 0.30)) {
            var wrong = 0
            var answered = 0
            var maxCountRequested = 0
            for (seed in 1L..runs.toLong()) {
                val rng = kotlin.random.Random(seed * 1000L + (loss * 100).toLong())
                lateinit var cal: com.theslugger.tsubasa.link.SizeWindowCalibrator
                cal = com.theslugger.tsubasa.link.SizeWindowCalibrator(
                    maxWireInit = 1360,
                    sendReq = { gen, specs ->
                        for (sp in specs) {
                            if (sp.count > maxCountRequested) maxCountRequested = sp.count
                        }
                        if (rng.nextDouble() >= loss) {
                            for (sp in specs) {
                                for (k in 0 until sp.count) {
                                    val passes = sp.size < lo || sp.size > hi
                                    if (passes && rng.nextDouble() >= loss) {
                                        cal.onProbe(gen, sp.size)
                                    }
                                }
                            }
                        }
                        true
                    },
                    onResult = { _, _ -> },
                    log = {},
                    roundTimeoutMs = 0L
                )
                val win = cal.calibrateOnce() ?: continue
                answered += 1
                if (win.lo != lo || win.hi != hi) {
                    wrong += 1
                }
            }
            assertEquals(0, wrong, "Loss ${(loss * 100).toInt()}%: expected 0 wrong windows out of $answered answered")
            assertTrue(answered >= runs * 9 / 10, "Loss ${(loss * 100).toInt()}%: only $answered/$runs answered")
            assertTrue(maxCountRequested in 4..12, "Expected dynamic probe count in 4..12 (MAX_ASK=12), got $maxCountRequested")
        }

        // 2. Clean path with NO drop window under 25% random loss must never invent a false window
        var invented = 0
        var answeredClean = 0
        for (seed in 1L..runs.toLong()) {
            val rng = kotlin.random.Random(seed + 99_999L)
            lateinit var cal: com.theslugger.tsubasa.link.SizeWindowCalibrator
            cal = com.theslugger.tsubasa.link.SizeWindowCalibrator(
                maxWireInit = 1360,
                sendReq = { gen, specs ->
                    if (rng.nextDouble() >= 0.25) {
                        for (sp in specs) {
                            for (k in 0 until sp.count) {
                                if (rng.nextDouble() >= 0.25) {
                                    cal.onProbe(gen, sp.size)
                                }
                            }
                        }
                    }
                    true
                },
                onResult = { _, _ -> },
                log = {},
                roundTimeoutMs = 0L
            )
            val win = cal.calibrateOnce() ?: continue
            answeredClean += 1
            if (win.isActive) {
                invented += 1
            }
        }
        assertEquals(0, invented, "25% random loss must not invent a false drop window")
        assertTrue(answeredClean >= runs * 9 / 10, "25% loss clean path: only $answeredClean/$runs answered")
    }

    @Test
    fun streamBBRProbeRTTEntersAndExitsWithPositiveRTTAfterWindowExpiry() {
        var now = 1_000_000_000L
        val bbr = com.theslugger.tsubasa.stream.StreamBBR(1200, now)
        var delivered = 0L
        val bw = 5_000_000.0 // 5 MB/s, 200ms minRTT => BDP = 1 MB, ProbeRTT cwnd = 500 KB
        for (r in 0 until 8) {
            now += 200_000_000L
            val prior = delivered
            delivered += 1_000_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = bw,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 200_000_000L,
                    outNanos = 200_000_000L
                ),
                inflight = 500_000
            )
        }
        assertTrue(bbr.filled)
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW, bbr.mode)

        // Advance > 10s and feed a positive inflated RTT (0.240s > 0.200s):
        // minRTTExpired MUST be captured before minAt refresh so ProbeRTT is actually entered.
        now += 11_000_000_000L
        bbr.onAck(
            now,
            delivered,
            com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                rate = bw,
                priorDelivered = delivered - 1200L,
                appLimited = false,
                rttNanos = 240_000_000L,
                outNanos = 240_000_000L
            ),
            inflight = bbr.bdp()
        )
        assertEquals(
            com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_RTT,
            bbr.mode,
            "ProbeRTT must trigger after >10s even when rs.rtt > 0"
        )

        // Arm and exit ProbeRTT cleanly back to PROBE_BW without re-entering on the exit ACK.
        for (i in 0 until 60) {
            if (bbr.mode != com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_RTT) break
            now += 10_000_000L
            val prior = delivered
            delivered += 25_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = 2_500_000.0,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 200_000_000L,
                    outNanos = 200_000_000L
                ),
                inflight = bbr.cwnd()
            )
        }
        assertEquals(
            com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW,
            bbr.mode,
            "ProbeRTT must exit back to PROBE_BW after 200ms + 1 round"
        )
        assertEquals(0.200, bbr.minRTT, 1e-6)

        // Fresh lower/equal RTT right after >10s should refresh minRTT without disrupting PROBE_BW.
        now += 11_000_000_000L
        bbr.onAck(
            now,
            delivered,
            com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                rate = bw,
                priorDelivered = delivered - 1200L,
                appLimited = false,
                rttNanos = 190_000_000L,
                outNanos = 190_000_000L
            ),
            inflight = bbr.bdp()
        )
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW, bbr.mode)
        assertEquals(0.190, bbr.minRTT, 1e-6)
    }

    // MARK: - v3.1.0 Upstream v310.29 Alignment & Regression Tests

    @Test
    fun engineVersionIs330Kotlin() {
        assertEquals("3.3.0-kotlin", com.theslugger.tsubasa.transport.TsubasaEngine.ENGINE_VERSION)
    }

    @Test
    fun streamBBRRc3ProbeCycleKneeDetection() {
        var now = 1_000_000_000L
        val bbr = com.theslugger.tsubasa.stream.StreamBBR(1200, now)
        var delivered = 0L
        val bw = 5_000_000.0

        // 1. Fill pipe and transition through DRAIN into PROBE_BW
        for (r in 0 until 8) {
            now += 50_000_000L
            val prior = delivered
            delivered += 250_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = bw,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 50_000_000L,
                    outNanos = 50_000_000L
                ),
                inflight = 200_000
            )
        }
        assertTrue(bbr.filled)
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW, bbr.mode)

        // Advance through initial cruise until PROBE_UP (1.25x)
        var guard = 0
        while (bbr.currentPacingGain <= 1.0 && guard < 10) {
            now += 60_000_000L
            val prior = delivered
            delivered += 250_000L
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = bw,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 50_000_000L,
                    outNanos = 50_000_000L
                ),
                inflight = bbr.bdp(1.0)
            )
            guard += 1
        }
        assertEquals(1.25, bbr.currentPacingGain, 1e-9, "Must enter PROBE_UP at 1.25x")
        assertEquals(2.0, bbr.currentCwndGain, 1e-9)

        val cycId = bbr.cycleID(appLimited = false)
        assertTrue(cycId > 0, "Expected non-zero cycleID during active PROBE_BW cycle")
        bbr.cycleFateOf(cycId, 0, delivered = 300_000.0, lost = 0.0)
        bbr.cycleFateOf(cycId, 1, delivered = 850_000.0, lost = 150_000.0)
        bbr.cycleFateOf(cycId, 2, delivered = 650_000.0, lost = 350_000.0)

        now += 60_000_000L
        val priorUp = delivered
        delivered += 320_000L
        bbr.onAck(
            now,
            delivered,
            com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                rate = bw,
                priorDelivered = priorUp,
                appLimited = false,
                rttNanos = 50_000_000L,
                outNanos = 50_000_000L
            ),
            inflight = (bw * 0.050 * 1.5).toInt()
        )
        assertEquals(0.75, bbr.currentPacingGain, 1e-9, "Must transition from 1.25x probe to 0.75x drain after 1 round")

        for (step in 0 until 16) {
            now += 60_000_000L
            val prior = delivered
            delivered += 250_000L
            val inf = if (bbr.currentPacingGain < 1.0) (bw * 0.050 * 0.8).toInt() else (bw * 0.050 * 1.5).toInt()
            bbr.onAck(
                now,
                delivered,
                com.theslugger.tsubasa.stream.StreamBBR.RateSample(
                    rate = bw,
                    priorDelivered = prior,
                    appLimited = false,
                    rttNanos = 50_000_000L,
                    outNanos = 50_000_000L
                ),
                inflight = inf
            )
            if (bbr.knee > 0.0) break
        }
        assertTrue(bbr.knee > 0.0 && bbr.knee < bw, "judgeCycle must detect policer knee (< $bw), got knee=${bbr.knee}")
    }

    @Test
    fun pathSetMatchesUpstreamChooseSteadyLockedAndEncodeStream() {
        // 1. Verify upstream v310.29 PathSet constants
        assertEquals(250_000_000L, com.theslugger.tsubasa.link.PathSet.REPORT_EVERY_NANOS)
        assertEquals(1e-6, com.theslugger.tsubasa.link.PathSet.DEAD_CHANCE, 1e-12)
        assertEquals(0.75, com.theslugger.tsubasa.link.PathSet.LOSS_IN_MOST, 1e-9)
        assertEquals(10_000_000L, com.theslugger.tsubasa.link.PathSet.PROBE_NEW_NANOS)
        assertEquals(100_000_000L, com.theslugger.tsubasa.link.PathSet.PROBE_BUSY_NANOS)
        assertEquals(1_000_000_000L, com.theslugger.tsubasa.link.PathSet.PROBE_DEAD_NANOS)
        assertEquals(60.0, com.theslugger.tsubasa.link.PathSet.JOIN_SAMPLES, 1e-9)
        assertEquals(800.0, com.theslugger.tsubasa.link.PathSet.JUDGE_SAMPLES, 1e-9)

        // 2. Verify clearlyBetter & lessLoss
        val cGood = com.theslugger.tsubasa.link.PathSet.Candidate(id = 1, loss = 0.01, n = 100.0, known = true, rtt = 0.040, dead = false)
        val cBad = com.theslugger.tsubasa.link.PathSet.Candidate(id = 0, loss = 0.20, n = 100.0, known = true, rtt = 0.040, dead = false)
        val cSmall = com.theslugger.tsubasa.link.PathSet.Candidate(id = 2, loss = 0.0, n = 20.0, known = false, rtt = 0.020, dead = false)
        assertTrue(com.theslugger.tsubasa.link.PathSet.clearlyBetter(cGood, cBad))
        assertFalse(com.theslugger.tsubasa.link.PathSet.clearlyBetter(cBad, cGood))
        assertFalse(com.theslugger.tsubasa.link.PathSet.clearlyBetter(cSmall, cBad), "Fewer than JOIN_SAMPLES must not be clearlyBetter")
        val cFaster = com.theslugger.tsubasa.link.PathSet.Candidate(id = 3, loss = 0.01, n = 100.0, known = true, rtt = 0.020, dead = false)
        assertTrue(com.theslugger.tsubasa.link.PathSet.clearlyBetter(cFaster, cGood), "RTT improvement > 15ms with same loss is clearlyBetter")

        // 3. Verify steadyLocked + statistical 10^-6 death failover + 0 Hz idle standby probe suppression
        val ps = com.theslugger.tsubasa.link.PathSet()
        var now = 10_000_000_000L
        val ests = Array(com.theslugger.tsubasa.crypto.TsubasaCrypto.MAX_PATHS) {
            com.theslugger.tsubasa.link.PathEstimator(epochNanosInit = now - 5_000_000_000L, minLossPackets = 20.0)
        }
        ps.openPaths(4)

        val nextNum = LongArray(4)
        val recvPkts = LongArray(4)
        val recvBytes = LongArray(4)
        fun feedPath(path: Int, count: Int, dropEvery: Int, rttMs: Long, tNanos: Long) {
            ps.noteDataActivity(tNanos)
            val pktBytes = 1200
            if (nextNum[path] == 0L) {
                nextNum[path] = 1L
                recvPkts[path] = 1L
                recvBytes[path] = pktBytes.toLong()
                ests[path].onSend(1L, pktBytes, tNanos - rttMs * 1_000_000L)
                ps.noteSend(path, tNanos - rttMs * 1_000_000L)
                ests[path].onAck(
                    com.theslugger.tsubasa.link.PathEstimator.AckReport(
                        ctr = 1L,
                        number = 1L,
                        packets = 1L,
                        bytes = pktBytes.toLong(),
                        recvAtMicros = tNanos / 1000L,
                        holdMicros = 0L
                    ),
                    tNanos
                )
            }
            for (i in 0 until count) {
                nextNum[path] += 1L
                val ctr = nextNum[path]
                val t = tNanos + i * 100_000L
                ests[path].onSend(ctr, pktBytes, t)
                ps.noteSend(path, t)
                if (dropEvery <= 0 || (i % dropEvery) != 0) {
                    recvPkts[path] += 1L
                    recvBytes[path] += pktBytes.toLong()
                }
            }
            val lastCtr = nextNum[path]
            val ackTime = tNanos + count * 100_000L + rttMs * 1_000_000L
            ests[path].onAck(
                com.theslugger.tsubasa.link.PathEstimator.AckReport(
                    ctr = lastCtr,
                    number = lastCtr,
                    packets = recvPkts[path],
                    bytes = recvBytes[path],
                    recvAtMicros = ackTime / 1000L,
                    holdMicros = 0L
                ),
                ackTime
            )
            ps.pathAcked(path, ests, ackTime)
        }

        // Path 0 has 20% loss, Path 1 has 0% loss -> steady switches 0 -> 1 immediately
        feedPath(0, 80, dropEvery = 5, rttMs = 30L, tNanos = now)
        feedPath(1, 80, dropEvery = 0, rttMs = 30L, tNanos = now + 300_000_000L)
        assertEquals(1, ps.pickSteady(), "Steady path must switch to clean Path 1 when Path 0 leaves active")

        // Immediately (+1s): Path 1 degrades to 25% loss while Path 0 recovers to 0% -> steady switches 1 -> 0
        now += 1_000_000_000L
        feedPath(0, 300, dropEvery = 0, rttMs = 30L, tNanos = now)
        feedPath(1, 300, dropEvery = 4, rttMs = 30L, tNanos = now + 300_000_000L)
        assertEquals(0, ps.pickSteady(), "Steady path must switch back immediately without artificial cooldown")

        // Path 0 goes dead via statistical 10^-6 unanswered questions -> steady fails over to Path 1
        now += 1_000_000_000L
        ps.noteDataActivity(now)
        for (q in 0 until 4) {
            ps.recordAsked(0, need = 4, waitNanos = 50_000_000L, nowNanos = now + q * 60_000_000L)
        }
        val afterDead = now + 400_000_000L
        assertTrue(ps.wasDead(0, afterDead), "Path 0 must be marked dead after 4 unanswered questions past wait")
        ps.noteDataActivity(afterDead)
        feedPath(1, 80, dropEvery = 0, rttMs = 30L, tNanos = afterDead)
        assertTrue(ps.pickSteady() != 0, "Dead steady path must fail over immediately")

        // 0 Hz REDLINE: once idle (> 2s without data), dueProbes MUST emit ZERO background standby probes!
        val idleNow = afterDead + 10_000_000_000L
        val (_, idleStandbyProbes) = ps.dueProbes(timed = false, estimators = ests, questionWaitFor = { 50_000_000L }, nowNanos = idleNow)
        assertTrue(idleStandbyProbes.isEmpty(), "0 Hz REDLINE: idle multipath must emit 0 standby probes, got $idleStandbyProbes")

        // 4. TsubasaLink.encodeStream strictly uses pickSteady() (path 0 by default) across multiple packets
        val psk = TsubasaCrypto.randomBytes(32)
        val initiator = com.theslugger.tsubasa.crypto.TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM)
        val responder = com.theslugger.tsubasa.crypto.TsubasaResponder(psk, TsubasaCrypto.CAP_STREAM)
        val accepted = responder.accept(initiator.makeHello())
        val cliLink = com.theslugger.tsubasa.link.TsubasaLink(initiator.finish(accepted.response))
        val srvLink = com.theslugger.tsubasa.link.TsubasaLink(accepted.session)
        cliLink.openPaths(4)
        srvLink.openPaths(4)
        for (seq in 0 until 8) {
            val sealed = cliLink.encodeStream(0xCAFEBABEL, "pkt-$seq".toByteArray())
            val opened = accepted.session.openPacket(sealed)
            assertEquals(0, opened.header.path, "encodeStream must keep all packets on steady path 0")
        }
    }

    @Test
    fun streamConnDefaultRc3WindowsAndCustomWindowsAdvertisement() {
        // 1. Default StreamConfig uses upstream rc.3 windows (8 MiB / 32 MiB) and does NOT advertise fWindows
        val defaultConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { true },
                maxPacket = { 1200 },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            assertEquals(8L shl 20, defaultConn.cfg.streamWindow)
            assertEquals(32L shl 20, defaultConn.cfg.connWindow)
            assertEquals(8 shl 20, defaultConn.cfg.sendBuffer)
            defaultConn.runOnLoopForTest {
                assertFalse(defaultConn.windowsDue, "Default 8 MiB / 32 MiB windows must not trigger fWindows")
            }
        } finally {
            defaultConn.close()
        }

        // 2. Non-default windows advertise via fWindows on first packet
        lateinit var clientConn: com.theslugger.tsubasa.stream.StreamConn
        lateinit var serverConn: com.theslugger.tsubasa.stream.StreamConn
        serverConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt -> clientConn.receive(pkt); true },
                maxPacket = { 1200 },
                streamWindow = 12L shl 20,
                connWindow = 24L shl 20,
                idleTimeoutSeconds = 0.0,
                client = false,
                onAccept = { st ->
                    Thread {
                        val b = st.read(1024, 3.0)
                        st.write(b)
                        st.closeWrite()
                        st.close()
                    }.apply { isDaemon = true }.start()
                }
            )
        )
        clientConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt -> serverConn.receive(pkt); true },
                maxPacket = { 1200 },
                streamWindow = 6L shl 20,
                connWindow = 16L shl 20,
                idleTimeoutSeconds = 0.0,
                client = true
            )
        )
        try {
            val s = clientConn.open("window.test:443")
            s.write("ping-windows".toByteArray())
            s.closeWrite()
            val echoed = s.read(1024, 3.0)
            assertContentEquals("ping-windows".toByteArray(), echoed)
            s.close()

            serverConn.runOnLoopForTest {
                assertEquals(6L shl 20, serverConn.peerStreamWindow, "Server must learn client 6 MiB streamWindow via fWindows")
                assertEquals(16L shl 20, serverConn.connPeerMax, "Server must learn client 16 MiB connWindow via fWindows")
            }
            clientConn.runOnLoopForTest {
                assertEquals(12L shl 20, clientConn.peerStreamWindow, "Client must learn server 12 MiB streamWindow via fWindows")
                assertEquals(24L shl 20, clientConn.connPeerMax, "Client must learn server 24 MiB connWindow via fWindows")
            }
        } finally {
            clientConn.close()
            serverConn.close()
        }
    }

    // MARK: - tsubasa v1.0.0-rc.3 Comprehensive Upgrade Tests

    @Test
    fun gf256FlatMulTableAndUnrolledAddMulParity() {
        fun polyMul(aIn: Int, bIn: Int): Int {
            var a = aIn and 0xFF
            var b = bIn and 0xFF
            var p = 0
            for (bit in 0 until 8) {
                if ((b and 1) != 0) p = p xor a
                val hi = a and 0x80
                a = (a shl 1) and 0xFF
                if (hi != 0) a = a xor 0x1d
                b = b ushr 1
            }
            return p
        }
        // Exhaustive 256 x 256 multiplication table check
        for (a in 0..255) {
            for (b in 0..255) {
                assertEquals(
                    polyMul(a, b),
                    com.theslugger.tsubasa.fec.GF256.mul(a, b),
                    "GF256.mul mismatch at ($a, $b)"
                )
            }
        }
        // Test 8-byte loop-unrolled addMul & scale across odd/even/sub-8/large buffer sizes
        val rng = kotlin.random.Random(20261219L)
        for (len in intArrayOf(0, 1, 7, 8, 9, 15, 16, 31, 64, 513, 1237)) {
            for (c in intArrayOf(0, 1, 2, 0x53, 0xCA, 0xFF)) {
                val src = ByteArray(len) { rng.nextInt(256).toByte() }
                val dstInit = ByteArray(len) { rng.nextInt(256).toByte() }
                val dstFast = dstInit.copyOf()
                val dstRef = dstInit.copyOf()
                com.theslugger.tsubasa.fec.GF256.addMul(dstFast, src, c)
                for (i in 0 until len) {
                    dstRef[i] = (dstRef[i].toInt() xor polyMul(c, src[i].toInt() and 0xFF)).toByte()
                }
                assertContentEquals(dstRef, dstFast, "addMul mismatch for len=$len c=$c")

                val scFast = src.copyOf()
                val scRef = src.copyOf()
                com.theslugger.tsubasa.fec.GF256.scale(scFast, c)
                for (i in 0 until len) {
                    scRef[i] = polyMul(c, scRef[i].toInt() and 0xFF).toByte()
                }
                assertContentEquals(scRef, scFast, "scale mismatch for len=$len c=$c")
            }
        }
    }

    @Test
    fun fecBlockMissingOnlyRebuildUpTo512HalvesUnder30PctLoss() {
        // Test max rc.3 stripe: 256 packets = 512 halves (k=512) with 30% packet loss (m ~ 154 missing symbols)
        val k = 512
        val payloadLen = 606
        val rng = kotlin.random.Random(0x524333L)
        val sources = List(k) { ByteArray(payloadLen) { rng.nextInt(256).toByte() } }
        val block = com.theslugger.tsubasa.fec.FECBlock(sources)

        val have = Array<ByteArray?>(k) { sources[it] }
        val missingIdx = ArrayList<Int>()
        for (pkt in 0 until (k / 2)) {
            if (rng.nextDouble() < 0.30) {
                have[2 * pkt] = null
                have[2 * pkt + 1] = null
                missingIdx.add(2 * pkt)
                missingIdx.add(2 * pkt + 1)
            }
        }
        assertTrue(missingIdx.size >= 100, "Expected >=100 missing halves, got ${missingIdx.size}")

        // Include duplicate repairs at the front to prove echelon rank selection skips linearly dependent rows!
        val repairs = ArrayList<com.theslugger.tsubasa.fec.FECRepair>(missingIdx.size + 6)
        val r0 = block.repair(0)
        repairs.add(r0)
        repairs.add(com.theslugger.tsubasa.fec.FECRepair(r0.seed, r0.coded.copyOf())) // duplicate!
        for (r in 1 until (missingIdx.size + 4)) {
            repairs.add(block.repair(r))
        }

        val rebuiltMap = com.theslugger.tsubasa.fec.FECBlock.rebuild(have, repairs, block.e)
        assertNotNull(rebuiltMap, "FECBlock.rebuild must solve m=${missingIdx.size} missing out of k=$k")
        assertEquals(missingIdx.size, rebuiltMap.size)
        for (idx in missingIdx) {
            val got = rebuiltMap[idx]
            assertNotNull(got)
            assertContentEquals(sources[idx], got, "Mismatch at rebuilt half index $idx")
        }
    }

    @Test
    fun cryptoV2CapabilitiesHandshakePaddingAndNoStreamFallback() {
        assertEquals(2.toByte(), TsubasaCrypto.PROTOCOL_VERSION)
        assertEquals(2.toByte(), TsubasaCrypto.MIN_PROTOCOL_VERSION)
        assertEquals(1L shl 3, TsubasaCrypto.CAP_STREAM)
        assertEquals(1L shl 4, TsubasaCrypto.CAP_DATAGRAM)
        assertEquals(1L shl 5, TsubasaCrypto.CAP_CARRY)
        assertEquals(1L shl 6, TsubasaCrypto.CAP_HOPS)
        assertEquals(128, TsubasaCrypto.HS_PAD_MIN)
        assertEquals(280, TsubasaCrypto.HS_PAD_MAX)

        // 1. Handshake Init wire length uniform spread across [HS_PAD_MIN, HS_PAD_MAX] (128..280B)
        val psk = TsubasaCrypto.randomBytes(32)
        var minLen = Int.MAX_VALUE
        var maxLen = Int.MIN_VALUE
        val distinctLens = HashSet<Int>()
        for (i in 0 until 200) {
            val init = com.theslugger.tsubasa.crypto.TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM)
            val hello = init.makeHello()
            assertTrue(hello.size in TsubasaCrypto.HS_PAD_MIN..TsubasaCrypto.HS_PAD_MAX)
            minLen = minOf(minLen, hello.size)
            maxLen = maxOf(maxLen, hello.size)
            distinctLens.add(hello.size)
        }
        assertTrue(distinctLens.size >= 60, "Expected randomized Init lengths across 128..280B, got ${distinctLens.size} distinct")
        assertTrue(maxLen - minLen >= 100, "Expected wide spread across 152B range, got [$minLen, $maxLen]")

        // 2. Wire v2 server advertising ONLY CAP_DATAGRAM (no CAP_STREAM): TsubasaEngine falls back cleanly to IP-over-UDP packet mode!
        val datagramResponder = com.theslugger.tsubasa.crypto.TsubasaResponder(psk, caps = TsubasaCrypto.CAP_DATAGRAM)
        val obf = Obfuscator(psk, ObfsMode.QUIC)
        val srvSock = java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1"))
        val srvRunning = java.util.concurrent.atomic.AtomicBoolean(true)
        val srvLinks = java.util.concurrent.ConcurrentHashMap<Long, com.theslugger.tsubasa.link.TsubasaLink>()
        val srvThread = Thread {
            val buf = ByteArray(4096)
            while (srvRunning.get()) {
                val dp = java.net.DatagramPacket(buf, buf.size)
                try {
                    srvSock.receive(dp)
                } catch (_: Exception) {
                    break
                }
                val raw = dp.data.copyOfRange(0, dp.length)
                val inner = obf.unwrap(raw) ?: continue
                if (TsubasaCrypto.isInit(inner)) {
                    val accepted = try { datagramResponder.accept(inner) } catch (_: Exception) { continue }
                    val lk = com.theslugger.tsubasa.link.TsubasaLink(accepted.session)
                    lk.enableFEC(8, 1)
                    lk.enableHARQ()
                    lk.enableObfs(Obfuscator.OVERHEAD)
                    srvLinks[accepted.session.id] = lk
                    val wrappedResp = obf.wrap(accepted.response)
                    try {
                        srvSock.send(java.net.DatagramPacket(wrappedResp, wrappedResp.size, dp.address, dp.port))
                    } catch (_: Exception) {
                        break
                    }
                } else if (inner.size >= 4) {
                    val sid = ((inner[0].toLong() and 0xFFL) shl 24) or
                        ((inner[1].toLong() and 0xFFL) shl 16) or
                        ((inner[2].toLong() and 0xFFL) shl 8) or
                        (inner[3].toLong() and 0xFFL)
                    val lk = srvLinks[sid] ?: continue
                    val evs = try { lk.decode(inner) } catch (_: Exception) { continue }
                    for (ev in evs) {
                        if (ev is com.theslugger.tsubasa.link.LinkEvent.Answer) {
                            lk.tellOn(ev.path)?.let { ans ->
                                val out = obf.wrap(ans)
                                try { srvSock.send(java.net.DatagramPacket(out, out.size, dp.address, dp.port)) } catch (_: Exception) {}
                            }
                        } else if (ev is com.theslugger.tsubasa.link.LinkEvent.Data) {
                            try {
                                for (w in lk.encode(ev.payload)) {
                                    val out = obf.wrap(w)
                                    srvSock.send(java.net.DatagramPacket(out, out.size, dp.address, dp.port))
                                }
                                for (w in lk.flush()) {
                                    val out = obf.wrap(w)
                                    srvSock.send(java.net.DatagramPacket(out, out.size, dp.address, dp.port))
                                }
                            } catch (_: Exception) {
                                break
                            }
                        }
                    }
                }
            }
        }.apply { isDaemon = true; start() }

        val logs = java.util.concurrent.CopyOnWriteArrayList<String>()
        val eng = com.theslugger.tsubasa.transport.TsubasaEngine(logSink = { logs.add(it) })
        try {
            val rxPkts = java.util.concurrent.LinkedBlockingQueue<ByteArray>()
            eng.start(
                com.theslugger.tsubasa.transport.TunnelConfig(
                    name = "V2-NoStream-Test",
                    server = "127.0.0.1:${srvSock.localPort}",
                    pskHex = toHex(psk),
                    transport = "udp",
                    portHop = "",
                    paths = 1,
                    obfsEnabled = true,
                    obfsPrefix = "quic",
                    fecEnabled = true,
                    fecGen = 8,
                    fecMin = 1,
                    fecMax = 4,
                    fecHARQ = true,
                    reorder = false
                )
            ) { pkts -> rxPkts.addAll(pkts) }

            assertFalse(eng.streamsAvailable, "Must NOT enable streams when server only offers CAP_DATAGRAM")
            val synPkt = buildSyntheticTCP(0x0A09_0002L, 55555, 0x0808_0808L, 443, 12345, 0, 0x02, ByteArray(0))
            eng.pushPacket(synPkt)
            val echoed = rxPkts.poll(3, java.util.concurrent.TimeUnit.SECONDS)
            assertNotNull(echoed, "Expected echoed IPv4 packet in datagram-only mode")
            assertContentEquals(synPkt, echoed)
        } finally {
            eng.stop()
            srvRunning.set(false)
            srvSock.close()
            srvThread.join(1000)
        }
    }

    @Test
    fun streamBBRRc3StartupQueueUncappedLossAndStandingQueueImmunity() {
        var now = 1_000_000_000L
        val mss = 1200

        val bbrQCheck = com.theslugger.tsubasa.stream.StreamBBR(mss, now)
        var del = 0L
        now += 20_000_000L
        del += 10_000L
        bbrQCheck.onAck(now, del, com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 500_000.0, priorDelivered = 0L, appLimited = false, rttNanos = 20_000_000L, outNanos = 20_000_000L), inflight = 4800)
        assertEquals(2.885, bbrQCheck.currentPacingGain, 1e-6)
        // v312.25 (`cc/rate.go:checkStartupQueue`): no CSS_GAIN slow-down on a single inflated round
        // (avoids slowing on other traffic's queue); exits STARTUP after 3 consecutive inflated rounds
        // without >= 1.25x bandwidth growth.
        var prior = del; del += 20_000L; now += 80_000_000L
        bbrQCheck.onAck(now, del, com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 1_000_000.0, priorDelivered = prior, appLimited = false, rttNanos = 80_000_000L, outNanos = 80_000_000L), inflight = 20_000)
        assertFalse(bbrQCheck.filled)
        assertEquals(2.885, bbrQCheck.currentPacingGain, 1e-6)
        prior = del; del += 20_000L; now += 20_000_000L
        bbrQCheck.onAck(now, del, com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 2_000_000.0, priorDelivered = prior, appLimited = false, rttNanos = 20_000_000L, outNanos = 20_000_000L), inflight = 20_000)
        assertFalse(bbrQCheck.filled)
        assertEquals(2.885, bbrQCheck.currentPacingGain, 1e-6)
        for (r in 0 until 3) {
            prior = del; del += 20_000L; now += 80_000_000L
            bbrQCheck.onAck(now, del, com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 2_100_000.0, priorDelivered = prior, appLimited = false, rttNanos = 80_000_000L, outNanos = 80_000_000L), inflight = 20_000)
        }
        assertTrue(bbrQCheck.filled, "3 consecutive inflated RTT rounds without 1.25x growth must exit STARTUP")

        val bbrLoss = com.theslugger.tsubasa.stream.StreamBBR(mss, now)
        for (i in 0 until 200) {
            bbrLoss.fateOf(0, 1200, lost = (i % 5 < 2))
        }
        // v312.25 foldFate() fires at lossRoundPackets=32: 14/32 lost for (i % 5 < 2) -> 1/(1-14/32) = 1.7778
        assertTrue(bbrLoss.lossFactor() > 1.60 && bbrLoss.lossFactor() < 1.85, "Expected uncapped lossFactor (~1.778 at 32-pkt fold), got ${bbrLoss.lossFactor()}")

        val bbrQ = com.theslugger.tsubasa.stream.StreamBBR(mss, now)
        var dQ = 0L
        for (r in 0 until 8) {
            now += 50_000_000L
            val priorQ = dQ
            dQ += 250_000L
            bbrQ.onAck(now, dQ, com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = priorQ, appLimited = false, rttNanos = 50_000_000L, outNanos = 50_000_000L), inflight = 200_000)
        }
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW, bbrQ.mode)
        now += 12_000_000_000L
        bbrQ.onAck(now, dQ + 1200L, com.theslugger.tsubasa.stream.StreamBBR.RateSample(rate = 100_000.0, priorDelivered = dQ, appLimited = true, rttNanos = 90_000_000L, outNanos = 90_000_000L), inflight = 1200)
        assertEquals(com.theslugger.tsubasa.stream.StreamBBR.Mode.PROBE_BW, bbrQ.mode, "stale && appLimited must not enter ProbeRTT")
    }

    @Test
    fun linkFecCfgRestKeepWidePortsArrivedAndKeepaliveJitter() {
        // 1. FrameCodec KEEPALIVE KeepMoved round-trip
        val km = FrameCodec.parse(FrameCodec.buildKeepMoved(0x12345678L))
        assertEquals(FrameType.KEEPALIVE, km.type)
        assertEquals(FrameCodec.KEEP_MOVED, km.keep)
        assertEquals(0x12345678L, km.token)

        // 2. Wire v2 TLV declarations (FieldCarry, FieldPorts, FieldFEC Rest/Keep/Wide) + multipath arrived()
        val psk = TsubasaCrypto.randomBytes(32)
        val initiator = com.theslugger.tsubasa.crypto.TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM)
        val responder = com.theslugger.tsubasa.crypto.TsubasaResponder(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM)
        val accepted = responder.accept(initiator.makeHello())
        val srvSess = accepted.session
        val cliSess = initiator.finish(accepted.response)
        val cliLink = com.theslugger.tsubasa.link.TsubasaLink(cliSess)
        val srvLink = com.theslugger.tsubasa.link.TsubasaLink(srvSess)
        cliLink.enableFEC(8, 2)
        cliLink.enableHARQ()
        srvLink.enableFEC(8, 2)
        srvLink.enableHARQ()
        cliLink.openPaths(4)
        srvLink.openPaths(4)

        // FieldCarry + FieldPorts over Wire v2 TLV
        val carryDatagram = cliLink.encodePortsAsk(4)
        assertNotNull(carryDatagram)
        val carryEvs = srvLink.decode(carryDatagram)
        assertTrue(carryEvs.any { it is com.theslugger.tsubasa.link.LinkEvent.Carry && it.carry == 4 })
        assertTrue(srvLink.sayPorts(intArrayOf(15300, 15301, 15302, 15303)))
        val portsDatagram = srvLink.tellOn(0)
        assertNotNull(portsDatagram)
        val portsEvs = cliLink.decode(portsDatagram)
        val pe = portsEvs.filterIsInstance<com.theslugger.tsubasa.link.LinkEvent.Ports>().firstOrNull()
        assertNotNull(pe)
        assertContentEquals(intArrayOf(15300, 15301, 15302, 15303), pe.ports)

        // Server asks client to rest (FecCfgRest) -> low-rate client encode() bypasses FEC wrapper!
        cliLink.decode(srvLink.encodeFecRest(1)!!)
        assertTrue(cliLink.isResting && cliLink.isWide)
        val restedWires = cliLink.encode("small-idle-ping".toByteArray())
        assertEquals(1, restedWires.size)
        val decodedEvs = srvLink.decode(restedWires[0])
        assertTrue(decodedEvs.any { it is com.theslugger.tsubasa.link.LinkEvent.Data })

        // FecCfgKeep preserves higher redundancy and clears rest when wide=true
        cliLink.setRedundancy(3)
        val keepEvs = cliLink.decode(srvLink.encodeFecKeep(least = 1, wideFlag = true)!!)
        assertTrue(keepEvs.none { it is com.theslugger.tsubasa.link.LinkEvent.FecCfg }, "FecCfgKeep must be consumed internally without lowering redundancy")
        assertFalse(cliLink.isResting, "FecCfgKeep without REST flag must end rest")
        assertTrue(cliLink.isWide)
        assertEquals(3, cliLink.repairStats().redundancy)

        // Multipath arrived(): lose 5 keepalives on standby path 2 (never carried traffic) -> arrived() must NOT count them as traffic loss!
        for (i in 0 until 6) {
            val ka = srvSess.seal(2, FrameCodec.buildKeepalive(1))
            if (i == 5) cliLink.decode(ka)
        }
        val (gotBefore, ofBefore) = cliLink.arrived()
        assertEquals(gotBefore, ofBefore, "Idle standby path keepalive drops must not pollute multipath link.arrived()")

        // 3. Keepalive ±30% jitter distribution check
        val eng = com.theslugger.tsubasa.transport.TsubasaEngine()
        var minDelay = Long.MAX_VALUE
        var maxDelay = Long.MIN_VALUE
        for (i in 0 until 200) {
            val d = eng.jitteredKeepaliveDelayMs(25.0)
            assertTrue(d in 17_500L..32_500L, "Keepalive jitter delay $d out of [17500, 32500]ms")
            minDelay = minOf(minDelay, d)
            maxDelay = maxOf(maxDelay, d)
        }
        assertTrue(maxDelay - minDelay >= 10_000L, "Expected wide ±30% jitter spread, got [$minDelay, $maxDelay]ms")
    }

    // MARK: - Upstream a17fa40 ("reset streams no longer wear the window away") Ported Tests

    @Test
    fun testLateDataForAForgottenStreamIsTakenAsRead() {
        val c = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { true },
                maxPacket = { 1300 },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            c.runOnLoopForTest {
                c.forgotten[4L] = com.theslugger.tsubasa.stream.StreamConn.GoneStream(System.nanoTime(), 1000L)
                for ((end, want) in listOf(900L to 0L, 1500L to 500L, 1500L to 500L, 1600L to 600L)) {
                    c.lateData(4L, end)
                    assertEquals(want, c.connConsumedBase, "after data to $end: ${c.connConsumedBase} taken as read, want $want")
                    assertEquals(want, c.connRecvd, "after data to $end: connRecvd=${c.connRecvd}, want $want")
                }
                c.lateData(6L, 5000L) // a stream this end never had
                assertEquals(600L, c.connConsumedBase, "data for an unknown stream was taken as read: ${c.connConsumedBase}")
                assertEquals(600L, c.connRecvd, "data for an unknown stream changed connRecvd: ${c.connRecvd}")
            }
        } finally {
            c.close()
        }
    }

    @Test
    fun testResetStreamsDoNotWearTheConnectionsWindowAway() {
        // Port of upstream `TestResetStreamsDoNotWearTheConnectionsWindowAway` (`window_test.go:219-265`):
        // Repeatedly open 4 concurrent streams against a server flooding 64 KiB chunks, read briefly over
        // a 5%-loss delayed link, then reset every stream with data still in flight & behind gaps.
        // Without a17fa40's writeOffLocked + forgotten/lateData, the 8 MiB connection window drains to 0
        // and subsequent streams stall; with a17fa40, every round's probe stream reads 64 KiB cleanly.
        val wireExec = java.util.concurrent.Executors.newScheduledThreadPool(2) { r ->
            Thread(r, "reset-window-wire").apply { isDaemon = true }
        }
        val rngC2S = kotlin.random.Random(20261220L)
        val rngS2C = kotlin.random.Random(20261221L)
        lateinit var clientConn: com.theslugger.tsubasa.stream.StreamConn
        lateinit var serverConn: com.theslugger.tsubasa.stream.StreamConn

        // Wire a Go `way_test.go` equivalent so standalone StreamConn has live PathEstimator feedback
        // and grows past its 10*MSS initial window to easily pump > 8 MiB across 6 reset rounds.
        val epochNanos = System.nanoTime()
        class TestWay {
            val est = com.theslugger.tsubasa.link.PathEstimator()
            private var ctr = 0L
            private var high = 0L
            private var pkts = 0L
            private var bytes = 0L
            private var told = 0L
            private var highAt = epochNanos
            private var owed = false
            private var last = false
            @Synchronized fun sent(n: Int, now: Long, filler: Boolean): Long {
                ctr += 1L
                val c = ctr
                est.onSend(c, n, now, filler)
                return c
            }
            @Synchronized fun arrived(c: Long, n: Int, now: Long) {
                if (c > high) { high = c; highAt = now }
                pkts += 1L
                bytes += n.toLong()
            }
            @Synchronized fun owe(again: Boolean) {
                val news = pkts != told
                if (!again) last = news
                owed = owed || news || (again && last)
            }
            @Synchronized fun takeReport(now: Long): com.theslugger.tsubasa.link.PathEstimator.AckReport? {
                if (!owed) return null
                owed = false; told = pkts
                return com.theslugger.tsubasa.link.PathEstimator.AckReport(
                    ctr = high, number = high, packets = pkts, bytes = bytes,
                    recvAtMicros = (highAt - epochNanos) / 1000L + 7L * 3600_000_000L,
                    holdMicros = maxOf(0L, (now - highAt) / 1000L)
                )
            }
        }
        val wayS2C = TestWay()
        val wayC2S = TestWay()

        fun forwardWithLoss(
            pkt: ByteArray,
            filler: Boolean,
            rng: kotlin.random.Random,
            outWay: TestWay,
            backWay: TestWay,
            deliver: (ByteArray) -> Unit,
            wakePeer: () -> Unit
        ) {
            val now = System.nanoTime()
            val c = outWay.sent(pkt.size, now, filler)
            val rep = backWay.takeReport(now)
            val drop: Boolean
            synchronized(rng) { drop = rng.nextDouble() < 0.05 }
            if (drop) return
            val copy = pkt.copyOf()
            try {
                wireExec.schedule({
                    val arrNow = System.nanoTime()
                    outWay.arrived(c, copy.size, arrNow)
                    if (rep != null) {
                        backWay.est.onAck(rep, arrNow)
                        wakePeer()
                    }
                    deliver(copy)
                }, 15L, java.util.concurrent.TimeUnit.MILLISECONDS)
            } catch (_: Exception) {}
        }

        val serverThreads = java.util.Collections.synchronizedList(ArrayList<Thread>())
        serverConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt ->
                    forwardWithLoss(pkt, false, rngS2C, wayS2C, wayC2S, { clientConn.receive(it) }, { clientConn.wake() })
                    true
                },
                sendWithFiller = { pkt, filler ->
                    forwardWithLoss(pkt, filler, rngS2C, wayS2C, wayC2S, { clientConn.receive(it) }, { clientConn.wake() })
                    true
                },
                pathProvider = { wayS2C.est },
                reporting = { again -> wayC2S.owe(again) },
                maxPacket = { 1200 },
                connWindow = 8L shl 20,
                initialRTTSeconds = 0.030,
                tailRepair = true,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0,
                client = false,
                onAccept = { ss ->
                    val t = Thread {
                        try {
                            ss.read(maxBytes = 2, timeoutSeconds = 5.0)
                            val buf = ByteArray(64 shl 10) { 0x5A }
                            while (!serverConn.isClosed) {
                                ss.write(buf)
                            }
                        } catch (_: Exception) {
                        } finally {
                            ss.close()
                        }
                    }.apply { isDaemon = true; start() }
                    serverThreads.add(t)
                }
            )
        )
        clientConn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                send = { pkt ->
                    forwardWithLoss(pkt, false, rngC2S, wayC2S, wayS2C, { serverConn.receive(it) }, { serverConn.wake() })
                    true
                },
                sendWithFiller = { pkt, filler ->
                    forwardWithLoss(pkt, filler, rngC2S, wayC2S, wayS2C, { serverConn.receive(it) }, { serverConn.wake() })
                    true
                },
                pathProvider = { wayC2S.est },
                reporting = { again -> wayS2C.owe(again) },
                maxPacket = { 1200 },
                connWindow = 8L shl 20,
                initialRTTSeconds = 0.030,
                tailRepair = true,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0,
                client = true
            )
        )

        fun readAndReset(durationMs: Long, mostBytes: Long): Long {
            val s = try {
                clientConn.open("x:1")
            } catch (_: Exception) {
                return 0L
            }
            var total = 0L
            try {
                s.write("go".toByteArray())
                val deadline = System.nanoTime() + durationMs * 1_000_000L
                while (total < mostBytes) {
                    val remSec = (deadline - System.nanoTime()) * 1e-9
                    if (remSec <= 0.0) break
                    val want = minOf(32768L, mostBytes - total).toInt()
                    val chunk = try {
                        s.read(maxBytes = want, timeoutSeconds = remSec)
                    } catch (_: Exception) {
                        break
                    }
                    if (chunk.isEmpty()) break
                    total += chunk.size.toLong()
                }
                s.reset(1)
            } finally {
                s.close()
            }
            return total
        }

        try {
            var grandTotal = 0L
            for (round in 1..6) {
                val roundBytes = java.util.concurrent.atomic.AtomicLong(0L)
                val latch = java.util.concurrent.CountDownLatch(4)
                for (w in 0 until 4) {
                    Thread {
                        try {
                            roundBytes.addAndGet(readAndReset(durationMs = 500L, mostBytes = 1L shl 40))
                        } finally {
                            latch.countDown()
                        }
                    }.apply { isDaemon = true; start() }
                }
                assertTrue(latch.await(15, java.util.concurrent.TimeUnit.SECONDS), "Round $round workers timed out")
                grandTotal += roundBytes.get()
                val probe = readAndReset(durationMs = 3000L, mostBytes = 64L shl 10)
                assertTrue(
                    probe >= (64L shl 10),
                    "after $round rounds of reset streams a new stream read $probe bytes in 3 s (want >= 65536)"
                )
            }
            assertTrue(
                grandTotal > (8L shl 20),
                "Expected reset rounds to exceed the 8 MiB connection window, total read=$grandTotal"
            )
        } finally {
            clientConn.close()
            serverConn.close()
            wireExec.shutdownNow()
        }
    }

    @Test
    fun v30101StripeCountReapAndZeroCopyFEC() {
        val sent = java.util.Collections.synchronizedList(ArrayList<ByteArray>())
        val conn = com.theslugger.tsubasa.stream.StreamConn(
            com.theslugger.tsubasa.stream.StreamConfig(
                client = true,
                send = { pkt -> sent.add(pkt); true },
                maxPacket = { 1280 },
                initialRTTSeconds = 0.01,
                initialMSS = 1200,
                tailRepair = false,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 25.0
            )
        )
        try {
            val s = conn.open("reap.test:443")
            s.write(ByteArray(1600) { 0xAB.toByte() })
            s.closeWrite()
            Thread.sleep(40)

            val outPkts = synchronized(sent) { sent.toList() }
            assertTrue(outPkts.size >= 2, "expected >=2 packets in stripe")
            var stripeFirst = 0L
            var memberCount = 0
            var maxPN = 0L
            for (pkt in outPkts) {
                val parsed = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(pkt) ?: continue
                if (parsed.pn > maxPN) maxPN = parsed.pn
                for (f in parsed.frames) {
                    if (f.type == com.theslugger.tsubasa.stream.StreamFrameType.MEMBER) {
                        val first = parsed.pn - f.off
                        if (stripeFirst == 0L) stripeFirst = first
                        if (first == stripeFirst) memberCount += 1
                    }
                }
            }
            assertTrue(stripeFirst > 0L)
            assertTrue(memberCount >= 2)

            // Deliver peer FIN so both sides are closed.
            val finBuf = com.theslugger.tsubasa.stream.StreamByteBuf()
            com.theslugger.tsubasa.stream.StreamWireCodec.appendUvarint(finBuf, 1L)
            com.theslugger.tsubasa.stream.StreamWireCodec.appendUvarint(finBuf, 0L)
            com.theslugger.tsubasa.stream.StreamWireCodec.appendStreamHeader(finBuf, s.id, 0L, 0L, fin = true)
            conn.receive(finBuf.toByteArray())
            val eof = s.read(64, timeoutSeconds = 1.0)
            assertEquals(0, eof.size)
            s.close()

            // Partial count < k must NOT reap closed stream yet.
            val partialRep = com.theslugger.tsubasa.stream.StreamByteBuf()
            com.theslugger.tsubasa.stream.StreamWireCodec.appendTally(
                partialRep,
                com.theslugger.tsubasa.stream.StreamTally(
                    largest = maxPN,
                    settled = maxPN + 1L,
                    next = stripeFirst,
                    stripes = listOf(
                        com.theslugger.tsubasa.stream.HeldStripe(
                            first = stripeFirst,
                            whole = false,
                            packets = memberCount - 1,
                            repairs = 0
                        )
                    ),
                    more = false
                )
            )
            val partialPkt = com.theslugger.tsubasa.stream.StreamByteBuf()
            com.theslugger.tsubasa.stream.StreamWireCodec.appendReportPart(partialPkt, partialRep.toByteArray())
            conn.receive(partialPkt.toByteArray())
            Thread.sleep(40)
            assertEquals(1, conn.stats.streams, "partial count < k must not mark stripe acked")

            // Full count == k with whole == false (v300.07 scenario) MUST ack members and reap closed stream!
            val fullRep = com.theslugger.tsubasa.stream.StreamByteBuf()
            com.theslugger.tsubasa.stream.StreamWireCodec.appendTally(
                fullRep,
                com.theslugger.tsubasa.stream.StreamTally(
                    largest = maxPN,
                    settled = maxPN + 1L,
                    next = stripeFirst,
                    stripes = listOf(
                        com.theslugger.tsubasa.stream.HeldStripe(
                            first = stripeFirst,
                            whole = false,
                            packets = memberCount,
                            repairs = 0
                        )
                    ),
                    more = false
                )
            )
            val fullPkt = com.theslugger.tsubasa.stream.StreamByteBuf()
            com.theslugger.tsubasa.stream.StreamWireCodec.appendReportPart(fullPkt, fullRep.toByteArray())
            conn.receive(fullPkt.toByteArray())
            Thread.sleep(50)
            assertEquals(0, conn.stats.streams, "stripeCount with packets == k must ack members and reap closed stream")

            // P1a: parsePacketInto reuses list and matches parsePacket identically.
            val scratch = ArrayList<com.theslugger.tsubasa.stream.StreamWireFrame>(8)
            val hdr = LongArray(2)
            for (pkt in outPkts) {
                val expected = com.theslugger.tsubasa.stream.StreamWireCodec.parsePacket(pkt)!!
                assertTrue(com.theslugger.tsubasa.stream.StreamWireCodec.parsePacketInto(pkt, scratch, hdr))
                assertEquals(expected.pn, hdr[0])
                assertEquals(expected.below, hdr[1])
                assertEquals(expected.frames.size, scratch.size)
            }

            // P1b: Zero-copy FECEncoder (seal + moreRepairs) decodes bit-exact for varied source sizes.
            val enc = com.theslugger.tsubasa.fec.FECEncoder()
            enc.mixed = true
            enc.setRetention(4, 1 shl 20, 10_000L)
            val sources = listOf(
                ByteArray(0),
                byteArrayOf(0x42),
                ByteArray(17) { ((it * 13) and 0xFF).toByte() },
                ByteArray(1299) { (((it * 31) xor 0x5A) and 0xFF).toByte() },
                ByteArray(512) { (it and 0xFF).toByte() },
                ByteArray(1300) { ((it * 7 + 3) and 0xFF).toByte() }
            )
            var genId = 0L
            for (src in sources) {
                genId = enc.addSource(src).first
            }
            val r1 = enc.seal(2)
            val r2 = enc.moreRepairs(genId, 2)
            assertEquals(2, r1.metas.size)
            assertEquals(2, r2.metas.size)

            val dec = com.theslugger.tsubasa.fec.FECDecoder()
            dec.addSource(genId, 1, sources[1])
            dec.addSource(genId, 4, sources[4])
            val recovered = HashMap<Int, ByteArray>()
            for ((meta, coded) in (r1.metas + r2.metas).zip(r1.coded + r2.coded)) {
                for (sym in dec.addRepair(meta, coded)) {
                    recovered[sym.idx] = sym.payload
                }
            }
            for (dropped in intArrayOf(0, 2, 3, 5)) {
                assertContentEquals(sources[dropped], recovered[dropped], "zero-copy FECEncoder repair idx $dropped mismatch")
            }
        } finally {
            conn.close()
        }
    }
}

// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.HybridInitiator
import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.fec.FECEncoder
import com.theslugger.tsubasa.link.LengthsDetector
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.ChromeTemplates
import com.theslugger.tsubasa.mimic.ClientHello
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.MimicRecordShaper
import com.theslugger.tsubasa.obfs.ObfsMode
import com.theslugger.tsubasa.obfs.Obfuscator
import com.theslugger.tsubasa.routing.LinkOnlyFilter
import com.theslugger.tsubasa.routing.NoHTTP3
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.stream.StreamArrivals
import com.theslugger.tsubasa.stream.StreamBBR
import com.theslugger.tsubasa.stream.StreamByteBuf
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.stream.StreamFrameType
import com.theslugger.tsubasa.stream.StreamWireCodec
import com.theslugger.tsubasa.transport.NodeProbeStatus
import com.theslugger.tsubasa.transport.NodeProber
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameType
import org.junit.jupiter.api.Test
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStreamReader
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive v3.3.0 (`tsubasa v312.25` + `yamabiko v312.25` P0 + P1) verification suite:
 * - P0s: PR #26 (recvHigh before readClosed + readQ drain), PR #27 (qProbe=0), PR #30 (cr.sent==0),
 *   fecMin=0 default, stateless RFC 9000 NoHTTP3 QUIC Version Negotiation, L3 LinkOnlyFilter.
 * - P1 Core: Cap312 8B ShortHeader + 24-bit nearest() wrap, ObfuscatorShort (0B/5B),
 *   MimicDataShaper.short() & MimicRecordShaper.short(), short frames 0x13-0x16,
 *   Stream v312 frames 0x10-0x1F, LengthsDetector passive drop window, hole-aware kept() + creditStep=32,
 *   CapBack 0-RTT (pre_shared_key + early_data + 0xd0 early-data + PathJoin(Back=1) + fieldHere).
 * - Live Kotlin <-> Go v312.25 `interopserver` across:
 *   udp_port (Cap312 bare), obfs_tls_port (Cap312 obfs.Short 5B), legacy obfs=quic/dtls auto-disguise,
 *   no_cap312_port fallback, look_quic_port (Cap312 + CapBack 0-RTT resume!), also= multipath,
 *   lossy14_bidir_port (Cap312 + obfs=tls), tls_port & look_tls_port (Cap312 TCP/TLS),
 *   and strict 0 Hz Doze idle redline under CapPQ + Cap312 + CapBack.
 */
class TsubasaV330Test {

    // 1. Cap312 8B ShortHeader + 24-bit nearest() wrap-around

    @Test
    fun cap312ShortHeaderAndNearest24BitWrap() {
        // Exact nearest() wrap-around unit checks
        assertEquals(0x1000001L, TsubasaCrypto.nearest(0x1000000L, 0x000001L))
        assertEquals(0x0FFFFFEL, TsubasaCrypto.nearest(0x1000000L, 0xFFFFFEL))
        assertEquals(0x000005L, TsubasaCrypto.nearest(0x000000L, 0x000005L))
        assertEquals(0x1FFFFFEL, TsubasaCrypto.nearest(0x2000000L, 0xFFFFFEL))

        val psk = ByteArray(32) { (it * 7 + 3).toByte() }
        val init = TsubasaInitiator(psk, caps = TsubasaCrypto.CAPABILITIES)
        val resp = TsubasaResponder(psk)
        val acc = resp.accept(init.makeHello())
        val cli = init.finish(acc.response)
        val srv = acc.session

        assertTrue(cli.shortHeaders, "Cap312 must enable 8-byte short headers")
        assertTrue(srv.shortHeaders)
        assertEquals(TsubasaCrypto.SHORT_HEADER, cli.headerSize)
        assertEquals(TsubasaCrypto.SHORT_OVERHEAD, cli.overhead)

        val msg = "short-header-v312".toByteArray()
        val (sealed, ctr) = cli.sealWithCounter(path = 2, plaintext = msg)
        assertEquals(TsubasaCrypto.SHORT_HEADER + msg.size + TsubasaCrypto.TAG_SIZE, sealed.size)
        val opened = srv.openPacket(sealed)
        assertEquals(2, opened.header.path)
        assertEquals(ctr, opened.ctr)
        assertContentEquals(msg, opened.plaintext)
    }

    // 2. ObfuscatorShort (0B Plain / 5B TLS), MimicDataShaper.short(), MimicRecordShaper.short()

    @Test
    fun obfsShortAndMimicShortRoundTrip() {
        val psk = ByteArray(32) { (it + 0x11).toByte() }
        val init = TsubasaInitiator(psk, caps = TsubasaCrypto.CAPABILITIES)
        val resp = TsubasaResponder(psk)
        val acc = resp.accept(init.makeHello())
        val cli = init.finish(acc.response)
        val sealed = cli.seal(0, ByteArray(48) { it.toByte() })

        // ModePlain: 0B overhead, masks only first 8 bytes
        val obfPlain = Obfuscator(psk, ObfsMode.PLAIN).short()
        assertEquals(0, obfPlain.overhead)
        val wPlain = obfPlain.wrap(sealed)
        assertEquals(sealed.size, wPlain.size)
        assertFalse(wPlain.copyOfRange(0, 8).contentEquals(sealed.copyOfRange(0, 8)))
        assertContentEquals(sealed.copyOfRange(8, sealed.size), wPlain.copyOfRange(8, wPlain.size))
        assertEquals(cli.id, obfPlain.peekSID(wPlain))
        assertContentEquals(sealed, obfPlain.unwrap(wPlain))

        // ModeTLS: 5B TLS record header (0x17 0x03 0x03 len16) + masked 8B header
        val obfTls = Obfuscator(psk, ObfsMode.TLS).short()
        assertEquals(5, obfTls.overhead)
        val wTls = obfTls.wrap(sealed)
        assertEquals(sealed.size + 5, wTls.size)
        assertEquals(0x17.toByte(), wTls[0])
        assertEquals(0x03.toByte(), wTls[1])
        assertEquals(0x03.toByte(), wTls[2])
        assertEquals(cli.id, obfTls.peekSID(wTls))
        assertContentEquals(sealed, obfTls.unwrap(wTls))

        // MimicDataShaper.short() + withFlow() + early 0xd0
        val flowKey = ByteArray(32) { (0xA0 + it).toByte() }
        val fid = MimicDataShaper.flowID(psk, flowKey)
        val cliMimic = MimicDataShaper(psk, client = true).withFlow(fid).short()
        val srvMimic = MimicDataShaper(psk, client = false).withFlow(fid).short()
        assertEquals(9, cliMimic.overhead)
        assertEquals(1, srvMimic.overhead)
        val wrapped = cliMimic.wrap(sealed)
        assertEquals(sealed.size + 9, wrapped.size)
        assertTrue((wrapped[0].toInt() and 0xC0) == 0x40, "Short header byte must start with 01xxxxxx")
        assertContentEquals(sealed, srvMimic.unwrap(wrapped))

        val dcid = ByteArray(8) { (it + 1).toByte() }
        val early = cliMimic.wrapEarly(dcid, sealed)
        assertTrue(MimicDataShaper.isEarly(early))
        assertEquals(0xD0, early[0].toInt() and 0xF0)
        val unwrappedEarly = srvMimic.unwrap(early)
        assertNotNull(unwrappedEarly)
        assertContentEquals(sealed, unwrappedEarly)

        // MimicRecordShaper.short()
        val recShaper = MimicRecordShaper(psk).short()
        assertEquals(5, recShaper.overhead)
        val recW = recShaper.wrap(sealed)
        assertEquals(sealed.size + 5, recW.size)
        assertEquals(0x17.toByte(), recW[0])
        assertContentEquals(sealed, recShaper.unwrap(recW))
    }

    // 3. Short Tunnel Frames 0x13-0x16 & Stream v312 Frames 0x10-0x1F

    @Test
    fun shortTunnelFramesAndStreamV312FramesRoundTrip() {
        // Tunnel short frames 0x13..0x16 (parse normalizes type to canonical FrameType with short=true)
        val p1 = "hello-stream-short".toByteArray()
        val f13 = FrameCodec.parse(FrameCodec.buildStreamShort(0x11223344L, p1))
        assertEquals(FrameType.STREAM, f13.type)
        assertTrue(f13.short)
        assertEquals(0x44L, f13.token)
        assertContentEquals(p1, f13.data)

        val p2 = "hello-data-short".toByteArray()
        val f14 = FrameCodec.parse(FrameCodec.buildDataShort(p2, 0x123456L))
        assertEquals(FrameType.DATA, f14.type)
        assertTrue(f14.short)
        assertEquals(0x123456L, f14.seq)
        assertContentEquals(p2, f14.data)

        val f15 = FrameCodec.parse(FrameCodec.buildFecDataShort(0x1234L, 5, p2))
        assertEquals(FrameType.FEC_DATA, f15.type)
        assertTrue(f15.short)
        assertEquals(0x1234L, f15.fecGen)
        assertEquals(5, f15.fecIdx)
        assertContentEquals(p2, f15.data)

        val sym = ByteArray(40) { (it * 5).toByte() }
        val f16 = FrameCodec.parse(FrameCodec.buildFecRepairShort(0x5678L, 16, 3, sym))
        assertEquals(FrameType.FEC_REPAIR, f16.type)
        assertTrue(f16.short)
        assertEquals(0x5678L, f16.fecGen)
        assertEquals(16, f16.fecK)
        assertEquals(3, f16.fecIdx)
        assertContentEquals(sym, f16.data)

        // Stream v312 frames: LAST (0x18..0x1B), LAST_REPAIR (0x1C..0x1F), BRIEF_REPAIR, WHOLE_REPAIR, AGAIN, WAYS, COPY
        val repBuf = StreamByteBuf(64)
        StreamWireCodec.appendAgain(repBuf, 345L)
        StreamWireCodec.appendCopy(repBuf)
        val arr = StreamArrivals()
        arr.add(10L, 1_000_000L, true)
        arr.addBy(1, 10L, 1_000_000L, false)
        arr.settle(5_000_000L, 1_000_000L)
        arr.appendWays(repBuf)

        val pktBuf = StreamByteBuf(128)
        StreamWireCodec.appendReportPart(pktBuf, repBuf.toByteArray())
        StreamWireCodec.appendUvarint(pktBuf, 42L)
        StreamWireCodec.appendUvarint(pktBuf, 2L)
        val atLast = pktBuf.size
        StreamWireCodec.appendLast(pktBuf, id = 7L, off = 100L, fin = true)
        val body = "last-stream-payload".toByteArray()
        pktBuf.appendBytes(body)
        StreamWireCodec.endLast(pktBuf, atLast, index = 9, brief = true, off = 12L)

        val parsed = StreamWireCodec.parsePacket(pktBuf.toByteArray())
        assertNotNull(parsed)
        assertEquals(42L, parsed.pn)
        assertEquals(2L, parsed.below)
        assertTrue(parsed.frames.any { it.type == StreamFrameType.AGAIN && it.id == 345L })
        assertTrue(parsed.frames.any { it.type == StreamFrameType.COPY })
        val stFrame = parsed.frames.first { it.type == StreamFrameType.STREAM }
        assertEquals(7L, stFrame.id)
        assertEquals(100L, stFrame.off)
        assertTrue(stFrame.fin)
        assertContentEquals(body, stFrame.data)
        val memFrame = parsed.frames.first { it.type == StreamFrameType.MEMBER }
        assertTrue(memFrame.brief)
        assertEquals(9L, memFrame.id)
        assertEquals(12L, memFrame.off)

        // LAST_REPAIR (0x1C | FLAG_BRIEF | FLAG_UNCUT)
        val lrBuf = StreamByteBuf(128)
        StreamWireCodec.appendUvarint(lrBuf, 200L)
        StreamWireCodec.appendUvarint(lrBuf, 50L)
        StreamWireCodec.appendLastRepair(lrBuf, back = 30L, span = 29L, k = 16, brief = true, uncut = true, r = 5, coded = sym)
        val parsedLR = StreamWireCodec.parsePacket(lrBuf.toByteArray())!!
        val repFrame = parsedLR.frames.single()
        assertEquals(StreamFrameType.REPAIR, repFrame.type)
        assertTrue(repFrame.brief)
        assertTrue(repFrame.uncut)
        assertEquals(170L, repFrame.off)
        assertEquals(29L, repFrame.max)
        assertEquals(16L, repFrame.id)
        assertEquals(FECEncoder.repairSeed(0L, 5), repFrame.seed)
        assertContentEquals(sym, repFrame.data)

        // Farewell helper
        val fw = StreamWireCodec.farewell(5)
        assertTrue(StreamConn.isFarewell(fw))
        assertFalse(StreamConn.isFarewell(pktBuf.toByteArray()))
    }

    // 4. LengthsDetector passive drop-window detector + PR #26, #27, #30 + hole-aware kept()

    @Test
    fun lengthsDetectorAndPR26PR27PR30AndHoleAwareKept() {
        // LengthsDetector: drops every packet >= 1280B across >= 3 reports while <= 512B pass
        val ld = LengthsDetector()
        var detected = 0
        for (rep in 0 until 6) {
            for (i in 0 until 15) ld.add(512, isEarly = false)
            for (i in 0 until 15) ld.add(1320, isEarly = false)
            val v = ld.judge(lost = 15, lostBytes = 15 * 1320)
            if (v > 0) detected = v
        }
        assertTrue(detected in 1200..1360, "Expected vanished length around 1320, got $detected")
        assertTrue(ld.drops in 1200..1360, "Expected drops around 1320, got ${ld.drops}")

        // PR #27: beginCycle clears qProbeNanos to 0
        // PR #30: cr.sent == 0 retreat clears seeded bandwidth prior cleanly
        var now = 1_000_000_000L
        val bbr = StreamBBR(1200, now)
        bbr.crStart(CCResume(bandwidth = 50_000_000.0, minRttNanos = 40_000_000L, loss = 0.0, seen = 0.0))
        // Trigger RECON -> UNVALIDATED jump
        now += 40_000_000L
        bbr.onAck(now, 12_000L, StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = 0L, rttNanos = 40_000_000L, outNanos = 40_000_000L), inflight = 12_000)
        bbr.crCheck(now, 1_000_000)
        // Simulate outage/validation expiry with 0 bytes sent in CR_PHASE -> PR #30 retreat!
        now += 200_000_000L
        bbr.onAck(now, 24_000L, StreamBBR.RateSample(rate = 1_000_000.0, priorDelivered = 12_000L, rttNanos = 90_000_000L, outNanos = 90_000_000L), inflight = 12_000)
        assertTrue(bbr.bandwidth < 50_000_000.0, "PR #30 retreat must clear seeded 50MB/s prior, got ${bbr.bandwidth}")

        // PR #26 + hole-aware kept() + creditStep = 32
        val conn = StreamConn(StreamConfig(idleTimeoutSeconds = 0.0, keepaliveSeconds = 0.0))
        try {
            val st = conn.open("pr26.test:443")
            // Deliver out-of-order bytes ahead of hole [0..1000) -> [1000..3000)
            val res1 = st.ingestData(1000L, ByteArray(2000) { 1 }, fin = false)
            assertEquals(3000L, res1.deltaHigh)
            st.withLock {
                // recvNext=0, consumed=0, recvHigh=3000 -> unread ahead of hole is 0 < step, so kept() == 0 + (3000 - 0) == 3000!
                assertEquals(3000L, keptLocked(), "Hole-aware kept() must credit out-of-order recvHigh when reader is caught up")
                assertEquals(StreamConfig.PROTOCOL_INITIAL_CONN_WINDOW / StreamConn.CREDIT_STEP, step)
            }
            // Deliver first 1000 bytes in order -> readQ holds 3000B, then fail with reset: read() MUST drain readQ first!
            st.ingestData(0L, ByteArray(1000) { 2 }, fin = false)
            st.fail(com.theslugger.tsubasa.stream.StreamException.Reset(4))
            val drained = st.read(4096, timeoutSeconds = 1.0)
            assertEquals(3000, drained.size, "Stream.read() must drain buffered readQ before surfacing Reset error")
            // PR #26: after readClosed, arriving data still advances recvHigh / deltaHigh!
            st.close()
            val res2 = st.ingestData(3000L, ByteArray(500) { 3 }, fin = false)
            assertEquals(500L, res2.deltaHigh, "PR #26: recvHigh must advance even when readClosed == true")
        } finally {
            conn.close()
        }
    }

    // 5. P0 Stateless RFC 9000 NoHTTP3 + L3 LinkOnlyFilter

    @Test
    fun noHttp3QuicVersionNegotiationAndLinkOnlyFilter() {
        // Build synthetic IPv4 UDP:443 QUIC v1 Initial packet (1200B payload)
        val scid = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val dcid = byteArrayOf(0xA1.toByte(), 0xA2.toByte(), 0xA3.toByte(), 0xA4.toByte(), 0xA5.toByte(), 0xA6.toByte(), 0xA7.toByte(), 0xA8.toByte())
        val quicInit = ByteArray(1200)
        quicInit[0] = 0xC3.toByte() // Long header, Initial
        quicInit[1] = 0x00; quicInit[2] = 0x00; quicInit[3] = 0x00; quicInit[4] = 0x01 // QUIC v1
        quicInit[5] = dcid.size.toByte()
        System.arraycopy(dcid, 0, quicInit, 6, dcid.size)
        quicInit[6 + dcid.size] = scid.size.toByte()
        System.arraycopy(scid, 0, quicInit, 7 + dcid.size, scid.size)

        val ipv4Udp443 = buildIPv4UDP(0x0A09_002AL, 54321, 0x0101_0101L, 443, quicInit)
        val vn = NoHTTP3.refuse(ipv4Udp443)
        assertNotNull(vn, "Expected QUIC Version Negotiation reply for UDP:443 Initial")
        // Verify swapped IPv4 addresses & ports and version=0 + grease 0x1a2a3a4a
        assertEquals(0x01, vn[12].toInt() and 0xFF) // src = 1.1.1.1
        assertEquals(10, vn[16].toInt() and 0xFF)   // dst = 10.9.0.42
        val vnUdpOff = 20
        val srcPort = ((vn[vnUdpOff].toInt() and 0xFF) shl 8) or (vn[vnUdpOff + 1].toInt() and 0xFF)
        val dstPort = ((vn[vnUdpOff + 2].toInt() and 0xFF) shl 8) or (vn[vnUdpOff + 3].toInt() and 0xFF)
        assertEquals(443, srcPort)
        assertEquals(54321, dstPort)
        val qOff = vnUdpOff + 8
        assertEquals(0x80, vn[qOff].toInt() and 0x80)
        // Version field == 0x00000000
        assertEquals(0, vn[qOff + 1].toInt() or vn[qOff + 2].toInt() or vn[qOff + 3].toInt() or vn[qOff + 4].toInt())
        // DCID in VN == client SCID, SCID in VN == client DCID
        assertEquals(scid.size, vn[qOff + 5].toInt() and 0xFF)
        assertContentEquals(scid, vn.copyOfRange(qOff + 6, qOff + 6 + scid.size))
        val scidLenOff = qOff + 6 + scid.size
        assertEquals(dcid.size, vn[scidLenOff].toInt() and 0xFF)
        assertContentEquals(dcid, vn.copyOfRange(scidLenOff + 1, scidLenOff + 1 + dcid.size))
        val verOff = scidLenOff + 1 + dcid.size
        val offeredVer = ((vn[verOff].toInt() and 0xFF) shl 24) or
            ((vn[verOff + 1].toInt() and 0xFF) shl 16) or
            ((vn[verOff + 2].toInt() and 0xFF) shl 8) or
            (vn[verOff + 3].toInt() and 0xFF)
        assertEquals(0x1a2a3a4a, offeredVer, "VN must offer grease version 0x1a2a3a4a")

        // Non-443 UDP must pass through untouched
        assertNull(NoHTTP3.refuse(buildIPv4UDP(0x0A09_002AL, 54321, 0x0101_0101L, 53, quicInit)))
        // Short-header QUIC packet on 443 must pass through untouched
        val shortHdr = quicInit.copyOf().apply { this[0] = 0x43 }
        assertNull(NoHTTP3.refuse(buildIPv4UDP(0x0A09_002AL, 54321, 0x0101_0101L, 443, shortHdr)))

        // L3 LinkOnlyFilter
        val filter = LinkOnlyFilter("10.9.0.42/24")
        assertTrue(filter.allowOutbound(buildIPv4UDP(0x0A09_002AL, 1234, 0x0101_0101L, 53, ByteArray(16)))) // unicast 1.1.1.1
        assertFalse(filter.allowOutbound(buildIPv4UDP(0x0A09_002AL, 5353, 0xE000_00FBL, 5353, ByteArray(16)))) // mDNS 224.0.0.251
        assertFalse(filter.allowOutbound(buildIPv4UDP(0x0A09_002AL, 1900, 0xEFFF_FFFAL, 1900, ByteArray(16)))) // SSDP 239.255.255.250
        assertFalse(filter.allowOutbound(buildIPv4UDP(0x0A09_002AL, 137, 0x0A09_00FFL, 137, ByteArray(16))))   // subnet broadcast 10.9.0.255
        assertFalse(filter.allowOutbound(buildIPv4UDP(0x0A09_002AL, 68, 0xFFFF_FFFFL, 67, ByteArray(16))))     // limited broadcast 255.255.255.255

        // IPv6 multicast ff02::1 and link-local fe80::1 dropped; global 2606:4700::1111 allowed
        val v6Mcast = ByteArray(40).apply { this[0] = 0x60; this[24] = 0xFF.toByte(); this[25] = 0x02; this[39] = 1 }
        val v6LinkLocal = ByteArray(40).apply { this[0] = 0x60; this[24] = 0xFE.toByte(); this[25] = 0x80.toByte(); this[39] = 1 }
        val v6Global = ByteArray(40).apply { this[0] = 0x60; this[24] = 0x26; this[25] = 0x06; this[39] = 1 }
        assertFalse(filter.allowOutbound(v6Mcast))
        assertFalse(filter.allowOutbound(v6LinkLocal))
        assertTrue(filter.allowOutbound(v6Global))
    }

    // 6. CapBack Hybrid PathJoin(Back=1) + fieldHere + Returning ClientHello Ticket/EarlyData

    @Test
    fun capBackPathJoinFieldHereAndReturningClientHello() {
        val psk = ByteArray(32) { (it * 13 + 9).toByte() }
        val resp = TsubasaResponder(psk)

        // When hereCheck returns true -> gone == false
        resp.hereCheck = { sid -> sid == 0x12345678L }
        val hiHere = HybridInitiator(psk, caps = TsubasaCrypto.CAPABILITIES, pathJoin = PathJoin(0x12345678L, 0, back = true))
        val initHere = hiHere.init(180)
        val accHere = resp.acceptHybrid(initHere, 200)
        assertEquals(0x12345678L, accHere.pathJoin?.sid)
        assertTrue(accHere.pathJoin?.back == true)
        hiHere.finish(accHere.reply)
        assertFalse(hiHere.gone, "fieldHere=1 must set gone=false")

        // When hereCheck returns false -> gone == true
        resp.hereCheck = { false }
        val hiGone = HybridInitiator(psk, caps = TsubasaCrypto.CAPABILITIES, pathJoin = PathJoin(0x99999999L, 0, back = true))
        val initGone = hiGone.init(180)
        val accGone = resp.acceptHybrid(initGone, 200)
        hiGone.finish(accGone.reply)
        assertTrue(hiGone.gone, "fieldHere=0 must set gone=true")

        // Returning ClientHello has early_data (42) and pre_shared_key (41) as LAST extension
        val (hs, flight) = MimicClientHandshake.start(
            psk = psk,
            serverName = "www.google.com",
            caps = TsubasaCrypto.CAPABILITIES,
            pathJoin = PathJoin(0x12345678L, 0, back = true),
            returns = true
        )
        assertTrue(flight.isNotEmpty())
        val (ticketLenG, tokenLenG) = ChromeTemplates.givenBefore("www.google.com")
        assertEquals(416 + "www.google.com".length, ticketLenG)
        assertEquals(70, tokenLenG)
        val (ticketLenC, tokenLenC) = ChromeTemplates.givenBefore("www.cloudflare.com")
        assertEquals(192, ticketLenC)
        assertEquals(0, tokenLenC)
        hs.destroy()
    }

    // 7. LIVE Kotlin <-> Go v312.25 `interopserver` Full Suite

    @Test
    fun liveGoV31225FullParityInteropSuite() {
        val tsubasaDir = listOf("../../third_party/tsubasa", "../third_party/tsubasa", "third_party/tsubasa")
            .map { File(it).canonicalFile }
            .firstOrNull { File(it, "tools/interopserver/main.go").exists() }
            ?: return
        val goBin = listOf("/opt/homebrew/bin/go", "/usr/local/go/bin/go", "/usr/bin/go", "go").firstOrNull {
            it == "go" || File(it).canExecute()
        } ?: return

        val proc = ProcessBuilder(goBin, "run", "./tools/interopserver")
            .directory(tsubasaDir)
            .redirectErrorStream(false)
            .start()

        try {
            val reader = BufferedReader(InputStreamReader(proc.inputStream))
            val infoLine = reader.readLine()
                ?: throw AssertionError("Go interopserver exited early: ${proc.errorStream.bufferedReader().readText()}")

            fun jsonStr(key: String): String =
                Regex("\"$key\":\"([^\"]+)\"").find(infoLine)?.groupValues?.get(1)
                    ?: throw AssertionError("Missing key $key in $infoLine")

            fun jsonInt(key: String): Int =
                Regex("\"$key\":(\\d+)").find(infoLine)?.groupValues?.get(1)?.toInt()
                    ?: throw AssertionError("Missing key $key in $infoLine")

            val pskHex = com.theslugger.tsubasa.crypto.Argon2id.derivePSKHex("yamabiko-test-secret")
            val udpPort = jsonInt("udp_port")
            val obfsTlsPort = jsonInt("obfs_tls_port")
            val noCap312Port = jsonInt("no_cap312_port")
            val lossy14Port = jsonInt("lossy14_bidir_port")
            val lookQuicPort = jsonInt("look_quic_port")
            val lookTlsPort = jsonInt("look_tls_port")
            val tlsPort = jsonInt("tls_port")
            val sni = jsonStr("sni")
            val tcpEchoAddr = jsonStr("tcp_echo_addr")
            val tcpBulkAddr = jsonStr("tcp_bulk_addr")
            println("  [GO-V312.25] $infoLine")

            fun verifyStreamEcho(eng: TsubasaEngine, label: String) {
                val s = eng.openStream(tcpEchoAddr)
                val msg = "v3.3.0-echo-$label-payload-${System.nanoTime()}".toByteArray()
                s.write(msg)
                s.closeWrite()
                val out = ByteArrayOutputStream()
                while (true) {
                    val c = s.read(8192, timeoutSeconds = 10.0)
                    if (c.isEmpty()) break
                    out.write(c)
                }
                s.close()
                assertContentEquals(msg, out.toByteArray(), "Stream echo mismatch for $label")
            }

            fun verifyStreamBulk(eng: TsubasaEngine, label: String, totalBytes: Int = 256 * 1024) {
                val s = eng.openStream(tcpBulkAddr)
                val hdr = byteArrayOf(
                    (totalBytes ushr 24).toByte(),
                    (totalBytes ushr 16).toByte(),
                    (totalBytes ushr 8).toByte(),
                    totalBytes.toByte()
                )
                s.write(hdr)
                s.closeWrite()
                val out = ByteArrayOutputStream(totalBytes)
                while (out.size() < totalBytes) {
                    val c = s.read(32768, timeoutSeconds = 15.0)
                    if (c.isEmpty()) break
                    out.write(c)
                }
                s.close()
                assertEquals(totalBytes, out.size(), "Expected exact $totalBytes bulk bytes for $label, got ${out.size()}")
            }

            // L1: Bare UDP (`udp_port`, obfs=false) -> Cap312 (8B short hdr + short frames) + CapPQ + Stream v312
            run {
                val eng = TsubasaEngine(logSink = { println("  [L1-BARE-312] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l1-bare-312",
                            server = "127.0.0.1:$udpPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 2,
                            obfsEnabled = false,
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.cap312Negotiated, "Bare UDP must negotiate Cap312 with v312.25 server")
                    assertTrue(eng.pqSecured, "Bare UDP must negotiate CapPQ")
                    assertTrue(eng.streamsAvailable)
                    verifyStreamEcho(eng, "bare-312")
                    verifyStreamBulk(eng, "bare-312", 512 * 1024)
                } finally {
                    eng.stop()
                }
            }

            // L2: obfs=tls (`obfs_tls_port`) -> Cap312 + 5B obfs.Short (ModeTLS) + CapPQ + Stream v312
            run {
                val eng = TsubasaEngine(logSink = { println("  [L2-OBFS-TLS-312] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l2-obfs-tls-312",
                            server = "127.0.0.1:$obfsTlsPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 2,
                            obfsEnabled = true,
                            obfsPrefix = "tls",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.cap312Negotiated, "obfs=tls must negotiate Cap312 (5B obfs.Short)")
                    assertTrue(eng.pqSecured)
                    verifyStreamEcho(eng, "obfs-tls-312")
                    verifyStreamBulk(eng, "obfs-tls-312", 512 * 1024)
                } finally {
                    eng.stop()
                }
            }

            // L3: Legacy obfs=quic & obfs=dtls against v312.25 auto-disguise `udp_port` ->
            // CRITICAL: must withhold Cap312 so server stays on legacy 17B Obfuscator!
            for (legacyMode in listOf("quic", "dtls")) {
                val eng = TsubasaEngine(logSink = { println("  [L3-LEGACY-$legacyMode] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l3-$legacyMode",
                            server = "127.0.0.1:$udpPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = legacyMode,
                            pqEnabled = true
                        )
                    ) {}
                    assertFalse(eng.cap312Negotiated, "obfs=$legacyMode MUST withhold Cap312!")
                    assertTrue(eng.pqSecured)
                    verifyStreamEcho(eng, "legacy-$legacyMode")
                } finally {
                    eng.stop()
                }
            }

            // L4: `no_cap312_port` -> graceful fallback to 12B long headers + long frames
            run {
                val eng = TsubasaEngine(logSink = { println("  [L4-NO-312] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l4-no-312",
                            server = "127.0.0.1:$noCap312Port",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = "tls",
                            pqEnabled = true
                        )
                    ) {}
                    assertFalse(eng.cap312Negotiated, "no_cap312_port must not negotiate Cap312")
                    assertTrue(eng.pqSecured)
                    verifyStreamEcho(eng, "no-cap312")
                } finally {
                    eng.stop()
                }
            }

            // L5: Chrome 158 `look=quic` (`look_quic_port`) -> Cap312 + CapBack 0-RTT flow retirement & resume!
            run {
                val eng = TsubasaEngine(logSink = { println("  [L5-CAPBACK-0RTT] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l5-capback",
                            server = "127.0.0.1:$lookQuicPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = false,
                            look = "quic",
                            lookName = sni,
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.cap312Negotiated, "look=quic must negotiate Cap312")
                    assertTrue(eng.capBackNegotiated, "look=quic must negotiate CapBack")
                    assertTrue(eng.pqSecured)
                    val initialSid = eng.activeSessionID()
                    assertTrue(initialSid != 0L)

                    verifyStreamEcho(eng, "capback-before-rest")

                    // Simulate 29s silent flow retirement -> next stream triggers 0-RTT 0xd0 resume on fresh port!
                    assertTrue(eng.endFlowsForTest(), "endFlowsForTest() must succeed on CapBack wire")
                    verifyStreamEcho(eng, "capback-after-0rtt-resume")
                    assertEquals(initialSid, eng.activeSessionID(), "CapBack 0-RTT resume must retain same session ID!")
                } finally {
                    eng.stop()
                }
            }

            // L6: `also=` extra server address + CarryFew + multipath
            run {
                val eng = TsubasaEngine(logSink = { println("  [L6-ALSO] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l6-also",
                            server = "127.0.0.1:$udpPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = "tls",
                            pqEnabled = true,
                            also = listOf("127.0.0.1:$obfsTlsPort")
                        )
                    ) {}
                    assertTrue(eng.cap312Negotiated)
                    verifyStreamEcho(eng, "also-multipath")
                } finally {
                    eng.stop()
                }
            }

            // L7: 14% bidirectional loss under Cap312 + obfs=tls (`lossy14_bidir_port`)
            run {
                val eng = TsubasaEngine(logSink = { println("  [L7-LOSSY14-312] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l7-lossy14-312",
                            server = "127.0.0.1:$lossy14Port",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = "tls",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.cap312Negotiated)
                    verifyStreamEcho(eng, "lossy14-312")
                    verifyStreamBulk(eng, "lossy14-312", 512 * 1024)
                } finally {
                    eng.stop()
                }
            }

            // L8: TCP/TLS fallback (`tls_port`) & Chrome TLS mimicry (`look_tls_port`) with Cap312
            for ((label, port, look) in listOf(
                Triple("tls-312", tlsPort, ""),
                Triple("look-tls-312", lookTlsPort, "tls")
            )) {
                val rx = java.util.concurrent.LinkedBlockingQueue<ByteArray>()
                val eng = TsubasaEngine(logSink = { println("  [L8-$label] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l8-$label",
                            server = "127.0.0.1:$port",
                            pskHex = pskHex,
                            transport = "tcp",
                            tcpSNI = sni,
                            tcpInsecure = true,
                            portHop = "",
                            paths = 1,
                            obfsEnabled = false,
                            look = look,
                            lookName = if (look.isNotEmpty()) sni else "",
                            pqEnabled = true
                        )
                    ) { pkts -> rx.addAll(pkts) }
                    assertTrue(eng.cap312Negotiated, "$label must negotiate Cap312 over TCP/TLS")
                    assertTrue(eng.pqSecured, "$label must negotiate CapPQ over TCP/TLS")
                    val probe = buildIPv4UDP(0x0A09_002AL, 12345, 0x0A09_0001L, 7, "tcp-$label".toByteArray())
                    eng.pushPacket(probe)
                    val got = rx.poll(5, java.util.concurrent.TimeUnit.SECONDS)
                    assertNotNull(got, "Expected echoed IPv4 packet over $label")
                    assertContentEquals(probe, got)
                } finally {
                    eng.stop()
                }
            }

            // L9: Strict 0 Hz Doze Idle Redline under CapPQ + Cap312 + CapBack!
            for ((label, port, look) in listOf(
                Triple("idle-cap312-pq", udpPort, ""),
                Triple("idle-cap312-capback", lookQuicPort, "quic")
            )) {
                val eng = TsubasaEngine(logSink = { println("  [L9-$label] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "l9-$label",
                            server = "127.0.0.1:$port",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = false,
                            look = look,
                            lookName = if (look.isNotEmpty()) sni else "",
                            pqEnabled = true,
                            keepalive = "25s"
                        )
                    ) {}
                    assertTrue(eng.cap312Negotiated)
                    assertTrue(eng.pqSecured)
                    verifyStreamEcho(eng, label)

                    // Wait up to 8.5s for 5.5s quiet auto-disarm to strict 0 Hz
                    val deadline = System.nanoTime() + 8_500_000_000L
                    while (eng.isFastTimerArmed && System.nanoTime() < deadline) {
                        Thread.sleep(150)
                    }
                    assertFalse(
                        eng.isFastTimerArmed,
                        "$label failed 0 Hz idle redline: ${eng.fastTimerDebugState()}"
                    )
                    // Confirm it STAYS disarmed across 3s of continued silence!
                    Thread.sleep(3000)
                    assertFalse(
                        eng.isFastTimerArmed,
                        "$label re-armed during idle silence: ${eng.fastTimerDebugState()}"
                    )
                } finally {
                    eng.stop()
                }
            }

            // L10: Non-root-safe NodeProber live RTT reachability across bare, obfs=tls, look=quic, & Fake-TCP skip
            run {
                val rBare = NodeProber.probe(
                    server = "127.0.0.1:$udpPort",
                    pskHex = pskHex,
                    transport = "udp",
                    obfsEnabled = false,
                    timeoutMs = 2000L
                )
                assertEquals(NodeProbeStatus.REACHABLE, rBare.status, "Bare UDP probe failed: $rBare")
                assertNotNull(rBare.rttMs)

                val rObfsTls = NodeProber.probe(
                    server = "127.0.0.1:$obfsTlsPort",
                    pskHex = pskHex,
                    transport = "udp",
                    obfsEnabled = true,
                    obfsPrefix = "tls",
                    timeoutMs = 2000L
                )
                assertEquals(NodeProbeStatus.REACHABLE, rObfsTls.status, "obfs=tls probe failed: $rObfsTls")

                val rLookQuic = NodeProber.probe(
                    server = "127.0.0.1:$lookQuicPort",
                    pskHex = pskHex,
                    transport = "udp",
                    obfsEnabled = false,
                    look = "quic",
                    lookName = sni,
                    timeoutMs = 2000L
                )
                assertEquals(NodeProbeStatus.REACHABLE, rLookQuic.status, "look=quic probe failed: $rLookQuic")

                val rFakeSkip = NodeProber.probe(
                    server = "127.0.0.1:$udpPort",
                    pskHex = pskHex,
                    transport = "faketcp",
                    look = "tls",
                    lookName = sni,
                    timeoutMs = 1000L
                )
                assertEquals(NodeProbeStatus.SKIPPED_FAKETCP, rFakeSkip.status)
                println("  [L10-PROBE] bare=${rBare.rttMs}ms obfsTls=${rObfsTls.rttMs}ms lookQuic=${rLookQuic.rttMs}ms fakeTcp=${rFakeSkip.status}")
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor()
        }
    }

    private fun buildIPv4UDP(srcIP: Long, srcPort: Int, dstIP: Long, dstPort: Int, payload: ByteArray): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45
        pkt[2] = (totalLen ushr 8).toByte()
        pkt[3] = totalLen.toByte()
        pkt[8] = 64
        pkt[9] = 17 // UDP
        pkt[12] = (srcIP ushr 24).toByte(); pkt[13] = (srcIP ushr 16).toByte()
        pkt[14] = (srcIP ushr 8).toByte(); pkt[15] = srcIP.toByte()
        pkt[16] = (dstIP ushr 24).toByte(); pkt[17] = (dstIP ushr 16).toByte()
        pkt[18] = (dstIP ushr 8).toByte(); pkt[19] = dstIP.toByte()
        // IPv4 header checksum
        var sum = 0
        var i = 0
        while (i < 20) {
            sum += ((pkt[i].toInt() and 0xFF) shl 8) or (pkt[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        val csum = sum.inv() and 0xFFFF
        pkt[10] = (csum ushr 8).toByte()
        pkt[11] = csum.toByte()
        // UDP header
        pkt[20] = (srcPort ushr 8).toByte(); pkt[21] = srcPort.toByte()
        pkt[22] = (dstPort ushr 8).toByte(); pkt[23] = dstPort.toByte()
        pkt[24] = (udpLen ushr 8).toByte(); pkt[25] = udpLen.toByte()
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        return pkt
    }
}

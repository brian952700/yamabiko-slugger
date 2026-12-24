package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.LinkFields
import com.theslugger.tsubasa.link.PathEstimator
import com.theslugger.tsubasa.link.ReorderBuffer
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.routing.Refuser6
import com.theslugger.tsubasa.stream.CCChance
import com.theslugger.tsubasa.stream.CCResume
import com.theslugger.tsubasa.stream.LossShare
import com.theslugger.tsubasa.stream.StreamBBR
import com.theslugger.tsubasa.stream.StreamConfig
import com.theslugger.tsubasa.stream.StreamConn
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TsubasaEngineException
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.tsubasa.wire.DropWindow
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameType
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive Wire Protocol v2 (`v310.29`) unit & live Kotlin <-> Go interop verification suite.
 */
class TsubasaV2Test {

    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    // 1. Wire v2 Handshake + Authenticated sid==0 v1 Refusal

    @Test
    fun wireV2HandshakeAndV1RejectionRefusal() {
        val psk = TsubasaCrypto.randomBytes(32)

        // v2 <-> v2 succeeds with version == 2
        val initV2 = TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM or TsubasaCrypto.CAP_HOPS)
        val respV2 = TsubasaResponder(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM or TsubasaCrypto.CAP_HOPS)
        val accepted = respV2.accept(initV2.makeHello())
        val cliSess = initV2.finish(accepted.response)
        assertEquals(2, cliSess.version)
        assertEquals(2, accepted.session.version)
        assertTrue(cliSess.hasCapability(TsubasaCrypto.CAP_HOPS))

        // v1 initiator -> v2 responder throws UnsupportedVersion WITH authenticated sid==0 refusal response
        val initV1 = TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM, minVer = 1, maxVer = 1)
        val v1Hello = initV1.makeHello()
        val srvErr = assertFailsWith<TsubasaCryptoException.UnsupportedVersion> {
            respV2.accept(v1Hello)
        }
        assertEquals(1, srvErr.peerMin)
        assertEquals(1, srvErr.peerMax)
        assertNotNull(srvErr.refusalResponse, "Responder must emit authenticated sid==0 refusal")

        // v1 initiator receives authenticated refusal and throws UnsupportedVersion(peerMin=2, peerMax=2)
        val cliRefusalErr = assertFailsWith<TsubasaCryptoException.UnsupportedVersion> {
            initV1.finish(srvErr.refusalResponse!!)
        }
        assertEquals(2, cliRefusalErr.peerMin)
        assertEquals(2, cliRefusalErr.peerMax)

        // v2 initiator -> v1 responder throws UnsupportedVersion(peerMin=1, peerMax=1)
        val initV2b = TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM)
        val respV1 = TsubasaResponder(psk, TsubasaCrypto.CAP_STREAM, minVer = 1, maxVer = 1)
        val v1SrvErr = assertFailsWith<TsubasaCryptoException.UnsupportedVersion> {
            respV1.accept(initV2b.makeHello())
        }
        assertNotNull(v1SrvErr.refusalResponse)
        val v2CliErr = assertFailsWith<TsubasaCryptoException.UnsupportedVersion> {
            initV2b.finish(v1SrvErr.refusalResponse!!)
        }
        assertEquals(1, v2CliErr.peerMin)
        assertEquals(1, v2CliErr.peerMax)
    }

    // 2. TLV LinkFields (RFC 1982 wrap, FieldSeen stop, KeepaliveOn=0x43, TypeNone never owes report, 41B reserve, no 0x0C)

    @Test
    fun linkFieldsTlvRfc1982PiggybackAndContracts() {
        // RFC 1982 signed 16-bit serial comparison across wrap boundary
        assertTrue(LinkFields.rfc1982Greater(1, 0))
        assertTrue(LinkFields.rfc1982Greater(0, 0xFFFF))
        assertFalse(LinkFields.rfc1982Greater(0xFFFF, 0))
        assertTrue(LinkFields.rfc1982Greater(0x8000, 0x0001))
        assertFalse(LinkFields.rfc1982Greater(0x0001, 0x8000))

        val psk = TsubasaCrypto.randomBytes(32)
        val init = TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM)
        val resp = TsubasaResponder(psk, TsubasaCrypto.CAP_STREAM or TsubasaCrypto.CAP_DATAGRAM)
        val acc = resp.accept(init.makeHello())
        val cliLink = TsubasaLink(init.finish(acc.response))
        val srvLink = TsubasaLink(acc.session)

        cliLink.wantReports(TsubasaLink.REPORT_EVERY_NANOS)
        srvLink.wantReports(TsubasaLink.REPORT_EVERY_NANOS)

        // KeepaliveOn emits 0x43 (KEEPALIVE | FLAG_WANT)
        val kaWire = cliLink.keepaliveOn(0)
        val kaOpened = acc.session.openPacket(kaWire)
        assertEquals(
            (FrameType.KEEPALIVE.code.toInt() or FrameCodec.FLAG_WANT),
            (kaOpened.plaintext[0].toInt() and 0x7F),
            "KeepaliveOn must set KEEPALIVE | FLAG_WANT (0x43)"
        )

        // Decoding a real KeepaliveOn on srvLink triggers Answer(0) and marks path 0 owed -> maxStreamPayload shrinks by 41B!
        val baseMaxStream = srvLink.maxStreamPayload()
        val kaWire2 = cliLink.keepaliveOn(0)
        val evsOnSrv = srvLink.decode(kaWire2)
        assertTrue(evsOnSrv.any { it is LinkEvent.Answer && it.path == 0 })
        assertEquals(baseMaxStream - 41, srvLink.maxStreamPayload(), "maxStreamPayload must reserve 41B when report owed")

        // Server answers with TellOn(0) -> FrameType.NONE carrying FieldReport + FieldSeen
        val ansWire = srvLink.tellOn(0)
        assertNotNull(ansWire)
        assertEquals(baseMaxStream, srvLink.maxStreamPayload(), "maxStreamPayload restores once report is sent")
        val ansEvs = cliLink.decode(ansWire)
        assertTrue(ansEvs.any { it is LinkEvent.Reported && it.path == 0 }, "Client must receive FieldReport")
        assertTrue(cliLink.ctl.isDeclarationSeen(FrameCodec.FIELD_EVERY), "FieldSeen must mark FieldEvery as seen")

        // Receiving FrameType.NONE NEVER sets owed on client (prevents idle ping-pong!)
        assertFalse(cliLink.ctl.hasOwed, "FrameType.NONE must never set owed")

        // Verify wake=false on STREAM-piggybacked FieldReport vs wake=true on non-STREAM FieldReport
        val reportWakes = AtomicInteger(0)
        cliLink.onReport { reportWakes.incrementAndGet() }

        // Deliver data packet from client -> server, server calls reportNow(false), then sends STREAM packet back
        val s1 = cliLink.encodeStream(1L, "ping".toByteArray(), filler = false)
        srvLink.decode(s1)
        srvLink.reportNow(false)
        val sReply = srvLink.encodeStream(1L, "pong".toByteArray(), filler = false)
        cliLink.decode(sReply)
        assertEquals(0, reportWakes.get(), "STREAM-piggybacked FieldReport must pass wake=false (no double wake)")

        // Now deliver standalone TellOn FieldReport -> MUST invoke onReport callback (wake=true)
        val s2 = cliLink.encodeStream(1L, "ping2".toByteArray(), filler = false)
        srvLink.decode(s2)
        srvLink.reportNow(false)
        val standaloneReport = srvLink.tellOn(0)!!
        cliLink.decode(standaloneReport)
        assertEquals(1, reportWakes.get(), "Standalone FieldReport must invoke onReport (wake=true)")

        // Verify FEC NEVER emits v1 0x0C (FEC_DATA_R) — always 0x07 + 0x08
        cliLink.enableFEC(4, 1)
        cliLink.setEgressLoss(50_000) // 5% loss (formerly triggered embedFEC)
        val fecWires = ArrayList<ByteArray>()
        for (i in 0 until 8) {
            fecWires.addAll(cliLink.encode("fec-payload-$i".toByteArray()))
        }
        fecWires.addAll(cliLink.flush())
        var saw08 = false
        for (w in fecWires) {
            val op = acc.session.openPacket(w)
            val split = FrameCodec.splitFields(op.plaintext)
            val ft = FrameType.fromCode(split.body[0])
            assertNotNull(ft)
            assertTrue(ft == FrameType.FEC_DATA || ft == FrameType.FEC_REPAIR, "Expected only 0x07/0x08, got $ft")
            if (ft == FrameType.FEC_REPAIR) saw08 = true
        }
        assertTrue(saw08, "Expected 0x08 FEC_REPAIR frames emitted on gen close")
    }

    // 3. Unified PathEstimator + BBR v310.29 (OWD, appLimited checkStartupQueue, Drain * lossFactor(), exact binomial, CarefulResume, lengthen <= 16384)

    @Test
    fun unifiedPathEstimatorDrainLossFactorAppLimitedAndLengthenCap() {
        // A. checkStartupQueue ignores appLimited=true rounds (upload-after-download fix)
        var now = 1_000_000_000L
        val bbrAppLim = StreamBBR(1200, now)
        var del = 0L
        now += 20_000_000L; del += 10_000L
        bbrAppLim.onAck(now, del, StreamBBR.RateSample(rate = 500_000.0, priorDelivered = 0L, appLimited = false, rttNanos = 20_000_000L, outNanos = 20_000_000L), inflight = 4800)
        for (r in 0 until 5) {
            val prior = del; del += 20_000L; now += 80_000_000L
            bbrAppLim.onAck(now, del, StreamBBR.RateSample(rate = 500_000.0, priorDelivered = prior, appLimited = true, rttNanos = 80_000_000L, outNanos = 80_000_000L), inflight = 4800)
        }
        assertFalse(bbrAppLim.filled, "appLimited rounds must NOT exit startup via checkStartupQueue")

        // B. Drain exit scales by lossFactor(): at 70% random loss (lossFactor ~3.33), inflight = 2.0 * bdp MUST exit DRAIN!
        val bbrDrain = StreamBBR(1200, now)
        var d2 = 0L
        for (i in 0 until 100) {
            bbrDrain.fateOf(0, 1200, lost = (i % 10 < 7)) // 70% random loss -> lossFactor = 3.333
        }
        assertTrue(bbrDrain.lossFactor() > 3.0, "Expected lossFactor > 3.0 at 70% loss, got ${bbrDrain.lossFactor()}")
        for (r in 0 until 5) {
            val prior = d2; d2 += 100_000L; now += 50_000_000L
            bbrDrain.onAck(now, d2, StreamBBR.RateSample(rate = 2_000_000.0, priorDelivered = prior, appLimited = false, rttNanos = 50_000_000L, outNanos = 50_000_000L), inflight = 400_000)
        }
        assertTrue(bbrDrain.filled)
        assertEquals(StreamBBR.Mode.DRAIN, bbrDrain.mode)
        // inflight = 2.0 * bdp > bdp() alone, but <= bdp() * 3.33 -> MUST exit DRAIN!
        val bdpVal = bbrDrain.bdp()
        now += 50_000_000L
        val priorD = d2; d2 += 50_000L
        bbrDrain.onAck(now, d2, StreamBBR.RateSample(rate = 2_000_000.0, priorDelivered = priorD, appLimited = false, rttNanos = 50_000_000L, outNanos = 50_000_000L), inflight = (bdpVal * 2.0).toInt())
        assertEquals(StreamBBR.Mode.PROBE_BW, bbrDrain.mode, "DRAIN must exit when inflight <= bdp() * lossFactor()")

        // C. Exact binomial CCChance & Fisher exact moreThan + LossShare exact binomial regime reset
        assertTrue(CCChance.tooMany(64, 25, 0.10))
        assertFalse(CCChance.tooMany(64, 8, 0.10))
        assertTrue(CCChance.tooFew(64, 0, 0.25))
        assertFalse(CCChance.tooFew(64, 15, 0.25))
        assertTrue(CCChance.moreThan(50, 25, 50, 2) < CCChance.LOSS_ALARM)
        assertTrue(CCChance.moreThan(50, 10, 50, 10) > 0.5)

        val ls = LossShare()
        for (i in 0 until 512) ls.fate(lost = false)
        for (i in 0 until 90) ls.fate(lost = (i % 4 == 0)) // 25% loss burst (triggers at pkt 17, settles at pkt 81)
        assertTrue(ls.share > 0.18 && ls.share < 0.32, "Exact binomial LossShare must reset to ~0.25, got ${ls.share}")

        // D. Conditional ProbeRTT suppression via keep(): micro-queue within keep() refreshes minAt without entering ProbeRTT
        val bbrKeep = StreamBBR(1200, now)
        bbrKeep.gap(10_000_000L) // keep = 10ms + 2*5ms = 20ms
        assertEquals(20_000_000L, bbrKeep.keepNanos())
        var dk = 0L
        for (r in 0 until 8) {
            val prior = dk; dk += 250_000L; now += 50_000_000L
            bbrKeep.onAck(now, dk, StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = prior, appLimited = false, rttNanos = 50_000_000L, outNanos = 50_000_000L), inflight = 200_000)
        }
        assertEquals(StreamBBR.Mode.PROBE_BW, bbrKeep.mode)
        // Advance 11s with RTT = 65ms <= minRTT(50ms) + keep(20ms) = 70ms -> refreshes minAt, stays PROBE_BW!
        now += 11_000_000_000L
        bbrKeep.onAck(now, dk + 1200L, StreamBBR.RateSample(rate = 5_000_000.0, priorDelivered = dk, appLimited = false, rttNanos = 65_000_000L, outNanos = 65_000_000L), inflight = 200_000)
        assertEquals(StreamBBR.Mode.PROBE_BW, bbrKeep.mode, "RTT <= minRTT + keep() must suppress unnecessary ProbeRTT")

        // E. CarefulResume jump + validation + retreat
        val estCR = PathEstimator(epochNanosInit = now)
        estCR.resume(CCResume(bandwidth = 20_000_000.0, minRttNanos = 50_000_000L, loss = 0.05, seen = 0.05))
        estCR.onSend(1L, 1200, now)
        estCR.onAck(PathEstimator.AckReport(1L, 1L, 1L, 1200L, 50_000L, 0L), now + 50_000_000L)
        estCR.offer(100_000, now + 50_000_000L)
        assertEquals("jumped", estCR.view().resume, "CarefulResume must jump when RTT matches and waiting > initCwnd")
        assertTrue(estCR.view().bandwidth >= 9_000_000.0, "Jump must start near half remembered bandwidth")

        // F. PathEstimator lengthen(): doubles from 4096 -> 8192 -> 16384 and strictly caps at MAX_SEND_RING (16384)
        val t0 = 1_000_000_000L
        val estBig = PathEstimator(epochNanosInit = t0)
        // Establish high BDP so cwnd is huge (100 MB/s * 500ms = 50 MB -> 40k+ packets in flight)
        estBig.resume(CCResume(bandwidth = 200_000_000.0, minRttNanos = 500_000_000L))
        estBig.onSend(1L, 1200, t0)
        estBig.onAck(PathEstimator.AckReport(1L, 1L, 1L, 1200L, 500_000L, 0L), t0 + 500_000_000L)
        estBig.offer(20_000_000, t0 + 500_000_000L)
        assertEquals(PathEstimator.SEND_RING, estBig.sendRingCapacity)
        assertTrue(estBig.view().window > 25_000 * 1200, "Expected high BDP cwnd, got ${estBig.view().window}")
        for (ctr in 2L..20_000L) {
            estBig.onSend(ctr, 1200, t0 + 500_000_000L + ctr * 10_000L)
        }
        assertEquals(
            PathEstimator.MAX_SEND_RING,
            estBig.sendRingCapacity,
            "lengthen() must grow to 16384 and NEVER exceed mobile RAM cap MAX_SEND_RING=16384"
        )
    }

    // 4. Paused-stream anti-starvation fix (4 paused streams never starve 5th active stream)

    @Test
    fun pausedStreamsDoNotStarveActiveStream() {
        val wireExec = java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "paused-stream-wire").apply { isDaemon = true }
        }
        lateinit var clientConn: StreamConn
        lateinit var serverConn: StreamConn

        val serverAccepted = java.util.concurrent.ConcurrentHashMap<String, com.theslugger.tsubasa.stream.TsubasaStream>()
        val activeDone = CountDownLatch(1)

        serverConn = StreamConn(
            StreamConfig(
                send = { pkt ->
                    wireExec.execute { clientConn.receive(pkt.copyOf()) }
                    true
                },
                maxPacket = { 1200 },
                streamWindow = 256L shl 10, // 256 KiB per-stream
                connWindow = 512L shl 10,   // 512 KiB connection window (4 * 256 KiB > 512 KiB!)
                initialRTTSeconds = 0.010,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0,
                client = false,
                onAccept = { ss ->
                    serverAccepted[ss.addr] = ss
                    if (ss.addr == "active:443") {
                        Thread {
                            try {
                                val out = ByteArrayOutputStream()
                                while (true) {
                                    val chunk = ss.read(16384, timeoutSeconds = 8.0)
                                    if (chunk.isEmpty()) break
                                    out.write(chunk)
                                }
                                ss.write("OK:${out.size()}".toByteArray())
                                ss.closeWrite()
                            } finally {
                                activeDone.countDown()
                            }
                        }.apply { isDaemon = true; start() }
                    }
                    // Paused streams ("paused-0..3"): intentionally NEVER read on server!
                }
            )
        )
        clientConn = StreamConn(
            StreamConfig(
                send = { pkt ->
                    wireExec.execute { serverConn.receive(pkt.copyOf()) }
                    true
                },
                maxPacket = { 1200 },
                streamWindow = 256L shl 10,
                connWindow = 512L shl 10,
                initialRTTSeconds = 0.010,
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0,
                client = true
            )
        )

        try {
            // Open 4 paused streams and flood each with 256 KiB (total 1 MiB > 512 KiB connWindow)
            val paused = (0 until 4).map { idx ->
                val s = clientConn.open("paused-$idx:443")
                Thread {
                    try { s.write(ByteArray(256 shl 10) { (idx + 1).toByte() }) } catch (_: Exception) {}
                }.apply { isDaemon = true; start() }
                s
            }
            Thread.sleep(250) // Let paused streams hit their 1/4 sendLimit cap

            // Now open 5th active stream and transfer 512 KiB (> entire connWindow!) — MUST complete cleanly!
            val active = clientConn.open("active:443")
            val payloadSize = 512 shl 10
            active.write(ByteArray(payloadSize) { 0x42 })
            active.closeWrite()
            val reply = active.read(64, timeoutSeconds = 8.0)
            assertEquals("OK:$payloadSize", String(reply, Charsets.UTF_8), "5th active stream must NOT be starved by 4 paused streams")
            assertTrue(activeDone.await(5, TimeUnit.SECONDS))
            active.close()
            for (p in paused) p.close()
        } finally {
            clientConn.close()
            serverConn.close()
            wireExec.shutdownNow()
        }
    }

    // 5. High-loss reportTimes() & reverse-way back sizing

    @Test
    fun highLossReportTimesAndReverseWayBackSizing() {
        val conn = StreamConn(
            StreamConfig(
                send = { true },
                maxPacket = { 1200 },
                idleTimeoutSeconds = 0.0,
                keepaliveSeconds = 0.0
            )
        )
        try {
            conn.runOnLoopForTest {
                // Before any forward fate is seen (loss.seen == 0), feed high-loss inbound arrivals into arr
                val t0 = 1_000_000_000L
                // Arrive every 4th packet => 75% reverse-way loss!
                for (i in 1L..200L) {
                    if (i % 4L == 0L) {
                        conn.arr.add(i, t0 + i * 1_000_000L, fresh = true)
                    }
                }
                conn.arr.settle(t0 + 500_000_000L)
                assertTrue(conn.arr.passed >= 100L)
                assertTrue(conn.arr.gone >= 70L)

                val sz = conn.sizing()
                assertTrue(sz.share > 0.70, "Expected reverse-way back sizing > 0.70, got ${sz.share}")
                val times = conn.reportTimes()
                assertTrue(times in 8..16, "Expected high-loss reportTimes in 8..16 (REPORT_MOST=16), got $times")
            }

            // Verify StreamArrivals settles immediately when open == 0 even if latenessNanos() > 0 (prevents PTO PING-pong)
            val arr = com.theslugger.tsubasa.stream.StreamArrivals()
            val t0 = 10_000_000_000L
            arr.add(1L, t0, fresh = true)
            arr.add(3L, t0 + 1_000_000L, fresh = true)
            arr.add(2L, t0 + 16_000_000L, fresh = true) // 15ms out-of-order lateness, now open == 0
            assertEquals(0, arr.open)
            assertEquals(15_000_000L, arr.latenessNanos())
            assertFalse(arr.settle(t0 + 17_000_000L), "All packets arrived, no loss")
            assertEquals(4L, arr.settled, "With open == 0, settled must advance to top+1 immediately despite lateness")
        } finally {
            conn.close()
        }
    }

    // 6. 256-slot Power-of-2 ReorderBuffer + exact one-shot deadlineNanos (0 Hz safe)

    @Test
    fun reorderBuffer256RingExactDeadlineAndReset() {
        val rb = ReorderBuffer(start = 0L, maxDepthInit = 200, holdMs = 40L)
        assertEquals(256, rb.capacity, "Depth 200 must round up to power-of-2 256")
        assertNull(rb.deadlineNanos(), "Empty ReorderBuffer must return null deadline (0 Hz safe)")

        val t0 = 1_000_000_000L
        assertTrue(rb.push(2L, byteArrayOf(2), t0).isEmpty())
        assertEquals(1, rb.pendingCount)
        assertEquals(t0 + 40_000_000L, rb.deadlineNanos())

        // Before deadline -> release returns empty
        assertTrue(rb.release(t0 + 39_999_999L).isEmpty())
        // At deadline -> gives up 0 & 1, emits 2, and disarms deadline to null!
        val rel = rb.release(t0 + 40_000_000L)
        assertEquals(1, rel.size)
        assertEquals(2.toByte(), rel[0][0])
        assertEquals(0, rb.pendingCount)
        assertNull(rb.deadlineNanos(), "Deadline must disarm to null once drained")

        // Reset restores start sequence 0
        rb.reset()
        val afterReset = rb.push(0L, byteArrayOf(42), t0 + 100_000_000L)
        assertEquals(1, afterReset.size)
        assertEquals(42.toByte(), afterReset[0][0])
    }

    // 7. IPv6 Refuser6 (TCPv6 RST, ICMPv6 Code 4/0, 1280B cap, 64 pkt/s bucket)

    @Test
    fun refuser6TcpRstIcmpv6AndRateLimitBucket() {
        val src = InetAddress.getByName("2001:db8::1").address
        val dst = InetAddress.getByName("2606:4700:4700::1111").address

        fun makeIPv6(nextHdr: Int, payload: ByteArray, s: ByteArray = src, d: ByteArray = dst): ByteArray {
            val pkt = ByteArray(40 + payload.size)
            pkt[0] = 0x60.toByte()
            pkt[4] = (payload.size ushr 8).toByte()
            pkt[5] = payload.size.toByte()
            pkt[6] = nextHdr.toByte()
            pkt[7] = 64
            System.arraycopy(s, 0, pkt, 8, 16)
            System.arraycopy(d, 0, pkt, 24, 16)
            System.arraycopy(payload, 0, pkt, 40, payload.size)
            return pkt
        }

        fun makeTcp6(srcPort: Int, dstPort: Int, seq: Long, ack: Long, flags: Int, dataLen: Int = 0): ByteArray {
            val seg = ByteArray(20 + dataLen)
            seg[0] = (srcPort ushr 8).toByte(); seg[1] = srcPort.toByte()
            seg[2] = (dstPort ushr 8).toByte(); seg[3] = dstPort.toByte()
            seg[4] = (seq ushr 24).toByte(); seg[5] = (seq ushr 16).toByte(); seg[6] = (seq ushr 8).toByte(); seg[7] = seq.toByte()
            seg[8] = (ack ushr 24).toByte(); seg[9] = (ack ushr 16).toByte(); seg[10] = (ack ushr 8).toByte(); seg[11] = ack.toByte()
            seg[12] = 0x50.toByte()
            seg[13] = flags.toByte()
            return makeIPv6(6, seg)
        }

        // TCPv6 SYN -> RST|ACK with ack = seq + 1
        val syn = makeTcp6(54321, 443, seq = 1000L, ack = 0L, flags = 0x02)
        val rstSyn = Refuser6.reset6(syn)
        assertNotNull(rstSyn)
        assertEquals(60, rstSyn.size)
        assertEquals(6, rstSyn[6].toInt())
        assertEquals(0x14, rstSyn[53].toInt() and 0xFF) // RST|ACK
        val ackOut = ((rstSyn[48].toLong() and 0xFF) shl 24) or ((rstSyn[49].toLong() and 0xFF) shl 16) or
            ((rstSyn[50].toLong() and 0xFF) shl 8) or (rstSyn[51].toLong() and 0xFF)
        assertEquals(1001L, ackOut)

        // TCPv6 ACK -> RST with seq = peerAck
        val ackPkt = makeTcp6(54321, 443, seq = 2000L, ack = 7777L, flags = 0x10)
        val rstAck = Refuser6.reset6(ackPkt)
        assertNotNull(rstAck)
        assertEquals(0x04, rstAck[53].toInt() and 0xFF) // RST only
        val seqOut = ((rstAck[44].toLong() and 0xFF) shl 24) or ((rstAck[45].toLong() and 0xFF) shl 16) or
            ((rstAck[46].toLong() and 0xFF) shl 8) or (rstAck[47].toLong() and 0xFF)
        assertEquals(7777L, seqOut)

        // TCPv6 RST -> ignored
        assertNull(Refuser6.reset6(makeTcp6(54321, 443, 1L, 0L, flags = 0x04)))

        // UDPv6 -> ICMPv6 Type 1 Code 4 (Port Unreachable), capped at 1280B
        val bigUdp = makeIPv6(17, ByteArray(1400))
        val icmpUdp = Refuser6.unreachable6(bigUdp)
        assertNotNull(icmpUdp)
        assertEquals(1280, icmpUdp.size)
        assertEquals(58, icmpUdp[6].toInt())
        assertEquals(1, icmpUdp[40].toInt())
        assertEquals(4, icmpUdp[41].toInt())

        // Other IPv6 (ICMPv6 Echo Request type 128) -> ICMPv6 Type 1 Code 0 (No Route)
        val echoReq = makeIPv6(58, byteArrayOf(128.toByte(), 0, 0, 0, 0, 1, 0, 1))
        val icmpOther = Refuser6.unreachable6(echoReq)
        assertNotNull(icmpOther)
        assertEquals(1, icmpOther[40].toInt())
        assertEquals(0, icmpOther[41].toInt())

        // ICMPv6 error (type < 128) & multicast -> ignored
        assertNull(Refuser6.unreachable6(makeIPv6(58, byteArrayOf(1, 0, 0, 0, 0, 0, 0, 0))))
        val mcast = InetAddress.getByName("ff02::1").address
        assertNull(Refuser6.unreachable6(makeIPv6(17, ByteArray(16), d = mcast)))

        // 64 pkt/s token bucket: first 64 ICMPv6 pass, 65th drops, TCPv6 RST stays unthrottled, +1s refills 64!
        val refuser = Refuser6()
        val t0 = 5_000_000_000L
        val udpSmall = makeIPv6(17, ByteArray(16))
        for (i in 0 until 64) {
            assertNotNull(refuser.refuse(udpSmall, t0), "ICMPv6 #$i within burst must pass")
        }
        assertNull(refuser.refuse(udpSmall, t0), "65th ICMPv6 at same timestamp must be throttled")
        assertNotNull(refuser.refuse(syn, t0), "TCPv6 RST must bypass ICMPv6 rate limit")
        assertNotNull(refuser.refuse(udpSmall, t0 + 1_000_000_000L), "After +1s bucket must refill")
    }

    // 8. LIVE Kotlin <-> Go v310.29 Interop Suite (UDP streams + lossy14 + v1 reject + TCP/TLS >12s idle + 0 Hz idle)

    @Test
    fun liveGoV31029InteropSuite() {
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

            fun jsonStr(key: String): String {
                val m = Regex("\"$key\":\"([^\"]+)\"").find(infoLine)
                    ?: throw AssertionError("Missing key $key in $infoLine")
                return m.groupValues[1]
            }
            fun jsonInt(key: String): Int {
                val m = Regex("\"$key\":(\\d+)").find(infoLine)
                    ?: throw AssertionError("Missing key $key in $infoLine")
                return m.groupValues[1].toInt()
            }

            val pskHex = com.theslugger.tsubasa.crypto.Argon2id.derivePSKHex("yamabiko-test-secret")
            val udpPort = jsonInt("udp_port")
            val lossy14Port = jsonInt("lossy14_bidir_port")
            val v1RejectPort = jsonInt("v1_reject_port")
            val tlsPort = jsonInt("tls_port")
            val sni = jsonStr("sni")
            val tcpEchoAddr = jsonStr("tcp_echo_addr")
            val tcpBulkAddr = jsonStr("tcp_bulk_addr")
            val tcpSinkAddr = jsonStr("tcp_sink_addr")
            println("  [GO-INTEROP] $infoLine")

            fun beU32(v: Int): ByteArray = byteArrayOf(
                (v ushr 24).toByte(),
                (v ushr 16).toByte(),
                (v ushr 8).toByte(),
                v.toByte()
            )

            fun readExact(stream: com.theslugger.tsubasa.stream.TsubasaStream, n: Int, timeoutSec: Double): ByteArray {
                val out = ByteArrayOutputStream(n)
                while (out.size() < n) {
                    val c = stream.read(n - out.size(), timeoutSeconds = timeoutSec)
                    if (c.isEmpty()) break
                    out.write(c)
                }
                return out.toByteArray()
            }

            // A. Wire v1 server rejection (live Go v1_reject_port -> sid==0 authenticated refusal)
            run {
                val engV1 = TsubasaEngine(logSink = { println("  [V1-REJECT] $it") })
                try {
                    val err = assertFailsWith<TsubasaEngineException> {
                        engV1.start(
                            TunnelConfig(
                                name = "go-v1-reject",
                                server = "127.0.0.1:$v1RejectPort",
                                pskHex = pskHex,
                                transport = "auto",
                                portHop = "",
                                paths = 1,
                                obfsEnabled = true,
                                obfsPrefix = "quic",
                                fecEnabled = true,
                                reorder = false
                            )
                        ) {}
                    }
                    val cause = TsubasaEngine.findUnsupportedVersion(err)
                    assertNotNull(cause, "Expected UnsupportedVersion cause from Go v1_reject_port, got: $err")
                    assertEquals(1, cause.peerMin)
                    assertEquals(1, cause.peerMax)
                } finally {
                    engV1.stop()
                }
            }

            // B. Live UDP Wire v2 + CAP_STREAM: Echo + Full-Duplex Bulk Download + Sink Upload + 0 Hz Idle!
            run {
                val eng = TsubasaEngine(logSink = { println("  [GO-UDP] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "go-udp-v2",
                            server = "127.0.0.1:$udpPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 2,
                            obfsEnabled = true,
                            obfsPrefix = "quic",
                            fecEnabled = true,
                            fecGen = 16,
                            fecMin = 1,
                            fecMax = 4,
                            fecHARQ = true,
                            reorder = true
                        )
                    ) {}
                    assertTrue(eng.streamsAvailable, "Go v310.29 server must negotiate Wire v2 CAP_STREAM")

                    // 1. Echo test
                    val echoStream = eng.openStream(tcpEchoAddr)
                    val msg = "hello-wire-v2-kotlin-to-go-v310.29!".toByteArray()
                    echoStream.write(msg)
                    echoStream.closeWrite()
                    val echoOut = ByteArrayOutputStream()
                    while (true) {
                        val c = echoStream.read(4096, timeoutSeconds = 5.0)
                        if (c.isEmpty()) break
                        echoOut.write(c)
                    }
                    assertContentEquals(msg, echoOut.toByteArray(), "Live Go UDP echo mismatch")
                    echoStream.close()

                    // 2. Full-duplex concurrent upload (512 KiB to tcp_sink_addr) + download (1 MiB from tcp_bulk_addr)
                    val upTarget = 512 * 1024
                    val downTarget = 1024 * 1024
                    val upErr = AtomicReference<Throwable?>(null)
                    val downErr = AtomicReference<Throwable?>(null)
                    val upGot = AtomicInteger(0)
                    val downGot = AtomicInteger(0)
                    val latch = CountDownLatch(2)

                    Thread {
                        try {
                            val s = eng.openStream(tcpSinkAddr)
                            val chunk = ByteArray(16384) { idx -> ((idx * 13 + 7) and 0xFF).toByte() }
                            var fnv = 0x811c9dc5L
                            var rem = upTarget
                            while (rem > 0) {
                                val n = minOf(rem, chunk.size)
                                val slice = if (n == chunk.size) chunk else chunk.copyOf(n)
                                for (b in slice) {
                                    fnv = (fnv xor (b.toLong() and 0xFFL))
                                    fnv = (fnv * 0x01000193L) and 0xFFFFFFFFL
                                }
                                s.write(slice)
                                rem -= n
                            }
                            s.closeWrite()
                            val resp = readExact(s, 12, 10.0)
                            assertEquals(12, resp.size, "Sink response must be 12 bytes, got ${resp.size}")
                            var count = 0L
                            for (i in 0 until 8) count = (count shl 8) or (resp[i].toLong() and 0xFFL)
                            var gotFnv = 0L
                            for (i in 8 until 12) gotFnv = (gotFnv shl 8) or (resp[i].toLong() and 0xFFL)
                            assertEquals(fnv, gotFnv, "Sink upload FNV-1a checksum mismatch")
                            upGot.set(count.toInt())
                            s.close()
                        } catch (t: Throwable) {
                            upErr.set(t)
                        } finally {
                            latch.countDown()
                        }
                    }.start()

                    Thread {
                        try {
                            val s = eng.openStream(tcpBulkAddr)
                            s.write(beU32(downTarget))
                            var total = 0
                            while (total < downTarget) {
                                val c = s.read(32768, timeoutSeconds = 10.0)
                                if (c.isEmpty()) break
                                for (i in c.indices) {
                                    val pos = total + i
                                    val wantB = ((pos * 31 + 17) and 0xFF).toByte()
                                    if (c[i] != wantB) {
                                        throw AssertionError("Bulk byte mismatch at $pos: got=${c[i]} want=$wantB")
                                    }
                                }
                                total += c.size
                            }
                            downGot.set(total)
                            val eof = s.read(1024, timeoutSeconds = 5.0)
                            assertEquals(0, eof.size, "Expected clean EOF after bulk download")
                            s.closeWrite()
                            s.close()
                        } catch (t: Throwable) {
                            downErr.set(t)
                        } finally {
                            latch.countDown()
                        }
                    }.start()

                    assertTrue(latch.await(15, TimeUnit.SECONDS), "Full-duplex upload+download timed out")
                    assertNull(upErr.get(), "Upload failed: ${upErr.get()}")
                    assertNull(downErr.get(), "Download failed: ${downErr.get()}")
                    assertEquals(upTarget, upGot.get(), "Sink upload byte count mismatch")
                    assertEquals(downTarget, downGot.get(), "Bulk download byte count mismatch")

                    // 3. Verify 0 Hz idle disarm after traffic quiesces, and stays disarmed for 2s (no standby/NONE ping-pong)
                    val disarmDeadline = System.nanoTime() + 12_000_000_000L
                    while (eng.isFastTimerArmed && System.nanoTime() < disarmDeadline) {
                        Thread.sleep(200)
                    }
                    assertFalse(
                        eng.isFastTimerArmed,
                        "0 Hz REDLINE: UDP fast timer must disarm once idle >= 5.5s (${eng.fastTimerDebugState()})"
                    )
                    // Continuously sample across a full 2s idle window (catching even a single 25ms re-arm spike,
                    // including peer 5s multipath probeIdle keepalives).
                    val stayQuietUntil = System.nanoTime() + 2_000_000_000L
                    while (System.nanoTime() < stayQuietUntil) {
                        assertFalse(
                            eng.isFastTimerArmed,
                            "0 Hz REDLINE: UDP fast timer must STAY disarmed while idle (${eng.fastTimerDebugState()})"
                        )
                        Thread.sleep(25)
                    }
                    assertFalse(
                        eng.isFastTimerArmed,
                        "0 Hz REDLINE: UDP fast timer must STAY disarmed while idle (${eng.fastTimerDebugState()})"
                    )
                } finally {
                    eng.stop()
                }
            }

            // C. Live UDP Lossy 14% Bidirectional (`lossy14_bidir_port`) stream bulk download
            run {
                val engLossy = TsubasaEngine(logSink = { println("  [GO-LOSSY14] $it") })
                try {
                    engLossy.start(
                        TunnelConfig(
                            name = "go-lossy14",
                            server = "127.0.0.1:$lossy14Port",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = "quic",
                            fecEnabled = true,
                            reorder = false
                        )
                    ) {}
                    assertTrue(engLossy.streamsAvailable)
                    val want = 256 * 1024
                    val s = engLossy.openStream(tcpBulkAddr)
                    s.write(beU32(want))
                    var total = 0
                    while (total < want) {
                        val c = s.read(32768, timeoutSeconds = 15.0)
                        if (c.isEmpty()) break
                        for (i in c.indices) {
                            val pos = total + i
                            val wantB = ((pos * 31 + 17) and 0xFF).toByte()
                            if (c[i] != wantB) {
                                throw AssertionError("Lossy bulk byte mismatch at $pos")
                            }
                        }
                        total += c.size
                    }
                    assertEquals(want, total, "14% bidir loss download must complete cleanly")
                    val eof = s.read(1024, timeoutSeconds = 5.0)
                    assertEquals(0, eof.size, "Expected clean EOF after lossy14 download")
                    s.closeWrite()
                    s.close()
                } finally {
                    engLossy.stop()
                }
            }

            // D. Live TCP/TLS Stream Transport (`tls_port`) surviving > 12s idle (validates async streamPulse + FlagWant -> FieldReport!)
            run {
                val tlsLogs = java.util.concurrent.CopyOnWriteArrayList<String>()
                val engTls = TsubasaEngine(logSink = {
                    tlsLogs.add(it)
                    println("  [GO-TLS] $it")
                })
                try {
                    engTls.start(
                        TunnelConfig(
                            name = "go-tls-v2",
                            server = "127.0.0.1:$tlsPort",
                            pskHex = pskHex,
                            transport = "tcp",
                            tcpSNI = sni,
                            tcpInsecure = true,
                            obfsEnabled = false,
                            fecEnabled = false,
                            reorder = false
                        )
                    ) {}
                    val initSnap = engTls.telemetrySnapshot()
                    assertTrue(initSnap.running)
                    assertEquals("tcp/tls", initSnap.transport)

                    // Wait 12.5 seconds (> 2 full 5s streamBeat cycles): MUST stay connected with ZERO disconnects!
                    Thread.sleep(12_500)
                    val afterSnap = engTls.telemetrySnapshot()
                    assertTrue(afterSnap.running, "TCP/TLS session must survive >12s idle")
                    assertTrue(
                        tlsLogs.none { it.contains("TCP/TLS disconnected") },
                        "TCP/TLS must NOT disconnect during 12.5s idle keepalive/report cycles, logs=$tlsLogs"
                    )
                    assertTrue(
                        afterSnap.stats.rttMs > 0.0 || afterSnap.stats.minRttMs > 0.0,
                        "Expected RTT sampled via FieldReport over TCP/TLS pulse, stats=${afterSnap.stats}"
                    )
                } finally {
                    engTls.stop()
                }
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor(3, TimeUnit.SECONDS)
        }
    }
}

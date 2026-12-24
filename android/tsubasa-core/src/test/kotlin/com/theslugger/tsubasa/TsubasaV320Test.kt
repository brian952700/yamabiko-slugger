package com.theslugger.tsubasa

import com.theslugger.tsubasa.crypto.HybridInitiator
import com.theslugger.tsubasa.crypto.Keccak
import com.theslugger.tsubasa.crypto.MLKEM768
import com.theslugger.tsubasa.crypto.MLKEMException
import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaInitiator
import com.theslugger.tsubasa.crypto.TsubasaResponder
import com.theslugger.tsubasa.link.LinkEvent
import com.theslugger.tsubasa.link.LinkFirstKeysException
import com.theslugger.tsubasa.link.LinkNotReadyException
import com.theslugger.tsubasa.link.TsubasaLink
import com.theslugger.tsubasa.mimic.ChromeTemplates
import com.theslugger.tsubasa.mimic.ClientHello
import com.theslugger.tsubasa.mimic.ClientHelloFill
import com.theslugger.tsubasa.mimic.MimicClientHandshake
import com.theslugger.tsubasa.mimic.MimicDataShaper
import com.theslugger.tsubasa.mimic.MimicTLSClient
import com.theslugger.tsubasa.mimic.QUICInitial
import com.theslugger.tsubasa.mimic.ServerHello
import com.theslugger.tsubasa.transport.ConfigParsers
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TsubasaEngineException
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.tsubasa.wire.FrameCodec
import com.theslugger.tsubasa.wire.FrameType
import org.junit.jupiter.api.Test
import java.io.BufferedReader
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.File
import java.io.InputStreamReader
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.random.Random
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Comprehensive v3.2.0 verification suite:
 * - FIPS 202 Keccak/SHA3/SHAKE KATs vs Go 1.27.4
 * - FIPS 203 ML-KEM-768 Go 1.27.4 FIPS 140-3 CAST + implicit reject + modulus checks
 * - CapPQ dual-phase AEAD, two-step TypeKEM (UDP lossy + TCP lossless), HybridInitiator
 * - RFC 9001 Appendix A.1/A.2/A.3 QUIC Initial vectors + varints + PN decode
 * - Chrome 158 templates, MimicDataShaper golden vectors, 64B helloTail split recovery, MimicTLS CTR stream
 * - Wire v2 SayAddrs (FieldAddrs4/6) & SayInPlaceOf (FieldPlace)
 * - Live Kotlin <-> Go `interopserver` across CapPQ UDP/lossy/TLS, no_pq_port, look_quic_port,
 *   look_quic_lossy_port, look_quic_v1_reject_port, look_tls_port, and legacy obfs=quic regression.
 */
class TsubasaV320Test {

    private fun hex(s: String): ByteArray = ConfigParsers.decodeHex(s)!!
    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    private fun sha256Hex(b: ByteArray): String = toHex(MessageDigest.getInstance("SHA-256").digest(b))

    // 1. FIPS 202 Keccak / SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 vs Go 1.27.4

    @Test
    fun keccakSha3AndShakeVectorsMatchGo1274() {
        val msg200 = ByteArray(200) { i -> ((i * 3 + 7) and 0xFF).toByte() }
        val cases = listOf(
            Triple(
                ByteArray(0),
                "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" to
                    "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
                "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2" to
                    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
            ),
            Triple(
                "abc".toByteArray(Charsets.US_ASCII),
                "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" to
                    "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
                "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca578378" to
                    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
            ),
            Triple(
                msg200,
                "6b0de4eac5a611f9bf1f71f0b5f0dd7c448bb138cda3b514371c36cfa4355c29" to
                    "5b6414373240aa785c62c32ce48f5fe5f4aa9b19a2523cb1aa0a8381c71458d7a0b50337753990be64fa38492eb56d0e747f4ee2ca259414d528f344899bb4d4",
                "4fb731a34041fb6f623b3b625a110b7a1b9bfe4390e1022c8dbe471366c5a19f60dd49a5c7da91e896ebf698e2433514666e78ddb494ade87cf89b4dee254cb8" to
                    "7c97f8491ecf1f1f97dbc7c2ab22e9e51f3d53ef79604b36fd9586db74d153a1d81d4ee9d5d328dd96390059ccad3fc4feeb09360111f4cebd3533e09d22d5d6"
            )
        )
        for ((input, sha3Pair, shakePair) in cases) {
            assertEquals(sha3Pair.first, toHex(Keccak.sha3_256(input)))
            assertEquals(sha3Pair.second, toHex(Keccak.sha3_512(input)))
            assertEquals(shakePair.first, toHex(Keccak.shake128(64, input)))
            assertEquals(shakePair.second, toHex(Keccak.shake256(64, input)))
        }

        // Incremental 1-byte absorb + multi-block squeeze (> rate=168B) matches single-shot SHAKE128
        val bigOneShot = Keccak.shake128(400, msg200)
        val xof = Keccak.shake128()
        for (b in msg200) xof.absorbByte(b)
        val chunked = ByteArray(400)
        var off = 0
        val steps = intArrayOf(1, 7, 16, 150, 200, 26)
        for (st in steps) {
            xof.squeeze(chunked, off, st)
            off += st
        }
        assertContentEquals(bigOneShot, chunked)
    }

    // 2. FIPS 203 ML-KEM-768 Go 1.27.4 FIPS 140-3 CAST Vector + Modulus Check + Implicit Reject

    @Test
    fun mlkem768MatchesGo1274Fips1403CastVector() {
        val d = ByteArray(32) { (it + 1).toByte() }
        val z = ByteArray(32) { (it + 0x21).toByte() }
        val m = ByteArray(32) { (it + 0x41).toByte() }

        val dk = MLKEM768.generateKeyInternal(d, z)
        val ek = dk.encapsulationKey()

        // Exact dkHash from Go 1.27.4 `crypto/internal/fips140/mlkem/cast.go`
        assertEquals(
            "a1324a71f57e2685377e4f7de2d1f058538e087ee39b482b3dbf96f9f769c785",
            sha256Hex(dk.expandedBytes()),
            "ML-KEM-768 expanded DK SHA-256 must match Go FIPS 140-3 CAST dkHash"
        )
        assertEquals(
            "db4782927013b79c13111f87949d9c9d39ca8c25dd52155d98d6e7f2bad55087",
            sha256Hex(ek.bytes()),
            "ML-KEM-768 EK SHA-256 must match Go 1.27.4"
        )

        // Implicit rejection on all-zero ciphertext [1088]0x00
        val zeroCt = ByteArray(MLKEM768.CIPHERTEXT_SIZE)
        val kr = dk.decapsulate(zeroCt)
        assertEquals(
            "01a1033a2e6833807fd39180be3b4f0a1f6f505167569d0e5e5e1fdb52a910ec",
            toHex(kr),
            "ML-KEM-768 implicit rejection on [1088]0x00 must match Go CAST Kr"
        )

        // Deterministic Encaps_internal + Decaps
        val parsedEk = MLKEM768.EncapsulationKey.parse(ek.bytes())
        val (ke, ct) = parsedEk.encapsulateInternal(m)
        val kd = dk.decapsulate(ct)
        val expectedK = "5501fc523b745f41762a188de44a59b920f430146204ee4e793732396df7aa48"
        assertEquals(expectedK, toHex(ke), "ML-KEM-768 Encaps K must match Go CAST")
        assertEquals(expectedK, toHex(kd), "ML-KEM-768 Decaps K must match Go CAST")

        // Corrupted ciphertext -> constant-time implicit rejection == SHAKE256(z || badCt, 32)
        val badCt = ct.copyOf()
        badCt[500] = (badCt[500].toInt() xor 0x01).toByte()
        val kBad = dk.decapsulate(badCt)
        assertFalse(kBad.contentEquals(ke))
        assertContentEquals(Keccak.shake256(32, z, badCt), kBad)

        // FIPS 203 §7.2 ByteDecode_12 modulus check MUST reject coeff >= 3329
        val badEkAllFF = ByteArray(MLKEM768.ENCAPSULATION_KEY_SIZE) { 0xFF.toByte() }
        assertFailsWith<MLKEMException> { MLKEM768.EncapsulationKey.parse(badEkAllFF) }

        val badEkExactQ = ek.bytes()
        // Encode coeff 0 = 3329 (0x0D01) into first two bytes (low 12 bits)
        badEkExactQ[0] = 0x01
        badEkExactQ[1] = ((badEkExactQ[1].toInt() and 0xF0) or 0x0D).toByte()
        assertFailsWith<MLKEMException> { MLKEM768.EncapsulationKey.parse(badEkExactQ) }

        // Random keygen -> encaps -> decaps round-trip
        val randDk = MLKEM768.generateKey()
        val randEk = MLKEM768.EncapsulationKey.parse(randDk.encapsulationKey().bytes())
        val (s1, c1) = randEk.encapsulate()
        val s2 = randDk.decapsulate(c1)
        assertContentEquals(s1, s2)
        randDk.destroy()
    }

    // 3. CapPQ Dual-Phase AEAD + Two-Step TypeKEM (Lossy UDP + Lossless TCP) + HybridInitiator

    @Test
    fun capPQDualPhaseTwoStepAndHybridStateMachine() {
        val psk = TsubasaCrypto.randomBytes(32)

        // A. Two-step UDP exchange with 50% packet drop + pqTick/KEMHave + ErrNotReady + ErrFirstKeys
        run {
            val init = TsubasaInitiator(psk, TsubasaCrypto.CAPABILITIES)
            val resp = TsubasaResponder(psk, TsubasaCrypto.CAPABILITIES)
            val acc = resp.accept(init.makeHello())
            val cliSess = init.finish(acc.response)
            val srvSess = acc.session

            assertTrue(cliSess.hasCapability(TsubasaCrypto.CAP_PQ))
            assertFalse(cliSess.isUpgraded)

            val cliLink = TsubasaLink(cliSess)
            val srvLink = TsubasaLink(srvSess)
            assertTrue(cliLink.pqPending)
            assertTrue(srvLink.pqPending)
            assertFalse(cliLink.secured)

            // ErrNotReady before PQ completes
            assertFailsWith<LinkNotReadyException> { cliLink.encode("early".toByteArray()) }
            assertFailsWith<LinkNotReadyException> { cliLink.encodeStream(1L, "early".toByteArray()) }

            // ErrFirstKeys when non-KEM frame arrives on phase 0 of CapPQ session
            val nonKemPhase0 = cliSess.sealInitial(FrameCodec.buildKeepalive(1))
            assertFailsWith<LinkFirstKeysException> { srvLink.decode(nonKemPhase0) }

            val firstFlight = cliLink.pqInitiate()
            assertTrue(firstFlight.size in 28..32, "UDP PQ key flight must be 28..32 packets, got ${firstFlight.size}")

            // Drop every odd packet (50% loss -> still >= 14 symbols survive!)
            val srvReplies = ArrayList<ByteArray>()
            for (i in firstFlight.indices step 2) {
                for (ev in srvLink.decode(firstFlight[i])) {
                    if (ev is LinkEvent.Reply) srvReplies.addAll(ev.wires)
                }
            }
            assertTrue(srvLink.secured, "Responder must reconstruct 14 symbols and upgrade despite 50% loss")
            assertTrue(srvReplies.size in 26..30, "UDP PQ ct flight must be 26..30 packets, got ${srvReplies.size}")

            // Deliver only 10 ct packets first (short of 13!), then trigger pqTick() -> KEMHave -> responder sends missing+2!
            for (i in 0 until 10) {
                cliLink.decode(srvReplies[i])
            }
            assertTrue(cliLink.pqPending, "10 ct symbols is short of 13")
            val tickWires = cliLink.pqTick()
            assertEquals(1, tickWires.size, "With held > 0, pqTick emits 1 KEMHave packet")
            val moreCt = ArrayList<ByteArray>()
            for (w in tickWires) {
                for (ev in srvLink.decode(w)) {
                    if (ev is LinkEvent.Reply) moreCt.addAll(ev.wires)
                }
            }
            assertTrue(moreCt.size >= 5, "Responder must answer KEMHave(10) with missing(3)+2=5 ct symbols")

            val confirms = ArrayList<ByteArray>()
            for (w in moreCt) {
                for (ev in cliLink.decode(w)) {
                    if (ev is LinkEvent.Reply) confirms.addAll(ev.wires)
                }
            }
            assertTrue(cliLink.secured)
            assertFalse(cliLink.pqPending)
            assertEquals(1, confirms.size, "Initiator must emit 1 phase-1 TypeNone confirm packet")

            // Deliver confirm to responder
            srvLink.decode(confirms[0])

            // Double upgrade throws NoUpgrade
            assertFailsWith<TsubasaCryptoException.NoUpgrade> {
                cliSess.upgrade(ByteArray(32), ByteArray(16))
            }

            // KEM frame on phase 1 must throw ErrFirstKeys
            val kemOnPhase1 = cliSess.seal(0, FrameCodec.buildKEM(FrameCodec.KEM_HAVE, 0, 1, 0L))
            assertFailsWith<LinkFirstKeysException> { srvLink.decode(kemOnPhase1) }

            // Phase-1 application data works both ways
            val wires = cliLink.encode("post-quantum-payload".toByteArray())
            val evs = srvLink.decode(wires[0])
            assertTrue(evs.any { it is LinkEvent.Data && it.payload.contentEquals("post-quantum-payload".toByteArray()) })

            // Arrived() sums both phases
            val (got, of) = srvSess.arrived()
            assertTrue(got >= 15L && of >= got)
        }

        // B. Lossless TCP PQ exchange: exactly 14 key sources + 13 ct sources + 1 confirm
        run {
            val init = TsubasaInitiator(psk, TsubasaCrypto.CAP_PQ)
            val resp = TsubasaResponder(psk, TsubasaCrypto.CAP_PQ)
            val acc = resp.accept(init.makeHello())
            val cliLink = TsubasaLink(init.finish(acc.response)).apply { setLossless(5_000_000_000L) }
            val srvLink = TsubasaLink(acc.session).apply { setLossless(5_000_000_000L) }

            val keyFlight = cliLink.pqInitiate()
            assertEquals(14, keyFlight.size, "Lossless PQ key flight must be exactly 14 sources")
            val ctFlight = ArrayList<ByteArray>()
            for (w in keyFlight) {
                for (ev in srvLink.decode(w)) if (ev is LinkEvent.Reply) ctFlight.addAll(ev.wires)
            }
            assertEquals(13, ctFlight.size, "Lossless PQ ct flight must be exactly 13 sources")
            val confirms = ArrayList<ByteArray>()
            for (w in ctFlight) {
                for (ev in cliLink.decode(w)) if (ev is LinkEvent.Reply) confirms.addAll(ev.wires)
            }
            assertEquals(1, confirms.size)
            srvLink.decode(confirms[0])
            assertTrue(cliLink.secured && srvLink.secured)
        }

        // C. 1-RTT HybridInitiator <-> TsubasaResponder (phase[0] dropped, PathJoin, VersionError)
        run {
            val hi = HybridInitiator(psk, TsubasaCrypto.CAPABILITIES, pathJoin = PathJoin(0xDEADBEEFL, 3))
            val initMsg = hi.init(164)
            val resp = TsubasaResponder(psk, TsubasaCrypto.CAPABILITIES)
            val acc = resp.acceptHybrid(initMsg, 200)
            assertEquals(PathJoin(0xDEADBEEFL, 3), acc.pathJoin)
            val cliSess = hi.finish(acc.reply)
            assertTrue(cliSess.isUpgraded && acc.session.isUpgraded)
            assertTrue(cliSess.hasCapability(TsubasaCrypto.CAP_PQ))

            // phase[0] must be dropped on hybrid sessions
            assertFailsWith<IllegalStateException> { cliSess.sealInitial("nope".toByteArray()) }

            val wire = cliSess.seal(0, "hybrid-1rtt".toByteArray())
            val opened = acc.session.openPacket(wire)
            assertTrue(opened.header.upgraded)
            assertContentEquals("hybrid-1rtt".toByteArray(), opened.plaintext)

            // Hybrid v1 refusal
            val hiV2 = HybridInitiator(psk)
            val respV1 = TsubasaResponder(psk, minVer = 1, maxVer = 1)
            val srvV1Err = assertFailsWith<TsubasaCryptoException.UnsupportedVersion> {
                respV1.acceptHybrid(hiV2.init(164), 200)
            }
            assertNotNull(srvV1Err.hybridRefusal)
            val cliV1Err = assertFailsWith<TsubasaCryptoException.UnsupportedVersion> {
                hiV2.finish(srvV1Err.hybridRefusal!!)
            }
            assertEquals(1, cliV1Err.peerMin)
            assertEquals(1, cliV1Err.peerMax)
        }
    }

    // 4. RFC 9001 Appendix A.1 / A.2 / A.3 Vectors + Varints + PN Decode

    @Test
    fun rfc9001AppendixAVectorsVarintsAndPnDecode() {
        val dcid = hex("8394c8f03e515708")
        val initialSecret = TsubasaCrypto.hkdfExtractSHA256(dcid, QUICInitial.INITIAL_SALT_V1)
        assertEquals("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44", toHex(initialSecret))

        val cMat = QUICInitial.initialKeyMaterial(initialSecret, "client in")
        assertEquals("1f369613dd76d5467730efcbe3b1a22d", toHex(cMat.key))
        assertEquals("fa044b2f42a3fd3b46fb255c", toHex(cMat.iv))
        assertEquals("9f50449e04a0e810283a1e9933adedd2", toHex(cMat.hp))

        val sMat = QUICInitial.initialKeyMaterial(initialSecret, "server in")
        assertEquals("cf3a5331653c364c88f0f379b6067e37", toHex(sMat.key))
        assertEquals("0ac1493ca1905853b0bba03e", toHex(sMat.iv))
        assertEquals("c206b8d9b9f0f37644430b490eeaa314", toHex(sMat.hp))

        val secrets = QUICInitial.deriveInitialSecrets(dcid)
        assertEquals("437b9aec36", toHex(secrets.client.headerMask(hex("d1b1c98dd7689fb8ec11d242b123dc9b"))))
        assertEquals("2ec0d8356a", toHex(secrets.server.headerMask(hex("2cd0991cd25b0aac406a5816b6394100"))))

        // Appendix A.3 Server Initial Seal & Open byte-for-byte
        val srvHdr = hex("c1000000010008f067a5502a4262b50040750001")
        val srvFrames = hex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739" +
                "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94" +
                "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304"
        )
        val expectedSrvPkt = hex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a" +
                "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3" +
                "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84" +
                "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4" +
                "2158407dd074ee"
        )
        val sealedSrv = secrets.server.seal(srvHdr, 2, 1L, srvFrames)
        assertContentEquals(expectedSrvPkt, sealedSrv, "RFC 9001 A.3 Server Initial mismatch")
        val parsedSrv = QUICInitial.parseInitialHeader(sealedSrv)
        val openedSrv = secrets.server.open(sealedSrv, 0, parsedSrv.end, parsedSrv.pnOffset, -1L)
        assertEquals(1L, openedSrv.pn)
        assertContentEquals(srvHdr, openedSrv.hdr)
        assertContentEquals(srvFrames, openedSrv.payload)

        // Appendix A.2 Client Initial Seal & Open
        val cliHdr = hex("c300000001088394c8f03e5157080000449e00000002")
        val cliFramesRaw = hex(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868" +
                "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578" +
                "616d706c652e636f6dff01000100000a00080006001d00170018001000070005" +
                "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba" +
                "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400" +
                "0d0010000e0403050306030203080408050806002d00020101001c0002400100" +
                "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000" +
                "75300901100f088394c8f03e51570806048000ffff"
        )
        val cliFrames = ByteArray(1162).also { System.arraycopy(cliFramesRaw, 0, it, 0, cliFramesRaw.size) }
        val sealedCli = secrets.client.seal(cliHdr, 4, 2L, cliFrames)
        assertEquals(1200, sealedCli.size)
        assertEquals("c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11", toHex(sealedCli.copyOf(32)))
        assertEquals("e221af44860018ab0856972e194cd934", toHex(sealedCli.copyOfRange(1184, 1200)))

        // Varints (RFC 9000 §16) & PN decode (RFC 9000 A.3)
        assertEquals(151288809941952652L, QUICInitial.readVarint(hex("c2197c5eff14e88c")).value)
        assertEquals(494878333L, QUICInitial.readVarint(hex("9d7f3e7d")).value)
        assertEquals(15293L, QUICInitial.readVarint(hex("7bbd")).value)
        assertEquals(37L, QUICInitial.readVarint(hex("25")).value)
        val v2 = ByteArrayOutputStream().also { QUICInitial.appendVarint(it, 37L, 2) }.toByteArray()
        assertEquals("4025", toHex(v2))
        assertEquals(0xa82f9b32L, QUICInitial.decodePacketNumber(0xa82f30eaL, 0x9b32L, 16))
        assertEquals(0x100L, QUICInitial.decodePacketNumber(0xffL, 0x00L, 8))
    }

    // 5. Chrome 158 Templates + MimicDataShaper Golden Vectors + 64B helloTail Split Recovery + MimicTLS CTR

    @Test
    fun chrome158TemplatesDataShaperHelloTailAndTlsStream() {
        // Verify embedded Chrome 158 captures match upstream hex files if repo is present
        val quicHexFile = listOf("../../third_party/tsubasa", "../third_party/tsubasa", "third_party/tsubasa")
            .map { File(it, "internal/mimic/chrome/quic_clienthello_158.hex").canonicalFile }
            .firstOrNull { it.exists() }
        if (quicHexFile != null) {
            assertEquals(quicHexFile.readText().trim(), ChromeTemplates.QUIC_CLIENTHELLO_158_HEX)
            val tlsHexFile = File(quicHexFile.parentFile, "tls_clienthello_158.hex")
            assertEquals(tlsHexFile.readText().trim(), ChromeTemplates.TLS_CLIENTHELLO_158_HEX)
        }

        // Exact Parse -> Marshal round-trip on both Chrome 158 captures
        val (qCh, qLen) = ClientHello.parse(ChromeTemplates.chromeQUICRaw)
        assertEquals(1913, qLen)
        assertContentEquals(ChromeTemplates.chromeQUICRaw, qCh.marshal())

        val (tCh, tLen) = ClientHello.parse(ChromeTemplates.chromeTLSRaw)
        assertEquals(1912, tLen)
        assertContentEquals(ChromeTemplates.chromeTLSRaw, tCh.marshal())

        // Template.build invariants
        val builtTLS = ChromeTemplates.chromeTLS.build(
            ClientHelloFill(
                random = ByteArray(32) { 0x11 },
                sessionID = ByteArray(32) { 0x22 },
                serverName = "www.cloudflare.com",
                hybridKey = ByteArray(ChromeTemplates.HYBRID_CLIENT_SHARE_LEN) { 0x33 },
                x25519Key = ByteArray(32) { 0x44 },
                echPayload = ChromeTemplates.echBody(0x55, ByteArray(32) { 0x66 }, ByteArray(176) { 0x77 })
            ),
            Random(42)
        )
        val (parsedTLS, _) = ClientHello.parse(builtTLS)
        assertEquals("www.cloudflare.com", parsedTLS.serverName())
        assertTrue(ChromeTemplates.isGREASE(parsedTLS.extensions.first().type), "First TLS ext must be GREASE")
        assertTrue(ChromeTemplates.isGREASE(parsedTLS.extensions.last().type), "Last TLS ext must be GREASE")

        // MimicDataShaper golden vectors vs Go 1.27.4
        val psk = hex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039")
        assertEquals("dee91fd086ce845d", toHex(MimicDataShaper.connID(psk, 0x12345678L, 3)))

        val cliShaper = MimicDataShaper(psk, client = true)
        val srvShaper = MimicDataShaper(psk, client = false)
        assertEquals(9, cliShaper.overhead)
        assertEquals(1, srvShaper.overhead)

        // Phase-1 counter (bit 63 = 1 -> byte4 = 0x83, path = 3) must produce identical ConnID!
        val pkt = ByteArray(48)
        pkt[0] = 0x12; pkt[1] = 0x34; pkt[2] = 0x56; pkt[3] = 0x78
        pkt[4] = 0x83.toByte() // phase=1, path=3
        val sample = hex("00112233445566778899aabbccddeeff")
        System.arraycopy(sample, 0, pkt, 12, 16)

        val wrappedC2S = cliShaper.wrap(pkt)
        assertEquals(pkt.size + 9, wrappedC2S.size)
        assertEquals("dee91fd086ce845d", toHex(wrappedC2S.copyOfRange(1, 9)))
        // Verify masked header matches Go SHAPER_MASK12 XOR pkt[0..11]
        val expectedMask12 = hex("81dbfbb2398c7e011b02d5ac")
        for (i in 0 until 12) {
            val want = ((pkt[i].toInt() and 0xFF) xor (expectedMask12[i].toInt() and 0xFF)).toByte()
            assertEquals(want, wrappedC2S[9 + i], "Masked header byte $i mismatch")
        }
        assertEquals(0x12345678L, srvShaper.peekSID(wrappedC2S))
        assertContentEquals(pkt, srvShaper.unwrap(wrappedC2S))

        // Corrupted ConnID rejected by server shaper
        val badCid = wrappedC2S.copyOf().also { it[2] = (it[2].toInt() xor 0xFF).toByte() }
        assertNull(srvShaper.unwrap(badCid))

        // Server -> Client (+1B) round-trip across multiple sequential packets (verifies ThreadLocal ECB reuse)
        for (i in 0 until 10) {
            val p = ByteArray(40) { (it + i).toByte() }
            val w = srvShaper.wrap(p)
            assertEquals(p.size + 1, w.size)
            assertContentEquals(p, cliShaper.unwrap(w))
        }

        // ServerHello 64B helloTail split recovery test
        run {
            val (clientHs, flight) = MimicClientHandshake.start(psk, "www.cloudflare.com", rng = Random(7))
            assertEquals(2, flight.size)
            assertEquals(1250, flight[0].size)
            assertEquals(1250, flight[1].size)

            // Parse client flight as server
            val openedCli = QUICInitial.openInitial(flight, dcid = null, pickServer = false)
            val (ch, _) = ClientHello.parse(openedCli.stream)
            val hybShare = ch.keyShares().first { it.group == ChromeTemplates.GROUP_X25519_MLKEM768 }.key
            val echPay = ChromeTemplates.parseECHBody(ch.extension(ChromeTemplates.EXT_ENCRYPTED_CLIENT_HELLO)!!)!!
            val hiMsg = com.theslugger.tsubasa.crypto.HybridInit(
                x25519 = hybShare.copyOfRange(TsubasaCrypto.HYBRID_KEM_KEY_SIZE, hybShare.size),
                kemKey = hybShare.copyOfRange(0, TsubasaCrypto.HYBRID_KEM_KEY_SIZE),
                nonce = echPay.copyOfRange(0, 12),
                sealed = echPay.copyOfRange(12, echPay.size)
            )
            val srvSCID = MimicDataShaper.connID(psk, 1L, 0)
            val hsHdrLen = MimicClientHandshake.handshakeHeaderLen(0, srvSCID.size)
            val replyChunk = 1250 - hsHdrLen - MimicClientHandshake.HELLO_TAIL
            val acc = TsubasaResponder(psk).acceptHybrid(hiMsg, replyChunk - 12)
            val realSCID = MimicDataShaper.connID(psk, acc.session.id, 0)

            val shBytes = ServerHello.build(
                random = TsubasaCrypto.randomBytes(32),
                sessionID = ch.sessionID,
                suite = ChromeTemplates.SUITE_AES128_GCM_SHA256,
                group = ChromeTemplates.GROUP_X25519_MLKEM768,
                keyExchange = TsubasaCrypto.concat(acc.reply.kemCipher, acc.reply.x25519)
            )
            // Deliberately truncate the last 40 bytes of ServerHello from the Initial packet!
            val truncatedSH = shBytes.copyOf(shBytes.size - 40)
            val initFrames = ByteArrayOutputStream().apply {
                QUICInitial.appendCryptoFrame(this, 0L, truncatedSH, 0, truncatedSH.size, 0, 2)
            }.toByteArray()
            val secrets = QUICInitial.deriveInitialSecrets(openedCli.hdrDCID)
            val srvInitPkt = QUICInitial.initialPacket(secrets.server, ByteArray(0), realSCID, 0L, initFrames, 1250)

            // Build Handshake packet carrying reply + masked 64B helloTail
            val tailMask = MimicClientHandshake.helloTailMask(psk, hiMsg.x25519)
            val hsPayload = ByteArrayOutputStream(replyChunk + 64).apply {
                write(acc.reply.nonce)
                write(acc.reply.sealed)
                for (i in 0 until 64) {
                    val b = (shBytes[shBytes.size - 64 + i].toInt() and 0xFF) xor (tailMask[i].toInt() and 0xFF)
                    write(b)
                }
            }.toByteArray()
            val hp = MimicClientHandshake.handshakeHPKey(psk, hiMsg.x25519, acc.reply.x25519)
            val srvHsPkt = MimicClientHandshake.handshakePacket(hp, ByteArray(0), realSCID, 0, hsPayload, 1250)

            // Feed coalesced truncated Initial + Handshake packet -> client MUST recover the missing 40 bytes!
            val recoveredSess = clientHs.receive(TsubasaCrypto.concat(srvInitPkt, srvHsPkt))
            assertNotNull(recoveredSess, "Client must recover 40B truncated ServerHello via 64B helloTail")
            assertEquals(acc.session.id, recoveredSess.id)
            assertTrue(recoveredSess.isUpgraded)
            val second = clientHs.secondFlight()
            assertEquals(2, second.size)
            assertEquals(1250, second[0].size)
        }

        // Continuous AES-256-CTR MimicTLS stream across arbitrary chunk boundaries
        run {
            val ephC = ByteArray(32) { 1 }
            val ephS = ByteArray(32) { 2 }
            val (encCipher, _) = MimicTLSClient.deriveStreamCiphers(psk, ephC, ephS)
            val (decCipher, _) = MimicTLSClient.deriveStreamCiphers(psk, ephC, ephS)
            val wireBuf = ByteArrayOutputStream()
            val tlsOut = MimicTLSClient.MimicTLSOutputStream(wireBuf, encCipher)
            val plain = ByteArray(25000) { ((it * 19 + 3) and 0xFF).toByte() }
            // Write in awkward chunk sizes (1, 7, 17, 24975 -> spans multiple 16384B TLS records)
            tlsOut.write(plain, 0, 1)
            tlsOut.write(plain, 1, 7)
            tlsOut.write(plain, 8, 17)
            tlsOut.write(plain, 25, plain.size - 25)
            tlsOut.flush()

            val tlsIn = MimicTLSClient.MimicTLSInputStream(DataInputStream(ByteArrayInputStream(wireBuf.toByteArray())), decCipher)
            val got = ByteArrayOutputStream()
            val buf = ByteArray(113) // awkward prime read size
            while (true) {
                val n = tlsIn.read(buf)
                if (n < 0) break
                got.write(buf, 0, n)
            }
            assertContentEquals(plain, got.toByteArray())
        }
    }

    // 6. Wire v2 Quick Wins: SayAddrs (FieldAddrs4/6) & SayInPlaceOf (FieldPlace)

    @Test
    fun sayAddrsAndSayInPlaceOfRoundTrip() {
        val psk = TsubasaCrypto.randomBytes(32)
        val init1 = TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM)
        val resp = TsubasaResponder(psk, TsubasaCrypto.CAP_STREAM)
        val acc1 = resp.accept(init1.makeHello())
        val cliLink1 = TsubasaLink(init1.finish(acc1.response))
        val srvLink1 = TsubasaLink(acc1.session)

        // SayAddrs declares FieldAddrs4 + FieldAddrs6
        assertTrue(cliLink1.sayAddrs(listOf("10.9.0.42/24", "fd09::2/64")))
        val addrsWires = cliLink1.tell()
        assertTrue(addrsWires.isNotEmpty())
        val decodedAddrs = srvLink1.decode(addrsWires[0]).filterIsInstance<LinkEvent.Addrs>()
        assertEquals(2, decodedAddrs.size)
        val v4Ev = decodedAddrs.first { !it.six }
        val v6Ev = decodedAddrs.first { it.six }
        assertEquals(listOf("10.9.0.42/24"), v4Ev.addrs)
        assertEquals(1, v6Ev.addrs.size)
        assertTrue(v6Ev.addrs[0].endsWith("/64"))

        // Make-before-break second session declares SayInPlaceOf(old)
        val init2 = TsubasaInitiator(psk, TsubasaCrypto.CAP_STREAM)
        val acc2 = resp.accept(init2.makeHello())
        val cliLink2 = TsubasaLink(init2.finish(acc2.response))
        val srvLink2 = TsubasaLink(acc2.session)

        assertTrue(cliLink2.sayInPlaceOf(cliLink1))
        val placeWire = cliLink2.keepalive()
        val placeEv = srvLink2.decode(placeWire).filterIsInstance<LinkEvent.Place>().firstOrNull()
        assertNotNull(placeEv, "Expected FieldPlace event on replacement link")

        // Server verifies the embedded proof by opening it under old session srvLink1!
        val movedEv = srvLink1.decode(placeEv.inPlaceOf).filterIsInstance<LinkEvent.Keepalive>().firstOrNull()
        assertNotNull(movedEv)
        assertEquals(cliLink2.id, movedEv.token, "KeepMoved token must equal replacement session ID")
    }

    // 7. LIVE Kotlin <-> Go interopserver v3.2.0 Suite (CapPQ + no_pq + look_quic + lossy + v1_reject + look_tls)

    @Test
    fun liveGoV320PQAndChromeMimicInteropSuite() {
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
            val lossy30Port = jsonInt("lossy30_port")
            val tlsPort = jsonInt("tls_port")
            val noPqPort = jsonInt("no_pq_port")
            val lookQuicPort = jsonInt("look_quic_port")
            val lookQuicLossyPort = jsonInt("look_quic_lossy_port")
            val lookQuicV1RejectPort = jsonInt("look_quic_v1_reject_port")
            val lookTlsPort = jsonInt("look_tls_port")
            val sni = jsonStr("sni")
            val tcpEchoAddr = jsonStr("tcp_echo_addr")
            val tcpBulkAddr = jsonStr("tcp_bulk_addr")
            val tcpSinkAddr = jsonStr("tcp_sink_addr")
            println("  [GO-V320] $infoLine")

            fun makeIPv4EchoProbe(tag: String): ByteArray {
                val payload = tag.toByteArray(Charsets.UTF_8)
                val pkt = ByteArray(20 + payload.size)
                pkt[0] = 0x45
                pkt[2] = (pkt.size ushr 8).toByte()
                pkt[3] = pkt.size.toByte()
                pkt[8] = 64
                pkt[9] = 17
                pkt[12] = 10; pkt[13] = 9; pkt[14] = 0; pkt[15] = 42
                pkt[16] = 10; pkt[17] = 9; pkt[18] = 0; pkt[19] = 1
                System.arraycopy(payload, 0, pkt, 20, payload.size)
                return pkt
            }

            fun verifyStreamEcho(eng: TsubasaEngine, label: String) {
                val s = eng.openStream(tcpEchoAddr)
                val msg = "echo-$label-kotlin-v3.2.0".toByteArray()
                s.write(msg)
                s.closeWrite()
                val out = ByteArrayOutputStream()
                while (true) {
                    val c = s.read(4096, timeoutSeconds = 10.0)
                    if (c.isEmpty()) break
                    out.write(c)
                }
                s.close()
                assertContentEquals(msg, out.toByteArray(), "Stream echo mismatch for $label")
            }

            // T1: Clean UDP CapPQ (`udp_port`) -> pqSecured == true + echo
            run {
                val eng = TsubasaEngine(logSink = { println("  [PQ-UDP] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "pq-udp",
                            server = "127.0.0.1:$udpPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 2,
                            obfsEnabled = true,
                            obfsPrefix = "quic",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.pqSecured, "udp_port must negotiate CapPQ ML-KEM-768")
                    assertTrue(eng.telemetrySnapshot().pqSecured)
                    assertTrue(eng.streamsAvailable)
                    verifyStreamEcho(eng, "pq-udp")
                } finally {
                    eng.stop()
                }
            }

            // T2: Lossy 30% UDP CapPQ (`lossy30_port`) -> FEC KEM recovery + KEMHave + echo
            run {
                val eng = TsubasaEngine(logSink = { println("  [PQ-LOSSY30] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "pq-lossy30",
                            server = "127.0.0.1:$lossy30Port",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = "quic",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.pqSecured, "lossy30_port must finish CapPQ upgrade under 30% bidir loss")
                    verifyStreamEcho(eng, "pq-lossy30")
                } finally {
                    eng.stop()
                }
            }

            // T3: Lossless TCP/TLS CapPQ (`tls_port`) -> 14+13 lossless upgrade + IPv4 UDP-echo
            run {
                val rxLatch = CountDownLatch(1)
                val rxRef = AtomicReference<ByteArray?>(null)
                val eng = TsubasaEngine(logSink = { println("  [PQ-TLS] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "pq-tls",
                            server = "127.0.0.1:$tlsPort",
                            pskHex = pskHex,
                            transport = "tcp",
                            tcpSNI = sni,
                            tcpInsecure = true,
                            obfsEnabled = false,
                            pqEnabled = true,
                            fecEnabled = false,
                            reorder = false
                        )
                    ) { pkts ->
                        if (pkts.isNotEmpty()) {
                            rxRef.set(pkts[0])
                            rxLatch.countDown()
                        }
                    }
                    assertTrue(eng.pqSecured, "tls_port must finish lossless CapPQ upgrade")
                    val probe = makeIPv4EchoProbe("pq-tls-echo")
                    eng.pushPacket(probe)
                    assertTrue(rxLatch.await(5, TimeUnit.SECONDS), "Expected IPv4 echo over PQ TCP/TLS")
                    assertContentEquals(probe, rxRef.get())
                } finally {
                    eng.stop()
                }
            }

            // T4: Graceful Non-PQ Fallback (`no_pq_port`, Go DisablePQ=true)
            run {
                val eng = TsubasaEngine(logSink = { println("  [NO-PQ] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "no-pq-fallback",
                            server = "127.0.0.1:$noPqPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = true,
                            obfsPrefix = "quic",
                            pqEnabled = true
                        )
                    ) {}
                    assertFalse(eng.pqSecured, "no_pq_port must gracefully fall back to phase-0 session")
                    assertTrue(eng.streamsAvailable)
                    verifyStreamEcho(eng, "no-pq-fallback")
                } finally {
                    eng.stop()
                }
            }

            // T5: Clean Chrome 158 `-look quic` (`look_quic_port`, 4-path PathJoin, 9B/1B DataShaper, BBR bulk+sink)
            run {
                val eng = TsubasaEngine(logSink = { println("  [LOOK-QUIC] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "look-quic",
                            server = "127.0.0.1:$lookQuicPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 4,
                            obfsEnabled = false,
                            look = "quic",
                            lookName = "www.cloudflare.com",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.pqSecured, "-look quic must start on phase-1 hybrid PQ keys")
                    assertTrue(eng.streamsAvailable, "-look quic must negotiate CAP_STREAM")
                    verifyStreamEcho(eng, "look-quic-4path")

                    // 512 KiB bulk download over `-look quic` BBR StreamConn
                    val bulkSize = 512 * 1024
                    val s = eng.openStream(tcpBulkAddr)
                    s.write(
                        byteArrayOf(
                            (bulkSize ushr 24).toByte(),
                            (bulkSize ushr 16).toByte(),
                            (bulkSize ushr 8).toByte(),
                            bulkSize.toByte()
                        )
                    )
                    var total = 0
                    while (total < bulkSize) {
                        val c = s.read(32768, timeoutSeconds = 12.0)
                        if (c.isEmpty()) break
                        for (i in c.indices) {
                            val pos = total + i
                            val want = ((pos * 31 + 17) and 0xFF).toByte()
                            if (c[i] != want) throw AssertionError("-look quic bulk mismatch at $pos")
                        }
                        total += c.size
                    }
                    assertEquals(bulkSize, total)
                    s.closeWrite()
                    s.close()

                    // 128 KiB upload to tcpSinkAddr
                    val upSize = 128 * 1024
                    val us = eng.openStream(tcpSinkAddr)
                    val chunk = ByteArray(16384) { idx -> ((idx * 17 + 3) and 0xFF).toByte() }
                    var fnv = 0x811c9dc5L
                    var rem = upSize
                    while (rem > 0) {
                        val n = minOf(rem, chunk.size)
                        for (i in 0 until n) {
                            fnv = (fnv xor (chunk[i].toLong() and 0xFFL))
                            fnv = (fnv * 0x01000193L) and 0xFFFFFFFFL
                        }
                        us.write(if (n == chunk.size) chunk else chunk.copyOf(n))
                        rem -= n
                    }
                    us.closeWrite()
                    val sinkOut = ByteArrayOutputStream(12)
                    while (sinkOut.size() < 12) {
                        val c = us.read(12 - sinkOut.size(), timeoutSeconds = 10.0)
                        if (c.isEmpty()) break
                        sinkOut.write(c)
                    }
                    val resp = sinkOut.toByteArray()
                    assertEquals(12, resp.size)
                    var gotFnv = 0L
                    for (i in 8 until 12) gotFnv = (gotFnv shl 8) or (resp[i].toLong() and 0xFFL)
                    assertEquals(fnv, gotFnv)
                    us.close()
                } finally {
                    eng.stop()
                }
            }

            // T6: Lossy Chrome 158 `-look quic` (`look_quic_lossy_port`, 25% drop INCLUDING Initial flight!)
            run {
                val eng = TsubasaEngine(logSink = { println("  [LOOK-QUIC-LOSSY] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "look-quic-lossy",
                            server = "127.0.0.1:$lookQuicLossyPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 1,
                            obfsEnabled = false,
                            look = "quic",
                            lookName = "www.cloudflare.com",
                            pqEnabled = true
                        )
                    ) {}
                    assertTrue(eng.pqSecured, "look_quic_lossy_port must survive 25% handshake+data loss via Resend()")
                    verifyStreamEcho(eng, "look-quic-lossy25")
                } finally {
                    eng.stop()
                }
            }

            // T7: Authenticated v1 Refusal inside QUIC Handshake (`look_quic_v1_reject_port`)
            run {
                val eng = TsubasaEngine(logSink = { println("  [LOOK-QUIC-V1] $it") })
                try {
                    val err = assertFailsWith<TsubasaEngineException> {
                        eng.start(
                            TunnelConfig(
                                name = "look-quic-v1",
                                server = "127.0.0.1:$lookQuicV1RejectPort",
                                pskHex = pskHex,
                                transport = "auto",
                                portHop = "",
                                paths = 1,
                                obfsEnabled = false,
                                look = "quic",
                                lookName = "www.cloudflare.com"
                            )
                        ) {}
                    }
                    val cause = TsubasaEngine.findUnsupportedVersion(err)
                    assertNotNull(cause, "Expected UnsupportedVersion from look_quic_v1_reject_port, got $err")
                    assertEquals(1, cause.peerMin)
                    assertEquals(1, cause.peerMax)
                } finally {
                    eng.stop()
                }
            }

            // T8: Raw TCP Chrome 158 TLS 1.3 Mimicry (`look_tls_port`) + Fake-TCP graceful fallback
            run {
                val rxLatch = CountDownLatch(1)
                val rxRef = AtomicReference<ByteArray?>(null)
                val eng = TsubasaEngine(logSink = { println("  [LOOK-TLS] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "look-tls",
                            server = "127.0.0.1:$lookTlsPort",
                            pskHex = pskHex,
                            transport = "faketcp", // verifies graceful non-root Android fallback -> TCP -look tls!
                            look = "tls",
                            lookName = "www.cloudflare.com",
                            obfsEnabled = false,
                            fecEnabled = false,
                            reorder = false
                        )
                    ) { pkts ->
                        if (pkts.isNotEmpty()) {
                            rxRef.set(pkts[0])
                            rxLatch.countDown()
                        }
                    }
                    assertTrue(eng.pqSecured, "look_tls_port must establish phase-1 hybrid PQ session")
                    assertEquals("tcp/tls", eng.telemetrySnapshot().transport)
                    val probe = makeIPv4EchoProbe("look-tls-aes256ctr-echo")
                    eng.pushPacket(probe)
                    assertTrue(rxLatch.await(5, TimeUnit.SECONDS), "Expected IPv4 echo over Chrome TLS 1.3 mimicry")
                    assertContentEquals(probe, rxRef.get())
                } finally {
                    eng.stop()
                }
            }

            // T9: Legacy `obfs=quic` + `pqEnabled=false` backward compatibility regression
            run {
                val eng = TsubasaEngine(logSink = { println("  [LEGACY-OBFS] $it") })
                try {
                    eng.start(
                        TunnelConfig(
                            name = "legacy-obfs-no-pq",
                            server = "127.0.0.1:$udpPort",
                            pskHex = pskHex,
                            transport = "udp",
                            portHop = "",
                            paths = 2,
                            obfsEnabled = true,
                            obfsPrefix = "quic",
                            pqEnabled = false
                        )
                    ) {}
                    assertFalse(eng.pqSecured)
                    assertTrue(eng.streamsAvailable)
                    verifyStreamEcho(eng, "legacy-obfs-quic")
                } finally {
                    eng.stop()
                }
            }
        } finally {
            proc.destroyForcibly()
            proc.waitFor(3, TimeUnit.SECONDS)
        }
    }
}

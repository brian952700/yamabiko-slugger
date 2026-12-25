// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mimic

import com.theslugger.tsubasa.crypto.HybridInitiator
import com.theslugger.tsubasa.crypto.HybridReply
import com.theslugger.tsubasa.crypto.PathJoin
import com.theslugger.tsubasa.crypto.TsubasaCrypto
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.crypto.TsubasaSession
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

/**
 * Chrome 158 QUIC 1-RTT hybrid handshake (`-look quic`) matching Go `internal/mimic/carrier.go`.
 *
 * Supports:
 * - Browser-shaped 2×1250B Initial flights with chaff & `resend()` (preserving ClientHello & byte ranges)
 * - Coalesced Initial (`0xc0`) + Handshake (`0xe0`) packet splitting & bounded dedup buffers
 * - 64-byte `helloTail` recovery when ServerHello spans 2 Initial packets and packet 2 is dropped
 * - Authenticated `sid == 0` `UnsupportedVersion` refusal inside Handshake packet
 * - Cosmetic 2-datagram `secondFlight()` + `PathJoin` for extra multipath / port-hopped sockets
 */
class MimicClientHandshake private constructor(
    private val psk: ByteArray,
    private val datagramSize: Int,
    private val dcid: ByteArray,
    private val token: ByteArray,
    private val returns: Boolean,
    private val hello: ByteArray,
    private val ch: ClientHello,
    private val x25519: ByteArray,
    private val hybrid: HybridInitiator,
    private val rng: Random
) {
    private var nextPN = 1L
    private var serverSCID: ByteArray? = null
    private var serverPN = 0L
    private var suite = 0
    private var hpSpec: SecretKeySpec? = null

    private val inits = ArrayList<ByteArray>()
    private val hs = ArrayList<ByteArray>()

    companion object {
        const val DEFAULT_DATAGRAM_SIZE = 1250
        const val ECH_NONCE_LEN = 12
        const val HELLO_TAIL = 64
        const val MAX_HELD_INITIALS = 8
        const val MAX_HELD_HANDSHAKE = 16
        val ECH_PAYLOAD_LENS = intArrayOf(144, 176, 208, 240)

        fun start(
            psk: ByteArray,
            serverName: String,
            caps: Long = TsubasaCrypto.CAPABILITIES,
            pathJoin: PathJoin? = null,
            returns: Boolean = false,
            datagramSize: Int = DEFAULT_DATAGRAM_SIZE,
            rng: Random = Random.Default,
            tmpl: ClientHelloTemplate = ChromeTemplates.chromeQUIC
        ): Pair<MimicClientHandshake, List<ByteArray>> {
            val hi = HybridInitiator(psk = psk, caps = caps, pathJoin = pathJoin)
            val payloadLen = ECH_PAYLOAD_LENS[rng.nextInt(ECH_PAYLOAD_LENS.size)]
            val init = hi.init(payloadLen - ECH_NONCE_LEN)
            val random = TsubasaCrypto.randomBytes(32)
            val enc = TsubasaCrypto.randomBytes(32)
            val cfg = TsubasaCrypto.randomBytes(1)[0]
            val dcid = TsubasaCrypto.randomBytes(8)
            val ticket: ByteArray?
            val token: ByteArray
            if (returns) {
                val (ticketLen, tokenLen) = ChromeTemplates.givenBefore(serverName)
                ticket = TsubasaCrypto.randomBytes(ticketLen)
                token = if (tokenLen > 0) TsubasaCrypto.randomBytes(tokenLen) else ByteArray(0)
            } else {
                ticket = null
                token = ByteArray(0)
            }

            val echPayload = ChromeTemplates.echBody(cfg, enc, TsubasaCrypto.concat(init.nonce, init.sealed))
            val hybridKey = TsubasaCrypto.concat(init.kemKey, init.x25519)
            val hello = tmpl.build(
                ClientHelloFill(
                    random = random,
                    sessionID = ByteArray(0),
                    serverName = serverName,
                    hybridKey = hybridKey,
                    x25519Key = init.x25519,
                    quicParams = ChromeTemplates.chromeTransportParams(rng),
                    echPayload = echPayload,
                    ticket = ticket,
                    early = returns
                ),
                rng
            )
            val (ch, _) = ClientHello.parse(hello)
            val c = MimicClientHandshake(psk, datagramSize, dcid, token, returns, hello, ch, init.x25519, hi, rng)
            val flight = c.resend()
            return c to flight
        }

        internal fun handshakeHPKey(psk: ByteArray, ephC: ByteArray, ephS: ByteArray): SecretKeySpec {
            val info = TsubasaCrypto.concat(
                "tsubasa handshake hp|".toByteArray(Charsets.UTF_8),
                TsubasaCrypto.concat(ephC, ephS)
            )
            return SecretKeySpec(TsubasaCrypto.hkdfExpandSHA256(psk, info, 16), "AES")
        }

        internal fun helloTailMask(psk: ByteArray, ephC: ByteArray): ByteArray {
            val info = TsubasaCrypto.concat("tsubasa hello tail|".toByteArray(Charsets.UTF_8), ephC)
            return TsubasaCrypto.hkdfExpandSHA256(psk, info, HELLO_TAIL)
        }

        internal data class HandshakeHeader(
            val dcid: ByteArray,
            val scid: ByteArray,
            val pnOff: Int,
            val end: Int
        )

        internal fun parseHandshakeHeader(b: ByteArray, off: Int = 0, limit: Int = b.size): HandshakeHeader {
            if (limit - off < 7 || (b[off].toInt() and 0xf0) != 0xe0) {
                throw MimicException("mimic: not a Handshake packet")
            }
            val ver = ((b[off + 1].toInt() and 0xFF) shl 24) or
                ((b[off + 2].toInt() and 0xFF) shl 16) or
                ((b[off + 3].toInt() and 0xFF) shl 8) or
                (b[off + 4].toInt() and 0xFF)
            if (ver != 1) throw MimicException("mimic: not QUIC v1")
            var p = off + 5
            if (p >= limit) throw MimicException("mimic: short Handshake header")
            val dl = b[p++].toInt() and 0xFF
            if (dl > 20 || dl > limit - p) throw MimicException("mimic: short Handshake header")
            val dcid = b.copyOfRange(p, p + dl)
            p += dl
            if (p >= limit) throw MimicException("mimic: short Handshake header")
            val sl = b[p++].toInt() and 0xFF
            if (sl > 20 || sl > limit - p) throw MimicException("mimic: short Handshake header")
            val scid = b.copyOfRange(p, p + sl)
            p += sl
            val lenRes = QUICInitial.readVarint(b, p, limit)
            if (lenRes.len == 0) throw MimicException("mimic: short Handshake header")
            p += lenRes.len
            if (lenRes.value < 4 + 16 || lenRes.value > (limit - p).toLong()) {
                throw MimicException("mimic: short Handshake header")
            }
            return HandshakeHeader(dcid, scid, p - off, (p - off) + lenRes.value.toInt())
        }

        internal fun handshakeHeaderLen(dcidLen: Int, scidLen: Int): Int =
            1 + 4 + 1 + dcidLen + 1 + scidLen + 2 + 4

        internal fun handshakePacket(
            hpSpec: SecretKeySpec,
            dcid: ByteArray,
            scid: ByteArray,
            pn: Int,
            payload: ByteArray,
            size: Int
        ): ByteArray {
            val hdrLen = handshakeHeaderLen(dcid.size, scid.size)
            if (payload.size != size - hdrLen || payload.size < 16) {
                throw MimicException("mimic: Handshake payload must fill datagram and hold a sample")
            }
            val out = ByteArrayOutputStream(size)
            out.write(0xe3) // long header, Handshake, 4-byte PN
            out.write(0); out.write(0); out.write(0); out.write(1)
            out.write(dcid.size); out.write(dcid)
            out.write(scid.size); out.write(scid)
            QUICInitial.appendVarint(out, (4 + payload.size).toLong(), 2)
            out.write((pn ushr 24) and 0xFF)
            out.write((pn ushr 16) and 0xFF)
            out.write((pn ushr 8) and 0xFF)
            out.write(pn and 0xFF)
            out.write(payload)
            val pkt = out.toByteArray()
            val pnOff = hdrLen - 4
            val cipher = QUICInitial.ecbCipherTL.get()
            cipher.init(Cipher.ENCRYPT_MODE, hpSpec)
            val mask = cipher.doFinal(pkt, pnOff + 4, 16)
            pkt[0] = ((pkt[0].toInt() and 0xFF) xor (mask[0].toInt() and 0x0f)).toByte()
            for (k in 0 until 4) {
                pkt[pnOff + k] = ((pkt[pnOff + k].toInt() and 0xFF) xor (mask[1 + k].toInt() and 0xFF)).toByte()
            }
            return pkt
        }

        internal fun openHandshakePacket(hpSpec: SecretKeySpec, d: ByteArray): Pair<Long, ByteArray> {
            val h = parseHandshakeHeader(d, 0, d.size)
            if (h.end != d.size || h.pnOff + 20 > d.size) {
                throw MimicException("mimic: short Handshake packet")
            }
            val cipher = QUICInitial.ecbCipherTL.get()
            cipher.init(Cipher.ENCRYPT_MODE, hpSpec)
            val mask = cipher.doFinal(d, h.pnOff + 4, 16)
            val first = (d[0].toInt() and 0xFF) xor (mask[0].toInt() and 0x0f)
            if ((first and 0x03) != 3) {
                throw MimicException("mimic: Handshake packet without 4-byte PN")
            }
            var pn = 0L
            for (k in 0 until 4) {
                val b = (d[h.pnOff + k].toInt() and 0xFF) xor (mask[1 + k].toInt() and 0xFF)
                pn = (pn shl 8) or (b.toLong() and 0xFFL)
            }
            return pn to d.copyOfRange(h.pnOff + 4, h.end)
        }
    }

    /** Re-emits the same ClientHello in fresh QUIC Initial packets with advancing PN and new chaff. */
    fun resend(): List<ByteArray> {
        val secrets = QUICInitial.deriveInitialSecrets(dcid)
        val flight = QUICInitial.assembleClientInitial(
            secrets = secrets,
            hello = hello,
            dcid = dcid,
            scid = ByteArray(0),
            datagramSize = datagramSize,
            firstPacket = nextPN,
            rng = rng,
            token = token
        )
        nextPN += flight.size.toLong()
        return flight
    }

    /** Wraps `pkt` as a QUIC v1 0-RTT early-data packet (`0xd0`) going behind this returning ClientHello. */
    fun early(shaper: MimicDataShaper, pkt: ByteArray): ByteArray = shaper.wrapEarly(dcid, pkt)

    /** Returns a per-flow [MimicDataShaper] bound to `flowID(psk, x25519)` for `CapBack` returning flows. */
    fun shaper(short: Boolean = false): MimicDataShaper =
        MimicDataShaper(psk = psk, client = true, short = short, flow = MimicDataShaper.flowID(psk, x25519))

    /** True if the server answered that it no longer holds the session named in `PathJoin(back=true)`. */
    val gone: Boolean get() = hybrid.gone

    /**
     * Feeds one server datagram (possibly coalescing multiple packets).
     * Returns an upgraded [TsubasaSession] on completion, `null` while waiting for more packets,
     * or throws an authenticated error (e.g. [TsubasaCryptoException.UnsupportedVersion]).
     */
    fun receive(d: ByteArray): TsubasaSession? {
        var added = false
        var off = 0
        while (off < d.size) {
            var end = 0
            when (d[off].toInt() and 0xf0) {
                0xc0 -> {
                    val h = try { QUICInitial.parseInitialHeader(d, off, d.size) } catch (_: Exception) { null }
                    if (h != null) {
                        end = h.end
                        addHeld(inits, d.copyOfRange(off, off + end), MAX_HELD_INITIALS)
                    }
                }
                0xe0 -> {
                    val h = try { parseHandshakeHeader(d, off, d.size) } catch (_: Exception) { null }
                    if (h != null) {
                        end = h.end
                        addHeld(hs, d.copyOfRange(off, off + end), MAX_HELD_HANDSHAKE)
                    }
                }
            }
            if (end == 0) break
            added = true
            off += end
        }
        if (!added) return null

        val kept = ArrayList<ByteArray>(inits.size)
        for (inPkt in inits) {
            val (sess, keep) = tryComplete(inPkt)
            if (sess != null) return sess
            if (keep) kept.add(inPkt)
        }
        inits.clear()
        inits.addAll(kept)
        return null
    }

    private fun addHeld(list: ArrayList<ByteArray>, pkt: ByteArray, bound: Int) {
        if (list.any { it.contentEquals(pkt) }) return
        if (list.size >= bound) list.removeAt(0)
        list.add(pkt)
    }

    private fun tryComplete(inPkt: ByteArray): Pair<TsubasaSession?, Boolean> {
        val opened = try {
            QUICInitial.openInitial(listOf(inPkt), dcid, pickServer = true)
        } catch (_: Exception) {
            return null to false
        }
        val stream = opened.stream
        if (stream.size < 4 || stream[0] != 2.toByte()) {
            return null to false
        }
        val expectedLen = 4 + (
            ((stream[1].toInt() and 0xFF) shl 16) or
                ((stream[2].toInt() and 0xFF) shl 8) or
                (stream[3].toInt() and 0xFF)
            )
        val missing = expectedLen - stream.size
        if (missing < 0 || missing > HELLO_TAIL) {
            return null to false
        }
        val mask = helloTailMask(psk, x25519)

        for (hsPkt in hs) {
            if (hsPkt.size < HELLO_TAIL) continue
            val helloBytes = if (missing == 0) {
                stream
            } else {
                val full = ByteArray(stream.size + missing)
                System.arraycopy(stream, 0, full, 0, stream.size)
                var pos = stream.size
                for (i in (HELLO_TAIL - missing) until HELLO_TAIL) {
                    val b = (hsPkt[hsPkt.size - HELLO_TAIL + i].toInt() and 0xFF) xor (mask[i].toInt() and 0xFF)
                    full[pos++] = b.toByte()
                }
                full
            }
            val (sh, consumed) = try {
                ServerHello.parse(helloBytes)
            } catch (_: Exception) {
                continue
            }
            if (consumed != helloBytes.size) continue
            try {
                ChromeTemplates.checkServerHello(ch, sh)
            } catch (_: Exception) {
                continue
            }
            val ks = sh.serverKeyShare()
            if (ks == null || ks.group != ChromeTemplates.GROUP_X25519_MLKEM768 ||
                ks.key.size != ChromeTemplates.HYBRID_SERVER_SHARE_LEN
            ) {
                continue
            }
            val ct = ks.key.copyOfRange(0, TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE)
            val ephS = ks.key.copyOfRange(TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE, ks.key.size)
            val hp = handshakeHPKey(psk, x25519, ephS)
            val (pn, rawBody) = try {
                openHandshakePacket(hp, hsPkt)
            } catch (_: Exception) {
                continue
            }
            if (pn != 0L || rawBody.size < ECH_NONCE_LEN + TsubasaCrypto.HYBRID_REPLY_MIN + HELLO_TAIL) {
                continue
            }
            val replyEnd = rawBody.size - HELLO_TAIL
            val nonce = rawBody.copyOfRange(0, ECH_NONCE_LEN)
            val sealed = rawBody.copyOfRange(ECH_NONCE_LEN, replyEnd)
            try {
                val sess = hybrid.finish(HybridReply(ephS, ct, nonce, sealed))
                serverSCID = opened.hdrSCID.copyOf()
                serverPN = opened.largest
                suite = sh.suite
                hpSpec = hp
                hybrid.destroy()
                return sess to true
            } catch (_: TsubasaCryptoException.AuthFailed) {
                continue
            } catch (_: TsubasaCryptoException.ShortPacket) {
                continue
            }
            // Any other exception (e.g. UnsupportedVersion, StaleTimestamp) is authenticated and propagates!
        }
        return null to true
    }

    /** Cosmetic QUIC client second flight (Initial ACK + Handshake ACK + Handshake Finished). */
    fun secondFlight(): List<ByteArray> {
        val hp = hpSpec ?: return emptyList()
        val scid = serverSCID ?: return emptyList()
        val secrets = QUICInitial.deriveInitialSecrets(dcid)
        val ackOut = ByteArrayOutputStream(16)
        ackOut.write(QUICInitial.FRAME_ACK.toInt())
        QUICInitial.appendVarint(ackOut, serverPN, 0)
        ackOut.write(0); ackOut.write(0); ackOut.write(0)
        val ack = ackOut.toByteArray()

        val hdrLen = handshakeHeaderLen(scid.size, 0)
        val ackBody = TsubasaCrypto.randomBytes(8 + rng.nextInt(12) + 16)
        val hsAck = handshakePacket(hp, scid, ByteArray(0), 0, ackBody, hdrLen + ackBody.size)
        val initPkt = QUICInitial.initialPacket(
            secrets.client, scid, ByteArray(0), nextPN, ack, datagramSize - hsAck.size
        )
        nextPN += 1L

        val finBody = TsubasaCrypto.randomBytes(4 + ChromeTemplates.tlsFinishedLen(suite) - 1)
        val fin = handshakePacket(hp, scid, ByteArray(0), 1, finBody, hdrLen + finBody.size)
        return listOf(TsubasaCrypto.concat(initPkt, hsAck), fin)
    }

    fun destroy() {
        hybrid.destroy()
    }
}

/**
 * Chrome 158 TLS 1.3 TCP mimicry client & AES-256-CTR ApplicationData record stream
 * matching Go `internal/mimic/tlslook.go`.
 */
object MimicTLSClient {
    const val REC_CHANGE_CIPHER_SPEC = 20
    const val REC_HANDSHAKE = 22
    const val REC_APPLICATION_DATA = 23

    const val REC_HEADER_LEN = 5
    const val REC_MAX_PLAIN = 1 shl 14       // 16384
    const val REC_MAX_CIPHER = (1 shl 14) + 256
    private const val TLS_FLIGHT_RECORDS = 8
    private const val TLS_REPLY_MIN = MimicClientHandshake.ECH_NONCE_LEN + TsubasaCrypto.HYBRID_REPLY_MIN

    data class HandshakeResult(
        val inputStream: InputStream,
        val outputStream: OutputStream,
        val session: TsubasaSession
    )

    fun handshake(
        socket: Socket,
        psk: ByteArray,
        serverName: String,
        caps: Long = TsubasaCrypto.CAPABILITIES,
        rng: Random = Random.Default,
        tmpl: ClientHelloTemplate = ChromeTemplates.chromeTLS
    ): HandshakeResult {
        val rawIn = DataInputStream(socket.getInputStream())
        val rawOut = socket.getOutputStream()

        val hi = HybridInitiator(psk = psk, caps = caps)
        try {
            val payloadLen = MimicClientHandshake.ECH_PAYLOAD_LENS[rng.nextInt(MimicClientHandshake.ECH_PAYLOAD_LENS.size)]
            val init = hi.init(payloadLen - MimicClientHandshake.ECH_NONCE_LEN)
            val random = TsubasaCrypto.randomBytes(32)
            val sessionID = TsubasaCrypto.randomBytes(32)
            val enc = TsubasaCrypto.randomBytes(32)
            val cfg = TsubasaCrypto.randomBytes(1)[0]

            val hello = tmpl.build(
                ClientHelloFill(
                    random = random,
                    sessionID = sessionID,
                    serverName = serverName,
                    hybridKey = TsubasaCrypto.concat(init.kemKey, init.x25519),
                    x25519Key = init.x25519,
                    echPayload = ChromeTemplates.echBody(cfg, enc, TsubasaCrypto.concat(init.nonce, init.sealed))
                ),
                rng
            )
            val (ch, _) = ClientHello.parse(hello)

            // Write ClientHello TLS Handshake record (legacy record version 0x0301)
            rawOut.write(buildRecord(REC_HANDSHAKE, 0x0301, hello))
            rawOut.flush()

            // Read server's first record: ServerHello
            val (typ, body) = readRecord(rawIn, REC_MAX_CIPHER)
            if (typ != REC_HANDSHAKE) {
                throw MimicException("mimic: server's first TLS record is type $typ")
            }
            val (sh, consumed) = ServerHello.parse(body)
            if (consumed != body.size) {
                throw MimicException("mimic: server's first record is not one ServerHello")
            }
            ChromeTemplates.checkServerHello(ch, sh)
            val ks = sh.serverKeyShare()
            if (ks == null || ks.group != ChromeTemplates.GROUP_X25519_MLKEM768 ||
                ks.key.size != ChromeTemplates.HYBRID_SERVER_SHARE_LEN
            ) {
                throw MimicException("mimic: ServerHello has no X25519MLKEM768 key share")
            }
            val ct = ks.key.copyOfRange(0, TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE)
            val ephS = ks.key.copyOfRange(TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE, ks.key.size)

            var session: TsubasaSession? = null
            var seen = 0
            while (session == null) {
                val rec = try {
                    readRecord(rawIn, REC_MAX_CIPHER)
                } catch (e: Exception) {
                    if (seen > 0) throw TsubasaCryptoException.AuthFailed()
                    throw e
                }
                if (rec.first == REC_CHANGE_CIPHER_SPEC) continue
                seen += 1
                if (rec.first != REC_APPLICATION_DATA || seen > TLS_FLIGHT_RECORDS) {
                    throw TsubasaCryptoException.AuthFailed()
                }
                val rBody = rec.second
                if (rBody.size < TLS_REPLY_MIN) continue
                val nonce = rBody.copyOfRange(0, MimicClientHandshake.ECH_NONCE_LEN)
                val sealed = rBody.copyOfRange(MimicClientHandshake.ECH_NONCE_LEN, rBody.size)
                try {
                    session = hi.finish(HybridReply(ephS, ct, nonce, sealed))
                } catch (_: TsubasaCryptoException.AuthFailed) {
                    continue
                }
            }

            val (c2sCipher, s2cCipher) = deriveStreamCiphers(psk, init.x25519, ephS)

            // Send ChangeCipherSpec + cosmetic random Finished record in one write
            val fin = TsubasaCrypto.randomBytes(ChromeTemplates.tlsFinishedLen(sh.suite))
            val outBuf = ByteArrayOutputStream(6 + REC_HEADER_LEN + fin.size)
            outBuf.write(buildRecord(REC_CHANGE_CIPHER_SPEC, 0x0303, byteArrayOf(1)))
            outBuf.write(buildRecord(REC_APPLICATION_DATA, 0x0303, fin))
            rawOut.write(outBuf.toByteArray())
            rawOut.flush()

            return HandshakeResult(
                inputStream = MimicTLSInputStream(rawIn, s2cCipher),
                outputStream = MimicTLSOutputStream(rawOut, c2sCipher),
                session = session
            )
        } finally {
            hi.destroy()
        }
    }

    internal fun deriveStreamCiphers(psk: ByteArray, ephC: ByteArray, ephS: ByteArray): Pair<Cipher, Cipher> {
        val bind = TsubasaCrypto.concat(ephC, ephS)
        val zeroIV = IvParameterSpec(ByteArray(16))
        fun make(label: String): Cipher {
            val info = TsubasaCrypto.concat(label.toByteArray(Charsets.UTF_8), bind)
            val key = TsubasaCrypto.hkdfExpandSHA256(psk, info, 32)
            return Cipher.getInstance("AES/CTR/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), zeroIV)
            }
        }
        return make("tsubasa tls stream c2s|") to make("tsubasa tls stream s2c|")
    }

    internal fun buildRecord(typ: Int, version: Int, body: ByteArray, bodyOff: Int = 0, bodyLen: Int = body.size - bodyOff): ByteArray {
        val out = ByteArray(REC_HEADER_LEN + bodyLen)
        out[0] = typ.toByte()
        out[1] = (version ushr 8).toByte()
        out[2] = version.toByte()
        out[3] = (bodyLen ushr 8).toByte()
        out[4] = bodyLen.toByte()
        if (bodyLen > 0) System.arraycopy(body, bodyOff, out, REC_HEADER_LEN, bodyLen)
        return out
    }

    private fun readRecord(inp: DataInputStream, limit: Int): Pair<Int, ByteArray> {
        val hdr = ByteArray(REC_HEADER_LEN)
        inp.readFully(hdr)
        val typ = hdr[0].toInt() and 0xFF
        val major = hdr[1].toInt() and 0xFF
        val size = ((hdr[3].toInt() and 0xFF) shl 8) or (hdr[4].toInt() and 0xFF)
        if (major != 3 || size <= 0 || size > limit) {
            throw IOException("mimic: invalid TLS record type=$typ major=$major size=$size")
        }
        val body = ByteArray(size)
        inp.readFully(body)
        return typ to body
    }

    /** Continuous AES-256-CTR decrypting InputStream over TLS 1.3 ApplicationData records. */
    class MimicTLSInputStream(
        private val rawIn: DataInputStream,
        private val cipher: Cipher
    ) : InputStream() {
        private var remain = 0
        private val oneByte = ByteArray(1)

        override fun read(): Int {
            val n = read(oneByte, 0, 1)
            return if (n <= 0) -1 else (oneByte[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (remain == 0) {
                val hdr = ByteArray(REC_HEADER_LEN)
                try {
                    rawIn.readFully(hdr)
                } catch (_: EOFException) {
                    return -1
                }
                val typ = hdr[0].toInt() and 0xFF
                val major = hdr[1].toInt() and 0xFF
                val size = ((hdr[3].toInt() and 0xFF) shl 8) or (hdr[4].toInt() and 0xFF)
                if (major != 3 || size <= 0) {
                    throw IOException("mimic: invalid TLS stream record type=$typ major=$major size=$size")
                }
                when (typ) {
                    REC_CHANGE_CIPHER_SPEC -> {
                        var rem = size
                        val discard = ByteArray(minOf(rem, 256))
                        while (rem > 0) {
                            val r = minOf(rem, discard.size)
                            rawIn.readFully(discard, 0, r)
                            rem -= r
                        }
                    }
                    REC_APPLICATION_DATA -> remain = size
                    else -> throw IOException("mimic: unexpected TLS record type $typ after handshake")
                }
            }
            val toRead = minOf(len, remain)
            val n = rawIn.read(b, off, toRead)
            if (n <= 0) return n
            cipher.update(b, off, n, b, off)
            remain -= n
            return n
        }

        override fun close() {
            rawIn.close()
        }
    }

    /** Continuous AES-256-CTR encrypting OutputStream emitting TLS 1.3 ApplicationData records (`<= 16384` B). */
    class MimicTLSOutputStream(
        private val rawOut: OutputStream,
        private val cipher: Cipher
    ) : OutputStream() {
        private val oneByte = ByteArray(1)

        override fun write(b: Int) {
            oneByte[0] = b.toByte()
            write(oneByte, 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            var pos = off
            var rem = len
            while (rem > 0) {
                val chunk = minOf(rem, REC_MAX_PLAIN)
                val rec = ByteArray(REC_HEADER_LEN + chunk)
                rec[0] = REC_APPLICATION_DATA.toByte()
                rec[1] = 3
                rec[2] = 3
                rec[3] = (chunk ushr 8).toByte()
                rec[4] = chunk.toByte()
                cipher.update(b, pos, chunk, rec, REC_HEADER_LEN)
                rawOut.write(rec)
                pos += chunk
                rem -= chunk
            }
        }

        override fun flush() {
            rawOut.flush()
        }

        override fun close() {
            rawOut.close()
        }
    }
}

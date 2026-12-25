// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mimic

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import java.io.ByteArrayOutputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random

/**
 * RFC 9001 QUIC v1 Initial protection, varints, QUIC frames, CryptoStream reassembly,
 * browser-like chaff layout, and Initial flight assembly matching `third_party/tsubasa/internal/mimic/`.
 */
object QUICInitial {
    const val FRAME_PADDING = 0x00L
    const val FRAME_PING = 0x01L
    const val FRAME_ACK = 0x02L
    const val FRAME_ACK_ECN = 0x03L
    const val FRAME_CRYPTO = 0x06L
    const val FRAME_CONNECTION_CLOSE = 0x1cL

    const val TAG_SIZE = 16
    const val MAX_CRYPTO_STREAM = 64 shl 10 // 64 KiB
    const val CHAFF_RESERVE = 64

    val INITIAL_SALT_V1 = byteArrayOf(
        0x38, 0x76, 0x2c, 0xf7.toByte(), 0xf5.toByte(), 0x59, 0x34, 0xb3.toByte(), 0x4d, 0x17,
        0x9a.toByte(), 0xe6.toByte(), 0xa4.toByte(), 0xc8.toByte(), 0x0c, 0xad.toByte(),
        0xcc.toByte(), 0xbb.toByte(), 0x7f, 0x0a
    )

    internal val gcmCipherTL = ThreadLocal.withInitial { Cipher.getInstance("AES/GCM/NoPadding") }
    internal val ecbCipherTL = ThreadLocal.withInitial { Cipher.getInstance("AES/ECB/NoPadding") }

    data class InitialKeyMaterial(val key: ByteArray, val iv: ByteArray, val hp: ByteArray)

    class InitialKeys(
        private val keySpec: SecretKeySpec,
        private val iv: ByteArray,
        private val hpSpec: SecretKeySpec
    ) {
        fun headerMask(sample: ByteArray, offset: Int = 0): ByteArray {
            val cipher = ecbCipherTL.get()
            cipher.init(Cipher.ENCRYPT_MODE, hpSpec)
            val block = cipher.doFinal(sample, offset, 16)
            return block.copyOf(5)
        }

        private fun nonce(pn: Long): ByteArray {
            val n = iv.copyOf()
            for (i in 0 until 8) {
                val shift = (7 - i) * 8
                n[4 + i] = ((n[4 + i].toInt() and 0xFF) xor ((pn ushr shift).toInt() and 0xFF)).toByte()
            }
            return n
        }

        fun seal(hdr: ByteArray, pnLen: Int, pn: Long, payload: ByteArray): ByteArray {
            if (pnLen !in 1..4 || hdr.size < 1 + pnLen) {
                throw MimicException("mimic: bad packet number length")
            }
            if (pnLen + payload.size + TAG_SIZE < 4 + 16) {
                throw MimicException("mimic: packet too short")
            }
            val n = nonce(pn)
            val cipher = gcmCipherTL.get()
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, n))
            cipher.updateAAD(hdr)
            val ct = cipher.doFinal(payload)

            val out = ByteArray(hdr.size + ct.size)
            System.arraycopy(hdr, 0, out, 0, hdr.size)
            System.arraycopy(ct, 0, out, hdr.size, ct.size)

            val pnOff = hdr.size - pnLen
            val mask = headerMask(out, pnOff + 4)
            if ((out[0].toInt() and 0x80) != 0) {
                out[0] = ((out[0].toInt() and 0xFF) xor (mask[0].toInt() and 0x0f)).toByte()
            } else {
                out[0] = ((out[0].toInt() and 0xFF) xor (mask[0].toInt() and 0x1f)).toByte()
            }
            for (i in 0 until pnLen) {
                out[pnOff + i] = ((out[pnOff + i].toInt() and 0xFF) xor (mask[1 + i].toInt() and 0xFF)).toByte()
            }
            return out
        }

        data class OpenedInitial(val hdr: ByteArray, val pn: Long, val payload: ByteArray)

        fun open(
            pkt: ByteArray,
            offset: Int = 0,
            length: Int = pkt.size - offset,
            pnOff: Int,
            largest: Long
        ): OpenedInitial {
            if (pnOff < 1 || length < pnOff + 4 + 16) {
                throw MimicException("mimic: packet too short")
            }
            val mask = headerMask(pkt, offset + pnOff + 4)
            var first = pkt[offset].toInt() and 0xFF
            first = if ((first and 0x80) != 0) {
                first xor (mask[0].toInt() and 0x0f)
            } else {
                first xor (mask[0].toInt() and 0x1f)
            }
            val pnLen = (first and 0x03) + 1
            val hdr = ByteArray(pnOff + pnLen)
            System.arraycopy(pkt, offset, hdr, 0, pnOff + pnLen)
            hdr[0] = first.toByte()
            var truncated = 0L
            for (i in 0 until pnLen) {
                val b = (hdr[pnOff + i].toInt() and 0xFF) xor (mask[1 + i].toInt() and 0xFF)
                hdr[pnOff + i] = b.toByte()
                truncated = (truncated shl 8) or (b.toLong() and 0xFFL)
            }
            val pn = decodePacketNumber(largest, truncated, pnLen * 8)
            val n = nonce(pn)
            val payload = try {
                val cipher = gcmCipherTL.get()
                cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, n))
                cipher.updateAAD(hdr)
                cipher.doFinal(pkt, offset + pnOff + pnLen, length - (pnOff + pnLen))
            } catch (_: Exception) {
                throw MimicException("mimic: packet protection does not verify")
            }
            return OpenedInitial(hdr, pn, payload)
        }
    }

    data class InitialSecrets(val client: InitialKeys, val server: InitialKeys)

    fun expandLabel(secret: ByteArray, label: String, length: Int): ByteArray {
        val full = ("tls13 $label").toByteArray(Charsets.US_ASCII)
        require(full.size <= 255 && length <= 0xffff)
        val info = ByteArray(2 + 1 + full.size + 1)
        info[0] = (length ushr 8).toByte()
        info[1] = length.toByte()
        info[2] = full.size.toByte()
        System.arraycopy(full, 0, info, 3, full.size)
        info[3 + full.size] = 0
        return TsubasaCrypto.hkdfExpandSHA256(secret, info, length)
    }

    fun initialKeyMaterial(initialSecret: ByteArray, label: String): InitialKeyMaterial {
        val dirSecret = expandLabel(initialSecret, label, 32)
        val key = expandLabel(dirSecret, "quic key", 16)
        val iv = expandLabel(dirSecret, "quic iv", 12)
        val hp = expandLabel(dirSecret, "quic hp", 16)
        return InitialKeyMaterial(key, iv, hp)
    }

    fun deriveInitialSecrets(dcid: ByteArray): InitialSecrets {
        val initialSecret = TsubasaCrypto.hkdfExtractSHA256(dcid, INITIAL_SALT_V1)
        val c = initialKeyMaterial(initialSecret, "client in")
        val s = initialKeyMaterial(initialSecret, "server in")
        return InitialSecrets(
            client = InitialKeys(SecretKeySpec(c.key, "AES"), c.iv, SecretKeySpec(c.hp, "AES")),
            server = InitialKeys(SecretKeySpec(s.key, "AES"), s.iv, SecretKeySpec(s.hp, "AES"))
        )
    }

    /** RFC 9000 Appendix A.3 packet number reconstruction. */
    fun decodePacketNumber(largest: Long, truncated: Long, bits: Int): Long {
        val expected = largest + 1L
        val win = 1L shl bits
        val hwin = win ushr 1
        val mask = win - 1L
        val candidate = (expected and mask.inv()) or truncated
        if (candidate + hwin <= expected && candidate < (1L shl 62) - win) {
            return candidate + win
        }
        if (candidate > expected + hwin && candidate >= win) {
            return candidate - win
        }
        return candidate
    }

    // ---- QUIC Varints (RFC 9000 §16) ----

    data class VarintResult(val value: Long, val len: Int)

    fun readVarint(b: ByteArray, off: Int = 0, end: Int = b.size): VarintResult {
        if (off >= end) return VarintResult(0L, 0)
        val n = 1 shl ((b[off].toInt() and 0xFF) ushr 6)
        if (end - off < n) return VarintResult(0L, 0)
        var v = (b[off].toInt() and 0x3f).toLong()
        for (i in 1 until n) {
            v = (v shl 8) or (b[off + i].toLong() and 0xFFL)
        }
        return VarintResult(v, n)
    }

    fun varintLen(v: Long): Int = when {
        v < (1L shl 6) -> 1
        v < (1L shl 14) -> 2
        v < (1L shl 30) -> 4
        else -> 8
    }

    fun appendVarint(out: ByteArrayOutputStream, v: Long, size: Int = 0) {
        val sz = if (size == 0) varintLen(v) else size
        when (sz) {
            1 -> out.write(v.toInt() and 0x3f)
            2 -> {
                out.write(0x40 or ((v ushr 8).toInt() and 0x3f))
                out.write(v.toInt() and 0xFF)
            }
            4 -> {
                out.write(0x80 or ((v ushr 24).toInt() and 0x3f))
                out.write((v ushr 16).toInt() and 0xFF)
                out.write((v ushr 8).toInt() and 0xFF)
                out.write(v.toInt() and 0xFF)
            }
            else -> {
                out.write(0xc0 or ((v ushr 56).toInt() and 0x3f))
                out.write((v ushr 48).toInt() and 0xFF)
                out.write((v ushr 40).toInt() and 0xFF)
                out.write((v ushr 32).toInt() and 0xFF)
                out.write((v ushr 24).toInt() and 0xFF)
                out.write((v ushr 16).toInt() and 0xFF)
                out.write((v ushr 8).toInt() and 0xFF)
                out.write(v.toInt() and 0xFF)
            }
        }
    }

    // ---- Initial Header Parsing & Building ----

    data class InitialHeader(
        val dcid: ByteArray,
        val scid: ByteArray,
        val token: ByteArray,
        val pnOffset: Int, // relative to packet start (off)
        val end: Int       // relative to packet start (off)
    )

    fun parseInitialHeader(b: ByteArray, off: Int = 0, limit: Int = b.size): InitialHeader {
        val len = limit - off
        if (len < 7) throw MimicException("mimic: packet too short")
        if ((b[off].toInt() and 0xf0) != 0xc0) throw MimicException("mimic: not a QUIC v1 Initial packet")
        val ver = ((b[off + 1].toInt() and 0xFF) shl 24) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 8) or
            (b[off + 4].toInt() and 0xFF)
        if (ver != 1) throw MimicException("mimic: not a QUIC v1 Initial packet")

        var p = off + 5
        if (p >= limit) throw MimicException("mimic: packet too short")
        val dcidLen = b[p++].toInt() and 0xFF
        if (dcidLen > 20) throw MimicException("mimic: invalid DCID length")
        if (p + dcidLen > limit) throw MimicException("mimic: packet too short")
        val dcid = b.copyOfRange(p, p + dcidLen)
        p += dcidLen

        if (p >= limit) throw MimicException("mimic: packet too short")
        val scidLen = b[p++].toInt() and 0xFF
        if (scidLen > 20) throw MimicException("mimic: invalid SCID length")
        if (p + scidLen > limit) throw MimicException("mimic: packet too short")
        val scid = b.copyOfRange(p, p + scidLen)
        p += scidLen

        val tokLen = readVarint(b, p, limit)
        if (tokLen.len == 0 || tokLen.value > (limit - p).toLong()) throw MimicException("mimic: packet too short")
        p += tokLen.len
        val tokBytesLen = tokLen.value.toInt()
        if (p + tokBytesLen > limit) throw MimicException("mimic: packet too short")
        val token = b.copyOfRange(p, p + tokBytesLen)
        p += tokBytesLen

        val pktLen = readVarint(b, p, limit)
        if (pktLen.len == 0 || pktLen.value > (limit - p).toLong()) throw MimicException("mimic: packet too short")
        p += pktLen.len
        val pnOffset = p - off
        val end = pnOffset + pktLen.value.toInt()
        if (off + end > limit || pktLen.value < 4 + 16) throw MimicException("mimic: packet too short")
        return InitialHeader(dcid, scid, token, pnOffset, end)
    }

    fun initialHeaderOverhead(dcidLen: Int, scidLen: Int, tokenLen: Int = 0): Int =
        1 + 4 + 1 + dcidLen + 1 + scidLen + varintLen(tokenLen.toLong()) + tokenLen + 2 + 1

    fun buildInitialHeader(
        dcid: ByteArray,
        scid: ByteArray,
        payloadLen: Int,
        pn: Long,
        token: ByteArray = ByteArray(0)
    ): ByteArray {
        val out = ByteArrayOutputStream(initialHeaderOverhead(dcid.size, scid.size, token.size))
        out.write(0xc0)
        out.write(0); out.write(0); out.write(0); out.write(1)
        out.write(dcid.size)
        out.write(dcid)
        out.write(scid.size)
        out.write(scid)
        appendVarint(out, token.size.toLong(), 0)
        if (token.isNotEmpty()) out.write(token)
        appendVarint(out, payloadLen.toLong(), 2)
        out.write((pn and 0xFFL).toInt())
        return out.toByteArray()
    }

    // ---- QUIC Frames & CryptoStream ----

    data class QUICFrame(
        val type: Long,
        val start: Int,
        val len: Int,
        val offset: Long = 0L,
        val data: ByteArray = ByteArray(0),
        val largest: Long = 0L,
        val delay: Long = 0L,
        val firstRange: Long = 0L
    )

    fun parseFrames(p: ByteArray): List<QUICFrame> {
        val out = ArrayList<QUICFrame>()
        var i = 0
        fun nextVarint(): Long {
            val r = readVarint(p, i, p.size)
            if (r.len == 0) throw MimicException("mimic: malformed QUIC frame")
            i += r.len
            return r.value
        }
        while (i < p.size) {
            val start = i
            val t = nextVarint()
            when (t) {
                FRAME_PADDING -> {
                    while (i < p.size && p[i] == 0.toByte()) i += 1
                    out.add(QUICFrame(t, start, i - start))
                }
                FRAME_PING -> {
                    out.add(QUICFrame(t, start, i - start))
                }
                FRAME_ACK, FRAME_ACK_ECN -> {
                    val largest = nextVarint()
                    val delay = nextVarint()
                    val count = nextVarint()
                    if (count > p.size.toLong()) throw MimicException("mimic: malformed ACK frame")
                    val firstRange = nextVarint()
                    for (k in 0L until count) {
                        nextVarint() // gap
                        nextVarint() // length
                    }
                    if (t == FRAME_ACK_ECN) {
                        nextVarint(); nextVarint(); nextVarint()
                    }
                    out.add(QUICFrame(t, start, i - start, largest = largest, delay = delay, firstRange = firstRange))
                }
                FRAME_CRYPTO -> {
                    val offset = nextVarint()
                    val length = nextVarint()
                    if (length > (p.size - i).toLong()) throw MimicException("mimic: truncated CRYPTO frame")
                    val data = p.copyOfRange(i, i + length.toInt())
                    i += length.toInt()
                    out.add(QUICFrame(t, start, i - start, offset = offset, data = data))
                }
                FRAME_CONNECTION_CLOSE -> {
                    nextVarint() // errorCode
                    nextVarint() // frameType
                    val length = nextVarint()
                    if (length > (p.size - i).toLong()) throw MimicException("mimic: truncated CONNECTION_CLOSE")
                    val reason = p.copyOfRange(i, i + length.toInt())
                    i += length.toInt()
                    out.add(QUICFrame(t, start, i - start, data = reason))
                }
                else -> throw MimicException("mimic: unexpected QUIC frame type $t")
            }
        }
        return out
    }

    fun appendCryptoFrame(
        out: ByteArrayOutputStream,
        off: Long,
        data: ByteArray,
        dataOff: Int = 0,
        dataLen: Int = data.size - dataOff,
        offSize: Int = 0,
        lenSize: Int = 2
    ) {
        out.write(FRAME_CRYPTO.toInt())
        appendVarint(out, off, offSize)
        appendVarint(out, dataLen.toLong(), lenSize)
        if (dataLen > 0) out.write(data, dataOff, dataLen)
    }

    class CryptoStream {
        private class Part(val off: Long, val data: ByteArray)
        private val parts = ArrayList<Part>()

        fun add(off: Long, data: ByteArray): Boolean {
            if (off < 0 || off > MAX_CRYPTO_STREAM || data.size.toLong() > MAX_CRYPTO_STREAM - off) {
                return false
            }
            parts.add(Part(off, data.copyOf()))
            return true
        }

        fun contiguous(): ByteArray {
            parts.sortBy { it.off }
            val out = ByteArrayOutputStream()
            for (p in parts) {
                val cur = out.size().toLong()
                if (p.off > cur) break
                val end = p.off + p.data.size.toLong()
                if (end > cur) {
                    val startInPart = (cur - p.off).toInt()
                    out.write(p.data, startInPart, p.data.size - startInPart)
                }
            }
            return out.toByteArray()
        }
    }

    // ---- Browser Chaff Layout & Flight Assembly ----

    fun chaffShare(room: Int): Int = room - CHAFF_RESERVE

    fun chaffPayload(rng: Random, piece: ByteArray, off: Int, room: Int): ByteArray {
        require(piece.size <= chaffShare(room)) { "mimic: piece exceeds datagram chaff share" }
        val nFrames = minOf(3 + rng.nextInt(8), piece.size)
        val nPings = 2 + rng.nextInt(7)

        val cuts = HashSet<Int>()
        if (nFrames > 1) {
            while (cuts.size < nFrames - 1) {
                cuts.add(1 + rng.nextInt(piece.size - 1))
            }
        }
        val at = IntArray(cuts.size + 2)
        at[0] = 0
        var idx = 1
        for (c in cuts) at[idx++] = c
        at[idx] = piece.size
        at.sort()

        val frames = ArrayList<ByteArray>(nFrames + nPings)
        var used = 0
        for (i in 0 until at.size - 1) {
            val s = at[i]
            val e = at[i + 1]
            if (s == e) continue
            val buf = ByteArrayOutputStream(8 + (e - s))
            appendCryptoFrame(buf, (off + s).toLong(), piece, s, e - s, 0, 2)
            val fb = buf.toByteArray()
            frames.add(fb)
            used += fb.size
        }
        for (i in 0 until nPings) {
            frames.add(byteArrayOf(FRAME_PING.toByte()))
            used += 1
        }
        for (i in frames.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = frames[i]; frames[i] = frames[j]; frames[j] = tmp
        }

        val payload = ByteArray(room)
        var pos = 0
        var padLeft = room - used
        for (i in frames.indices) {
            if (padLeft > 0 && i > 0 && rng.nextInt(2) == 0) {
                val run = rng.nextInt(padLeft + 1)
                pos += run // payload is already zero-initialized
                padLeft -= run
            }
            val f = frames[i]
            System.arraycopy(f, 0, payload, pos, f.size)
            pos += f.size
        }
        return payload
    }

    fun assembleClientInitial(
        secrets: InitialSecrets,
        hello: ByteArray,
        dcid: ByteArray,
        scid: ByteArray = ByteArray(0),
        datagramSize: Int = 1250,
        firstPacket: Long = 1L,
        rng: Random? = Random.Default,
        token: ByteArray = ByteArray(0)
    ): List<ByteArray> {
        if (datagramSize < 1200) throw MimicException("mimic: DatagramSize below QUIC minimum 1200")
        if (dcid.size > 20 || scid.size > 20) throw MimicException("mimic: connection ID > 20 bytes")
        val overhead = initialHeaderOverhead(dcid.size, scid.size, token.size)
        val room = datagramSize - overhead - TAG_SIZE
        if (room < 64) throw MimicException("mimic: DatagramSize too small")
        if (hello.size > MAX_CRYPTO_STREAM) throw MimicException("mimic: ClientHello exceeds stream bound")

        val maxDatagrams = hello.size / (room - 16) + 2
        val out = ArrayList<ByteArray>(2)
        var off = 0
        var pn = firstPacket
        var first = true
        while (first || off < hello.size) {
            first = false
            if (out.size >= maxDatagrams) throw MimicException("mimic: flight exceeded datagram bound")
            val frames: ByteArray = if (rng != null) {
                val take = minOf(chaffShare(room), hello.size - off)
                val piece = hello.copyOfRange(off, off + take)
                val p = chaffPayload(rng, piece, off, room)
                off += take
                p
            } else {
                val cryptoHdr = 1 + varintLen(off.toLong()) + 2
                val take = maxOf(0, minOf(room - cryptoHdr, hello.size - off))
                val buf = ByteArrayOutputStream(room)
                if (take > 0) {
                    appendCryptoFrame(buf, off.toLong(), hello, off, take, 0, 2)
                    off += take
                }
                val res = ByteArray(room)
                val cur = buf.toByteArray()
                System.arraycopy(cur, 0, res, 0, cur.size)
                res
            }
            val hdr = buildInitialHeader(dcid, scid, 1 + frames.size + TAG_SIZE, pn, token)
            val pkt = secrets.client.seal(hdr, 1, pn, frames)
            if (pkt.size != datagramSize) throw MimicException("mimic: assembled datagram size mismatch")
            out.add(pkt)
            pn += 1L
        }
        return out
    }

    fun initialPacket(
        keys: InitialKeys,
        dcid: ByteArray,
        scid: ByteArray,
        pn: Long,
        frames: ByteArray,
        size: Int
    ): ByteArray {
        val room = size - initialHeaderOverhead(dcid.size, scid.size) - TAG_SIZE
        if (room < frames.size || room < 4) {
            throw MimicException("mimic: Initial packet of $size B has no room for ${frames.size} B of frames")
        }
        val padded = ByteArray(room)
        System.arraycopy(frames, 0, padded, 0, frames.size)
        val hdr = buildInitialHeader(dcid, scid, 1 + padded.size + TAG_SIZE, pn)
        val pkt = keys.seal(hdr, 1, pn, padded)
        if (pkt.size != size) throw MimicException("mimic: Initial packet size mismatch")
        return pkt
    }

    data class OpenedFlight(
        val stream: ByteArray,
        val hdrDCID: ByteArray,
        val hdrSCID: ByteArray,
        val largest: Long
    )

    fun openInitial(
        datagrams: List<ByteArray>,
        dcid: ByteArray?,
        pickServer: Boolean
    ): OpenedFlight {
        val cs = CryptoStream()
        var keys: InitialKeys? = null
        var hdrDCID = ByteArray(0)
        var hdrSCID = ByteArray(0)
        var largest = 0L

        for (d in datagrams) {
            var off = 0
            while (off < d.size) {
                val h = parseInitialHeader(d, off, d.size)
                if (keys == null) {
                    hdrDCID = h.dcid
                    hdrSCID = h.scid
                    val secrets = deriveInitialSecrets(dcid ?: h.dcid)
                    keys = if (pickServer) secrets.server else secrets.client
                }
                val opened = keys.open(d, off, h.end, h.pnOffset, -1L)
                if (opened.pn > largest) largest = opened.pn
                val frames = parseFrames(opened.payload)
                for (f in frames) {
                    if (f.type == FRAME_CRYPTO) {
                        cs.add(f.offset, f.data)
                    }
                }
                off += h.end
            }
        }
        return OpenedFlight(cs.contiguous(), hdrDCID, hdrSCID, largest)
    }
}

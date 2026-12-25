// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mimic

import com.theslugger.tsubasa.crypto.TsubasaCrypto
import java.io.ByteArrayOutputStream
import kotlin.random.Random

class MimicException(message: String) : Exception(message)

data class TLSExtension(val type: Int, val data: ByteArray)

data class KeyShareEntry(val group: Int, val key: ByteArray)

class ClientHello(
    val version: Int,
    val random: ByteArray,
    val sessionID: ByteArray,
    val cipherSuites: IntArray,
    val compression: ByteArray,
    val extensions: List<TLSExtension>
) {
    fun extension(t: Int): ByteArray? = extensions.firstOrNull { it.type == t }?.data

    fun serverName(): String {
        val d = extension(ChromeTemplates.EXT_SERVER_NAME) ?: return ""
        val r = ByteCursor(d)
        val list = ByteCursor(r.vec16())
        while (list.remaining > 0 && !list.bad) {
            val kind = list.u8()
            val name = list.vec16()
            if (kind == 0 && !list.bad) {
                return String(name, Charsets.UTF_8)
            }
        }
        return ""
    }

    fun keyShares(): List<KeyShareEntry> {
        val d = extension(ChromeTemplates.EXT_KEY_SHARE) ?: return emptyList()
        val r = ByteCursor(d)
        val list = ByteCursor(r.vec16())
        val out = ArrayList<KeyShareEntry>()
        while (list.remaining > 0) {
            val g = list.u16()
            val k = list.vec16()
            if (list.bad) return emptyList()
            out.add(KeyShareEntry(g, k))
        }
        return out
    }

    fun supportedVersions(): IntArray {
        val d = extension(ChromeTemplates.EXT_SUPPORTED_VERSIONS) ?: return IntArray(0)
        if (d.isEmpty() || (d[0].toInt() and 0xFF) != d.size - 1 || (d.size - 1) % 2 != 0) {
            return IntArray(0)
        }
        val count = (d.size - 1) / 2
        return IntArray(count) { i ->
            ((d[1 + 2 * i].toInt() and 0xFF) shl 8) or (d[2 + 2 * i].toInt() and 0xFF)
        }
    }

    fun marshal(): ByteArray {
        val body = ByteArrayOutputStream(2048)
        writeBE16(body, version)
        body.write(random)
        body.write(sessionID.size and 0xFF)
        body.write(sessionID)
        writeBE16(body, 2 * cipherSuites.size)
        for (s in cipherSuites) writeBE16(body, s)
        body.write(compression.size and 0xFF)
        body.write(compression)

        val exts = ByteArrayOutputStream(1800)
        for (e in extensions) {
            writeBE16(exts, e.type)
            writeBE16(exts, e.data.size)
            exts.write(e.data)
        }
        val extsBytes = exts.toByteArray()
        writeBE16(body, extsBytes.size)
        body.write(extsBytes)

        val bodyBytes = body.toByteArray()
        val out = ByteArray(4 + bodyBytes.size)
        out[0] = 1
        out[1] = (bodyBytes.size ushr 16).toByte()
        out[2] = (bodyBytes.size ushr 8).toByte()
        out[3] = bodyBytes.size.toByte()
        System.arraycopy(bodyBytes, 0, out, 4, bodyBytes.size)
        return out
    }

    companion object {
        fun parse(b: ByteArray): Pair<ClientHello, Int> {
            if (b.size < 4 || b[0] != 1.toByte()) {
                throw MimicException("mimic: malformed ClientHello")
            }
            val n = ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
            if (n > b.size - 4) {
                throw MimicException("mimic: malformed ClientHello")
            }
            val r = ByteCursor(b, 4, 4 + n)
            val version = r.u16()
            val random = r.bytes(32)
            val sessionID = r.vec8()
            val suitesRaw = r.vec16()
            val compression = r.vec8()
            val extsRaw = r.vec16()
            if (r.bad || r.remaining != 0 || suitesRaw.size % 2 != 0) {
                throw MimicException("mimic: malformed ClientHello")
            }
            val suites = IntArray(suitesRaw.size / 2) { i ->
                ((suitesRaw[2 * i].toInt() and 0xFF) shl 8) or (suitesRaw[2 * i + 1].toInt() and 0xFF)
            }
            val er = ByteCursor(extsRaw)
            val exts = ArrayList<TLSExtension>()
            while (er.remaining > 0) {
                val t = er.u16()
                val d = er.vec16()
                if (er.bad) throw MimicException("mimic: malformed ClientHello")
                exts.add(TLSExtension(t, d))
            }
            return ClientHello(version, random, sessionID, suites, compression, exts) to (4 + n)
        }
    }
}

class ServerHello(
    val random: ByteArray,
    val sessionID: ByteArray,
    val suite: Int,
    val extensions: List<TLSExtension>
) {
    fun extension(t: Int): ByteArray? = extensions.firstOrNull { it.type == t }?.data

    fun selectedVersion(): Int? {
        val d = extension(ChromeTemplates.EXT_SUPPORTED_VERSIONS) ?: return null
        if (d.size != 2) return null
        return ((d[0].toInt() and 0xFF) shl 8) or (d[1].toInt() and 0xFF)
    }

    fun serverKeyShare(): KeyShareEntry? {
        val d = extension(ChromeTemplates.EXT_KEY_SHARE) ?: return null
        if (d.size < 4) return null
        val len = ((d[2].toInt() and 0xFF) shl 8) or (d[3].toInt() and 0xFF)
        if (len != d.size - 4) return null
        val group = ((d[0].toInt() and 0xFF) shl 8) or (d[1].toInt() and 0xFF)
        return KeyShareEntry(group, d.copyOfRange(4, d.size))
    }

    fun marshal(): ByteArray {
        val body = ByteArrayOutputStream(1200)
        writeBE16(body, ChromeTemplates.LEGACY_VERSION)
        body.write(random)
        body.write(sessionID.size and 0xFF)
        body.write(sessionID)
        writeBE16(body, suite)
        body.write(0) // legacy_compression_method

        val exts = ByteArrayOutputStream(1150)
        for (e in extensions) {
            writeBE16(exts, e.type)
            writeBE16(exts, e.data.size)
            exts.write(e.data)
        }
        val extsBytes = exts.toByteArray()
        writeBE16(body, extsBytes.size)
        body.write(extsBytes)

        val bodyBytes = body.toByteArray()
        val out = ByteArray(4 + bodyBytes.size)
        out[0] = 2
        out[1] = (bodyBytes.size ushr 16).toByte()
        out[2] = (bodyBytes.size ushr 8).toByte()
        out[3] = bodyBytes.size.toByte()
        System.arraycopy(bodyBytes, 0, out, 4, bodyBytes.size)
        return out
    }

    companion object {
        private val HRR_RANDOM = byteArrayOf(
            0xcf.toByte(), 0x21, 0xad.toByte(), 0x74, 0xe5.toByte(), 0x9a.toByte(), 0x61, 0x11,
            0xbe.toByte(), 0x1d, 0x8c.toByte(), 0x02, 0x1e, 0x65, 0xb8.toByte(), 0x91.toByte(),
            0xc2.toByte(), 0xa2.toByte(), 0x11, 0x16, 0x7a, 0xbb.toByte(), 0x8c.toByte(), 0x5e,
            0x07, 0x9e.toByte(), 0x09, 0xe2.toByte(), 0xc8.toByte(), 0xa8.toByte(), 0x33, 0x9c.toByte()
        )

        fun build(
            random: ByteArray,
            sessionID: ByteArray,
            suite: Int,
            group: Int,
            keyExchange: ByteArray,
            ticket: Boolean = false
        ): ByteArray {
            if (!ChromeTemplates.isTLS13Suite(suite)) {
                throw MimicException("mimic: suite 0x%04x is not a TLS 1.3 suite".format(suite))
            }
            ChromeTemplates.checkShare(group, keyExchange, fromClient = false)
            if (random.size != 32 || random.contentEquals(HRR_RANDOM)) {
                throw MimicException("mimic: invalid ServerHello random or HelloRetryRequest")
            }
            val verData = byteArrayOf(
                (ChromeTemplates.VERSION_TLS13 ushr 8).toByte(),
                ChromeTemplates.VERSION_TLS13.toByte()
            )
            val ksData = ByteArray(4 + keyExchange.size)
            ksData[0] = (group ushr 8).toByte()
            ksData[1] = group.toByte()
            ksData[2] = (keyExchange.size ushr 8).toByte()
            ksData[3] = keyExchange.size.toByte()
            System.arraycopy(keyExchange, 0, ksData, 4, keyExchange.size)
            val exts = ArrayList<TLSExtension>(3)
            exts.add(TLSExtension(ChromeTemplates.EXT_SUPPORTED_VERSIONS, verData))
            exts.add(TLSExtension(ChromeTemplates.EXT_KEY_SHARE, ksData))
            if (ticket) {
                exts.add(TLSExtension(ChromeTemplates.EXT_PRE_SHARED_KEY, byteArrayOf(0, 0)))
            }
            val sh = ServerHello(
                random = random.copyOf(),
                sessionID = sessionID.copyOf(),
                suite = suite,
                extensions = exts
            )
            return sh.marshal()
        }

        fun parse(b: ByteArray): Pair<ServerHello, Int> {
            if (b.size < 4 || b[0] != 2.toByte()) {
                throw MimicException("mimic: malformed ServerHello")
            }
            val n = ((b[1].toInt() and 0xFF) shl 16) or
                ((b[2].toInt() and 0xFF) shl 8) or
                (b[3].toInt() and 0xFF)
            if (n > b.size - 4) {
                throw MimicException("mimic: malformed ServerHello")
            }
            val r = ByteCursor(b, 4, 4 + n)
            val ver = r.u16()
            val rnd = r.bytes(32)
            val sid = r.vec8()
            val suite = r.u16()
            val comp = r.u8()
            val extsRaw = r.vec16()
            if (r.bad || r.remaining != 0 || ver != ChromeTemplates.LEGACY_VERSION || comp != 0) {
                throw MimicException("mimic: malformed ServerHello")
            }
            if (rnd.contentEquals(HRR_RANDOM)) {
                throw MimicException("mimic: HelloRetryRequest not accepted")
            }
            val er = ByteCursor(extsRaw)
            val exts = ArrayList<TLSExtension>()
            while (er.remaining > 0) {
                val t = er.u16()
                val d = er.vec16()
                if (er.bad) throw MimicException("mimic: malformed ServerHello")
                exts.add(TLSExtension(t, d))
            }
            return ServerHello(rnd, sid, suite, exts) to (4 + n)
        }
    }
}

class ClientHelloFill(
    val random: ByteArray, // 32 bytes
    val sessionID: ByteArray = ByteArray(0),
    val serverName: String,
    val hybridKey: ByteArray,
    val x25519Key: ByteArray,
    val quicParams: ByteArray = ByteArray(0),
    val echPayload: ByteArray,
    val ticket: ByteArray? = null,
    val early: Boolean = false
)

/**
 * Captured browser ClientHello template matching Go `internal/mimic/template.go`.
 */
class ClientHelloTemplate private constructor(
    private val version: Int,
    val sessionIDLen: Int,
    private val cipherSuites: IntArray,
    private val compression: ByteArray,
    private val exts: List<TmplExt>,
    val hybridGroup: Int,
    val hybridKeyLen: Int,
    val x25519KeyLen: Int,
    private val reservedKey: ByteArray?
) {
    private enum class SlotKind { NONE, KEY_SHARE, SNI, QUIC_PARAMS, ECH }

    private enum class ReservedUse {
        NONE, SUITE, GROUP, VERSION, SIG_ALG, EXT_FIRST, EXT_LAST
    }

    private class TmplExt(
        val type: Int,
        val slot: SlotKind,
        val fixed: ByteArray,
        val reservedAt: IntArray,
        val reserved: ReservedUse,
        val pin: Int // -1 first, +1 last, 0 free
    )

    fun build(fill: ClientHelloFill, rng: Random = Random.Default): ByteArray {
        if (fill.random.size != 32) throw MimicException("mimic: Random must be 32 bytes")
        if (fill.hybridKey.size != hybridKeyLen) throw MimicException("mimic: HybridKey length mismatch")
        if (fill.sessionID.size != sessionIDLen) throw MimicException("mimic: SessionID length mismatch")
        if (fill.x25519Key.size != x25519KeyLen) throw MimicException("mimic: X25519Key length mismatch")
        return buildWith(fill, drawOrder(rng), drawReserved(rng), rng)
    }

    internal fun buildWith(fill: ClientHelloFill, order: IntArray, rv: IntArray, rng: Random = Random.Default): ByteArray {
        val suites = cipherSuites.copyOf()
        for (i in suites.indices) {
            if (ChromeTemplates.isGREASE(suites[i])) {
                suites[i] = rv[ReservedUse.SUITE.ordinal]
            }
        }
        val outExts = ArrayList<TLSExtension>(order.size + 2)
        for (idx in order) {
            val te = exts[idx]
            var typ = te.type
            var body = te.fixed
            when (te.slot) {
                SlotKind.SNI -> body = buildSNI(fill.serverName)
                SlotKind.KEY_SHARE -> body = buildKeyShare(fill, rv[ReservedUse.GROUP.ordinal])
                SlotKind.QUIC_PARAMS -> body = fill.quicParams
                SlotKind.ECH -> body = fill.echPayload
                SlotKind.NONE -> {
                    if (te.pin != 0) {
                        typ = rv[te.reserved.ordinal]
                    }
                    if (te.reservedAt.isNotEmpty()) {
                        body = body.copyOf()
                        val v = rv[te.reserved.ordinal]
                        for (at in te.reservedAt) {
                            body[at] = (v ushr 8).toByte()
                            body[at + 1] = v.toByte()
                        }
                    }
                }
            }
            outExts.add(TLSExtension(typ, body))
        }
        if (fill.early) {
            val pos = rng.nextInt(outExts.size + 1)
            outExts.add(pos, TLSExtension(ChromeTemplates.EXT_EARLY_DATA, ByteArray(0)))
        }
        if (fill.ticket != null) {
            outExts.add(TLSExtension(ChromeTemplates.EXT_PRE_SHARED_KEY, ChromeTemplates.offerTicket(fill.ticket)))
        }
        return ClientHello(version, fill.random, fill.sessionID, suites, compression, outExts).marshal()
    }

    private fun drawOrder(rng: Random): IntArray {
        val first = ArrayList<Int>()
        val free = ArrayList<Int>()
        val last = ArrayList<Int>()
        val psk = ArrayList<Int>()
        for (i in exts.indices) {
            val e = exts[i]
            when {
                e.type == ChromeTemplates.EXT_PRE_SHARED_KEY -> psk.add(i)
                e.pin < 0 -> first.add(i)
                e.pin > 0 -> last.add(i)
                else -> free.add(i)
            }
        }
        for (i in free.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = free[i]; free[i] = free[j]; free[j] = tmp
        }
        val out = IntArray(first.size + free.size + last.size + psk.size)
        var pos = 0
        for (x in first) out[pos++] = x
        for (x in free) out[pos++] = x
        for (x in last) out[pos++] = x
        for (x in psk) out[pos++] = x
        return out
    }

    private fun drawReserved(rng: Random): IntArray {
        val v = IntArray(ReservedUse.entries.size)
        for (i in v.indices) {
            val b = (rng.nextInt(16) shl 4) or 0x0a
            v[i] = (b shl 8) or b
        }
        if (v[ReservedUse.EXT_LAST.ordinal] == v[ReservedUse.EXT_FIRST.ordinal]) {
            v[ReservedUse.EXT_LAST.ordinal] = v[ReservedUse.EXT_LAST.ordinal] xor 0x1010
        }
        return v
    }

    private fun buildSNI(name: String): ByteArray {
        val nameBytes = name.toByteArray(Charsets.UTF_8)
        val entryLen = 1 + 2 + nameBytes.size
        val out = ByteArray(2 + entryLen)
        out[0] = (entryLen ushr 8).toByte()
        out[1] = entryLen.toByte()
        out[2] = 0 // host_name
        out[3] = (nameBytes.size ushr 8).toByte()
        out[4] = nameBytes.size.toByte()
        System.arraycopy(nameBytes, 0, out, 5, nameBytes.size)
        return out
    }

    private fun buildKeyShare(fill: ClientHelloFill, reservedGroup: Int): ByteArray {
        val list = ByteArrayOutputStream(1300)
        fun add(group: Int, key: ByteArray) {
            writeBE16(list, group)
            writeBE16(list, key.size)
            list.write(key)
        }
        if (reservedKey != null) {
            add(reservedGroup, reservedKey)
        }
        add(hybridGroup, fill.hybridKey)
        if (x25519KeyLen > 0) {
            add(ChromeTemplates.GROUP_X25519, fill.x25519Key)
        }
        val lb = list.toByteArray()
        val out = ByteArray(2 + lb.size)
        out[0] = (lb.size ushr 8).toByte()
        out[1] = lb.size.toByte()
        System.arraycopy(lb, 0, out, 2, lb.size)
        return out
    }

    companion object {
        fun parse(raw: ByteArray): ClientHelloTemplate {
            val (h, n) = ClientHello.parse(raw)
            if (n != raw.size) throw MimicException("mimic: trailing bytes after ClientHello")
            var hybridGroup = 0
            var hybridLen = 0
            var x25519Len = 0
            var reservedKey: ByteArray? = null
            for ((i, ks) in h.keyShares().withIndex()) {
                when {
                    ks.group == ChromeTemplates.GROUP_X25519_MLKEM768 -> {
                        hybridGroup = ks.group
                        hybridLen = ks.key.size
                    }
                    ks.group == ChromeTemplates.GROUP_X25519 -> {
                        x25519Len = ks.key.size
                    }
                    ChromeTemplates.isGREASE(ks.group) && i == 0 -> {
                        reservedKey = ks.key.copyOf()
                    }
                    else -> throw MimicException("mimic: unsupported key share in template")
                }
            }
            if (hybridGroup == 0) throw MimicException("mimic: captured ClientHello has no hybrid key share")

            val exts = ArrayList<TmplExt>(h.extensions.size)
            for ((i, e) in h.extensions.withIndex()) {
                val slot: SlotKind
                var fixed = ByteArray(0)
                var reservedAt = IntArray(0)
                var reserved = ReservedUse.NONE
                var pin = 0
                when {
                    e.type == ChromeTemplates.EXT_KEY_SHARE -> slot = SlotKind.KEY_SHARE
                    e.type == ChromeTemplates.EXT_SERVER_NAME -> slot = SlotKind.SNI
                    e.type == ChromeTemplates.EXT_QUIC_TRANSPORT_PARAMS -> slot = SlotKind.QUIC_PARAMS
                    e.type == ChromeTemplates.EXT_ENCRYPTED_CLIENT_HELLO -> slot = SlotKind.ECH
                    ChromeTemplates.isGREASE(e.type) -> {
                        slot = SlotKind.NONE
                        fixed = e.data.copyOf()
                        when (i) {
                            0 -> { reserved = ReservedUse.EXT_FIRST; pin = -1 }
                            h.extensions.lastIndex -> { reserved = ReservedUse.EXT_LAST; pin = 1 }
                            else -> throw MimicException("mimic: GREASE extension neither first nor last")
                        }
                    }
                    else -> {
                        slot = SlotKind.NONE
                        fixed = e.data.copyOf()
                        when (e.type) {
                            ChromeTemplates.EXT_SUPPORTED_GROUPS -> {
                                reserved = ReservedUse.GROUP
                                reservedAt = reservedIn(e.data, 2)
                            }
                            ChromeTemplates.EXT_SUPPORTED_VERSIONS -> {
                                reserved = ReservedUse.VERSION
                                reservedAt = reservedIn(e.data, 1)
                            }
                            ChromeTemplates.EXT_SIGNATURE_ALGORITHMS -> {
                                reserved = ReservedUse.SIG_ALG
                                reservedAt = reservedIn(e.data, 2)
                            }
                        }
                    }
                }
                exts.add(TmplExt(e.type, slot, fixed, reservedAt, reserved, pin))
            }
            return ClientHelloTemplate(
                version = h.version,
                sessionIDLen = h.sessionID.size,
                cipherSuites = h.cipherSuites.copyOf(),
                compression = h.compression.copyOf(),
                exts = exts,
                hybridGroup = hybridGroup,
                hybridKeyLen = hybridLen,
                x25519KeyLen = x25519Len,
                reservedKey = reservedKey
            )
        }

        private fun reservedIn(body: ByteArray, from: Int): IntArray {
            val list = ArrayList<Int>()
            var i = from
            while (i + 1 < body.size) {
                val v = ((body[i].toInt() and 0xFF) shl 8) or (body[i + 1].toInt() and 0xFF)
                if (ChromeTemplates.isGREASE(v)) list.add(i)
                i += 2
            }
            return list.toIntArray()
        }
    }
}

/**
 * Chrome 158 QUIC & TLS 1.3 ClientHello templates, transport parameters, ECH framing,
 * and ServerHello validation matching `third_party/tsubasa/internal/mimic/`.
 */
object ChromeTemplates {
    const val EXT_SERVER_NAME = 0
    const val EXT_SUPPORTED_GROUPS = 10
    const val EXT_SIGNATURE_ALGORITHMS = 13
    const val EXT_ALPN = 16
    const val EXT_PADDING = 21
    const val EXT_PRE_SHARED_KEY = 41
    const val EXT_EARLY_DATA = 42
    const val EXT_SUPPORTED_VERSIONS = 43
    const val EXT_KEY_SHARE = 51
    const val EXT_QUIC_TRANSPORT_PARAMS = 57
    const val EXT_ENCRYPTED_CLIENT_HELLO = 0xfe0d

    const val GROUP_X25519 = 0x001d
    const val GROUP_X25519_MLKEM768 = 0x11ec

    const val SUITE_AES128_GCM_SHA256 = 0x1301
    const val SUITE_AES256_GCM_SHA384 = 0x1302
    const val SUITE_CHACHA20_POLY1305_SHA256 = 0x1303

    const val VERSION_TLS13 = 0x0304
    const val LEGACY_VERSION = 0x0303

    const val X25519_SHARE_LEN = 32
    const val HYBRID_CLIENT_SHARE_LEN = TsubasaCrypto.HYBRID_KEM_KEY_SIZE + X25519_SHARE_LEN // 1216
    const val HYBRID_SERVER_SHARE_LEN = TsubasaCrypto.HYBRID_KEM_CIPHER_SIZE + X25519_SHARE_LEN // 1120

    private const val PARAM_VERSION_INFO = 0x11L
    private const val CHROME_GREASE_MAX_LEN = 15

    // Exact Chrome 158 QUIC ClientHello capture (`chrome/quic_clienthello_158.hex`, 1913 bytes)
    internal const val QUIC_CLIENTHELLO_158_HEX =
        "01000775030373960b15ebf21754e5ea06260d71534322987ff1fb6f9430353d67ac3670b9dd00000613011302130301000746001000050003026833000a000a000811ec001d00170018002b0003020304ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f44cd00050003026833001b0003020002003304ea04e811ec04c071e2c3b6393a78b229fa5176da4918857262c97733ca3c8902ecb7fd5118c05aaef32b1f79f97f851375e5e1a2c535b115cbb82b3b1fba66263ae6cf089a382ddb9495018e99c0b7b87b011a33926df1632ef09eefd60bcf864f5446874b618de20208494035c9a64b60647a2accac1a77725d5cc4f43cb8001c2c2bd13cec879d63b8ae3665c423c0a413e73ef8322434c15c5dd5702ba67d0f422e9da61931121111a834de402565a50cf6456381e227a77033bb59bb04fc52f19b1b2596b80cc6c3236cc9e37b69aaa82787ba81856594d01c9f2f0902e7da40bf82c4e15aba81e9202b870349938cc174c7d1620ba7f0059ec59e30a68186f1566c8c95e68a9746181aca170875a52894019f524c67d1791bd01b53b7ea338c2833c1fa1d6026244f035046f886003299cf30c92db3261976973e3711ec5bcc26053c2aca18e5ca0f77f71e709a12848868a75c457ef9705ab0c92a16490969024e46b3f6595b7c78af1cf1adaea2550a949b688674820687ab3cb2e0b74579e554696a36fd03519d528d25f385d0339066f820f727a42e18b2365bb2878334c55aafdc31ce1ec5532e500681d85b3c4ba6c3a14478546cbd25103a178a376cb2dc1b0e658a7bfafa4c00344a8684cd43f654edcc311bc4a4363032a9ac6ff1a52101086217f1cc061259d22552a0164efe8241fa2c28e0c18dac3584ff91506561b8c356ab80601d71f19617a312f31a4328d269d7b3c52f3c462259a06bc56c72d81f2534c805363e5cf605de3734c7e48c8183c2f4a18b1f878585696d3a9c31a85b7babb18705c25383f58b18176428daac0507a8c73aa67abb8cbbb1126bb6b85b113898a83a1353c120f491b011193a3212619a981f591f2bd001eb3984b86c62e6ac9ece16987428acc568725b92649ce070309b6af5abcc7f1a0adc447ddecc81410731fa848a2bf9a1a682b8dac4984b8c266ddba120f8c8c20394c8844a9a2c68fba59b14e738f03b558ee47977561c57e186c2155d485752d82567bf636525e0c7dda730a9a69f4986226c19018969a9677b0e3dc3cfc3aa278437c524c67d9dca4822479246dc17a8faa49a88240457674a2728e5a7325c57c35ff31067a87d0b4601f494855664b225624f397c8390f1363c45c986d612f3921bba650a7ecb1041f33688a82a56679ead054d6acac94e442c44d23008d894d191534fc663de40c8f961700b18c552b8c631fc1d1f58c34d5277811490d953c1b26b73dc228b8ba317085b070ea7283a70291eb7236306a3b6b29f33310f98f835e7c383a7f2802e3614de970a57f1135da06bbde70d205964b4703c0b03982871951b22af8f547e953164fa434e5b30538494873864607bc330066a1ce0b825a4caccfcf45a1d002c19247c9ab7bbcb9c38fee156bb7769892592285637e00b0646e8ad60693f84d332b90150b6b9aa3280b7d36105d0d912a20c664e759a4e69a5954267482c649a46a15106907b790016682af9a341bf8160e159647b0a0bda8a45c7380bdd361e0de34bd42873165296cb3850390502e150bde862a1db596b73f88783a88f19d6cc6c36c9d7b727c68338dff5c85cf1195edbc5c7d97786944a8182ac94884d078c89dcdfc01e15d19b9a509eee40017f8b843b75ead8deb3a7e20c936da544c903b2c1999257799cd1dd748024cc94a63398a4fe55698529ac34943d001d0020e5ad63857fbdc763a7bafd1b91febc64bd39f9db0bbf6e3fdb07cd2e0746ef6a002d000201010039005a09024067050480600000110c00000001000000018a0a2afa080240640f00040480f000000604806000000104800075307128044f524947c6b47e9df7ef7f9c0a19a61ee6e3936d903dbe030245c0070480600000200480010000000d00140012040308040401050308050501080606010201fe0d00da00000100012400202f54522531af45642e3d76d4c24bb5e0509167fbfda419421de73a2f94ac8a7700b024006e3a9451b6d386e77d377de0148b5fbc2b349d79eb0ade29f432f76f5435204ec9747fe0051c37d9e8136edd16fa33d97577729a0fecfce208aadecc6ede9e75cc62ce479d7902b4272a357ab8b30d534bae81282d5218d801449d0298c2f41b8f4b4dd123c0841a9b5cd49fbab6fe1cbcb9afa48d7215ef5a39c0c7207c05589be0e9be75d150ee6b639f5107e12ac0ebbf3420f715ae2450387346bc8a703b9cf37bf6deb741b96bc0dbd59b510000000e000c000009612e6578616d706c65"

    // Exact Chrome 158 TLS ClientHello capture (`chrome/tls_clienthello_158.hex`, 1912 bytes)
    internal const val TLS_CLIENTHELLO_158_HEX =
        "010007740303cdb69d88efd4471b4e8baba525a38b0485cf45ccab625629b08ca5dc4487436a202d5e231e8b31c49af6a9b14c9dbd6de1b908516f4ef6c388a95fe5b6819256d100208a8a130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f00350100070b5a5a000000120000ff01000100001b000302000200050005010000000044cd0005000302683200230000fe0d00ba00000100012a0020c47aae61fac308d2d5925158d2c80ce4a75629e071e214008a388321e256bb650090c1ba1b053cac7a2dc2b22d8bce59abdb11b1414b1190ba6a89214e0cb818bd63da84d681d16ba9935ac31664eb7edad02579d45ee4ec853e2759f6aa56bc89c46eb3e1062759f3718ce5c8e03aec960929844d33e7eee990615c98f33d10277ddfd8747dd36ef4fa00657732cd697ff55dc53f4643efcc102814f1d787539376110e222a2f96734c8dd51de6e0f7c5e0002d00020101003304ef04edeaea00010011ec04c056308a7db238de060f3bd3134d290e573ba9e1f276a9b2accde9c7894207ac85897920b07c5b5f93d0441c777fd4754a8c323ddf1b41b79c870e5a75899581205c7b65e13ae5513eb62a388b559ff095c191986b68820eb4834640b120e320b2ff0768bc4589bb38427482c755eab73bf709093a41bcdb2f8ebcc291a2022e1b9dce910fd3013c53a890e5168726cc8cf0f9bdd63355956124900a789867543b666e8fb114cc295a12764ecbc8caded7377036a145bc911c3c60aef93e7a591b8806b3188c4225050fe8608652320139c55d432712c846b09fc45cfa3bca6ff7171d794f1b169861b0af136997334721c2f0cc84a1ced10b5162576ee1866aa44301d467a46a1a2cc75aa131fc1983b732cc82a1199603bc870de6996c8dfb9362c89fc1014afe9a02a06460b1c16ea5f61026084837944e894599d46c099ac1036c00aef77ca5875105f665c3f821055a97b97067afdb460f0d276f9f94c2bc190158ab6eabc32aa44928df50178e574be0d51b8a743f32b065af345149413f1c776893594c9f6a9eac57b5c88b7beb80982a7cbc90d9604362a256ebb4334239f29cb87f721acf5aa5519a911a3271d1e6583b33ca05277450a65762309908a21243f42bddd73bb7259193095fc81c9235e73e96e11c2e9b00e1525c826ac035778fc4b0a1f6399514671498653cf64110ce448ddef866bbb41c0d4c90aca489fa9c83c1dcc64fc69aa0c097c48bcc01fc3c0f7044de91a38d70b719698e97978c4ed44e89bb15ca434ecf2097fdc250991828c380ab3387cf2147494b17a1509c8c5a796ada228116c952d963876072b439c444020761472b2b44029807a276031c60bd51c43677189742115b6634ea87795880a6596a93eb9cc14d287ac33bcfa3944fd3d937f61519c0d2a4c04a8b8866a8b7e7435271972d7098bec8030ab61e951c8cbe351baf22393e53cb6f2a01c4273ab5259a12da83d74a7a5f60ab5b892457a242464b9284eb4f4112138218cc1e938bf68116c7da84cb33b0e3a30ceb1b8731058d1ed22bf668608a3c78823510b9063a56949a76f54e02381faa491248a89696c9106cfb052bba399588aae49ab46c2b3370c8c56b5a14b530cb14f7670616455b5671e9d96571cab7d50aca3287139f2875cd3293f7fbbaef9631d3f63b6d67af9446b99c2465c52a0fb223ab403c731f01611aab505e2b0d356bc1c955aaf74530a8740765a4b975325b3aa5a6b4dc08d4fcace1e94be37890c8fb7e31fa8fb23053da69b876529d9ec96d5dda79f964045d5298d2d20602333b1c489cd4117eb2f7a59c1c430d512f7c4a8ccb2c4edf56cc6cc353e92bcd45ba39c1a6ca1e0ab432d09a8945c048cb44cf115f1eb00d40d80e9e698c8acb5735ccae4a126e11953e7a5a5e566aca41f47ded2aa454e3058e693d9323a7b6fab8c86482e80b060dcab3e4752b917954b1b7acce732b71cb9b465931d3612331050d6a5b5b31ebac0930775ae88ae451114dc651de44af1871ae927584aaa6c60ff262af4a927209155ad42d29c0cec8b51450f70e95d899cf25cd72e93439ca4c401c581258c1ba964bc534186c1498e0677ee3a270e311042cf4aa19842167f8f7e4a9454c0893f9f8d67b9941a39123e519d943f8946ebf13706341bc4943065e76296c4a79ac8002888837ceb3fab7143b64351b8111589ba254ab0308001d0020fcafb4080c6dfd9f3bf0d6e7c03dc9ca9ba0722247963fd5dc6ddb1d6c4db60f002b0007060a0a03040303000a000c000aeaea11ec001d001700180010000e000c02683208687474702f312e31000b00020100000d001a00183a3a09040905090604030804040105030805050108060601ca3400ba00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f0000000e000c000009612e6578616d706c65001700009a9a000100"

    val chromeQUICRaw: ByteArray by lazy { decodeHex(QUIC_CLIENTHELLO_158_HEX) }
    val chromeTLSRaw: ByteArray by lazy { decodeHex(TLS_CLIENTHELLO_158_HEX) }

    val chromeQUIC: ClientHelloTemplate by lazy { ClientHelloTemplate.parse(chromeQUICRaw) }
    val chromeTLS: ClientHelloTemplate by lazy { ClientHelloTemplate.parse(chromeTLSRaw) }

    private val fixedChromeParams: List<Pair<Long, ByteArray>> = listOf(
        0x01L to byteArrayOf(0x80.toByte(), 0x00, 0x75, 0x30),
        0x03L to byteArrayOf(0x45, 0xc0.toByte()),
        0x04L to byteArrayOf(0x80.toByte(), 0xf0.toByte(), 0x00, 0x00),
        0x05L to byteArrayOf(0x80.toByte(), 0x60, 0x00, 0x00),
        0x06L to byteArrayOf(0x80.toByte(), 0x60, 0x00, 0x00),
        0x07L to byteArrayOf(0x80.toByte(), 0x60, 0x00, 0x00),
        0x08L to byteArrayOf(0x40, 0x64),
        0x09L to byteArrayOf(0x40, 0x67),
        0x0fL to ByteArray(0),
        0x20L to byteArrayOf(0x80.toByte(), 0x01, 0x00, 0x00),
        0x3128L to "ORIG".toByteArray(Charsets.US_ASCII)
    )

    fun isGREASE(v: Int): Boolean = ((v and 0x0f0f) == 0x0a0a) && ((v ushr 8) == (v and 0xff))

    fun isTLS13Suite(s: Int): Boolean =
        s == SUITE_AES128_GCM_SHA256 || s == SUITE_AES256_GCM_SHA384 || s == SUITE_CHACHA20_POLY1305_SHA256

    fun tlsFinishedLen(suite: Int): Int =
        if (suite == SUITE_AES256_GCM_SHA384) 4 + 48 + 1 + 16 else 4 + 32 + 1 + 16

    fun checkShare(group: Int, key: ByteArray, fromClient: Boolean) {
        when (group) {
            GROUP_X25519_MLKEM768 -> {
                val want = if (fromClient) HYBRID_CLIENT_SHARE_LEN else HYBRID_SERVER_SHARE_LEN
                if (key.size != want) {
                    throw MimicException("mimic: X25519MLKEM768 share ${key.size} B, want $want")
                }
            }
            GROUP_X25519 -> {
                if (key.size != X25519_SHARE_LEN) {
                    throw MimicException("mimic: X25519 share ${key.size} B, want $X25519_SHARE_LEN")
                }
            }
            else -> throw MimicException("mimic: unsupported group 0x%04x".format(group))
        }
    }

    fun checkServerHello(ch: ClientHello, sh: ServerHello) {
        if (!sh.sessionID.contentEquals(ch.sessionID)) {
            throw MimicException("mimic: ServerHello does not echo session id")
        }
        if (!ch.cipherSuites.contains(sh.suite)) {
            throw MimicException("mimic: ServerHello chose unoffered suite 0x%04x".format(sh.suite))
        }
        if (sh.selectedVersion() != VERSION_TLS13) {
            throw MimicException("mimic: ServerHello does not select TLS 1.3")
        }
        if (!ch.supportedVersions().contains(VERSION_TLS13)) {
            throw MimicException("mimic: ClientHello does not offer TLS 1.3")
        }
        val ks = sh.serverKeyShare() ?: throw MimicException("mimic: ServerHello has no key share")
        if (ch.keyShares().none { it.group == ks.group }) {
            throw MimicException("mimic: ServerHello group 0x%04x not offered".format(ks.group))
        }
        checkShare(ks.group, ks.key, fromClient = false)
        val seen = HashSet<Int>()
        for (e in sh.extensions) {
            if (!seen.add(e.type)) {
                throw MimicException("mimic: ServerHello repeats extension ${e.type}")
            }
            if (ch.extension(e.type) == null) {
                throw MimicException("mimic: ServerHello carries unoffered extension ${e.type}")
            }
        }
    }

    /**
     * Returns `(ticketLen, tokenLen)` a returning browser offers for `name`
     * matching `internal/mimic/carrier.go:givenBefore`.
     */
    fun givenBefore(name: String): Pair<Int, Int> {
        val lower = name.trim().lowercase()
        for (domain in listOf("google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com")) {
            if (lower == domain || lower.endsWith(".$domain")) {
                return (416 + name.length) to 70
            }
        }
        return 192 to 0
    }

    /** Builds a TLS 1.3 `pre_shared_key` extension body offering one ticket (`template.go:offerTicket`). */
    fun offerTicket(ticket: ByteArray): ByteArray {
        val age = TsubasaCrypto.randomBytes(4)
        val binder = TsubasaCrypto.randomBytes(32)
        val out = ByteArrayOutputStream(2 + 2 + ticket.size + 4 + 2 + 1 + 32)
        writeBE16(out, 2 + ticket.size + age.size)
        writeBE16(out, ticket.size)
        out.write(ticket)
        out.write(age)
        writeBE16(out, 1 + binder.size)
        out.write(binder.size)
        out.write(binder)
        return out.toByteArray()
    }

    /** Outer GREASE `encrypted_client_hello` body matching Go `echBody`. */
    fun echBody(config: Byte, enc: ByteArray, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(1 + 2 + 2 + 1 + 2 + enc.size + 2 + payload.size)
        out.write(0) // outer
        writeBE16(out, 0x0001)
        writeBE16(out, 0x0001)
        out.write(config.toInt() and 0xFF)
        writeBE16(out, enc.size)
        out.write(enc)
        writeBE16(out, payload.size)
        out.write(payload)
        return out.toByteArray()
    }

    fun parseECHBody(b: ByteArray): ByteArray? {
        val r = ByteCursor(b)
        if (r.u8() != 0) return null
        r.u16()
        r.u16()
        r.u8()
        r.vec16() // enc
        val payload = r.vec16()
        if (r.bad || r.remaining != 0) return null
        return payload
    }

    /** Chrome 158 `quic_transport_parameters` extension body matching Go `ChromeTransportParams`. */
    fun chromeTransportParams(rng: Random = Random.Default): ByteArray {
        val params = ArrayList<Pair<Long, ByteArray>>(fixedChromeParams.size + 2)
        params.addAll(fixedChromeParams)

        val grease = 0x0a0a0a0a or (rng.nextInt() and 0xf0f0f0f0.toInt())
        val vi = ByteArray(12)
        putBE32(vi, 0, 1)
        if (rng.nextInt(2) == 0) {
            putBE32(vi, 4, 1)
            putBE32(vi, 8, grease)
        } else {
            putBE32(vi, 4, grease)
            putBE32(vi, 8, 1)
        }
        params.add(PARAM_VERSION_INFO to vi)

        val maxN = ((1L shl 62) - 1L - 27L) / 31L
        val nVal = rng.nextLong(0L, maxN + 1L)
        val greaseId = 31L * nVal + 27L
        val greaseVal = ByteArray(rng.nextInt(CHROME_GREASE_MAX_LEN + 1))
        for (i in greaseVal.indices) greaseVal[i] = rng.nextInt(256).toByte()
        params.add(greaseId to greaseVal)

        for (i in params.size - 1 downTo 1) {
            val j = rng.nextInt(i + 1)
            val tmp = params[i]; params[i] = params[j]; params[j] = tmp
        }

        val out = ByteArrayOutputStream(128)
        for ((id, value) in params) {
            QUICInitial.appendVarint(out, id, 0)
            QUICInitial.appendVarint(out, value.size.toLong(), 0)
            out.write(value)
        }
        return out.toByteArray()
    }

    internal fun decodeHex(hex: String): ByteArray {
        val s = hex.trim()
        require(s.length % 2 == 0)
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(s[2 * i], 16)
            val lo = Character.digit(s[2 * i + 1], 16)
            require(hi >= 0 && lo >= 0)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}

internal class ByteCursor(
    private val b: ByteArray,
    private var off: Int = 0,
    private val end: Int = b.size
) {
    var bad: Boolean = false
        private set

    val remaining: Int get() = end - off

    fun bytes(n: Int): ByteArray {
        if (bad || n < 0 || n > end - off) {
            bad = true
            return ByteArray(0)
        }
        val out = b.copyOfRange(off, off + n)
        off += n
        return out
    }

    fun u8(): Int {
        if (bad || off >= end) {
            bad = true
            return 0
        }
        return b[off++].toInt() and 0xFF
    }

    fun u16(): Int {
        if (bad || end - off < 2) {
            bad = true
            return 0
        }
        val v = ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)
        off += 2
        return v
    }

    fun vec8(): ByteArray = bytes(u8())
    fun vec16(): ByteArray = bytes(u16())
}

internal fun writeBE16(out: ByteArrayOutputStream, v: Int) {
    out.write((v ushr 8) and 0xFF)
    out.write(v and 0xFF)
}

internal fun putBE32(b: ByteArray, off: Int, v: Int) {
    b[off] = (v ushr 24).toByte()
    b[off + 1] = (v ushr 16).toByte()
    b[off + 2] = (v ushr 8).toByte()
    b[off + 3] = v.toByte()
}

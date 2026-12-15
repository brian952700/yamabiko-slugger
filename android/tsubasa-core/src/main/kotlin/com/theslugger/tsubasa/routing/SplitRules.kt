package com.theslugger.tsubasa.routing

import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class IPv4CIDR(
    val network: Long,   // unsigned 32-bit in lower 32 bits (host order)
    val prefixLen: Int
) {
    val mask: Long = if (prefixLen <= 0) 0L else (0xFFFF_FFFFL shl (32 - prefixLen)) and 0xFFFF_FFFFL
    val start: Long = network and mask
    val end: Long = start or (mask.inv() and 0xFFFF_FFFFL)

    val addressString: String get() = SplitRules.formatIPv4(start)
    val cidrString: String get() = "$addressString/$prefixLen"

    fun toInetAddress(): InetAddress = InetAddress.getByAddress(
        byteArrayOf(
            ((start ushr 24) and 0xFF).toByte(),
            ((start ushr 16) and 0xFF).toByte(),
            ((start ushr 8) and 0xFF).toByte(),
            (start and 0xFF).toByte()
        )
    )
}

/**
 * Pure Kotlin rule-mode IPv4 CIDR (Loyalsoldier/geoip IPIP + operator merged)
 * and direct-domain matcher with hot-reload & remote refresh support, 1:1 parity with Swift `SplitRules`.
 */
object SplitRules {
    val domesticDNSServers: List<String> = listOf("223.5.5.5", "119.29.29.29")
    val ruleUpdateURLs: List<String> = listOf(
        "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/cn.txt",
        "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt"
    )

    private class TableSnapshot(
        val allCIDRs: List<IPv4CIDR>,
        val starts: LongArray,
        val ends: LongArray,
        val version: String,
        val packedBase64: String
    )

    private val lock = ReentrantLock()
    @Volatile
    private var snapshot: TableSnapshot = loadBundledSnapshot()

    private val directDomains: HashSet<String> by lazy {
        HashSet<String>(SplitRuleData.directDomainSuffixes.size * 2).apply {
            for (d in SplitRuleData.directDomainSuffixes) add(d.lowercase())
        }
    }

    val ruleVersion: String get() = snapshot.version
    val cidrCount: Int get() = snapshot.allCIDRs.size
    val allCIDRs: List<IPv4CIDR> get() = snapshot.allCIDRs
    val currentPackedBase64: String get() = snapshot.packedBase64

    private fun loadBundledSnapshot(): TableSnapshot {
        val sb = StringBuilder(SplitRuleData.packedCIDRChunks.sumOf { it.length })
        for (c in SplitRuleData.packedCIDRChunks) sb.append(c)
        val b64 = sb.toString()
        val list = decodePackedBase64(b64)
        return TableSnapshot(
            allCIDRs = list,
            starts = LongArray(list.size) { list[it].start },
            ends = LongArray(list.size) { list[it].end },
            version = SplitRuleData.RULE_VERSION,
            packedBase64 = b64
        )
    }

    private fun decodePackedBase64(b64: String): List<IPv4CIDR> {
        val raw = try { Base64.getDecoder().decode(b64) } catch (_: Exception) { return emptyList() }
        val count = raw.size / 5
        val list = ArrayList<IPv4CIDR>(count)
        for (i in 0 until count) {
            val off = i * 5
            val ip = ((raw[off].toLong() and 0xFF) shl 24) or
                ((raw[off + 1].toLong() and 0xFF) shl 16) or
                ((raw[off + 2].toLong() and 0xFF) shl 8) or
                (raw[off + 3].toLong() and 0xFF)
            val prefix = raw[off + 4].toInt() and 0xFF
            list.add(IPv4CIDR(ip, prefix))
        }
        return list
    }

    /** Hot-reloads the IPv4 CIDR table from a verified packed Base64 blob. */
    fun applyPackedBase64(b64: String, version: String): Int? {
        val cidrs = decodePackedBase64(b64)
        if (cidrs.size < 2000 || cidrs.size > 25000) return null
        val sorted = cidrs.sortedBy { it.start }
        val ver = version.ifBlank { todayISO() }
        val next = TableSnapshot(
            allCIDRs = sorted,
            starts = LongArray(sorted.size) { sorted[it].start },
            ends = LongArray(sorted.size) { sorted[it].end },
            version = ver,
            packedBase64 = b64
        )
        lock.withLock { snapshot = next }
        return sorted.size
    }

    fun parseAndPackCIDRText(text: String): Pair<String, Int>? {
        val cidrs = ArrayList<IPv4CIDR>(4500)
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.contains(':')) continue
            val slash = line.indexOf('/')
            if (slash <= 0) continue
            val ip = parseIPv4HostOrder(line.substring(0, slash)) ?: continue
            val pref = line.substring(slash + 1).toIntOrNull() ?: continue
            if (pref !in 1..32) continue
            cidrs.add(IPv4CIDR(ip, pref))
        }
        if (cidrs.size < 2000 || cidrs.size > 25000) return null
        cidrs.sortBy { it.start }
        val raw = ByteArray(cidrs.size * 5)
        for (i in cidrs.indices) {
            val c = cidrs[i]
            val off = i * 5
            raw[off] = ((c.start ushr 24) and 0xFF).toByte()
            raw[off + 1] = ((c.start ushr 16) and 0xFF).toByte()
            raw[off + 2] = ((c.start ushr 8) and 0xFF).toByte()
            raw[off + 3] = (c.start and 0xFF).toByte()
            raw[off + 4] = c.prefixLen.toByte()
        }
        return Base64.getEncoder().encodeToString(raw) to cidrs.size
    }

    data class RefreshResult(val version: String, val count: Int, val packedBase64: String)

    /** Blocking remote fetch from CDN mirror / GitHub Raw; call off main thread. */
    fun refreshFromRemoteBlocking(): RefreshResult {
        var lastErr: Exception? = null
        for (urlStr in ruleUpdateURLs) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 10_000
                    readTimeout = 15_000
                    setRequestProperty("User-Agent", "Yamabiko/2.0")
                }
                if (conn.responseCode != 200) continue
                val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                val (b64, _) = parseAndPackCIDRText(text) ?: continue
                val ver = todayISO()
                val applied = applyPackedBase64(b64, ver) ?: continue
                return RefreshResult(ver, applied, b64)
            } catch (e: Exception) {
                lastErr = e
            } finally {
                conn?.disconnect()
            }
        }
        throw lastErr ?: IllegalStateException("规则拉取失败，请检查网络")
    }

    /** O(log n) binary search against all merged IPv4 CIDRs (~50 ns). */
    fun isDirectPublicIPv4(hostIP: Long): Boolean {
        val ip = hostIP and 0xFFFF_FFFFL
        if (isLocalOrPrivateIPv4(ip)) return false
        val snap = snapshot
        val s = snap.starts
        val e = snap.ends
        var lo = 0
        var hi = s.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            when {
                ip < s[mid] -> hi = mid - 1
                ip > e[mid] -> lo = mid + 1
                else -> return true
            }
        }
        return false
    }

    fun isDirectDomain(rawHost: String): Boolean {
        var s = rawHost.trim().lowercase()
        while (s.endsWith('.')) s = s.dropLast(1)
        if (s.isEmpty()) return false
        val set = directDomains
        if (set.contains(s)) return true
        var idx = 0
        while (true) {
            val dot = s.indexOf('.', idx)
            if (dot < 0 || dot + 1 >= s.length) break
            val suffix = s.substring(dot + 1)
            if (set.contains(suffix)) return true
            idx = dot + 1
        }
        return false
    }

    /** Zero-false-positive subset of bypass CIDRs with `prefixLen <= maxPrefixLen`, always including domestic DNS /32s. */
    fun bypassCIDRs(maxPrefixLen: Int = 32): List<IPv4CIDR> {
        val base = snapshot.allCIDRs
        val out = if (maxPrefixLen >= 32) {
            base.toMutableList()
        } else {
            base.filter { it.prefixLen <= maxPrefixLen }.toMutableList()
        }
        for (dns in domesticDNSServers) {
            val ip = parseIPv4HostOrder(dns) ?: continue
            if (out.none { ip in it.start..it.end }) {
                out.add(IPv4CIDR(ip, 32))
            }
        }
        return out
    }

    /** Exact IPv4 CIDR complement `0.0.0.0/0 \ excluded` for Android API 26–32. */
    fun complementCIDRs(excluded: List<IPv4CIDR>): List<IPv4CIDR> {
        if (excluded.isEmpty()) return listOf(IPv4CIDR(0L, 0))
        val sorted = excluded.sortedBy { it.start }
        val merged = ArrayList<Pair<Long, Long>>(sorted.size)
        for (c in sorted) {
            if (merged.isEmpty() || c.start > merged.last().second + 1L) {
                merged.add(c.start to c.end)
            } else if (c.end > merged.last().second) {
                merged[merged.lastIndex] = merged.last().first to c.end
            }
        }
        val out = ArrayList<IPv4CIDR>(merged.size * 2)
        var cursor = 0L
        val maxIP = 0xFFFF_FFFFL
        for ((s, e) in merged) {
            if (cursor < s) appendRangeAsCIDRs(cursor, s - 1L, out)
            if (e >= maxIP) return out
            cursor = e + 1L
        }
        if (cursor <= maxIP) appendRangeAsCIDRs(cursor, maxIP, out)
        return out
    }

    private fun appendRangeAsCIDRs(from: Long, to: Long, out: MutableList<IPv4CIDR>) {
        var cur = from
        while (cur <= to) {
            val maxSizeByAlign = if (cur == 0L) 32 else java.lang.Long.numberOfTrailingZeros(cur)
            val remaining = to - cur + 1L
            val maxSizeByRem = 63 - java.lang.Long.numberOfLeadingZeros(remaining)
            val blockBits = minOf(maxSizeByAlign, maxSizeByRem)
            val prefix = 32 - blockBits
            out.add(IPv4CIDR(cur, prefix))
            cur += (1L shl blockBits)
        }
    }

    fun virtualDNSIP(tunAddrCIDR: String): String {
        val parts = tunAddrCIDR.split("/")
        val localIPStr = parts.firstOrNull()?.takeIf { it.isNotBlank() } ?: "10.9.0.42"
        val prefix = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(8, 30) ?: 24
        val localIP = parseIPv4HostOrder(localIPStr) ?: return "10.9.0.254"
        val mask = (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
        val net = localIP and mask
        val bcast = net or (mask.inv() and 0xFFFF_FFFFL)
        val cand = bcast - 1L
        return if (cand != localIP && cand != (net or 1L)) formatIPv4(cand) else formatIPv4(bcast - 2L)
    }

    fun isLocalOrPrivateIPv4(ip: Long): Boolean {
        val a = (ip ushr 24) and 0xFF
        val b = (ip ushr 16) and 0xFF
        if (a == 0L || a == 127L) return true
        if (a == 10L) return true
        if (a == 172L && b in 16L..31L) return true
        if (a == 192L && b == 168L) return true
        if (a == 169L && b == 254L) return true
        if (a == 100L && b in 64L..127L) return true
        if (a == 198L && (b == 18L || b == 19L)) return true
        if (a >= 224L) return true
        return false
    }

    fun parseIPv4HostOrder(s: String): Long? {
        val parts = s.trim().split(".")
        if (parts.size != 4) return null
        var acc = 0L
        for (p in parts) {
            val v = p.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            acc = (acc shl 8) or v.toLong()
        }
        return acc
    }

    fun formatIPv4(ip: Long): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    private fun todayISO(): String = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
}

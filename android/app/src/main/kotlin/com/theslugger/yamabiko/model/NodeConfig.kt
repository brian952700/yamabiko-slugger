package com.theslugger.yamabiko.model

import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.TunnelConfig
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import java.util.Locale
import kotlin.math.ceil
import kotlin.math.roundToInt
import kotlin.random.Random

@Serializable
data class NodeConfig(
    val id: String = "node-${System.nanoTime()}",
    val name: String = "",
    val server: String = "",
    val password: String = "",
    @SerialName("tun_addr") val tunAddr: String = "",
    @SerialName("tun_mtu") val tunMTU: Int = 1280,
    val transport: String = "auto",
    @SerialName("tcp_sni") val tcpSNI: String = "",
    @SerialName("tcp_insecure") val tcpInsecure: Boolean = false,
    @SerialName("port_hop") val portHop: String = "15000-15999",
    @SerialName("port_hop_interval") val portHopInterval: String = "120s",
    val paths: Int = 4,
    @SerialName("obfs_enabled") val obfsEnabled: Boolean = true,
    @SerialName("obfs_prefix") val obfsPrefix: String = "quic",
    val look: String = "",
    @SerialName("look_name") val lookName: String = "",
    @SerialName("pq_enabled") val pqEnabled: Boolean = true,
    @SerialName("faketcp_port") val fakeTCPPort: String = "",
    @SerialName("fec_enabled") val fecEnabled: Boolean = true,
    @SerialName("fec_gen") val fecGen: Int = 16,
    @SerialName("fec_min") val fecMin: Int = 0,
    @SerialName("fec_target") val fecTarget: Double = 0.001,
    @SerialName("fec_harq") val fecHARQ: Boolean = true,
    val reorder: Boolean = true,
    val keepalive: String = "15s",
    val dns: List<String> = listOf("1.1.1.1", "8.8.8.8"),
    val also: List<String> = emptyList()
) {
    val isMimicMode: Boolean
        get() = look.equals("quic", ignoreCase = true) || look.equals("tls", ignoreCase = true)

    val effectiveCoverDomain: String
        get() = lookName.trim().ifEmpty { tcpSNI.trim() }

    val usesFakeTCPFallbackOnAndroid: Boolean
        get() = transport.equals("faketcp", ignoreCase = true) ||
            transport.equals("faketcp-auto", ignoreCase = true) ||
            fakeTCPPort.isNotBlank()

    val obfsDisplayName: String
        get() = when (look.trim().lowercase()) {
            "quic" -> "QUIC 浏览器拟态 (Chrome)"
            "tls" -> "TLS 浏览器拟态 (Chrome)"
            else -> when (obfsPrefix.lowercase()) {
                "quic" -> "QUIC 伪装"
                "dtls" -> "DTLS 伪装"
                "tls" -> "TLS 伪装"
                "none", "plain" -> "随机流"
                else -> "QUIC 伪装"
            }
        }

    val obfsShortName: String
        get() = when (look.trim().lowercase()) {
            "quic" -> "Chrome QUIC"
            "tls" -> "Chrome TLS"
            else -> when (obfsPrefix.lowercase()) {
                "quic" -> "QUIC"
                "dtls" -> "DTLS"
                "tls" -> "TLS"
                "none", "plain" -> "随机流"
                else -> "QUIC"
            }
        }

    override fun toString(): String =
        "NodeConfig(id=$id, name=$name, server=$server, password=***, tunAddr=$tunAddr, " +
            "tunMTU=$tunMTU, transport=$transport, tcpSNI=$tcpSNI, tcpInsecure=$tcpInsecure, " +
            "portHop=$portHop, portHopInterval=$portHopInterval, paths=$paths, " +
            "obfsEnabled=$obfsEnabled, obfsPrefix=$obfsPrefix, look=$look, lookName=$lookName, " +
            "pqEnabled=$pqEnabled, fakeTCPPort=$fakeTCPPort, fecEnabled=$fecEnabled, " +
            "fecGen=$fecGen, fecMin=$fecMin, fecTarget=$fecTarget, fecHARQ=$fecHARQ, " +
            "reorder=$reorder, keepalive=$keepalive, dns=$dns, also=$also)"

    /** Lossless `tsubasa://` share URI interoperable across iOS, macOS, Windows, and Android Yamabiko clients. */
    val shareURI: String
        get() {
            val ep = ServerEndpoint.parse(server)
            val hostPart = if (ep != null) {
                if (ep.host.contains(":")) "[${ep.host}]:${ep.port}" else "${ep.host}:${ep.port}"
            } else server
            val userPart = if (password.isNotEmpty()) "${URLEncoder.encode(password, "UTF-8").replace("+", "%20")}@" else ""
            val params = ArrayList<String>()
            val effLook = look.trim().lowercase()
            if (effLook == "quic" || effLook == "tls") {
                params.add("look=$effLook")
                val cover = effectiveCoverDomain
                if (cover.isNotEmpty()) params.add("sni=${URLEncoder.encode(cover, "UTF-8")}")
            } else {
                if (obfsEnabled) {
                    val p = obfsPrefix.ifEmpty { "quic" }.lowercase()
                    params.add("obfs=$p")
                }
                val sni = tcpSNI.trim()
                if (sni.isNotEmpty()) params.add("sni=${URLEncoder.encode(sni, "UTF-8")}")
            }
            val tr = transport.lowercase()
            if (tr == "tcp" || tr == "udp" || tr == "faketcp" || tr == "faketcp-auto") {
                params.add("transport=$tr")
            }
            val hop = portHop.trim()
            if (hop.isNotEmpty()) params.add("hop=${URLEncoder.encode(hop, "UTF-8")}")
            val ft = fakeTCPPort.trim()
            if (ft.isNotEmpty()) params.add("faketcp=${URLEncoder.encode(ft, "UTF-8")}")
            val tun = tunAddr.trim()
            if (tun.isNotEmpty()) params.add("tun=${URLEncoder.encode(tun, "UTF-8")}")
            val cleanAlso = also.map { it.trim() }.filter { it.isNotEmpty() }
            if (cleanAlso.isNotEmpty()) params.add("also=${URLEncoder.encode(cleanAlso.joinToString(","), "UTF-8")}")
            if (paths in 1..8 && paths != 4) params.add("paths=$paths")
            if (!pqEnabled && effLook.isEmpty()) params.add("pq=0")
            val query = if (params.isEmpty()) "" else "?${params.joinToString("&")}"
            val frag = if (name.isNotEmpty()) "#${URLEncoder.encode(name, "UTF-8").replace("+", "%20")}" else ""
            return "tsubasa://$userPart$hostPart$query$frag"
        }

    fun toTunnelConfig(
        pskHex: String,
        deviceTunAddr: String,
        routingPolicy: RoutingPolicy = RoutingPolicy.RULE,
        allowHTTP3: Boolean = false
    ): TunnelConfig {
        val rawTun = tunAddr.trim()
        val effTun = if (rawTun.isEmpty()) {
            deviceTunAddr.ifEmpty { "10.9.0.42/24" }
        } else {
            resolveSubnetTunAddr(rawTun, fallbackDeviceTun = deviceTunAddr)
        }
        val effLook = look.trim().lowercase()
        val effLookName = effectiveCoverDomain
        // Non-root Android VpnService lacks CAP_NET_RAW for Fake-TCP -> map gracefully to TCP/TLS or auto.
        val rawTr = transport.trim().lowercase().ifEmpty { "auto" }
        val effTransport = when (rawTr) {
            "faketcp" -> "tcp"
            "faketcp-auto" -> "auto"
            else -> rawTr
        }
        return TunnelConfig(
            name = name.ifEmpty { server },
            server = server,
            pskHex = pskHex,
            tunAddr = effTun,
            tunMTU = if (tunMTU in 1200..1500) tunMTU else 1280,
            transport = effTransport,
            tcpSNI = if (effLook.isNotEmpty()) effLookName else tcpSNI,
            tcpInsecure = tcpInsecure,
            portHop = portHop,
            portHopInterval = portHopInterval.ifEmpty { "120s" },
            paths = paths.coerceIn(1, 8),
            obfsEnabled = if (effLook.isNotEmpty()) false else obfsEnabled,
            obfsPrefix = obfsPrefix.ifEmpty { "quic" },
            look = effLook,
            lookName = effLookName,
            pqEnabled = if (effLook.isNotEmpty()) true else pqEnabled,
            fecEnabled = fecEnabled,
            fecGen = if (fecGen > 0) fecGen else 16,
            fecMin = maxOf(0, fecMin),
            fecMax = 4,
            fecTarget = if (fecTarget > 0.0) fecTarget else 0.001,
            fecHARQ = fecHARQ,
            reorder = reorder,
            keepalive = keepalive.ifEmpty { "15s" },
            dns = dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") },
            maxWire = 1360,
            routingPolicy = routingPolicy.wireValue,
            allowHTTP3 = allowHTTP3,
            also = also.map { it.trim() }.filter { it.isNotEmpty() }
        )
    }

    companion object {
        fun emptyTemplate(): NodeConfig = NodeConfig(id = "node-${System.currentTimeMillis()}-${Random.nextInt(1000, 9999)}")

        /**
         * Matches upstream `yamabiko/internal/yamabiko/init.go:firstTunAddr`:
         * when an `ip=`/`tun=` CIDR has host bits == 0 (e.g. `10.9.0.0/24` emitted by `tsubasa-tun -multi -link`),
         * picks a valid random host address inside that prefix (or reuses `fallbackDeviceTun` when already in the same subnet)
         * instead of copying the `.0/24` network address verbatim.
         */
        fun resolveSubnetTunAddr(raw: String, fallbackDeviceTun: String = ""): String {
            val s = raw.trim()
            val slash = s.indexOf('/')
            if (slash <= 0) return s
            val ipStr = s.substring(0, slash).trim()
            val bits = s.substring(slash + 1).trim().toIntOrNull() ?: return s
            if (bits !in 8..29) return s
            val ip = parseIPv4HostOrder(ipStr) ?: return s
            val hostMask = (1L shl (32 - bits)) - 1L
            if ((ip and hostMask) != 0L) return s // already a concrete host address (e.g. 10.9.0.2/24)

            // If fallbackDeviceTun is a concrete host in the exact same subnet, reuse it.
            val fbSlash = fallbackDeviceTun.indexOf('/')
            if (fbSlash > 0) {
                val fbIp = parseIPv4HostOrder(fallbackDeviceTun.substring(0, fbSlash).trim())
                val fbBits = fallbackDeviceTun.substring(fbSlash + 1).trim().toIntOrNull()
                val netMask = hostMask.inv() and 0xFFFF_FFFFL
                if (fbIp != null && fbBits == bits && (fbIp and netMask) == ip && (fbIp and hostMask) != 0L && (fbIp and hostMask) != hostMask) {
                    return fallbackDeviceTun.trim()
                }
            }

            val size = 1L shl (32 - bits)
            val from = minOf(64L, size / 2L)
            val span = (size - 1L - from).toInt()
            if (span <= 0) return s
            val picked = (ip + from + Random.nextInt(span).toLong()) and 0xFFFF_FFFFL
            return "${(picked ushr 24) and 0xFF}.${(picked ushr 16) and 0xFF}.${(picked ushr 8) and 0xFF}.${picked and 0xFF}/$bits"
        }

        private fun parseIPv4HostOrder(s: String): Long? {
            val parts = s.split('.')
            if (parts.size != 4) return null
            var acc = 0L
            for (p in parts) {
                val n = p.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                acc = (acc shl 8) or n.toLong()
            }
            return acc
        }

        private fun decodePercent(s: String, plusAsSpace: Boolean = false): String {
            if (!s.contains('%') && (!plusAsSpace || !s.contains('+'))) return s
            val out = ByteArrayOutputStream(s.length)
            var i = 0
            while (i < s.length) {
                val c = s[i]
                if (c == '%' && i + 2 < s.length) {
                    val hi = Character.digit(s[i + 1], 16)
                    val lo = Character.digit(s[i + 2], 16)
                    if (hi >= 0 && lo >= 0) {
                        out.write((hi shl 4) or lo)
                        i += 3
                        continue
                    }
                } else if (plusAsSpace && c == '+') {
                    out.write(' '.code)
                    i += 1
                    continue
                }
                val bytes = c.toString().toByteArray(Charsets.UTF_8)
                out.write(bytes)
                i += 1
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        }

        fun parseImport(raw: String, customName: String = ""): NodeConfig {
            val s = raw.trim()
            if (s.isEmpty()) throw IllegalArgumentException("请输入 tsubasa:// 节点链接或 主机:端口")
            val n = emptyTemplate()

            if (s.lowercase().startsWith("tsubasa://")) {
                val afterScheme = s.substring("tsubasa://".length)
                val hashIdx = afterScheme.indexOf('#')
                val beforeFrag = if (hashIdx >= 0) afterScheme.substring(0, hashIdx) else afterScheme
                val fragName = if (hashIdx >= 0) decodePercent(afterScheme.substring(hashIdx + 1)).trim() else ""

                val qIdx = beforeFrag.indexOf('?')
                val authorityAndPath = if (qIdx >= 0) beforeFrag.substring(0, qIdx) else beforeFrag
                val queryStr = if (qIdx >= 0) beforeFrag.substring(qIdx + 1) else ""

                val slashIdx = authorityAndPath.indexOf('/')
                val authority = if (slashIdx >= 0) authorityAndPath.substring(0, slashIdx) else authorityAndPath
                val atIdx = authority.lastIndexOf('@')
                val pw = if (atIdx >= 0) decodePercent(authority.substring(0, atIdx)) else ""
                val hostPort = if (atIdx >= 0) authority.substring(atIdx + 1) else authority

                val ep = ServerEndpoint.parse(hostPort)
                    ?: throw IllegalArgumentException("无效的 tsubasa:// 链接，请检查主机与端口")
                val serverStr = if (ep.host.contains(":")) "[${ep.host}]:${ep.port}" else "${ep.host}:${ep.port}"

                var obfsEnabled = true
                var obfsPrefix = "quic"
                var look = ""
                var lookName = ""
                var pqEnabled = true
                var transport = "auto"
                var sni = ""
                var hop: String? = null
                var tunAddr = ""
                var sawIpParam = false
                var fakeTCPPort = ""
                var paths = 4
                val alsoList = ArrayList<String>()

                if (queryStr.isNotEmpty()) {
                    for (pair in queryStr.split('&')) {
                        if (pair.isEmpty()) continue
                        val eqIdx = pair.indexOf('=')
                        val k = decodePercent(if (eqIdx >= 0) pair.substring(0, eqIdx) else pair, plusAsSpace = true)
                            .trim().lowercase()
                        val v = if (eqIdx >= 0) decodePercent(pair.substring(eqIdx + 1), plusAsSpace = true).trim() else ""
                        when (k) {
                            "obfs" -> if (v.isNotEmpty()) {
                                obfsEnabled = true
                                obfsPrefix = v.lowercase()
                            }
                            "look" -> when (val lv = v.lowercase()) {
                                "quic", "tls" -> {
                                    look = lv
                                    obfsEnabled = false
                                }
                                "", "none", "off" -> look = ""
                                else -> throw IllegalArgumentException("不支持的 look 模式: $v（仅支持 quic 或 tls）")
                            }
                            "look_name", "lookname" -> if (v.isNotEmpty()) lookName = v
                            "pq" -> when (v.lowercase()) {
                                "0", "false", "off", "no" -> pqEnabled = false
                                "1", "true", "on", "yes" -> pqEnabled = true
                            }
                            "transport" -> if (v.isNotEmpty()) transport = v.lowercase()
                            "sni" -> if (v.isNotEmpty()) sni = v
                            "hop" -> hop = if (v.equals("none", true) || v.equals("off", true)) "" else v
                            "tun" -> if (v.isNotEmpty()) tunAddr = resolveSubnetTunAddr(v)
                            "ip" -> if (v.isNotEmpty()) {
                                tunAddr = resolveSubnetTunAddr(v)
                                sawIpParam = true
                            }
                            "also" -> if (v.isNotEmpty()) {
                                for (part in v.split(',')) {
                                    val trimmed = part.trim()
                                    if (trimmed.isNotEmpty() && !alsoList.contains(trimmed)) {
                                        alsoList.add(trimmed)
                                    }
                                }
                            }
                            "faketcp", "faketcp_port" -> if (v.isNotEmpty()) fakeTCPPort = v
                            "paths" -> v.toIntOrNull()?.let { if (it in 1..8) paths = it }
                        }
                    }
                }

                val resolvedLookName = lookName.ifEmpty { sni }
                if (look.isNotEmpty() && resolvedLookName.isEmpty()) {
                    throw IllegalArgumentException("启用 look=$look 必须指定伪装域名 sni=")
                }
                if (look.isNotEmpty()) {
                    obfsEnabled = false
                    pqEnabled = true
                }
                val finalHop = hop ?: if (look.isNotEmpty() || sawIpParam) "" else "15000-15999"

                val prefName = customName.trim()
                val finalName = when {
                    prefName.isNotEmpty() -> prefName
                    fragName.isNotEmpty() -> fragName
                    else -> ep.host
                }
                return n.copy(
                    name = finalName,
                    server = serverStr,
                    password = pw,
                    tunAddr = tunAddr,
                    transport = transport,
                    tcpSNI = sni.ifEmpty { if (look.isNotEmpty()) resolvedLookName else "" },
                    tcpInsecure = false,
                    portHop = finalHop,
                    paths = paths,
                    obfsEnabled = obfsEnabled,
                    obfsPrefix = obfsPrefix,
                    look = look,
                    lookName = if (look.isNotEmpty()) resolvedLookName else "",
                    pqEnabled = pqEnabled,
                    fakeTCPPort = fakeTCPPort,
                    also = alsoList
                )
            }

            val eq = s.indexOf('=')
            val serverStr: String
            val nameStr: String
            if (eq > 0) {
                nameStr = s.substring(0, eq).trim()
                serverStr = s.substring(eq + 1).trim()
            } else {
                serverStr = s
                val prefName = customName.trim()
                nameStr = prefName.ifEmpty { ServerEndpoint.parse(s)?.host ?: s }
            }
            if (ServerEndpoint.parse(serverStr) == null) {
                throw IllegalArgumentException("格式错误：需要包含 主机:端口")
            }
            return n.copy(name = nameStr, server = serverStr)
        }
    }
}

@Serializable
enum class RoutingPolicy(val wireValue: String, val title: String, val subtitle: String) {
    @SerialName("rule") RULE("rule", "规则模式", "智能分流本地直连与远端隧道流量"),
    @SerialName("global") GLOBAL("global", "全局模式", "所有公网流量均经隧道传输")
}

@Serializable
enum class AppearancePreference(val title: String) {
    @SerialName("system") SYSTEM("自动"),
    @SerialName("light") LIGHT("浅色"),
    @SerialName("dark") DARK("深色")
}

@Serializable
data class LookTheme(
    val line: Int = 0,
    val appearance: AppearancePreference = AppearancePreference.SYSTEM
)

@Serializable
data class AppConfig(
    @SerialName("active_id") val activeID: String = "",
    @SerialName("device_tun_addr") val deviceTunAddr: String = generateDeviceTunAddr(),
    @SerialName("routing_policy") val routingPolicy: RoutingPolicy = RoutingPolicy.RULE,
    @SerialName("bypass_common_apps") val bypassCommonApps: Boolean = true,
    @SerialName("custom_bypass_apps") val customBypassApps: List<String> = emptyList(),
    @SerialName("excluded_common_apps") val excludedCommonApps: List<String> = emptyList(),
    @SerialName("allow_http3") val allowHTTP3: Boolean = false,
    val nodes: List<NodeConfig> = emptyList(),
    val look: LookTheme = LookTheme()
) {
    val activeNode: NodeConfig?
        get() = nodes.firstOrNull { it.id == activeID } ?: nodes.firstOrNull()

    fun effectiveBypassPackages(preset: Set<String>): List<String> {
        if (routingPolicy != RoutingPolicy.RULE) return emptyList()
        val set = LinkedHashSet<String>()
        if (bypassCommonApps) {
            set.addAll(preset)
            set.removeAll(excludedCommonApps.toSet())
        }
        set.addAll(customBypassApps)
        return set.toList()
    }

    companion object {
        fun generateDeviceTunAddr(): String = "10.9.0.${Random.nextInt(16, 251)}/24"
    }
}

data class ShinkansenLine(
    val id: Int,
    val name: String,
    val kana: String,
    val lightHex: Long,
    val darkHex: Long
) {
    companion object {
        val all = listOf(
            ShinkansenLine(0, "Yamabiko", "やまびこ", 0xFF008803L, 0xFF30D158L),
            ShinkansenLine(1, "Tsubasa",  "つばさ",   0xFF6A3D9AL, 0xFFBF5AF2L),
            ShinkansenLine(2, "Hayabusa", "はやぶさ", 0xFF00866BL, 0xFF40C8E0L),
            ShinkansenLine(3, "Komachi",  "こまち",   0xFFC8102EL, 0xFFFF375FL),
            ShinkansenLine(4, "Kagayaki", "かがやき", 0xFF0071E3L, 0xFF0A84FFL),
            ShinkansenLine(5, "Toki",     "とき",     0xFFD9457AL, 0xFFFF6482L)
        )

        fun line(at: Int): ShinkansenLine = all.getOrElse(at) { all[0] }
    }
}

data class ScorecardSample(
    val timestampMs: Long,
    val rttMs: Double,
    val minRttMs: Double,
    val lossRatio: Double,
    val delivered: Long,
    val recovered: Long
)

data class ScorecardSummary(
    val modeText: String = "未连接",
    val rawLossPct: Double = 0.0,
    val maskedPct: Double = 0.0,
    val residualLossPct: Double = 0.0,
    val recoveredCount: Long = 0L,
    val score: Int = 100,
    val grade: String = "A",
    val verdict: String = "链路健康",
    val jitterMs: Double = 0.0,
    val hasSamples: Boolean = false
) {
    companion object {
        fun compute(samples: List<ScorecardSample>): ScorecardSummary {
            val first = samples.firstOrNull() ?: return ScorecardSummary()
            val last = samples.last()
            val avgLoss = samples.sumOf { it.lossRatio } / samples.size.toDouble()
            val dDel = maxOf(0L, last.delivered - first.delivered)
            val dRec = maxOf(0L, last.recovered - first.recovered)

            val masked: Double
            val modeText: String
            when {
                dDel >= 10L -> {
                    masked = minOf(1.0, dRec.toDouble() / dDel.toDouble())
                    modeText = "60s Δ${Formatters.compactCount(dRec)}/${Formatters.compactCount(dDel)}"
                }
                last.delivered > 0L -> {
                    masked = minOf(1.0, last.recovered.toDouble() / last.delivered.toDouble())
                    modeText = "累计 ${Formatters.compactCount(last.recovered)}/${Formatters.compactCount(last.delivered)}"
                }
                else -> {
                    masked = 0.0
                    modeText = "采样中…"
                }
            }

            val residual = maxOf(0.0, avgLoss - masked)
            val rtts = samples.map { it.rttMs }.filter { it > 0.0 }.sorted()
            val p95 = if (rtts.isEmpty()) last.rttMs else rtts[minOf(rtts.size - 1, (rtts.size * 0.95).toInt())]
            var winMin = last.minRttMs
            for (s in samples) {
                if (s.minRttMs > 0.0 && (winMin == 0.0 || s.minRttMs < winMin)) winMin = s.minRttMs
            }

            var scoreDouble = 100.0 - minOf(60.0, residual * 100.0 * 12.0)
            var jitter = 0.0
            if (winMin > 0.0 && p95 > winMin) {
                jitter = p95 - winMin
                scoreDouble -= minOf(25.0, (jitter / winMin) * 100.0 * 0.5)
            }
            val score = maxOf(0, scoreDouble.roundToInt())
            val (grade, verdict) = when {
                score >= 90 -> "A" to "链路健康"
                score >= 75 -> "B" to "链路良好"
                score >= 60 -> "C" to "链路可用"
                score >= 40 -> "D" to "链路降级"
                else -> "F" to "链路较差"
            }

            return ScorecardSummary(
                modeText = modeText,
                rawLossPct = avgLoss * 100.0,
                maskedPct = masked * 100.0,
                residualLossPct = residual * 100.0,
                recoveredCount = last.recovered,
                score = score,
                grade = grade,
                verdict = verdict,
                jitterMs = jitter,
                hasSamples = true
            )
        }
    }
}

data class ThroughputPoint(
    val timestampMs: Long,
    val downMbps: Double,
    val upMbps: Double
)

object Formatters {
    fun bytes(n: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        var v = maxOf(0L, n).toDouble()
        var i = 0
        while (v >= 1024.0 && i < units.lastIndex) {
            v /= 1024.0
            i++
        }
        return if (i == 0 || v >= 100.0) String.format(Locale.US, "%.0f %s", v, units[i])
        else String.format(Locale.US, "%.1f %s", v, units[i])
    }

    fun compactCount(n: Long): String {
        if (n < 10_000L) return n.toString()
        val d = n.toDouble()
        return when {
            d < 1_000_000.0 -> String.format(Locale.US, if (d >= 100_000.0) "%.0fK" else "%.1fK", d / 1_000.0)
            d < 1_000_000_000.0 -> String.format(Locale.US, if (d >= 100_000_000.0) "%.0fM" else "%.2fM", d / 1_000_000.0)
            else -> String.format(Locale.US, "%.2fB", d / 1_000_000_000.0)
        }
    }

    fun rtt(ms: Double): String = when {
        ms <= 0.0 -> "-- ms"
        ms >= 10_000.0 -> String.format(Locale.US, "%.1f s", ms / 1000.0)
        else -> "${ms.roundToInt()} ms"
    }

    fun duration(sec: Int): String {
        if (sec <= 0) return "--"
        val d = sec / 86400
        val h = (sec % 86400) / 3600
        val m = (sec % 3600) / 60
        val s = sec % 60
        return when {
            d > 0 -> "${d}d ${h}h"
            h > 0 -> "${h}h ${m}m"
            m > 0 -> "${m}m ${s}s"
            else -> "${s}s"
        }
    }

    fun speedMbps(mbps: Double): String = when {
        mbps < 0.001 -> "0 Kbps"
        mbps < 1.0 -> "${(mbps * 1000.0).roundToInt()} Kbps"
        mbps < 10.0 -> String.format(Locale.US, "%.2f Mbps", mbps)
        mbps < 100.0 -> String.format(Locale.US, "%.1f Mbps", mbps)
        else -> String.format(Locale.US, "%.0f Mbps", mbps)
    }

    fun niceCeiling(peak: Double): Double {
        val padded = maxOf(0.1, peak * 1.25)
        val steps = doubleArrayOf(0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0)
        for (s in steps) if (padded <= s) return s
        return ceil(padded / 100.0) * 100.0
    }

    fun axisSpeedLabel(mbps: Double): String = when {
        mbps <= 0.0001 -> "0"
        mbps < 1.0 -> "${(mbps * 1000.0).roundToInt()}K"
        mbps < 10.0 -> String.format(Locale.US, "%.1fM", mbps)
        else -> "${mbps.roundToInt()}M"
    }
}

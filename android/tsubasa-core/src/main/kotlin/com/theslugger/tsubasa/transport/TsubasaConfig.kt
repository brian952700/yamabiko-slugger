// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.transport

import com.theslugger.tsubasa.link.PathStat
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

@Serializable
data class TunnelConfig(
    val name: String = "",
    val server: String,
    @SerialName("psk_hex") val pskHex: String,
    @SerialName("tun_addr") val tunAddr: String = "10.9.0.42/24",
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
    @SerialName("fec_enabled") val fecEnabled: Boolean = true,
    @SerialName("fec_gen") val fecGen: Int = 16,
    @SerialName("fec_min") val fecMin: Int = 0,
    @SerialName("fec_max") val fecMax: Int = 4,
    @SerialName("fec_target") val fecTarget: Double = 0.001,
    @SerialName("fec_harq") val fecHARQ: Boolean = true,
    val reorder: Boolean = true,
    val keepalive: String = "15s",
    val dns: List<String> = listOf("1.1.1.1", "8.8.8.8"),
    @SerialName("max_wire") val maxWire: Int = 1360,
    @SerialName("routing_policy") val routingPolicy: String = "rule",
    @SerialName("allow_http3") val allowHTTP3: Boolean = false,
    val also: List<String> = emptyList()
) {
    val isRuleMode: Boolean get() = !routingPolicy.equals("global", ignoreCase = true)

    override fun toString(): String =
        "TunnelConfig(name=$name, server=$server, pskHex=***, tunAddr=$tunAddr, " +
            "tunMTU=$tunMTU, transport=$transport, tcpSNI=$tcpSNI, tcpInsecure=$tcpInsecure, " +
            "portHop=$portHop, portHopInterval=$portHopInterval, paths=$paths, " +
            "obfsEnabled=$obfsEnabled, obfsPrefix=$obfsPrefix, look=$look, lookName=$lookName, " +
            "pqEnabled=$pqEnabled, fecEnabled=$fecEnabled, " +
            "fecGen=$fecGen, fecMin=$fecMin, fecMax=$fecMax, fecTarget=$fecTarget, " +
            "fecHARQ=$fecHARQ, reorder=$reorder, keepalive=$keepalive, dns=$dns, " +
            "maxWire=$maxWire, routingPolicy=$routingPolicy, allowHTTP3=$allowHTTP3, also=$also)"
}

data class ServerEndpoint(val host: String, val port: Int) {
    companion object {
        fun parse(raw: String): ServerEndpoint? {
            val s = raw.trim()
            if (s.isEmpty()) return null
            if (s.startsWith("[")) {
                val close = s.indexOf(']')
                if (close < 0) return null
                val host = s.substring(1, close)
                val rest = s.substring(close + 1)
                if (!rest.startsWith(":")) return null
                val port = rest.substring(1).toIntOrNull() ?: return null
                return if (port in 1..65535) ServerEndpoint(host, port) else null
            }
            val colon = s.lastIndexOf(':')
            if (colon <= 0) return null
            val host = s.substring(0, colon)
            val port = s.substring(colon + 1).toIntOrNull() ?: return null
            return if (host.isNotEmpty() && port in 1..65535) ServerEndpoint(host, port) else null
        }

        /** Parses `host:port`, `[ipv6]:port`, or bare `host`/`[ipv6]` inheriting `defaultPort` (for `also=`). */
        fun parseWithDefaultPort(raw: String, defaultPort: Int): ServerEndpoint? {
            val s = raw.trim()
            if (s.isEmpty()) return null
            parse(s)?.let { return it }
            if (defaultPort !in 1..65535) return null
            if (s.startsWith("[") && s.endsWith("]")) {
                val host = s.substring(1, s.length - 1).trim()
                return if (host.isNotEmpty()) ServerEndpoint(host, defaultPort) else null
            }
            // Bare IPv6 address (contains multiple colons) or bare IPv4/hostname (no colon)
            val colonCount = s.count { it == ':' }
            if (colonCount == 0 || colonCount >= 2) {
                return ServerEndpoint(s, defaultPort)
            }
            return null
        }
    }
}

object ConfigParsers {
    fun decodeHex(hex: String): ByteArray? {
        val s = hex.trim()
        if (s.length % 2 != 0) return null
        val out = ByteArray(s.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(s[i * 2], 16)
            val lo = Character.digit(s[i * 2 + 1], 16)
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun parsePortRange(raw: String): IntRange? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        val parts = s.split("-")
        if (parts.size != 2) throw TsubasaEngineException("端口跳跃范围格式应为 起始端口-结束端口（如 15000-15999）")
        val lo = parts[0].trim().toIntOrNull()
        val hi = parts[1].trim().toIntOrNull()
        if (lo == null || hi == null || lo !in 1..65535 || hi !in lo..65535) {
            throw TsubasaEngineException("端口跳跃范围无效: $raw")
        }
        return lo..hi
    }

    fun parseDurationSeconds(raw: String, defaultSeconds: Double): Double {
        val s = raw.trim().lowercase()
        if (s.isEmpty()) return defaultSeconds
        if (s.endsWith("ms")) return s.dropLast(2).toDoubleOrNull()?.div(1000.0) ?: defaultSeconds
        if (s.endsWith("s")) return s.dropLast(1).toDoubleOrNull() ?: defaultSeconds
        if (s.endsWith("m")) return s.dropLast(1).toDoubleOrNull()?.times(60.0) ?: defaultSeconds
        if (s.endsWith("h")) return s.dropLast(1).toDoubleOrNull()?.times(3600.0) ?: defaultSeconds
        return s.toDoubleOrNull() ?: defaultSeconds
    }
}

@Serializable
data class TunnelStatsSnapshot(
    @SerialName("rtt_ms") val rttMs: Double = 0.0,
    @SerialName("min_rtt_ms") val minRttMs: Double = 0.0,
    @SerialName("btlbw_mbps") val btlBwMbps: Double = 0.0,
    @SerialName("loss_pct") val lossPct: Double = 0.0,
    @SerialName("max_wire") val maxWire: Int = 0,
    val delivered: Long = 0L,
    val recovered: Long = 0L,
    @SerialName("bytes_up") val bytesUp: Long = 0L,
    @SerialName("bytes_down") val bytesDown: Long = 0L,
    @SerialName("harq_nacks") val harqNacks: Long = 0L,
    @SerialName("harq_answered") val harqAnswered: Long = 0L
)

@Serializable
data class TelemetrySnapshot(
    val running: Boolean = false,
    val active: String = "",
    val transport: String = "",
    @SerialName("pq_secured") val pqSecured: Boolean = false,
    @SerialName("uptime_s") val uptimeSeconds: Int = 0,
    @SerialName("version") val engineVersion: String = TsubasaEngine.ENGINE_VERSION,
    val stats: TunnelStatsSnapshot = TunnelStatsSnapshot(),
    val paths: List<PathStat> = emptyList(),
    @SerialName("log_seq") val logSeq: Long = 0L,
    @SerialName("log_count") val logCount: Int = 0,
    @SerialName("log_cap") val logCap: Int = RingLogger.DEFAULT_CAPACITY
)

@Serializable
data class LogsSnapshot(
    val logs: List<String> = emptyList(),
    @SerialName("log_seq") val logSeq: Long = 0L,
    @SerialName("log_cap") val logCap: Int = RingLogger.DEFAULT_CAPACITY
)

class TsubasaEngineException(message: String, cause: Throwable? = null) : Exception(message, cause)

class RingLogger(
    val capacity: Int = DEFAULT_CAPACITY,
    private val sink: ((String) -> Unit)? = null
) {
    companion object {
        const val DEFAULT_CAPACITY = 120
        private const val MAX_LINE_LEN = 320
    }

    private val lock = ReentrantLock()
    private val buf = Array(maxOf(16, capacity)) { "" }
    private var head = 0
    private var count = 0
    private var seq = 0L
    private val fmt = ThreadLocal.withInitial { SimpleDateFormat("HH:mm:ss", Locale.US) }

    fun log(message: String) {
        val trimmed = message.trim()
        if (trimmed.isEmpty()) return
        sink?.invoke(trimmed)
        var line = "${fmt.get().format(Date())} $trimmed"
        if (line.length > MAX_LINE_LEN) line = line.substring(0, MAX_LINE_LEN) + "…"
        lock.withLock {
            buf[head] = line
            head = (head + 1) % buf.size
            if (count < buf.size) count += 1
            seq += 1L
        }
    }

    fun clear() = lock.withLock {
        head = 0
        count = 0
    }

    fun meta(): Triple<Int, Long, Int> = lock.withLock { Triple(count, seq, buf.size) }

    fun snapshot(): LogsSnapshot = lock.withLock {
        val out = ArrayList<String>(count)
        val start = (head - count + buf.size) % buf.size
        for (i in 0 until count) {
            out.add(buf[(start + i) % buf.size])
        }
        LogsSnapshot(out, seq, buf.size)
    }
}

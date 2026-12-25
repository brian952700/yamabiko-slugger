package com.theslugger.yamabiko.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import com.theslugger.tsubasa.crypto.TsubasaCryptoException
import com.theslugger.tsubasa.routing.IPv4CIDR
import com.theslugger.tsubasa.routing.LinkOnlyFilter
import com.theslugger.tsubasa.routing.PacketDNSInterceptor
import com.theslugger.tsubasa.routing.Refuser6
import com.theslugger.tsubasa.routing.SplitRules
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.yamabiko.MainActivity
import com.theslugger.yamabiko.R
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Pure Kotlin Android `VpnService` powered directly by `TsubasaEngine`:
 * - Rule Mode (`routing_policy=rule`): zero-false-positive GeoIP route bypass + per-app bypass + concurrent Smart-DNS
 * - Global Mode (`routing_policy=global`): full IPv4 tunnel + tunnel DNS
 * - Serialized start/stop executor for 1-tap seamless node switching without manual disconnect
 * - Active physical network tracking (`onAvailable` + `onLost` + `setUnderlyingNetworks`) for seamless Wi-Fi <-> 5G handoff
 */
class YamabikoVpnService : VpnService() {
    companion object {
        private const val TAG = "YamabikoVPN"
        private const val CHANNEL_ID = "yamabiko_vpn_channel"
        private const val NOTIF_ID = 1001

        const val ACTION_CONNECT = "com.theslugger.yamabiko.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.theslugger.yamabiko.ACTION_DISCONNECT"
        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_BYPASS_PACKAGES = "bypass_packages"

        private val json = Json { ignoreUnknownKeys = true }

        @Volatile
        var activeInstance: YamabikoVpnService? = null
            private set

        @Volatile
        private var uiForeground: Boolean = false

        fun setUiForeground(foreground: Boolean) {
            uiForeground = foreground
            activeInstance?.syncTelemetrySchedule()
        }

        fun start(context: Context, config: TunnelConfig, bypassPackages: List<String> = emptyList()) {
            val intent = Intent(context, YamabikoVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_CONFIG_JSON, json.encodeToString(config))
                putStringArrayListExtra(EXTRA_BYPASS_PACKAGES, ArrayList(bypassPackages))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, YamabikoVpnService::class.java).apply {
                action = ACTION_DISCONNECT
            }
            context.startService(intent)
        }
    }

    private val serviceExec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "yamabiko-vpn-ops").apply { isDaemon = true }
    }
    private val stopping = AtomicBoolean(false)
    private var engine: TsubasaEngine? = null
    private var dnsInterceptor: PacketDNSInterceptor? = null
    private val refuser6 = Refuser6()
    private var tunFd: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var writerThread: Thread? = null
    private val writeQueue = ArrayBlockingQueue<ByteArray>(1024)
    private var telemetryExec: ScheduledExecutorService? = null
    private var telemetryFuture: ScheduledFuture<*>? = null
    private val telemetryLock = ReentrantLock()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val physLock = ReentrantLock()
    private val activePhysicalNetworks = LinkedHashMap<Long, Network>()
    private var lastPreferredHandle: Long = -1L

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTING)
                serviceExec.execute {
                    stopTunnelInternal(null)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val raw = intent.getStringExtra(EXTRA_CONFIG_JSON)
                if (raw.isNullOrBlank()) {
                    TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, "缺少有效的隧道配置")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val cfg = try {
                    json.decodeFromString<TunnelConfig>(raw)
                } catch (e: Exception) {
                    TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, "配置解析失败: ${e.message}")
                    stopSelf()
                    return START_NOT_STICKY
                }
                val bypassPkgs = intent.getStringArrayListExtra(EXTRA_BYPASS_PACKAGES).orEmpty()
                promoteToForeground("正在连接 ${cfg.name.ifEmpty { cfg.server }}…")
                serviceExec.execute { startTunnelBlocking(cfg, bypassPkgs) }
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        super.onRevoke()
        serviceExec.execute {
            stopTunnelInternal(null)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    override fun onDestroy() {
        stopTunnelInternal(null)
        serviceExec.shutdownNow()
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    fun clearEngineLogs() {
        engine?.clearLogs()
        TunnelRuntime.clearLogsUi()
    }

    /**
     * Pauses the 1 Hz UI telemetry ticker while the app is backgrounded to avoid waking the CPU
     * during Doze, and resumes immediately (initialDelay=0) when the UI returns to the foreground.
     */
    internal fun syncTelemetrySchedule() {
        telemetryLock.withLock {
            val exec = telemetryExec
            val eng = engine
            if (!uiForeground || stopping.get() || exec == null || exec.isShutdown || eng == null) {
                telemetryFuture?.cancel(false)
                telemetryFuture = null
                return
            }
            if (telemetryFuture != null && telemetryFuture?.isCancelled == false) {
                return
            }
            telemetryFuture = try {
                exec.scheduleAtFixedRate({
                    try {
                        val snap = eng.telemetrySnapshot()
                        val logs = eng.logsSnapshot()
                        TunnelRuntime.onTelemetryTick(snap, logs)
                    } catch (_: Exception) {}
                }, 0, 1000, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                null
            }
        }
    }

    private fun enqueueToTun(packets: List<ByteArray>) {
        for (pkt in packets) {
            if (!writeQueue.offer(pkt)) {
                writeQueue.poll()
                writeQueue.offer(pkt)
            }
        }
    }

    private fun startTunnelBlocking(cfg: TunnelConfig, bypassPackages: List<String>) {
        stopTunnelInternal(null)
        stopping.set(false)
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)

        try {
            val ep = ServerEndpoint.parse(cfg.server)
                ?: throw IllegalArgumentException("服务器地址格式无效")

            // 1. Start engine first so initial handshake succeeds before hijacking system routes.
            val eng = TsubasaEngine(
                logSink = { msg -> Log.i(TAG, msg) },
                udpProtector = { sock -> protect(sock) },
                tcpProtector = { sock -> protect(sock) }
            )

            val interceptor: PacketDNSInterceptor? = if (cfg.isRuleMode) {
                val vdns = SplitRules.virtualDNSIP(cfg.tunAddr)
                val remoteDNS = cfg.dns.firstOrNull() ?: "1.1.1.1"
                PacketDNSInterceptor(
                    virtualDNS = vdns,
                    remoteDNS = remoteDNS,
                    suppressHTTPSSVCB = !cfg.allowHTTP3,
                    udpProtector = { sock -> protect(sock) },
                    sendToTunnel = { pkt -> eng.pushPacket(pkt) },
                    deliverToTUN = { pkts -> enqueueToTun(pkts) }
                )
            } else null
            dnsInterceptor = interceptor
            val linkOnly = LinkOnlyFilter(cfg.tunAddr)

            eng.start(cfg) { packets ->
                val delivered = interceptor?.interceptInbound(packets) ?: packets
                if (delivered.isNotEmpty()) enqueueToTun(delivered)
            }
            engine = eng

            // 2. Establish Android TUN interface with Rule Mode or Global Mode routing.
            val pfd = buildTunInterface(cfg, ep.host, bypassPackages)
                ?: throw IllegalStateException("VpnService.Builder.establish() 返回 null，请先授予 VPN 权限")
            tunFd = pfd

            // 3. Start dedicated TUN reader & writer threads.
            writeQueue.clear()
            val outStream = FileOutputStream(pfd.fileDescriptor)
            val inStream = FileInputStream(pfd.fileDescriptor)

            writerThread = Thread({
                try {
                    while (!stopping.get()) {
                        val pkt = writeQueue.poll(200, TimeUnit.MILLISECONDS) ?: continue
                        outStream.write(pkt)
                    }
                } catch (_: InterruptedException) {
                } catch (e: Exception) {
                    if (!stopping.get()) Log.w(TAG, "TUN write loop ended: ${e.message}")
                }
            }, "yamabiko-tun-wr").apply {
                priority = Thread.MAX_PRIORITY - 1
                start()
            }

            readerThread = Thread({
                val buf = ByteArray(4096)
                var rxPkts = 0L
                try {
                    while (!stopping.get()) {
                        val n = inStream.read(buf)
                        if (n < 0) break
                        if (n == 0) {
                            Thread.sleep(1)
                            continue
                        }
                        val version = (buf[0].toInt() ushr 4) and 0x0F
                        if (!linkOnly.allowOutbound(buf, n)) {
                            continue
                        }
                        if (version == 4) {
                            rxPkts += 1L
                            val pkt = buf.copyOf(n)
                            if (interceptor != null && interceptor.interceptOutboundSingle(pkt)) {
                                continue
                            }
                            eng.pushPacket(pkt)
                        } else if (version == 6) {
                            refuser6.refuse(buf.copyOf(n), System.nanoTime())?.let { reply ->
                                enqueueToTun(listOf(reply))
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (!stopping.get()) Log.w(TAG, "TUN read loop ended: ${e.message}")
                } finally {
                    Log.i(TAG, "TUN read loop exited (stopping=${stopping.get()}, tunRxPkts=$rxPkts)")
                }
            }, "yamabiko-tun-rd").apply {
                priority = Thread.MAX_PRIORITY - 1
                start()
            }

            // 4. Observe underlying Wi-Fi <-> 5G transitions (`onAvailable` + `onLost` + `setUnderlyingNetworks`).
            registerNetworkObserver()

            // 5. Start 1 Hz telemetry loop only while UI is in the foreground (0 Hz when backgrounded).
            telemetryLock.withLock {
                telemetryExec = Executors.newSingleThreadScheduledExecutor { r ->
                    Thread(r, "yamabiko-telemetry").apply { isDaemon = true }
                }
            }
            syncTelemetrySchedule()

            val policyLabel = if (cfg.isRuleMode) "规则模式" else "全局模式"
            promoteToForeground("已连接 · ${cfg.name.ifEmpty { cfg.server }} ($policyLabel)")
            TunnelRuntime.onStateChanged(VpnState.CONNECTED)
            YamabikoTileService.requestTileRefresh(this)
        } catch (e: Exception) {
            Log.e(TAG, "Tunnel start failed", e)
            var cur: Throwable? = e
            var versionErr: TsubasaCryptoException.UnsupportedVersion? = null
            while (cur != null) {
                if (cur is TsubasaCryptoException.UnsupportedVersion) {
                    versionErr = cur
                    break
                }
                cur = cur.cause
            }
            val uiMsg = if (versionErr != null) {
                "协议版本不兼容：服务端支持 v${versionErr.peerMin}..v${versionErr.peerMax}，客户端需要 Wire v2（请同步更新服务端或客户端）"
            } else {
                e.message ?: "连接失败"
            }
            stopTunnelInternal(uiMsg)
            stopSelf()
        }
    }

    private fun buildTunInterface(
        cfg: TunnelConfig,
        serverHost: String,
        bypassPackages: List<String>
    ): ParcelFileDescriptor? {
        val parts = cfg.tunAddr.split("/")
        val tunIP = parts.firstOrNull()?.takeIf { it.isNotBlank() } ?: "10.9.0.42"
        val prefixLen = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(8, 30) ?: 24
        val mtu = cfg.tunMTU.coerceIn(1200, 1500)
        val ruleMode = cfg.isRuleMode
        val dnsList = if (ruleMode) {
            listOf(SplitRules.virtualDNSIP(cfg.tunAddr))
        } else {
            cfg.dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
        }

        val b = Builder()
            .setSession("Yamabiko · ${cfg.name.ifEmpty { cfg.server }}")
            .setBlocking(true)
            .setMtu(mtu)
            .addAddress(tunIP, prefixLen)

        // Add IPv6 sink address & route so IPv6 traffic enters TUN (answered immediately by Refuser6
        // with TCPv6 RST / ICMPv6 Unreachable instead of leaking outside VPN).
        try {
            b.addAddress("fd00:7473:7562::2", 128)
            b.addRoute("::", 0)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                try { b.excludeRoute(IpPrefix(InetAddress.getByName("fe80::"), 10)) } catch (_: Exception) {}
                try { b.excludeRoute(IpPrefix(InetAddress.getByName("ff00::"), 8)) } catch (_: Exception) {}
            }
        } catch (e: Exception) {
            Log.w(TAG, "IPv6 sink route setup skipped: ${e.message}")
        }

        for (d in dnsList) {
            try { b.addDnsServer(d.trim()) } catch (_: Exception) {}
        }

        // Anti-loop: always exclude Yamabiko itself.
        try { b.addDisallowedApplication(packageName) } catch (_: Exception) {}

        // In Rule Mode, apply per-app bypass for matched common local apps & user selections.
        var appliedApps = 0
        if (ruleMode && bypassPackages.isNotEmpty()) {
            for (pkg in bypassPackages) {
                if (pkg == packageName || pkg.isBlank()) continue
                try {
                    b.addDisallowedApplication(pkg)
                    appliedApps += 1
                } catch (_: Exception) {
                    // Package not installed on this device -> ignore silently.
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            b.setMetered(false)
        }

        val baseExcludes = mutableListOf(
            IPv4CIDR(SplitRules.parseIPv4HostOrder("127.0.0.0")!!, 8),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("10.0.0.0")!!, 8),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("169.254.0.0")!!, 16),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("172.16.0.0")!!, 12),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("192.168.0.0")!!, 16),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("100.64.0.0")!!, 10),
            IPv4CIDR(SplitRules.parseIPv4HostOrder("224.0.0.0")!!, 4)
        )
        SplitRules.parseIPv4HostOrder(serverHost)?.let { baseExcludes.add(IPv4CIDR(it, 32)) }

        val tunNetAddr = computeNetworkAddress(tunIP, prefixLen)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            // Android 13+ (API 33+): native excludeRoute(IpPrefix).
            b.addRoute("0.0.0.0", 0)
            for (c in baseExcludes) {
                try { b.excludeRoute(IpPrefix(c.toInetAddress(), c.prefixLen)) } catch (_: Exception) {}
            }
            if (ruleMode) {
                // Zero-false-positive <= /19 subset (~1,355 routes, 98.9% coverage, ~110 KB Binder parcel).
                val bypass = SplitRules.bypassCIDRs(maxPrefixLen = 19)
                for (c in bypass) {
                    try { b.excludeRoute(IpPrefix(c.toInetAddress(), c.prefixLen)) } catch (_: Exception) {}
                }
                Log.i(TAG, "Rule mode established (API33+): excluded=${bypass.size} cidrs, bypassedApps=$appliedApps, vdns=${dnsList.firstOrNull()}")
            }
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
        } else if (ruleMode) {
            // Android 8–12 (API 26–32): no excludeRoute -> compute exact complement of LAN + <= /17 CN CIDRs.
            val allExcluded = ArrayList<IPv4CIDR>(baseExcludes.size + 1000)
            allExcluded.addAll(baseExcludes)
            allExcluded.addAll(SplitRules.bypassCIDRs(maxPrefixLen = 17))
            val included = SplitRules.complementCIDRs(allExcluded)
            for (c in included) {
                try { b.addRoute(c.toInetAddress(), c.prefixLen) } catch (_: Exception) {}
            }
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
            Log.i(TAG, "Rule mode established (API<33): included=${included.size} complement cidrs, bypassedApps=$appliedApps")
        } else {
            // Android 8–12 (API 26–32) Global Mode: exclude RFC 1918 / loopback / link-local / CGNAT / multicast
            // via exact IPv4 CIDR complement, then re-add the TUN subnet.
            val included = SplitRules.complementCIDRs(baseExcludes)
            for (c in included) {
                try { b.addRoute(c.toInetAddress(), c.prefixLen) } catch (_: Exception) {}
            }
            if (tunNetAddr != null) {
                try { b.addRoute(tunNetAddr, prefixLen) } catch (_: Exception) {}
            }
            Log.i(TAG, "Global mode established (API<33): included=${included.size} complement cidrs (LAN excluded)")
        }

        return b.establish()
    }

    private fun computeNetworkAddress(ipStr: String, prefixLen: Int): InetAddress? {
        val ip = SplitRules.parseIPv4HostOrder(ipStr) ?: return null
        return IPv4CIDR(ip, prefixLen).toInetAddress()
    }

    private fun registerNetworkObserver() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        physLock.withLock {
            activePhysicalNetworks.clear()
            lastPreferredHandle = -1L
        }

        fun evaluateUnderlying(triggerReconnectIfChanged: Boolean) {
            val preferred = physLock.withLock {
                // Prefer Wi-Fi / Ethernet over cellular when multiple physical networks are active simultaneously.
                val list = activePhysicalNetworks.values.toList()
                val chosen = list.firstOrNull { net ->
                    val caps = cm.getNetworkCapabilities(net)
                    caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))
                } ?: list.firstOrNull()

                val newHandle = chosen?.networkHandle ?: -1L
                val prevHandle = lastPreferredHandle
                if (newHandle != -1L) lastPreferredHandle = newHandle
                Triple(chosen, prevHandle, newHandle)
            }
            val (chosen, prevHandle, newHandle) = preferred
            try {
                setUnderlyingNetworks(if (chosen != null) arrayOf(chosen) else null)
            } catch (_: Exception) {}

            if (triggerReconnectIfChanged && prevHandle != -1L && newHandle != -1L && prevHandle != newHandle) {
                Log.i(TAG, "Active physical network changed ($prevHandle -> $newHandle) -> triggering make-before-break reconnect")
                engine?.handleNetworkPathChange()
            }
        }

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                physLock.withLock { activePhysicalNetworks[network.networkHandle] = network }
                evaluateUnderlying(triggerReconnectIfChanged = true)
            }

            override fun onLost(network: Network) {
                val removed = physLock.withLock { activePhysicalNetworks.remove(network.networkHandle) != null }
                if (removed) {
                    evaluateUnderlying(triggerReconnectIfChanged = true)
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    physLock.withLock { activePhysicalNetworks[network.networkHandle] = network }
                    evaluateUnderlying(triggerReconnectIfChanged = true)
                }
            }
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        } catch (_: Exception) {}
    }

    private fun stopTunnelInternal(errorMsg: String?) {
        stopping.set(true)
        networkCallback?.let { cb ->
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {}
        }
        networkCallback = null
        physLock.withLock {
            activePhysicalNetworks.clear()
            lastPreferredHandle = -1L
        }

        telemetryLock.withLock {
            telemetryFuture?.cancel(false)
            telemetryFuture = null
            telemetryExec?.shutdownNow()
            telemetryExec = null
        }

        val oldInt = dnsInterceptor
        dnsInterceptor = null
        oldInt?.stop()

        val eng = engine
        engine = null
        eng?.stop()

        val fd = tunFd
        tunFd = null
        try { fd?.close() } catch (_: Exception) {}

        writerThread?.interrupt()
        readerThread?.interrupt()
        writerThread = null
        readerThread = null
        writeQueue.clear()

        TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, errorMsg)
        YamabikoTileService.requestTileRefresh(this)
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Yamabiko VPN 隧道",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "保持 Yamabiko 抗丢包多路径隧道运行"
                setShowBadge(false)
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun promoteToForeground(statusText: String) {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, YamabikoVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notif = builder
            .setContentTitle("Yamabiko")
            .setContentText(statusText)
            .setSmallIcon(R.drawable.ic_qs_tile)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(Notification.Action.Builder(null, "断开", stopIntent).build())
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}

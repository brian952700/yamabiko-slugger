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
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.tsubasa.transport.TunnelConfig
import com.theslugger.yamabiko.MainActivity
import com.theslugger.yamabiko.R
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Pure Kotlin Android `VpnService` powered directly by `TsubasaEngine`.
 *
 * - Protects all UDP multi-path + port-hop + TCP/TLS sockets via `protect()` AND `addDisallowedApplication`
 * - Excludes RFC 1918 LAN, loopback, link-local, and VPS host on Android 13+ (API 33+)
 * - Dedicated TUN reader & bounded-queue TUN writer threads for smooth burst throughput
 * - Seamless Wi-Fi <-> 5G make-before-break reconnect via `ConnectivityManager.NetworkCallback`
 */
class YamabikoVpnService : VpnService() {
    companion object {
        private const val TAG = "YamabikoVPN"
        private const val CHANNEL_ID = "yamabiko_vpn_channel"
        private const val NOTIF_ID = 1001

        const val ACTION_CONNECT = "com.theslugger.yamabiko.ACTION_CONNECT"
        const val ACTION_DISCONNECT = "com.theslugger.yamabiko.ACTION_DISCONNECT"
        const val EXTRA_CONFIG_JSON = "config_json"

        private val json = Json { ignoreUnknownKeys = true }

        @Volatile
        var activeInstance: YamabikoVpnService? = null
            private set

        fun start(context: Context, config: TunnelConfig) {
            val intent = Intent(context, YamabikoVpnService::class.java).apply {
                action = ACTION_CONNECT
                putExtra(EXTRA_CONFIG_JSON, json.encodeToString(config))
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

    private val stopping = AtomicBoolean(false)
    private var engine: TsubasaEngine? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private var writerThread: Thread? = null
    private val writeQueue = ArrayBlockingQueue<ByteArray>(1024)
    private var telemetryExec: ScheduledExecutorService? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var lastNetworkHandle: Long = -1L

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopTunnelAndSelf()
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
                promoteToForeground("正在连接 ${cfg.name.ifEmpty { cfg.server }}…")
                Thread({ startTunnelBlocking(cfg) }, "yamabiko-vpn-start").start()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        super.onRevoke()
        stopTunnelAndSelf()
    }

    override fun onDestroy() {
        stopTunnelInternal(null)
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    fun clearEngineLogs() {
        engine?.clearLogs()
        TunnelRuntime.clearLogsUi()
    }

    private fun startTunnelBlocking(cfg: TunnelConfig) {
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
            eng.start(cfg) { packets ->
                for (pkt in packets) {
                    if (!writeQueue.offer(pkt)) {
                        writeQueue.poll()
                        writeQueue.offer(pkt)
                    }
                }
            }
            engine = eng

            // 2. Establish Android TUN interface.
            val pfd = buildTunInterface(cfg, ep.host)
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
                        if (((buf[0].toInt() ushr 4) and 0x0F) == 4) {
                            rxPkts += 1L
                            eng.pushPacket(buf.copyOf(n))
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

            // 4. Observe underlying Wi-Fi <-> 5G path transitions.
            registerNetworkObserver()

            // 5. Start 1 Hz telemetry loop.
            val tExec = Executors.newSingleThreadScheduledExecutor { r ->
                Thread(r, "yamabiko-telemetry").apply { isDaemon = true }
            }
            telemetryExec = tExec
            tExec.scheduleAtFixedRate({
                val snap = eng.telemetrySnapshot()
                val logs = eng.logsSnapshot()
                TunnelRuntime.onTelemetryTick(snap, logs)
            }, 0, 1000, TimeUnit.MILLISECONDS)

            promoteToForeground("已连接 · ${cfg.name.ifEmpty { cfg.server }}")
            TunnelRuntime.onStateChanged(VpnState.CONNECTED)
            YamabikoTileService.requestTileRefresh(this)
        } catch (e: Exception) {
            Log.e(TAG, "Tunnel start failed", e)
            stopTunnelInternal(e.message ?: "连接失败")
            stopSelf()
        }
    }

    private fun buildTunInterface(cfg: TunnelConfig, serverHost: String): ParcelFileDescriptor? {
        val parts = cfg.tunAddr.split("/")
        val tunIP = parts.firstOrNull()?.takeIf { it.isNotBlank() } ?: "10.9.0.42"
        val prefixLen = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(8, 30) ?: 24
        val mtu = cfg.tunMTU.coerceIn(1200, 1500)
        val dnsList = cfg.dns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }

        val b = Builder()
            .setSession("Yamabiko · ${cfg.name.ifEmpty { cfg.server }}")
            .setBlocking(true)
            .setMtu(mtu)
            .addAddress(tunIP, prefixLen)
            .addRoute("0.0.0.0", 0)

        for (d in dnsList) {
            try { b.addDnsServer(d.trim()) } catch (_: Exception) {}
        }

        // Belt-and-suspenders anti-loop: exclude Yamabiko itself from the VPN TUN.
        try {
            b.addDisallowedApplication(packageName)
        } catch (_: Exception) {}

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            b.setMetered(false)
        }

        // On Android 13+ (API 33+), cleanly exclude LAN/loopback/VPS IP while keeping the tunnel subnet routed.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val excludes = mutableListOf(
                "127.0.0.0" to 8,
                "10.0.0.0" to 8,
                "169.254.0.0" to 16,
                "172.16.0.0" to 12,
                "192.168.0.0" to 16
            )
            try {
                val parsed = InetAddress.getByName(serverHost)
                if (parsed is Inet4Address && parsed.hostAddress == serverHost) {
                    excludes.add(serverHost to 32)
                }
            } catch (_: Exception) {}

            for ((addr, len) in excludes) {
                try {
                    b.excludeRoute(IpPrefix(InetAddress.getByName(addr), len))
                } catch (_: Exception) {}
            }
            // Re-include the tunnel /24 subnet (e.g. 10.9.0.0/24) which is more specific than 10.0.0.0/8.
            try {
                val ipBytes = InetAddress.getByName(tunIP).address
                val mask = if (prefixLen == 0) 0 else (-1 shl (32 - prefixLen))
                val netBytes = byteArrayOf(
                    (ipBytes[0].toInt() and (mask ushr 24)).toByte(),
                    (ipBytes[1].toInt() and (mask ushr 16)).toByte(),
                    (ipBytes[2].toInt() and (mask ushr 8)).toByte(),
                    (ipBytes[3].toInt() and mask).toByte()
                )
                b.addRoute(InetAddress.getByAddress(netBytes), prefixLen)
            } catch (_: Exception) {}
        }

        return b.establish()
    }

    private fun registerNetworkObserver() {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        lastNetworkHandle = -1L
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val h = network.networkHandle
                if (lastNetworkHandle != -1L && lastNetworkHandle != h) {
                    engine?.handleNetworkPathChange()
                }
                lastNetworkHandle = h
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

    private fun stopTunnelAndSelf() {
        TunnelRuntime.onStateChanged(VpnState.DISCONNECTING)
        Thread({
            stopTunnelInternal(null)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }, "yamabiko-vpn-stop").start()
    }

    private fun stopTunnelInternal(errorMsg: String?) {
        stopping.set(true)
        networkCallback?.let { cb ->
            try {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
            } catch (_: Exception) {}
        }
        networkCallback = null

        telemetryExec?.shutdownNow()
        telemetryExec = null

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

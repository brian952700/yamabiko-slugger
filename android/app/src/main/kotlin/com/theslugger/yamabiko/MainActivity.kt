package com.theslugger.yamabiko

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.theslugger.tsubasa.transport.NodeProbeResult
import com.theslugger.tsubasa.transport.NodeProber
import com.theslugger.yamabiko.data.CommonBypassApps
import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.ui.YamabikoRoot
import com.theslugger.yamabiko.ui.theme.YamabikoTheme
import com.theslugger.yamabiko.vpn.TunnelRuntime
import com.theslugger.yamabiko.vpn.VpnState
import com.theslugger.yamabiko.vpn.YamabikoVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    private val app by lazy { application as YamabikoApp }
    private var pendingConnectAfterConsent = false
    private val toastMessage = MutableStateFlow<String?>(null)
    private val pendingImportNode = MutableStateFlow<NodeConfig?>(null)
    private val nodeProbeResults = MutableStateFlow<Map<String, NodeProbeResult>>(emptyMap())
    private val probingNodes = MutableStateFlow(false)

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK && pendingConnectAfterConsent) {
            pendingConnectAfterConsent = false
            launchActiveTunnel()
        } else {
            pendingConnectAfterConsent = false
            TunnelRuntime.setError("未授予 Android VPN 权限")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional foreground notification */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
        requestNotificationPermissionIfNeeded()

        // Silent weekly auto-refresh of split rules in background (never blocks UI or tunnel).
        lifecycleScope.launch {
            if (app.store.shouldAutoRefreshRules()) {
                app.store.refreshRulesNow()
            }
        }

        setContent {
            val appConfig by app.store.config.collectAsState()
            val ruleStatus by app.store.ruleStatus.collectAsState()
            val runtime by TunnelRuntime.state.collectAsState()
            val toast by toastMessage.collectAsState()
            val pendingImport by pendingImportNode.collectAsState()
            val probeResults by nodeProbeResults.collectAsState()
            val isProbingNodes by probingNodes.collectAsState()

            val darkTheme = when (appConfig.look.appearance) {
                AppearancePreference.SYSTEM -> isSystemInDarkTheme()
                AppearancePreference.LIGHT -> false
                AppearancePreference.DARK -> true
            }
            val line = ShinkansenLine.line(appConfig.look.line)

            LaunchedEffect(darkTheme) {
                enableEdgeToEdge(
                    statusBarStyle = if (darkTheme) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    },
                    navigationBarStyle = if (darkTheme) {
                        SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(android.graphics.Color.TRANSPARENT, android.graphics.Color.TRANSPARENT)
                    }
                )
            }

            YamabikoTheme(line = line, darkTheme = darkTheme) {
                YamabikoRoot(
                    appConfig = appConfig,
                    ruleStatus = ruleStatus,
                    runtime = runtime,
                    line = line,
                    darkTheme = darkTheme,
                    toastMessage = toast,
                    onConsumeToast = { toastMessage.value = null },
                    pendingImportNode = pendingImport,
                    onConfirmPendingImport = { node, selectAsActive ->
                        pendingImportNode.value = null
                        app.store.upsertNode(node, selectAsActive = selectAsActive)
                        val displayName = node.name.ifEmpty { node.server }
                        toastMessage.value = if (selectAsActive) {
                            "已导入并设为当前节点「$displayName」"
                        } else {
                            "已保存节点「$displayName」"
                        }
                    },
                    onDismissPendingImport = { pendingImportNode.value = null },
                    onToggleConnection = { toggleConnection() },
                    onSelectNode = { id -> selectNode(id) },
                    onUpsertNode = { node ->
                        app.store.upsertNode(node, selectAsActive = true)
                        toastMessage.value = "已保存节点「${node.name.ifEmpty { node.server }}」"
                    },
                    onDeleteNode = { id ->
                        val wasActive = app.store.config.value.activeID == id
                        app.store.deleteNode(id)
                        if (wasActive && runtime.vpnState != VpnState.DISCONNECTED) {
                            YamabikoVpnService.stop(this)
                        }
                    },
                    onSetRoutingPolicy = { policy -> setRoutingPolicy(policy) },
                    onSetBypassCommonApps = { enabled -> setBypassCommonApps(enabled) },
                    onSetAppBypassed = { pkg, bypassed -> setAppBypassed(pkg, bypassed) },
                    onSetAllowHTTP3 = { enabled -> setAllowHTTP3(enabled) },
                    onProbeNodes = { probeAllNodes() },
                    nodeProbeResults = probeResults,
                    probingNodes = isProbingNodes,
                    onRefreshRules = { refreshRulesManual() },
                    onSetThemeLine = { idx -> app.store.setThemeLine(idx) },
                    onSetAppearance = { pref -> app.store.setAppearance(pref) },
                    onClearLogs = {
                        YamabikoVpnService.activeInstance?.clearEngineLogs()
                            ?: TunnelRuntime.clearLogsUi()
                    },
                    onRootGrantVpn = {
                        lifecycleScope.launch {
                            val ok = RootHelper.grantVpnConsentSilently(packageName)
                            toastMessage.value = if (ok) "已通过 Root 静默授予 VPN 权限" else "Root 授权失败"
                        }
                    }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        YamabikoVpnService.setUiForeground(true)
    }

    override fun onStop() {
        YamabikoVpnService.setUiForeground(false)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        app.store.reload()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (!data.scheme.equals("tsubasa", ignoreCase = true)) return
        // Consume intent data so activity recreation does not re-trigger the prompt.
        intent.data = null
        try {
            val node = NodeConfig.parseImport(data.toString())
            pendingImportNode.value = node
        } catch (e: Exception) {
            toastMessage.value = "导入失败: ${e.message}"
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun isTunnelActive(): Boolean {
        val st = TunnelRuntime.state.value.vpnState
        return st == VpnState.CONNECTED || st == VpnState.CONNECTING
    }

    private fun toggleConnection() {
        if (isTunnelActive()) {
            YamabikoVpnService.stop(this)
            return
        }
        connectWithConsentCheck()
    }

    private fun selectNode(id: String) {
        val prevActive = app.store.config.value.activeID
        app.store.selectNode(id)
        val newName = app.store.config.value.activeNode?.name.orEmpty()
        if (prevActive != id && isTunnelActive()) {
            toastMessage.value = "正在切换到「$newName」…"
            connectWithConsentCheck()
        } else if (newName.isNotEmpty()) {
            toastMessage.value = "已切换到「$newName」"
        }
    }

    private fun setRoutingPolicy(policy: RoutingPolicy) {
        if (app.store.config.value.routingPolicy == policy) return
        app.store.setRoutingPolicy(policy)
        toastMessage.value = "已切换为${policy.title}"
        if (isTunnelActive()) {
            connectWithConsentCheck()
        }
    }

    private fun setBypassCommonApps(enabled: Boolean) {
        app.store.setBypassCommonApps(enabled)
        if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
            toastMessage.value = "正在应用直连规则…"
            connectWithConsentCheck()
        }
    }

    private fun setAppBypassed(pkg: String, bypassed: Boolean) {
        app.store.setAppBypassed(pkg, bypassed)
        if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
            connectWithConsentCheck()
        }
    }

    private fun setAllowHTTP3(enabled: Boolean) {
        if (app.store.config.value.allowHTTP3 == enabled) return
        app.store.setAllowHTTP3(enabled)
        toastMessage.value = if (enabled) "已允许 HTTP/3 (QUIC)" else "已禁用 HTTP/3（优先走 BBR 流）"
        if (isTunnelActive()) {
            connectWithConsentCheck()
        }
    }

    private fun probeAllNodes() {
        if (probingNodes.value) return
        val nodes = app.store.config.value.nodes
        if (nodes.isEmpty()) return
        probingNodes.value = true
        lifecycleScope.launch {
            try {
                val sem = Semaphore(8)
                val results = withContext(Dispatchers.IO) {
                    nodes.map { node ->
                        async {
                            sem.withPermit {
                                val pskHex = app.store.deriveOrGetPskHex(node.password)
                                val res = NodeProber.probe(
                                    server = node.server,
                                    pskHex = pskHex,
                                    transport = node.transport,
                                    obfsEnabled = node.obfsEnabled,
                                    obfsPrefix = node.obfsPrefix,
                                    look = node.look,
                                    lookName = node.lookName,
                                    tcpSNI = node.tcpSNI,
                                    tcpInsecure = node.tcpInsecure,
                                    udpProtector = { sock -> YamabikoVpnService.activeInstance?.protect(sock) ?: true },
                                    tcpProtector = { sock -> YamabikoVpnService.activeInstance?.protect(sock) ?: true }
                                )
                                node.id to res
                            }
                        }
                    }.awaitAll().toMap()
                }
                nodeProbeResults.value = results
            } finally {
                probingNodes.value = false
            }
        }
    }

    private fun refreshRulesManual() {
        lifecycleScope.launch {
            val res = app.store.refreshRulesNow()
            res.onSuccess { (ver, count) ->
                toastMessage.value = "规则已更新至 $ver（$count 条）"
                if (isTunnelActive() && app.store.config.value.routingPolicy == RoutingPolicy.RULE) {
                    connectWithConsentCheck()
                }
            }.onFailure { err ->
                toastMessage.value = "规则更新失败：${err.message ?: "网络异常"}"
            }
        }
    }

    private fun connectWithConsentCheck() {
        val node = app.store.config.value.activeNode
        if (node == null) {
            toastMessage.value = "请先在「节点」中添加节点"
            return
        }
        val consent = VpnService.prepare(this)
        if (consent == null) {
            launchActiveTunnel()
            return
        }
        lifecycleScope.launch {
            if (RootHelper.isRootAvailable && RootHelper.grantVpnConsentSilently(packageName)) {
                if (VpnService.prepare(this@MainActivity) == null) {
                    launchActiveTunnel()
                    return@launch
                }
            }
            pendingConnectAfterConsent = true
            vpnConsentLauncher.launch(consent)
        }
    }

    private fun launchActiveTunnel() {
        val cfg = app.store.config.value
        val node = cfg.activeNode ?: return
        TunnelRuntime.onStateChanged(VpnState.CONNECTING)
        lifecycleScope.launch {
            try {
                val pskHex = app.store.deriveOrGetPskHex(node.password)
                YamabikoVpnService.start(
                    this@MainActivity,
                    node.toTunnelConfig(pskHex, cfg.deviceTunAddr, cfg.routingPolicy, cfg.allowHTTP3),
                    cfg.effectiveBypassPackages(CommonBypassApps.packages)
                )
            } catch (e: Exception) {
                TunnelRuntime.onStateChanged(VpnState.DISCONNECTED, e.message ?: "密钥派生失败")
            }
        }
    }
}

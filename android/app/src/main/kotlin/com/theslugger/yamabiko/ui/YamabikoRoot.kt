package com.theslugger.yamabiko.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.theslugger.tsubasa.transport.NodeProbeResult
import com.theslugger.tsubasa.transport.ServerEndpoint
import com.theslugger.yamabiko.data.RuleStatusInfo
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.vpn.RuntimeUiState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun YamabikoRoot(
    appConfig: AppConfig,
    ruleStatus: RuleStatusInfo,
    runtime: RuntimeUiState,
    line: ShinkansenLine,
    darkTheme: Boolean,
    toastMessage: String?,
    onConsumeToast: () -> Unit,
    pendingImportNode: NodeConfig? = null,
    onConfirmPendingImport: (NodeConfig, Boolean) -> Unit = { _, _ -> },
    onDismissPendingImport: () -> Unit = {},
    onToggleConnection: () -> Unit,
    onSelectNode: (String) -> Unit,
    onUpsertNode: (NodeConfig) -> Unit,
    onDeleteNode: (String) -> Unit,
    onSetRoutingPolicy: (RoutingPolicy) -> Unit,
    onSetBypassCommonApps: (Boolean) -> Unit,
    onSetAppBypassed: (String, Boolean) -> Unit,
    onSetAllowHTTP3: (Boolean) -> Unit = {},
    onProbeNodes: () -> Unit = {},
    nodeProbeResults: Map<String, NodeProbeResult> = emptyMap(),
    probingNodes: Boolean = false,
    onRefreshRules: () -> Unit,
    onSetThemeLine: (Int) -> Unit,
    onSetAppearance: (AppearancePreference) -> Unit,
    onClearLogs: () -> Unit,
    onRootGrantVpn: () -> Unit
) {
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(toastMessage) {
        if (!toastMessage.isNullOrEmpty()) {
            snackbarHostState.showSnackbar(toastMessage)
            onConsumeToast()
        }
    }

    LaunchedEffect(runtime.lastError) {
        val err = runtime.lastError
        if (!err.isNullOrEmpty()) {
            snackbarHostState.showSnackbar(err)
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    val title = when (selectedTab) {
                        0 -> "Yamabiko"
                        1 -> "节点"
                        else -> "设置"
                    }
                    Text(title, fontWeight = FontWeight.Bold)
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                ),
                actions = {
                    IconButton(onClick = {
                        val next = when (appConfig.look.appearance) {
                            AppearancePreference.SYSTEM -> if (darkTheme) AppearancePreference.LIGHT else AppearancePreference.DARK
                            AppearancePreference.LIGHT -> AppearancePreference.DARK
                            AppearancePreference.DARK -> AppearancePreference.LIGHT
                        }
                        onSetAppearance(next)
                    }) {
                        Icon(
                            imageVector = if (darkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                            contentDescription = "切换浅色/深色模式"
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Rounded.Speed, contentDescription = null) },
                    label = { Text("运行") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Rounded.Hub, contentDescription = null) },
                    label = { Text("节点") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Rounded.Settings, contentDescription = null) },
                    label = { Text("设置") }
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            when (selectedTab) {
                0 -> DashboardScreen(
                    activeNode = appConfig.activeNode,
                    routingPolicy = appConfig.routingPolicy,
                    runtime = runtime,
                    onToggleConnection = onToggleConnection,
                    onSetRoutingPolicy = onSetRoutingPolicy,
                    onSwitchToNodes = { selectedTab = 1 }
                )
                1 -> NodesScreen(
                    appConfig = appConfig,
                    runtime = runtime,
                    probeResults = nodeProbeResults,
                    probingNodes = probingNodes,
                    onProbeNodes = onProbeNodes,
                    onSelectNode = onSelectNode,
                    onUpsertNode = onUpsertNode,
                    onDeleteNode = onDeleteNode
                )
                else -> SettingsScreen(
                    appConfig = appConfig,
                    ruleStatus = ruleStatus,
                    runtime = runtime,
                    currentLine = line,
                    onSetRoutingPolicy = onSetRoutingPolicy,
                    onSetBypassCommonApps = onSetBypassCommonApps,
                    onSetAppBypassed = onSetAppBypassed,
                    onSetAllowHTTP3 = onSetAllowHTTP3,
                    onRefreshRules = onRefreshRules,
                    onSetThemeLine = onSetThemeLine,
                    onSetAppearance = onSetAppearance,
                    onClearLogs = onClearLogs,
                    onRootGrantVpn = onRootGrantVpn
                )
            }
        }
    }

    if (pendingImportNode != null) {
        DeepLinkImportConfirmDialog(
            node = pendingImportNode,
            defaultSelectAsActive = appConfig.nodes.isEmpty(),
            onConfirm = { selectAsActive -> onConfirmPendingImport(pendingImportNode, selectAsActive) },
            onDismiss = onDismissPendingImport
        )
    }
}

@Composable
private fun DeepLinkImportConfirmDialog(
    node: NodeConfig,
    defaultSelectAsActive: Boolean,
    onConfirm: (Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val endpoint = remember(node.server) { ServerEndpoint.parse(node.server) }
    val sni = node.effectiveCoverDomain
    val sniUnverified = !node.isMimicMode && (sni.isEmpty() || node.tcpInsecure)
    var selectAsActive by remember(node.id, defaultSelectAsActive) { mutableStateOf(defaultSelectAsActive) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("确认导入外部节点", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "收到来自外部 tsubasa:// 链接的节点导入请求。请核对以下信息后确认：",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        ImportDetailRow("节点名称", node.name.ifEmpty { node.server })
                        ImportDetailRow("服务器主机", endpoint?.host ?: node.server, monospace = true)
                        ImportDetailRow("端口", endpoint?.port?.toString() ?: "未知", monospace = true)
                        ImportDetailRow(
                            if (node.isMimicMode) "伪装域名" else "TLS SNI",
                            sni.ifEmpty { "未设置" },
                            monospace = sni.isNotEmpty()
                        )
                        ImportDetailRow("传输 / 伪装", "${node.transport} · ${node.obfsShortName}")
                        if (node.also.isNotEmpty()) {
                            ImportDetailRow("备用地址", node.also.joinToString(", "), monospace = true)
                        }
                        ImportDetailRow(
                            "后量子加密",
                            if (node.pqEnabled || node.isMimicMode) "ML-KEM-768" else "关闭"
                        )
                    }
                }

                if (node.usesFakeTCPFallbackOnAndroid) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "提示：链接包含 Fake-TCP 配置。非 Root Android VpnService 不支持原始套接字 Fake-TCP，连接时将自动回落至 TCP/TLS 拟态或标准 TLS。",
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                    }
                }

                if (sniUnverified) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "安全提示：该节点未配置 TLS SNI（或启用了跳过校验），外层 TLS 证书主机名将无法校验。请仅在确认链接来自可信来源时导入。",
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                }

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { selectAsActive = !selectAsActive },
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Checkbox(
                        checked = selectAsActive,
                        onCheckedChange = { selectAsActive = it }
                    )
                    Text(
                        text = "保存后设为当前活动节点",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(selectAsActive) }) {
                Text("确认导入")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}

@Composable
private fun ImportDetailRow(label: String, value: String, monospace: Boolean = false) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            fontFamily = if (monospace) FontFamily.Monospace else FontFamily.Default
        )
    }
}

package com.theslugger.yamabiko.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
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
    onToggleConnection: () -> Unit,
    onSelectNode: (String) -> Unit,
    onUpsertNode: (NodeConfig) -> Unit,
    onDeleteNode: (String) -> Unit,
    onSetRoutingPolicy: (RoutingPolicy) -> Unit,
    onSetBypassCommonApps: (Boolean) -> Unit,
    onSetAppBypassed: (String, Boolean) -> Unit,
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
                    onRefreshRules = onRefreshRules,
                    onSetThemeLine = onSetThemeLine,
                    onSetAppearance = onSetAppearance,
                    onClearLogs = onClearLogs,
                    onRootGrantVpn = onRootGrantVpn
                )
            }
        }
    }
}

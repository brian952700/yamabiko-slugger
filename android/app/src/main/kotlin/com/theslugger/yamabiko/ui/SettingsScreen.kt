package com.theslugger.yamabiko.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.yamabiko.data.CommonBypassApps
import com.theslugger.yamabiko.data.RuleStatusInfo
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.vpn.RuntimeUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class InstalledAppEntry(
    val packageName: String,
    val label: String,
    val isPreset: Boolean
)

@Composable
fun SettingsScreen(
    appConfig: AppConfig,
    ruleStatus: RuleStatusInfo,
    runtime: RuntimeUiState,
    currentLine: ShinkansenLine,
    onSetRoutingPolicy: (RoutingPolicy) -> Unit,
    onSetBypassCommonApps: (Boolean) -> Unit,
    onSetAppBypassed: (String, Boolean) -> Unit,
    onSetAllowHTTP3: (Boolean) -> Unit = {},
    onRefreshRules: () -> Unit,
    onSetThemeLine: (Int) -> Unit,
    onSetAppearance: (AppearancePreference) -> Unit,
    onClearLogs: () -> Unit,
    onRootGrantVpn: () -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val uriHandler = LocalUriHandler.current
    var showAppPicker by remember { mutableStateOf(false) }
    var installedApps by remember { mutableStateOf<List<InstalledAppEntry>>(emptyList()) }
    var legalDialogContent by remember { mutableStateOf<Pair<String, String>?>(null) }

    LaunchedEffect(Unit) {
        installedApps = withContext(Dispatchers.IO) {
            loadInstalledUserApps(context.packageManager, context.packageName)
        }
    }

    val effectiveBypassSet = remember(appConfig) {
        appConfig.effectiveBypassPackages(CommonBypassApps.packages).toSet()
    }
    val matchedInstalledCount = remember(installedApps, effectiveBypassSet) {
        installedApps.count { effectiveBypassSet.contains(it.packageName) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Routing Policy, Rules Auto-Update & App Bypass
        SettingsSectionCard("分流策略与规则") {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    for (policy in RoutingPolicy.entries) {
                        FilterChip(
                            selected = appConfig.routingPolicy == policy,
                            onClick = { onSetRoutingPolicy(policy) },
                            label = { Text(policy.title) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                Text(
                    text = appConfig.routingPolicy.subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (appConfig.routingPolicy == RoutingPolicy.RULE) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("常用应用直连", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                            Text(
                                text = "已放行 $matchedInstalledCount 个本机应用（微信、支付宝、地图等）",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = appConfig.bypassCommonApps,
                            onCheckedChange = onSetBypassCommonApps
                        )
                    }

                    OutlinedButton(
                        onClick = { showAppPicker = true },
                        shape = CircleShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("管理应用分流（${matchedInstalledCount} / ${installedApps.size}）")
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("允许 HTTP/3 (QUIC)", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            text = "默认关闭：返回 QUIC 版本协商使浏览器改走 BBR 流，显著降低网页加载延迟",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = appConfig.allowHTTP3,
                        onCheckedChange = onSetAllowHTTP3
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.5f))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("规则库版本", style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text(
                            text = "${ruleStatus.version} · ${ruleStatus.cidrCount} 条网段（每 7 天自动更新）",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    TextButton(
                        onClick = onRefreshRules,
                        enabled = !ruleStatus.updating
                    ) {
                        if (ruleStatus.updating) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Text("立即更新")
                        }
                    }
                }
            }
        }

        // 2. Shinkansen Theme Palette
        SettingsSectionCard("新干线主题配色") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (rowIdx in 0 until 3) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        for (colIdx in 0 until 2) {
                            val idx = rowIdx * 2 + colIdx
                            val line = ShinkansenLine.all[idx]
                            val selected = idx == currentLine.id
                            val swatch = Color(line.lightHex)
                            Surface(
                                modifier = Modifier
                                    .weight(1f)
                                    .clickable { onSetThemeLine(idx) },
                                shape = RoundedCornerShape(14.dp),
                                color = if (selected) swatch.copy(alpha = 0.14f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                                border = if (selected) BorderStroke(1.5.dp, swatch) else null
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(10.dp)
                                            .clip(CircleShape)
                                            .background(swatch)
                                    )
                                    Column {
                                        Text(line.name, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                                        Text(line.kana, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                }

                Spacer(Modifier.height(4.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    for (pref in AppearancePreference.entries) {
                        FilterChip(
                            selected = appConfig.look.appearance == pref,
                            onClick = { onSetAppearance(pref) },
                            label = { Text(pref.title) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        // 3. Runtime & Root Status
        SettingsSectionCard("运行环境") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("设备权限", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = if (runtime.rootAvailable) "Root 已就绪 · 免弹窗 VPN" else "标准 Android VpnService",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                        color = if (runtime.rootAvailable) Color(0xFF2EBF4F) else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("协议引擎", style = MaterialTheme.typography.bodyMedium)
                    Text(
                        text = TsubasaEngine.ENGINE_VERSION,
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (runtime.rootAvailable) {
                    OutlinedButton(
                        onClick = onRootGrantVpn,
                        shape = CircleShape,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("通过 Root 静默授予 VPN 权限 (appops)")
                    }
                }
            }
        }

        // 4. Diagnostics Logs
        SettingsSectionCard("隧道诊断日志") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = {
                        clipboard.setText(AnnotatedString(runtime.logs.logs.joinToString("\n")))
                    }) {
                        Text("复制全部")
                    }
                    TextButton(onClick = onClearLogs) {
                        Text("清空")
                    }
                }
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 120.dp, max = 280.dp)
                ) {
                    val text = if (runtime.logs.logs.isEmpty()) "连接后显示协议与多路径诊断日志…"
                    else runtime.logs.logs.joinToString("\n")
                    Text(
                        text = text,
                        modifier = Modifier
                            .verticalScroll(rememberScrollState())
                            .padding(10.dp),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        // 5. License & Attribution
        SettingsSectionCard("许可与致谢") {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Yamabiko (theslugger/yamabiko-slugger) 是基于 tsubasa 传输协议的独立非官方原生客户端，与 AFK-in-RL 无关且未获其背书。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "许可协议：PolyForm Noncommercial License 1.0.0（仅限非商业用途）",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium
                )
                Text(
                    text = "https://polyformproject.org/licenses/noncommercial/1.0.0",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.clickable {
                        runCatching {
                            uriHandler.openUri("https://polyformproject.org/licenses/noncommercial/1.0.0")
                        }
                    }
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)",
                        modifier = Modifier.padding(10.dp),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 16.sp,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                Text(
                    text = "第三方组件与路由规则声明见随包附带的 THIRD_PARTY_NOTICES.md（含 Apache-2.0 / AndroidX / Jetpack Compose / Material3 及 gaoyifan/china-operator-ip（MIT）等）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    TextButton(onClick = {
                        legalDialogContent = "LICENSE" to loadBundledLegalAsset(context, "LICENSE")
                    }) {
                        Text("LICENSE")
                    }
                    TextButton(onClick = {
                        legalDialogContent = "NOTICE" to loadBundledLegalAsset(context, "NOTICE")
                    }) {
                        Text("NOTICE")
                    }
                    TextButton(onClick = {
                        legalDialogContent = "第三方声明" to loadBundledLegalAsset(context, "THIRD_PARTY_NOTICES.md")
                    }) {
                        Text("THIRD_PARTY_NOTICES")
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
    }

    if (showAppPicker) {
        AppBypassPickerDialog(
            apps = installedApps,
            bypassedSet = effectiveBypassSet,
            onToggleApp = onSetAppBypassed,
            onDismiss = { showAppPicker = false }
        )
    }

    legalDialogContent?.let { (title, body) ->
        AlertDialog(
            onDismissRequest = { legalDialogContent = null },
            title = { Text(title, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    text = body,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 380.dp)
                        .verticalScroll(rememberScrollState()),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    lineHeight = 16.sp
                )
            },
            confirmButton = {
                TextButton(onClick = { legalDialogContent = null }) {
                    Text("关闭")
                }
            }
        )
    }
}

private fun loadBundledLegalAsset(context: android.content.Context, fileName: String): String {
    return try {
        context.assets.open(fileName).bufferedReader(Charsets.UTF_8).use { it.readText() }
    } catch (_: Exception) {
        "当前构建未打包 $fileName，请参阅仓库根目录中的对应文件。"
    }
}

@Composable
private fun AppBypassPickerDialog(
    apps: List<InstalledAppEntry>,
    bypassedSet: Set<String>,
    onToggleApp: (String, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    var query by remember { mutableStateOf("") }
    val filtered = remember(apps, bypassedSet, query) {
        val q = query.trim().lowercase()
        apps.filter { q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
            .sortedWith(compareByDescending<InstalledAppEntry> { bypassedSet.contains(it.packageName) }.thenBy { it.label })
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("应用分流管理（勾选为直连）", style = MaterialTheme.typography.titleMedium) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("搜索应用名称或包名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(filtered, key = { it.packageName }) { app ->
                        val checked = bypassedSet.contains(app.packageName)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onToggleApp(app.packageName, !checked) }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { onToggleApp(app.packageName, it) }
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Text(
                                        text = app.label,
                                        style = MaterialTheme.typography.bodyMedium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (app.isPreset) {
                                        Text(
                                            text = "常用",
                                            fontSize = 10.sp,
                                            color = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }
                                Text(
                                    text = app.packageName,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 10.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("完成") }
        }
    )
}

private fun loadInstalledUserApps(pm: PackageManager, selfPackage: String): List<InstalledAppEntry> {
    val result = ArrayList<InstalledAppEntry>()
    val all = try {
        pm.getInstalledApplications(PackageManager.GET_META_DATA)
    } catch (_: Exception) {
        emptyList()
    }
    for (info in all) {
        if (info.packageName == selfPackage) continue
        val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isUpdatedSystem = (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        val isPreset = CommonBypassApps.packages.contains(info.packageName)
        val hasLauncher = pm.getLaunchIntentForPackage(info.packageName) != null
        if (!isSystem || isUpdatedSystem || isPreset || hasLauncher) {
            val label = try {
                pm.getApplicationLabel(info).toString().ifBlank { info.packageName }
            } catch (_: Exception) {
                info.packageName
            }
            result.add(InstalledAppEntry(info.packageName, label, isPreset))
        }
    }
    return result.sortedBy { it.label }
}

@Composable
private fun SettingsSectionCard(
    title: String,
    content: @Composable () -> Unit
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
            content()
        }
    }
}

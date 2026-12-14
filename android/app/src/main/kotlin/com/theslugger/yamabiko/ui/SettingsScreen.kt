package com.theslugger.yamabiko.ui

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.theslugger.tsubasa.transport.TsubasaEngine
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.ShinkansenLine
import com.theslugger.yamabiko.vpn.RuntimeUiState

@Composable
fun SettingsScreen(
    appConfig: AppConfig,
    runtime: RuntimeUiState,
    currentLine: ShinkansenLine,
    onSetThemeLine: (Int) -> Unit,
    onSetAppearance: (AppearancePreference) -> Unit,
    onClearLogs: () -> Unit,
    onRootGrantVpn: () -> Unit
) {
    val clipboard = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Shinkansen Theme Palette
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

        // 2. Runtime & Root Status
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

        // 3. Diagnostics Logs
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

        Spacer(Modifier.height(12.dp))
    }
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

package com.theslugger.yamabiko.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AddCircle
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.StopCircle
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.theslugger.tsubasa.link.PathStat
import com.theslugger.yamabiko.model.Formatters
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.model.RoutingPolicy
import com.theslugger.yamabiko.model.ThroughputPoint
import com.theslugger.yamabiko.vpn.RuntimeUiState
import com.theslugger.yamabiko.vpn.VpnState
import java.util.Locale

@Composable
fun DashboardScreen(
    activeNode: NodeConfig?,
    routingPolicy: RoutingPolicy,
    runtime: RuntimeUiState,
    onToggleConnection: () -> Unit,
    onSetRoutingPolicy: (RoutingPolicy) -> Unit,
    onSwitchToNodes: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        HeroCard(activeNode, runtime, onToggleConnection, onSwitchToNodes)
        runtime.lastError?.takeIf { it.isNotBlank() }?.let { err ->
            ErrorBannerCard(err)
        }
        RoutingPolicyCard(routingPolicy, onSetRoutingPolicy)
        ScorecardCard(runtime)
        ThroughputCard(runtime)
        MetricsGrid(runtime)
        MultiPathTracksCard(runtime)
        Spacer(Modifier.height(12.dp))
    }
}

@Composable
private fun ErrorBannerCard(message: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Rounded.ErrorOutline,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.size(20.dp)
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
private fun RoutingPolicyCard(
    policy: RoutingPolicy,
    onSelect: (RoutingPolicy) -> Unit
) {
    YamabikoCard {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("分流策略", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
                Text(
                    text = policy.title,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                for (item in RoutingPolicy.entries) {
                    FilterChip(
                        selected = policy == item,
                        onClick = { onSelect(item) },
                        label = { Text(item.title) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
            Text(
                text = policy.subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun YamabikoCard(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp)
    ) {
        Box(modifier = Modifier.padding(16.dp)) {
            content()
        }
    }
}

@Composable
private fun HeroCard(
    activeNode: NodeConfig?,
    runtime: RuntimeUiState,
    onToggleConnection: () -> Unit,
    onSwitchToNodes: () -> Unit
) {
    val isActive = runtime.vpnState == VpnState.CONNECTED || runtime.vpnState == VpnState.CONNECTING
    val isBusy = runtime.vpnState == VpnState.CONNECTING || runtime.vpnState == VpnState.DISCONNECTING
    val statusColor = when (runtime.vpnState) {
        VpnState.CONNECTED -> Color(0xFF2EBF4F)
        VpnState.CONNECTING, VpnState.DISCONNECTING -> Color(0xFFFF9F0A)
        VpnState.DISCONNECTED -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    YamabikoCard {
        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = activeNode?.name?.ifEmpty { activeNode.server } ?: "尚未添加节点",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = activeNode?.server ?: "前往「节点」导入 tsubasa:// 链接",
                        style = MaterialTheme.typography.bodySmall,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(Modifier.width(8.dp))
                Surface(
                    shape = CircleShape,
                    color = statusColor.copy(alpha = 0.14f)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(statusColor)
                        )
                        Text(
                            text = runtime.vpnState.label,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = statusColor
                        )
                    }
                }
            }

            if (activeNode != null) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    CapabilityChip(activeNode.obfsDisplayName, highlighted = true)
                    if (activeNode.paths > 1) CapabilityChip("${activeNode.paths} 路并发", highlighted = false)
                    if (activeNode.portHop.isNotBlank()) CapabilityChip("端口跳跃", highlighted = false)
                    if (activeNode.tcpSNI.isNotBlank()) CapabilityChip("TLS 回落", highlighted = false)
                }
            }

            Button(
                onClick = {
                    if (activeNode == null && !isActive) onSwitchToNodes()
                    else onToggleConnection()
                },
                enabled = !isBusy,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = CircleShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (isActive) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primary,
                    contentColor = if (isActive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onPrimary
                )
            ) {
                if (isBusy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = if (isActive) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onPrimary
                    )
                } else {
                    Icon(
                        imageVector = when {
                            isActive -> Icons.Rounded.StopCircle
                            activeNode != null -> Icons.Rounded.Bolt
                            else -> Icons.Rounded.AddCircle
                        },
                        contentDescription = null,
                        modifier = Modifier.size(20.dp)
                    )
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = when {
                        isActive -> "断开连接"
                        activeNode != null -> "连接"
                        else -> "添加节点"
                    },
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 16.sp
                )
            }
        }
    }
}

@Composable
private fun CapabilityChip(text: String, highlighted: Boolean) {
    Surface(
        shape = CircleShape,
        color = if (highlighted) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Medium,
            color = if (highlighted) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun ScorecardCard(runtime: RuntimeUiState) {
    val sc = runtime.scorecard
    val gradeColor = when (sc.grade) {
        "A" -> Color(0xFF2EBF4F)
        "B" -> Color(0xFF34C759)
        "C" -> Color(0xFFFF9F0A)
        else -> MaterialTheme.colorScheme.error
    }

    YamabikoCard {
        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("抗丢包成效", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    text = sc.modeText,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ScoreCell(
                    title = "公网丢包",
                    value = if (sc.hasSamples) String.format(Locale.US, "%.2f%%", sc.rawLossPct) else "--",
                    sub = "下行恢复前",
                    highlight = false,
                    modifier = Modifier.weight(1f)
                )
                ScoreCell(
                    title = "FEC 补回",
                    value = if (sc.hasSamples) String.format(Locale.US, "%.1f%%", sc.maskedPct) else "--",
                    sub = "${Formatters.compactCount(sc.recoveredCount)} 包",
                    highlight = false,
                    modifier = Modifier.weight(1f)
                )
                ScoreCell(
                    title = "应用层残余",
                    value = if (sc.hasSamples) String.format(Locale.US, "%.2f%%", sc.residualLossPct) else "--",
                    sub = "目标 ≤ 0.1%",
                    highlight = sc.hasSamples && sc.residualLossPct <= 0.5,
                    modifier = Modifier.weight(1f)
                )
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (sc.hasSamples) gradeColor.copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceVariant
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(
                            text = if (sc.hasSamples) sc.grade else "-",
                            fontWeight = FontWeight.Black,
                            fontSize = 18.sp,
                            color = if (sc.hasSamples) gradeColor else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = if (sc.hasSamples) "${sc.score} 分" else "-- 分",
                            fontWeight = FontWeight.SemiBold,
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                    Text(
                        text = if (sc.hasSamples) {
                            "${sc.verdict} · 抖动 +${sc.jitterMs.toInt()} ms"
                        } else "连接后实时评估",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun ScoreCell(
    title: String,
    value: String,
    sub: String,
    highlight: Boolean,
    modifier: Modifier = Modifier
) {
    val bg = if (highlight) Color(0xFF2EBF4F).copy(alpha = 0.12f) else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f)
    val valColor = if (highlight) Color(0xFF2EBF4F) else MaterialTheme.colorScheme.onSurface
    Surface(modifier = modifier, shape = RoundedCornerShape(12.dp), color = bg) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, fontWeight = FontWeight.Bold, fontSize = 16.sp, color = valColor, maxLines = 1)
            Text(sub, style = MaterialTheme.typography.labelSmall, fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}

@Composable
private fun ThroughputCard(runtime: RuntimeUiState) {
    val accent = MaterialTheme.colorScheme.primary
    val upColor = MaterialTheme.colorScheme.secondary
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)

    YamabikoCard {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("实时速率", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "↓ ${Formatters.speedMbps(runtime.currentDownMbps)}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = accent
                    )
                    Text(
                        text = "↑ ${Formatters.speedMbps(runtime.currentUpMbps)}",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Medium,
                        color = upColor
                    )
                }
            }

            if (runtime.throughput.size < 2) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(104.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "连接后绘制实时吞吐曲线",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                val peak = runtime.throughput.maxOf { maxOf(it.downMbps, it.upMbps) }
                val ceiling = Formatters.niceCeiling(peak)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(104.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    ThroughputCanvas(
                        points = runtime.throughput,
                        ceiling = ceiling,
                        downColor = accent,
                        upColor = upColor,
                        gridColor = gridColor,
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxSize()
                    )
                    Column(
                        modifier = Modifier
                            .padding(start = 6.dp)
                            .height(104.dp),
                        verticalArrangement = Arrangement.SpaceBetween,
                        horizontalAlignment = Alignment.End
                    ) {
                        Text(Formatters.axisSpeedLabel(ceiling), fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(Formatters.axisSpeedLabel(ceiling / 2.0), fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("0", fontSize = 10.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

@Composable
private fun ThroughputCanvas(
    points: List<ThroughputPoint>,
    ceiling: Double,
    downColor: Color,
    upColor: Color,
    gridColor: Color,
    modifier: Modifier = Modifier
) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        if (w <= 0f || h <= 0f || points.size < 2) return@Canvas

        // Horizontal subtle guide lines
        for (frac in floatArrayOf(0.05f, 0.5f, 0.95f)) {
            drawLine(gridColor, Offset(0f, h * frac), Offset(w, h * frac), strokeWidth = 1f)
        }

        val stepX = w / (points.size - 1).coerceAtLeast(1)

        fun buildCurve(selector: (ThroughputPoint) -> Double): Pair<Path, Path> {
            val line = Path()
            val fill = Path()
            val pts = points.mapIndexed { idx, p ->
                val x = idx * stepX
                val yFrac = (selector(p) / ceiling).coerceIn(0.0, 1.0).toFloat()
                Offset(x, h * (0.95f - 0.88f * yFrac))
            }
            line.moveTo(pts[0].x, pts[0].y)
            fill.moveTo(pts[0].x, h * 0.95f)
            fill.lineTo(pts[0].x, pts[0].y)
            for (i in 1 until pts.size) {
                val p0 = pts[i - 1]
                val p1 = pts[i]
                val midX = (p0.x + p1.x) / 2f
                line.cubicTo(midX, p0.y, midX, p1.y, p1.x, p1.y)
                fill.cubicTo(midX, p0.y, midX, p1.y, p1.x, p1.y)
            }
            fill.lineTo(pts.last().x, h * 0.95f)
            fill.close()
            return line to fill
        }

        val (downLine, downFill) = buildCurve { it.downMbps }
        val (upLine, _) = buildCurve { it.upMbps }

        drawPath(
            path = downFill,
            brush = Brush.verticalGradient(listOf(downColor.copy(alpha = 0.28f), downColor.copy(alpha = 0.02f)))
        )
        drawPath(downLine, color = downColor, style = Stroke(width = 4.5f, cap = StrokeCap.Round))
        drawPath(upLine, color = upColor.copy(alpha = 0.85f), style = Stroke(width = 3.0f, cap = StrokeCap.Round))
    }
}

@Composable
private fun MetricsGrid(runtime: RuntimeUiState) {
    val st = runtime.telemetry.stats
    val running = runtime.telemetry.running

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            KpiCard(
                title = "当前延迟",
                value = if (running) Formatters.rtt(st.rttMs) else "-- ms",
                sub = if (running && st.minRttMs > 0) "最低 ${Formatters.rtt(st.minRttMs)}" else "等待测速…",
                modifier = Modifier.weight(1f)
            )
            KpiCard(
                title = "传输通道",
                value = if (running) runtime.telemetry.transport.uppercase() else "--",
                sub = if (running && st.maxWire > 0) "PMTU ${st.maxWire} B" else "PMTU -- B",
                modifier = Modifier.weight(1f)
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            KpiCard(
                title = "累计下行",
                value = Formatters.bytes(st.bytesDown),
                sub = if (running) "已交付 ${Formatters.compactCount(st.delivered)} 包" else "未运行",
                modifier = Modifier.weight(1f)
            )
            KpiCard(
                title = "累计上行",
                value = Formatters.bytes(st.bytesUp),
                sub = if (running) "运行 ${Formatters.duration(runtime.telemetry.uptimeSeconds)}" else "未运行",
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun KpiCard(title: String, value: String, sub: String, modifier: Modifier = Modifier) {
    YamabikoCard(modifier = modifier) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, fontWeight = FontWeight.Bold, fontSize = 20.sp, maxLines = 1)
            Text(sub, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
        }
    }
}

@Composable
private fun MultiPathTracksCard(runtime: RuntimeUiState) {
    val paths = runtime.telemetry.paths
    val activeCount = paths.count { it.active && !it.dead }

    YamabikoCard {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("多路径轨道", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(
                    text = if (paths.isEmpty()) "未运行" else "$activeCount/${paths.size} 条承载",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (paths.isEmpty()) {
                Text(
                    text = "连接后实时展示各路径 RTT 与探测状态",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                for (p in paths) {
                    TrackRow(p)
                }
            }
        }
    }
}

@Composable
private fun TrackRow(p: PathStat) {
    val dotColor = when {
        p.dead -> MaterialTheme.colorScheme.error
        p.active -> Color(0xFF2EBF4F)
        else -> Color(0xFFFF9F0A)
    }
    val statusText = when {
        p.dead -> "离线"
        p.active -> "承载"
        else -> "热备"
    }
    val lossText = p.loss?.let { String.format(Locale.US, "%.1f%%", it * 100.0) } ?: "探测中"

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Track #${p.id}",
                    fontWeight = FontWeight.SemiBold,
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(dotColor)
                )
                Text(statusText, style = MaterialTheme.typography.labelSmall, color = dotColor, fontWeight = FontWeight.Medium)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = if (p.rttMs > 0) "${p.rttMs} ms" else "-- ms",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = lossText,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

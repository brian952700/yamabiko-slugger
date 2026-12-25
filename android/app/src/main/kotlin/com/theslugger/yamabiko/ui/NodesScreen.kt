package com.theslugger.yamabiko.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.NetworkPing
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.theslugger.tsubasa.transport.NodeProbeResult
import com.theslugger.tsubasa.transport.NodeProbeStatus
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.NodeConfig
import com.theslugger.yamabiko.vpn.RuntimeUiState

@Composable
fun NodesScreen(
    appConfig: AppConfig,
    runtime: RuntimeUiState,
    probeResults: Map<String, NodeProbeResult> = emptyMap(),
    probingNodes: Boolean = false,
    onProbeNodes: () -> Unit = {},
    onSelectNode: (String) -> Unit,
    onUpsertNode: (NodeConfig) -> Unit,
    onDeleteNode: (String) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var showImportDialog by remember { mutableStateOf(false) }
    var editingNode by remember { mutableStateOf<NodeConfig?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = { showImportDialog = true },
                modifier = Modifier.weight(1f),
                shape = CircleShape
            ) {
                Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("导入链接")
            }
            OutlinedButton(
                onClick = { editingNode = NodeConfig.emptyTemplate() },
                modifier = Modifier.weight(1f),
                shape = CircleShape
            ) {
                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(6.dp))
                Text("手动添加")
            }
            if (appConfig.nodes.isNotEmpty()) {
                OutlinedButton(
                    onClick = onProbeNodes,
                    enabled = !probingNodes,
                    shape = CircleShape
                ) {
                    if (probingNodes) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Rounded.NetworkPing, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    Spacer(Modifier.width(4.dp))
                    Text("测速")
                }
            }
        }

        if (appConfig.nodes.isEmpty()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("尚未配置任何节点", fontWeight = FontWeight.SemiBold)
                    Text(
                        text = "支持直接粘贴 tsubasa:// 链接导入（与 iOS / macOS 互通）或点击「手动添加」填写服务端地址与密码。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            for (node in appConfig.nodes) {
                val isSelected = node.id == appConfig.activeNode?.id
                NodeCard(
                    node = node,
                    selected = isSelected,
                    probeResult = probeResults[node.id],
                    onClick = { onSelectNode(node.id) },
                    onCopyUri = { clipboard.setText(AnnotatedString(node.shareURI)) },
                    onEdit = { editingNode = node },
                    onDelete = { onDeleteNode(node.id) }
                )
            }
        }

        Spacer(Modifier.height(12.dp))
    }

    if (showImportDialog) {
        ImportUriDialog(
            onDismiss = { showImportDialog = false },
            onImported = { node ->
                onUpsertNode(node)
                showImportDialog = false
            }
        )
    }

    editingNode?.let { draft ->
        NodeEditorDialog(
            initial = draft,
            onDismiss = { editingNode = null },
            onSave = { saved ->
                onUpsertNode(saved)
                editingNode = null
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NodeCard(
    node: NodeConfig,
    selected: Boolean,
    probeResult: NodeProbeResult?,
    onClick: () -> Unit,
    onCopyUri: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        border = if (selected) BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary) else null
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (selected) {
                        Icon(
                            Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    Column {
                        Text(
                            text = node.name.ifEmpty { node.server },
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = node.server,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Row {
                    IconButton(onClick = onCopyUri) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "复制链接", modifier = Modifier.size(18.dp))
                    }
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Rounded.Edit, contentDescription = "编辑", modifier = Modifier.size(18.dp))
                    }
                    IconButton(onClick = onDelete) {
                        Icon(
                            Icons.Rounded.DeleteOutline,
                            contentDescription = "删除",
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                probeResult?.let { ProbeRttBadge(it) }
                MiniTag(node.obfsShortName)
                if (node.pqEnabled || node.isMimicMode) MiniTag("PQ")
                MiniTag("${node.paths}路")
                if (node.also.isNotEmpty()) MiniTag("+${node.also.size}备用")
                if (node.portHop.isNotBlank()) MiniTag("跳港 ${node.portHop}")
                if (node.isMimicMode && node.effectiveCoverDomain.isNotBlank()) {
                    MiniTag(node.effectiveCoverDomain)
                } else if (node.tcpSNI.isNotBlank()) {
                    MiniTag("TLS")
                }
            }
        }
    }
}

@Composable
private fun ProbeRttBadge(res: NodeProbeResult) {
    val (bg, fg, label) = when (res.status) {
        NodeProbeStatus.REACHABLE -> {
            val ms = res.rttMs ?: 0
            val color = when {
                ms < 120 -> Color(0xFF1F9D45)
                ms < 300 -> Color(0xFFD9820B)
                else -> Color(0xFFD13438)
            }
            Triple(color.copy(alpha = 0.16f), color, "${ms} ms")
        }
        NodeProbeStatus.SKIPPED_FAKETCP, NodeProbeStatus.UNANSWERED_FAKETCP -> {
            Triple(
                MaterialTheme.colorScheme.secondaryContainer,
                MaterialTheme.colorScheme.onSecondaryContainer,
                res.detail.ifEmpty { "Fake-TCP 未测" }
            )
        }
        NodeProbeStatus.UNREACHABLE -> {
            Triple(
                MaterialTheme.colorScheme.errorContainer,
                MaterialTheme.colorScheme.onErrorContainer,
                res.detail.ifEmpty { "超时" }
            )
        }
    }
    Surface(shape = CircleShape, color = bg) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelSmall,
            fontFamily = if (res.status == NodeProbeStatus.REACHABLE) FontFamily.Monospace else FontFamily.Default,
            fontWeight = FontWeight.SemiBold,
            color = fg
        )
    }
}

@Composable
private fun MiniTag(text: String) {
    Surface(shape = CircleShape, color = MaterialTheme.colorScheme.surfaceVariant) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun ImportUriDialog(
    onDismiss: () -> Unit,
    onImported: (NodeConfig) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var raw by remember { mutableStateOf("") }
    var customName by remember { mutableStateOf("") }
    var err by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("导入 tsubasa:// 节点") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = raw,
                    onValueChange = { raw = it; err = null },
                    label = { Text("tsubasa:// 链接或 主机:端口") },
                    singleLine = false,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = customName,
                    onValueChange = { customName = it },
                    label = { Text("自定义名称（可选）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                TextButton(onClick = {
                    clipboard.getText()?.text?.let { raw = it.trim() }
                }) {
                    Text("从剪贴板粘贴")
                }
                if (err != null) {
                    Text(err!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                try {
                    onImported(NodeConfig.parseImport(raw, customName))
                } catch (e: Exception) {
                    err = e.message ?: "链接格式无效"
                }
            }) {
                Text("导入")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NodeEditorDialog(
    initial: NodeConfig,
    onDismiss: () -> Unit,
    onSave: (NodeConfig) -> Unit
) {
    var name by remember { mutableStateOf(initial.name) }
    var server by remember { mutableStateOf(initial.server) }
    var password by remember { mutableStateOf(initial.password) }
    var showPassword by remember { mutableStateOf(false) }
    var transport by remember { mutableStateOf(initial.transport.ifEmpty { "auto" }) }
    var look by remember { mutableStateOf(initial.look.trim().lowercase()) }
    var obfs by remember { mutableStateOf(initial.obfsPrefix.ifEmpty { "quic" }) }
    var pqEnabled by remember { mutableStateOf(initial.pqEnabled) }
    var portHop by remember { mutableStateOf(initial.portHop) }
    var paths by remember { mutableStateOf(initial.paths.toString()) }
    var coverOrSni by remember { mutableStateOf(initial.effectiveCoverDomain) }
    var alsoRaw by remember { mutableStateOf(initial.also.joinToString(", ")) }
    var err by remember { mutableStateOf<String?>(null) }

    val isMimic = look == "quic" || look == "tls"

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial.server.isEmpty()) "添加节点" else "编辑节点") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("名称") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = server,
                    onValueChange = { server = it; err = null },
                    label = { Text("服务器 (IP:端口)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("密码") },
                    singleLine = true,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = null
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                Text("传输协议", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (tr in listOf("auto", "udp", "tcp")) {
                        FilterChip(
                            selected = transport == tr,
                            onClick = { transport = tr },
                            label = { Text(tr.uppercase()) }
                        )
                    }
                }

                if (initial.usesFakeTCPFallbackOnAndroid || transport.startsWith("faketcp", ignoreCase = true)) {
                    Text(
                        text = "提示：非 Root Android VpnService 不支持原始套接字 Fake-TCP，连接时将自动回落至 TCP/TLS 拟态或标准 TLS。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                Text("外层伪装 / 浏览器拟态", style = MaterialTheme.typography.labelMedium)
                Text(
                    text = "tsubasa v312.25+ 服务端会自动识别客户端伪装模式（明文 / obfs / Chrome QUIC），无需在服务端重复匹配。",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    FilterChip(
                        selected = look == "quic",
                        onClick = { look = "quic"; pqEnabled = true; err = null },
                        label = { Text("QUIC 浏览器拟态 (Chrome)") }
                    )
                    FilterChip(
                        selected = look == "tls",
                        onClick = { look = "tls"; pqEnabled = true; err = null },
                        label = { Text("TLS 浏览器拟态 (Chrome)") }
                    )
                    for (o in listOf("quic", "dtls", "tls", "none")) {
                        val label = if (o == "none") "随机流" else "${o.uppercase()} 伪装"
                        FilterChip(
                            selected = !isMimic && obfs == o,
                            onClick = { look = ""; obfs = o; err = null },
                            label = { Text(label) }
                        )
                    }
                }

                OutlinedTextField(
                    value = coverOrSni,
                    onValueChange = { coverOrSni = it; err = null },
                    label = {
                        Text(
                            if (isMimic) "伪装域名 / Cover Domain (SNI，必填)"
                            else "TCP/TLS 回落 SNI（可选）"
                        )
                    },
                    placeholder = { Text("www.cloudflare.com") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("后量子加密 (ML-KEM-768)", style = MaterialTheme.typography.labelMedium)
                        Text(
                            text = if (isMimic) "Chrome 158 1-RTT 拟态默认开启混合后量子握手" else "握手后升级至抗量子会话密钥",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = if (isMimic) true else pqEnabled,
                        onCheckedChange = { if (!isMimic) pqEnabled = it },
                        enabled = !isMimic
                    )
                }

                OutlinedTextField(
                    value = portHop,
                    onValueChange = { portHop = it },
                    label = { Text("端口跳跃 (如 15000-15999，留空关闭)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = paths,
                    onValueChange = { paths = it.filter { c -> c.isDigit() } },
                    label = { Text("多路径并发数 (1–8)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = alsoRaw,
                    onValueChange = { alsoRaw = it },
                    label = { Text("备用服务器地址 also=（逗号分隔，可选）") },
                    placeholder = { Text("203.0.113.20:15300, [2001:db8::1]") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (err != null) {
                    Text(err!!, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(onClick = {
                val trimmedServer = server.trim()
                if (!trimmedServer.contains(":")) {
                    err = "服务器格式必须为 主机:端口"
                    return@Button
                }
                val trimmedCover = coverOrSni.trim()
                if (isMimic && trimmedCover.isEmpty()) {
                    err = "启用浏览器拟态必须填写伪装域名（如 www.cloudflare.com）"
                    return@Button
                }
                val p = (paths.toIntOrNull() ?: 4).coerceIn(1, 8)
                val parsedAlso = alsoRaw.split(',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
                onSave(
                    initial.copy(
                        name = name.trim().ifEmpty { trimmedServer },
                        server = trimmedServer,
                        password = password,
                        transport = transport,
                        obfsEnabled = !isMimic && obfs != "none",
                        obfsPrefix = obfs,
                        look = look,
                        lookName = if (isMimic) trimmedCover else "",
                        pqEnabled = if (isMimic) true else pqEnabled,
                        portHop = portHop.trim(),
                        paths = p,
                        tcpSNI = trimmedCover,
                        also = parsedAlso
                    )
                )
            }) {
                Text("保存")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

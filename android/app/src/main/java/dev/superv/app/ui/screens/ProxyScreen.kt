package dev.superv.app.ui.screens

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.model.VpnStatus
import dev.superv.app.core.rules.RoutingMode
import dev.superv.app.data.SuperVStore
import dev.superv.app.ui.theme.SuperVColors
import dev.superv.app.ui.theme.SuperVPanel
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProxyScreen(
    onToggleVpn: () -> Unit
) {
    val p = SuperVColors.current
    val scope = rememberCoroutineScope()

    val status by SuperVStore.status.collectAsState()
    val nodes by SuperVStore.nodes.collectAsState()
    val selectedNodeId by SuperVStore.selectedNodeId.collectAsState()
    val subscriptions by SuperVStore.subscriptions.collectAsState()
    val activeSubId by SuperVStore.activeSubscriptionId.collectAsState()
    val routingMode by SuperVStore.routingMode.collectAsState()
    val latencies by SuperVStore.nodeLatencies.collectAsState()
    val isTestingLatencies by SuperVStore.isTestingLatencies.collectAsState()
    val isLoadingSub by SuperVStore.isLoadingSubscription.collectAsState()
    val isProbing by SuperVStore.isProbingConnectivity.collectAsState()
    val probeResults by SuperVStore.connectivityResults.collectAsState()
    val probeStatusText by SuperVStore.connectivityStatusText.collectAsState()
    val metrics by SuperVStore.metrics.collectAsState()
    val lastError by SuperVStore.lastError.collectAsState()

    var showSubSheet by remember { mutableStateOf(false) }
    var showAddSubDialog by remember { mutableStateOf(false) }
    var showPasteDialog by remember { mutableStateOf(false) }
    var draftName by remember { mutableStateOf("") }
    var draftUrl by remember { mutableStateOf("") }
    var pasteText by remember { mutableStateOf("") }

    val selectedNode = nodes.firstOrNull { it.id == selectedNodeId }
    val activeSub = subscriptions.firstOrNull { it.id == activeSubId }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(p.page)
    ) {
        TopAppBar(
            title = { Text("代理", fontWeight = FontWeight.Bold, color = p.label) },
            windowInsets = WindowInsets(0.dp),
            colors = TopAppBarDefaults.topAppBarColors(containerColor = p.page),
            actions = {
                TextButton(onClick = { showSubSheet = true }) {
                    Icon(Icons.Rounded.Layers, contentDescription = null, modifier = Modifier.size(18.dp), tint = p.tint)
                    Spacer(Modifier.width(4.dp))
                    Text("订阅", color = p.tint, fontWeight = FontWeight.SemiBold)
                }
            }
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // 1. Connection Panel (mirrors iOS ProxyView.connectionPanel)
            item {
                SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = status.displayText,
                                fontSize = 26.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = p.label
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = selectedNode?.let { parseNodeDisplay(it.name).title } ?: "未选节点",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Medium,
                                color = if (selectedNode == null) p.warning else p.label,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (activeSub != null) {
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = activeSub.name,
                                    fontSize = 12.sp,
                                    color = p.secondary
                                )
                            }
                        }
                        Spacer(Modifier.width(12.dp))
                        StatusShieldBadge(connected = status == VpnStatus.CONNECTED)
                    }

                    Spacer(Modifier.height(14.dp))

                    // Segmented Routing Mode Picker (规则 / 全局 / 直连)
                    RoutingModeSegmentedControl(
                        selected = routingMode,
                        onSelect = { SuperVStore.setRoutingMode(it) }
                    )

                    Spacer(Modifier.height(14.dp))

                    // 5-state gradient Connect button
                    ConnectHeroButton(
                        status = status,
                        hasNode = selectedNode != null,
                        onClick = onToggleVpn
                    )

                    // Live 50 MB Memory Gauge when connected
                    if (status == VpnStatus.CONNECTED && metrics != null) {
                        Spacer(Modifier.height(12.dp))
                        MemoryGaugeBar(
                            currentMB = metrics!!.memoryFootprintMB,
                            peakMB = metrics!!.peakMemoryMB,
                            activeStreams = metrics!!.activeStreams
                        )
                    }
                }
            }

            // 2. Connectivity Panel (mirrors iOS ProxyView.connectivityPanel)
            item {
                val failedItems = if (status == VpnStatus.CONNECTED) probeResults.filter { !it.ok } else emptyList()
                val hasResult = status == VpnStatus.CONNECTED && probeStatusText.isNotEmpty() && !isProbing
                SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("连通测试", fontSize = 12.sp, fontWeight = FontWeight.Medium, color = p.secondary)
                        Spacer(Modifier.weight(1f))
                        OutlinedButton(
                            onClick = { scope.launch { SuperVStore.runConnectivityProbe() } },
                            enabled = status == VpnStatus.CONNECTED && !isProbing,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("测试连通", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (isProbing) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = p.tint)
                        } else {
                            Icon(
                                imageVector = when {
                                    hasResult && failedItems.isNotEmpty() -> Icons.Rounded.ErrorOutline
                                    hasResult -> Icons.Rounded.CheckCircle
                                    else -> Icons.Rounded.Shield
                                },
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                                tint = when {
                                    hasResult && failedItems.isNotEmpty() -> p.danger
                                    hasResult -> p.success
                                    else -> p.secondary
                                }
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = when {
                                isProbing || hasResult -> probeStatusText
                                status == VpnStatus.CONNECTED -> "点击测试 Google / Baidu / GitHub"
                                else -> "连接后可测试"
                            },
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = p.label
                        )
                    }
                    if (failedItems.isNotEmpty() && !isProbing) {
                        Spacer(Modifier.height(8.dp))
                        HorizontalDivider(color = p.separator)
                        Spacer(Modifier.height(6.dp))
                        failedItems.forEach { item ->
                            Text(item.name, fontSize = 13.sp, fontWeight = FontWeight.Medium, color = p.label)
                            Text(item.detail, fontSize = 12.sp, color = p.secondary)
                            Spacer(Modifier.height(4.dp))
                        }
                    }
                }
            }

            // 3. Node Grid Header (mirrors iOS nodeGrid header + 测速 / 选最快)
            item {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("节点", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = p.label)
                    Spacer(Modifier.width(8.dp))
                    Surface(color = p.fill, shape = CircleShape) {
                        Text(
                            text = nodes.size.toString(),
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = p.secondary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                        )
                    }
                    Spacer(Modifier.weight(1f))
                    if (nodes.isNotEmpty()) {
                        OutlinedButton(
                            onClick = { scope.launch { SuperVStore.testAllNodesLatency() } },
                            enabled = !isTestingLatencies,
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            if (isTestingLatencies) {
                                CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(2.dp))
                                Text("测速", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                        if (latencies.values.any { it > 0 }) {
                            Spacer(Modifier.width(6.dp))
                            OutlinedButton(
                                onClick = { SuperVStore.selectFastestNode() },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                shape = RoundedCornerShape(12.dp)
                            ) {
                                Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(15.dp))
                                Spacer(Modifier.width(2.dp))
                                Text("选最快", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }

            // 4. Node Grid Content (2 columns matching iOS LazyVGrid)
            if (isLoadingSub) {
                item {
                    SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                            Spacer(Modifier.width(12.dp))
                            Text("正在拉取订阅…", color = p.secondary)
                        }
                    }
                }
            } else if (nodes.isEmpty()) {
                item {
                    SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                        Text("暂无节点，点击右上角「订阅」导入 Clash / Surge 配置", color = p.secondary, fontSize = 14.sp)
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = { showSubSheet = true }) {
                                Text("配置订阅")
                            }
                            OutlinedButton(onClick = {
                                pasteText = ""
                                showPasteDialog = true
                            }) {
                                Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("粘贴导入")
                            }
                        }
                    }
                }
            } else {
                val rows = nodes.chunked(2)
                items(rows.size) { rowIdx ->
                    val pair = rows[rowIdx]
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        pair.forEach { node ->
                            NodeGridCard(
                                node = node,
                                selected = node.id == selectedNodeId,
                                latencyMs = latencies[node.id],
                                modifier = Modifier.weight(1f),
                                onClick = { SuperVStore.selectNode(node.id) }
                            )
                        }
                        if (pair.size == 1) {
                            Spacer(Modifier.weight(1f))
                        }
                    }
                }
            }

            if (!lastError.isNullOrEmpty()) {
                item {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.padding(horizontal = 4.dp)
                    ) {
                        Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = p.danger, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(lastError!!, color = p.danger, fontSize = 12.sp)
                    }
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    // Subscription management bottom sheet
    if (showSubSheet) {
        ModalBottomSheet(
            onDismissRequest = { showSubSheet = false },
            containerColor = p.page
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("订阅服务", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = p.label)
                    Spacer(Modifier.weight(1f))
                    TextButton(onClick = {
                        draftName = ""
                        draftUrl = ""
                        showAddSubDialog = true
                    }) {
                        Text("+ 添加订阅", color = p.tint, fontWeight = FontWeight.SemiBold)
                    }
                }

                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp, padding = 10.dp) {
                    subscriptions.forEachIndexed { idx, profile ->
                        val active = profile.id == activeSubId
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { SuperVStore.selectSubscription(profile.id) }
                                .padding(horizontal = 8.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Icon(
                                imageVector = if (active) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                contentDescription = null,
                                tint = if (active) p.tint else p.secondary,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(Modifier.width(10.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(profile.name, fontWeight = FontWeight.Medium, color = p.label)
                                Text(
                                    text = profile.lastError ?: "${profile.usableCount} 节点",
                                    fontSize = 12.sp,
                                    color = if (profile.lastError != null) p.danger else p.secondary,
                                    maxLines = 2
                                )
                            }
                            if (subscriptions.size > 1) {
                                IconButton(onClick = { SuperVStore.deleteSubscription(profile.id) }) {
                                    Icon(Icons.Rounded.Delete, contentDescription = "删除", tint = p.danger, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                        if (idx < subscriptions.lastIndex) HorizontalDivider(color = p.separator)
                    }
                }

                if (activeSub != null) {
                    OutlinedTextField(
                        value = activeSub.url,
                        onValueChange = { SuperVStore.updateActiveSubscriptionUrl(it) },
                        label = { Text("当前订阅 URL（${activeSub.name}）") },
                        modifier = Modifier.fillMaxWidth(),
                        maxLines = 3
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    SuperVStore.fetchActiveSubscription()
                                    if (SuperVStore.lastError.value == null) showSubSheet = false
                                }
                            },
                            enabled = !isLoadingSub,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (isLoadingSub) "拉取中…" else "拉取更新节点", fontWeight = FontWeight.SemiBold)
                        }
                        OutlinedButton(
                            onClick = {
                                pasteText = ""
                                showPasteDialog = true
                            },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("粘贴配置导入")
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }

    if (showAddSubDialog) {
        AlertDialog(
            onDismissRequest = { showAddSubDialog = false },
            title = { Text("添加订阅") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = draftName,
                        onValueChange = { draftName = it },
                        label = { Text("名称") },
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = draftUrl,
                        onValueChange = { draftUrl = it },
                        label = { Text("订阅 URL") },
                        maxLines = 3
                    )
                }
            },
            confirmButton = {
                TextButton(
                    enabled = draftUrl.trim().isNotEmpty(),
                    onClick = {
                        val name = draftName.trim().ifEmpty { "订阅 ${subscriptions.size + 1}" }
                        SuperVStore.addSubscription(name, draftUrl.trim())
                        showAddSubDialog = false
                        scope.launch { SuperVStore.fetchActiveSubscription() }
                    }
                ) { Text("添加") }
            },
            dismissButton = {
                TextButton(onClick = { showAddSubDialog = false }) { Text("取消") }
            }
        )
    }

    if (showPasteDialog) {
        AlertDialog(
            onDismissRequest = { showPasteDialog = false },
            title = { Text("粘贴 Clash YAML / Surge 配置") },
            text = {
                OutlinedTextField(
                    value = pasteText,
                    onValueChange = { pasteText = it },
                    modifier = Modifier.fillMaxWidth().height(200.dp),
                    placeholder = { Text("proxies:\n  - {name: ...}") }
                )
            },
            confirmButton = {
                TextButton(
                    enabled = pasteText.trim().isNotEmpty(),
                    onClick = {
                        SuperVStore.importSubscriptionText(pasteText)
                        showPasteDialog = false
                        if (SuperVStore.lastError.value == null) showSubSheet = false
                    }
                ) { Text("导入") }
            },
            dismissButton = {
                TextButton(onClick = { showPasteDialog = false }) { Text("取消") }
            }
        )
    }
}

@Composable
private fun StatusShieldBadge(connected: Boolean) {
    val p = SuperVColors.current
    Box(
        modifier = Modifier
            .size(62.dp)
            .clip(CircleShape)
            .background(if (connected) p.successWash else p.tintWash)
            .padding(5.dp)
            .border(1.5.dp, if (connected) p.successEdge else p.tintEdge, CircleShape),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = if (connected) Icons.Rounded.VerifiedUser else Icons.Rounded.Shield,
            contentDescription = null,
            tint = if (connected) p.success else p.tint,
            modifier = Modifier.size(28.dp)
        )
    }
}

@Composable
private fun RoutingModeSegmentedControl(
    selected: RoutingMode,
    onSelect: (RoutingMode) -> Unit
) {
    val p = SuperVColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(p.fill)
            .padding(3.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        RoutingMode.entries.forEach { mode ->
            val isSelected = mode == selected
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(9.dp))
                    .background(if (isSelected) p.row else Color.Transparent)
                    .clickable { onSelect(mode) }
                    .padding(vertical = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = mode.displayName,
                    fontSize = 13.sp,
                    fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (isSelected) p.label else p.secondary
                )
            }
        }
    }
}

@Composable
private fun ConnectHeroButton(
    status: VpnStatus,
    hasNode: Boolean,
    onClick: () -> Unit
) {
    val p = SuperVColors.current
    val isBusy = status == VpnStatus.CONNECTING || status == VpnStatus.DISCONNECTING
    val isActive = status == VpnStatus.CONNECTED
    val isBlocked = !hasNode && !isActive && !isBusy
    val enabled = !isBusy && !isBlocked

    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.98f else 1f, label = "connectScale")

    val brush = when {
        isBlocked -> Brush.linearGradient(listOf(p.fill, p.fill))
        isActive -> Brush.linearGradient(listOf(p.activeTop, p.activeBottom))
        else -> Brush.linearGradient(listOf(p.readyTop, p.readyBottom))
    }
    val fg = if (isBlocked) p.secondary else p.onAccent
    val title = when {
        isBlocked -> "请先选择节点"
        status == VpnStatus.CONNECTING -> "正在连接…"
        status == VpnStatus.DISCONNECTING -> "正在断开…"
        isActive -> "断开连接"
        else -> "连接"
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(58.dp)
            .scale(scale)
            .clip(RoundedCornerShape(18.dp))
            .background(brush)
            .border(1.dp, if (isBlocked) p.panelStroke else Color.White.copy(alpha = 0.22f), RoundedCornerShape(18.dp))
            .clickable(enabled = enabled, interactionSource = interactionSource, indication = null, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(CircleShape)
                    .background(if (isBlocked) p.separator else Color.White.copy(alpha = 0.22f)),
                contentAlignment = Alignment.Center
            ) {
                if (isBusy) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = fg)
                } else {
                    Icon(
                        imageVector = if (isBlocked) Icons.Rounded.Warning else Icons.Rounded.PowerSettingsNew,
                        contentDescription = null,
                        tint = fg,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
            Text(title, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = fg)
        }
    }
}

@Composable
fun MemoryGaugeBar(
    currentMB: Double,
    peakMB: Double,
    activeStreams: Int,
    label: String = "隧道内存水位"
) {
    val p = SuperVColors.current
    val ratio = (currentMB / 50.0).coerceIn(0.05, 1.0).toFloat()
    val barColor = when {
        currentMB < 30.0 -> p.success
        currentMB < 42.0 -> p.warning
        else -> p.danger
    }
    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(label, fontSize = 11.sp, color = p.secondary)
            Spacer(Modifier.weight(1f))
            Text(
                text = "%.1f / 50 MB · 峰值 %.1f · %d 流".format(currentMB, peakMB, activeStreams),
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = FontFamily.Monospace,
                color = barColor
            )
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(6.dp)
                .clip(CircleShape)
                .background(p.fill)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth(ratio)
                    .height(6.dp)
                    .clip(CircleShape)
                    .background(barColor)
            )
        }
    }
}

@Composable
private fun NodeGridCard(
    node: ProxyNode,
    selected: Boolean,
    latencyMs: Int?,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val p = SuperVColors.current
    val display = remember(node.name) { parseNodeDisplay(node.name) }
    val shape = RoundedCornerShape(15.dp)

    Surface(
        modifier = modifier
            .clip(shape)
            .clickable(onClick = onClick),
        shape = shape,
        color = if (selected) p.tintWash else p.row,
        border = BorderStroke(1.dp, if (selected) p.tintEdge else p.panelStroke)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 9.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (display.regionCode != null) {
                    Text(
                        text = display.regionCode,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace,
                        color = p.secondary
                    )
                    Spacer(Modifier.width(5.dp))
                }
                Text(
                    text = display.title,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = p.label,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (selected) {
                    Spacer(Modifier.width(4.dp))
                    Icon(
                        imageVector = Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = p.tint,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Surface(color = p.fill, shape = CircleShape) {
                    Text(
                        text = node.protocolBadge,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Medium,
                        color = p.secondary,
                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                    )
                }
                Spacer(Modifier.weight(1f))
                if (latencyMs != null) {
                    val color = when {
                        latencyMs <= 0 -> p.danger
                        latencyMs < 120 -> p.success
                        latencyMs < 300 -> p.warning
                        else -> p.danger
                    }
                    Text(
                        text = if (latencyMs > 0) "$latencyMs ms" else "超时",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace,
                        color = color
                    )
                }
            }
        }
    }
}

private data class NodeDisplay(val title: String, val regionCode: String?)

/** Mirrors iOS `ProxyView.NodeDisplayName` — extracts flag emoji country code (e.g. 🇯🇵 -> JP). */
private fun parseNodeDisplay(name: String): NodeDisplay {
    val cps = name.codePoints().toArray()
    if (cps.size >= 2 && cps[0] in 0x1F1E6..0x1F1FF && cps[1] in 0x1F1E6..0x1F1FF) {
        val c1 = (cps[0] - 0x1F1E6 + 'A'.code).toChar()
        val c2 = (cps[1] - 0x1F1E6 + 'A'.code).toChar()
        val code = "$c1$c2"
        val rest = String(cps, 2, cps.size - 2).trim()
        return if (rest.isEmpty()) NodeDisplay(code, null) else NodeDisplay(rest, code)
    }
    return NodeDisplay(name, null)
}

package dev.superv.app.ui.screens

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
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
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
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
import dev.superv.app.ui.theme.TonalPill
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProxyScreen(
    onToggleVpn: () -> Unit
) {
    val p = SuperVColors.current
    val scope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current
    val context = LocalContext.current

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
    var showProbeSheet by remember { mutableStateOf(false) }
    var showAddSubDialog by remember { mutableStateOf(false) }
    var showPasteDialog by remember { mutableStateOf(false) }
    var draftName by remember { mutableStateOf("") }
    var draftUrl by remember { mutableStateOf("") }
    var pasteText by remember { mutableStateOf("") }
    var selectedRegion by remember { mutableStateOf("全部") }

    val selectedNode = nodes.firstOrNull { it.id == selectedNodeId }
    val activeSub = subscriptions.firstOrNull { it.id == activeSubId }

    // Group & auto-sort nodes by latency so the fastest reachable nodes float cleanly to the top
    val regionLabels = remember(nodes) {
        val detected = nodes.map { inferRegionGroup(it.name) }.distinct()
        if (detected.size >= 2) listOf("全部") + detected else emptyList()
    }
    val visibleNodes = remember(nodes, selectedRegion, latencies) {
        val filtered = if (selectedRegion == "全部" || regionLabels.isEmpty()) {
            nodes
        } else {
            nodes.filter { inferRegionGroup(it.name) == selectedRegion }
        }
        filtered.sortedWith(
            compareBy<ProxyNode> { node ->
                val ms = latencies[node.id]
                when {
                    ms != null && ms > 0 -> 0
                    ms == null -> 1
                    else -> 2
                }
            }.thenBy { latencies[it.id] ?: Int.MAX_VALUE }
        )
    }

    fun smartImportFromClipboard() {
        val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val clip = cb?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
        if (clip.startsWith("http://") || clip.startsWith("https://")) {
            SuperVStore.updateActiveSubscriptionUrl(clip)
            scope.launch {
                SuperVStore.fetchActiveSubscription()
                if (SuperVStore.nodes.value.isNotEmpty()) {
                    SuperVStore.testAllNodesLatency()
                    SuperVStore.selectFastestNode()
                }
            }
        } else if (clip.contains("proxies:") || clip.contains("[Proxy]")) {
            SuperVStore.importSubscriptionText(clip)
            scope.launch {
                if (SuperVStore.nodes.value.isNotEmpty()) {
                    SuperVStore.testAllNodesLatency()
                    SuperVStore.selectFastestNode()
                }
            }
        } else {
            showSubSheet = true
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(p.page)
    ) {
        TopAppBar(
            title = { Text("SuperV", fontWeight = FontWeight.Bold, fontSize = 24.sp, color = p.label) },
            windowInsets = WindowInsets(0.dp),
            colors = TopAppBarDefaults.topAppBarColors(containerColor = p.page),
            actions = {
                TonalPill(
                    onClick = { showSubSheet = true },
                    containerColor = p.tintWash,
                    horizontalPadding = 12.dp,
                    verticalPadding = 6.dp,
                    modifier = Modifier.padding(end = 12.dp)
                ) {
                    Icon(Icons.Rounded.Layers, contentDescription = null, modifier = Modifier.size(15.dp), tint = p.tint)
                    Spacer(Modifier.width(5.dp))
                    Text("订阅", fontSize = 13.sp, color = p.tint, fontWeight = FontWeight.SemiBold)
                }
            }
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // 1. Single Focused Hero Card (adaptive Cold-Start Onboarding vs Connected/Ready Control)
            item {
                if (nodes.isEmpty() && !isLoadingSub) {
                    SuperVPanel(modifier = Modifier.fillMaxWidth(), padding = 22.dp) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            StatusShieldBadge(connected = false)
                            Spacer(Modifier.height(16.dp))
                            Text(
                                text = "开始使用 SuperV",
                                fontSize = 22.sp,
                                fontWeight = FontWeight.Bold,
                                color = p.label
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = "导入 Clash / Surge 订阅\n自动测速并选出最快线路",
                                fontSize = 13.sp,
                                lineHeight = 19.sp,
                                color = p.secondary,
                                textAlign = androidx.compose.ui.text.style.TextAlign.Center
                            )
                            Spacer(Modifier.height(20.dp))
                            PrimaryGradientButton(
                                title = "导入订阅",
                                icon = Icons.Rounded.Add,
                                busy = false,
                                active = false,
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    smartImportFromClipboard()
                                }
                            )
                            Spacer(Modifier.height(10.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                TonalPill(
                                    onClick = { showSubSheet = true },
                                    containerColor = p.fill
                                ) {
                                    Text("填写订阅链接", fontSize = 13.sp, color = p.label, fontWeight = FontWeight.Medium)
                                }
                                TonalPill(
                                    onClick = {
                                        pasteText = ""
                                        showPasteDialog = true
                                    },
                                    containerColor = p.fill
                                ) {
                                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(14.dp), tint = p.secondary)
                                    Spacer(Modifier.width(5.dp))
                                    Text("粘贴配置", fontSize = 13.sp, color = p.label, fontWeight = FontWeight.Medium)
                                }
                            }
                        }
                    }
                } else {
                    SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = status.displayText,
                                    fontSize = 26.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = p.label
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = selectedNode?.let { parseNodeDisplay(it.name).title } ?: "选择一个节点",
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = p.label,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                val subtitleParts = buildList {
                                    selectedNode?.let { add(it.protocolBadge) }
                                    selectedNode?.let { latencies[it.id]?.takeIf { ms -> ms > 0 }?.let { ms -> add("$ms ms") } }
                                    activeSub?.name?.let { add(it) }
                                }
                                if (subtitleParts.isNotEmpty()) {
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = subtitleParts.joinToString(" · "),
                                        fontSize = 12.sp,
                                        color = p.secondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                            Spacer(Modifier.width(12.dp))
                            StatusShieldBadge(connected = status == VpnStatus.CONNECTED)
                        }

                        // Quiet inline connectivity status pill (ONLY shown when connected — zero home clutter!)
                        if (status == VpnStatus.CONNECTED) {
                            Spacer(Modifier.height(12.dp))
                            val failedCount = probeResults.count { !it.ok }
                            val pillColor = when {
                                isProbing -> p.fill
                                probeResults.isEmpty() -> p.successWash
                                failedCount > 0 -> p.warningWash
                                else -> p.successWash
                            }
                            val dotColor = when {
                                isProbing -> p.tint
                                probeResults.isEmpty() -> p.success
                                failedCount > 0 -> p.warning
                                else -> p.success
                            }
                            val pillText = when {
                                isProbing -> "正在检测网络连通…"
                                probeStatusText.isNotEmpty() -> probeStatusText
                                else -> "隧道运行中 · 点击测连通"
                            }
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable {
                                        showProbeSheet = true
                                        if (probeResults.isEmpty() && !isProbing) {
                                            scope.launch { SuperVStore.runConnectivityProbe() }
                                        }
                                    },
                                shape = RoundedCornerShape(12.dp),
                                color = pillColor
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    if (isProbing) {
                                        CircularProgressIndicator(modifier = Modifier.size(12.dp), strokeWidth = 1.8.dp, color = dotColor)
                                    } else {
                                        Box(modifier = Modifier.size(7.dp).clip(CircleShape).background(dotColor))
                                    }
                                    Spacer(Modifier.width(8.dp))
                                    Text(
                                        text = pillText,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium,
                                        color = p.label,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Icon(Icons.Rounded.ChevronRight, contentDescription = null, modifier = Modifier.size(16.dp), tint = p.secondary)
                                }
                            }
                        }

                        Spacer(Modifier.height(14.dp))

                        // Segmented Routing Mode Control
                        RoutingModeSegmentedControl(
                            selected = routingMode,
                            onSelect = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                SuperVStore.setRoutingMode(it)
                            }
                        )

                        Spacer(Modifier.height(14.dp))

                        // Hero Primary Connect / Disconnect Button
                        PrimaryGradientButton(
                            title = when (status) {
                                VpnStatus.CONNECTING -> "正在连接…"
                                VpnStatus.DISCONNECTING -> "正在断开…"
                                VpnStatus.CONNECTED -> "断开连接"
                                VpnStatus.DISCONNECTED -> "连接"
                            },
                            icon = Icons.Rounded.PowerSettingsNew,
                            busy = status == VpnStatus.CONNECTING || status == VpnStatus.DISCONNECTING,
                            active = status == VpnStatus.CONNECTED,
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                onToggleVpn()
                            }
                        )

                        // Progressive Disclosure: only surface memory warning on Home if approaching 50 MB
                        val mem = metrics
                        if (status == VpnStatus.CONNECTED && mem != null && mem.memoryFootprintMB >= 38.0) {
                            Spacer(Modifier.height(12.dp))
                            MemoryGaugeBar(
                                currentMB = mem.memoryFootprintMB,
                                peakMB = mem.peakMemoryMB,
                                activeStreams = mem.activeStreams,
                                label = "内存偏高预警"
                            )
                        }
                    }
                }
            }

            if (isLoadingSub) {
                item {
                    SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = p.tint)
                            Spacer(Modifier.width(12.dp))
                            Text("正在更新订阅节点…", fontSize = 14.sp, color = p.secondary)
                        }
                    }
                }
            }

            // 2. Smart Node Section (only displayed when nodes exist — zero empty redundancy!)
            if (nodes.isNotEmpty()) {
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("节点", fontSize = 17.sp, fontWeight = FontWeight.Bold, color = p.label)
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = "${visibleNodes.size}",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                fontFamily = FontFamily.Monospace,
                                color = p.secondary
                            )
                            Spacer(Modifier.weight(1f))
                            TonalPill(
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    scope.launch { SuperVStore.testAllNodesLatency() }
                                },
                                enabled = !isTestingLatencies,
                                containerColor = p.fill
                            ) {
                                if (isTestingLatencies) {
                                    CircularProgressIndicator(modifier = Modifier.size(13.dp), strokeWidth = 1.8.dp, color = p.tint)
                                    Spacer(Modifier.width(5.dp))
                                    Text("测速中", fontSize = 12.sp, color = p.secondary)
                                } else {
                                    Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(14.dp), tint = p.tint)
                                    Spacer(Modifier.width(3.dp))
                                    Text("测速", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = p.label)
                                }
                            }
                            if (latencies.values.any { it > 0 }) {
                                Spacer(Modifier.width(6.dp))
                                TonalPill(
                                    onClick = {
                                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                        SuperVStore.selectFastestNode()
                                    },
                                    containerColor = p.tintWash
                                ) {
                                    Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(14.dp), tint = p.tint)
                                    Spacer(Modifier.width(3.dp))
                                    Text("选最快", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = p.tint)
                                }
                            }
                        }

                        // Region filter chips when multiple regions exist
                        if (regionLabels.isNotEmpty()) {
                            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(regionLabels) { region ->
                                    val active = region == selectedRegion
                                    TonalPill(
                                        onClick = { selectedRegion = region },
                                        containerColor = if (active) p.tint else p.fill,
                                        horizontalPadding = 13.dp,
                                        verticalPadding = 6.dp
                                    ) {
                                        Text(
                                            text = region,
                                            fontSize = 12.sp,
                                            fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                                            color = if (active) Color.White else p.secondary
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                val rows = visibleNodes.chunked(2)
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
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    SuperVStore.selectNode(node.id)
                                }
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
                    Surface(
                        color = p.dangerWash,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                        ) {
                            Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = p.danger, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(lastError!!, color = p.danger, fontSize = 12.sp)
                        }
                    }
                }
            }

            item { Spacer(Modifier.height(14.dp)) }
        }
    }

    // Connectivity Diagnostics Bottom Sheet (Progressive Disclosure!)
    if (showProbeSheet) {
        ModalBottomSheet(onDismissRequest = { showProbeSheet = false }, containerColor = p.page) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("连通性诊断", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = p.label)
                    Spacer(Modifier.weight(1f))
                    TonalPill(
                        onClick = { scope.launch { SuperVStore.runConnectivityProbe() } },
                        enabled = !isProbing,
                        containerColor = p.tintWash
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(14.dp), tint = p.tint)
                        Spacer(Modifier.width(4.dp))
                        Text(if (isProbing) "探测中…" else "重新探测", fontSize = 12.sp, color = p.tint, fontWeight = FontWeight.SemiBold)
                    }
                }

                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp, padding = 14.dp) {
                    if (isProbing && probeResults.isEmpty()) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = p.tint)
                            Spacer(Modifier.width(10.dp))
                            Text("正在通过本地隧道测试 Google / Baidu / GitHub / Cloudflare…", fontSize = 13.sp, color = p.secondary)
                        }
                    } else if (probeResults.isEmpty()) {
                        Text("点击右上角开始检测", fontSize = 13.sp, color = p.secondary)
                    } else {
                        probeResults.forEachIndexed { idx, item ->
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (item.ok) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = if (item.ok) p.success else p.danger,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(10.dp))
                                Text(item.name, fontSize = 14.sp, fontWeight = FontWeight.Medium, color = p.label, modifier = Modifier.weight(1f))
                                Text(item.detail, fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = p.secondary)
                            }
                            if (idx < probeResults.lastIndex) HorizontalDivider(color = p.separator)
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }

    // Subscription Management Bottom Sheet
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
                    TonalPill(
                        onClick = {
                            draftName = ""
                            draftUrl = ""
                            showAddSubDialog = true
                        },
                        containerColor = p.tintWash
                    ) {
                        Text("+ 添加订阅", fontSize = 12.sp, color = p.tint, fontWeight = FontWeight.SemiBold)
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
                        shape = RoundedCornerShape(14.dp),
                        maxLines = 3
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        TonalPill(
                            onClick = {
                                scope.launch {
                                    SuperVStore.fetchActiveSubscription()
                                    if (SuperVStore.lastError.value == null) {
                                        showSubSheet = false
                                        if (SuperVStore.nodes.value.isNotEmpty()) {
                                            SuperVStore.testAllNodesLatency()
                                            SuperVStore.selectFastestNode()
                                        }
                                    }
                                }
                            },
                            enabled = !isLoadingSub,
                            containerColor = p.tint,
                            verticalPadding = 11.dp,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (isLoadingSub) "拉取中…" else "拉取并自动测速", fontSize = 13.sp, color = Color.White, fontWeight = FontWeight.SemiBold)
                        }
                        TonalPill(
                            onClick = {
                                pasteText = ""
                                showPasteDialog = true
                            },
                            containerColor = p.fill,
                            verticalPadding = 11.dp,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("粘贴配置导入", fontSize = 13.sp, color = p.label, fontWeight = FontWeight.Medium)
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
                        scope.launch {
                            SuperVStore.fetchActiveSubscription()
                            if (SuperVStore.nodes.value.isNotEmpty()) {
                                SuperVStore.testAllNodesLatency()
                                SuperVStore.selectFastestNode()
                            }
                        }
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
                        if (SuperVStore.lastError.value == null) {
                            showSubSheet = false
                            scope.launch {
                                if (SuperVStore.nodes.value.isNotEmpty()) {
                                    SuperVStore.testAllNodesLatency()
                                    SuperVStore.selectFastestNode()
                                }
                            }
                        }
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
    val pulseTransition = rememberInfiniteTransition(label = "shieldPulse")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1.0f,
        targetValue = if (connected) 1.08f else 1.0f,
        animationSpec = infiniteRepeatable(tween(1800), RepeatMode.Reverse),
        label = "pulseScale"
    )
    Box(
        modifier = Modifier
            .size(64.dp)
            .scale(pulseScale)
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
private fun PrimaryGradientButton(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    busy: Boolean,
    active: Boolean,
    onClick: () -> Unit
) {
    val p = SuperVColors.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.975f else 1f, label = "heroScale")

    val brush = if (active) {
        Brush.linearGradient(listOf(p.activeTop, p.activeBottom))
    } else {
        Brush.linearGradient(listOf(p.readyTop, p.readyBottom))
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(56.dp)
            .scale(scale)
            .clip(RoundedCornerShape(16.dp))
            .background(brush)
            .border(0.75.dp, Color.White.copy(alpha = 0.22f), RoundedCornerShape(16.dp))
            .clickable(enabled = !busy, interactionSource = interactionSource, indication = null, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(CircleShape)
                    .background(Color.White.copy(alpha = 0.22f)),
                contentAlignment = Alignment.Center
            ) {
                if (busy) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = Color.White)
                } else {
                    Icon(imageVector = icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(17.dp))
                }
            }
            Text(title, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = Color.White)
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
    val shape = RoundedCornerShape(16.dp)

    Surface(
        modifier = modifier
            .clip(shape)
            .clickable(onClick = onClick),
        shape = shape,
        color = if (selected) p.tintWash else p.row,
        border = BorderStroke(if (selected) 1.2.dp else 0.75.dp, if (selected) p.tintEdge else p.panelStroke)
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 11.dp, vertical = 10.dp),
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
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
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
                Text(
                    text = node.protocolBadge,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Medium,
                    color = p.secondary
                )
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

private fun inferRegionGroup(name: String): String {
    val lower = name.lowercase()
    return when {
        "香港" in name || "🇭🇰" in name || lower.contains("hk") || lower.contains("hong kong") -> "香港"
        "日本" in name || "东京" in name || "大阪" in name || "🇯🇵" in name || lower.contains("jp") || lower.contains("tokyo") -> "日本"
        "新加坡" in name || "狮城" in name || "🇸🇬" in name || lower.contains("sg") || lower.contains("singapore") -> "新加坡"
        "美国" in name || "美西" in name || "洛杉矶" in name || "🇺🇸" in name || lower.contains("us") || lower.contains("united states") -> "美国"
        "台湾" in name || "台北" in name || "🇹🇼" in name || lower.contains("tw") || lower.contains("taiwan") -> "台湾"
        "韩国" in name || "首尔" in name || "🇰🇷" in name || lower.contains("kr") -> "韩国"
        "英国" in name || "伦敦" in name || "🇬🇧" in name || lower.contains("uk") -> "英国"
        else -> "其他"
    }
}

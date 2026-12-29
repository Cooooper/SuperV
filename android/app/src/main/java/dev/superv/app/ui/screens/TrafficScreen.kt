package dev.superv.app.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.NorthEast
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.TravelExplore
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
import dev.superv.app.core.model.TrafficEvent
import dev.superv.app.core.model.VpnStatus
import dev.superv.app.core.rules.RuleAction
import dev.superv.app.data.SuperVStore
import dev.superv.app.ui.theme.SuperVColors
import dev.superv.app.ui.theme.SuperVPanel
import dev.superv.app.ui.theme.TonalPill
import kotlinx.coroutines.delay
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private data class SpeedSample(val timeMs: Long, val upRate: Long, val downRate: Long)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TrafficScreen() {
    val p = SuperVColors.current
    val status by SuperVStore.status.collectAsState()
    val connectedSince by SuperVStore.connectedSinceMs.collectAsState()
    val metrics by SuperVStore.metrics.collectAsState()
    val traffic by SuperVStore.traffic.collectAsState()
    val interceptEnabled by SuperVStore.trafficInterceptEnabled.collectAsState()

    var query by remember { mutableStateOf("") }
    var selectedEvent by remember { mutableStateOf<TrafficEvent?>(null) }
    var showRuleTester by remember { mutableStateOf(false) }
    var explainHost by remember { mutableStateOf("") }

    var prevUp by remember { mutableLongStateOf(0L) }
    var prevDown by remember { mutableLongStateOf(0L) }
    var prevTime by remember { mutableLongStateOf(0L) }
    var prevSession by remember { mutableStateOf<String?>(null) }
    var uploadRate by remember { mutableLongStateOf(0L) }
    var downloadRate by remember { mutableLongStateOf(0L) }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val samples = remember { mutableStateListOf<SpeedSample>() }

    LaunchedEffect(metrics) {
        val m = metrics
        nowMs = System.currentTimeMillis()
        if (m == null) {
            samples.clear()
            uploadRate = 0
            downloadRate = 0
            prevSession = null
        } else if (prevSession == m.sessionId && m.sampleTimeMs > prevTime) {
            val dtSec = (m.sampleTimeMs - prevTime) / 1000.0
            uploadRate = ((m.uploadedBytes - prevUp).coerceAtLeast(0L) / dtSec).toLong()
            downloadRate = ((m.downloadedBytes - prevDown).coerceAtLeast(0L) / dtSec).toLong()
            samples.add(SpeedSample(m.sampleTimeMs, uploadRate, downloadRate))
            val cutoff = m.sampleTimeMs - 30_000L
            samples.removeAll { it.timeMs < cutoff }
            prevUp = m.uploadedBytes
            prevDown = m.downloadedBytes
            prevTime = m.sampleTimeMs
        } else {
            samples.clear()
            prevSession = m.sessionId
            prevUp = m.uploadedBytes
            prevDown = m.downloadedBytes
            prevTime = m.sampleTimeMs
            uploadRate = 0
            downloadRate = 0
        }
    }

    LaunchedEffect(status) {
        while (status == VpnStatus.CONNECTED) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
    }

    val filtered = remember(traffic, query) {
        val q = query.trim().lowercase()
        val base = traffic.filter { it.method != "TUNNEL" }
        if (q.isEmpty()) base else base.filter {
            it.host.lowercase().contains(q) ||
                it.method.lowercase().contains(q) ||
                it.port.toString().contains(q) ||
                (it.rule?.lowercase()?.contains(q) == true) ||
                (it.action?.lowercase()?.contains(q) == true)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(p.page)
    ) {
        TopAppBar(
            title = { Text("诊断", fontWeight = FontWeight.Bold, fontSize = 24.sp, color = p.label) },
            windowInsets = WindowInsets(0.dp),
            colors = TopAppBarDefaults.topAppBarColors(containerColor = p.page),
            actions = {
                TonalPill(
                    onClick = { showRuleTester = true },
                    containerColor = p.tintWash,
                    horizontalPadding = 11.dp,
                    verticalPadding = 6.dp,
                    modifier = Modifier.padding(end = if (traffic.isEmpty()) 12.dp else 4.dp)
                ) {
                    Icon(Icons.Rounded.TravelExplore, contentDescription = null, modifier = Modifier.size(15.dp), tint = p.tint)
                    Spacer(Modifier.width(4.dp))
                    Text("规则测试", fontSize = 12.sp, color = p.tint, fontWeight = FontWeight.SemiBold)
                }
                if (traffic.isNotEmpty()) {
                    IconButton(onClick = { SuperVStore.clearTraffic() }) {
                        Icon(Icons.Rounded.DeleteOutline, contentDescription = "清空", tint = p.danger)
                    }
                }
            }
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // 1. Live Telemetry Card (Usage + 30s Speed Chart + 50 MB Memory Gauge)
            item {
                SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.Top) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("本次用量", fontSize = 12.sp, color = p.secondary)
                            Text(
                                text = metrics?.let { formatBytes(it.uploadedBytes + it.downloadedBytes) } ?: "—",
                                fontSize = 28.sp,
                                fontWeight = FontWeight.SemiBold,
                                fontFamily = FontFamily.Monospace,
                                color = p.label
                            )
                        }
                        Column(horizontalAlignment = Alignment.End) {
                            Text("连接时长", fontSize = 12.sp, color = p.secondary)
                            val dur = if (status == VpnStatus.CONNECTED && connectedSince != null) {
                                formatDuration(((nowMs - connectedSince!!).coerceAtLeast(0L) / 1000L).toInt())
                            } else "—"
                            Text(dur, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, color = p.label)
                        }
                    }

                    Spacer(Modifier.height(12.dp))

                    if (samples.size >= 2) {
                        SpeedChart(
                            samples = samples,
                            uploadColor = p.tint,
                            downloadColor = p.download,
                            gridColor = p.separator
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(82.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(p.fill),
                            contentAlignment = Alignment.Center
                        ) {
                            Text(
                                text = if (status == VpnStatus.CONNECTED) "正在采样最近 30 秒速率…" else "连接后显示实时速率",
                                fontSize = 12.sp,
                                color = p.secondary
                            )
                        }
                    }

                    Spacer(Modifier.height(12.dp))

                    Row(modifier = Modifier.fillMaxWidth()) {
                        MetricStat("上行", if (metrics == null) "—" else "${formatBytes(uploadRate)}/s", p.tint, Modifier.weight(1f))
                        MetricStat("下行", if (metrics == null) "—" else "${formatBytes(downloadRate)}/s", p.download, Modifier.weight(1f))
                        MetricStat("连接数", metrics?.connectionCount?.toString() ?: "—", null, Modifier.weight(1f), alignEnd = true)
                    }

                    if (metrics != null) {
                        Spacer(Modifier.height(14.dp))
                        MemoryGaugeBar(
                            currentMB = metrics!!.memoryFootprintMB,
                            peakMB = metrics!!.peakMemoryMB,
                            activeStreams = metrics!!.activeStreams,
                            label = "隧道内存水位（50 MB 参考线）"
                        )
                    }
                }
            }

            // 2. Search & Capture Toggle
            item {
                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp, padding = 14.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text("记录流量明细", fontSize = 14.sp, fontWeight = FontWeight.Medium, color = p.label, modifier = Modifier.weight(1f))
                        Switch(checked = interceptEnabled, onCheckedChange = { SuperVStore.setTrafficInterceptEnabled(it) })
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text("搜索主机 / 规则 / 策略 / 端口", fontSize = 13.sp) },
                        leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp)
                    )
                }
            }

            // 3. Access Log Section
            item {
                Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp)) {
                    Text("最近请求", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = p.secondary)
                    Spacer(Modifier.weight(1f))
                    Text(filtered.size.toString(), fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = p.secondary)
                }
            }

            if (filtered.isEmpty()) {
                item {
                    SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 18.dp) {
                        Text(
                            text = if (query.isEmpty()) "暂无访问记录" else "没有匹配的记录",
                            color = p.secondary,
                            fontSize = 14.sp
                        )
                    }
                }
            } else {
                items(filtered, key = { it.id }) { event ->
                    TrafficEventRow(event = event, onClick = { selectedEvent = event })
                }
            }

            item { Spacer(Modifier.height(14.dp)) }
        }
    }

    // Rule Explainer BottomSheet
    if (showRuleTester) {
        ModalBottomSheet(onDismissRequest = { showRuleTester = false }, containerColor = p.page) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text("规则命中测试器", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = p.label)
                OutlinedTextField(
                    value = explainHost,
                    onValueChange = { explainHost = it },
                    label = { Text("输入域名或 IP，例如 api.openai.com") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth()
                )
                val trimmed = explainHost.trim()
                if (trimmed.isNotEmpty()) {
                    val decision = SuperVStore.explainRule(trimmed)
                    SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 16.dp) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("执行动作", color = p.secondary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                            ActionPill(decision.action.rawValue)
                        }
                        Spacer(Modifier.height(6.dp))
                        DetailLine("当前模式", decision.mode.displayName)
                        DetailLine("命中规则", decision.matchedRule, mono = true)
                        DetailLine("规则来源", decision.source)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TonalPill(onClick = { SuperVStore.appendCustomRule(trimmed, RuleAction.DIRECT) }, containerColor = p.successWash, verticalPadding = 10.dp, modifier = Modifier.weight(1f)) {
                            Text("强制直连", fontSize = 12.sp, color = p.success, fontWeight = FontWeight.SemiBold)
                        }
                        TonalPill(onClick = { SuperVStore.appendCustomRule(trimmed, RuleAction.PROXY) }, containerColor = p.tintWash, verticalPadding = 10.dp, modifier = Modifier.weight(1f)) {
                            Text("强制代理", fontSize = 12.sp, color = p.tint, fontWeight = FontWeight.SemiBold)
                        }
                        TonalPill(onClick = { SuperVStore.appendCustomRule(trimmed, RuleAction.REJECT) }, containerColor = p.dangerWash, verticalPadding = 10.dp, modifier = Modifier.weight(1f)) {
                            Text("强制拒绝", fontSize = 12.sp, color = p.danger, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }

    // Event Detail Inspector Sheet
    val detail = selectedEvent
    if (detail != null) {
        ModalBottomSheet(onDismissRequest = { selectedEvent = null }, containerColor = p.page) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text("请求详情", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = p.label)
                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 16.dp) {
                    DetailLine("目标", detail.host, mono = true)
                    DetailLine("端口", detail.port.toString(), mono = true)
                    DetailLine("方式", detail.method)
                    detail.plane?.let { DetailLine("数据面", it) }
                    detail.action?.let { DetailLine("策略动作", it) }
                    detail.rule?.let { DetailLine("命中规则", it, mono = true) }
                    detail.nodeName?.let { DetailLine("出口节点", it) }
                    detail.handshakeMs?.let { DetailLine("握手耗时", "$it ms", mono = true) }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 6.dp), color = p.separator)
                    DetailLine("上传", formatBytes(detail.bytesOut), mono = true)
                    DetailLine("下载", formatBytes(detail.bytesIn), mono = true)
                    detail.durationMs?.let { DetailLine("时长", formatDuration((it / 1000L).toInt()), mono = true) }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TonalPill(onClick = { SuperVStore.appendCustomRule(detail.host, RuleAction.DIRECT) }, containerColor = p.successWash, verticalPadding = 10.dp, modifier = Modifier.weight(1f)) {
                        Text("加入直连", fontSize = 12.sp, color = p.success, fontWeight = FontWeight.SemiBold)
                    }
                    TonalPill(onClick = { SuperVStore.appendCustomRule(detail.host, RuleAction.PROXY) }, containerColor = p.tintWash, verticalPadding = 10.dp, modifier = Modifier.weight(1f)) {
                        Text("加入代理", fontSize = 12.sp, color = p.tint, fontWeight = FontWeight.SemiBold)
                    }
                    TonalPill(onClick = { SuperVStore.appendCustomRule(detail.host, RuleAction.REJECT) }, containerColor = p.dangerWash, verticalPadding = 10.dp, modifier = Modifier.weight(1f)) {
                        Text("加入拒绝", fontSize = 12.sp, color = p.danger, fontWeight = FontWeight.SemiBold)
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun TrafficEventRow(event: TrafficEvent, onClick: () -> Unit) {
    val p = SuperVColors.current
    val timeStr = remember(event.timeMs) {
        SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(event.timeMs))
    }
    SuperVPanel(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick),
        cornerRadius = 16.dp,
        padding = 12.dp
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(30.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(p.tintWash),
                contentAlignment = Alignment.Center
            ) {
                Icon(Icons.Rounded.NorthEast, contentDescription = null, tint = p.tint, modifier = Modifier.size(16.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = event.host,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = p.label,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(6.dp))
                    ActionPill(event.action ?: "PROXY")
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "${event.method} · ${event.port}${event.rule?.let { " · $it" } ?: ""} · $timeStr",
                    fontSize = 12.sp,
                    color = p.secondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun ActionPill(action: String) {
    val p = SuperVColors.current
    val color = when (action.uppercase()) {
        "DIRECT" -> p.success
        "REJECT" -> p.danger
        else -> p.tint
    }
    Surface(color = color.copy(alpha = 0.14f), shape = CircleShape) {
        Text(
            text = action,
            fontSize = 10.sp,
            fontWeight = FontWeight.SemiBold,
            color = color,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
        )
    }
}

@Composable
private fun DetailLine(label: String, value: String, mono: Boolean = false) {
    val p = SuperVColors.current
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Text(label, fontSize = 13.sp, color = p.secondary, modifier = Modifier.width(82.dp))
        Text(
            text = value,
            fontSize = 13.sp,
            color = p.label,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            modifier = Modifier.weight(1f)
        )
    }
}

@Composable
private fun MetricStat(
    title: String,
    value: String,
    dotColor: Color?,
    modifier: Modifier = Modifier,
    alignEnd: Boolean = false
) {
    val p = SuperVColors.current
    Column(
        modifier = modifier,
        horizontalAlignment = if (alignEnd) Alignment.End else Alignment.Start
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (dotColor != null) {
                Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(dotColor))
                Spacer(Modifier.width(4.dp))
            }
            Text(title, fontSize = 11.sp, color = p.secondary)
        }
        Spacer(Modifier.height(2.dp))
        Text(value, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, color = p.label)
    }
}

@Composable
private fun SpeedChart(
    samples: List<SpeedSample>,
    uploadColor: Color,
    downloadColor: Color,
    gridColor: Color
) {
    Canvas(modifier = Modifier.fillMaxWidth().height(82.dp)) {
        val maxRate = maxOf(1024L, samples.maxOf { maxOf(it.upRate, it.downRate) })
        val minT = samples.last().timeMs - 30_000L
        val spanT = 30_000f

        for (i in 1..2) {
            val y = size.height * i / 3f
            drawLine(gridColor, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
        }

        val downPath = Path()
        val downArea = Path()
        val upPath = Path()

        samples.forEachIndexed { idx, s ->
            val x = ((s.timeMs - minT).coerceIn(0L, 30_000L) / spanT) * size.width
            val yDown = size.height - (s.downRate.toFloat() / maxRate) * size.height
            val yUp = size.height - (s.upRate.toFloat() / maxRate) * size.height
            if (idx == 0) {
                downPath.moveTo(x, yDown)
                downArea.moveTo(x, size.height)
                downArea.lineTo(x, yDown)
                upPath.moveTo(x, yUp)
            } else {
                downPath.lineTo(x, yDown)
                downArea.lineTo(x, yDown)
                upPath.lineTo(x, yUp)
            }
            if (idx == samples.lastIndex) {
                downArea.lineTo(x, size.height)
                downArea.close()
            }
        }

        drawPath(
            path = downArea,
            brush = Brush.verticalGradient(listOf(downloadColor.copy(alpha = 0.22f), Color.Transparent))
        )
        drawPath(downPath, color = downloadColor, style = Stroke(width = 3f, cap = StrokeCap.Round))
        drawPath(upPath, color = uploadColor, style = Stroke(width = 3f, cap = StrokeCap.Round))
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024) return "%.1f KB".format(kb)
    val mb = kb / 1024.0
    if (mb < 1024) return "%.1f MB".format(mb)
    return "%.2f GB".format(mb / 1024.0)
}

private fun formatDuration(totalSeconds: Int): String =
    "%02d:%02d:%02d".format(totalSeconds / 3600, (totalSeconds / 60) % 60, totalSeconds % 60)

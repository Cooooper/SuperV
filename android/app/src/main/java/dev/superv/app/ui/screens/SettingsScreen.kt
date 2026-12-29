package dev.superv.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.superv.app.BuildConfig
import dev.superv.app.core.rules.RoutingMode
import dev.superv.app.core.rules.RuleEngine
import dev.superv.app.data.SuperVStore
import dev.superv.app.ui.theme.SuperVColors
import dev.superv.app.ui.theme.SuperVPanel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen() {
    val p = SuperVColors.current
    val context = LocalContext.current
    val routingMode by SuperVStore.routingMode.collectAsState()
    val customRulesText by SuperVStore.customRulesText.collectAsState()
    val subRules by SuperVStore.subscriptionRules.collectAsState()
    val interceptEnabled by SuperVStore.trafficInterceptEnabled.collectAsState()
    val autoRefresh by SuperVStore.autoRefreshTraffic.collectAsState()

    var showCustomRulesDialog by remember { mutableStateOf(false) }
    var draftRules by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(p.page)
    ) {
        TopAppBar(
            title = { Text("我的", fontWeight = FontWeight.Bold, color = p.label) },
            windowInsets = WindowInsets(0.dp),
            colors = TopAppBarDefaults.topAppBarColors(containerColor = p.page)
        )

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Identity card (mirrors iOS SettingsView appIdentity)
            item {
                SuperVPanel(modifier = Modifier.fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(48.dp)
                                .clip(RoundedCornerShape(15.dp))
                                .background(p.tintWash),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Rounded.Hub, contentDescription = null, tint = p.tint, modifier = Modifier.size(26.dp))
                        }
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text("SuperV", fontSize = 19.sp, fontWeight = FontWeight.SemiBold, color = p.label)
                            Text("版本 ${BuildConfig.VERSION_NAME} · Android 原生", fontSize = 12.sp, color = p.secondary)
                        }
                    }
                }
            }

            // Split Routing Section
            item {
                SectionLabel("分流与规则")
                Spacer(Modifier.height(6.dp))
                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp, padding = 14.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text("路由模式", fontSize = 15.sp, color = p.label, modifier = Modifier.weight(1f))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            RoutingMode.entries.forEach { mode ->
                                val active = mode == routingMode
                                TextButton(onClick = { SuperVStore.setRoutingMode(mode) }) {
                                    Text(
                                        text = mode.displayName,
                                        color = if (active) p.tint else p.secondary,
                                        fontWeight = if (active) FontWeight.Bold else FontWeight.Normal
                                    )
                                }
                            }
                        }
                    }
                    HorizontalDivider(color = p.separator)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                draftRules = customRulesText
                                showCustomRulesDialog = true
                            }
                            .padding(vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("自定义分流规则", fontSize = 15.sp, color = p.label, modifier = Modifier.weight(1f))
                        val customCount = remember(customRulesText) { RuleEngine.parseCustomRules(customRulesText).size }
                        Text("$customCount 条自定义 / ${subRules.size} 条订阅", fontSize = 12.sp, color = p.secondary)
                        Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = p.secondary, modifier = Modifier.size(18.dp))
                    }
                }
            }

            // Local Proxy Ports Section
            item {
                SectionLabel("本地代理端口")
                Spacer(Modifier.height(6.dp))
                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp, padding = 14.dp) {
                    InfoRow("HTTP 代理", "127.0.0.1:${SuperVStore.LOCAL_HTTP_PORT}", mono = true)
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp), color = p.separator)
                    InfoRow("SOCKS5 代理", "127.0.0.1:${SuperVStore.LOCAL_SOCKS_PORT}", mono = true)
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = {
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cb.setPrimaryClip(ClipData.newPlainText("SuperV Proxy Env", SuperVStore.localProxyExportCommand))
                            SuperVStore.showToast("已复制终端代理环境变量")
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("复制代理环境变量（Termux / ADB）", fontSize = 13.sp)
                    }
                }
            }

            // Traffic Settings Section
            item {
                SectionLabel("流量")
                Spacer(Modifier.height(6.dp))
                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp, padding = 14.dp) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text("记录流量", fontSize = 15.sp, color = p.label, modifier = Modifier.weight(1f))
                        Switch(checked = interceptEnabled, onCheckedChange = { SuperVStore.setTrafficInterceptEnabled(it) })
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp), color = p.separator)
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Text("自动刷新记录", fontSize = 15.sp, color = p.label, modifier = Modifier.weight(1f))
                        Switch(checked = autoRefresh, onCheckedChange = { SuperVStore.setAutoRefreshTraffic(it) })
                    }
                }
            }

            // Maintenance & About
            item {
                SectionLabel("维护与关于")
                Spacer(Modifier.height(6.dp))
                SuperVPanel(modifier = Modifier.fillMaxWidth(), cornerRadius = 20.dp, padding = 14.dp) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                SuperVStore.clearTraffic()
                                SuperVStore.showToast("已清空流量记录")
                            }
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = p.danger, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("清空流量记录", fontSize = 15.sp, color = p.danger)
                    }
                    HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp), color = p.separator)
                    InfoRow("支持协议", "HTTP(S)、SOCKS5、SS、SS2022、Trojan、VLESS")
                    Spacer(Modifier.height(6.dp))
                    InfoRow("系统集成", "下拉快捷磁贴（Quick Settings）· superv://")
                }
            }

            item { Spacer(Modifier.height(16.dp)) }
        }
    }

    if (showCustomRulesDialog) {
        AlertDialog(
            onDismissRequest = { showCustomRulesDialog = false },
            title = { Text("自定义分流规则") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        "每行一条，优先级高于订阅规则。支持 Clash/Surge 语法或简写（如 corp.local -> DIRECT）。",
                        fontSize = 12.sp,
                        color = p.secondary
                    )
                    OutlinedTextField(
                        value = draftRules,
                        onValueChange = { draftRules = it },
                        modifier = Modifier.fillMaxWidth().height(200.dp)
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    SuperVStore.saveCustomRules(draftRules)
                    showCustomRulesDialog = false
                }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showCustomRulesDialog = false }) { Text("取消") }
            }
        )
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text = text,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold,
        color = SuperVColors.current.secondary,
        modifier = Modifier.padding(horizontal = 6.dp)
    )
}

@Composable
private fun InfoRow(label: String, value: String, mono: Boolean = false) {
    val p = SuperVColors.current
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, fontSize = 14.sp, color = p.label, modifier = Modifier.weight(1f))
        Text(
            text = value,
            fontSize = 12.sp,
            color = p.secondary,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default
        )
    }
}

package dev.superv.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import dev.superv.app.core.model.VpnStatus
import dev.superv.app.core.rules.RoutingMode
import dev.superv.app.data.SuperVStore
import dev.superv.app.ui.screens.ProxyScreen
import dev.superv.app.ui.screens.SettingsScreen
import dev.superv.app.ui.screens.TrafficScreen
import dev.superv.app.ui.theme.SuperVColors
import dev.superv.app.ui.theme.SuperVTheme
import dev.superv.app.vpn.SuperVVpnService
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {
    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            SuperVVpnService.start(this)
        } else {
            SuperVStore.setError("需要授予系统 VPN 权限才能启动代理")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional on Android 13+ */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SuperVStore.init(applicationContext)
        enableEdgeToEdge()
        requestNotificationPermissionIfNeeded()
        handleIntent(intent)

        setContent {
            SuperVTheme {
                SuperVRootScreen(onToggleVpn = ::toggleVpn)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun handleIntent(intent: Intent?) {
        if (intent?.getBooleanExtra("auto_connect", false) == true) {
            connectVpn()
            return
        }
        val uri: Uri = intent?.data ?: return
        if (!uri.scheme.equals("superv", ignoreCase = true)) return
        when (uri.host?.lowercase()) {
            "connect" -> connectVpn()
            "disconnect" -> disconnectVpn()
            "toggle" -> toggleVpn()
            "mode" -> {
                val raw = uri.path?.trim('/') ?: return
                SuperVStore.setRoutingMode(RoutingMode.fromRaw(raw))
            }
            "node" -> {
                val name = uri.path?.trim('/')?.takeIf { it.isNotEmpty() }
                    ?: uri.getQueryParameter("name")
                    ?: return
                val match = SuperVStore.nodes.value.firstOrNull {
                    it.name.equals(name, ignoreCase = true) || it.name.contains(name, ignoreCase = true)
                }
                if (match != null) {
                    SuperVStore.selectNode(match.id)
                }
            }
        }
    }

    private fun toggleVpn() {
        val status = SuperVStore.status.value
        if (status == VpnStatus.CONNECTED || status == VpnStatus.CONNECTING) {
            disconnectVpn()
        } else {
            connectVpn()
        }
    }

    private fun connectVpn() {
        if (SuperVStore.selectedNode == null) {
            SuperVStore.setError("请先选择节点")
            return
        }
        SuperVStore.clearError()
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            SuperVVpnService.start(this)
        }
    }

    private fun disconnectVpn() {
        SuperVVpnService.stop(this)
    }
}

@Composable
private fun SuperVRootScreen(onToggleVpn: () -> Unit) {
    val p = SuperVColors.current
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    val toast by SuperVStore.toastMessage.collectAsState()

    LaunchedEffect(toast) {
        if (toast != null) {
            delay(2200)
            SuperVStore.showToast(null)
        }
    }

    Scaffold(
        containerColor = p.page,
        bottomBar = {
            NavigationBar(containerColor = p.row) {
                val itemColors = NavigationBarItemDefaults.colors(
                    selectedIconColor = p.tint,
                    selectedTextColor = p.tint,
                    unselectedIconColor = p.secondary,
                    unselectedTextColor = p.secondary,
                    indicatorColor = p.tintWash
                )
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Rounded.Hub, contentDescription = "代理") },
                    label = { Text("代理") },
                    colors = itemColors
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Rounded.MonitorHeart, contentDescription = "流量") },
                    label = { Text("流量") },
                    colors = itemColors
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Rounded.Person, contentDescription = "我的") },
                    label = { Text("我的") },
                    colors = itemColors
                )
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            when (selectedTab) {
                0 -> ProxyScreen(onToggleVpn = onToggleVpn)
                1 -> TrafficScreen()
                else -> SettingsScreen()
            }

            // Floating bottom pill Toast matching iOS ToastBanner.swift
            AnimatedVisibility(
                visible = toast != null,
                enter = fadeIn() + slideInVertically { it / 2 },
                exit = fadeOut() + slideOutVertically { it / 2 },
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 16.dp, start = 24.dp, end = 24.dp)
            ) {
                Surface(
                    shape = CircleShape,
                    color = p.row.copy(alpha = 0.96f),
                    border = BorderStroke(1.dp, p.panelStroke),
                    shadowElevation = 6.dp
                ) {
                    Text(
                        text = toast ?: "",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = p.label,
                        modifier = Modifier.padding(horizontal = 18.dp, vertical = 11.dp)
                    )
                }
            }
        }
    }
}

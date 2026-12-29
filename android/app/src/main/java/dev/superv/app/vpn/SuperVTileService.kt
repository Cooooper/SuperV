package dev.superv.app.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.superv.app.MainActivity
import dev.superv.app.core.model.VpnStatus
import dev.superv.app.data.SuperVStore

/**
 * Android Quick Settings Tile (equivalent to iOS Control Center / Shortcuts toggle).
 */
class SuperVTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        SuperVStore.init(applicationContext)
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        SuperVStore.init(applicationContext)
        val status = SuperVStore.status.value
        if (status == VpnStatus.CONNECTED || status == VpnStatus.CONNECTING) {
            SuperVVpnService.stop(applicationContext)
        } else {
            val prepare = VpnService.prepare(applicationContext)
            if (prepare == null && SuperVStore.selectedNode != null) {
                SuperVVpnService.start(applicationContext)
            } else {
                val intent = Intent(applicationContext, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    putExtra("auto_connect", true)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = android.app.PendingIntent.getActivity(
                        applicationContext, 2, intent,
                        android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(intent)
                }
            }
        }
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val status = SuperVStore.status.value
        tile.state = when (status) {
            VpnStatus.CONNECTED, VpnStatus.CONNECTING -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.label = "SuperV"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (status) {
                VpnStatus.CONNECTED -> SuperVStore.selectedNode?.name ?: "已连接"
                VpnStatus.CONNECTING -> "连接中…"
                else -> "未连接"
            }
        }
        tile.updateTile()
    }
}

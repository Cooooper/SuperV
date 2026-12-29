package dev.superv.app.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.Debug
import android.os.ParcelFileDescriptor
import dev.superv.app.MainActivity
import dev.superv.app.R
import dev.superv.app.core.model.TrafficEvent
import dev.superv.app.core.model.TunnelTrafficMetrics
import dev.superv.app.core.model.VpnStatus
import dev.superv.app.core.net.FakeIPPool
import dev.superv.app.core.net.LocalHTTPProxy
import dev.superv.app.core.net.LocalSOCKS5Server
import dev.superv.app.core.net.OutboundDialer
import dev.superv.app.core.net.RuntimeTrafficCounters
import dev.superv.app.data.SuperVStore
import hev.htproxy.TProxyService
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Full-tunnel L3 + L7 Android VpnService for SuperV:
 * - Establishes a TUN interface (198.18.0.1/24, MTU 1500) excluding SuperV itself (`addDisallowedApplication`) for zero loops.
 * - Starts native C `hev-socks5-tunnel` (`TProxyService`) directly on the TUN fd, forwarding ALL raw TCP & UDP traffic
 *   to `LocalSOCKS5Server` (127.0.0.1:18889) — true L3 parity with SuperV iOS/macOS.
 * - Also exposes `LocalHTTPProxy` (127.0.0.1:18888) and attaches Android 10+ system HTTP proxy via `Builder.setHttpProxy`.
 * - Every outbound TCP/UDP socket passes through `VpnService.protect()` so upstream traffic bypasses TUN cleanly.
 */
class SuperVVpnService : VpnService() {
    companion object {
        const val ACTION_START = "dev.superv.app.action.START_VPN"
        const val ACTION_STOP = "dev.superv.app.action.STOP_VPN"
        private const val CHANNEL_ID = "superv_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val TUN_MTU = 1500
        private const val TUN_IPV4 = "198.18.0.1"

        fun start(context: Context) {
            val intent = Intent(context, SuperVVpnService::class.java).apply { action = ACTION_START }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, SuperVVpnService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }
    }

    private var tunInterface: ParcelFileDescriptor? = null
    private var httpProxy: LocalHTTPProxy? = null
    private var socksServer: LocalSOCKS5Server? = null
    private val fakeIPPool = FakeIPPool(capacity = 4096)
    private val counters = RuntimeTrafficCounters()
    private val running = AtomicBoolean(false)
    private var hevRunning = false
    private var statsScheduler: ScheduledExecutorService? = null
    private var sessionId: String = UUID.randomUUID().toString()
    private var peakMemoryMB: Double = 0.0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        SuperVStore.init(applicationContext)
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                return START_NOT_STICKY
            }
            else -> {
                startTunnel()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    private fun startTunnel() {
        val node = SuperVStore.selectedNode
        if (node == null) {
            SuperVStore.setError("请先选择一个代理节点")
            SuperVStore.updateVpnStatus(VpnStatus.DISCONNECTED)
            stopSelf()
            return
        }

        stopTunnelInternal(updateStatus = false)
        SuperVStore.updateVpnStatus(VpnStatus.CONNECTING)
        ensureNotificationChannel()
        val notification = buildNotification("正在连接 ${node.name}…")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        try {
            counters.reset()
            fakeIPPool.reset()
            sessionId = UUID.randomUUID().toString()
            peakMemoryMB = 0.0

            val dialer = OutboundDialer(socketProtector = { sock -> protect(sock) })
            val http = LocalHTTPProxy(
                port = SuperVStore.LOCAL_HTTP_PORT,
                initialNode = node,
                dialer = dialer,
                ruleEngine = SuperVStore.ruleEngine,
                fakeIPPool = fakeIPPool,
                counters = counters,
                onTrafficEvent = { SuperVStore.appendTraffic(it) }
            )
            http.start()
            httpProxy = http

            val socks = LocalSOCKS5Server(
                port = SuperVStore.LOCAL_SOCKS_PORT,
                initialNode = node,
                dialer = dialer,
                ruleEngine = SuperVStore.ruleEngine,
                fakeIPPool = fakeIPPool,
                enableUDPRelay = true,
                udpProtector = { ds -> protect(ds) },
                counters = counters,
                onTrafficEvent = { SuperVStore.appendTraffic(it) }
            )
            socks.start()
            socksServer = socks

            SuperVStore.onHotNodeSwitch = { nextNode ->
                httpProxy?.replaceUpstream(nextNode)
                socksServer?.replaceUpstream(nextNode)
                SuperVStore.appendTraffic(
                    TrafficEvent(host = nextNode.server, port = nextNode.port, method = "TUNNEL", note = "switch ${nextNode.name}")
                )
                updateNotification("已连接 · ${nextNode.name}（${SuperVStore.routingMode.value.displayName}）")
            }

            val builder = Builder()
                .setSession("SuperV")
                .setMtu(TUN_MTU)
                .addAddress(TUN_IPV4, 24)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
                .addDisallowedApplication(packageName)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", SuperVStore.LOCAL_HTTP_PORT))
                builder.setMetered(false)
            }

            val pfd = builder.establish() ?: throw IllegalStateException("系统未授予 VPN 通道或已被其他 VPN 占用")
            tunInterface = pfd

            // Start native hev-socks5-tunnel directly on the Android TUN fd for true L3 TCP+UDP forwarding
            val configFile = File(cacheDir, "hev-tun.yaml")
            configFile.writeText(buildHevConfig(), Charsets.UTF_8)
            val started = TProxyService.TProxyStartService(configFile.absolutePath, pfd.fd)
            if (!started) {
                throw IllegalStateException("L3 tun2socks 引擎启动失败")
            }
            hevRunning = true
            running.set(true)

            startMetricsLoop()

            SuperVStore.appendTraffic(
                TrafficEvent(host = node.server, port = node.port, method = "TUNNEL", note = "up hev-tun2socks ${node.name}")
            )
            SuperVStore.updateVpnStatus(VpnStatus.CONNECTED)
            updateNotification("已连接 · ${node.name}（${SuperVStore.routingMode.value.displayName}）")
        } catch (e: Throwable) {
            SuperVStore.setError("启动失败：${e.message}")
            stopTunnel()
        }
    }

    private fun buildHevConfig(): String = """
        tunnel:
          mtu: $TUN_MTU
          ipv4: $TUN_IPV4
        socks5:
          port: ${SuperVStore.LOCAL_SOCKS_PORT}
          address: 127.0.0.1
          udp: 'udp'
        misc:
          task-stack-size: 65536
          tcp-buffer-size: 32768
          max-session-count: 512
          connect-timeout: 5000
          read-write-timeout: 60000
          log-level: warn
    """.trimIndent()

    private fun startMetricsLoop() {
        val exec = Executors.newSingleThreadScheduledExecutor()
        statsScheduler = exec
        exec.scheduleAtFixedRate({
            if (!running.get()) return@scheduleAtFixedRate
            val memMB = currentMemoryFootprintMB()
            if (memMB > peakMemoryMB) peakMemoryMB = memMB
            val hevStats = if (hevRunning) runCatching { TProxyService.TProxyGetStats() }.getOrNull() else null
            // TProxyGetStats returns [txPackets, txBytes, rxPackets, rxBytes]
            val upBytes = maxOf(counters.bytesUp.get(), hevStats?.getOrNull(1) ?: 0L)
            val downBytes = maxOf(counters.bytesDown.get(), hevStats?.getOrNull(3) ?: 0L)
            SuperVStore.updateMetrics(
                TunnelTrafficMetrics(
                    sessionId = sessionId,
                    sampleTimeMs = System.currentTimeMillis(),
                    uploadedBytes = upBytes,
                    downloadedBytes = downBytes,
                    connectionCount = counters.connections.get(),
                    memoryFootprintMB = memMB,
                    peakMemoryMB = peakMemoryMB,
                    activeStreams = counters.activeStreams.get(),
                    routingMode = SuperVStore.routingMode.value.rawValue,
                    fakeIPCount = fakeIPPool.count
                )
            )
        }, 0, 1, TimeUnit.SECONDS)
    }

    private fun currentMemoryFootprintMB(): Double {
        val rt = Runtime.getRuntime()
        val jvmUsed = (rt.totalMemory() - rt.freeMemory()).coerceAtLeast(0L)
        val nativeUsed = Debug.getNativeHeapAllocatedSize().coerceAtLeast(0L)
        return (jvmUsed + nativeUsed) / (1024.0 * 1024.0)
    }

    private fun stopTunnel() {
        stopTunnelInternal(updateStatus = true)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopTunnelInternal(updateStatus: Boolean) {
        running.set(false)
        SuperVStore.onHotNodeSwitch = null
        statsScheduler?.shutdownNow()
        statsScheduler = null
        if (hevRunning) {
            runCatching { TProxyService.TProxyStopService() }
            hevRunning = false
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        httpProxy?.stop()
        httpProxy = null
        socksServer?.stop()
        socksServer = null
        if (updateStatus) {
            SuperVStore.appendTraffic(TrafficEvent(host = "-", port = 0, method = "TUNNEL", note = "down"))
            SuperVStore.updateVpnStatus(VpnStatus.DISCONNECTED)
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(NotificationManager::class.java)
            if (mgr.getNotificationChannel(CHANNEL_ID) == null) {
                mgr.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "SuperV VPN", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
    }

    private fun updateNotification(text: String) {
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1,
            Intent(this, SuperVVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(R.drawable.ic_superv_shield)
            .setContentTitle("SuperV")
            .setContentText(contentText)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "断开", stopIntent).build())
            .build()
    }
}

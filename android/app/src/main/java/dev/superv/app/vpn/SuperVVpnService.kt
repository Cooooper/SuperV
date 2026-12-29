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
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android VpnService for SuperV:
 * - Establishes a TUN interface (198.18.0.1/24, MTU 1500) excluding SuperV itself to guarantee zero routing loops.
 * - Attaches Android 10+ system HTTP proxy (`127.0.0.1:18888`) directly on the VPN network via `setHttpProxy`.
 * - Runs LocalHTTPProxy (:18888) and LocalSOCKS5Server (:18889 + UDP ASSOCIATE) with `VpnService.protect()` on every outbound socket.
 * - Publishes live throughput, active stream count, and physical memory footprint to SuperVStore every second.
 */
class SuperVVpnService : VpnService() {
    companion object {
        const val ACTION_START = "dev.superv.app.action.START_VPN"
        const val ACTION_STOP = "dev.superv.app.action.STOP_VPN"
        private const val CHANNEL_ID = "superv_vpn_channel"
        private const val NOTIFICATION_ID = 1001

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
    private var statsScheduler: ScheduledExecutorService? = null
    private var tunDrainThread: Thread? = null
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
                updateNotification("已连接 · ${nextNode.name}")
            }

            val builder = Builder()
                .setSession("SuperV")
                .setMtu(1500)
                .addAddress("198.18.0.1", 24)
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
            running.set(true)

            startTunDrainLoop(pfd)
            startMetricsLoop()

            SuperVStore.appendTraffic(
                TrafficEvent(host = node.server, port = node.port, method = "TUNNEL", note = "up ${node.name}")
            )
            SuperVStore.updateVpnStatus(VpnStatus.CONNECTED)
            updateNotification("已连接 · ${node.name}（${SuperVStore.routingMode.value.displayName}）")
        } catch (e: Throwable) {
            SuperVStore.setError("启动失败：${e.message}")
            stopTunnel()
        }
    }

    private fun startTunDrainLoop(pfd: ParcelFileDescriptor) {
        val thread = Thread({
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val packet = ByteArray(32768)
            while (running.get()) {
                val n = runCatching { input.read(packet) }.getOrDefault(-1)
                if (n <= 0) break
                // Handle IPv4 UDP port 53 DNS A queries directly inside TUN with Fake-IP synthesis
                if (n >= 28 && ((packet[0].toInt() ushr 4) and 0x0F) == 4) {
                    val ihl = (packet[0].toInt() and 0x0F) * 4
                    val proto = packet[9].toInt() and 0xFF
                    if (proto == 17 && n >= ihl + 8) {
                        val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
                        if (dstPort == 53) {
                            val dnsPayload = packet.copyOfRange(ihl + 8, n)
                            val query = dev.superv.app.core.net.DNSMessage.parseQuery(dnsPayload)
                            if (query != null && query.qtype == dev.superv.app.core.net.DNSMessage.TYPE_A) {
                                val decision = SuperVStore.ruleEngine.evaluate(query.domain, 53)
                                if (decision.action == dev.superv.app.core.rules.RuleAction.PROXY) {
                                    val fakeIP = fakeIPPool.allocate(query.domain)
                                    val replyPayload = dev.superv.app.core.net.DNSMessage.buildARecordResponse(dnsPayload, fakeIP)
                                    if (replyPayload != null) {
                                        val replyPacket = buildIPv4UDPReply(packet, ihl, replyPayload)
                                        runCatching { output.write(replyPacket) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }, "SuperV-TunLoop")
        thread.isDaemon = true
        thread.start()
        tunDrainThread = thread
    }

    private fun buildIPv4UDPReply(request: ByteArray, reqIhl: Int, udpPayload: ByteArray): ByteArray {
        val totalLen = 20 + 8 + udpPayload.size
        val out = ByteArray(totalLen)
        out[0] = 0x45 // IPv4, IHL=5
        out[1] = 0x00
        out[2] = ((totalLen ushr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[6] = 0x40 // DF
        out[8] = 64   // TTL
        out[9] = 17   // UDP
        // Swap src/dst IP
        System.arraycopy(request, 16, out, 12, 4)
        System.arraycopy(request, 12, out, 16, 4)
        // IP header checksum
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
        }
        while ((sum ushr 16) != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        val csum = sum.inv() and 0xFFFF
        out[10] = ((csum ushr 8) and 0xFF).toByte()
        out[11] = (csum and 0xFF).toByte()
        // Swap src/dst UDP port
        out[20] = request[reqIhl + 2]
        out[21] = request[reqIhl + 3]
        out[22] = request[reqIhl]
        out[23] = request[reqIhl + 1]
        val udpLen = 8 + udpPayload.size
        out[24] = ((udpLen ushr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        // UDP checksum 0 (valid in IPv4)
        System.arraycopy(udpPayload, 0, out, 28, udpPayload.size)
        return out
    }

    private fun startMetricsLoop() {
        val exec = Executors.newSingleThreadScheduledExecutor()
        statsScheduler = exec
        exec.scheduleAtFixedRate({
            if (!running.get()) return@scheduleAtFixedRate
            val memMB = currentMemoryFootprintMB()
            if (memMB > peakMemoryMB) peakMemoryMB = memMB
            SuperVStore.updateMetrics(
                TunnelTrafficMetrics(
                    sessionId = sessionId,
                    sampleTimeMs = System.currentTimeMillis(),
                    uploadedBytes = counters.bytesUp.get(),
                    downloadedBytes = counters.bytesDown.get(),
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
        tunDrainThread?.interrupt()
        tunDrainThread = null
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

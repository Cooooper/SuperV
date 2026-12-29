package dev.superv.app.core.model

import java.util.UUID

data class ProxyNode(
    val name: String,
    /** http | https | socks5 | ss | trojan | vless */
    val type: String,
    val server: String,
    val port: Int,
    val username: String? = null,
    val password: String? = null,
    val skipCertVerify: Boolean = false,
    val cipher: String? = null,
    val sni: String? = null,
    val uuid: String? = null,
    val flow: String? = null,
    val tls: Boolean = type.equals("trojan", true) || type.equals("https", true)
) {
    val id: String get() = name

    val effectiveSNI: String
        get() = sni?.trim()?.takeIf { it.isNotEmpty() } ?: server

    val protocolBadge: String
        get() = when (type.lowercase()) {
            "ss", "shadowsocks" -> if (cipher?.lowercase()?.startsWith("2022-blake3-") == true) "SS2022" else "SS"
            "trojan" -> "Trojan"
            "vless" -> if (tls) "VLESS+TLS" else "VLESS"
            "socks5" -> "SOCKS5"
            "https" -> "HTTPS"
            "http" -> "HTTP"
            else -> type.uppercase()
        }

    val displayTitle: String
        get() = if (type.equals("ss", true) && cipher != null) {
            "$name · ss/$cipher $server:$port"
        } else {
            "$name · $protocolBadge $server:$port"
        }
}

data class SubscriptionProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val url: String,
    val nodes: List<ProxyNode> = emptyList(),
    val lastUpdatedMs: Long? = null,
    val lastError: String? = null,
    val lastUsedMs: Long? = null
) {
    val usableCount: Int get() = nodes.size
}

data class TrafficEvent(
    val id: String = UUID.randomUUID().toString(),
    val timeMs: Long = System.currentTimeMillis(),
    val host: String,
    val port: Int,
    val method: String,
    val bytesIn: Long = 0,
    val bytesOut: Long = 0,
    val note: String? = null,
    val durationMs: Long? = null,
    val rule: String? = null,
    val action: String? = null,
    val plane: String? = null,
    val handshakeMs: Int? = null,
    val nodeName: String? = null
) {
    fun completed(bytesIn: Long, bytesOut: Long, handshakeMs: Int? = null): TrafficEvent = copy(
        bytesIn = bytesIn,
        bytesOut = bytesOut,
        durationMs = maxOf(0L, System.currentTimeMillis() - timeMs),
        handshakeMs = handshakeMs ?: this.handshakeMs
    )
}

data class TunnelTrafficMetrics(
    val sessionId: String,
    val sampleTimeMs: Long,
    val uploadedBytes: Long,
    val downloadedBytes: Long,
    val connectionCount: Int,
    val memoryFootprintMB: Double,
    val peakMemoryMB: Double,
    val activeStreams: Int,
    val routingMode: String,
    val fakeIPCount: Int
)

data class ConnectivityProbeResult(
    val name: String,
    val ok: Boolean,
    val detail: String
)

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    DISCONNECTING;

    val displayText: String
        get() = when (this) {
            DISCONNECTED -> "已断开"
            CONNECTING -> "连接中…"
            CONNECTED -> "已连接"
            DISCONNECTING -> "断开中…"
        }
}

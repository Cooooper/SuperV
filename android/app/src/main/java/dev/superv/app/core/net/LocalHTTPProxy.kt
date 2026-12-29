package dev.superv.app.core.net

import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.model.TrafficEvent
import dev.superv.app.core.rules.RuleAction
import dev.superv.app.core.rules.RuleEngine
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Loopback HTTP CONNECT / absolute-form proxy (127.0.0.1:18888) with RuleEngine routing,
 * Fake-IP domain resolution, SS2022/Trojan/VLESS/AEAD/SOCKS5/HTTP(S) outbound, and traffic logging.
 */
class LocalHTTPProxy(
    private val port: Int,
    initialNode: ProxyNode,
    private val dialer: OutboundDialer,
    private val ruleEngine: RuleEngine,
    private val fakeIPPool: FakeIPPool? = null,
    private val counters: RuntimeTrafficCounters = RuntimeTrafficCounters(),
    private val onTrafficEvent: (TrafficEvent) -> Unit = {}
) {
    private val upstreamRef = AtomicReference(initialNode)
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val pool: ExecutorService = Executors.newCachedThreadPool()

    val boundPort: Int
        get() = serverSocket?.localPort ?: port

    fun replaceUpstream(node: ProxyNode) {
        upstreamRef.set(node)
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val ss = ServerSocket(port, 128, InetAddress.getByName("127.0.0.1"))
        serverSocket = ss
        pool.execute {
            while (running.get() && !ss.isClosed) {
                val client = runCatching { ss.accept() }.getOrNull() ?: break
                pool.execute { handleClient(client) }
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        runCatching { serverSocket?.close() }
        serverSocket = null
        pool.shutdownNow()
    }

    private fun handleClient(client: Socket) {
        client.tcpNoDelay = true
        client.soTimeout = 15_000
        try {
            val inp = client.getInputStream()
            val out = client.getOutputStream()

            val headerBuf = ByteArrayOutputStream()
            val tail = ByteArray(4)
            var tailLen = 0
            while (headerBuf.size() < 64 * 1024) {
                val b = inp.read()
                if (b < 0) return
                headerBuf.write(b)
                if (tailLen < 4) {
                    tail[tailLen++] = b.toByte()
                } else {
                    tail[0] = tail[1]; tail[1] = tail[2]; tail[2] = tail[3]; tail[3] = b.toByte()
                }
                if (tailLen == 4 && tail[0] == 13.toByte() && tail[1] == 10.toByte() && tail[2] == 13.toByte() && tail[3] == 10.toByte()) {
                    break
                }
            }
            val headerBytes = headerBuf.toByteArray()
            val headerText = String(headerBytes, Charsets.ISO_8859_1)
            val lines = headerText.split("\r\n")
            val reqLine = lines.firstOrNull() ?: return
            val parts = reqLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val target = parts[1]

            val isConnect = method == "CONNECT"
            val rawHost: String
            val targetPort: Int
            if (isConnect) {
                val sep = target.lastIndexOf(':')
                if (sep <= 0) return
                rawHost = target.substring(0, sep).trim('[', ']')
                targetPort = target.substring(sep + 1).toIntOrNull() ?: return
            } else {
                val uri = runCatching { URI(target) }.getOrNull() ?: return
                rawHost = uri.host ?: return
                targetPort = if (uri.port > 0) uri.port else if (uri.scheme.equals("https", true)) 443 else 80
            }

            val host = fakeIPPool?.lookupDomain(rawHost) ?: rawHost
            val decision = ruleEngine.evaluate(host, targetPort, if (rawHost == host) null else rawHost)
            val node = upstreamRef.get()
            counters.connections.incrementAndGet()

            var event = TrafficEvent(
                host = host,
                port = targetPort,
                method = method,
                rule = decision.matchedRule,
                action = decision.action.rawValue,
                plane = "L7",
                nodeName = if (decision.action == RuleAction.PROXY) node.name else null
            )
            onTrafficEvent(event)

            if (decision.action == RuleAction.REJECT) {
                out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                return
            }

            // For SS2022 CONNECT, ACK 200 early and read ClientHello so strict SS2022 servers receive non-empty initialPayload
            val isSS2022 = decision.action == RuleAction.PROXY &&
                node.type.lowercase() in setOf("ss", "shadowsocks") &&
                node.cipher?.lowercase()?.startsWith("2022-blake3-") == true

            val initialPayload: ByteArray
            var alreadyAcked = false
            if (isConnect && isSS2022) {
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
                alreadyAcked = true
                client.soTimeout = 3_000
                val hello = ByteArray(16 * 1024)
                val n = runCatching { inp.read(hello) }.getOrDefault(-1)
                if (n <= 0) return
                initialPayload = hello.copyOf(n)
            } else if (!isConnect) {
                initialPayload = headerBytes
            } else {
                initialPayload = ByteArray(0)
            }

            client.soTimeout = 0
            val startMs = System.currentTimeMillis()
            val remote: ProxyStream = when (decision.action) {
                RuleAction.DIRECT -> dialer.dialDirect(host, targetPort, initialPayload)
                RuleAction.PROXY -> dialer.dialNode(node, host, targetPort, initialPayload)
                RuleAction.REJECT -> return
            }
            val hsMs = (System.currentTimeMillis() - startMs).toInt()
            if (isConnect && !alreadyAcked) {
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                out.flush()
            }

            counters.activeStreams.incrementAndGet()
            val upBytes = AtomicLong(initialPayload.size.toLong())
            val downBytes = AtomicLong(0L)
            counters.bytesUp.addAndGet(initialPayload.size.toLong())
            try {
                relayBidirectional(client, remote, upBytes, downBytes)
            } finally {
                counters.activeStreams.decrementAndGet()
                remote.close()
                onTrafficEvent(event.completed(bytesIn = downBytes.get(), bytesOut = upBytes.get(), handshakeMs = hsMs))
            }
        } catch (_: Throwable) {
            // Connection closed or upstream failed
        } finally {
            runCatching { client.close() }
        }
    }

    private fun relayBidirectional(
        client: Socket,
        remote: ProxyStream,
        upBytes: AtomicLong,
        downBytes: AtomicLong
    ) {
        val clientIn = client.getInputStream()
        val clientOut = client.getOutputStream()

        val upFuture = pool.submit {
            val buf = ByteArray(16 * 1024)
            try {
                while (true) {
                    val n = clientIn.read(buf)
                    if (n <= 0) break
                    remote.write(buf, 0, n)
                    upBytes.addAndGet(n.toLong())
                    counters.bytesUp.addAndGet(n.toLong())
                }
            } catch (_: Throwable) {
            } finally {
                runCatching { remote.close() }
            }
        }

        val buf = ByteArray(32 * 1024)
        try {
            while (true) {
                val n = remote.read(buf)
                if (n <= 0) break
                clientOut.write(buf, 0, n)
                clientOut.flush()
                downBytes.addAndGet(n.toLong())
                counters.bytesDown.addAndGet(n.toLong())
            }
        } catch (_: Throwable) {
        } finally {
            runCatching { client.close() }
            upFuture.cancel(true)
        }
    }
}

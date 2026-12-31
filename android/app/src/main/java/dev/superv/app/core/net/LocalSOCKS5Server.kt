package dev.superv.app.core.net

import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.model.TrafficEvent
import dev.superv.app.core.protocol.ShadowsocksAEAD
import dev.superv.app.core.rules.RuleAction
import dev.superv.app.core.rules.RuleEngine
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Pure-Kotlin SOCKS5 UDP header codec (RFC 1928 Section 7).
 */
object SOCKS5UDPHeader {
    data class Datagram(val host: String, val port: Int, val payload: ByteArray)

    fun parse(data: ByteArray, length: Int = data.size): Datagram? {
        if (length < 7 || data[0] != 0.toByte() || data[1] != 0.toByte() || data[2] != 0.toByte()) return null
        val atyp = data[3].toInt() and 0xFF
        var pos = 4
        val host = when (atyp) {
            0x01 -> {
                if (length < pos + 6) return null
                val h = (0..3).joinToString(".") { (data[pos + it].toInt() and 0xFF).toString() }
                pos += 4
                h
            }
            0x03 -> {
                if (length <= pos) return null
                val len = data[pos++].toInt() and 0xFF
                if (length < pos + len + 2) return null
                val h = String(data, pos, len, Charsets.UTF_8)
                pos += len
                h
            }
            0x04 -> {
                if (length < pos + 18) return null
                val h = (0 until 16 step 2).joinToString(":") {
                    "%02x%02x".format(data[pos + it], data[pos + it + 1])
                }
                pos += 16
                h
            }
            else -> return null
        }
        val port = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
        pos += 2
        val payload = if (pos < length) data.copyOfRange(pos, length) else ByteArray(0)
        return Datagram(host, port, payload)
    }

    fun encode(host: String, port: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(10 + host.length + payload.size)
        out.write(byteArrayOf(0x00, 0x00, 0x00))
        out.write(ShadowsocksAEAD.encodeAddress(host, port))
        out.write(payload)
        return out.toByteArray()
    }
}

/**
 * Loopback SOCKS5 server (127.0.0.1:18889) supporting TCP CONNECT (0x01) with SNI sniffing +
 * Fake-IP lookup + RuleEngine routing, and bounded UDP ASSOCIATE (0x03) with Fake-IP DNS interception.
 */
class LocalSOCKS5Server(
    private val port: Int,
    initialNode: ProxyNode,
    private val dialer: OutboundDialer,
    private val ruleEngine: RuleEngine,
    private val fakeIPPool: FakeIPPool? = null,
    private val enableUDPRelay: Boolean = true,
    private val udpProtector: (DatagramSocket) -> Boolean = { true },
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
        client.soTimeout = 5_000
        try {
            val inp = client.getInputStream()
            val out = client.getOutputStream()

            val ver = inp.read()
            val nMethods = inp.read()
            if (ver != 0x05 || nMethods < 1) return
            readExact(inp, nMethods)
            out.write(byteArrayOf(0x05, 0x00))
            out.flush()

            val head = readExact(inp, 4)
            if (head[0] != 0x05.toByte()) return
            val cmd = head[1].toInt() and 0xFF
            val atyp = head[3].toInt() and 0xFF
            val rawHost = when (atyp) {
                0x01 -> readExact(inp, 4).joinToString(".") { (it.toInt() and 0xFF).toString() }
                0x03 -> {
                    val len = inp.read()
                    if (len < 0) return
                    String(readExact(inp, len), Charsets.UTF_8)
                }
                0x04 -> {
                    val raw = readExact(inp, 16)
                    (0 until 16 step 2).joinToString(":") { "%02x%02x".format(raw[it], raw[it + 1]) }
                }
                else -> return
            }
            val portBytes = readExact(inp, 2)
            val targetPort = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)

            when (cmd) {
                0x01 -> handleConnect(client, rawHost, targetPort)
                0x03 -> handleUDPAssociate(client)
                else -> {
                    out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()
                }
            }
        } catch (_: Throwable) {
        } finally {
            runCatching { client.close() }
        }
    }

    private fun handleConnect(client: Socket, rawHost: String, targetPort: Int) {
        val out = client.getOutputStream()
        val inp = client.getInputStream()
        val bindPort = boundPort
        out.write(
            byteArrayOf(
                0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                ((bindPort ushr 8) and 0xFF).toByte(), (bindPort and 0xFF).toByte()
            )
        )
        out.flush()

        val fakeResolved = fakeIPPool?.lookupDomain(rawHost)
        val isRawIP = fakeResolved == null && RuleEngine.parseIPv4(rawHost) != null

        var initialPayload = ByteArray(0)
        var effectiveHost = fakeResolved ?: rawHost

        // Peek first packet for SNI sniffing on raw IP flows OR strict SS2022 nodes
        val node = upstreamRef.get()
        val isSS2022 = node.type.lowercase() in setOf("ss", "shadowsocks") &&
            node.cipher?.lowercase()?.startsWith("2022-blake3-") == true
        if (isRawIP || isSS2022) {
            client.soTimeout = 2_000
            val peekBuf = ByteArray(16 * 1024)
            val n = runCatching { inp.read(peekBuf) }.getOrDefault(-1)
            if (n > 0) {
                initialPayload = peekBuf.copyOf(n)
                if (isRawIP) {
                    SNISniffer.extractHost(initialPayload)?.let { effectiveHost = it }
                }
            }
        }
        client.soTimeout = 0

        val decision = ruleEngine.evaluate(effectiveHost, targetPort, if (isRawIP) rawHost else null)
        counters.connections.incrementAndGet()
        val event = TrafficEvent(
            host = effectiveHost,
            port = targetPort,
            method = "SOCKS",
            rule = decision.matchedRule,
            action = decision.action.rawValue,
            plane = "L3",
            nodeName = if (decision.action == RuleAction.PROXY) node.name else null
        )
        onTrafficEvent(event)

        if (decision.action == RuleAction.REJECT) return

        val startMs = System.currentTimeMillis()
        val directTarget = if (isRawIP) rawHost else effectiveHost
        val remote = when (decision.action) {
            RuleAction.DIRECT -> dialer.dialDirect(directTarget, targetPort, initialPayload)
            RuleAction.PROXY -> dialer.dialNode(node, effectiveHost, targetPort, initialPayload)
            RuleAction.REJECT -> return
        }
        val hsMs = (System.currentTimeMillis() - startMs).toInt()
        counters.activeStreams.incrementAndGet()
        val upBytes = AtomicLong(initialPayload.size.toLong())
        val downBytes = AtomicLong(0L)
        counters.bytesUp.addAndGet(initialPayload.size.toLong())

        try {
            val upFuture = pool.submit {
                val buf = ByteArray(16 * 1024)
                try {
                    while (true) {
                        val n = inp.read(buf)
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
                    out.write(buf, 0, n)
                    out.flush()
                    downBytes.addAndGet(n.toLong())
                    counters.bytesDown.addAndGet(n.toLong())
                }
            } finally {
                runCatching { client.close() }
                upFuture.cancel(true)
            }
        } finally {
            counters.activeStreams.decrementAndGet()
            remote.close()
            onTrafficEvent(event.completed(bytesIn = downBytes.get(), bytesOut = upBytes.get(), handshakeMs = hsMs))
        }
    }

    private fun handleUDPAssociate(controlSocket: Socket) {
        val out = controlSocket.getOutputStream()
        if (!enableUDPRelay) {
            out.write(byteArrayOf(0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            out.flush()
            return
        }

        val localUdp = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val remoteUdp = DatagramSocket()
        udpProtector(remoteUdp)
        localUdp.soTimeout = 30_000
        remoteUdp.soTimeout = 30_000

        val relayPort = localUdp.localPort
        out.write(
            byteArrayOf(
                0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                ((relayPort ushr 8) and 0xFF).toByte(), (relayPort and 0xFF).toByte()
            )
        )
        out.flush()

        val clientEndpoint = AtomicReference<Pair<InetAddress, Int>?>(null)
        val active = AtomicBoolean(true)

        val remoteReader = pool.submit {
            val buf = ByteArray(4096)
            val pkt = DatagramPacket(buf, buf.size)
            while (active.get() && !remoteUdp.isClosed) {
                try {
                    remoteUdp.receive(pkt)
                    val clientEp = clientEndpoint.get() ?: continue
                    val wrapped = SOCKS5UDPHeader.encode(
                        pkt.address.hostAddress ?: continue,
                        pkt.port,
                        pkt.data.copyOf(pkt.length)
                    )
                    localUdp.send(DatagramPacket(wrapped, wrapped.size, clientEp.first, clientEp.second))
                } catch (_: Throwable) {
                    if (!active.get()) break
                }
            }
        }

        val localReader = pool.submit {
            val buf = ByteArray(4096)
            val pkt = DatagramPacket(buf, buf.size)
            while (active.get() && !localUdp.isClosed) {
                try {
                    localUdp.receive(pkt)
                    clientEndpoint.set(pkt.address to pkt.port)
                    val dgram = SOCKS5UDPHeader.parse(pkt.data, pkt.length) ?: continue

                    if (dgram.port == 53 && fakeIPPool != null) {
                        val query = DNSMessage.parseQuery(dgram.payload)
                        if (query != null && query.qtype == DNSMessage.TYPE_A) {
                            val decision = ruleEngine.evaluate(query.domain, 53)
                            if (decision.action == RuleAction.PROXY) {
                                val fakeIP = fakeIPPool.allocate(query.domain)
                                val reply = DNSMessage.buildARecordResponse(dgram.payload, fakeIP)
                                if (reply != null) {
                                    val wrapped = SOCKS5UDPHeader.encode(dgram.host, dgram.port, reply)
                                    localUdp.send(DatagramPacket(wrapped, wrapped.size, pkt.address, pkt.port))
                                    continue
                                }
                            }
                        }
                    }

                    val decision = ruleEngine.evaluate(dgram.host, dgram.port)
                    if (decision.action == RuleAction.REJECT) continue
                    val targetAddr = InetAddress.getByName(dgram.host)
                    remoteUdp.send(DatagramPacket(dgram.payload, dgram.payload.size, targetAddr, dgram.port))
                } catch (_: Throwable) {
                    if (!active.get()) break
                }
            }
        }

        // Wait until TCP control socket closes
        try {
            controlSocket.soTimeout = 0
            while (controlSocket.getInputStream().read() != -1) {
                // keep-alive until client closes
            }
        } catch (_: Throwable) {
        } finally {
            active.set(false)
            runCatching { localUdp.close() }
            runCatching { remoteUdp.close() }
            localReader.cancel(true)
            remoteReader.cancel(true)
        }
    }

    private fun readExact(inp: InputStream, count: Int): ByteArray {
        val buf = ByteArray(count)
        var off = 0
        while (off < count) {
            val n = inp.read(buf, off, count - off)
            if (n < 0) throw IllegalStateException("Unexpected EOF")
            off += n
        }
        return buf
    }
}

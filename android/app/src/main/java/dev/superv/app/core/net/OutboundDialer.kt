package dev.superv.app.core.net

import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.protocol.Shadowsocks2022
import dev.superv.app.core.protocol.ShadowsocksAEAD
import dev.superv.app.core.protocol.TrojanProtocol
import dev.superv.app.core.protocol.VLESSProtocol
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

interface ProxyStream : Closeable {
    fun write(data: ByteArray, offset: Int = 0, length: Int = data.size)
    fun read(buffer: ByteArray): Int
}

class RuntimeTrafficCounters {
    val bytesUp = AtomicLong(0)
    val bytesDown = AtomicLong(0)
    val connections = AtomicInteger(0)
    val activeStreams = AtomicInteger(0)

    fun reset() {
        bytesUp.set(0)
        bytesDown.set(0)
        connections.set(0)
        activeStreams.set(0)
    }
}

/**
 * Pure-Kotlin unified outbound dialer supporting Direct, HTTP/HTTPS, SOCKS5,
 * Shadowsocks AEAD, Shadowsocks 2022 (BLAKE3), Trojan (TLS), and VLESS (TLS/TCP).
 * Always calls `socketProtector(socket)` before connecting so Android VpnService
 * outbound sockets bypass the TUN interface with zero loops.
 */
class OutboundDialer(
    private val socketProtector: (Socket) -> Boolean = { true },
    private val connectTimeoutMs: Int = 8000
) {
    private fun openRawSocket(host: String, port: Int): Socket {
        val sock = Socket()
        socketProtector(sock)
        sock.tcpNoDelay = true
        sock.connect(InetSocketAddress(host, port), connectTimeoutMs)
        return sock
    }

    private fun wrapTLS(raw: Socket, sni: String, skipCertVerify: Boolean): SSLSocket {
        val factory: SSLSocketFactory = if (skipCertVerify) {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            SSLContext.getInstance("TLS").apply { init(null, trustAll, SecureRandom()) }.socketFactory
        } else {
            SSLSocketFactory.getDefault() as SSLSocketFactory
        }
        val ssl = factory.createSocket(raw, sni, raw.port, true) as SSLSocket
        val params = ssl.sslParameters
        if (sni.isNotEmpty() && !sni.all { it.isDigit() || it == '.' || it == ':' }) {
            params.serverNames = listOf(SNIHostName(sni))
        }
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    fun dialDirect(targetHost: String, targetPort: Int, initialPayload: ByteArray = ByteArray(0)): ProxyStream {
        val sock = openRawSocket(targetHost, targetPort)
        val out = sock.getOutputStream()
        if (initialPayload.isNotEmpty()) {
            out.write(initialPayload)
            out.flush()
        }
        return PlainSocketStream(sock)
    }

    fun dialNode(
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        initialPayload: ByteArray = ByteArray(0)
    ): ProxyStream = when (node.type.lowercase()) {
        "http", "https" -> dialHTTP(node, targetHost, targetPort, initialPayload)
        "socks5" -> dialSOCKS5(node, targetHost, targetPort, initialPayload)
        "ss", "shadowsocks" -> {
            if (node.cipher?.lowercase()?.startsWith("2022-blake3-") == true) {
                dialSS2022(node, targetHost, targetPort, initialPayload)
            } else {
                dialSSAEAD(node, targetHost, targetPort, initialPayload)
            }
        }
        "trojan" -> dialTrojan(node, targetHost, targetPort, initialPayload)
        "vless" -> dialVLESS(node, targetHost, targetPort, initialPayload)
        else -> throw IllegalArgumentException("Unsupported node type: ${node.type}")
    }

    private fun dialHTTP(node: ProxyNode, host: String, port: Int, initialPayload: ByteArray): ProxyStream {
        val raw = openRawSocket(node.server, node.port)
        val sock = if (node.type.equals("https", true)) wrapTLS(raw, node.effectiveSNI, node.skipCertVerify) else raw
        val authority = if (host.contains(":")) "[$host]:$port" else "$host:$port"
        val sb = StringBuilder()
        sb.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
        sb.append("Host: ").append(authority).append("\r\n")
        if (!node.username.isNullOrEmpty() && !node.password.isNullOrEmpty()) {
            val token = Base64.getEncoder().encodeToString("${node.username}:${node.password}".toByteArray(Charsets.UTF_8))
            sb.append("Proxy-Authorization: Basic ").append(token).append("\r\n")
        }
        sb.append("Proxy-Connection: Keep-Alive\r\n\r\n")
        val out = sock.getOutputStream()
        out.write(sb.toString().toByteArray(Charsets.UTF_8))
        out.flush()

        val inp = sock.getInputStream()
        val headerBuf = ByteArrayOutputStream()
        val tail = ByteArray(4)
        var tailLen = 0
        while (headerBuf.size() < 32 * 1024) {
            val b = inp.read()
            if (b < 0) {
                sock.close()
                throw IllegalStateException("HTTP upstream closed during CONNECT")
            }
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
        val statusLine = headerBuf.toString("ISO-8859-1").substringBefore("\r\n")
        val code = statusLine.split(" ").getOrNull(1)?.toIntOrNull() ?: 0
        if (code !in 200..299) {
            sock.close()
            throw IllegalStateException("HTTP CONNECT rejected: $statusLine")
        }
        if (initialPayload.isNotEmpty()) {
            out.write(initialPayload)
            out.flush()
        }
        return PlainSocketStream(sock)
    }

    private fun dialSOCKS5(node: ProxyNode, host: String, port: Int, initialPayload: ByteArray): ProxyStream {
        val sock = openRawSocket(node.server, node.port)
        val out = sock.getOutputStream()
        val inp = sock.getInputStream()
        val hasAuth = !node.username.isNullOrEmpty() && !node.password.isNullOrEmpty()
        out.write(if (hasAuth) byteArrayOf(0x05, 0x01, 0x02) else byteArrayOf(0x05, 0x01, 0x00))
        out.flush()

        val greet = readExact(inp, 2)
        if (greet[0] != 0x05.toByte()) {
            sock.close(); throw IllegalStateException("Invalid SOCKS5 greeting")
        }
        if (greet[1] == 0x02.toByte() && hasAuth) {
            val u = node.username!!.toByteArray(Charsets.UTF_8)
            val p = node.password!!.toByteArray(Charsets.UTF_8)
            val auth = ByteArrayOutputStream()
            auth.write(0x01); auth.write(u.size); auth.write(u); auth.write(p.size); auth.write(p)
            out.write(auth.toByteArray()); out.flush()
            val authResp = readExact(inp, 2)
            if (authResp[1] != 0x00.toByte()) {
                sock.close(); throw IllegalStateException("SOCKS5 auth failed")
            }
        } else if (greet[1] != 0x00.toByte()) {
            sock.close(); throw IllegalStateException("SOCKS5 unsupported auth method ${greet[1]}")
        }

        val req = ByteArrayOutputStream()
        req.write(byteArrayOf(0x05, 0x01, 0x00))
        req.write(ShadowsocksAEAD.encodeAddress(host, port))
        out.write(req.toByteArray()); out.flush()

        val head = readExact(inp, 4)
        if (head[0] != 0x05.toByte() || head[1] != 0x00.toByte()) {
            sock.close(); throw IllegalStateException("SOCKS5 connect rejected code=${head[1]}")
        }
        when (head[3].toInt() and 0xFF) {
            0x01 -> readExact(inp, 6)
            0x03 -> {
                val len = inp.read()
                if (len < 0) { sock.close(); throw IllegalStateException("SOCKS5 truncated reply") }
                readExact(inp, len + 2)
            }
            0x04 -> readExact(inp, 18)
        }
        if (initialPayload.isNotEmpty()) {
            out.write(initialPayload)
            out.flush()
        }
        return PlainSocketStream(sock)
    }

    private fun dialSSAEAD(node: ProxyNode, host: String, port: Int, initialPayload: ByteArray): ProxyStream {
        val method = ShadowsocksAEAD.Method.fromName(node.cipher ?: "")
            ?: throw IllegalArgumentException("Unsupported SS cipher: ${node.cipher}")
        val password = node.password ?: throw IllegalArgumentException("Missing SS password")
        val master = ShadowsocksAEAD.masterKey(password, method)
        val enc = ShadowsocksAEAD.Encryptor(method, master)
        val sock = openRawSocket(node.server, node.port)
        val out = sock.getOutputStream()
        val first = ByteArrayOutputStream()
        first.write(enc.salt)
        first.write(enc.seal(ShadowsocksAEAD.encodeAddress(host, port)))
        if (initialPayload.isNotEmpty()) first.write(enc.seal(initialPayload))
        out.write(first.toByteArray())
        out.flush()
        return SSAEADStream(sock, method, master, enc)
    }

    private fun dialSS2022(node: ProxyNode, host: String, port: Int, initialPayload: ByteArray): ProxyStream {
        val method = Shadowsocks2022.Method.fromName(node.cipher ?: "")
            ?: throw IllegalArgumentException("Unsupported SS2022 cipher: ${node.cipher}")
        val password = node.password ?: throw IllegalArgumentException("Missing SS2022 password")
        val session = Shadowsocks2022.beginClient(method, password, host, port, initialPayload)
        val sock = openRawSocket(node.server, node.port)
        val out = sock.getOutputStream()
        out.write(session.wirePrefix)
        out.flush()
        val reader = Shadowsocks2022.ServerReader(method, session.userPSK, session.requestSalt)
        return SS2022Stream(sock, session.encryptor, reader)
    }

    private fun dialTrojan(node: ProxyNode, host: String, port: Int, initialPayload: ByteArray): ProxyStream {
        val password = node.password ?: throw IllegalArgumentException("Missing Trojan password")
        val raw = openRawSocket(node.server, node.port)
        val tls = wrapTLS(raw, node.effectiveSNI, node.skipCertVerify)
        val frame = TrojanProtocol.encodeRequest(password, host, port, initialPayload = initialPayload)
        val out = tls.getOutputStream()
        out.write(frame)
        out.flush()
        return PlainSocketStream(tls)
    }

    private fun dialVLESS(node: ProxyNode, host: String, port: Int, initialPayload: ByteArray): ProxyStream {
        val uuid = node.uuid ?: throw IllegalArgumentException("Missing VLESS UUID")
        val raw = openRawSocket(node.server, node.port)
        val sock = if (node.tls) wrapTLS(raw, node.effectiveSNI, node.skipCertVerify) else raw
        val frame = VLESSProtocol.encodeRequest(uuid, host, port, initialPayload = initialPayload)
        val out = sock.getOutputStream()
        out.write(frame)
        out.flush()
        return VLESSStream(sock, VLESSProtocol.ResponseReader())
    }

    private fun readExact(inp: InputStream, count: Int): ByteArray {
        val buf = ByteArray(count)
        var off = 0
        while (off < count) {
            val n = inp.read(buf, off, count - off)
            if (n < 0) throw IllegalStateException("Unexpected EOF after $off/$count bytes")
            off += n
        }
        return buf
    }

    private class PlainSocketStream(private val sock: Socket) : ProxyStream {
        private val inp: InputStream = sock.getInputStream()
        private val out: OutputStream = sock.getOutputStream()

        override fun write(data: ByteArray, offset: Int, length: Int) {
            out.write(data, offset, length)
            out.flush()
        }

        override fun read(buffer: ByteArray): Int = inp.read(buffer)

        override fun close() {
            runCatching { sock.close() }
        }
    }

    private class SSAEADStream(
        private val sock: Socket,
        private val method: ShadowsocksAEAD.Method,
        private val masterKey: ByteArray,
        private val encryptor: ShadowsocksAEAD.Encryptor
    ) : ProxyStream {
        private val inp = sock.getInputStream()
        private val out = sock.getOutputStream()
        private var decryptor: ShadowsocksAEAD.Decryptor? = null
        private var pending = ByteArray(0)
        private var pendingOffset = 0

        override fun write(data: ByteArray, offset: Int, length: Int) {
            val slice = if (offset == 0 && length == data.size) data else data.copyOfRange(offset, offset + length)
            out.write(encryptor.seal(slice))
            out.flush()
        }

        override fun read(buffer: ByteArray): Int {
            if (pendingOffset < pending.size) {
                val n = minOf(buffer.size, pending.size - pendingOffset)
                System.arraycopy(pending, pendingOffset, buffer, 0, n)
                pendingOffset += n
                return n
            }
            if (decryptor == null) {
                val salt = ByteArray(method.saltLen)
                var got = 0
                while (got < salt.size) {
                    val n = inp.read(salt, got, salt.size - got)
                    if (n < 0) return -1
                    got += n
                }
                decryptor = ShadowsocksAEAD.Decryptor(method, masterKey, salt)
            }
            val tmp = ByteArray(16 * 1024)
            while (true) {
                val n = inp.read(tmp)
                if (n < 0) return -1
                val plain = decryptor!!.feed(tmp.copyOf(n))
                if (plain.isNotEmpty()) {
                    val take = minOf(buffer.size, plain.size)
                    System.arraycopy(plain, 0, buffer, 0, take)
                    if (take < plain.size) {
                        pending = plain
                        pendingOffset = take
                    }
                    return take
                }
            }
        }

        override fun close() { runCatching { sock.close() } }
    }

    private class SS2022Stream(
        private val sock: Socket,
        private val encryptor: Shadowsocks2022.AEAD,
        private val reader: Shadowsocks2022.ServerReader
    ) : ProxyStream {
        private val inp = sock.getInputStream()
        private val out = sock.getOutputStream()
        private var pending = ByteArray(0)
        private var pendingOffset = 0

        override fun write(data: ByteArray, offset: Int, length: Int) {
            val slice = if (offset == 0 && length == data.size) data else data.copyOfRange(offset, offset + length)
            out.write(Shadowsocks2022.sealChunks(encryptor, slice))
            out.flush()
        }

        override fun read(buffer: ByteArray): Int {
            if (pendingOffset < pending.size) {
                val n = minOf(buffer.size, pending.size - pendingOffset)
                System.arraycopy(pending, pendingOffset, buffer, 0, n)
                pendingOffset += n
                return n
            }
            val tmp = ByteArray(16 * 1024)
            while (true) {
                val n = inp.read(tmp)
                if (n < 0) return -1
                val plain = reader.feed(tmp.copyOf(n))
                if (plain.isNotEmpty()) {
                    val take = minOf(buffer.size, plain.size)
                    System.arraycopy(plain, 0, buffer, 0, take)
                    if (take < plain.size) {
                        pending = plain
                        pendingOffset = take
                    }
                    return take
                }
            }
        }

        override fun close() { runCatching { sock.close() } }
    }

    private class VLESSStream(
        private val sock: Socket,
        private val reader: VLESSProtocol.ResponseReader
    ) : ProxyStream {
        private val inp = sock.getInputStream()
        private val out = sock.getOutputStream()
        private var pending = ByteArray(0)
        private var pendingOffset = 0

        override fun write(data: ByteArray, offset: Int, length: Int) {
            out.write(data, offset, length)
            out.flush()
        }

        override fun read(buffer: ByteArray): Int {
            if (pendingOffset < pending.size) {
                val n = minOf(buffer.size, pending.size - pendingOffset)
                System.arraycopy(pending, pendingOffset, buffer, 0, n)
                pendingOffset += n
                return n
            }
            val tmp = ByteArray(16 * 1024)
            while (true) {
                val n = inp.read(tmp)
                if (n < 0) return -1
                val plain = reader.feed(tmp.copyOf(n))
                if (plain.isNotEmpty()) {
                    val take = minOf(buffer.size, plain.size)
                    System.arraycopy(plain, 0, buffer, 0, take)
                    if (take < plain.size) {
                        pending = plain
                        pendingOffset = take
                    }
                    return take
                }
            }
        }

        override fun close() { runCatching { sock.close() } }
    }
}

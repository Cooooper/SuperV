package dev.superv.app

import dev.superv.app.core.crypto.Blake3
import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.net.DNSMessage
import dev.superv.app.core.net.FakeIPPool
import dev.superv.app.core.net.LocalHTTPProxy
import dev.superv.app.core.net.LocalSOCKS5Server
import dev.superv.app.core.net.OutboundDialer
import dev.superv.app.core.net.SNISniffer
import dev.superv.app.core.net.SOCKS5UDPHeader
import dev.superv.app.core.parser.SubscriptionParser
import dev.superv.app.core.protocol.Shadowsocks2022
import dev.superv.app.core.protocol.ShadowsocksAEAD
import dev.superv.app.core.protocol.TrojanProtocol
import dev.superv.app.core.protocol.VLESSProtocol
import dev.superv.app.core.rules.RoutingMode
import dev.superv.app.core.rules.RuleAction
import dev.superv.app.core.rules.RuleEngine
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Base64
import java.util.concurrent.Executors

class ProtocolAndRuleTests {

    @Test
    fun testBlake3OfficialVectors() {
        // Official BLAKE3 empty string vector
        val emptyHex = Blake3.hash(ByteArray(0), 32).joinToString("") { "%02x".format(it) }
        assertEquals("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", emptyHex)

        // Multi-chunk (> 1024B) deterministic check
        val big = ByteArray(2048) { (it % 251).toByte() }
        val h1 = Blake3.hash(big, 32)
        val h2 = Blake3.hash(big, 32)
        assertArrayEquals(h1, h2)
        assertEquals(32, h1.size)

        // Derive key for SS2022 context
        val sub = Blake3.deriveKey("shadowsocks 2022 session subkey", ByteArray(32) { it.toByte() }, 16)
        assertEquals(16, sub.size)
    }

    @Test
    fun testClashAndSurgeParsingAllProtocols() {
        val ssKey = Base64.getEncoder().encodeToString(ByteArray(16) { it.toByte() }) + ":" +
            Base64.getEncoder().encodeToString(ByteArray(16) { (it + 16).toByte() })
        val yaml = """
            proxies:
              - {name: "D\U0001F534\U0001F1EF\U0001F1F5, Test [\u822A\u7A7A] #1", type: ss, server: 127.0.0.1, port: 443, cipher: 2022-blake3-aes-128-gcm, password: "$ssKey"}
              - {name: "Tokyo-Trojan", type: trojan, server: jp.example.com, port: 443, password: "secret", sni: "cdn.example.com", skip-cert-verify: true}
              - {name: "SG-VLESS", type: vless, server: sg.example.com, port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: true, servername: "edge.example.com"}
            rules:
              - DOMAIN-SUFFIX,openai.com,PROXY
              - DOMAIN,corp.internal,DIRECT
              - DOMAIN-KEYWORD,ads-tracker,REJECT
              - IP-CIDR,203.0.113.0/24,DIRECT,no-resolve
              - MATCH,PROXY
        """.trimIndent()
        val bundle = SubscriptionParser.parseWithRules(yaml)
        assertEquals(3, bundle.nodes.size)
        assertEquals("D🔴🇯🇵, Test [航空] #1", bundle.nodes[0].name)
        assertEquals("SS2022", bundle.nodes[0].protocolBadge)
        assertEquals("Trojan", bundle.nodes[1].protocolBadge)
        assertEquals("cdn.example.com", bundle.nodes[1].effectiveSNI)
        assertEquals("VLESS+TLS", bundle.nodes[2].protocolBadge)
        assertEquals(5, bundle.rules.size)

        val surge = """
            [Proxy]
            S-SS = ss, 127.0.0.1, 443, encrypt-method=2022-blake3-aes-128-gcm, password=$ssKey
            S-Trojan = trojan, jp.example.com, 443, password=pw, sni=sni.example.com
            S-VLESS = vless, sg.example.com, 443, uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, tls=true
            [Rule]
            DOMAIN-SUFFIX,apple.com,DIRECT
            FINAL,PROXY
        """.trimIndent()
        val surgeBundle = SubscriptionParser.parseWithRules(surge)
        assertEquals(3, surgeBundle.nodes.size)
        assertEquals(2, surgeBundle.rules.size)
    }

    @Test
    fun testRuleEngineModesAndPrecedence() {
        val subRules = RuleEngine.parseClashRules(
            """
            rules:
              - DOMAIN-SUFFIX,openai.com,PROXY
              - DOMAIN-SUFFIX,cn,DIRECT
              - DOMAIN-KEYWORD,doubleclick,REJECT
              - IP-CIDR,198.51.100.0/24,DIRECT
              - MATCH,PROXY
            """.trimIndent()
        )
        val custom = RuleEngine.parseCustomRules(
            """
            api.openai.com -> DIRECT
            DOMAIN,blocked.example.com,REJECT
            """.trimIndent()
        )
        val engine = RuleEngine(RoutingMode.RULE, subRules, custom)
        assertEquals(RuleAction.DIRECT, engine.evaluate("api.openai.com").action)
        assertEquals(RuleAction.PROXY, engine.evaluate("chat.openai.com").action)
        assertEquals(RuleAction.DIRECT, engine.evaluate("example.cn").action)
        assertEquals(RuleAction.REJECT, engine.evaluate("ad.doubleclick.net").action)
        assertEquals(RuleAction.DIRECT, engine.evaluate("198.51.100.42").action)
        assertEquals(RuleAction.DIRECT, engine.evaluate("192.168.1.1").action)
        assertEquals(RuleAction.REJECT, engine.evaluate("blocked.example.com").action)

        engine.setMode(RoutingMode.GLOBAL)
        assertEquals(RuleAction.PROXY, engine.evaluate("example.cn").action)
        assertEquals(RuleAction.DIRECT, engine.evaluate("127.0.0.1").action)

        engine.setMode(RoutingMode.DIRECT)
        assertEquals(RuleAction.DIRECT, engine.evaluate("chat.openai.com").action)
    }

    @Test
    fun testSNISnifferTLSAndHTTP() {
        val hostBytes = "api.github.com".toByteArray(Charsets.UTF_8)
        val sniExt = ByteArrayOutputStream().apply {
            val listLen = 1 + 2 + hostBytes.size
            write(byteArrayOf(0x00, 0x00))
            write((listLen + 2) ushr 8); write((listLen + 2) and 0xFF)
            write(listLen ushr 8); write(listLen and 0xFF)
            write(0x00)
            write(hostBytes.size ushr 8); write(hostBytes.size and 0xFF)
            write(hostBytes)
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x03, 0x03))
            write(ByteArray(32) { 0xAA.toByte() })
            write(0x00)
            write(byteArrayOf(0x00, 0x02, 0x13, 0x01))
            write(byteArrayOf(0x01, 0x00))
            write(sniExt.size ushr 8); write(sniExt.size and 0xFF)
            write(sniExt)
        }.toByteArray()

        val hs = ByteArrayOutputStream().apply {
            write(0x01)
            write((body.size ushr 16) and 0xFF); write((body.size ushr 8) and 0xFF); write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        val record = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x16, 0x03, 0x01))
            write(hs.size ushr 8); write(hs.size and 0xFF)
            write(hs)
        }.toByteArray()

        assertEquals("api.github.com", SNISniffer.extractHost(record))
        assertEquals(
            "docs.kotlinlang.org",
            SNISniffer.extractHost("GET / HTTP/1.1\r\nHost: Docs.Kotlinlang.org:8080\r\n\r\n".toByteArray())
        )
    }

    @Test
    fun testShadowsocksAEADAndSS2022Crypto() {
        // AEAD round-trip
        val method = ShadowsocksAEAD.Method.AES_256_GCM
        val master = ShadowsocksAEAD.masterKey("superv-pass", method)
        val enc = ShadowsocksAEAD.Encryptor(method, master)
        val dec = ShadowsocksAEAD.Decryptor(method, master, enc.salt)
        val plain = "Hello SuperV Android AEAD!".toByteArray()
        assertArrayEquals(plain, dec.feed(enc.seal(plain)))

        // SS2022 multi-user session setup
        val k1 = Base64.getEncoder().encodeToString(ByteArray(16) { (it + 1).toByte() })
        val k2 = Base64.getEncoder().encodeToString(ByteArray(16) { (it + 21).toByte() })
        val session = Shadowsocks2022.beginClient(
            Shadowsocks2022.Method.AES_128_GCM, "$k1:$k2", "example.com", 443, "hello".toByteArray()
        )
        assertTrue(session.wirePrefix.size > 64)
    }

    @Test
    fun testTrojanAndVLESSCodecs() {
        val hash = TrojanProtocol.passwordHash("superv-secret")
        assertEquals(56, hash.length)
        val payload = "hello-trojan".toByteArray()
        val trojanFrame = TrojanProtocol.encodeRequest("superv-secret", "example.org", 443, initialPayload = payload)
        val parsedTrojan = TrojanProtocol.parseRequest(trojanFrame)
        assertNotNull(parsedTrojan)
        assertEquals(hash, parsedTrojan!!.passwordHash)
        assertEquals("example.org", parsedTrojan.host)
        assertEquals(443, parsedTrojan.port)
        assertArrayEquals(payload, parsedTrojan.payload)

        val uuid = "11111111-2222-3333-4444-555555555555"
        val vlessFrame = VLESSProtocol.encodeRequest(uuid, "api.example.com", 443, initialPayload = "ping".toByteArray())
        val parsedVless = VLESSProtocol.parseRequest(vlessFrame)
        assertNotNull(parsedVless)
        assertEquals(uuid, parsedVless!!.uuid.toString().lowercase())
        assertEquals("api.example.com", parsedVless.host)

        val reader = VLESSProtocol.ResponseReader()
        assertEquals(0, reader.feed(byteArrayOf(0x00)).size)
        assertEquals(0, reader.feed(byteArrayOf(0x02, 0xAA.toByte())).size)
        val out = reader.feed(byteArrayOf(0xBB.toByte()) + "pong".toByteArray())
        assertTrue(reader.isHeaderComplete)
        assertEquals("pong", String(out))
    }

    @Test
    fun testLoopbackVLESSRelayAndRejectRule() {
        val uuid = "11111111-2222-3333-4444-555555555555"
        val exec = Executors.newCachedThreadPool()
        val mockServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        exec.submit {
            val s = mockServer.accept()
            s.use {
                val buf = ByteArray(4096)
                val n = s.getInputStream().read(buf)
                val req = VLESSProtocol.parseRequest(buf.copyOf(n))!!
                val reply = byteArrayOf(0x00, 0x00) + "vless-ok:${req.host}".toByteArray()
                s.getOutputStream().write(reply)
                s.getOutputStream().flush()
            }
        }

        val node = ProxyNode("VLESS-Test", "vless", "127.0.0.1", mockServer.localPort, uuid = uuid, tls = false)
        val rules = RuleEngine(RoutingMode.RULE, customRules = RuleEngine.parseCustomRules("blocked.test -> REJECT"))
        val proxy = LocalHTTPProxy(0, node, OutboundDialer(), rules)
        proxy.start()
        try {
            // 1. REJECT returns HTTP 403
            Socket("127.0.0.1", proxy.boundPort).use { client ->
                client.soTimeout = 3000
                client.getOutputStream().write("CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n".toByteArray())
                val resp = String(client.getInputStream().readBytes())
                assertTrue("Expected 403 Forbidden, got: $resp", resp.contains("403"))
            }

            // 2. PROXY relays through mock VLESS server
            Socket("127.0.0.1", proxy.boundPort).use { client ->
                client.soTimeout = 3000
                client.getOutputStream().write("CONNECT vless.test:443 HTTP/1.1\r\nHost: vless.test:443\r\n\r\n".toByteArray())
                val buf = ByteArray(1024)
                val ackN = client.getInputStream().read(buf)
                val ackText = String(buf, 0, ackN)
                assertTrue(ackText.contains("200"))
                val body = if (ackText.contains("vless-ok:")) ackText else {
                    val n2 = client.getInputStream().read(buf)
                    String(buf, 0, n2)
                }
                assertTrue("Expected vless-ok:vless.test, got $body", body.contains("vless-ok:vless.test"))
            }
        } finally {
            proxy.stop()
            mockServer.close()
            exec.shutdownNow()
        }
    }

    @Test
    fun testFakeIPDNSAndSOCKS5UDPAssociate() {
        val pool = FakeIPPool(16)
        val ip1 = pool.allocate("api.openai.com")
        val ip2 = pool.allocate("github.com")
        assertTrue(FakeIPPool.isFakeIP(ip1))
        assertNotEquals(ip1, ip2)
        assertEquals("api.openai.com", pool.lookupDomain(ip1))

        val dnsQuery = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00))
            for (lbl in listOf("fake", "example", "com")) {
                write(lbl.length); write(lbl.toByteArray())
            }
            write(byteArrayOf(0x00, 0x00, 0x01, 0x00, 0x01))
        }.toByteArray()

        val parsed = DNSMessage.parseQuery(dnsQuery)
        assertNotNull(parsed)
        assertEquals("fake.example.com", parsed!!.domain)

        val dummyNode = ProxyNode("Dummy", "http", "127.0.0.1", 9)
        val socks = LocalSOCKS5Server(0, dummyNode, OutboundDialer(), RuleEngine(RoutingMode.RULE), pool, enableUDPRelay = true)
        socks.start()
        try {
            Socket("127.0.0.1", socks.boundPort).use { ctrl ->
                ctrl.soTimeout = 3000
                ctrl.getOutputStream().write(byteArrayOf(0x05, 0x01, 0x00))
                val greet = ByteArray(2)
                assertEquals(2, ctrl.getInputStream().read(greet))
                assertArrayEquals(byteArrayOf(0x05, 0x00), greet)

                ctrl.getOutputStream().write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                val rep = ByteArray(10)
                assertEquals(10, ctrl.getInputStream().read(rep))
                assertEquals(0x00.toByte(), rep[1])
                val relayPort = ((rep[8].toInt() and 0xFF) shl 8) or (rep[9].toInt() and 0xFF)
                assertTrue(relayPort > 0)

                DatagramSocket().use { udp ->
                    udp.soTimeout = 3000
                    val pktBytes = SOCKS5UDPHeader.encode("8.8.8.8", 53, dnsQuery)
                    udp.send(DatagramPacket(pktBytes, pktBytes.size, InetAddress.getByName("127.0.0.1"), relayPort))
                    val recvBuf = ByteArray(1024)
                    val respPkt = DatagramPacket(recvBuf, recvBuf.size)
                    udp.receive(respPkt)
                    val dgram = SOCKS5UDPHeader.parse(respPkt.data, respPkt.length)
                    assertNotNull(dgram)
                    val payload = dgram!!.payload
                    val fakeIP = payload.takeLast(4).joinToString(".") { (it.toInt() and 0xFF).toString() }
                    assertTrue("Expected Fake-IP, got $fakeIP", FakeIPPool.isFakeIP(fakeIP))
                    assertEquals("fake.example.com", pool.lookupDomain(fakeIP))
                }
            }
        } finally {
            socks.stop()
        }
    }
}

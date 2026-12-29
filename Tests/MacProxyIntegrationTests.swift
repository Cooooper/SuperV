import Darwin
import Foundation
import Network

@main
enum MacProxyIntegrationTests {
    static func main() async {
        do {
            try testSubscriptionParsing()
            print("PASS: Clash and Surge preserve the SS2022 identity key chain")
            try testClashUnicodeNames()
            print("PASS: Clash preserves Unicode, quoted fields, and distinct node names")
            try testTrojanAndVLESSParsing()
            print("PASS: Clash and Surge parse Trojan and VLESS nodes with SNI/UUID/TLS")
            try testRuleEngineAndOverrides()
            print("PASS: RuleEngine matches Clash/Surge/custom rules across rule/global/direct modes")
            try testSNISniffer()
            print("PASS: SNISniffer extracts TLS ClientHello SNI and HTTP Host headers")
            try testTrojanWireCodec()
            print("PASS: Trojan SHA-224 wire frame encodes and decodes round-trip")
            try testVLESSWireCodecAndLoopbackRelay()
            print("PASS: VLESS v0 codec, fragmented response reader, and loopback relay succeed")
            try testFakeIPDNSAndUDPRelay()
            print("PASS: Fake-IP DNS LRU pool and SOCKS5 UDP ASSOCIATE DNS interception succeed")
            try verifyHTTPUpstream(acceptsCONNECT: true)
            print("PASS: native SOCKS stream relays bytes through an authenticated HTTP upstream")
            try verifyHTTPUpstream(acceptsCONNECT: false)
            print("PASS: rejected upstream CONNECT closes the stream without relaying data")
            try PacketFlowTCPSmoke.verifyImmediateStop()
            print("PASS: the HEV worker exits when stopped during startup")
            for _ in 0..<3 {
                try verifyHTTPUpstream(acceptsCONNECT: true, usesPacketFlow: true)
            }
            print("PASS: the packet bridge relays IPv4 data, reports counters, and stops over three consecutive sessions")
            if let file = ProcessInfo.processInfo.environment["SUPERV_MAC_TEST_NODE"] {
                try await verifyLiveNode(file: file)
            }
        } catch {
            FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
            exit(EXIT_FAILURE)
        }
    }

    private static func verifyLiveNode(file: String) async throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: file))
        let node = try JSONDecoder().decode(ProxyNode.self, from: data)
        try require(!node.server.isEmpty && (1...65_535).contains(node.port), "invalid live test node")
        let httpPort = try availablePort()
        let http = LocalHTTPProxy(port: httpPort, upstream: node)
        try http.start()
        defer { http.stop() }
        try waitForPort(httpPort)

        let socksPort = try availablePort()
        let bridgeQueue = DispatchQueue(label: "SuperVMacTests.live-bridge")
        let bridge = UpstreamBridge(node: node, dialHost: nil, queue: bridgeQueue, localHTTPPort: httpPort)
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge, isProbeListener: true)
        try socks.start()
        defer { socks.stop() }

        let result = await TunnelProbe.run(node: node, proxyPort: httpPort, socksPort: socksPort)
        let checks = [
            ("Google", result.google.hasPrefix("HTTPS OK")),
            ("baidu", result.baidu.hasPrefix("HTTPS OK")),
            ("GitHub", result.github.hasPrefix("HTTPS OK") && result.githubSOCKS.hasPrefix("HTTPS OK")),
            ("微信", result.wechat.hasPrefix("API 可达") && result.wechatSOCKS.hasPrefix("API 可达")),
        ]
        for (name, passed) in checks {
            print("\(passed ? "PASS" : "FAIL"): \(name) through the live Mac proxy")
        }
        try require(checks.allSatisfy(\.1), "one or more live connectivity checks failed")
    }

    private static func testSubscriptionParsing() throws {
        let key = "MDEyMzQ1Njc4OWFiY2RlZg==:YWJjZGVmMDEyMzQ1Njc4OQ=="
        let yaml = """
        proxies:
          - {name: "Mac fixture", type: ss, server: 127.0.0.1, port: 443, cipher: 2022-blake3-aes-128-gcm, password: "\(key)"}
        """
        let conf = """
        [Proxy]
        Mac fixture = ss, 127.0.0.1, 443, encrypt-method=2022-blake3-aes-128-gcm, password=\(key)
        """
        for input in [yaml, conf] {
            let nodes = try SubscriptionParser.parse(text: input)
            try require(nodes.count == 1 && nodes.first?.cipher == "2022-blake3-aes-128-gcm"
                        && nodes.first?.password == key, "invalid SS2022 subscription import")
        }
    }

    private static func testClashUnicodeNames() throws {
        let yaml = #"""
        proxies:
          - {name: "D\U0001F534\U0001F1EF\U0001F1F5, Test [\u822A\u7A7A] #1", type: ss, server: 127.0.0.1, port: 443, cipher: aes-128-gcm, password: "pass,with:comma"}
          - name: "D\U0001F534\U0001F1EF\U0001F1F5, Test [\u822A\u7A7A] #2"
            type: socks5
            server: 127.0.0.1
            port: 1080
        """#
        let nodes = try SubscriptionParser.parse(text: yaml)
        try require(nodes.map(\.name) == ["D🔴🇯🇵, Test [航空] #1", "D🔴🇯🇵, Test [航空] #2"],
                    "YAML Unicode escapes or punctuation changed the node name")
        try require(nodes.first?.password == "pass,with:comma", "quoted password was split")
    }

    private static func verifyHTTPUpstream(acceptsCONNECT: Bool, usesPacketFlow: Bool = false) throws {
        let target = usesPacketFlow ? PacketFlowTCPSmoke.destination : "fixture.invalid"
        let reply = Data("round-trip from upstream".utf8)
        let request = Data("round-trip from SuperV".utf8)
        let upstreamQueue = DispatchQueue(label: "SuperVMacTests.upstream")
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let upstream = try NWListener(using: parameters)
        let ready = DispatchSemaphore(value: 0)
        let verifiedCONNECT = DispatchSemaphore(value: 0)
        upstream.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
        }
        upstream.newConnectionHandler = { connection in
            connection.start(queue: upstreamQueue)
            readHTTPHeaders(connection) { headers in
                // A distinct response identifies whether the production code sent the expected
                // destination and authentication. It never forwards beyond the local fixture.
                guard headers.hasPrefix("CONNECT \(target):443 HTTP/1.1\r\n"),
                      headers.contains("Proxy-Authorization: Basic dGVzdDpmaXh0dXJl\r\n") else {
                    connection.cancel()
                    return
                }
                verifiedCONNECT.signal()
                if acceptsCONNECT {
                    connection.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8),
                                    completion: .contentProcessed { error in
                        guard error == nil else { connection.cancel(); return }
                        connection.receive(minimumIncompleteLength: request.count, maximumLength: request.count) { payload, _, _, _ in
                            let response = payload == request ? reply : Data("unexpected request bytes".utf8)
                            connection.send(content: response, completion: .contentProcessed { _ in connection.cancel() })
                        }
                    })
                } else {
                    let response = Data("HTTP/1.1 407 Proxy Authentication Required\r\nX-Fixture: 200 OK\r\n\r\n".utf8)
                    connection.send(content: response, completion: .contentProcessed { _ in connection.cancel() })
                }
            }
        }
        upstream.start(queue: upstreamQueue)
        defer { upstream.cancel() }
        try require(ready.wait(timeout: .now() + 3) == .success, "local upstream did not start")
        guard let upstreamPort = upstream.port?.rawValue else { throw TestFailure("local upstream has no port") }

        let httpPort = try availablePort()
        let node = ProxyNode(name: "fixture", type: "http", server: "127.0.0.1", port: Int(upstreamPort),
                             username: "test", password: "fixture")
        let http = LocalHTTPProxy(port: httpPort, upstream: node)
        try http.start()
        defer { http.stop() }
        try waitForPort(httpPort)

        let socksPort = try availablePort()
        let bridgeQueue = DispatchQueue(label: "SuperVMacTests.bridge")
        let bridge = UpstreamBridge(node: node, dialHost: nil, queue: bridgeQueue, localHTTPPort: httpPort)
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge)
        try socks.start()
        defer { socks.stop() }

        if usesPacketFlow {
            try PacketFlowTCPSmoke.run(socksPort: socksPort, request: request, response: reply)
            try require(verifiedCONNECT.wait(timeout: .now() + 3) == .success, "HEV did not connect to the expected upstream target")
            return
        }

        let clientFD = try connectLoopback(port: socksPort)
        defer { close(clientFD) }
        try sendAll(clientFD, Data([0x05, 0x01, 0x00]))
        try require(readExact(clientFD, count: 2) == Data([0x05, 0x00]), "invalid SOCKS5 greeting")
        var connect = Data([0x05, 0x01, 0x00])
        connect.append(ShadowsocksAEAD.encodeAddress(host: target, port: 443))
        try sendAll(clientFD, connect)
        try require(readExact(clientFD, count: 10)?.prefix(2) == Data([0x05, 0x00]), "invalid SOCKS5 CONNECT reply")
        try require(verifiedCONNECT.wait(timeout: .now() + 3) == .success, "upstream CONNECT did not match the target and auth")
        if acceptsCONNECT { try sendAll(clientFD, request) }

        var bytes = [UInt8](repeating: 0, count: reply.count)
        let received = recv(clientFD, &bytes, bytes.count, MSG_WAITALL)
        if acceptsCONNECT {
            try require(received == reply.count && Data(bytes) == reply, "expected relay response, received \(received) bytes")
        } else {
            try require(received == 0, "a failed CONNECT should close without returning a payload")
        }
    }

    private static func readHTTPHeaders(_ connection: NWConnection, buffer: Data = Data(), completion: @escaping (String) -> Void) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { data, _, closed, error in
            let bytes = buffer + (data ?? Data())
            if let end = bytes.range(of: Data("\r\n\r\n".utf8)) {
                completion(String(decoding: bytes[..<end.upperBound], as: UTF8.self))
            } else if !closed && error == nil && bytes.count < 4_096 {
                readHTTPHeaders(connection, buffer: bytes, completion: completion)
            } else {
                connection.cancel()
            }
        }
    }

    private static func connectLoopback(port: UInt16) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        try require(fd >= 0, "cannot allocate a SOCKS client socket")
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result != 0 {
            close(fd)
            throw TestFailure("cannot connect to the local SOCKS5 listener")
        }
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    private static func sendAll(_ fd: Int32, _ data: Data) throws {
        var sent = 0
        while sent < data.count {
            let count = data.withUnsafeBytes { buffer in
                Darwin.send(fd, buffer.baseAddress!.advanced(by: sent), buffer.count - sent, 0)
            }
            try require(count > 0, "could not write a SOCKS5 client message")
            sent += count
        }
    }

    private static func readExact(_ fd: Int32, count: Int) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        let received = recv(fd, &buffer, count, MSG_WAITALL)
        return received == count ? Data(buffer) : nil
    }

    private static func availablePort() throws -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        try require(fd >= 0, "cannot allocate a temporary port")
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        try withUnsafeMutablePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                try require(Darwin.bind(fd, socketAddress, length) == 0
                            && getsockname(fd, socketAddress, &length) == 0,
                            "cannot reserve a loopback port")
            }
        }
        return UInt16(bigEndian: address.sin_port)
    }

    private static func waitForPort(_ port: UInt16) throws {
        for _ in 0..<40 {
            let tcp = PosixTCP(queue: .main)
            if (try? tcp.connect(host: "127.0.0.1", port: port, timeoutSeconds: 1)) != nil { return }
            Thread.sleep(forTimeInterval: 0.05)
        }
        throw TestFailure("the SuperV HTTP listener did not start")
    }

    private static func require(_ condition: @autoclosure () -> Bool, _ problem: String) throws {
        if !condition() { throw TestFailure(problem) }
    }

    private static func testTrojanAndVLESSParsing() throws {
        let yaml = """
        proxies:
          - {name: "Tokyo-Trojan", type: trojan, server: jp.example.com, port: 443, password: "secret-password", sni: "cdn.example.com", skip-cert-verify: true}
          - {name: "SG-VLESS", type: vless, server: sg.example.com, port: 443, uuid: "11111111-2222-3333-4444-555555555555", tls: true, servername: "edge.example.com"}
        rules:
          - DOMAIN-SUFFIX,openai.com,PROXY
          - DOMAIN,corp.internal,DIRECT
          - DOMAIN-KEYWORD,ads-tracker,REJECT
          - IP-CIDR,203.0.113.0/24,DIRECT,no-resolve
          - MATCH,PROXY
        """
        let bundle = try SubscriptionParser.parseWithRules(text: yaml)
        try require(bundle.nodes.count == 2, "expected 2 nodes from Clash Trojan/VLESS YAML")
        try require(bundle.nodes[0].type == "trojan" && bundle.nodes[0].effectiveSNI == "cdn.example.com" && bundle.nodes[0].skipCertVerify,
                    "Clash Trojan parse mismatch")
        try require(bundle.nodes[1].type == "vless" && bundle.nodes[1].uuid == "11111111-2222-3333-4444-555555555555" && bundle.nodes[1].tls,
                    "Clash VLESS parse mismatch")
        try require(bundle.rules.count == 5, "expected 5 Clash rules, got \(bundle.rules.count)")

        let surge = """
        [Proxy]
        Surge-Trojan = trojan, jp.example.com, 443, password=s-pass, sni=sni.example.com, skip-cert-verify=true
        Surge-VLESS = vless, sg.example.com, 443, uuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee, tls=true, sni=v.example.com
        [Rule]
        DOMAIN-SUFFIX,apple.com,DIRECT
        FINAL,PROXY
        """
        let surgeBundle = try SubscriptionParser.parseWithRules(text: surge)
        try require(surgeBundle.nodes.count == 2 && surgeBundle.rules.count == 2, "Surge Trojan/VLESS/rules parse mismatch")
    }

    private static func testRuleEngineAndOverrides() throws {
        let subRules = RuleEngine.parseClashRules(yaml: """
        rules:
          - DOMAIN-SUFFIX,openai.com,PROXY
          - DOMAIN-SUFFIX,cn,DIRECT
          - DOMAIN-KEYWORD,doubleclick,REJECT
          - IP-CIDR,198.51.100.0/24,DIRECT
          - MATCH,PROXY
        """)
        let customRules = RuleEngine.parseCustomRules("""
        # override openai to direct for testing precedence
        api.openai.com -> DIRECT
        DOMAIN,blocked.example.com,REJECT
        """)
        let engine = RuleEngine(mode: .rule, subscriptionRules: subRules, customRules: customRules)
        try require(engine.evaluate(host: "api.openai.com").action == .direct, "custom rule must override subscription")
        try require(engine.evaluate(host: "chat.openai.com").action == .proxy, "subscription suffix match failed")
        try require(engine.evaluate(host: "example.cn").action == .direct, "cn direct rule failed")
        try require(engine.evaluate(host: "ad.doubleclick.net").action == .reject, "keyword reject rule failed")
        try require(engine.evaluate(host: "198.51.100.42").action == .direct, "CIDR direct rule failed")
        try require(engine.evaluate(host: "192.168.1.1").action == .direct, "builtin LAN direct rule failed")
        try require(engine.evaluate(host: "blocked.example.com").action == .reject, "custom domain reject failed")

        engine.setMode(.global)
        try require(engine.evaluate(host: "example.cn").action == .proxy, "global mode should proxy public domains")
        try require(engine.evaluate(host: "127.0.0.1").action == .direct, "global mode must keep loopback direct")

        engine.setMode(.direct)
        try require(engine.evaluate(host: "chat.openai.com").action == .direct, "direct mode should direct all hosts")
    }

    private static func testSNISniffer() throws {
        // Construct a minimal valid TLS ClientHello with SNI = "api.github.com"
        let host = "api.github.com"
        let hostBytes = Array(host.utf8)
        var sniExt = [UInt8]()
        let listLen = 1 + 2 + hostBytes.count
        sniExt.append(contentsOf: [0x00, 0x00]) // extension type: server_name
        sniExt.append(contentsOf: [UInt8((listLen + 2) >> 8), UInt8((listLen + 2) & 0xFF)])
        sniExt.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF)])
        sniExt.append(0x00) // host_name
        sniExt.append(contentsOf: [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)])
        sniExt.append(contentsOf: hostBytes)

        var body = [UInt8]()
        body.append(contentsOf: [0x03, 0x03]) // TLS 1.2
        body.append(contentsOf: [UInt8](repeating: 0xAA, count: 32)) // random
        body.append(0x00) // session id len = 0
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01]) // cipher suites
        body.append(contentsOf: [0x01, 0x00]) // compression methods
        body.append(contentsOf: [UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)])
        body.append(contentsOf: sniExt)

        var hs = [UInt8]()
        hs.append(0x01) // ClientHello
        hs.append(contentsOf: [UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)])
        hs.append(contentsOf: body)

        var record = [UInt8]([0x16, 0x03, 0x01, UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)])
        record.append(contentsOf: hs)

        try require(SNISniffer.extractHost(from: Data(record)) == "api.github.com", "TLS SNI extraction failed")

        let httpReq = Data("GET /index.html HTTP/1.1\r\nHost: Docs.Swift.org:8080\r\n\r\n".utf8)
        try require(SNISniffer.extractHost(from: httpReq) == "docs.swift.org", "HTTP Host extraction failed")
    }

    private static func testTrojanWireCodec() throws {
        let hash = TrojanProtocol.passwordHash("superv-secret")
        try require(hash.count == 56, "Trojan SHA-224 hex hash must be 56 chars")
        let payload = Data("hello-trojan".utf8)
        let frame = TrojanProtocol.encodeRequest(password: "superv-secret", host: "example.org", port: 443, initialPayload: payload)
        guard let parsed = TrojanProtocol.parseRequest(frame) else {
            throw TestFailure("failed to parse Trojan request frame")
        }
        try require(parsed.passwordHash == hash && parsed.command == 0x01 && parsed.host == "example.org"
                    && parsed.port == 443 && parsed.payload == payload, "Trojan parsed fields mismatch")
    }

    private static func testVLESSWireCodecAndLoopbackRelay() throws {
        let uuidStr = "11111111-2222-3333-4444-555555555555"
        let frame = try VLESSProtocol.encodeRequest(uuid: uuidStr, host: "api.example.com", port: 443, initialPayload: Data("ping".utf8))
        guard let parsed = VLESSProtocol.parseRequest(frame) else {
            throw TestFailure("failed to parse VLESS request frame")
        }
        try require(parsed.uuid.uuidString.lowercased() == uuidStr && parsed.host == "api.example.com"
                    && parsed.port == 443 && parsed.payload == Data("ping".utf8), "VLESS parsed fields mismatch")

        // Verify fragmented response header stripping ([0x00, addonsLen=2, 0xAA, 0xBB] + "pong")
        let reader = VLESSProtocol.ResponseReader()
        let p1 = try reader.feed(Data([0x00]))
        try require(p1.isEmpty, "partial VLESS header should buffer")
        let p2 = try reader.feed(Data([0x02, 0xAA]))
        try require(p2.isEmpty, "partial VLESS addons should buffer")
        let out = try reader.feed(Data([0xBB]) + Data("pong".utf8))
        try require(out == Data("pong".utf8) && reader.isHeaderComplete, "VLESS response reader payload mismatch")

        // Real loopback VLESS (non-TLS TCP) relay through LocalHTTPProxy
        let queue = DispatchQueue(label: "SuperVMacTests.vless-server")
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params)
        let readySem = DispatchSemaphore(value: 0)
        var serverPort: UInt16 = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state {
                serverPort = listener.port?.rawValue ?? 0
                readySem.signal()
            }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in
                guard let data, let req = VLESSProtocol.parseRequest(data), req.host == "vless.test" else {
                    conn.cancel(); return
                }
                // Reply with VLESS v0 header [0x00, 0x00] + echoed payload
                let reply = Data([0x00, 0x00]) + Data("vless-ok:".utf8) + req.payload
                conn.send(content: reply, completion: .contentProcessed { _ in conn.cancel() })
            }
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try require(readySem.wait(timeout: .now() + 5) == .success && serverPort > 0, "VLESS mock server did not start")

        let node = ProxyNode(name: "VLESS-Loopback", type: "vless", server: "127.0.0.1", port: Int(serverPort), uuid: uuidStr, tls: false)
        let httpPort = try availablePort()
        let proxy = LocalHTTPProxy(port: httpPort, upstream: node)
        try proxy.start()
        defer { proxy.stop() }
        try waitForPort(httpPort)

        let fd = try connectLoopback(port: httpPort)
        defer { close(fd) }
        try sendAll(fd, Data("CONNECT vless.test:443 HTTP/1.1\r\nHost: vless.test:443\r\n\r\n".utf8))
        guard let httpAck = readExact(fd, count: 39), String(data: httpAck, encoding: .utf8)?.contains("200") == true else {
            throw TestFailure("LocalHTTPProxy did not ACK VLESS CONNECT")
        }
        try sendAll(fd, Data("hello".utf8))
        // VLESS frame already sent on connect, wait for response bytes
        var respBuf = [UInt8](repeating: 0, count: 64)
        let n = recv(fd, &respBuf, respBuf.count, 0)
        try require(n > 0 && String(bytes: respBuf[0..<n], encoding: .utf8)?.hasPrefix("vless-ok:") == true,
                    "VLESS loopback relay response mismatch")
    }

    private static func testFakeIPDNSAndUDPRelay() throws {
        let pool = FakeIPPool(capacity: 16)
        let ip1 = pool.allocate(domain: "api.openai.com")
        let ip2 = pool.allocate(domain: "github.com")
        try require(FakeIPPool.isFakeIP(ip1) && FakeIPPool.isFakeIP(ip2) && ip1 != ip2, "Fake-IP allocation failed")
        try require(pool.lookupDomain(forIP: ip1) == "api.openai.com", "Fake-IP reverse lookup failed")
        try require(pool.allocate(domain: "api.openai.com") == ip1, "Fake-IP idempotency failed")

        // Build a valid RFC 1035 DNS A query for "fake.example.com"
        var dnsQuery = Data([
            0x12, 0x34, 0x01, 0x00, // txID=0x1234, RD=1
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=1
        ])
        for label in ["fake", "example", "com"] {
            dnsQuery.append(UInt8(label.utf8.count))
            dnsQuery.append(Data(label.utf8))
        }
        dnsQuery.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01]) // root, QTYPE=A, QCLASS=IN

        guard let parsedQ = DNSMessage.parseQuery(dnsQuery) else {
            throw TestFailure("DNS query parser failed")
        }
        try require(parsedQ.domain == "fake.example.com" && parsedQ.qtype == DNSMessage.typeA, "DNS parsed query mismatch")

        // Verify SOCKS5 UDP ASSOCIATE + live Fake-IP DNS reply over loopback UDP
        let node = ProxyNode(name: "UDP-Fixture", type: "http", server: "127.0.0.1", port: 9)
        let ruleEngine = RuleEngine(mode: .rule)
        let bridge = UpstreamBridge(
            node: node, dialHost: "127.0.0.1", queue: DispatchQueue(label: "SuperVMacTests.udp-bridge"),
            localHTTPPort: 18888, ruleEngine: ruleEngine, fakeIPPool: pool
        )
        let socksPort = try availablePort()
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge, enableUDPRelay: true)
        try socks.start()
        defer { socks.stop() }

        let ctrlFD = try connectLoopback(port: socksPort)
        defer { close(ctrlFD) }
        try sendAll(ctrlFD, Data([0x05, 0x01, 0x00]))
        try require(readExact(ctrlFD, count: 2) == Data([0x05, 0x00]), "SOCKS5 UDP greet failed")
        try sendAll(ctrlFD, Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        guard let udpReply = readExact(ctrlFD, count: 10), udpReply[1] == 0x00 else {
            throw TestFailure("SOCKS5 UDP ASSOCIATE rejected")
        }
        let relayPort = (UInt16(udpReply[8]) << 8) | UInt16(udpReply[9])
        try require(relayPort > 0, "SOCKS5 UDP relay port was 0")

        let udpFD = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        try require(udpFD >= 0, "cannot create test UDP socket")
        defer { close(udpFD) }
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(udpFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let wrapped = SOCKS5UDPHeader.encode(host: "8.8.8.8", port: 53, payload: dnsQuery)
        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dst.sin_family = sa_family_t(AF_INET)
        dst.sin_port = relayPort.bigEndian
        dst.sin_addr.s_addr = inet_addr("127.0.0.1")
        let sent = wrapped.withUnsafeBytes { raw in
            withUnsafePointer(to: &dst) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(udpFD, raw.baseAddress, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        try require(sent == wrapped.count, "failed to send UDP DNS query to relay")

        var recvBuf = [UInt8](repeating: 0, count: 1024)
        let rn = recv(udpFD, &recvBuf, recvBuf.count, 0)
        try require(rn > 0, "did not receive Fake-IP DNS reply from UDP relay")
        guard let dgram = SOCKS5UDPHeader.parse(Data(recvBuf[0..<rn])) else {
            throw TestFailure("invalid SOCKS5 UDP response header")
        }
        // Last 4 bytes of A-record DNS reply contain the assigned Fake-IPv4
        try require(dgram.payload.count >= 16, "DNS reply too short")
        let ipBytes = Array(dgram.payload.suffix(4))
        let fakeIP = ipBytes.map(String.init).joined(separator: ".")
        try require(FakeIPPool.isFakeIP(fakeIP), "UDP DNS reply did not return a Fake-IP: \(fakeIP)")
        try require(pool.lookupDomain(forIP: fakeIP) == "fake.example.com", "Fake-IP reverse map mismatch for \(fakeIP)")
    }

    private struct TestFailure: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }
}

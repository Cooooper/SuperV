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
            try testTunnelDNSInterceptorAndFakeIPSuppression()
            print("PASS: TunnelDNSHandler synthesizes Fake-IP A, suppresses proxy AAAA/HTTPS, and rejects NXDOMAIN with valid checksums")
            try testPostQuantumMultiSegmentSNISniffing()
            print("PASS: FirstPayloadCollector reassembles 2-segment post-quantum TLS ClientHello and replaces poisoned IP with SNI")
            try testLegacySubscriptionRuleSelfHealing()
            print("PASS: RuleEngine auto-repairs legacy cached bypass/adblock subscription rules")
            try testShadowsocksAEADLargeChunkAndHTTPSRelay()
            print("PASS: SS AEAD chunks >16KB payloads per SIP004 and relays client-first HTTPS without deadlock")
            try testDirectRawIPPreservesIPWithoutDNSLookup()
            print("PASS: Direct L3 flow preserves rawIP despite unresolvable SNI and relays large payloads non-blocking")
            try testSS2022LoopbackRelay()
            print("PASS: SS2022 SIP022+SIP023 loopback relay succeeds end-to-end")
            try await testNodeProbeHTTP204RealHandshake()
            print("PASS: NodeProbe verifies real HTTP 204 through proxy and rejects TCP-only 0-byte FIN dead nodes")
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

        // Verify Clash proxy-groups default policy resolution & Unicode escapes
        let groupedRules = RuleEngine.parseClashRules(yaml: #"""
        proxy-groups:
          - name: "\U0001F3AF 绕过代理"
            type: select
            proxies:
              - DIRECT
              - PROXY
          - name: "\U0001F6D1 广告过滤"
            type: select
            proxies:
              - REJECT
              - DIRECT
          - name: "\U0001F41F 漏网之鱼"
            type: select
            proxies:
              - PROXY
              - DIRECT
        rules:
          - "DOMAIN-SUFFIX,baidu.com,\U0001F3AF 绕过代理"
          - "DOMAIN-SUFFIX,ads.example.cn,\U0001F6D1 广告过滤"
          - "MATCH,\U0001F41F 漏网之鱼"
        """#)
        let groupedEngine = RuleEngine(mode: .rule, subscriptionRules: groupedRules)
        try require(groupedEngine.evaluate(host: "www.baidu.com").action == .direct, "Clash bypass group must resolve to DIRECT")
        try require(groupedEngine.evaluate(host: "a.ads.example.cn").action == .reject, "Clash ad-block group must resolve to REJECT")
        try require(groupedEngine.evaluate(host: "www.google.com").action == .proxy, "Clash fallback group must resolve to PROXY")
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

    private static func makeTLSClientHello(sni: String) -> Data {
        let hostBytes = Array(sni.utf8)
        var sniExt = [UInt8]()
        let listLen = 1 + 2 + hostBytes.count
        sniExt.append(contentsOf: [0x00, 0x00])
        sniExt.append(contentsOf: [UInt8((listLen + 2) >> 8), UInt8((listLen + 2) & 0xFF)])
        sniExt.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF)])
        sniExt.append(0x00)
        sniExt.append(contentsOf: [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)])
        sniExt.append(contentsOf: hostBytes)

        var body = [UInt8]()
        body.append(contentsOf: [0x03, 0x03])
        body.append(contentsOf: [UInt8](repeating: 0xBB, count: 32))
        body.append(0x00)
        body.append(contentsOf: [0x00, 0x02, 0x13, 0x01])
        body.append(contentsOf: [0x01, 0x00])
        body.append(contentsOf: [UInt8(sniExt.count >> 8), UInt8(sniExt.count & 0xFF)])
        body.append(contentsOf: sniExt)

        var hs = [UInt8]()
        hs.append(0x01)
        hs.append(contentsOf: [UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)])
        hs.append(contentsOf: body)

        var record = [UInt8]([0x16, 0x03, 0x01, UInt8(hs.count >> 8), UInt8(hs.count & 0xFF)])
        record.append(contentsOf: hs)
        return Data(record)
    }

    private static func testShadowsocksAEADLargeChunkAndHTTPSRelay() throws {
        // 1. SIP004 chunking: >0x3FFF plaintext must split cleanly and round-trip through Decryptor.
        let cipher = ShadowsocksAEAD.Cipher.aes256gcm
        let password = "superv-aead-test-password"
        let master = ShadowsocksAEAD.masterKey(password: password, cipher: cipher)
        let enc = ShadowsocksAEAD.Encryptor(cipher: cipher, masterKey: master)
        let dec = ShadowsocksAEAD.Decryptor(cipher: cipher, masterKey: master, salt: enc.salt)
        let bigPlain = Data((0..<40_000).map { UInt8($0 & 0xFF) })
        let sealed = try enc.seal(bigPlain)
        let recovered = try dec.feed(sealed)
        try require(recovered == bigPlain, "SS AEAD >16KB chunk round-trip mismatch")

        // 2. Client-speaks-first SS AEAD server (simulating HTTPS): refuses to emit server salt
        //    until it receives the client's application payload after the target address.
        let queue = DispatchQueue(label: "SuperVMacTests.ssaead-server")
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        var ssPort: UInt16 = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state {
                ssPort = listener.port?.rawValue ?? 0
                ready.signal()
            }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: cipher.saltLen, maximumLength: 64 * 1024) { chunk, _, _, err in
                guard err == nil, let chunk, chunk.count >= cipher.saltLen else { conn.cancel(); return }
                let clientSalt = Data(chunk.prefix(cipher.saltLen))
                let serverDec = ShadowsocksAEAD.Decryptor(cipher: cipher, masterKey: master, salt: clientSalt)
                let serverEnc = ShadowsocksAEAD.Encryptor(cipher: cipher, masterKey: master)
                var plainBuf = Data()
                func consume(_ data: Data) {
                    do {
                        plainBuf.append(try serverDec.feed(data))
                        // Expect ATYP=0x03 domain header + client payload ("TLS-HELLO-443")
                        if let marker = plainBuf.range(of: Data("TLS-HELLO-443".utf8)) {
                            let payload = Data(plainBuf[marker.lowerBound...])
                            var reply = serverEnc.salt
                            reply.append(try serverEnc.seal(Data("AEAD-OK:".utf8) + payload))
                            conn.send(content: reply, completion: .contentProcessed { _ in conn.cancel() })
                            return
                        }
                        conn.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { more, _, done, e in
                            if let more, !more.isEmpty { consume(more) }
                            else if done || e != nil { conn.cancel() }
                        }
                    } catch {
                        conn.cancel()
                    }
                }
                consume(Data(chunk.dropFirst(cipher.saltLen)))
            }
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try require(ready.wait(timeout: .now() + 5) == .success && ssPort > 0, "SS AEAD mock server did not start")

        let node = ProxyNode(
            name: "SS-AEAD-Fixture", type: "ss", server: "127.0.0.1", port: Int(ssPort),
            password: password, cipher: "aes-256-gcm"
        )
        let httpPort = try availablePort()
        let proxy = LocalHTTPProxy(port: httpPort, upstream: node)
        try proxy.start()
        defer { proxy.stop() }
        try waitForPort(httpPort)

        let socksPort = try availablePort()
        let bridge = UpstreamBridge(
            node: node, dialHost: "127.0.0.1", queue: DispatchQueue(label: "SuperVMacTests.ssaead-bridge"),
            localHTTPPort: httpPort, ruleEngine: RuleEngine(mode: .global)
        )
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge)
        try socks.start()
        defer { socks.stop() }

        // 2a. Verify HTTP CONNECT path (LocalHTTPProxy.ssConnect) does not deadlock
        let httpFD = try connectLoopback(port: httpPort)
        defer { close(httpFD) }
        try sendAll(httpFD, Data("CONNECT tls.example.com:443 HTTP/1.1\r\nHost: tls.example.com:443\r\n\r\n".utf8))
        guard let ack = readExact(httpFD, count: 39), String(data: ack, encoding: .utf8)?.contains("200") == true else {
            throw TestFailure("SS AEAD CONNECT did not immediately reply HTTP 200")
        }
        try sendAll(httpFD, Data("TLS-HELLO-443".utf8))
        guard let resp1 = readExact(httpFD, count: 21), String(data: resp1, encoding: .utf8) == "AEAD-OK:TLS-HELLO-443" else {
            throw TestFailure("SS AEAD HTTP CONNECT relay failed")
        }

        // 2b. Verify L3 SOCKS5 -> forwardThroughLocalHTTP -> SS AEAD path does not deadlock
        let socksFD = try connectLoopback(port: socksPort)
        defer { close(socksFD) }
        try sendAll(socksFD, Data([0x05, 0x01, 0x00]))
        try require(readExact(socksFD, count: 2) == Data([0x05, 0x00]), "SOCKS5 greet failed")
        var req = Data([0x05, 0x01, 0x00])
        req.append(ShadowsocksAEAD.encodeAddress(host: "tls.example.com", port: 443))
        try sendAll(socksFD, req)
        try require(readExact(socksFD, count: 10)?.prefix(2) == Data([0x05, 0x00]), "SOCKS5 CONNECT failed")
        try sendAll(socksFD, Data("TLS-HELLO-443".utf8))
        guard let resp2 = readExact(socksFD, count: 21), String(data: resp2, encoding: .utf8) == "AEAD-OK:TLS-HELLO-443" else {
            throw TestFailure("SS AEAD L3 SOCKS relay failed")
        }
    }

    private static func testDirectRawIPPreservesIPWithoutDNSLookup() throws {
        // Loopback echo server simulating a raw IP target (like DoH 223.5.5.5:443)
        let queue = DispatchQueue(label: "SuperVMacTests.direct-echo")
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        var echoPort: UInt16 = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state {
                echoPort = listener.port?.rawValue ?? 0
                ready.signal()
            }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            func echo() {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { data, _, done, err in
                    if let data, !data.isEmpty {
                        conn.send(content: data, completion: .contentProcessed { e in
                            if e != nil || done { conn.cancel() } else { echo() }
                        })
                    } else if done || err != nil {
                        conn.cancel()
                    } else {
                        echo()
                    }
                }
            }
            echo()
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try require(ready.wait(timeout: .now() + 5) == .success && echoPort > 0, "direct echo server did not start")

        // Upstream proxy is intentionally dead (:9) — direct mode must bypass it completely.
        let deadNode = ProxyNode(name: "DeadProxy", type: "http", server: "127.0.0.1", port: 9)
        let socksPort = try availablePort()
        let bridge = UpstreamBridge(
            node: deadNode,
            dialHost: "127.0.0.1",
            queue: DispatchQueue(label: "SuperVMacTests.direct-bridge"),
            localHTTPPort: 18888,
            ruleEngine: RuleEngine(mode: .direct)
        )
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge)
        try socks.start()
        defer { socks.stop() }

        let clientFD = try connectLoopback(port: socksPort)
        defer { close(clientFD) }
        try sendAll(clientFD, Data([0x05, 0x01, 0x00]))
        try require(readExact(clientFD, count: 2) == Data([0x05, 0x00]), "direct SOCKS5 greet failed")
        // Connect to raw IP 127.0.0.1:<echoPort>
        var connectReq = Data([0x05, 0x01, 0x00])
        connectReq.append(ShadowsocksAEAD.encodeAddress(host: "127.0.0.1", port: Int(echoPort)))
        try sendAll(clientFD, connectReq)
        try require(readExact(clientFD, count: 10)?.prefix(2) == Data([0x05, 0x00]), "direct SOCKS5 connect failed")

        // Send a TLS ClientHello whose SNI cannot be resolved via DNS, followed by 64 KB payload.
        // If directFD drops rawIP and calls resolveIPv4(sni), this immediately fails!
        let hello = makeTLSClientHello(sni: "nonexistent-doh-sni.invalid")
        let bulk = Data((0..<(64 * 1024)).map { UInt8(($0 * 7) & 0xFF) })
        try sendAll(clientFD, hello)
        try require(readExact(clientFD, count: hello.count) == hello, "direct rawIP echo did not preserve rawIP for unresolvable SNI")
        try sendAll(clientFD, bulk)
        try require(readExact(clientFD, count: bulk.count) == bulk, "direct FDPlainFlow 64KB echo mismatch")
    }

    private static func testSS2022LoopbackRelay() throws {
        let method = Shadowsocks2022.Method.aes256
        let iPSK = Data((0..<32).map { UInt8($0 + 1) })
        let uPSK = Data((0..<32).map { UInt8($0 + 65) })
        let password = "\(iPSK.base64EncodedString()):\(uPSK.base64EncodedString())"

        let queue = DispatchQueue(label: "SuperVMacTests.ss2022-server")
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        var ssPort: UInt16 = 0
        listener.stateUpdateHandler = { state in
            if case .ready = state {
                ssPort = listener.port?.rawValue ?? 0
                ready.signal()
            }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 75, maximumLength: 64 * 1024) { data, _, _, err in
                guard err == nil, let data, data.count >= 75 else { conn.cancel(); return }
                do {
                    let reqSalt = Data(data.prefix(32))
                    let eih = Data(data[32..<48])
                    let expectedEIH = try Shadowsocks2022.makeIdentityHeader(iPSK: iPSK, nextPSK: uPSK, salt: reqSalt)
                    guard eih == expectedEIH else { conn.cancel(); return }

                    let reqDec = Shadowsocks2022.AEAD(sessionKey: Shadowsocks2022.sessionKey(psk: uPSK, salt: reqSalt))
                    let fixedPlain = try reqDec.open(Data(data[48..<75]))
                    guard fixedPlain.count == 11, fixedPlain[0] == 0x00 else { conn.cancel(); return }
                    let varLen = Int(fixedPlain[9]) << 8 | Int(fixedPlain[10])
                    guard data.count >= 75 + varLen + 16 else { conn.cancel(); return }
                    let varPlain = try reqDec.open(Data(data[75..<(75 + varLen + 16)]))
                    guard varPlain.count > 6, varPlain[0] == 0x03 else { conn.cancel(); return }
                    let hlen = Int(varPlain[1])
                    let padLen = Int(varPlain[4 + hlen]) << 8 | Int(varPlain[5 + hlen])
                    let initPayload = Data(varPlain[(6 + hlen + padLen)...])

                    // Build SIP022 server response
                    let respSalt = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
                    let respEnc = Shadowsocks2022.AEAD(sessionKey: Shadowsocks2022.sessionKey(psk: uPSK, salt: respSalt))
                    let replyPayload = Data("SS2022-OK:".utf8) + initPayload
                    var respFixed = Data([0x01])
                    var ts = UInt64(Date().timeIntervalSince1970).bigEndian
                    withUnsafeBytes(of: &ts) { respFixed.append(contentsOf: $0) }
                    respFixed.append(reqSalt)
                    var firstLenBE = UInt16(replyPayload.count).bigEndian
                    withUnsafeBytes(of: &firstLenBE) { respFixed.append(contentsOf: $0) }

                    var wireResp = Data()
                    wireResp.append(respSalt)
                    wireResp.append(try respEnc.seal(respFixed))
                    wireResp.append(try respEnc.seal(replyPayload))
                    conn.send(content: wireResp, completion: .contentProcessed { _ in conn.cancel() })
                } catch {
                    conn.cancel()
                }
            }
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try require(ready.wait(timeout: .now() + 5) == .success && ssPort > 0, "SS2022 mock server did not start")

        let node = ProxyNode(
            name: "SS2022-Fixture", type: "ss", server: "127.0.0.1", port: Int(ssPort),
            password: password, cipher: method.rawValue
        )
        let socksPort = try availablePort()
        let bridge = UpstreamBridge(
            node: node, dialHost: "127.0.0.1", queue: DispatchQueue(label: "SuperVMacTests.ss2022-bridge"),
            localHTTPPort: 18888, ruleEngine: RuleEngine(mode: .global)
        )
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge)
        try socks.start()
        defer { socks.stop() }

        let fd = try connectLoopback(port: socksPort)
        defer { close(fd) }
        try sendAll(fd, Data([0x05, 0x01, 0x00]))
        try require(readExact(fd, count: 2) == Data([0x05, 0x00]), "SS2022 SOCKS5 greet failed")
        var req = Data([0x05, 0x01, 0x00])
        req.append(ShadowsocksAEAD.encodeAddress(host: "ss2022.example.com", port: 443))
        try sendAll(fd, req)
        try require(readExact(fd, count: 10)?.prefix(2) == Data([0x05, 0x00]), "SS2022 SOCKS5 connect failed")
        let hello = Data("CLIENT-HELLO-2022-DATA".utf8)
        try sendAll(fd, hello)
        let expected = Data("SS2022-OK:".utf8) + hello
        guard let got = readExact(fd, count: expected.count), got == expected else {
            throw TestFailure("SS2022 loopback relay response mismatch")
        }
    }

    private static func buildDNSWireQuery(txID: UInt16, domain: String, qtype: UInt16) -> Data {
        var q = Data([UInt8(txID >> 8), UInt8(txID & 0xFF), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            q.append(UInt8(bytes.count))
            q.append(contentsOf: bytes)
        }
        q.append(0x00)
        q.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
        return q
    }

    private static func verifyIPv4AndUDPChecksums(_ pkt: Data) throws {
        let bytes = [UInt8](pkt)
        try require(bytes.count >= 28 && (bytes[0] >> 4) == 4 && bytes[9] == 17, "Invalid IPv4/UDP reply header")
        let ipCheck = TunnelDNSHandler.onesComplementChecksum(bytes, offset: 0, length: 20, initialSum: 0)
        try require(ipCheck == 0, "Invalid IPv4 header checksum: \(ipCheck)")
        let udpLen = Int((UInt16(bytes[24]) << 8) | UInt16(bytes[25]))
        try require(20 + udpLen == bytes.count, "UDP length mismatch")
        var pseudo: UInt32 = 0
        for i in stride(from: 12, to: 20, by: 2) {
            pseudo += (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
        }
        pseudo += 17
        pseudo += UInt32(udpLen)
        let udpCheck = TunnelDNSHandler.onesComplementChecksum(bytes, offset: 20, length: udpLen, initialSum: pseudo)
        try require(udpCheck == 0, "Invalid UDP checksum: \(udpCheck)")
    }

    private static func testTunnelDNSInterceptorAndFakeIPSuppression() throws {
        let engine = RuleEngine(
            mode: .rule,
            subscriptionRules: [
                RoutingRule(kind: .domainSuffix, pattern: "ads.example.com", action: .reject, raw: "DOMAIN-SUFFIX,ads.example.com,REJECT"),
                RoutingRule(kind: .domainSuffix, pattern: "google.com", action: .proxy, raw: "DOMAIN-SUFFIX,google.com,PROXY"),
                RoutingRule(kind: .final, pattern: "", action: .proxy, raw: "FINAL,PROXY"),
            ]
        )
        let pool = FakeIPPool(capacity: 64)
        let handler = TunnelDNSHandler(ruleEngine: engine, fakeIPPool: pool)
        defer { handler.stop() }

        let srcIP = Data([198, 18, 0, 1])
        let dstIP = Data([198, 18, 0, 2])

        // 1. Proxied A query -> Fake-IP 198.18.1.x
        let aQuery = buildDNSWireQuery(txID: 0x1122, domain: "www.google.com", qtype: DNSMessage.typeA)
        let aPkt = TunnelDNSHandler.buildIPv4UDPPacket(srcIP: srcIP, dstIP: dstIP, srcPort: 54321, dstPort: 53, payload: aQuery, ipID: 1)
        var aReply: Data?
        let handledA = handler.handleIPv4Packet(aPkt) { aReply = $0 }
        try require(handledA && aReply != nil, "TunnelDNSHandler did not handle proxied A query")
        try verifyIPv4AndUDPChecksums(aReply!)
        let aDNS = Data(aReply![28...])
        try require(aDNS.count >= 16 && aDNS[0] == 0x11 && aDNS[1] == 0x22, "DNS txID mismatch")
        try require((aDNS[3] & 0x0F) == 0 && aDNS[7] == 1, "Expected NOERROR with 1 answer for A query")
        let fakeIP = "\(aDNS[aDNS.count - 4]).\(aDNS[aDNS.count - 3]).\(aDNS[aDNS.count - 2]).\(aDNS[aDNS.count - 1])"
        try require(FakeIPPool.isFakeIP(fakeIP) && fakeIP.hasPrefix("198.18.1."), "Expected Fake-IP in 198.18.1.x, got \(fakeIP)")
        try require(pool.lookupDomain(forIP: fakeIP) == "www.google.com", "Fake-IP reverse lookup mismatch")

        // 2. Proxied AAAA & HTTPS(65) -> empty NOERROR (prevents 5G IPv6 tunnel bypass & QUIC stall)
        for qtype in [DNSMessage.typeAAAA, DNSMessage.typeHTTPS] {
            let q = buildDNSWireQuery(txID: 0x3344, domain: "www.google.com", qtype: qtype)
            let pkt = TunnelDNSHandler.buildIPv4UDPPacket(srcIP: srcIP, dstIP: dstIP, srcPort: 54322, dstPort: 53, payload: q, ipID: 2)
            var reply: Data?
            try require(handler.handleIPv4Packet(pkt) { reply = $0 } && reply != nil, "Did not intercept qtype=\(qtype)")
            try verifyIPv4AndUDPChecksums(reply!)
            let dns = Data(reply![28...])
            try require((dns[3] & 0x0F) == 0 && dns[6] == 0 && dns[7] == 0, "Expected empty NOERROR for qtype=\(qtype)")
        }

        // 3. Rejected domain -> NXDOMAIN
        let rejQ = buildDNSWireQuery(txID: 0x5566, domain: "ads.example.com", qtype: DNSMessage.typeA)
        let rejPkt = TunnelDNSHandler.buildIPv4UDPPacket(srcIP: srcIP, dstIP: dstIP, srcPort: 54323, dstPort: 53, payload: rejQ, ipID: 3)
        var rejReply: Data?
        try require(handler.handleIPv4Packet(rejPkt) { rejReply = $0 } && rejReply != nil, "Did not handle reject query")
        try verifyIPv4AndUDPChecksums(rejReply!)
        try require((rejReply![28 + 3] & 0x0F) == 3, "Expected NXDOMAIN (RCODE=3) for rejected domain")
    }

    /// Build a realistic >1600B post-quantum TLS 1.3 ClientHello where a 1,216B key_share (0x0033)
    /// precedes server_name (0x0000), simulating iOS 18+/26+ X25519MLKEM768 ClientHello split across 2 TCP packets.
    private static func buildPostQuantumTLSClientHello(sni: String) -> Data {
        let hostBytes = Array(sni.utf8)
        var sniExt = Data()
        let entryLen = UInt16(1 + 2 + hostBytes.count)
        let listLen = entryLen
        let sniPayloadLen = UInt16(2 + listLen)
        sniExt.append(contentsOf: [0x00, 0x00]) // extension type: server_name
        sniExt.append(contentsOf: [UInt8(sniPayloadLen >> 8), UInt8(sniPayloadLen & 0xFF)])
        sniExt.append(contentsOf: [UInt8(listLen >> 8), UInt8(listLen & 0xFF)])
        sniExt.append(0x00) // host_name
        sniExt.append(contentsOf: [UInt8(hostBytes.count >> 8), UInt8(hostBytes.count & 0xFF)])
        sniExt.append(contentsOf: hostBytes)

        // 1,216-byte ML-KEM768 key_share extension placed BEFORE server_name
        var keyShareExt = Data([0x00, 0x33]) // extension type: key_share
        let ksLen: UInt16 = 1216
        keyShareExt.append(contentsOf: [UInt8(ksLen >> 8), UInt8(ksLen & 0xFF)])
        keyShareExt.append(Data(repeating: 0xAB, count: Int(ksLen)))

        let extensions = keyShareExt + sniExt

        var body = Data()
        body.append(contentsOf: [0x03, 0x03]) // legacy_version TLS 1.2
        body.append(Data(repeating: 0x11, count: 32)) // random
        body.append(0x20) // session_id len = 32
        body.append(Data(repeating: 0x22, count: 32))
        body.append(contentsOf: [0x00, 0x04, 0x13, 0x01, 0x13, 0x02]) // cipher suites
        body.append(contentsOf: [0x01, 0x00]) // compression methods
        body.append(contentsOf: [UInt8(extensions.count >> 8), UInt8(extensions.count & 0xFF)])
        body.append(extensions)

        var handshake = Data([0x01]) // ClientHello
        handshake.append(contentsOf: [UInt8((body.count >> 16) & 0xFF), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)])
        handshake.append(body)

        var record = Data([0x16, 0x03, 0x01]) // Handshake record
        record.append(contentsOf: [UInt8((handshake.count >> 8) & 0xFF), UInt8(handshake.count & 0xFF)])
        record.append(handshake)
        return record
    }

    private static func testPostQuantumMultiSegmentSNISniffing() throws {
        let queue = DispatchQueue(label: "SuperVMacTests.pq-sni")
        let listener = try NWListener(using: .tcp, on: .any)
        let ready = DispatchSemaphore(value: 0)
        let gotConnect = DispatchSemaphore(value: 0)
        var upstreamPort: UInt16 = 0
        var observedAuthority = ""
        var observedPayloadLen = 0

        listener.stateUpdateHandler = { state in
            if case .ready = state {
                upstreamPort = listener.port?.rawValue ?? 0
                ready.signal()
            }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, _, _ in
                guard let data, let text = String(data: data, encoding: .utf8) else { conn.cancel(); return }
                if let firstLine = text.components(separatedBy: "\r\n").first {
                    let parts = firstLine.split(separator: " ")
                    if parts.count >= 2 { observedAuthority = String(parts[1]) }
                }
                conn.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), completion: .contentProcessed { _ in
                    func readBody() {
                        conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { body, _, done, _ in
                            if let body { observedPayloadLen += body.count }
                            if observedPayloadLen >= 1300 || done {
                                conn.send(content: Data("PQ-OK".utf8), completion: .contentProcessed { _ in
                                    gotConnect.signal()
                                    conn.cancel()
                                })
                            } else {
                                readBody()
                            }
                        }
                    }
                    readBody()
                })
            }
        }
        listener.start(queue: queue)
        defer { listener.cancel() }
        try require(ready.wait(timeout: .now() + 5) == .success && upstreamPort > 0, "Mock HTTP upstream did not start")

        let node = ProxyNode(name: "PQ-Upstream", type: "http", server: "127.0.0.1", port: Int(upstreamPort))
        let engine = RuleEngine(mode: .global)
        let httpPort = try availablePort()
        let localHTTP = LocalHTTPProxy(port: httpPort, upstream: node, dialHost: "127.0.0.1", ruleEngine: engine)
        try localHTTP.start()
        defer { localHTTP.stop() }

        let socksPort = try availablePort()
        let bridge = UpstreamBridge(
            node: node, dialHost: "127.0.0.1", queue: DispatchQueue(label: "SuperVMacTests.pq-bridge"),
            localHTTPPort: httpPort, ruleEngine: engine
        )
        let socks = LocalSOCKS5Server(port: socksPort, bindHost: "127.0.0.1", bridge: bridge)
        try socks.start()
        defer { socks.stop() }

        let clientHello = buildPostQuantumTLSClientHello(sni: "www.google.com")
        try require(clientHello.count > 1300, "Expected post-quantum ClientHello > 1300 bytes")
        // Verify segment 1 alone does NOT contain SNI (proving why truncation previously failed!)
        let seg1 = Data(clientHello.prefix(1100))
        let seg2 = Data(clientHello.dropFirst(1100))
        try require(SNISniffer.extractTLSSNI(from: seg1) == nil, "Segment 1 should be truncated before SNI")
        try require(SNISniffer.extractTLSSNI(from: clientHello) == "www.google.com", "Full ClientHello SNI failed")

        let fd = try connectLoopback(port: socksPort)
        defer { close(fd) }
        try sendAll(fd, Data([0x05, 0x01, 0x00]))
        try require(readExact(fd, count: 2) == Data([0x05, 0x00]), "PQ SOCKS greet failed")
        // Connect to poisoned raw IP 69.171.235.22:443
        let req = Data([0x05, 0x01, 0x00, 0x01, 69, 171, 235, 22, 0x01, 0xBB])
        try sendAll(fd, req)
        try require(readExact(fd, count: 10)?.prefix(2) == Data([0x05, 0x00]), "PQ SOCKS connect failed")

        // Send segment 1, sleep 30ms, then send segment 2 (simulating 2-packet MTU split)
        try sendAll(fd, seg1)
        usleep(30_000)
        try sendAll(fd, seg2)

        try require(gotConnect.wait(timeout: .now() + 5) == .success, "Upstream did not receive PQ CONNECT")
        try require(observedAuthority == "www.google.com:443", "Expected SNI override www.google.com:443, got \(observedAuthority)")
        try require(readExact(fd, count: 5) == Data("PQ-OK".utf8), "Expected PQ-OK relay response")
    }

    private static func testLegacySubscriptionRuleSelfHealing() throws {
        let broken: [RoutingRule] = [
            RoutingRule(kind: .domainSuffix, pattern: "baidu.com", action: .proxy, raw: "DOMAIN-SUFFIX,baidu.com,\\U0001F3AF 绕过代理", source: "subscription"),
            RoutingRule(kind: .domainSuffix, pattern: "ad.example.com", action: .proxy, raw: "DOMAIN-SUFFIX,ad.example.com,\\U0001F6D1 广告过滤", source: "subscription"),
            RoutingRule(kind: .domainSuffix, pattern: "google.com", action: .proxy, raw: "DOMAIN-SUFFIX,google.com,\\U0001F98A PROXY", source: "subscription"),
        ]
        let (healed, count) = RuleEngine.repairLegacySubscriptionRules(broken)
        try require(count == 2, "Expected 2 repaired rules, got \(count)")
        try require(healed[0].action == .direct, "Expected baidu.com healed to DIRECT")
        try require(healed[1].action == .reject, "Expected ad.example.com healed to REJECT")
        try require(healed[2].action == .proxy, "Expected google.com kept as PROXY")
    }

    private static func testNodeProbeHTTP204RealHandshake() async throws {
        let queue = DispatchQueue(label: "SuperVMacTests.nodeprobe")

        // 1. Mock HTTP CONNECT proxy returning real HTTP 204 -> NodeProbe must succeed (>0 ms)
        let okListener = try NWListener(using: .tcp, on: .any)
        let okReady = DispatchSemaphore(value: 0)
        var okPort: UInt16 = 0
        okListener.stateUpdateHandler = { state in
            if case .ready = state { okPort = okListener.port?.rawValue ?? 0; okReady.signal() }
        }
        okListener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                conn.send(content: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8), completion: .contentProcessed { _ in
                    conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                        conn.send(content: Data("HTTP/1.1 204 No Content\r\n\r\n".utf8), completion: .contentProcessed { _ in
                            conn.cancel()
                        })
                    }
                })
            }
        }
        okListener.start(queue: queue)
        defer { okListener.cancel() }
        try require(okReady.wait(timeout: .now() + 5) == .success && okPort > 0, "NodeProbe ok HTTP listener failed")

        let okNode = ProxyNode(name: "OK-HTTP", type: "http", server: "127.0.0.1", port: Int(okPort))
        let okMs = await NodeProbe.measureHTTP204(node: okNode, timeoutSeconds: 3)
        try require(okMs > 0, "Expected NodeProbe > 0 ms on working HTTP proxy, got \(okMs)")

        // 2. Mock TCP server accepting TCP then immediately closing with 0-byte FIN (simulating expired SS2022 credential)
        let deadListener = try NWListener(using: .tcp, on: .any)
        let deadReady = DispatchSemaphore(value: 0)
        var deadPort: UInt16 = 0
        deadListener.stateUpdateHandler = { state in
            if case .ready = state { deadPort = deadListener.port?.rawValue ?? 0; deadReady.signal() }
        }
        deadListener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { _, _, _, _ in
                conn.cancel()
            }
        }
        deadListener.start(queue: queue)
        defer { deadListener.cancel() }
        try require(deadReady.wait(timeout: .now() + 5) == .success && deadPort > 0, "NodeProbe dead listener failed")

        let method = Shadowsocks2022.Method.aes256
        let keyA = Data(repeating: 0x33, count: 32).base64EncodedString()
        let keyB = Data(repeating: 0x44, count: 32).base64EncodedString()
        let deadNode = ProxyNode(
            name: "Dead-SS2022", type: "ss", server: "127.0.0.1", port: Int(deadPort),
            password: "\(keyA):\(keyB)", cipher: method.rawValue
        )
        let deadMs = await NodeProbe.measureHTTP204(node: deadNode, timeoutSeconds: 3)
        try require(deadMs == -1, "Expected NodeProbe == -1 on 0-byte FIN dead SS2022 node, got \(deadMs)")
    }

    private struct TestFailure: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }
}

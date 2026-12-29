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

    private struct TestFailure: Error, CustomStringConvertible {
        let description: String
        init(_ description: String) { self.description = description }
    }
}

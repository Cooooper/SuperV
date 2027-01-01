import Foundation
import Network

/// Real end-to-end through-node latency tester (HTTP 204 probe).
/// Unlike TCP-only ping, this completes the actual proxy handshake (SS2022 / SS-AEAD /
/// HTTP / HTTPS / SOCKS5 / Trojan / VLESS) and verifies an HTTP response from the target,
/// so expired credentials or 0-byte FIN rejections immediately report `-1` instead of false green RTT.
enum NodeProbe {
    static func measureHTTP204(
        node: ProxyNode,
        targetHost: String = "www.gstatic.com",
        targetPort: Int = 80,
        targetPath: String = "/generate_204",
        timeoutSeconds: Double = 4.5
    ) async -> Int {
        guard (1...65_535).contains(node.port), !node.server.isEmpty else { return -1 }
        let started = Date()
        let requestData = Data(
            "GET \(targetPath) HTTP/1.1\r\nHost: \(targetHost)\r\nUser-Agent: SuperV-Probe/1.0\r\nConnection: close\r\n\r\n".utf8
        )
        let ok = await performProbe(
            node: node,
            targetHost: targetHost,
            targetPort: targetPort,
            httpRequest: requestData,
            timeoutSeconds: timeoutSeconds
        )
        guard ok else { return -1 }
        return max(1, Int(Date().timeIntervalSince(started) * 1000))
    }

    private static func performProbe(
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        timeoutSeconds: Double
    ) async -> Bool {
        let queue = DispatchQueue(label: "dev.superv.app.node-probe.\(UUID().uuidString)")
        let endpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host(node.server),
            port: NWEndpoint.Port(rawValue: UInt16(node.port))!
        )
        let type = node.type.lowercased()

        let makeParams: (NWInterface.InterfaceType?) -> NWParameters = { iface in
            let params: NWParameters
            switch type {
            case "https":
                params = makeTLSParams(sni: node.effectiveSNI, skipCertVerify: node.skipCertVerify, queue: queue)
            case "http" where node.tls:
                params = makeTLSParams(sni: node.effectiveSNI, skipCertVerify: node.skipCertVerify, queue: queue)
            case "trojan":
                params = TrojanProtocol.tlsParameters(
                    sni: node.effectiveSNI,
                    skipCertVerify: node.skipCertVerify,
                    queue: queue,
                    interface: iface
                )
                return params
            case "vless":
                return VLESSProtocol.transportParameters(node: node, queue: queue, interface: iface)
            default:
                params = .tcp
            }
            params.prohibitExpensivePaths = false
            params.prohibitConstrainedPaths = false
            if let iface { params.requiredInterfaceType = iface }
            return params
        }

        return await withCheckedContinuation { cont in
            final class Box {
                let lock = NSLock()
                var done = false
                var conn: NWConnection?
                func finish(_ ok: Bool, cont: CheckedContinuation<Bool, Never>) {
                    let run: Bool = lock.withLock {
                        guard !done else { return false }
                        done = true
                        return true
                    }
                    guard run else { return }
                    conn?.cancel()
                    conn = nil
                    cont.resume(returning: ok)
                }
            }
            let box = Box()

            func onConnected(_ conn: NWConnection) {
                switch type {
                case "ss", "shadowsocks":
                    if let cipher = node.cipher?.lowercased(), cipher.hasPrefix("2022-blake3-") {
                        runSS2022(conn: conn, node: node, targetHost: targetHost, targetPort: targetPort, httpRequest: httpRequest) { ok in
                            box.finish(ok, cont: cont)
                        }
                    } else {
                        runSSAEAD(conn: conn, node: node, targetHost: targetHost, targetPort: targetPort, httpRequest: httpRequest) { ok in
                            box.finish(ok, cont: cont)
                        }
                    }
                case "http", "https":
                    runHTTPProxy(conn: conn, node: node, targetHost: targetHost, targetPort: targetPort, httpRequest: httpRequest) { ok in
                        box.finish(ok, cont: cont)
                    }
                case "socks5":
                    runSOCKS5(conn: conn, node: node, targetHost: targetHost, targetPort: targetPort, httpRequest: httpRequest) { ok in
                        box.finish(ok, cont: cont)
                    }
                case "trojan":
                    runTrojan(conn: conn, node: node, targetHost: targetHost, targetPort: targetPort, httpRequest: httpRequest) { ok in
                        box.finish(ok, cont: cont)
                    }
                case "vless":
                    runVLESS(conn: conn, node: node, targetHost: targetHost, targetPort: targetPort, httpRequest: httpRequest) { ok in
                        box.finish(ok, cont: cont)
                    }
                default:
                    box.finish(false, cont: cont)
                }
            }

            func attempt(_ iface: NWInterface.InterfaceType?, allowFallback: Bool) {
                let conn = NWConnection(to: endpoint, using: makeParams(iface))
                box.conn = conn
                conn.stateUpdateHandler = { state in
                    guard box.conn === conn else { return }
                    switch state {
                    case .ready:
                        onConnected(conn)
                    case .failed, .waiting:
                        #if os(iOS)
                        if allowFallback {
                            conn.cancel()
                            let next: NWInterface.InterfaceType? = (iface == nil) ? .cellular : nil
                            attempt(next, allowFallback: false)
                        } else if case .failed = state {
                            box.finish(false, cont: cont)
                        }
                        #else
                        if case .failed = state {
                            box.finish(false, cont: cont)
                        }
                        #endif
                    case .cancelled:
                        break
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
                #if os(iOS)
                if allowFallback {
                    queue.asyncAfter(deadline: .now() + min(1.8, timeoutSeconds * 0.45)) {
                        guard box.conn === conn, conn.state != .ready else { return }
                        conn.cancel()
                        let next: NWInterface.InterfaceType? = (iface == nil) ? .cellular : nil
                        attempt(next, allowFallback: false)
                    }
                }
                #endif
            }

            queue.async {
                #if os(iOS)
                attempt(nil, allowFallback: true)
                #else
                attempt(nil, allowFallback: false)
                #endif
            }
            queue.asyncAfter(deadline: .now() + timeoutSeconds) {
                box.finish(false, cont: cont)
            }
        }
    }

    private static func makeTLSParams(sni: String, skipCertVerify: Bool, queue: DispatchQueue) -> NWParameters {
        let tls = NWProtocolTLS.Options()
        if !sni.isEmpty, IPv4Address(sni) == nil, IPv6Address(sni) == nil {
            sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)
        }
        if skipCertVerify {
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
                complete(true)
            }, queue)
        }
        return NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
    }

    private static func isValidHTTPResponse(_ data: Data) -> Bool {
        guard let text = String(data: data.prefix(64), encoding: .ascii) ?? String(data: data.prefix(64), encoding: .utf8) else {
            return false
        }
        guard text.hasPrefix("HTTP/1.") || text.hasPrefix("HTTP/2") else { return false }
        let parts = text.split(separator: " ")
        guard parts.count >= 2, let code = Int(parts[1]) else { return false }
        return (200..<400).contains(code)
    }

    // MARK: - Protocol Probes

    private static func runSS2022(
        conn: NWConnection,
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        done: @escaping (Bool) -> Void
    ) {
        guard let cipherName = node.cipher,
              let method = Shadowsocks2022.Method(name: cipherName),
              let password = node.password,
              let session = try? Shadowsocks2022.beginClient(
                  method: method, password: password, host: targetHost, port: targetPort, initialPayload: httpRequest
              ) else {
            done(false); return
        }
        let reader = Shadowsocks2022.ServerReader(method: method, userPSK: session.userPSK, requestSalt: session.requestSalt)
        var accumulated = Data()
        var hsOK = false

        func readLoop() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    do {
                        let plain = try reader.feed(data, handshakeComplete: &hsOK)
                        if !plain.isEmpty { accumulated.append(plain) }
                        if hsOK, accumulated.count >= 12 {
                            done(isValidHTTPResponse(accumulated))
                            return
                        }
                        if isComplete {
                            done(hsOK && isValidHTTPResponse(accumulated))
                            return
                        }
                        readLoop()
                    } catch {
                        done(false)
                    }
                } else if isComplete || err != nil {
                    done(hsOK && isValidHTTPResponse(accumulated))
                } else {
                    readLoop()
                }
            }
        }

        conn.send(content: session.wirePrefix, completion: .contentProcessed { err in
            guard err == nil else { done(false); return }
            readLoop()
        })
    }

    private static func runSSAEAD(
        conn: NWConnection,
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        done: @escaping (Bool) -> Void
    ) {
        guard let cipherName = node.cipher,
              let cipher = ShadowsocksAEAD.Cipher(name: cipherName),
              let password = node.password else {
            done(false); return
        }
        let master = ShadowsocksAEAD.masterKey(password: password, cipher: cipher)
        let encryptor = ShadowsocksAEAD.Encryptor(cipher: cipher, masterKey: master)
        guard let addrSealed = try? encryptor.seal(ShadowsocksAEAD.encodeAddress(host: targetHost, port: targetPort)),
              let reqSealed = try? encryptor.seal(httpRequest) else {
            done(false); return
        }
        var hello = encryptor.salt
        hello.append(addrSealed)
        hello.append(reqSealed)

        var rawBuf = Data()
        var decryptor: ShadowsocksAEAD.Decryptor?
        var plainAcc = Data()

        func readLoop() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    rawBuf.append(data)
                    if decryptor == nil {
                        guard rawBuf.count >= cipher.saltLen else {
                            if isComplete { done(false) } else { readLoop() }
                            return
                        }
                        let salt = Data(rawBuf.prefix(cipher.saltLen))
                        rawBuf.removeFirst(cipher.saltLen)
                        decryptor = ShadowsocksAEAD.Decryptor(cipher: cipher, masterKey: master, salt: salt)
                    }
                    if let dec = decryptor, !rawBuf.isEmpty {
                        let chunk = rawBuf
                        rawBuf.removeAll(keepingCapacity: true)
                        do {
                            let plain = try dec.feed(chunk)
                            if !plain.isEmpty { plainAcc.append(plain) }
                            if plainAcc.count >= 12 {
                                done(isValidHTTPResponse(plainAcc))
                                return
                            }
                        } catch {
                            done(false)
                            return
                        }
                    }
                    if isComplete {
                        done(isValidHTTPResponse(plainAcc))
                    } else {
                        readLoop()
                    }
                } else if isComplete || err != nil {
                    done(isValidHTTPResponse(plainAcc))
                } else {
                    readLoop()
                }
            }
        }

        conn.send(content: hello, completion: .contentProcessed { err in
            guard err == nil else { done(false); return }
            readLoop()
        })
    }

    private static func runHTTPProxy(
        conn: NWConnection,
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        done: @escaping (Bool) -> Void
    ) {
        let authority = "\(targetHost):\(targetPort)"
        var connectReq = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if let u = node.username, let p = node.password {
            let token = Data("\(u):\(p)".utf8).base64EncodedString()
            connectReq += "Proxy-Authorization: Basic \(token)\r\n"
        }
        connectReq += "Proxy-Connection: Keep-Alive\r\n\r\n"

        var respBuf = Data()
        func readConnectReply() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    respBuf.append(data)
                    if let sep = respBuf.range(of: Data([13, 10, 13, 10])) {
                        let headerData = Data(respBuf[..<sep.lowerBound])
                        guard isValidHTTPResponse(headerData) else { done(false); return }
                        let trailing = Data(respBuf[sep.upperBound...])
                        if trailing.count >= 12 {
                            done(isValidHTTPResponse(trailing))
                            return
                        }
                        conn.send(content: httpRequest, completion: .contentProcessed { sendErr in
                            guard sendErr == nil else { done(false); return }
                            readPlainHTTP(conn: conn, initial: trailing, done: done)
                        })
                        return
                    }
                    if isComplete || respBuf.count > 16_384 { done(false) } else { readConnectReply() }
                } else {
                    done(false)
                }
            }
        }

        conn.send(content: Data(connectReq.utf8), completion: .contentProcessed { err in
            guard err == nil else { done(false); return }
            readConnectReply()
        })
    }

    private static func runSOCKS5(
        conn: NWConnection,
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        done: @escaping (Bool) -> Void
    ) {
        let hasAuth = !(node.username ?? "").isEmpty || !(node.password ?? "").isEmpty
        let greet: Data = hasAuth ? Data([0x05, 0x02, 0x00, 0x02]) : Data([0x05, 0x01, 0x00])

        func sendConnect() {
            var req = Data([0x05, 0x01, 0x00])
            req.append(ShadowsocksAEAD.encodeAddress(host: targetHost, port: targetPort))
            conn.send(content: req, completion: .contentProcessed { err in
                guard err == nil else { done(false); return }
                conn.receive(minimumIncompleteLength: 4, maximumLength: 512) { resp, _, _, rerr in
                    guard rerr == nil, let resp, resp.count >= 4, resp[0] == 0x05, resp[1] == 0x00 else {
                        done(false); return
                    }
                    conn.send(content: httpRequest, completion: .contentProcessed { sendErr in
                        guard sendErr == nil else { done(false); return }
                        readPlainHTTP(conn: conn, initial: Data(), done: done)
                    })
                }
            })
        }

        conn.send(content: greet, completion: .contentProcessed { err in
            guard err == nil else { done(false); return }
            conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, rerr in
                guard rerr == nil, let data, data.count == 2, data[0] == 0x05 else { done(false); return }
                if data[1] == 0x00 {
                    sendConnect()
                } else if data[1] == 0x02, hasAuth {
                    let u = Data((node.username ?? "").utf8)
                    let p = Data((node.password ?? "").utf8)
                    guard u.count <= 255, p.count <= 255 else { done(false); return }
                    var auth = Data([0x01, UInt8(u.count)])
                    auth.append(u)
                    auth.append(UInt8(p.count))
                    auth.append(p)
                    conn.send(content: auth, completion: .contentProcessed { aerr in
                        guard aerr == nil else { done(false); return }
                        conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { ar, _, _, arErr in
                            guard arErr == nil, let ar, ar.count == 2, ar[1] == 0x00 else { done(false); return }
                            sendConnect()
                        }
                    })
                } else {
                    done(false)
                }
            }
        })
    }

    private static func runTrojan(
        conn: NWConnection,
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        done: @escaping (Bool) -> Void
    ) {
        guard let password = node.password, !password.isEmpty else { done(false); return }
        let frame = TrojanProtocol.encodeRequest(password: password, host: targetHost, port: targetPort, initialPayload: httpRequest)
        conn.send(content: frame, completion: .contentProcessed { err in
            guard err == nil else { done(false); return }
            readPlainHTTP(conn: conn, initial: Data(), done: done)
        })
    }

    private static func runVLESS(
        conn: NWConnection,
        node: ProxyNode,
        targetHost: String,
        targetPort: Int,
        httpRequest: Data,
        done: @escaping (Bool) -> Void
    ) {
        guard let uuid = node.uuid, !uuid.isEmpty,
              let frame = try? VLESSProtocol.encodeRequest(uuid: uuid, host: targetHost, port: targetPort, initialPayload: httpRequest) else {
            done(false); return
        }
        let reader = VLESSProtocol.ResponseReader()
        var acc = Data()
        func readLoop() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    do {
                        let plain = try reader.feed(data)
                        if !plain.isEmpty { acc.append(plain) }
                        if acc.count >= 12 { done(isValidHTTPResponse(acc)); return }
                        if isComplete { done(isValidHTTPResponse(acc)); return }
                        readLoop()
                    } catch {
                        done(false)
                    }
                } else if isComplete || err != nil {
                    done(isValidHTTPResponse(acc))
                } else {
                    readLoop()
                }
            }
        }
        conn.send(content: frame, completion: .contentProcessed { err in
            guard err == nil else { done(false); return }
            readLoop()
        })
    }

    private static func readPlainHTTP(conn: NWConnection, initial: Data, done: @escaping (Bool) -> Void) {
        var acc = initial
        func loop() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, err in
                if let data, !data.isEmpty {
                    acc.append(data)
                    if acc.count >= 12 { done(isValidHTTPResponse(acc)); return }
                    if isComplete { done(isValidHTTPResponse(acc)); return }
                    loop()
                } else if isComplete || err != nil {
                    done(isValidHTTPResponse(acc))
                } else {
                    loop()
                }
            }
        }
        if acc.count >= 12 { done(isValidHTTPResponse(acc)) } else { loop() }
    }
}

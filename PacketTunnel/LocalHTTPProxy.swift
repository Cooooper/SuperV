import Foundation
import Network
import ObjectiveC
import Security

private var ss2022FlowKey: UInt8 = 0

/// Tiny local HTTP proxy that:
/// 1) logs CONNECT / absolute-form requests
/// 2) forwards via upstream http/https/socks5/ss node
final class LocalHTTPProxy {
    private let port: UInt16
    private var upstream: ProxyNode
    /// Prefer resolved IPv4 for dialing so Happy-Eyeballs/IPv6 cannot blackhole into utun.
    private var dialHost: String
    private let ruleEngine: RuleEngine?
    private let fakeIPPool: FakeIPPool?
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "dev.superv.app.proxy")

    init(
        port: UInt16,
        upstream: ProxyNode,
        dialHost: String? = nil,
        ruleEngine: RuleEngine? = nil,
        fakeIPPool: FakeIPPool? = nil
    ) {
        self.port = port
        self.upstream = upstream
        self.dialHost = dialHost ?? upstream.server
        self.ruleEngine = ruleEngine
        self.fakeIPPool = fakeIPPool
    }

    func replaceUpstream(_ node: ProxyNode, dialHost: String? = nil) {
        queue.async {
            self.upstream = node
            if let dialHost { self.dialHost = dialHost }
            else { self.dialHost = node.server }
            NSLog("SuperV proxy upstream -> %@ dial=%@:%d", node.name, self.dialHost, node.port)
            AppGroup.defaults.set("upstream \(node.name) \(self.dialHost):\(node.port)", forKey: AppGroup.Key.lastTunnelDiag)
            AppGroup.defaults.synchronize()
        }
    }

    private func upstreamEndpoint() -> NWEndpoint {
        NWEndpoint.hostPort(
            host: NWEndpoint.Host(dialHost),
            port: NWEndpoint.Port(rawValue: UInt16(upstream.port))!
        )
    }

    private func upstreamTCPParams(interface: NWInterface.InterfaceType? = nil) -> NWParameters {
        let params: NWParameters
        if upstream.type.lowercased() == "https" || upstream.tls {
            let tls = NWProtocolTLS.Options()
            let sni = upstream.effectiveSNI
            if !sni.isEmpty, IPv4Address(sni) == nil, IPv6Address(sni) == nil {
                sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)
            }
            if upstream.skipCertVerify {
                sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
                    complete(true)
                }, queue)
            }
            params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            params = .tcp
        }
        params.prohibitExpensivePaths = false
        params.prohibitConstrainedPaths = false
        if let interface {
            params.requiredInterfaceType = interface
        }
        return params
    }

    /// Default path first, then one timed fallback to cellular. Never oscillate.
    private func dialEndpoint(
        _ endpoint: NWEndpoint,
        makeParams: @escaping (NWInterface.InterfaceType?) -> NWParameters,
        onReady: @escaping (NWConnection) -> Void,
        onFail: @escaping () -> Void
    ) {
        final class DialBox {
            var finished = false
            var conn: NWConnection?
        }
        let box = DialBox()
        func finishOK(_ c: NWConnection) {
            guard !box.finished else { c.cancel(); return }
            box.finished = true
            onReady(c)
        }
        func finishFail() {
            guard !box.finished else { return }
            box.finished = true
            box.conn?.cancel()
            onFail()
        }
        func attempt(_ iface: NWInterface.InterfaceType?, allowFallback: Bool) {
            let remote = NWConnection(to: endpoint, using: makeParams(iface))
            box.conn = remote
            remote.stateUpdateHandler = { state in
                guard !box.finished, box.conn === remote else { return }
                switch state {
                case .ready:
                    finishOK(remote)
                case .failed, .waiting:
                    #if os(iOS)
                    if allowFallback, !box.finished {
                        remote.cancel()
                        let next: NWInterface.InterfaceType? = (iface == nil) ? .cellular : nil
                        attempt(next, allowFallback: false)
                    } else if case .failed = state {
                        finishFail()
                    }
                    #else
                    if case .failed = state {
                        finishFail()
                    }
                    #endif
                case .cancelled:
                    break
                default:
                    break
                }
            }
            remote.start(queue: self.queue)
            if allowFallback {
                self.queue.asyncAfter(deadline: .now() + 2.5) {
                    guard !box.finished, box.conn === remote else { return }
                    remote.cancel()
                    #if os(iOS)
                    let next: NWInterface.InterfaceType? = (iface == nil) ? .cellular : nil
                    attempt(next, allowFallback: false)
                    #else
                    finishFail()
                    #endif
                }
            }
        }
        #if os(iOS)
        attempt(nil, allowFallback: true)
        #else
        attempt(nil, allowFallback: false)
        #endif
        queue.asyncAfter(deadline: .now() + 12) { finishFail() }
    }

    private func dialUpstream(
        makeParams: @escaping (NWInterface.InterfaceType?) -> NWParameters,
        onReady: @escaping (NWConnection) -> Void,
        onFail: @escaping () -> Void
    ) {
        dialEndpoint(upstreamEndpoint(), makeParams: makeParams, onReady: onReady, onFail: onFail)
    }

    private func dialUpstream(onReady: @escaping (NWConnection) -> Void, onFail: @escaping () -> Void) {
        dialUpstream(makeParams: { self.upstreamTCPParams(interface: $0) }, onReady: onReady, onFail: onFail)
    }

    func start() throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        // Explicit loopback bind — NE "all interfaces" listeners can miss 127.0.0.1 CONNECT.
        params.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            NSLog("SuperV LocalHTTPProxy accept from %@", String(describing: conn.endpoint))
            self?.handle(conn)
        }
        listener.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            NSLog("SuperV LocalHTTPProxy state=%@", String(describing: state))
            switch state {
            case .ready:
                AppGroup.defaults.set("proxy ready :\(self.port)", forKey: AppGroup.Key.lastTunnelDiag)
                AppGroup.defaults.synchronize()
            case .failed(let err):
                AppGroup.defaults.set("proxy failed: \(err)", forKey: AppGroup.Key.lastTunnelDiag)
                AppGroup.defaults.synchronize()
                NSLog("LocalHTTPProxy listener failed: \(err)")
            default:
                break
            }
        }
        listener.start(queue: queue)
        self.listener = listener
        NSLog("SuperV LocalHTTPProxy started on %u upstream=%@:%d", port, upstream.server, upstream.port)
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handle(_ client: NWConnection) {
        client.start(queue: queue)
        receiveHeader(client: client, buffer: Data())
    }

    private func receiveHeader(client: NWConnection, buffer: Data) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let error {
                NSLog("client recv error: \(error)")
                client.cancel()
                return
            }
            var buf = buffer
            if let data { buf.append(data) }
            guard let range = buf.range(of: Data([13, 10, 13, 10])) else {
                if isComplete { client.cancel(); return }
                self.receiveHeader(client: client, buffer: buf)
                return
            }
            let headerData = buf.subdata(in: 0..<range.upperBound)
            let rest = buf.subdata(in: range.upperBound..<buf.count)
            guard let headerText = String(data: headerData, encoding: .utf8) else {
                client.cancel(); return
            }
            self.process(client: client, headerText: headerText, leftover: rest)
        }
    }

    private func process(client: NWConnection, headerText: String, leftover: Data) {
        let lines = headerText.split(separator: "\r\n", omittingEmptySubsequences: false).map(String.init)
        guard let requestLine = lines.first else { client.cancel(); return }
        let parts = requestLine.split(separator: " ").map(String.init)
        guard parts.count >= 2 else { client.cancel(); return }
        let method = parts[0].uppercased()
        let target = parts[1]

        let isInternalRelay = lines.contains { $0.lowercased().hasPrefix("x-superv-internal:") }

        if method == "CONNECT" {
            // CONNECT host:port
            guard let separator = target.lastIndex(of: ":"),
                  let port = UInt16(target[target.index(after: separator)...]), port > 0 else {
                client.cancel()
                return
            }
            let rawHost = target[..<separator].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let host = fakeIPPool?.lookupDomain(forIP: rawHost) ?? rawHost
            let decision = isInternalRelay ? nil : ruleEngine?.evaluate(host: host, port: Int(port), ip: rawHost == host ? nil : rawHost)
            let actionStr = decision?.action.rawValue ?? "PROXY"
            let ruleStr = decision?.matchedRule
            NSLog("SuperV CONNECT %@:%d [%@] via %@:%d", host, port, actionStr, upstream.server, upstream.port)
            AppGroup.defaults.set("CONNECT \(host):\(port) [\(actionStr)]", forKey: AppGroup.Key.lastTunnelDiag)
            AppGroup.defaults.synchronize()
            if !isInternalRelay {
                TrafficLogStore.append(
                    TrafficEvent(
                        host: host,
                        port: Int(port),
                        method: "CONNECT",
                        rule: ruleStr,
                        action: actionStr,
                        plane: "L7",
                        nodeName: actionStr == "PROXY" ? upstream.name : nil
                    )
                )
            }
            if decision?.action == .reject {
                let forbidden = Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
                client.send(content: forbidden, completion: .contentProcessed { _ in client.cancel() })
                return
            }
            if decision?.action == .direct {
                directConnect(host: host, port: Int(port), client: client, leftover: leftover, isConnect: true, firstRequest: nil)
                return
            }
            connectUpstream(host: host, port: Int(port), client: client, leftover: leftover, isConnect: true, firstRequest: nil)
        } else {
            // absolute-form HTTP request
            guard let url = URL(string: target), let rawHost = url.host else {
                // relative — not supported in MVP
                client.cancel(); return
            }
            let host = fakeIPPool?.lookupDomain(forIP: rawHost) ?? rawHost
            let port = url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)
            let decision = ruleEngine?.evaluate(host: host, port: port, ip: rawHost == host ? nil : rawHost)
            let actionStr = decision?.action.rawValue ?? "PROXY"
            TrafficLogStore.append(
                TrafficEvent(
                    host: host,
                    port: port,
                    method: method,
                    rule: decision?.matchedRule,
                    action: actionStr,
                    plane: "L7",
                    nodeName: actionStr == "PROXY" ? upstream.name : nil
                )
            )
            if decision?.action == .reject {
                let forbidden = Data("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
                client.send(content: forbidden, completion: .contentProcessed { _ in client.cancel() })
                return
            }
            if decision?.action == .direct {
                directConnect(host: host, port: port, client: client, leftover: leftover, isConnect: false, firstRequest: headerText.data(using: .utf8))
                return
            }
            connectUpstream(host: host, port: port, client: client, leftover: leftover, isConnect: false, firstRequest: headerText.data(using: .utf8))
        }
    }

    private func connectUpstream(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        switch upstream.type.lowercased() {
        case "socks5":
            socks5Connect(host: host, port: port, client: client, leftover: leftover, isConnect: isConnect, firstRequest: firstRequest)
        case "http", "https":
            httpProxyConnect(host: host, port: port, client: client, leftover: leftover, isConnect: isConnect, firstRequest: firstRequest)
        case "ss", "shadowsocks":
            if let cipher = upstream.cipher?.lowercased(), cipher.hasPrefix("2022-blake3-") {
                ss2022Connect(host: host, port: port, client: client, leftover: leftover, isConnect: isConnect, firstRequest: firstRequest)
            } else {
                ssConnect(host: host, port: port, client: client, leftover: leftover, isConnect: isConnect, firstRequest: firstRequest)
            }
        case "trojan":
            trojanConnect(host: host, port: port, client: client, leftover: leftover, isConnect: isConnect, firstRequest: firstRequest)
        case "vless":
            vlessConnect(host: host, port: port, client: client, leftover: leftover, isConnect: isConnect, firstRequest: firstRequest)
        default:
            client.cancel()
        }
    }

    // MARK: - Direct outbound (RuleAction.direct)

    private func directConnect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else {
            client.cancel(); return
        }
        let target = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
        dialEndpoint(
            target,
            makeParams: { iface in
                let params = NWParameters.tcp
                params.prohibitExpensivePaths = false
                params.prohibitConstrainedPaths = false
                if let iface { params.requiredInterfaceType = iface }
                return params
            },
            onReady: { [weak self] remote in
                guard let self else { client.cancel(); remote.cancel(); return }
                if isConnect {
                    let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                    client.send(content: okResp, completion: .contentProcessed { err in
                        guard err == nil else { client.cancel(); remote.cancel(); return }
                        if !leftover.isEmpty {
                            remote.send(content: leftover, completion: .contentProcessed { _ in })
                        }
                        self.pipe(client, remote)
                    })
                } else {
                    var payload = firstRequest ?? Data()
                    payload.append(leftover)
                    remote.send(content: payload, completion: .contentProcessed { err in
                        guard err == nil else { client.cancel(); remote.cancel(); return }
                        self.pipe(client, remote)
                    })
                }
            },
            onFail: {
                client.cancel()
            }
        )
    }

    // MARK: - Trojan upstream (TLS + SHA224 header)

    private func trojanConnect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        guard let password = upstream.password, !password.isEmpty else {
            client.cancel(); return
        }
        let sni = upstream.effectiveSNI
        let skipVerify = upstream.skipCertVerify
        dialUpstream(
            makeParams: { iface in
                TrojanProtocol.tlsParameters(sni: sni, skipCertVerify: skipVerify, queue: self.queue, interface: iface)
            },
            onReady: { [weak self] remote in
                guard let self else { client.cancel(); remote.cancel(); return }
                var initial = Data()
                if let firstRequest { initial.append(firstRequest) }
                initial.append(leftover)
                let frame = TrojanProtocol.encodeRequest(
                    password: password,
                    host: host,
                    port: port,
                    initialPayload: initial
                )
                remote.send(content: frame, completion: .contentProcessed { err in
                    guard err == nil else { client.cancel(); remote.cancel(); return }
                    if isConnect {
                        let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                        client.send(content: okResp, completion: .contentProcessed { sendErr in
                            guard sendErr == nil else { client.cancel(); remote.cancel(); return }
                            self.pipe(client, remote)
                        })
                    } else {
                        self.pipe(client, remote)
                    }
                })
            },
            onFail: {
                client.cancel()
            }
        )
    }

    // MARK: - VLESS upstream (v0 over TLS or TCP)

    private func vlessConnect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        guard let uuid = upstream.uuid, !uuid.isEmpty else {
            client.cancel(); return
        }
        let currentNode = upstream
        let reader = VLESSProtocol.ResponseReader()
        dialUpstream(
            makeParams: { iface in
                VLESSProtocol.transportParameters(node: currentNode, queue: self.queue, interface: iface)
            },
            onReady: { [weak self] remote in
                guard let self else { client.cancel(); remote.cancel(); return }
                var initial = Data()
                if let firstRequest { initial.append(firstRequest) }
                initial.append(leftover)
                guard let frame = try? VLESSProtocol.encodeRequest(
                    uuid: uuid,
                    host: host,
                    port: port,
                    initialPayload: initial
                ) else {
                    client.cancel(); remote.cancel(); return
                }
                remote.send(content: frame, completion: .contentProcessed { err in
                    guard err == nil else { client.cancel(); remote.cancel(); return }
                    if isConnect {
                        let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                        client.send(content: okResp, completion: .contentProcessed { sendErr in
                            guard sendErr == nil else { client.cancel(); remote.cancel(); return }
                            self.pipeVLESS(client: client, remote: remote, reader: reader)
                        })
                    } else {
                        self.pipeVLESS(client: client, remote: remote, reader: reader)
                    }
                })
            },
            onFail: {
                client.cancel()
            }
        )
    }

    private func pipeVLESS(client: NWConnection, remote: NWConnection, reader: VLESSProtocol.ResponseReader) {
        pump(from: client, to: remote)
        func pumpDown() {
            remote.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    do {
                        let plain = try reader.feed(data)
                        if !plain.isEmpty {
                            client.send(content: plain, completion: .contentProcessed { err in
                                if err != nil || isComplete {
                                    client.cancel(); remote.cancel()
                                } else {
                                    pumpDown()
                                }
                            })
                        } else if isComplete {
                            client.cancel(); remote.cancel()
                        } else {
                            pumpDown()
                        }
                    } catch {
                        client.cancel(); remote.cancel()
                    }
                } else if isComplete || error != nil {
                    client.cancel(); remote.cancel()
                } else {
                    pumpDown()
                }
            }
        }
        pumpDown()
    }

    // MARK: - Shadowsocks 2022 upstream (NWConnection, prefer cellular)

    private final class SS2022Flow {
        let client: NWConnection
        let remote: NWConnection
        let encryptor: Shadowsocks2022.AEAD
        let reader: Shadowsocks2022.ServerReader
        let leftover: Data
        let isConnect: Bool
        let dialHost: String
        let queue: DispatchQueue
        var phase: Phase = .handshake

        enum Phase { case handshake, piping, dead }

        init(
            client: NWConnection,
            remote: NWConnection,
            encryptor: Shadowsocks2022.AEAD,
            reader: Shadowsocks2022.ServerReader,
            leftover: Data,
            isConnect: Bool,
            dialHost: String,
            queue: DispatchQueue
        ) {
            self.client = client
            self.remote = remote
            self.encryptor = encryptor
            self.reader = reader
            self.leftover = leftover
            self.isConnect = isConnect
            self.dialHost = dialHost
            self.queue = queue
        }

        func fail(_ msg: String) {
            guard phase != .dead else { return }
            phase = .dead
            NSLog("%@", msg)
            AppGroup.defaults.set(msg, forKey: AppGroup.Key.lastTunnelDiag)
            AppGroup.defaults.synchronize()
            client.cancel()
            remote.cancel()
        }

        func start(hello: Data) {
            queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                guard let self, self.phase == .handshake else { return }
                self.fail("ss2022 handshake empty/timeout dial=\(self.dialHost)")
            }
            remote.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .failed(let err):
                    self.fail("ss2022 nw fail \(err) dial=\(self.dialHost)")
                case .cancelled:
                    self.fail("ss2022 nw cancelled dial=\(self.dialHost)")
                default:
                    break
                }
            }
            remote.send(content: hello, completion: .contentProcessed { [weak self] error in
                guard let self, self.phase != .dead else { return }
                if let error {
                    self.fail("ss2022 send err \(error)")
                    return
                }
                self.pumpRemoteDown()
            })
        }

        private func pumpRemoteDown() {
            remote.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
                guard let self, self.phase != .dead else { return }
                if let error {
                    self.fail("ss2022 recv err \(error)")
                    return
                }
                if self.phase == .handshake {
                    guard let data, !data.isEmpty else {
                        if isComplete { self.fail("ss2022 handshake empty") }
                        else { self.pumpRemoteDown() }
                        return
                    }
                    AppGroup.defaults.set(
                        "ss2022 first recv \(data.count)B dial=\(self.dialHost)",
                        forKey: AppGroup.Key.lastTunnelDiag
                    )
                    AppGroup.defaults.synchronize()
                    do {
                        var ok = false
                        let early = try self.reader.feed(data, handshakeComplete: &ok)
                        if !ok {
                            if isComplete { self.fail("ss2022 handshake incomplete") }
                            else { self.pumpRemoteDown() }
                            return
                        }
                        self.phase = .piping
                        NSLog("SuperV ss2022 handshake OK")
                        AppGroup.defaults.set("ss2022 handshake OK dial=\(self.dialHost)", forKey: AppGroup.Key.lastTunnelDiag)
                        AppGroup.defaults.synchronize()
                        if !early.isEmpty {
                            self.client.send(content: early, completion: .contentProcessed { _ in })
                        }
                        if self.isConnect {
                            let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                            self.client.send(content: okResp, completion: .contentProcessed { [weak self] _ in
                                guard let self else { return }
                                if !self.leftover.isEmpty,
                                   let sealed = try? Shadowsocks2022.sealChunks(self.encryptor, self.leftover) {
                                    self.remote.send(content: sealed, completion: .contentProcessed { _ in })
                                }
                                self.pumpClientUp()
                                self.pumpRemoteDown()
                            })
                        } else {
                            self.pumpClientUp()
                            self.pumpRemoteDown()
                        }
                    } catch {
                        self.fail("ss2022 handshake failed \(error)")
                    }
                    return
                }

                guard let data, !data.isEmpty else {
                    if isComplete { self.phase = .dead; self.client.cancel(); self.remote.cancel() }
                    else { self.pumpRemoteDown() }
                    return
                }
                do {
                    let plain = try self.reader.feed(data)
                    if !plain.isEmpty {
                        self.client.send(content: plain, completion: .contentProcessed { [weak self] err in
                            if err != nil {
                                self?.phase = .dead
                                self?.client.cancel()
                                self?.remote.cancel()
                            } else if !isComplete {
                                self?.pumpRemoteDown()
                            }
                        })
                    } else if isComplete {
                        self.phase = .dead; self.client.cancel(); self.remote.cancel()
                    } else {
                        self.pumpRemoteDown()
                    }
                } catch {
                    self.fail("ss2022 decrypt err \(error)")
                }
            }
        }

        private func pumpClientUp() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] data, _, isComplete, error in
                guard let self, self.phase == .piping else { return }
                if let data, !data.isEmpty {
                    do {
                        let sealed = try Shadowsocks2022.sealChunks(self.encryptor, data)
                        self.remote.send(content: sealed, completion: .contentProcessed { [weak self] err in
                            guard let self else { return }
                            if err != nil || isComplete {
                                self.phase = .dead
                                self.client.cancel()
                                self.remote.cancel()
                            } else {
                                self.pumpClientUp()
                            }
                        })
                    } catch {
                        self.fail("ss2022 seal err \(error)")
                    }
                } else if isComplete || error != nil {
                    self.phase = .dead
                    self.client.cancel()
                    self.remote.cancel()
                } else {
                    self.pumpClientUp()
                }
            }
        }
    }

    private func ss2022Connect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        guard let cipherName = upstream.cipher,
              let method = Shadowsocks2022.Method(name: cipherName),
              let password = upstream.password else {
            client.cancel(); return
        }

        // Many SS2022 servers only emit the response salt after receiving a non-empty initial payload (empty
        // initialPayload hangs). For CONNECT: reply 200 early so Safari sends TLS
        // ClientHello, buffer it, then dial SS with that hello as initialPayload.
        if isConnect {
            let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
            client.send(content: okResp, completion: .contentProcessed { [weak self] err in
                guard let self else { return }
                if let err {
                    AppGroup.defaults.set("ss2022 early 200 err \(err)", forKey: AppGroup.Key.lastTunnelDiag)
                    AppGroup.defaults.synchronize()
                    client.cancel(); return
                }
                self.ss2022CollectClientHello(
                    host: host, port: port, client: client,
                    method: method, password: password,
                    seed: leftover, timeoutMs: 2500
                )
            })
            return
        }

        var initial = Data()
        if let firstRequest { initial.append(firstRequest) }
        initial.append(leftover)
        ss2022Dial(host: host, port: port, client: client, method: method, password: password, initialPayload: initial, isConnect: false, leftover: Data())
    }

    private func ss2022CollectClientHello(
        host: String,
        port: Int,
        client: NWConnection,
        method: Shadowsocks2022.Method,
        password: String,
        seed: Data,
        timeoutMs: Int
    ) {
        var buffer = seed
        var finished = false
        func dialWithBufferedHello() {
            guard !finished else { return }
            finished = true
            guard !buffer.isEmpty else {
                AppGroup.defaults.set("ss2022 client hello timeout dial=\(dialHost)", forKey: AppGroup.Key.lastTunnelDiag)
                AppGroup.defaults.synchronize()
                client.cancel()
                return
            }
            ss2022Dial(
                host: host, port: port, client: client,
                method: method, password: password,
                initialPayload: buffer, isConnect: false, leftover: Data()
            )
        }

        if buffer.count >= 32 {
            dialWithBufferedHello()
            return
        }

        func pump() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, isComplete, error in
                guard !finished else { return }
                if let data { buffer.append(data) }
                if buffer.count >= 32 || isComplete || error != nil {
                    dialWithBufferedHello()
                } else {
                    pump()
                }
            }
        }
        pump()
        queue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs)) {
            dialWithBufferedHello()
        }
    }

    private func ss2022Dial(
        host: String,
        port: Int,
        client: NWConnection,
        method: Shadowsocks2022.Method,
        password: String,
        initialPayload: Data,
        isConnect: Bool,
        leftover: Data
    ) {
        do {
            let session = try Shadowsocks2022.beginClient(
                method: method,
                password: password,
                host: host,
                port: port,
                initialPayload: initialPayload
            )
            let host = dialHost
            dialUpstream(onReady: { [weak self] remote in
                guard let self else { client.cancel(); remote.cancel(); return }
                let flow = SS2022Flow(
                    client: client,
                    remote: remote,
                    encryptor: session.encryptor,
                    reader: Shadowsocks2022.ServerReader(
                        method: method,
                        userPSK: session.userPSK,
                        requestSalt: session.requestSalt
                    ),
                    leftover: leftover,
                    isConnect: isConnect,
                    dialHost: host,
                    queue: self.queue
                )
                objc_setAssociatedObject(client, &ss2022FlowKey, flow, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
                flow.start(hello: session.wirePrefix)
            }, onFail: {
                client.cancel()
            })
        } catch {
            AppGroup.defaults.set("ss2022 setup err \(error)", forKey: AppGroup.Key.lastTunnelDiag)
            AppGroup.defaults.synchronize()
            client.cancel()
        }
    }

    // MARK: - Shadowsocks AEAD upstream

    private func ssConnect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        guard let cipherName = upstream.cipher,
              let cipher = ShadowsocksAEAD.Cipher(name: cipherName),
              let password = upstream.password else {
            NSLog("ss missing cipher/password")
            client.cancel()
            return
        }
        let master = ShadowsocksAEAD.masterKey(password: password, cipher: cipher)
        let encryptor = ShadowsocksAEAD.Encryptor(cipher: cipher, masterKey: master)

        dialUpstream(onReady: { [weak self] remote in
            guard let self else { client.cancel(); remote.cancel(); return }
            do {
                let addr = ShadowsocksAEAD.encodeAddress(host: host, port: port)
                var payload = Data()
                if let firstRequest { payload.append(firstRequest) }
                payload.append(leftover)

                var first = encryptor.salt
                first.append(try encryptor.seal(addr))
                if !payload.isEmpty {
                    first.append(try encryptor.seal(payload))
                }

                remote.send(content: first, completion: .contentProcessed { err in
                    if let err {
                        NSLog("ss send err \(err)")
                        client.cancel(); remote.cancel(); return
                    }
                    // Reply 200 and start client -> remote pumping immediately; reading server salt
                    // runs in parallel so HTTPS/TLS never deadlocks waiting for server-first bytes.
                    let startBidirectional = {
                        self.pipeSS(
                            client: client,
                            remote: remote,
                            cipher: cipher,
                            masterKey: master,
                            encryptor: encryptor
                        )
                    }
                    if isConnect {
                        let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                        client.send(content: okResp, completion: .contentProcessed { sendErr in
                            guard sendErr == nil else { client.cancel(); remote.cancel(); return }
                            startBidirectional()
                        })
                    } else {
                        startBidirectional()
                    }
                })
            } catch {
                NSLog("ss handshake err \(error)")
                client.cancel(); remote.cancel()
            }
        }, onFail: {
            client.cancel()
        })
    }

    private func pipeSS(
        client: NWConnection,
        remote: NWConnection,
        cipher: ShadowsocksAEAD.Cipher,
        masterKey: Data,
        encryptor: ShadowsocksAEAD.Encryptor
    ) {
        // client -> remote (encrypt)
        func pumpUp() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    do {
                        let sealed = try encryptor.seal(data)
                        remote.send(content: sealed, completion: .contentProcessed { err in
                            if err != nil || isComplete {
                                client.cancel(); remote.cancel()
                            } else {
                                pumpUp()
                            }
                        })
                    } catch {
                        client.cancel(); remote.cancel()
                    }
                } else if isComplete || error != nil {
                    client.cancel(); remote.cancel()
                } else {
                    pumpUp()
                }
            }
        }
        // remote -> client (read salt lazily on first response, then decrypt)
        func startDown() {
            remote.receive(minimumIncompleteLength: cipher.saltLen, maximumLength: 64 * 1024) { saltChunk, _, saltComplete, error in
                guard error == nil, let saltChunk, saltChunk.count >= cipher.saltLen else {
                    client.cancel(); remote.cancel(); return
                }
                let salt = Data(saltChunk.prefix(cipher.saltLen))
                let rest = Data(saltChunk.dropFirst(cipher.saltLen))
                let decryptor = ShadowsocksAEAD.Decryptor(cipher: cipher, masterKey: masterKey, salt: salt)

                func handle(_ data: Data, isComplete: Bool) {
                    do {
                        let plain = try decryptor.feed(data)
                        if plain.isEmpty {
                            if isComplete { client.cancel(); remote.cancel() } else { pumpDown() }
                            return
                        }
                        client.send(content: plain, completion: .contentProcessed { err in
                            if err != nil || isComplete {
                                client.cancel(); remote.cancel()
                            } else {
                                pumpDown()
                            }
                        })
                    } catch {
                        client.cancel(); remote.cancel()
                    }
                }

                func pumpDown() {
                    remote.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { data, _, isComplete, err in
                        if let data, !data.isEmpty {
                            handle(data, isComplete: isComplete)
                        } else if isComplete || err != nil {
                            client.cancel(); remote.cancel()
                        } else {
                            pumpDown()
                        }
                    }
                }

                if !rest.isEmpty {
                    handle(rest, isComplete: saltComplete)
                } else if saltComplete {
                    client.cancel(); remote.cancel()
                } else {
                    pumpDown()
                }
            }
        }
        pumpUp()
        startDown()
    }

    // MARK: - HTTP upstream proxy

    private func httpProxyConnect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        dialUpstream(onReady: { [weak self] remote in
            guard let self else { return }
            let authority = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            var connectReq = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
            if let u = self.upstream.username, let p = self.upstream.password {
                let token = Data("\(u):\(p)".utf8).base64EncodedString()
                connectReq += "Proxy-Authorization: Basic \(token)\r\n"
            }
            connectReq += "Proxy-Connection: Keep-Alive\r\n\r\n"
            remote.send(content: Data(connectReq.utf8), completion: .contentProcessed { err in
                if let err {
                    NSLog("upstream send err \(err)")
                    client.cancel(); remote.cancel(); return
                }
                self.readHTTPConnectResponse(remote: remote) { initialResponse in
                    guard let initialResponse else { client.cancel(); remote.cancel(); return }
                    if isConnect {
                        var response = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                        response.append(initialResponse)
                        client.send(content: response, completion: .contentProcessed { error in
                            guard error == nil else { client.cancel(); remote.cancel(); return }
                            if !leftover.isEmpty {
                                remote.send(content: leftover, completion: .contentProcessed { _ in })
                            }
                            self.pipe(client, remote)
                        })
                    } else {
                        if !initialResponse.isEmpty {
                            client.send(content: initialResponse, completion: .contentProcessed { _ in })
                        }
                        var payload = firstRequest ?? Data()
                        payload.append(leftover)
                        remote.send(content: payload, completion: .contentProcessed { _ in
                            self.pipe(client, remote)
                        })
                    }
                }
            })
        }, onFail: {
            client.cancel()
        })
    }

    private func readHTTPConnectResponse(remote: NWConnection, done: @escaping (Data?) -> Void) {
        var buffer = Data()
        func loop() {
            remote.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
                if error != nil { done(nil); return }
                if let data { buffer.append(data) }
                if let separator = buffer.range(of: Data([13, 10, 13, 10])) {
                    let headers = String(decoding: buffer[..<separator.lowerBound], as: UTF8.self)
                    let status = headers.components(separatedBy: "\r\n").first?
                        .split(separator: " ").dropFirst().first.flatMap { Int($0) }
                    guard let status, (200..<300).contains(status) else { done(nil); return }
                    done(Data(buffer[separator.upperBound...]))
                    return
                }
                if isComplete || buffer.count >= 64 * 1024 { done(nil); return }
                loop()
            }
        }
        loop()
    }

    // MARK: - SOCKS5 upstream

    private func socks5Connect(
        host: String,
        port: Int,
        client: NWConnection,
        leftover: Data,
        isConnect: Bool,
        firstRequest: Data?
    ) {
        // Cellular-first with fallback (matches UpstreamBridge). Hard-required cellular
        // caused probe timeouts when cell path was slow while L3 still needed proxy warm.
        dialUpstream(onReady: { [weak self] remote in
            guard let self else { return }
            let user = self.upstream.username
            let pass = self.upstream.password
            let methods: [UInt8] = (user != nil && pass != nil) ? [0x05, 0x01, 0x02] : [0x05, 0x01, 0x00]
            remote.send(content: Data(methods), completion: .contentProcessed { _ in
                remote.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, error in
                    guard error == nil, let data, data.count == 2, data[0] == 0x05 else {
                        client.cancel(); remote.cancel(); return
                    }
                    let method = data[1]
                    let afterAuth = {
                        self.socks5RequestConnect(remote: remote, host: host, port: port) { ok in
                            guard ok else { client.cancel(); remote.cancel(); return }
                            if isConnect {
                                let okResp = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                                client.send(content: okResp, completion: .contentProcessed { _ in
                                    if !leftover.isEmpty {
                                        remote.send(content: leftover, completion: .contentProcessed { _ in })
                                    }
                                    self.pipe(client, remote)
                                })
                            } else {
                                var payload = Data()
                                if let firstRequest { payload.append(firstRequest) }
                                payload.append(leftover)
                                remote.send(content: payload, completion: .contentProcessed { _ in
                                    self.pipe(client, remote)
                                })
                            }
                        }
                    }
                    if method == 0x00 {
                        afterAuth()
                    } else if method == 0x02, let user, let pass {
                        var auth = Data([0x01, UInt8(user.utf8.count)])
                        auth.append(Data(user.utf8))
                        auth.append(UInt8(pass.utf8.count))
                        auth.append(Data(pass.utf8))
                        remote.send(content: auth, completion: .contentProcessed { _ in
                            remote.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, error in
                                guard error == nil, let data, data.count == 2, data[1] == 0x00 else {
                                    client.cancel(); remote.cancel(); return
                                }
                                afterAuth()
                            }
                        })
                    } else {
                        client.cancel(); remote.cancel()
                    }
                }
            })
        }, onFail: {
            client.cancel()
        })
    }

    private func socks5RequestConnect(remote: NWConnection, host: String, port: Int, done: @escaping (Bool) -> Void) {
        var req = Data([0x05, 0x01, 0x00, 0x03, UInt8(host.utf8.count)])
        req.append(Data(host.utf8))
        req.append(UInt8((port >> 8) & 0xff))
        req.append(UInt8(port & 0xff))
        remote.send(content: req, completion: .contentProcessed { _ in
            remote.receive(minimumIncompleteLength: 4, maximumLength: 512) { data, _, _, error in
                guard error == nil, let data, data.count >= 2, data[0] == 0x05, data[1] == 0x00 else {
                    done(false); return
                }
                done(true)
            }
        })
    }

    // MARK: - Bidirectional pipe

    private func pipe(_ a: NWConnection, _ b: NWConnection) {
        pump(from: a, to: b)
        pump(from: b, to: a)
    }

    private func pump(from: NWConnection, to: NWConnection) {
        from.receive(minimumIncompleteLength: 1, maximumLength: 256 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                to.send(content: data, completion: .contentProcessed { err in
                    if err != nil || isComplete {
                        from.cancel(); to.cancel()
                    } else {
                        self.pump(from: from, to: to)
                    }
                })
            } else {
                if isComplete || error != nil {
                    from.cancel(); to.cancel()
                } else {
                    self.pump(from: from, to: to)
                }
            }
        }
    }
}

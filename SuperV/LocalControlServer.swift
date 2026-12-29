#if os(macOS)
import Foundation
import Network

/// Loopback-only (`127.0.0.1:18891`) JSON HTTP control plane for macOS developers,
/// `superv-cli`, and AI Coding Agents via `superv-mcp.py`.
/// Strictly binds to `127.0.0.1` so it is never reachable from external networks.
final class LocalControlServer {
    static let defaultPort: UInt16 = 18891

    private let port: UInt16
    private let queue = DispatchQueue(label: "dev.superv.app.control-api")
    private var listener: NWListener?

    init(port: UInt16 = LocalControlServer.defaultPort) {
        self.port = port
    }

    var isRunning: Bool { listener != nil }

    func start() {
        guard listener == nil else { return }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(
            host: NWEndpoint.Host("127.0.0.1"),
            port: NWEndpoint.Port(rawValue: port)!
        )
        do {
            let listener = try NWListener(using: params)
            listener.newConnectionHandler = { [weak self] conn in
                self?.handle(conn)
            }
            listener.stateUpdateHandler = { state in
                if case .failed(let err) = state {
                    NSLog("SuperV LocalControlServer failed: %@", String(describing: err))
                }
            }
            listener.start(queue: queue)
            self.listener = listener
            NSLog("SuperV LocalControlServer listening on 127.0.0.1:%u", port)
        } catch {
            NSLog("SuperV LocalControlServer start error: %@", String(describing: error))
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveRequest(conn: conn, buffer: Data())
    }

    private func receiveRequest(conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { conn.cancel(); return }
            if error != nil { conn.cancel(); return }
            var buf = buffer
            if let data { buf.append(data) }

            guard let sep = buf.range(of: Data([13, 10, 13, 10])) else {
                if isComplete || buf.count > 64 * 1024 { conn.cancel(); return }
                self.receiveRequest(conn: conn, buffer: buf)
                return
            }

            let headerText = String(decoding: buf[..<sep.lowerBound], as: UTF8.self)
            let lines = headerText.components(separatedBy: "\r\n")
            guard let reqLine = lines.first else { conn.cancel(); return }
            let parts = reqLine.split(separator: " ").map(String.init)
            guard parts.count >= 2 else { conn.cancel(); return }
            let method = parts[0].uppercased()
            let rawTarget = parts[1]

            var contentLength = 0
            for line in lines.dropFirst() {
                if line.lowercased().hasPrefix("content-length:") {
                    contentLength = Int(line.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)) ?? 0
                }
            }

            let bodyStart = sep.upperBound
            let currentBody = buf.count > bodyStart ? Data(buf[bodyStart...]) : Data()
            if contentLength > 0 && currentBody.count < contentLength && !isComplete {
                self.receiveRequest(conn: conn, buffer: buf)
                return
            }

            let body = contentLength > 0 ? Data(currentBody.prefix(contentLength)) : currentBody
            Task { @MainActor in
                let (status, payload) = await self.dispatch(method: method, target: rawTarget, body: body)
                self.sendJSON(conn: conn, status: status, jsonObject: payload)
            }
        }
    }

    @MainActor
    private func dispatch(method: String, target: String, body: Data) async -> (Int, [String: Any]) {
        let vpn = VPNManager.shared
        let comps = URLComponents(string: "http://127.0.0.1" + target)
        let path = comps?.path ?? target
        let queryItems = comps?.queryItems ?? []
        let query = Dictionary(uniqueKeysWithValues: queryItems.compactMap { item -> (String, String)? in
            guard let value = item.value else { return nil }
            return (item.name, value)
        })

        let jsonBody: [String: Any] = (try? JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]

        switch (method, path) {
        case ("GET", "/health"):
            return (200, ["ok": true, "service": "superv-control", "port": Int(port)])

        case ("GET", "/status"):
            let metrics = await vpn.readTrafficMetrics()
            var out: [String: Any] = [
                "ok": true,
                "status": vpn.statusText,
                "connected": vpn.status == .connected,
                "routing_mode": vpn.routingMode.rawValue,
                "selected_node": vpn.selectedNode?.name ?? NSNull(),
                "selected_protocol": vpn.selectedNode?.protocolBadge ?? NSNull(),
                "node_count": vpn.nodes.count,
                "http_proxy": "http://127.0.0.1:\(VPNManager.localHTTPPort)",
                "socks5_proxy": "socks5://127.0.0.1:\(VPNManager.localSOCKSPort)",
                "connectivity": vpn.connectivityStatusText,
                "subscription_rules": vpn.subscriptionRules.count,
                "custom_rules": RuleEngine.parseCustomRules(vpn.customRulesText).count,
            ]
            if let metrics {
                out["uploaded_bytes"] = metrics.uploadedBytes
                out["downloaded_bytes"] = metrics.downloadedBytes
                out["connections"] = metrics.connectionCount
                if let mem = metrics.memoryFootprintMB { out["memory_mb"] = round(mem * 10) / 10 }
                if let peak = metrics.peakMemoryMB { out["peak_memory_mb"] = round(peak * 10) / 10 }
                if let streams = metrics.activeStreams { out["active_streams"] = streams }
                if let fakeIP = metrics.fakeIPCount { out["fake_ip_count"] = fakeIP }
            }
            return (200, out)

        case ("GET", "/nodes"):
            let items: [[String: Any]] = vpn.nodes.map { node in
                var entry: [String: Any] = [
                    "id": node.id,
                    "name": node.name,
                    "type": node.type,
                    "protocol": node.protocolBadge,
                    "server": node.server,
                    "port": node.port,
                    "selected": node.id == vpn.selectedNodeID,
                ]
                if let rtt = vpn.nodeLatencies[node.id] {
                    entry["latency_ms"] = rtt
                }
                return entry
            }
            return (200, ["ok": true, "selected_node": vpn.selectedNodeID ?? NSNull(), "nodes": items])

        case ("GET", "/traffic"):
            vpn.refreshTraffic()
            let limit = max(1, min(200, Int(query["limit"] ?? "50") ?? 50))
            let hostFilter = (query["host"] ?? "").lowercased()
            let filtered = vpn.traffic.filter { ev in
                ev.method != "TUNNEL" && (hostFilter.isEmpty || ev.host.lowercased().contains(hostFilter))
            }.prefix(limit)
            let iso = ISO8601DateFormatter()
            let items: [[String: Any]] = filtered.map { ev in
                var d: [String: Any] = [
                    "time": iso.string(from: ev.time),
                    "host": ev.host,
                    "port": ev.port,
                    "method": ev.method,
                    "bytes_in": ev.bytesIn,
                    "bytes_out": ev.bytesOut,
                ]
                if let rule = ev.rule { d["rule"] = rule }
                if let action = ev.action { d["action"] = action }
                if let plane = ev.plane { d["plane"] = plane }
                if let hs = ev.handshakeMs { d["handshake_ms"] = hs }
                if let nodeName = ev.nodeName { d["node"] = nodeName }
                return d
            }
            return (200, ["ok": true, "count": items.count, "events": items])

        case ("GET", "/explain"):
            let host = (query["host"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !host.isEmpty else {
                return (400, ["ok": false, "error": "missing host query parameter"])
            }
            let targetPort = Int(query["port"] ?? "443") ?? 443
            let decision = vpn.explainRule(host: host, port: targetPort)
            return (200, [
                "ok": true,
                "host": host,
                "port": targetPort,
                "mode": decision.mode.rawValue,
                "action": decision.action.rawValue,
                "matched_rule": decision.matchedRule,
                "source": decision.source,
            ])

        case ("GET", "/env"):
            return (200, [
                "ok": true,
                "export": vpn.localProxyExportCommand,
                "http_proxy": "http://127.0.0.1:\(VPNManager.localHTTPPort)",
                "https_proxy": "http://127.0.0.1:\(VPNManager.localHTTPPort)",
                "all_proxy": "socks5://127.0.0.1:\(VPNManager.localSOCKSPort)",
            ])

        case ("POST", "/connect"):
            await vpn.connect()
            return (200, ["ok": vpn.lastError == nil, "status": vpn.statusText, "error": vpn.lastError ?? NSNull()])

        case ("POST", "/disconnect"):
            vpn.disconnect()
            return (200, ["ok": true, "status": vpn.statusText])

        case ("POST", "/mode"):
            guard let raw = (jsonBody["mode"] as? String) ?? query["mode"],
                  let mode = RoutingMode(rawValue: raw.lowercased()) else {
                return (400, ["ok": false, "error": "mode must be one of: rule, global, direct"])
            }
            vpn.setRoutingMode(mode)
            return (200, ["ok": true, "routing_mode": mode.rawValue])

        case ("POST", "/switch"):
            guard let raw = (jsonBody["node"] as? String) ?? query["node"], !raw.isEmpty else {
                return (400, ["ok": false, "error": "missing node field"])
            }
            let needle = raw.lowercased()
            guard let match = vpn.nodes.first(where: { $0.id.lowercased() == needle || $0.name.lowercased() == needle })
                ?? vpn.nodes.first(where: { $0.name.lowercased().contains(needle) }) else {
                return (404, ["ok": false, "error": "node not found: \(raw)"])
            }
            vpn.selectNode(match.id)
            return (200, ["ok": true, "selected_node": match.name, "protocol": match.protocolBadge])

        case ("POST", "/probe"):
            guard vpn.status == .connected else {
                return (409, ["ok": false, "error": "VPN is not connected"])
            }
            await vpn.runConnectivityProbe()
            let results: [[String: Any]] = vpn.connectivityResults.map {
                ["name": $0.name, "ok": $0.ok, "detail": $0.detail]
            }
            return (200, ["ok": true, "summary": vpn.connectivityStatusText, "results": results])

        case ("POST", "/test-latency"):
            await vpn.testAllNodesLatency()
            let latencies = vpn.nodeLatencies
            return (200, ["ok": true, "latencies_ms": latencies])

        default:
            return (404, ["ok": false, "error": "unknown endpoint: \(method) \(path)"])
        }
    }

    private func sendJSON(conn: NWConnection, status: Int, jsonObject: [String: Any]) {
        let body = (try? JSONSerialization.data(withJSONObject: jsonObject, options: [.sortedKeys])) ?? Data("{}".utf8)
        let reason: String
        switch status {
        case 200: reason = "OK"
        case 400: reason = "Bad Request"
        case 404: reason = "Not Found"
        case 409: reason = "Conflict"
        default: reason = "Error"
        }
        let header = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var response = Data(header.utf8)
        response.append(body)
        conn.send(content: response, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }
}
#endif

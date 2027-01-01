import NetworkExtension
import Network
import Foundation
import Darwin
import Tun2SocksKit

class PacketTunnelProvider: NEPacketTunnelProvider {
    private var proxyServer: LocalHTTPProxy?
    private var socksServers: [LocalSOCKS5Server] = []
    private var bridge: UpstreamBridge?
    private var ruleEngine = RuleEngine.loadFromAppGroup()
    private let fakeIPPool = FakeIPPool(capacity: 4096)
    private var activeNode: ProxyNode?
    private var currentRemoteIP: String?
    private let proxyPort: UInt16 = 18888
    private let socksPort: UInt16 = 18889
    private let socksProbePort: UInt16 = 18890
    private let bridgeQueue = DispatchQueue(label: "dev.superv.app.bridge")
    private var tun2socksStarted = false
    private var forwardingWorker: DispatchGroup?
    private let probeLock = NSLock()
    private var automaticProbe: Task<Void, Never>?
    private var drainingPackets = false
    private var packetBridge: PacketFlowHevBridge?
    private var dnsHandler: TunnelDNSHandler?
    private var statsTimer: DispatchSourceTimer?
    private var peakMemoryMB: Double = 0
    private var trafficSessionID = UUID()
    /// hev SOCKS dial target — only 127.0.0.1 (excluded from utun). Never probe
    /// tunnelLocalIPv4: unbound connect to 198.18.0.1:18889 injects SYN into the
    /// tunnel itself (bridge shows syn→198.18.0.1:18889) and starves real traffic.
    private var socksBindHost: String = "127.0.0.1"
    private let socksListenCandidates = ["127.0.0.1"]
    private let socksProbeHosts = ["127.0.0.1"]
    private let tunnelLocalIPv4 = "198.18.0.1"
    private let tunnelDNSIPv4 = "198.18.0.2"
    private let tunnelLocalIPv6 = "fd00:feed::1"

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        cancelAutomaticProbe()
        let selectedID = (options?["selectedNodeID"] as? String)
            ?? AppGroup.defaults.string(forKey: AppGroup.Key.selectedNodeID)

        guard let selectedID,
              let data = AppGroup.defaults.data(forKey: AppGroup.Key.nodesJSON),
              let nodes = try? JSONDecoder().decode([ProxyNode].self, from: data),
              let node = nodes.first(where: { $0.id == selectedID }) else {
            completionHandler(TunnelError.noNode)
            return
        }

        func configureTunnel(remoteIP: String?) {
            let tunnelIP = remoteIP ?? "1.1.1.1"
            let settings = self.buildNetworkSettings(remoteIP: remoteIP)
            let proxyHost = "127.0.0.1"
            self.socksBindHost = "127.0.0.1"
            self.currentRemoteIP = remoteIP

            self.setTunnelNetworkSettings(settings) { [weak self] error in
                if let error {
                    completionHandler(error)
                    return
                }
                guard let self else {
                    completionHandler(TunnelError.internalState)
                    return
                }
                do {
                    let dial = remoteIP ?? node.server
                    self.ruleEngine.reloadFromAppGroup()
                    self.fakeIPPool.reset()
                    self.dnsHandler?.stop()
                    self.dnsHandler = TunnelDNSHandler(
                        ruleEngine: self.ruleEngine,
                        fakeIPPool: self.fakeIPPool,
                        directBypassHost: node.server
                    )
                    let bridge = UpstreamBridge(
                        node: node,
                        dialHost: dial,
                        queue: self.bridgeQueue,
                        localHTTPPort: self.proxyPort,
                        ruleEngine: self.ruleEngine,
                        fakeIPPool: self.fakeIPPool
                    )
                    self.bridge = bridge

                    let http = LocalHTTPProxy(
                        port: self.proxyPort,
                        upstream: node,
                        dialHost: dial,
                        ruleEngine: self.ruleEngine,
                        fakeIPPool: self.fakeIPPool
                    )
                    try http.start()
                    self.proxyServer = http

                    self.socksServers.forEach { $0.stop() }
                    self.socksServers.removeAll()
                    var listenOK: [String] = []
                    for host in self.socksListenCandidates {
                        do {
                            let socks = LocalSOCKS5Server(
                                port: self.socksPort, bindHost: host,
                                bridge: bridge
                            )
                            try socks.start()
                            self.socksServers.append(socks)
                            listenOK.append(host)
                        } catch {
                            NSLog("SuperV SOCKS bind %@ failed: %@", host, String(describing: error))
                        }
                    }
                    guard !self.socksServers.isEmpty else {
                        throw TunnelError.internalState
                    }
                    let probeListener = LocalSOCKS5Server(
                        port: self.socksProbePort, bindHost: proxyHost, bridge: bridge, isProbeListener: true
                    )
                    do {
                        try probeListener.start()
                        self.socksServers.append(probeListener)
                    } catch {
                        NSLog("SuperV SOCKS probe listener failed: %@", String(describing: error))
                    }

                    self.activeNode = node
                    self.trafficSessionID = UUID()
                    self.peakMemoryMB = 0
                    TunnelRuntimeCounters.reset()
                    AppGroup.defaults.set(proxyHost, forKey: AppGroup.Key.proxyHost)
                    AppGroup.defaults.set(Int(self.proxyPort), forKey: AppGroup.Key.proxyPort)
                    AppGroup.defaults.set(dial, forKey: "upstreamDialHost")
                    AppGroup.defaults.set(0, forKey: AppGroup.Key.socksAcceptCount)
                    self.setTunMode("socks-listen \(listenOK.joined(separator: ",")):\(self.socksPort); hev pending; node=\(node.name) remote=\(tunnelIP)")
                    AppGroup.defaults.set(
                        "stack=tun→hev→socks→ss http=:\(self.proxyPort) node=\(node.name) remote=\(tunnelIP)",
                        forKey: AppGroup.Key.lastTunnelDiag
                    )

                    TrafficLogStore.append(
                        TrafficEvent(host: node.server, port: node.port, method: "TUNNEL", note: "up tun2socks \(node.name)")
                    )

                    #if os(macOS)
                    // Start the packet bridge before reporting that the Mac is connected.
                    guard self.startTun2Socks() else { throw TunnelError.packetBridgeFailed }
                    #else
                    // Start PacketFlowHevBridge + in-tunnel Fake-IP DNS immediately so there is
                    // zero 2-second startup blackhole waiting on diagnostic probes.
                    _ = self.startTun2Socks(selfTest: "fast-start")
                    #endif

                    self.startAutomaticProbe(node: node)
                    completionHandler(nil)
                } catch {
                    self.stopListeners()
                    AppGroup.defaults.set("listener start failed: \(error)", forKey: AppGroup.Key.lastTunnelDiag)
                    AppGroup.defaults.synchronize()
                    completionHandler(error)
                }
            }
        }
        #if os(macOS)
        // Prefer freshly resolved IPv4 passed in start options; otherwise resolve live DNS
        // before applying tunnel settings (falling back to cached providerConfiguration IP).
        let optionIP = (options?["nodeServer"] as? String == node.server)
            ? (options?["nodeIPv4"] as? String) : nil
        let configuration = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let configuredIP = configuration?["nodeServer"] as? String == node.server
            ? configuration?["nodeIPv4"] as? String : nil
        if let optionIP, IPv4Address(optionIP) != nil {
            configureTunnel(remoteIP: optionIP)
        } else {
            resolveIPv4(host: node.server) { resolved in
                let ip = resolved ?? configuredIP ?? node.server
                guard IPv4Address(ip) != nil else {
                    completionHandler(TunnelError.unresolvedNode)
                    return
                }
                configureTunnel(remoteIP: ip)
            }
        }
        #else
        resolveIPv4(host: node.server, completion: configureTunnel)
        #endif
    }

    private func buildNetworkSettings(remoteIP: String?) -> NEPacketTunnelNetworkSettings {
        let tunnelIP = remoteIP ?? "1.1.1.1"
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: tunnelIP)
        settings.mtu = NSNumber(value: TunnelForwardingConfiguration.tunnelMTU)

        // No system HTTP proxy: on iOS 26, matchDomains=[""] proxy caused
        // packetFlow to see almost no app TCP (syn=0, socksAccept=0) while
        // in-extension L7 probes stayed green. Full L3 via hev is enough;
        // LocalHTTPProxy still listens for TunnelProbe CONNECT checks.
        settings.proxySettings = nil

        // Route all DNS queries into the tunnel (`198.18.0.2`) where `TunnelDNSHandler`
        // synthesizes Fake-IPs (`198.18.1.x`) for proxied domains, suppresses IPv6/HTTPS
        // records on proxied domains (preventing 5G IPv6 tunnel bypass and DNS poisoning),
        // and resolves direct domains via excluded direct upstream DNS servers.
        let dns = NEDNSSettings(servers: [tunnelDNSIPv4])
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        let ipv4 = NEIPv4Settings(addresses: [tunnelLocalIPv4], subnetMasks: ["255.255.255.0"])
        // Claim default + explicit 0.0.0.0/1 and 128.0.0.0/1 (Clash/Surge style)
        // so app sockets reliably enter packetFlow on newer iOS.
        ipv4.includedRoutes = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
            NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0"),
        ]
        var excluded = [
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            // Exclude ONLY the local tunnel interface IP (198.18.0.1/32); keep 198.18.0.2
            // (virtual DNS) and 198.18.1.0–198.19.255.254 (Fake-IPs) inside the tunnel.
            NEIPv4Route(destinationAddress: tunnelLocalIPv4, subnetMask: "255.255.255.255"),
        ]
        for dnsIP in TunnelDNSHandler.directUpstreamIPv4s {
            excluded.append(NEIPv4Route(destinationAddress: dnsIP, subnetMask: "255.255.255.255"))
        }
        if let remoteIP, IPv4Address(remoteIP) != nil {
            excluded.append(NEIPv4Route(destinationAddress: remoteIP, subnetMask: "255.255.255.255"))
        }
        ipv4.excludedRoutes = excluded
        settings.ipv4Settings = ipv4

        // Known-good L3 (socksAccept>0, Safari baidu OK) used ipv6Settings=nil.
        // Claiming IPv6 default without include-all entitlement correlated with
        // syn=0 / TLS fail on Pro Max; keep IPv4-only tunnel routes for now.
        settings.ipv6Settings = nil
        return settings
    }

    private func startAutomaticProbe(node: ProxyNode) {
        probeLock.withLock {
            automaticProbe?.cancel()
            automaticProbe = Task { [weak self] in
                do {
                    try await Task.sleep(for: .seconds(2))
                } catch {
                    return
                }
                guard let self, !Task.isCancelled else { return }
                let result = await TunnelProbe.run(
                    node: node,
                    proxyPort: self.proxyPort,
                    socksPort: self.socksProbePort,
                    routingMode: self.ruleEngine.mode
                )
                self.probeLock.withLock {
                    guard !Task.isCancelled, let data = try? JSONEncoder().encode(result) else { return }
                    AppGroup.defaults.set(data, forKey: AppGroup.Key.lastProbeJSON)
                    AppGroup.defaults.synchronize()
                }
            }
        }
    }

    private func cancelAutomaticProbe() {
        probeLock.withLock {
            automaticProbe?.cancel()
            automaticProbe = nil
            AppGroup.defaults.removeObject(forKey: AppGroup.Key.lastProbeJSON)
            AppGroup.defaults.synchronize()
        }
    }

    private func setTunMode(_ value: String) {
        AppGroup.defaults.set(value, forKey: AppGroup.Key.tunMode)
        NSLog("SuperV tunMode=%@", value)
    }

    private func currentMemoryFootprintMB() -> Double {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), intPtr, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return 0 }
        let mb = Double(info.phys_footprint) / (1024.0 * 1024.0)
        if mb > peakMemoryMB { peakMemoryMB = mb }
        return mb
    }

    private func refreshTunModeStats(suffix: String = "") {
        let st = Socks5Tunnel.stats
        let counters = TunnelRuntimeCounters.snapshot
        let memMB = currentMemoryFootprintMB()
        let base = AppGroup.defaults.string(forKey: AppGroup.Key.tunMode) ?? "tun?"
        let core = base.split(separator: "|").first.map(String.init) ?? base
        let extra = suffix.isEmpty ? "" : " \(suffix)"
        var bridgeNote = ""
        if let b = packetBridge {
            bridgeNote = " br=\(b.toHevPackets)/syn=\(b.tcpSynSeen)/\(b.lastSynDest) \(b.protoSummary)"
        }
        let memStr = String(format: "%.1f/%.1fMB", memMB, peakMemoryMB)
        AppGroup.defaults.set(counters.accept, forKey: AppGroup.Key.socksAcceptCount)
        setTunMode(
            "\(core) | mem=\(memStr) active=\(counters.active) hev up=\(st.up.packets)/\(st.up.bytes)B down=\(st.down.packets)/\(st.down.bytes)B socksAccept=\(counters.accept) probe=\(counters.probe) greet=\(counters.greet) udpRej=\(counters.udp)\(bridgeNote)\(extra)"
        )
    }

    /// Pick a non-loopback IPv4 for hev→SOCKS (cellular/wifi). Falls back to tunnel addr.
    private static func offTunnelIPv4() -> String? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0 else { return nil }
        defer { freeifaddrs(ifaddr) }
        var ptr = ifaddr
        var candidates: [(String, String)] = [] // (iface, ip)
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            guard let sa = p.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let name = String(cString: p.pointee.ifa_name)
            if name.hasPrefix("lo") || name.hasPrefix("utun") || name.hasPrefix("ipsec")
                || name.hasPrefix("awdl") || name.hasPrefix("llw") { continue }
            var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
            let ip = String(cString: buf)
            if ip.hasPrefix("127.") || ip.hasPrefix("169.254.") || ip.hasPrefix("198.18.") { continue }
            candidates.append((name, ip))
        }
        // Prefer cellular (pdp_ip*) then en*
        if let cell = candidates.first(where: { $0.0.hasPrefix("pdp_ip") }) { return cell.1 }
        if let en = candidates.first(where: { $0.0.hasPrefix("en") }) { return en.1 }
        return candidates.first?.1
    }

    /// Probe then always start hev when utun fd exists. Do not "skip hev" on probe
    /// flakiness — that regressed a working L7+L3 session after rebuild.
    private func selfTestSOCKSThenStartHev() {
        var posixParts: [String] = []
        for host in socksProbeHosts {
            let unbound = posixSOCKSProbe(host: host, bindLoopback: false)
            let loop = posixSOCKSProbe(host: host, bindLoopback: true)
            posixParts.append("\(host){posix=\(unbound),lo=\(loop)}")
        }
        // Diagnostic only: probe off-tunnel unicast. Never point hev at
        // cellular/wifi IPs — with default+/1 routes those addresses enter
        // packetFlow (hairpin), so socksAccept stays 0 while hev up>0.
        // Hev must dial 127.0.0.1:18889 (excluded via 127.0.0.0/8).
        if let off = Self.offTunnelIPv4() {
            let offProbe = posixSOCKSProbe(host: off, bindLoopback: false)
            posixParts.append("off=\(off){\(offProbe)}")
        }
        socksBindHost = "127.0.0.1"
        let posixSummary = posixParts.joined(separator: " ")
        nwSOCKSProbe(host: socksBindHost) { [weak self] nw in
            guard let self else { return }
            let selfTest = "hevSocks=\(self.socksBindHost) \(posixSummary) nw=\(nw)"
            self.setTunMode("pre-hev \(selfTest)")
            self.startTun2Socks(selfTest: selfTest)
        }
    }

    private func nwSOCKSProbe(host: String, completion: @escaping (String) -> Void) {
        let conn = NWConnection(
            to: NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: socksPort)!),
            using: .tcp
        )
        let box = NwProbeBox(conn: conn, completion: completion)
        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                conn.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { err in
                    if let err {
                        box.finish("nwSendFail(\(err))")
                        return
                    }
                    conn.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, error in
                        if let data, data.count == 2, data[0] == 0x05, data[1] == 0x00 {
                            box.finish("socksOK@\(host)")
                        } else {
                            box.finish("nwBadReply(\(String(describing: error)))")
                        }
                    }
                })
            case .failed(let e):
                box.finish("nwFail(\(e))")
            case .cancelled:
                break
            default:
                break
            }
        }
        conn.start(queue: bridgeQueue)
        bridgeQueue.asyncAfter(deadline: .now() + 2) {
            box.finish("nwTimeout")
        }
    }

    /// Ensures nwSOCKSProbe completion runs once.
    private final class NwProbeBox {
        let conn: NWConnection
        let completion: (String) -> Void
        private var done = false
        init(conn: NWConnection, completion: @escaping (String) -> Void) {
            self.conn = conn
            self.completion = completion
        }
        func finish(_ msg: String) {
            guard !done else { return }
            done = true
            conn.cancel()
            completion(msg)
        }
    }

    private func posixSOCKSProbe(host: String, bindLoopback: Bool) -> String {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return "sockFail(errno=\(errno))" }
        defer { close(fd) }
        if bindLoopback {
            var idx = if_nametoindex("lo0")
            if idx > 0 {
                setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout.size(ofValue: idx)))
            }
        }
        let fl = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK)
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = socksPort.bigEndian
        _ = inet_pton(AF_INET, host, &addr.sin_addr)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        var connected = (rc == 0)
        var errNo = errno
        if !connected && errno == EINPROGRESS {
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&pfd, 1, 1500)
            if pr > 0 && (pfd.revents & Int16(POLLOUT)) != 0 {
                var err: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
                connected = (err == 0)
                errNo = err
            } else if pr == 0 {
                errNo = ETIMEDOUT
            }
        }
        if connected {
            _ = fcntl(fd, F_SETFL, fl & ~O_NONBLOCK)
            var greet: [UInt8] = [0x05, 0x01, 0x00]
            _ = write(fd, &greet, 3)
            var resp = [UInt8](repeating: 0, count: 2)
            let n = read(fd, &resp, 2)
            if n == 2, resp[0] == 0x05, resp[1] == 0x00 {
                return "socksOK@\(host)"
            }
            return "socksBadReply@\(host)(n=\(n))"
        }
        return "socksFail@\(host)(errno=\(errNo))"
    }

    @discardableResult
    private func startTun2Socks(selfTest: String = "?") -> Bool {
        guard !tun2socksStarted else { return true }

        // Prefer PacketFlowHevBridge on iOS — raw utun FD (even IP-matched) has
        // produced hev up>0 with socksAccept=0; packetFlow is the NE-authoritative path.
        var fd: Int32 = -1
        var how = "nil"
        if let bridge = PacketFlowHevBridge(packetFlow: packetFlow, dnsHandler: dnsHandler) {
            bridge.start()
            packetBridge = bridge
            fd = bridge.hevFileDescriptor
            how = "packetflow-bridge"
        }
        #if os(iOS)
        if fd < 0 {
            for attempt in 0..<8 {
                if let resolved = resolveTunFileDescriptor(allowGetsockoptScan: true) {
                    fd = resolved.fd
                    how = resolved.how
                    if fd > 0 { break }
                }
                Thread.sleep(forTimeInterval: 0.1 * Double(attempt + 1))
            }
        }

        #endif
        setTunMode("hev resolve \(how) fd=\(fd) socks=:\(socksPort) \(selfTest)")

        guard fd >= 0 else {
            #if os(iOS)
            startPacketDrainFallback(reason: "no-tun-fd")
            #endif
            return false
        }
        tun2socksStarted = true

        // Keep hev log on stderr — file paths in YAML have crashed the extension
        // when the App Group path confuses hev's config parser.
        let config = TunnelForwardingConfiguration.make(
            ipv4: tunnelLocalIPv4, ipv6: tunnelLocalIPv6, socksPort: socksPort, socksBindHost: socksBindHost
        )

        let configURL = AppGroup.containerURL?.appendingPathComponent("hev-tun.yaml")
        let runConfig: Socks5Tunnel.Config
        if let configURL, (try? config.write(to: configURL, atomically: true, encoding: .utf8)) != nil {
            runConfig = .file(path: configURL)
        } else {
            runConfig = .string(content: config)
        }

        setTunMode("hev running fd=\(fd) via=\(how) socks=\(socksBindHost):\(socksPort) \(selfTest)")
        let sessionID = trafficSessionID
        let worker = DispatchGroup()
        worker.enter()
        forwardingWorker = worker
        Socks5Tunnel.run(withConfig: runConfig, fileDescriptor: fd) { [weak self, packetBridge] code in
            defer { worker.leave() }
            packetBridge?.stop()
            NSLog("SuperV Tun2Socks exited code=%d", code)
            guard let self, self.tun2socksStarted, self.trafficSessionID == sessionID else { return }
            self.packetBridge = nil
            self.setTunMode("hev exit \(code) fd=\(fd) via=\(how) \(selfTest)")
            self.tun2socksStarted = false
            #if os(macOS)
            self.cancelTunnelWithError(TunnelError.packetBridgeFailed)
            #else
            if code != 0 { self.startPacketDrainFallback(reason: "hev-exit-\(code)") }
            #endif
        }

        // Keep L3 counters and memory footprint fresh with a lightweight timer (no dedicated sleep thread).
        statsTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        var tick = 0
        timer.schedule(deadline: .now() + 5, repeating: 10)
        timer.setEventHandler { [weak self] in
            guard let self, self.tun2socksStarted, self.trafficSessionID == sessionID else {
                timer.cancel()
                return
            }
            tick += 1
            self.refreshTunModeStats(suffix: "t+\(tick * 10)s")
            let counters = TunnelRuntimeCounters.snapshot
            let st = Socks5Tunnel.stats
            if tick == 2, st.up.packets > 0, counters.accept == 0 {
                AppGroup.defaults.set(
                    "hev-up-no-accept up=\(st.up.packets) greet=\(counters.greet) socks=\(self.socksBindHost)",
                    forKey: AppGroup.Key.lastTunnelDiag
                )
            }
        }
        statsTimer = timer
        timer.resume()
        return true
    }

    #if os(iOS)
    /// Locate the NE utun fd. Prefer KVC; then utun whose IPv4 == tunnelLocalIPv4;
    /// then Tun2SocksKit AF_SYSTEM scan. Never return a random utun by name alone.
    private func resolveTunFileDescriptor(allowGetsockoptScan: Bool = true) -> (fd: Int32, how: String)? {
        // Must use SuperVSafeValueForKeyPath — raw KVC throws NSUndefinedKeyException
        // and aborts the appex (SIGABRT) when a speculative path is missing.
        if let v = SuperVSafeValueForKeyPath(packetFlow, "socket.fileDescriptor") as? NSNumber, v.int32Value > 0 {
            return (v.int32Value, "kvc-socket.fileDescriptor")
        }
        if let v = SuperVSafeValueForKeyPath(packetFlow, "socket.fileDescriptor") as? Int, v > 0 {
            return (Int32(v), "kvc-socket.fileDescriptor-int")
        }
        if let sock = SuperVSafeValueForKey(packetFlow, "socket") as? NSObject {
            if let v = SuperVSafeValueForKey(sock, "fileDescriptor") as? NSNumber, v.int32Value > 0 {
                return (v.int32Value, "kvc-socket")
            }
        }
        // Match utun FD to the interface that holds our tunnel address.
        if allowGetsockoptScan, let matched = utunFileDescriptor(carryingIPv4: tunnelLocalIPv4) {
            return matched
        }
        if let fd = Socks5Tunnel.resolvedFileDescriptor, fd > 0 {
            // Only accept if that fd's ifname carries our tunnel IP (when discoverable).
            if let name = utunName(forFD: fd), interfaceHasIPv4(name: name, ip: tunnelLocalIPv4) {
                return (fd, "tun2socks-scan-\(name)")
            }
            // Fall through — do not use an unmatched scan result.
        }
        return nil
    }

    private func utunName(forFD fd: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        var len = socklen_t(buf.count)
        let ok = buf.withUnsafeMutableBufferPointer { ptr -> Bool in
            guard let base = ptr.baseAddress else { return false }
            // SYSPROTO_CONTROL=2, UTUN_OPT_IFNAME=2
            return getsockopt(fd, 2, 2, base, &len) == 0
        }
        guard ok else { return nil }
        let name = String(cString: buf)
        return name.hasPrefix("utun") ? name : nil
    }

    private func interfaceHasIPv4(name: String, ip: String) -> Bool {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return false }
        defer { freeifaddrs(ifaddr) }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            guard let ifn = p.pointee.ifa_name, String(cString: ifn) == name else { continue }
            guard let sa = p.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
            if String(cString: buf) == ip { return true }
        }
        return false
    }

    private func utunFileDescriptor(carryingIPv4 ip: String) -> (fd: Int32, how: String)? {
        var buf = [CChar](repeating: 0, count: Int(IFNAMSIZ))
        for cand: Int32 in 0...1024 {
            var len = socklen_t(buf.count)
            let ok = buf.withUnsafeMutableBufferPointer { ptr -> Bool in
                guard let base = ptr.baseAddress else { return false }
                return getsockopt(cand, 2, 2, base, &len) == 0
            }
            guard ok else { continue }
            let name = String(cString: buf)
            guard name.hasPrefix("utun") else { continue }
            if interfaceHasIPv4(name: name, ip: ip) {
                return (cand, "utun-ip-\(name)")
            }
        }
        return nil
    }

    /// Keep extension alive when hev cannot own utun; HTTP CONNECT path still works.
    /// Raw TCP apps stay dark until fd/hev is fixed — that is the honest failure mode.
    private func startPacketDrainFallback(reason: String) {
        setTunMode("drain-fallback \(reason) (no L3 tunnel; HTTP proxy only)")
        NSLog("SuperV packet drain fallback reason=%@", reason)
        guard !drainingPackets else { return }
        drainingPackets = true
        drainPacketFlow()
    }

    private func drainPacketFlow() {
        packetFlow.readPackets { [weak self] _, _ in
            self?.drainPacketFlow()
        }
    }

    #endif

    private func resolveIPv4(host: String, completion: @escaping (String?) -> Void) {
        if IPv4Address(host) != nil {
            completion(host)
            return
        }
        DispatchQueue.global().async {
            let ip = ProxyNode.resolveIPv4(host)
            DispatchQueue.main.async { completion(ip) }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        cancelAutomaticProbe()
        statsTimer?.cancel()
        statsTimer = nil
        let wasRunning = tun2socksStarted
        let worker = forwardingWorker
        tun2socksStarted = false
        forwardingWorker = nil
        if wasRunning { Socks5Tunnel.quit() }
        drainingPackets = false
        packetBridge?.stop()
        packetBridge = nil
        dnsHandler?.stop()
        dnsHandler = nil
        stopListeners()
        let memMB = currentMemoryFootprintMB()
        setTunMode(String(format: "stopped reason=%ld mem=%.1f/%.1fMB", reason.rawValue, memMB, peakMemoryMB))
        AppGroup.defaults.set("tunnel stop reason=\(reason.rawValue)", forKey: AppGroup.Key.lastTunnelDiag)
        TrafficLogStore.append(TrafficEvent(host: "-", port: 0, method: "TUNNEL", note: "down \(reason.rawValue)"))
        if let worker {
            // HEV holds process-wide state. Report stopped only after its run function returns,
            // so a rapid reconnect cannot start a second worker against that state.
            worker.notify(queue: .main, execute: completionHandler)
        } else {
            completionHandler()
        }
    }

    private func stopListeners() {
        socksServers.forEach { $0.stop() }
        socksServers.removeAll()
        proxyServer?.stop()
        proxyServer = nil
        bridge = nil
        activeNode = nil
        currentRemoteIP = nil
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let raw = String(data: messageData, encoding: .utf8) ?? ""
        if raw == "trafficMetrics" {
            let stats = Socks5Tunnel.stats
            let counters = TunnelRuntimeCounters.snapshot
            let memMB = currentMemoryFootprintMB()
            let metrics = TunnelTrafficMetrics(
                sessionID: trafficSessionID,
                sampleTime: ProcessInfo.processInfo.systemUptime,
                uploadedBytes: tun2socksStarted ? stats.up.bytes : 0,
                downloadedBytes: tun2socksStarted ? stats.down.bytes : 0,
                connectionCount: counters.accept,
                memoryFootprintMB: memMB,
                peakMemoryMB: peakMemoryMB,
                activeStreams: counters.active,
                routingMode: ruleEngine.mode.rawValue,
                fakeIPCount: fakeIPPool.count
            )
            completionHandler?(try? JSONEncoder().encode(metrics))
            return
        }
        if raw.hasPrefix("setMode:") {
            let modeRaw = String(raw.dropFirst("setMode:".count))
            if let mode = RoutingMode(rawValue: modeRaw) {
                ruleEngine.setMode(mode)
                dnsHandler?.clearCache()
                AppGroup.defaults.set(mode.rawValue, forKey: AppGroup.Key.routingMode)
                AppGroup.defaults.synchronize()
                if let node = activeNode {
                    cancelAutomaticProbe()
                    startAutomaticProbe(node: node)
                }
                completionHandler?(Data("ok".utf8))
            } else {
                completionHandler?(Data("invalid-mode".utf8))
            }
            return
        }
        if raw == "reloadRules" {
            ruleEngine.reloadFromAppGroup()
            dnsHandler?.clearCache()
            completionHandler?(Data("ok".utf8))
            return
        }
        if raw.hasPrefix("probeNode:") {
            let nodeID = String(raw.dropFirst("probeNode:".count))
            guard let data = AppGroup.defaults.data(forKey: AppGroup.Key.nodesJSON),
                  let nodes = try? JSONDecoder().decode([ProxyNode].self, from: data),
                  let node = nodes.first(where: { $0.id == nodeID }) else {
                completionHandler?(Data("-1".utf8))
                return
            }
            Task {
                let ms = await NodeProbe.measureHTTP204(node: node)
                completionHandler?(Data("\(ms)".utf8))
            }
            return
        }
        if raw == "probe" {
            guard let node = activeNode ?? loadSelectedNode() else {
                completionHandler?(try? JSONEncoder().encode(TunnelProbe.Outcome(
                    nodeTCP: "无节点",
                    handshake: "隧道未就绪",
                    localProxy: "隧道未就绪",
                    baidu: "隧道未就绪",
                    google: "隧道未就绪",
                    github: "隧道未就绪",
                    wechat: "隧道未就绪",
                    githubSOCKS: "隧道未就绪",
                    wechatSOCKS: "隧道未就绪",
                    ok: false
                )))
                return
            }
            Task {
                let result = await TunnelProbe.run(
                    node: node,
                    proxyPort: self.proxyPort,
                    socksPort: self.socksProbePort,
                    routingMode: self.ruleEngine.mode
                )
                completionHandler?(try? JSONEncoder().encode(result))
            }
            return
        }
        if raw.hasPrefix("switchNode:") {
            let nodeID = String(raw.dropFirst("switchNode:".count))
            guard let data = AppGroup.defaults.data(forKey: AppGroup.Key.nodesJSON),
                  let nodes = try? JSONDecoder().decode([ProxyNode].self, from: data),
                  let node = nodes.first(where: { $0.id == nodeID }) else {
                completionHandler?(Data("missing-node".utf8))
                return
            }
            activeNode = node
            AppGroup.defaults.set(nodeID, forKey: AppGroup.Key.selectedNodeID)
            AppGroup.defaults.synchronize()
            cancelAutomaticProbe()
            self.resolveIPv4(host: node.server) { [weak self] ip in
                guard let self else {
                    completionHandler?(Data("err".utf8))
                    return
                }
                let dial = ip ?? node.server
                let applyUpstream = {
                    self.proxyServer?.replaceUpstream(node, dialHost: dial)
                    self.bridge?.replaceUpstream(node, dialHost: dial)
                    self.dnsHandler?.setDirectBypassHost(node.server)
                    AppGroup.defaults.set(dial, forKey: "upstreamDialHost")
                    AppGroup.defaults.synchronize()
                    TrafficLogStore.append(TrafficEvent(host: dial, port: node.port, method: "TUNNEL", note: "switch \(node.name)"))
                    self.startAutomaticProbe(node: node)
                    completionHandler?(Data("ok".utf8))
                }
                if let ip, ip != self.currentRemoteIP {
                    let settings = self.buildNetworkSettings(remoteIP: ip)
                    self.setTunnelNetworkSettings(settings) { [weak self] error in
                        if let error {
                            NSLog("SuperV switchNode setTunnelNetworkSettings error: %@", String(describing: error))
                        } else {
                            self?.currentRemoteIP = ip
                        }
                        applyUpstream()
                    }
                } else {
                    applyUpstream()
                }
            }
            return
        }
        completionHandler?(nil)
    }

    private func loadSelectedNode() -> ProxyNode? {
        let selectedID = AppGroup.defaults.string(forKey: AppGroup.Key.selectedNodeID)
        guard let selectedID,
              let data = AppGroup.defaults.data(forKey: AppGroup.Key.nodesJSON),
              let nodes = try? JSONDecoder().decode([ProxyNode].self, from: data) else { return nil }
        return nodes.first(where: { $0.id == selectedID })
    }
}

enum TunnelError: LocalizedError {
    case noNode
    case unresolvedNode
    case internalState
    case packetBridgeFailed

    var errorDescription: String? {
        switch self {
        case .noNode: return "未选择可用节点"
        case .unresolvedNode: return "节点地址未解析，请从 SuperV 连接"
        case .internalState: return "内部状态错误"
        case .packetBridgeFailed: return "无法启动 VPN 数据转发"
        }
    }
}

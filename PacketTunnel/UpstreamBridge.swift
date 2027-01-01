import Foundation
import Network
import ObjectiveC
import Darwin

private var upstreamBridgeFlowKey: UInt8 = 0

/// Shared upstream dialer for HTTP CONNECT and SOCKS5 (tun2socks).
/// SS2022: reply to client first, buffer first payload, then dial (empty hello hangs on strict SS2022 servers).
final class UpstreamBridge {
    private(set) var node: ProxyNode
    private(set) var dialHost: String
    private let queue: DispatchQueue
    private let dialQueue = DispatchQueue(label: "dev.superv.app.bridge.dial", attributes: .concurrent)
    private let localHTTPPort: UInt16
    let ruleEngine: RuleEngine?
    let fakeIPPool: FakeIPPool?

    init(
        node: ProxyNode,
        dialHost: String?,
        queue: DispatchQueue,
        localHTTPPort: UInt16,
        ruleEngine: RuleEngine? = nil,
        fakeIPPool: FakeIPPool? = nil
    ) {
        self.node = node
        self.dialHost = dialHost ?? node.server
        self.queue = queue
        self.localHTTPPort = localHTTPPort
        self.ruleEngine = ruleEngine
        self.fakeIPPool = fakeIPPool
    }

    func replaceUpstream(_ node: ProxyNode, dialHost: String?) {
        queue.async {
            self.node = node
            self.dialHost = dialHost ?? node.server
        }
    }

    /// Client has already been ACKed (HTTP 200 / SOCKS success). Bridge app bytes ↔ upstream.
    func startStream(client: NWConnection, host: String, port: Int, seed: Data) {
        let type = node.type.lowercased()
        switch type {
        case "ss", "shadowsocks":
            if let cipher = node.cipher?.lowercased(), cipher.hasPrefix("2022-blake3-") {
                ss2022CollectAndDial(client: client, host: host, port: port, seed: seed)
            } else {
                ssAEAD(client: client, host: host, port: port, seed: seed)
            }
        case "socks5":
            socks5(client: client, host: host, port: port, seed: seed)
        case "http", "https":
            httpProxy(client: client, host: host, port: port, seed: seed)
        case "trojan":
            trojan(client: client, host: host, port: port, seed: seed)
        case "vless":
            vless(client: client, host: host, port: port, seed: seed)
        default:
            client.cancel()
        }
    }

    /// SOCKS path from hev: client is a connected BSD socket (ownership transferred).
    /// Supports Fake-IP reverse lookup, passive TLS SNI / HTTP Host sniffing, and split routing (PROXY / DIRECT / REJECT).
    func startStream(clientFD: Int32, host: String, port: Int, seed: Data, event: TrafficEvent?) {
        let fakeResolved = fakeIPPool?.lookupDomain(forIP: host)
        let isOrphanFakeIP = (fakeResolved == nil) && FakeIPPool.isFakeIP(host)
        let isRawIP = (fakeResolved == nil) && (RuleEngine.parseIPv4(host) != nil)

        // When ruleEngine is active and the destination is a raw IP (typical L3 TUN flow, or
        // an orphaned Fake-IP from an OS cache entry), wait for the complete TLS ClientHello
        // (including multi-segment post-quantum X25519MLKEM768) to recover SNI / HTTP Host.
        if ruleEngine != nil, isRawIP {
            let fl = fcntl(clientFD, F_GETFL, 0)
            _ = fcntl(clientFD, F_SETFL, fl | O_NONBLOCK)
            let collector = FirstPayloadCollector(
                clientFD: clientFD, seed: seed, queue: queue, timeoutSeconds: 1.5, waitForTLSClientHello: true
            ) { [weak self] initialPayload in
                guard let self else { Darwin.close(clientFD); return }
                let sniffed = SNISniffer.extractHost(from: initialPayload)
                if isOrphanFakeIP && sniffed == nil {
                    // Never dial a non-routable orphaned Fake-IP (198.18.x.y) if SNI could not be recovered.
                    Darwin.close(clientFD)
                    return
                }
                let effectiveHost = sniffed ?? host
                self.dispatchFDWithRules(
                    clientFD: clientFD,
                    effectiveHost: effectiveHost,
                    rawIP: isOrphanFakeIP ? nil : host,
                    port: port,
                    seed: initialPayload,
                    event: event
                )
            }
            collector.start()
            return
        }

        let effectiveHost = fakeResolved ?? host
        dispatchFDWithRules(
            clientFD: clientFD,
            effectiveHost: effectiveHost,
            rawIP: fakeResolved != nil ? nil : (RuleEngine.parseIPv4(host) != nil ? host : nil),
            port: port,
            seed: seed,
            event: event
        )
    }

    private func dispatchFDWithRules(
        clientFD: Int32,
        effectiveHost: String,
        rawIP: String?,
        port: Int,
        seed: Data,
        event: TrafficEvent?
    ) {
        let decision = ruleEngine?.evaluate(host: effectiveHost, port: port, ip: rawIP)
        let enrichedEvent = event?.resolved(
            host: effectiveHost,
            rule: decision?.matchedRule,
            action: decision?.action.rawValue ?? "PROXY",
            nodeName: (decision?.action ?? .proxy) == .proxy ? node.name : nil
        )
        if let enrichedEvent, decision != nil || effectiveHost != event?.host {
            TrafficLogStore.append(enrichedEvent)
        }

        if decision?.action == .reject {
            Darwin.close(clientFD)
            return
        }
        if decision?.action == .direct {
            directFD(
                clientFD: clientFD,
                host: effectiveHost,
                rawIP: rawIP,
                port: port,
                seed: seed,
                event: enrichedEvent
            )
            return
        }

        let type = node.type.lowercased()
        if (type == "ss" || type == "shadowsocks"),
           node.cipher?.lowercased().hasPrefix("2022-blake3-") == true {
            ss2022CollectAndDialFD(clientFD: clientFD, host: effectiveHost, port: port, seed: seed, event: enrichedEvent)
        } else if type == "socks5", node.username == nil, node.password == nil {
            socks5FD(clientFD: clientFD, host: effectiveHost, port: port, seed: seed)
        } else {
            forwardThroughLocalHTTP(clientFD: clientFD, host: effectiveHost, port: port, seed: seed)
        }
    }

    /// Direct TCP outbound for RuleAction.direct flows from L3 TUN.
    /// Uses Network.framework (exempt from NEPacketTunnel utun, preventing hairpin loops),
    /// preserves rawIP (preventing DoH DNS recursion), and runs fully non-blocking on `queue`.
    private func directFD(clientFD: Int32, host: String, rawIP: String?, port: Int, seed: Data, event: TrafficEvent?) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else {
            Darwin.close(clientFD)
            return
        }
        let targetHost = (rawIP?.isEmpty == false) ? rawIP! : host
        guard !targetHost.isEmpty else {
            Darwin.close(clientFD)
            return
        }
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(targetHost), port: nwPort)
        let start = Date()
        dialEndpoint(
            endpoint,
            makeParams: { self.tcpParams(interface: $0) },
            onReady: { [weak self] remote in
                guard let self else { Darwin.close(clientFD); remote.cancel(); return }
                let hsMs = Int(Date().timeIntervalSince(start) * 1000)
                let resolvedEvent = event?.resolved(handshakeMs: hsMs)
                if let resolvedEvent {
                    TrafficLogStore.append(resolvedEvent)
                }
                let flow = FDPlainFlow(
                    clientFD: clientFD,
                    remote: remote,
                    queue: self.queue,
                    event: resolvedEvent
                )
                flow.start(seed: seed)
            },
            onFail: { _ in
                Darwin.close(clientFD)
            }
        )
    }

    /// Reuse the HTTP listener's authenticated SOCKS, HTTP(S), and legacy SS paths.
    private func forwardThroughLocalHTTP(clientFD: Int32, host: String, port: Int, seed: Data) {
        guard !host.isEmpty, !host.contains(where: { $0.isWhitespace || $0.isNewline }) else {
            close(clientFD)
            return
        }
        let fl = fcntl(clientFD, F_GETFL, 0)
        _ = fcntl(clientFD, F_SETFL, fl & ~O_NONBLOCK)
        let httpPort = localHTTPPort
        dialQueue.async { [weak self] in
            guard let self else { close(clientFD); return }
            let remote = PosixTCP(queue: self.queue)
            do {
                try remote.connect(host: "127.0.0.1", port: httpPort, timeoutSeconds: 3)
            } catch {
                close(clientFD)
                return
            }
            let authority = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            let request = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\nX-SuperV-Internal: 1\r\n\r\n"
            func fail() {
                remote.closeSync()
                close(clientFD)
            }
            remote.send(Data(request.utf8)) { error in
                guard error == nil else { fail(); return }
                self.readLocalCONNECT(remote, buffer: Data()) { payload in
                    guard let payload else { fail(); return }
                    if !payload.isEmpty, (try? Self.writeToSocket(clientFD, payload)) == nil {
                        fail()
                        return
                    }
                    if seed.isEmpty {
                        self.pipeFD(clientFD: clientFD, remote: remote)
                    } else {
                        remote.send(seed) { error in
                            guard error == nil else { fail(); return }
                            self.pipeFD(clientFD: clientFD, remote: remote)
                        }
                    }
                }
            }
        }
    }

    private func readLocalCONNECT(_ remote: PosixTCP, buffer: Data, completion: @escaping (Data?) -> Void) {
        remote.recvFirst(timeoutSeconds: 8) { result in
            guard case .success(let chunk) = result else { completion(nil); return }
            let response = buffer + chunk
            if let separator = response.range(of: Data([13, 10, 13, 10])) {
                let headers = String(decoding: response[..<separator.lowerBound], as: UTF8.self)
                let code = headers.components(separatedBy: "\r\n").first?.split(separator: " ").dropFirst().first
                completion(code == "200" ? Data(response[separator.upperBound...]) : nil)
            } else if response.count < 16 * 1024 {
                self.readLocalCONNECT(remote, buffer: response, completion: completion)
            } else {
                completion(nil)
            }
        }
    }

    /// hev → LocalSOCKS5 → upstream SOCKS5 node (BSD sockets both sides).
    private func socks5FD(clientFD: Int32, host: String, port: Int, seed: Data) {
        let fl = fcntl(clientFD, F_GETFL, 0)
        _ = fcntl(clientFD, F_SETFL, fl & ~O_NONBLOCK)
        let targetDialHost = dialHost
        let targetNodePort = UInt16(node.port)
        dialQueue.async { [weak self] in
            guard let self else { close(clientFD); return }
            let tcp = PosixTCP(queue: self.queue)
            do {
                try tcp.connect(host: targetDialHost, port: targetNodePort, timeoutSeconds: 8)
            } catch {
                NSLog("SuperV socks5FD dial fail %@", String(describing: error))
                close(clientFD)
                return
            }
            tcp.send(Data([0x05, 0x01, 0x00])) { [weak self] err in
                guard let self else { close(clientFD); return }
                if err != nil { tcp.closeSync(); close(clientFD); return }
                self.socks5ReadExact(tcp: tcp, min: 2, timeout: 5) { greet in
                    guard let greet, greet.count >= 2, greet[0] == 0x05 else {
                        tcp.closeSync(); close(clientFD); return
                    }
                    var req = Data([0x05, 0x01, 0x00])
                    req.append(ShadowsocksAEAD.encodeAddress(host: host, port: port))
                    tcp.send(req) { err in
                        if err != nil { tcp.closeSync(); close(clientFD); return }
                        // Full SOCKS5 reply: VER REP RSV ATYP + bind addr + port. Must drain
                        // before piping or leftover reply bytes poison the TLS ClientHello.
                        self.socks5ReadReply(tcp: tcp, timeout: 8) { ok, leftover in
                            guard ok else { tcp.closeSync(); close(clientFD); return }
                            var first = seed
                            if let leftover, !leftover.isEmpty { first.append(leftover) }
                            if !first.isEmpty {
                                tcp.send(first) { _ in
                                    self.pipeFD(clientFD: clientFD, remote: tcp)
                                }
                            } else {
                                self.pipeFD(clientFD: clientFD, remote: tcp)
                            }
                        }
                    }
                }
            }
        }
    }

    private func socks5ReadExact(tcp: PosixTCP, min: Int, timeout: Int, done: @escaping (Data?) -> Void) {
        var buf = Data()
        func loop() {
            if buf.count >= min { done(buf); return }
            tcp.recvFirst(timeoutSeconds: timeout) { result in
                switch result {
                case .failure:
                    done(nil)
                case .success(let chunk):
                    buf.append(chunk)
                    if buf.count >= min { done(buf) } else { loop() }
                }
            }
        }
        loop()
    }

    private func socks5ReadReply(tcp: PosixTCP, timeout: Int, done: @escaping (Bool, Data?) -> Void) {
        var buf = Data()
        func need() -> Int? {
            guard buf.count >= 4 else { return 4 }
            guard buf[0] == 0x05, buf[1] == 0x00 else { return nil }
            switch buf[3] {
            case 0x01: return 10
            case 0x03:
                guard buf.count >= 5 else { return 5 }
                return 5 + Int(buf[4]) + 2
            case 0x04: return 22
            default: return nil
            }
        }
        func loop() {
            guard let n = need() else { done(false, nil); return }
            if buf.count >= n {
                let extra = buf.count > n ? Data(buf[n...]) : nil
                done(true, extra)
                return
            }
            tcp.recvFirst(timeoutSeconds: timeout) { result in
                switch result {
                case .failure:
                    done(false, nil)
                case .success(let chunk):
                    buf.append(chunk)
                    loop()
                }
            }
        }
        loop()
    }

    private func pipeFD(clientFD: Int32, remote: PosixTCP, event: TrafficEvent? = nil, initialBytesOut: Int = 0) {
        let fl = fcntl(clientFD, F_GETFL, 0)
        _ = fcntl(clientFD, F_SETFL, fl & ~O_NONBLOCK)
        let lock = NSLock()
        var closed = false
        var bytesIn = 0
        var bytesOut = initialBytesOut
        TunnelRuntimeCounters.incrementActiveStreams()
        func shutdown() {
            lock.lock()
            guard !closed else { lock.unlock(); return }
            closed = true
            let finalIn = bytesIn
            let finalOut = bytesOut
            lock.unlock()
            TunnelRuntimeCounters.decrementActiveStreams()
            if let event {
                TrafficLogStore.append(event.completed(bytesIn: finalIn, bytesOut: finalOut))
            }
            remote.closeSync()
            Darwin.close(clientFD)
        }
        // clientFD → remote
        DispatchQueue.global(qos: .userInitiated).async {
            var buf = [UInt8](repeating: 0, count: 32 * 1024)
            while true {
                lock.lock(); let done = closed; lock.unlock()
                if done { return }
                var pfd = pollfd(fd: clientFD, events: Int16(POLLIN | POLLERR | POLLHUP), revents: 0)
                let pr = poll(&pfd, 1, 500)
                if pr < 0 { if errno == EINTR { continue }; break }
                if pr == 0 { continue }
                let n = read(clientFD, &buf, buf.count)
                if n <= 0 { break }
                let chunk = Data(buf[0..<n])
                let sem = DispatchSemaphore(value: 0)
                var sendErr: Error?
                remote.send(chunk) { err in sendErr = err; sem.signal() }
                sem.wait()
                if sendErr != nil { break }
                lock.lock(); bytesOut += n; lock.unlock()
            }
            shutdown()
        }
        // remote → clientFD
        remote.startReceive { data, isComplete, error in
            if let data, !data.isEmpty {
                if (try? Self.writeToSocket(clientFD, data)) == nil {
                    shutdown()
                    return
                }
                lock.lock(); bytesIn += data.count; lock.unlock()
            }
            if isComplete || error != nil {
                shutdown()
            }
        }
    }

    private static func writeToSocket(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { bytes in
            guard let base = bytes.baseAddress else { return }
            var offset = 0
            while offset < bytes.count {
                let written = Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                        let pr = poll(&pfd, 1, 5000)
                        if pr > 0 { continue }
                        throw POSIXError(.ETIMEDOUT)
                    }
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                guard written > 0 else { throw POSIXError(.EIO) }
                offset += written
            }
        }
    }

    private func ss2022CollectAndDialFD(clientFD: Int32, host: String, port: Int, seed: Data, event: TrafficEvent?) {
        guard let cipherName = node.cipher,
              let method = Shadowsocks2022.Method(name: cipherName),
              let password = node.password else {
            close(clientFD); return
        }
        let fl = fcntl(clientFD, F_GETFL, 0)
        _ = fcntl(clientFD, F_SETFL, fl | O_NONBLOCK)

        let collector = FirstPayloadCollector(
            clientFD: clientFD, seed: seed, queue: queue, timeoutSeconds: 5.0
        ) { [weak self] initialPayload in
            guard let self else { close(clientFD); return }
            guard !initialPayload.isEmpty else {
                close(clientFD)
                return
            }
            do {
                let session = try Shadowsocks2022.beginClient(
                    method: method, password: password, host: host, port: port, initialPayload: initialPayload
                )
                self.dialRemote(onReady: { [weak self] remote in
                    guard let self else { close(clientFD); remote.cancel(); return }
                    let flow = FDSSFlow(
                        clientFD: clientFD, remote: remote, encryptor: session.encryptor,
                        reader: Shadowsocks2022.ServerReader(
                            method: method, userPSK: session.userPSK, requestSalt: session.requestSalt
                        ),
                        dialHost: self.dialHost, queue: self.queue, event: event
                    )
                    flow.start(hello: session.wirePrefix, initialPayloadBytes: initialPayload.count)
                }, onFail: { msg in
                    AppGroup.defaults.set(msg, forKey: AppGroup.Key.lastTunnelDiag)
                    close(clientFD)
                })
            } catch {
                close(clientFD)
            }
        }
        collector.start()
    }

    /// Event-driven collector for the initial app payload (e.g. TLS ClientHello) using
    /// DispatchSourceRead + timer on the shared queue — zero blocked worker threads.
    /// When `waitForTLSClientHello` is enabled, buffers across TCP segments until either SNI is
    /// extracted or the full TLS handshake record arrives (crucial for iOS 18+/26+ post-quantum
    /// X25519MLKEM768 ClientHellos exceeding a single 1500-byte MTU segment).
    private final class FirstPayloadCollector {
        private let clientFD: Int32
        private let queue: DispatchQueue
        private let timeoutSeconds: TimeInterval
        private let waitForTLSClientHello: Bool
        private var buffer: Data
        private var completion: ((Data) -> Void)?
        private var readSource: DispatchSourceRead?
        private var timer: DispatchSourceTimer?
        private var retainedSelf: FirstPayloadCollector?
        private var finished = false
        private var armedShortContinuation = false

        private static let maxCollectedBytes = 16 * 1024

        init(clientFD: Int32, seed: Data, queue: DispatchQueue, timeoutSeconds: TimeInterval,
             waitForTLSClientHello: Bool = false,
             completion: @escaping (Data) -> Void) {
            self.clientFD = clientFD
            self.buffer = seed
            self.queue = queue
            self.timeoutSeconds = timeoutSeconds
            self.waitForTLSClientHello = waitForTLSClientHello
            self.completion = completion
        }

        private func isReadyToFinish() -> Bool {
            if buffer.count >= Self.maxCollectedBytes { return true }
            guard waitForTLSClientHello else {
                return buffer.count >= 16
            }
            guard !buffer.isEmpty else { return false }
            let first = buffer[buffer.startIndex]
            if first == 0x16 {
                // Fast-exit with 0ms added latency as soon as SNI is decoded.
                if SNISniffer.extractTLSSNI(from: buffer) != nil { return true }
                guard buffer.count >= 5 else { return false }
                let b1 = buffer[buffer.startIndex + 1]
                guard b1 == 0x03 else { return buffer.count >= 16 }
                let recordLen = (Int(buffer[buffer.startIndex + 3]) << 8) | Int(buffer[buffer.startIndex + 4])
                let expected = min(5 + recordLen, Self.maxCollectedBytes)
                return buffer.count >= expected
            }
            return buffer.count >= 16
        }

        func start() {
            queue.async {
                self.retainedSelf = self
                if self.isReadyToFinish() {
                    self.completeImmediately()
                    return
                }
                // Try an immediate non-blocking read before arming kqueue.
                self.drainAvailable()
                if self.finished { return }

                let source = DispatchSource.makeReadSource(fileDescriptor: self.clientFD, queue: self.queue)
                source.setEventHandler { [weak self] in
                    self?.drainAvailable()
                }
                source.setCancelHandler { [weak self] in
                    guard let self else { return }
                    let payload = self.buffer
                    let cb = self.completion
                    self.completion = nil
                    self.readSource = nil
                    self.retainedSelf = nil
                    cb?(payload)
                }
                self.readSource = source
                source.resume()

                let timer = DispatchSource.makeTimerSource(queue: self.queue)
                let initialDelay = (!self.buffer.isEmpty && self.waitForTLSClientHello)
                    ? min(self.timeoutSeconds, 0.35) : self.timeoutSeconds
                if !self.buffer.isEmpty && self.waitForTLSClientHello {
                    self.armedShortContinuation = true
                }
                timer.schedule(deadline: .now() + initialDelay)
                timer.setEventHandler { [weak self] in
                    self?.finishAndCancelSource()
                }
                self.timer = timer
                timer.resume()
            }
        }

        private func drainAvailable() {
            guard !finished else { return }
            var tmp = [UInt8](repeating: 0, count: 16 * 1024)
            while !isReadyToFinish() {
                let remaining = Self.maxCollectedBytes - buffer.count
                guard remaining > 0 else { break }
                let n = Darwin.read(clientFD, &tmp, min(tmp.count, remaining))
                if n > 0 {
                    buffer.append(contentsOf: tmp[0..<n])
                } else if n == 0 {
                    finishAndCancelSource()
                    return
                } else if errno == EINTR {
                    continue
                } else if errno == EAGAIN || errno == EWOULDBLOCK {
                    // Once we have initial TLS bytes, tighten the timer so a non-TLS binary
                    // protocol starting with 0x16 0x03 never stalls beyond 350 ms.
                    if waitForTLSClientHello, !buffer.isEmpty, !armedShortContinuation, let timer {
                        armedShortContinuation = true
                        timer.schedule(deadline: .now() + min(timeoutSeconds, 0.35))
                    }
                    return
                } else {
                    buffer.removeAll(keepingCapacity: false)
                    finishAndCancelSource()
                    return
                }
            }
            finishAndCancelSource()
        }

        private func completeImmediately() {
            guard !finished else { return }
            finished = true
            let payload = buffer
            let cb = completion
            completion = nil
            retainedSelf = nil
            cb?(payload)
        }

        private func finishAndCancelSource() {
            guard !finished else { return }
            finished = true
            timer?.cancel()
            timer = nil
            if let source = readSource {
                source.cancel()
            } else {
                let payload = buffer
                let cb = completion
                completion = nil
                retainedSelf = nil
                cb?(payload)
            }
        }
    }

    /// Event-driven SS2022 pipe: non-blocking BSD client fd ↔ NW upstream on the shared queue.
    /// Zero dedicated queues/threads per connection, with bidirectional backpressure so slow peers
    /// never accumulate unbounded memory or stall the shared queue.
    private final class FDSSFlow {
        private enum Phase { case handshake, piping, closed }

        private let clientFD: Int32
        private let remote: NWConnection
        private let encryptor: Shadowsocks2022.AEAD
        private let reader: Shadowsocks2022.ServerReader
        private let dialHost: String
        private let queue: DispatchQueue
        private let event: TrafficEvent?
        private var phase: Phase = .handshake
        private var bytesIn = 0
        private var bytesOut = 0

        private var retainedSelf: FDSSFlow?
        private var handshakeTimer: DispatchSourceTimer?
        private var readSource: DispatchSourceRead?
        private var writeSource: DispatchSourceWrite?
        private var readSuspended = false
        private var writeSuspended = false
        private var sendingToRemote = false
        private var pendingClientWrite = Data()
        private var pendingClientOffset = 0
        private var pendingRemoteComplete = false
        private var pendingSourceCancels = 0

        init(clientFD: Int32, remote: NWConnection, encryptor: Shadowsocks2022.AEAD,
             reader: Shadowsocks2022.ServerReader, dialHost: String, queue: DispatchQueue, event: TrafficEvent?) {
            self.clientFD = clientFD
            self.remote = remote
            self.encryptor = encryptor
            self.reader = reader
            self.dialHost = dialHost
            self.queue = queue
            self.event = event
        }

        private func finish(_ diagnostic: String? = nil) {
            guard phase != .closed else { return }
            phase = .closed
            TunnelRuntimeCounters.decrementActiveStreams()
            handshakeTimer?.cancel()
            handshakeTimer = nil
            pendingClientWrite.removeAll(keepingCapacity: false)
            pendingClientOffset = 0

            if let event {
                TrafficLogStore.append(event.completed(bytesIn: bytesIn, bytesOut: bytesOut))
            }
            if let diagnostic {
                AppGroup.defaults.set(diagnostic, forKey: AppGroup.Key.lastTunnelDiag)
            }
            remote.stateUpdateHandler = nil
            remote.cancel()

            let hasSources = (readSource != nil) || (writeSource != nil)
            if hasSources {
                if let rs = readSource {
                    readSource = nil
                    if readSuspended {
                        readSuspended = false
                        rs.resume()
                    }
                    rs.cancel()
                }
                if let ws = writeSource {
                    writeSource = nil
                    if writeSuspended {
                        writeSuspended = false
                        ws.resume()
                    }
                    ws.cancel()
                }
            } else {
                Darwin.close(clientFD)
                retainedSelf = nil
            }
        }

        private func onSourceCancelled() {
            pendingSourceCancels -= 1
            if pendingSourceCancels <= 0 {
                Darwin.close(clientFD)
                retainedSelf = nil
            }
        }

        private func setupClientSources() {
            let fl = fcntl(clientFD, F_GETFL, 0)
            _ = fcntl(clientFD, F_SETFL, fl | O_NONBLOCK)

            pendingSourceCancels = 2

            let rs = DispatchSource.makeReadSource(fileDescriptor: clientFD, queue: queue)
            rs.setEventHandler { [weak self] in self?.handleClientReadable() }
            rs.setCancelHandler { [weak self] in self?.onSourceCancelled() }
            readSource = rs
            readSuspended = true

            let ws = DispatchSource.makeWriteSource(fileDescriptor: clientFD, queue: queue)
            ws.setEventHandler { [weak self] in self?.handleClientWritable() }
            ws.setCancelHandler { [weak self] in self?.onSourceCancelled() }
            writeSource = ws
            writeSuspended = true
        }

        private func resumeRead() {
            guard let rs = readSource, readSuspended, phase == .piping else { return }
            readSuspended = false
            rs.resume()
        }

        private func suspendRead() {
            guard let rs = readSource, !readSuspended else { return }
            readSuspended = true
            rs.suspend()
        }

        private func resumeWrite() {
            guard let ws = writeSource, writeSuspended, phase != .closed else { return }
            writeSuspended = false
            ws.resume()
        }

        private func suspendWrite() {
            guard let ws = writeSource, !writeSuspended else { return }
            writeSuspended = true
            ws.suspend()
        }

        func start(hello: Data, initialPayloadBytes: Int) {
            retainedSelf = self
            TunnelRuntimeCounters.incrementActiveStreams()
            setupClientSources()

            remote.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed(let error): self?.finish("bridge ss2022 fd connection \(error)")
                case .cancelled: self?.finish()
                default: break
                }
            }
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + 15)
            timer.setEventHandler { [weak self] in
                guard let self, self.phase == .handshake else { return }
                self.finish("bridge ss2022 fd hs timeout dial=\(self.dialHost)")
            }
            handshakeTimer = timer
            timer.resume()

            remote.send(content: hello, completion: .contentProcessed { [weak self] error in
                guard let self, self.phase != .closed else { return }
                if let error { self.finish("bridge ss2022 fd send \(error)"); return }
                self.bytesOut += initialPayloadBytes
                self.pumpRemote()
            })
        }

        private func pumpRemote() {
            guard phase != .closed else { return }
            remote.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { [weak self] data, _, isComplete, error in
                guard let self, self.phase != .closed else { return }
                if let error { self.finish("bridge ss2022 fd recv \(error)"); return }
                do {
                    var plain = Data()
                    if let data, !data.isEmpty {
                        if self.phase == .handshake {
                            var handshakeComplete = false
                            plain = try self.reader.feed(data, handshakeComplete: &handshakeComplete)
                            if handshakeComplete {
                                self.phase = .piping
                                self.handshakeTimer?.cancel()
                                self.handshakeTimer = nil
                                self.resumeRead()
                            }
                        } else {
                            plain = try self.reader.feed(data)
                        }
                    }

                    if !plain.isEmpty {
                        self.enqueueClientWrite(plain, remoteComplete: isComplete)
                    } else if isComplete {
                        self.finish(self.phase == .handshake ? "bridge ss2022 fd incomplete handshake" : nil)
                    } else {
                        self.pumpRemote()
                    }
                } catch {
                    self.finish("bridge ss2022 fd response \(error)")
                }
            }
        }

        private func enqueueClientWrite(_ data: Data, remoteComplete: Bool) {
            pendingRemoteComplete = remoteComplete
            if !pendingClientWrite.isEmpty {
                pendingClientWrite.append(data)
                resumeWrite()
                return
            }

            // Fast path: non-blocking write directly to clientFD.
            var offset = 0
            let result = data.withUnsafeBytes { bytes -> Int32 in
                guard let base = bytes.baseAddress else { return 0 }
                while offset < bytes.count {
                    let written = Darwin.write(clientFD, base.advanced(by: offset), bytes.count - offset)
                    if written > 0 {
                        offset += written
                    } else if written < 0 && errno == EINTR {
                        continue
                    } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                        return EAGAIN
                    } else {
                        return errno == 0 ? EIO : errno
                    }
                }
                return 0
            }
            bytesIn += offset

            if result == 0 {
                if remoteComplete {
                    finish(phase == .handshake ? "bridge ss2022 fd incomplete handshake" : nil)
                } else {
                    pumpRemote()
                }
            } else if result == EAGAIN {
                pendingClientWrite = Data(data.dropFirst(offset))
                pendingClientOffset = 0
                // Pause remote.receive until clientFD drains (backpressure).
                resumeWrite()
            } else {
                finish()
            }
        }

        private func handleClientWritable() {
            guard phase != .closed else { return }
            guard pendingClientOffset < pendingClientWrite.count else {
                pendingClientWrite.removeAll(keepingCapacity: false)
                pendingClientOffset = 0
                suspendWrite()
                if pendingRemoteComplete {
                    finish(phase == .handshake ? "bridge ss2022 fd incomplete handshake" : nil)
                } else {
                    pumpRemote()
                }
                return
            }

            let count = pendingClientWrite.count
            var offset = pendingClientOffset
            let result = pendingClientWrite.withUnsafeBytes { bytes -> Int32 in
                guard let base = bytes.baseAddress else { return 0 }
                while offset < count {
                    let written = Darwin.write(clientFD, base.advanced(by: offset), count - offset)
                    if written > 0 {
                        offset += written
                    } else if written < 0 && errno == EINTR {
                        continue
                    } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                        return EAGAIN
                    } else {
                        return errno == 0 ? EIO : errno
                    }
                }
                return 0
            }
            bytesIn += (offset - pendingClientOffset)
            pendingClientOffset = offset

            if result == 0 {
                pendingClientWrite.removeAll(keepingCapacity: false)
                pendingClientOffset = 0
                suspendWrite()
                if pendingRemoteComplete {
                    finish(phase == .handshake ? "bridge ss2022 fd incomplete handshake" : nil)
                } else {
                    pumpRemote()
                }
            } else if result == EAGAIN {
                if pendingClientOffset > 32 * 1024 {
                    pendingClientWrite = Data(pendingClientWrite.dropFirst(pendingClientOffset))
                    pendingClientOffset = 0
                }
            } else {
                finish()
            }
        }

        private func handleClientReadable() {
            guard phase == .piping, !sendingToRemote else { return }
            var buffer = [UInt8](repeating: 0, count: 16 * 1024)
            var count: Int
            repeat {
                count = Darwin.read(clientFD, &buffer, buffer.count)
            } while count < 0 && errno == EINTR

            if count > 0 {
                let data = Data(buffer[0..<count])
                sendingToRemote = true
                suspendRead()
                do {
                    let sealed = try Shadowsocks2022.sealChunks(encryptor, data)
                    remote.send(content: sealed, completion: .contentProcessed { [weak self] error in
                        guard let self, self.phase == .piping else { return }
                        self.sendingToRemote = false
                        if let error {
                            self.finish("bridge ss2022 fd send \(error)")
                        } else {
                            self.bytesOut += data.count
                            self.resumeRead()
                        }
                    })
                } catch {
                    finish("bridge ss2022 fd seal \(error)")
                }
            } else if count == 0 {
                finish()
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else {
                finish()
            }
        }
    }

    /// Event-driven raw TCP pipe: non-blocking BSD client fd ↔ NWConnection on the shared queue.
    /// Used by direct L3 flows so NEPacketTunnel outbound sockets bypass utun with zero blocked threads.
    private final class FDPlainFlow {
        private let clientFD: Int32
        private let remote: NWConnection
        private let queue: DispatchQueue
        private let event: TrafficEvent?
        private var closed = false
        private var bytesIn = 0
        private var bytesOut = 0

        private var retainedSelf: FDPlainFlow?
        private var readSource: DispatchSourceRead?
        private var writeSource: DispatchSourceWrite?
        private var readSuspended = false
        private var writeSuspended = false
        private var sendingToRemote = false
        private var pendingClientWrite = Data()
        private var pendingClientOffset = 0
        private var pendingRemoteComplete = false
        private var pendingSourceCancels = 0

        init(clientFD: Int32, remote: NWConnection, queue: DispatchQueue, event: TrafficEvent?) {
            self.clientFD = clientFD
            self.remote = remote
            self.queue = queue
            self.event = event
        }

        func start(seed: Data) {
            retainedSelf = self
            TunnelRuntimeCounters.incrementActiveStreams()
            setupClientSources()

            remote.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed, .cancelled:
                    self?.finish()
                default:
                    break
                }
            }

            if seed.isEmpty {
                resumeRead()
                pumpRemote()
            } else {
                sendingToRemote = true
                remote.send(content: seed, completion: .contentProcessed { [weak self] error in
                    guard let self, !self.closed else { return }
                    self.sendingToRemote = false
                    if error != nil {
                        self.finish()
                        return
                    }
                    self.bytesOut += seed.count
                    self.resumeRead()
                    self.pumpRemote()
                })
            }
        }

        private func finish() {
            guard !closed else { return }
            closed = true
            TunnelRuntimeCounters.decrementActiveStreams()
            pendingClientWrite.removeAll(keepingCapacity: false)
            pendingClientOffset = 0
            if let event {
                TrafficLogStore.append(event.completed(bytesIn: bytesIn, bytesOut: bytesOut))
            }
            remote.stateUpdateHandler = nil
            remote.cancel()

            if readSource != nil || writeSource != nil {
                if let rs = readSource {
                    readSource = nil
                    if readSuspended { readSuspended = false; rs.resume() }
                    rs.cancel()
                }
                if let ws = writeSource {
                    writeSource = nil
                    if writeSuspended { writeSuspended = false; ws.resume() }
                    ws.cancel()
                }
            } else {
                Darwin.close(clientFD)
                retainedSelf = nil
            }
        }

        private func onSourceCancelled() {
            pendingSourceCancels -= 1
            if pendingSourceCancels <= 0 {
                Darwin.close(clientFD)
                retainedSelf = nil
            }
        }

        private func setupClientSources() {
            let fl = fcntl(clientFD, F_GETFL, 0)
            _ = fcntl(clientFD, F_SETFL, fl | O_NONBLOCK)
            pendingSourceCancels = 2

            let rs = DispatchSource.makeReadSource(fileDescriptor: clientFD, queue: queue)
            rs.setEventHandler { [weak self] in self?.handleClientReadable() }
            rs.setCancelHandler { [weak self] in self?.onSourceCancelled() }
            readSource = rs
            readSuspended = true

            let ws = DispatchSource.makeWriteSource(fileDescriptor: clientFD, queue: queue)
            ws.setEventHandler { [weak self] in self?.handleClientWritable() }
            ws.setCancelHandler { [weak self] in self?.onSourceCancelled() }
            writeSource = ws
            writeSuspended = true
        }

        private func resumeRead() {
            guard let rs = readSource, readSuspended, !closed else { return }
            readSuspended = false
            rs.resume()
        }

        private func suspendRead() {
            guard let rs = readSource, !readSuspended else { return }
            readSuspended = true
            rs.suspend()
        }

        private func resumeWrite() {
            guard let ws = writeSource, writeSuspended, !closed else { return }
            writeSuspended = false
            ws.resume()
        }

        private func suspendWrite() {
            guard let ws = writeSource, !writeSuspended else { return }
            writeSuspended = true
            ws.suspend()
        }

        private func pumpRemote() {
            guard !closed else { return }
            remote.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { [weak self] data, _, isComplete, error in
                guard let self, !self.closed else { return }
                if error != nil { self.finish(); return }
                if let data, !data.isEmpty {
                    self.enqueueClientWrite(data, remoteComplete: isComplete)
                } else if isComplete {
                    self.finish()
                } else {
                    self.pumpRemote()
                }
            }
        }

        private func enqueueClientWrite(_ data: Data, remoteComplete: Bool) {
            pendingRemoteComplete = remoteComplete
            if !pendingClientWrite.isEmpty {
                pendingClientWrite.append(data)
                resumeWrite()
                return
            }
            var offset = 0
            let result = data.withUnsafeBytes { bytes -> Int32 in
                guard let base = bytes.baseAddress else { return 0 }
                while offset < bytes.count {
                    let written = Darwin.write(clientFD, base.advanced(by: offset), bytes.count - offset)
                    if written > 0 {
                        offset += written
                    } else if written < 0 && errno == EINTR {
                        continue
                    } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                        return EAGAIN
                    } else {
                        return errno == 0 ? EIO : errno
                    }
                }
                return 0
            }
            bytesIn += offset

            if result == 0 {
                if remoteComplete { finish() } else { pumpRemote() }
            } else if result == EAGAIN {
                pendingClientWrite = Data(data.dropFirst(offset))
                pendingClientOffset = 0
                resumeWrite()
            } else {
                finish()
            }
        }

        private func handleClientWritable() {
            guard !closed else { return }
            guard pendingClientOffset < pendingClientWrite.count else {
                pendingClientWrite.removeAll(keepingCapacity: false)
                pendingClientOffset = 0
                suspendWrite()
                if pendingRemoteComplete { finish() } else { pumpRemote() }
                return
            }
            let count = pendingClientWrite.count
            var offset = pendingClientOffset
            let result = pendingClientWrite.withUnsafeBytes { bytes -> Int32 in
                guard let base = bytes.baseAddress else { return 0 }
                while offset < count {
                    let written = Darwin.write(clientFD, base.advanced(by: offset), count - offset)
                    if written > 0 {
                        offset += written
                    } else if written < 0 && errno == EINTR {
                        continue
                    } else if written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                        return EAGAIN
                    } else {
                        return errno == 0 ? EIO : errno
                    }
                }
                return 0
            }
            bytesIn += (offset - pendingClientOffset)
            pendingClientOffset = offset

            if result == 0 {
                pendingClientWrite.removeAll(keepingCapacity: false)
                pendingClientOffset = 0
                suspendWrite()
                if pendingRemoteComplete { finish() } else { pumpRemote() }
            } else if result == EAGAIN {
                if pendingClientOffset > 32 * 1024 {
                    pendingClientWrite = Data(pendingClientWrite.dropFirst(pendingClientOffset))
                    pendingClientOffset = 0
                }
            } else {
                finish()
            }
        }

        private func handleClientReadable() {
            guard !closed, !sendingToRemote else { return }
            var buffer = [UInt8](repeating: 0, count: 16 * 1024)
            var count: Int
            repeat {
                count = Darwin.read(clientFD, &buffer, buffer.count)
            } while count < 0 && errno == EINTR

            if count > 0 {
                let data = Data(buffer[0..<count])
                sendingToRemote = true
                suspendRead()
                remote.send(content: data, completion: .contentProcessed { [weak self] error in
                    guard let self, !self.closed else { return }
                    self.sendingToRemote = false
                    if error != nil {
                        self.finish()
                    } else {
                        self.bytesOut += data.count
                        self.resumeRead()
                    }
                })
            } else if count == 0 {
                finish()
            } else if errno == EAGAIN || errno == EWOULDBLOCK {
                return
            } else {
                finish()
            }
        }
    }

    private func endpoint() -> NWEndpoint {
        NWEndpoint.hostPort(
            host: NWEndpoint.Host(dialHost),
            port: NWEndpoint.Port(rawValue: UInt16(node.port))!
        )
    }

    /// Path selection is protocol/environment, not per-app: prefer any viable route;
    /// corporate Wi‑Fi often returns ENETUNREACH to node ports — caller may retry cellular on iOS.
    #if os(iOS)
    private var preferredOutboundInterface: NWInterface.InterfaceType? { .cellular }
    #else
    private var preferredOutboundInterface: NWInterface.InterfaceType? { nil }
    #endif

    private func tcpParams(interface: NWInterface.InterfaceType? = nil) -> NWParameters {
        let p = NWParameters.tcp
        p.prohibitExpensivePaths = false
        p.prohibitConstrainedPaths = false
        if let interface { p.requiredInterfaceType = interface }
        return p
    }

    private func dialEndpoint(
        _ targetEndpoint: NWEndpoint,
        makeParams: @escaping (NWInterface.InterfaceType?) -> NWParameters,
        onReady: @escaping (NWConnection) -> Void,
        onFail: @escaping (String) -> Void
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
        func finishFail(_ msg: String) {
            guard !box.finished else { return }
            box.finished = true
            box.conn?.cancel()
            onFail(msg)
        }
        func attempt(_ iface: NWInterface.InterfaceType?, label: String, allowFallback: Bool) {
            let remote = NWConnection(to: targetEndpoint, using: makeParams(iface))
            box.conn = remote
            remote.stateUpdateHandler = { state in
                guard !box.finished, box.conn === remote else { return }
                switch state {
                case .ready:
                    finishOK(remote)
                case .failed(let e):
                    #if os(iOS)
                    if allowFallback, !box.finished {
                        remote.cancel()
                        let next: NWInterface.InterfaceType? = (iface == .cellular) ? nil : .cellular
                        let nextLabel = (next == .cellular) ? "cellular-after-any" : "any-after-cellular"
                        attempt(next, label: nextLabel, allowFallback: false)
                    } else {
                        finishFail("dial \(label) \(e)")
                    }
                    #else
                    finishFail("dial \(label) \(e)")
                    #endif
                case .waiting:
                    #if os(iOS)
                    if allowFallback, !box.finished {
                        remote.cancel()
                        let next: NWInterface.InterfaceType? = (iface == .cellular) ? nil : .cellular
                        let nextLabel = (next == .cellular) ? "cellular-after-wait" : "any-after-wait"
                        attempt(next, label: nextLabel, allowFallback: false)
                    }
                    #endif
                case .cancelled:
                    break
                default:
                    break
                }
            }
            remote.start(queue: queue)
            // NW often stays .preparing on a dead interface — force fallback.
            if allowFallback {
                queue.asyncAfter(deadline: .now() + 2.5) {
                    guard !box.finished, box.conn === remote else { return }
                    remote.cancel()
                    #if os(iOS)
                    let next: NWInterface.InterfaceType? = (iface == .cellular) ? nil : .cellular
                    let nextLabel = (next == .cellular) ? "cellular-after-timeout" : "any-after-timeout"
                    attempt(next, label: nextLabel, allowFallback: false)
                    #else
                    finishFail("dial \(label) timeout")
                    #endif
                }
            }
        }
        #if os(iOS)
        // Default path first (Wi‑Fi often works from Mac/office); cellular fallback in 2.5s.
        // Avoid hanging forever on requiredInterfaceType=.cellular when cell is bad.
        attempt(nil, label: "any", allowFallback: true)
        #else
        attempt(nil, label: "default", allowFallback: false)
        #endif
        queue.asyncAfter(deadline: .now() + 12) { finishFail("upstream TCP timeout") }
    }

    private func dialRemote(
        makeParams: @escaping (NWInterface.InterfaceType?) -> NWParameters,
        onReady: @escaping (NWConnection) -> Void,
        onFail: @escaping (String) -> Void
    ) {
        dialEndpoint(endpoint(), makeParams: makeParams, onReady: onReady, onFail: onFail)
    }

    private func dialRemote(onReady: @escaping (NWConnection) -> Void, onFail: @escaping (String) -> Void) {
        dialRemote(makeParams: { self.tcpParams(interface: $0) }, onReady: onReady, onFail: onFail)
    }

    private func pipe(_ a: NWConnection, _ b: NWConnection) {
        func pump(from: NWConnection, to: NWConnection) {
            from.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    to.send(content: data, completion: .contentProcessed { err in
                        if err != nil || isComplete {
                            a.cancel(); b.cancel()
                        } else {
                            pump(from: from, to: to)
                        }
                    })
                } else {
                    a.cancel(); b.cancel()
                }
            }
        }
        pump(from: a, to: b)
        pump(from: b, to: a)
    }

    // MARK: - SS2022

    private func ss2022CollectAndDial(client: NWConnection, host: String, port: Int, seed: Data) {
        guard let cipherName = node.cipher,
              let method = Shadowsocks2022.Method(name: cipherName),
              let password = node.password else {
            client.cancel(); return
        }
        var buffer = seed
        if buffer.count >= 16 {
            ss2022Dial(client: client, host: host, port: port, method: method, password: password, initial: buffer)
            return
        }
        let deadline = DispatchTime.now() + .milliseconds(2500)
        func pump() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                if let data, !data.isEmpty { buffer.append(data) }
                if buffer.count >= 16 || isComplete || error != nil || DispatchTime.now() > deadline {
                    if buffer.isEmpty {
                        AppGroup.defaults.set("bridge ss2022 empty payload", forKey: AppGroup.Key.lastTunnelDiag)
                        AppGroup.defaults.synchronize()
                        client.cancel()
                    } else {
                        self.ss2022Dial(client: client, host: host, port: port, method: method, password: password, initial: buffer)
                    }
                    return
                }
                pump()
            }
        }
        pump()
        queue.asyncAfter(deadline: deadline + .milliseconds(80)) { [weak self] in
            guard let self else { return }
            if objc_getAssociatedObject(client, &upstreamBridgeFlowKey) == nil, !buffer.isEmpty {
                self.ss2022Dial(client: client, host: host, port: port, method: method, password: password, initial: buffer)
            } else if objc_getAssociatedObject(client, &upstreamBridgeFlowKey) == nil, buffer.isEmpty {
                client.cancel()
            }
        }
    }

    private final class SSFlow {
        let client: NWConnection
        let remote: NWConnection
        let encryptor: Shadowsocks2022.AEAD
        let reader: Shadowsocks2022.ServerReader
        let dialHost: String
        let queue: DispatchQueue
        var hello = Data()
        var phase = 0 // 0 handshake 1 pipe 2 dead

        init(client: NWConnection, remote: NWConnection, encryptor: Shadowsocks2022.AEAD,
             reader: Shadowsocks2022.ServerReader, dialHost: String, queue: DispatchQueue) {
            self.client = client; self.remote = remote; self.encryptor = encryptor
            self.reader = reader; self.dialHost = dialHost; self.queue = queue
        }

        func fail(_ msg: String) {
            guard phase != 2 else { return }
            phase = 2
            AppGroup.defaults.set(msg, forKey: AppGroup.Key.lastTunnelDiag)
            AppGroup.defaults.synchronize()
            client.cancel(); remote.cancel()
        }

        func start(hello: Data) {
            self.hello = hello
            queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                guard let self, self.phase == 0 else { return }
                self.fail("bridge ss2022 handshake timeout dial=\(self.dialHost)")
            }
            remote.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    self.sendHello()
                case .failed(let e):
                    self.fail("bridge ss2022 fail \(e)")
                default: break
                }
            }
            remote.start(queue: queue)
        }

        /// Remote already connected (from dialRemote).
        func startReady(hello: Data) {
            self.hello = hello
            queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                guard let self, self.phase == 0 else { return }
                self.fail("bridge ss2022 handshake timeout dial=\(self.dialHost)")
            }
            sendHello()
        }

        private func sendHello() {
            remote.send(content: hello, completion: .contentProcessed { [weak self] err in
                guard let self else { return }
                if let err { self.fail("bridge ss2022 send \(err)"); return }
                self.pumpRemote()
            })
        }

        private func pumpRemote() {
            remote.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
                guard let self, self.phase != 2 else { return }
                if let error { self.fail("bridge ss2022 recv \(error)"); return }
                if self.phase == 0 {
                    guard let data, !data.isEmpty else {
                        if isComplete { self.fail("bridge ss2022 empty") } else { self.pumpRemote() }
                        return
                    }
                    do {
                        var ok = false
                        let early = try self.reader.feed(data, handshakeComplete: &ok)
                        if !ok {
                            if isComplete { self.fail("bridge ss2022 incomplete") } else { self.pumpRemote() }
                            return
                        }
                        self.phase = 1
                        AppGroup.defaults.set("ss2022 handshake OK dial=\(self.dialHost)", forKey: AppGroup.Key.lastTunnelDiag)
                        AppGroup.defaults.synchronize()
                        if !early.isEmpty {
                            self.client.send(content: early, completion: .contentProcessed { _ in })
                        }
                        self.pumpClient()
                        self.pumpRemote()
                    } catch {
                        self.fail("bridge ss2022 hs \(error)")
                    }
                    return
                }
                guard let data, !data.isEmpty else {
                    if isComplete { self.phase = 2; self.client.cancel(); self.remote.cancel() }
                    else { self.pumpRemote() }
                    return
                }
                do {
                    let plain = try self.reader.feed(data)
                    if !plain.isEmpty {
                        self.client.send(content: plain, completion: .contentProcessed { [weak self] err in
                            if err != nil { self?.phase = 2; self?.client.cancel(); self?.remote.cancel() }
                            else if !isComplete { self?.pumpRemote() }
                        })
                    } else if isComplete {
                        self.phase = 2; self.client.cancel(); self.remote.cancel()
                    } else {
                        self.pumpRemote()
                    }
                } catch {
                    self.fail("bridge ss2022 dec \(error)")
                }
            }
        }

        private func pumpClient() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { [weak self] data, _, isComplete, error in
                guard let self, self.phase == 1 else { return }
                if let data, !data.isEmpty {
                    do {
                        let sealed = try Shadowsocks2022.sealChunks(self.encryptor, data)
                        self.remote.send(content: sealed, completion: .contentProcessed { [weak self] err in
                            guard let self else { return }
                            if err != nil || isComplete {
                                self.phase = 2; self.client.cancel(); self.remote.cancel()
                            } else {
                                self.pumpClient()
                            }
                        })
                    } catch {
                        self.fail("bridge ss2022 seal \(error)")
                    }
                } else {
                    self.phase = 2; self.client.cancel(); self.remote.cancel()
                }
            }
        }
    }

    private func ss2022Dial(
        client: NWConnection, host: String, port: Int,
        method: Shadowsocks2022.Method, password: String, initial: Data
    ) {
        do {
            let session = try Shadowsocks2022.beginClient(
                method: method, password: password, host: host, port: port, initialPayload: initial
            )
            dialRemote(onReady: { remote in
                let flow = SSFlow(
                    client: client, remote: remote, encryptor: session.encryptor,
                    reader: Shadowsocks2022.ServerReader(
                        method: method, userPSK: session.userPSK, requestSalt: session.requestSalt
                    ),
                    dialHost: self.dialHost, queue: self.queue
                )
                objc_setAssociatedObject(client, &upstreamBridgeFlowKey, flow, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
                AppGroup.defaults.set(
                    "bridge ss2022 dial \(self.dialHost) payload=\(initial.count)B",
                    forKey: AppGroup.Key.lastTunnelDiag
                )
                AppGroup.defaults.synchronize()
                // Connection already .ready — send hello immediately.
                flow.startReady(hello: session.wirePrefix)
            }, onFail: { msg in
                AppGroup.defaults.set(msg, forKey: AppGroup.Key.lastTunnelDiag)
                AppGroup.defaults.synchronize()
                client.cancel()
            })
        } catch {
            client.cancel()
        }
    }

    // MARK: - SS AEAD

    private func ssAEAD(client: NWConnection, host: String, port: Int, seed: Data) {
        guard let cipherName = node.cipher,
              let cipher = ShadowsocksAEAD.Cipher(name: cipherName),
              let password = node.password else {
            client.cancel(); return
        }
        dialRemote(onReady: { remote in
            do {
                let master = ShadowsocksAEAD.masterKey(password: password, cipher: cipher)
                let enc = ShadowsocksAEAD.Encryptor(cipher: cipher, masterKey: master)
                var first = enc.salt
                first.append(try enc.seal(ShadowsocksAEAD.encodeAddress(host: host, port: port)))
                if !seed.isEmpty { first.append(try enc.seal(seed)) }
                remote.send(content: first, completion: .contentProcessed { err in
                    if err != nil { client.cancel(); remote.cancel(); return }
                    // Start client -> remote pumping immediately; do NOT block waiting for server salt
                    // first, or HTTPS/TLS flows deadlock waiting for each other to speak.
                    func up() {
                        client.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, done, error in
                            if let data, !data.isEmpty {
                                do {
                                    let sealed = try enc.seal(data)
                                    remote.send(content: sealed, completion: .contentProcessed { e in
                                        if e != nil || done { client.cancel(); remote.cancel() } else { up() }
                                    })
                                } catch { client.cancel(); remote.cancel() }
                            } else if done || error != nil {
                                client.cancel(); remote.cancel()
                            } else {
                                up()
                            }
                        }
                    }
                    up()

                    remote.receive(minimumIncompleteLength: cipher.saltLen, maximumLength: 64 * 1024) { saltChunk, _, saltDone, error in
                        guard error == nil, let saltChunk, saltChunk.count >= cipher.saltLen else {
                            client.cancel(); remote.cancel(); return
                        }
                        let salt = Data(saltChunk.prefix(cipher.saltLen))
                        let rest = Data(saltChunk.dropFirst(cipher.saltLen))
                        let dec = ShadowsocksAEAD.Decryptor(cipher: cipher, masterKey: master, salt: salt)
                        func handle(_ data: Data, done: Bool) {
                            do {
                                let plain = try dec.feed(data)
                                if !plain.isEmpty {
                                    client.send(content: plain, completion: .contentProcessed { e in
                                        if e != nil || done { client.cancel(); remote.cancel() }
                                        else { recvMore() }
                                    })
                                } else if done {
                                    client.cancel(); remote.cancel()
                                } else {
                                    recvMore()
                                }
                            } catch { client.cancel(); remote.cancel() }
                        }
                        func recvMore() {
                            remote.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { data, _, done, err in
                                if let data, !data.isEmpty { handle(data, done: done) }
                                else if done || err != nil { client.cancel(); remote.cancel() }
                                else { recvMore() }
                            }
                        }
                        if !rest.isEmpty {
                            handle(rest, done: saltDone)
                        } else if saltDone {
                            client.cancel(); remote.cancel()
                        } else {
                            recvMore()
                        }
                    }
                })
            } catch {
                client.cancel(); remote.cancel()
            }
        }, onFail: { _ in
            client.cancel()
        })
    }

    // MARK: - SOCKS5 upstream

    private func socks5(client: NWConnection, host: String, port: Int, seed: Data) {
        // Must use dialRemote (timed any↔cellular fallback). Hard-required .cellular
        // deadlocks when cell path is bad while Wi‑Fi can still reach the node.
        dialRemote(onReady: { [weak self] remote in
            remote.send(content: Data([0x05, 0x01, 0x00]), completion: .contentProcessed { err in
                if err != nil { client.cancel(); remote.cancel(); return }
                remote.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, error in
                    guard error == nil, let data, data.count >= 2, data[0] == 0x05 else {
                        client.cancel(); remote.cancel(); return
                    }
                    var req = Data([0x05, 0x01, 0x00])
                    req.append(ShadowsocksAEAD.encodeAddress(host: host, port: port))
                    remote.send(content: req, completion: .contentProcessed { err in
                        if err != nil { client.cancel(); remote.cancel(); return }
                        remote.receive(minimumIncompleteLength: 4, maximumLength: 512) { resp, _, _, error in
                            guard error == nil, let resp, resp.count >= 2, resp[1] == 0x00 else {
                                client.cancel(); remote.cancel(); return
                            }
                            if !seed.isEmpty {
                                remote.send(content: seed, completion: .contentProcessed { _ in
                                    self?.pipe(client, remote)
                                })
                            } else {
                                self?.pipe(client, remote)
                            }
                        }
                    })
                }
            })
        }, onFail: { _ in
            client.cancel()
        })
    }

    // MARK: - HTTP / HTTPS upstream

    private func httpProxy(client: NWConnection, host: String, port: Int, seed: Data) {
        let currentNode = node
        let makeParams: (NWInterface.InterfaceType?) -> NWParameters = { iface in
            guard currentNode.type.lowercased() == "https" || currentNode.tls else {
                return self.tcpParams(interface: iface)
            }
            let tls = NWProtocolTLS.Options()
            let sni = currentNode.effectiveSNI
            if !sni.isEmpty, IPv4Address(sni) == nil, IPv6Address(sni) == nil {
                sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)
            }
            if currentNode.skipCertVerify {
                sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, _, complete in
                    complete(true)
                }, self.queue)
            }
            let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
            params.prohibitExpensivePaths = false
            params.prohibitConstrainedPaths = false
            if let iface { params.requiredInterfaceType = iface }
            return params
        }
        dialRemote(makeParams: makeParams, onReady: { [weak self] remote in
            guard let self else { return }
            var connectReq = "CONNECT \(host):\(port) HTTP/1.1\r\nHost: \(host):\(port)\r\n"
            if let u = self.node.username, let p = self.node.password {
                let token = Data("\(u):\(p)".utf8).base64EncodedString()
                connectReq += "Proxy-Authorization: Basic \(token)\r\n"
            }
            connectReq += "\r\n"
            remote.send(content: Data(connectReq.utf8), completion: .contentProcessed { err in
                if err != nil { client.cancel(); remote.cancel(); return }
                remote.receive(minimumIncompleteLength: 12, maximumLength: 4096) { data, _, _, error in
                    let text = String(data: data ?? Data(), encoding: .utf8) ?? ""
                    guard error == nil, text.contains(" 200 ") else {
                        client.cancel(); remote.cancel(); return
                    }
                    if !seed.isEmpty {
                        remote.send(content: seed, completion: .contentProcessed { _ in
                            self.pipe(client, remote)
                        })
                    } else {
                        self.pipe(client, remote)
                    }
                }
            })
        }, onFail: { _ in
            client.cancel()
        })
    }

    // MARK: - Trojan & VLESS upstream (NWConnection)

    private func trojan(client: NWConnection, host: String, port: Int, seed: Data) {
        guard let password = node.password, !password.isEmpty else {
            client.cancel(); return
        }
        let sni = node.effectiveSNI
        let skipVerify = node.skipCertVerify
        dialRemote(
            makeParams: { iface in
                TrojanProtocol.tlsParameters(sni: sni, skipCertVerify: skipVerify, queue: self.queue, interface: iface)
            },
            onReady: { [weak self] remote in
                guard let self else { client.cancel(); remote.cancel(); return }
                let frame = TrojanProtocol.encodeRequest(password: password, host: host, port: port, initialPayload: seed)
                remote.send(content: frame, completion: .contentProcessed { err in
                    guard err == nil else { client.cancel(); remote.cancel(); return }
                    self.pipe(client, remote)
                })
            },
            onFail: { _ in
                client.cancel()
            }
        )
    }

    private func vless(client: NWConnection, host: String, port: Int, seed: Data) {
        guard let uuid = node.uuid, !uuid.isEmpty else {
            client.cancel(); return
        }
        let currentNode = node
        let reader = VLESSProtocol.ResponseReader()
        dialRemote(
            makeParams: { iface in
                VLESSProtocol.transportParameters(node: currentNode, queue: self.queue, interface: iface)
            },
            onReady: { [weak self] remote in
                guard let self else { client.cancel(); remote.cancel(); return }
                guard let frame = try? VLESSProtocol.encodeRequest(uuid: uuid, host: host, port: port, initialPayload: seed) else {
                    client.cancel(); remote.cancel(); return
                }
                remote.send(content: frame, completion: .contentProcessed { err in
                    guard err == nil else { client.cancel(); remote.cancel(); return }
                    self.pipeVLESS(client: client, remote: remote, reader: reader)
                })
            },
            onFail: { _ in
                client.cancel()
            }
        )
    }

    private func pipeVLESS(client: NWConnection, remote: NWConnection, reader: VLESSProtocol.ResponseReader) {
        func pumpUp() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    remote.send(content: data, completion: .contentProcessed { err in
                        if err != nil || isComplete { client.cancel(); remote.cancel() }
                        else { pumpUp() }
                    })
                } else if isComplete || error != nil {
                    client.cancel(); remote.cancel()
                } else {
                    pumpUp()
                }
            }
        }
        func pumpDown() {
            remote.receive(minimumIncompleteLength: 1, maximumLength: 32 * 1024) { data, _, isComplete, error in
                if let data, !data.isEmpty {
                    do {
                        let plain = try reader.feed(data)
                        if !plain.isEmpty {
                            client.send(content: plain, completion: .contentProcessed { err in
                                if err != nil || isComplete { client.cancel(); remote.cancel() }
                                else { pumpDown() }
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
        pumpUp()
        pumpDown()
    }
}

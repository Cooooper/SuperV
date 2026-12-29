import Foundation
import Darwin

/// Process-local runtime counters kept in memory instead of calling UserDefaults.synchronize()
/// on every connection (which repeatedly flushes the full App Group plist and spikes dirty memory).
enum TunnelRuntimeCounters {
    private static let lock = NSLock()
    private static var _socksAccept = 0
    private static var _socksProbeAccept = 0
    private static var _socksGreet = 0
    private static var _socksUdpAssociate = 0
    private static var _activeStreams = 0

    static func reset() {
        lock.lock()
        _socksAccept = 0
        _socksProbeAccept = 0
        _socksGreet = 0
        _socksUdpAssociate = 0
        _activeStreams = 0
        lock.unlock()
    }

    static func incrementGreet() -> Int {
        lock.lock(); defer { lock.unlock() }
        _socksGreet += 1
        return _socksGreet
    }

    static func incrementAccept(isProbe: Bool) -> Int {
        lock.lock(); defer { lock.unlock() }
        if isProbe {
            _socksProbeAccept += 1
            return _socksProbeAccept
        } else {
            _socksAccept += 1
            return _socksAccept
        }
    }

    static func incrementUdpAssociate() -> Int {
        lock.lock(); defer { lock.unlock() }
        _socksUdpAssociate += 1
        return _socksUdpAssociate
    }

    static func incrementActiveStreams() {
        lock.lock(); _activeStreams += 1; lock.unlock()
    }

    static func decrementActiveStreams() {
        lock.lock(); _activeStreams = max(0, _activeStreams - 1); lock.unlock()
    }

    static var snapshot: (accept: Int, probe: Int, greet: Int, udp: Int, active: Int) {
        lock.lock(); defer { lock.unlock() }
        return (_socksAccept, _socksProbeAccept, _socksGreet, _socksUdpAssociate, _activeStreams)
    }
}

/// The loopback SOCKS5 listener forwards connections from tun2socks and the in-tunnel probe.
final class LocalSOCKS5Server {
    private let port: UInt16
    private let bindHost: String
    private let bridge: UpstreamBridge
    private let isProbeListener: Bool
    private let enableUDPRelay: Bool
    private let acceptQueue = DispatchQueue(label: "dev.superv.app.socks.accept")
    private let serveQueue = DispatchQueue(label: "dev.superv.app.socks.serve", attributes: .concurrent)
    private let udpQueue = DispatchQueue(label: "dev.superv.app.socks.udp")
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?
    private var running = false

    init(
        port: UInt16,
        bindHost: String,
        bridge: UpstreamBridge,
        isProbeListener: Bool = false,
        enableUDPRelay: Bool = false
    ) {
        self.port = port
        self.bindHost = bindHost
        self.bridge = bridge
        self.isProbeListener = isProbeListener
        self.enableUDPRelay = enableUDPRelay
    }

    var upstreamBridge: UpstreamBridge { bridge }
    var listenHost: String { bindHost }

    func start() throws {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { throw SOCKSError.bindFailed(errno) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout.size(ofValue: on)))
#if os(iOS) || os(macOS)
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout.size(ofValue: on)))
#endif
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        if bindHost == "0.0.0.0" {
            addr.sin_addr.s_addr = INADDR_ANY
        } else {
            guard inet_pton(AF_INET, bindHost, &addr.sin_addr) == 1 else {
                close(fd)
                throw SOCKSError.bindFailed(EINVAL)
            }
        }

        let bindOK = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        guard bindOK else {
            let e = errno
            close(fd)
            throw SOCKSError.bindFailed(e)
        }
        guard listen(fd, 256) == 0 else {
            let e = errno
            close(fd)
            throw SOCKSError.bindFailed(e)
        }

        listenFD = fd
        running = true
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        src.setEventHandler { [weak self] in self?.acceptOnce() }
        src.resume()
        source = src
        NSLog("SuperV SOCKS5 BSD %@:%u fd=%d", bindHost, port, fd)
    }

    func stop() {
        running = false
        source?.cancel()
        source = nil
        if listenFD >= 0 {
            close(listenFD)
            listenFD = -1
        }
    }

    private func acceptOnce() {
        guard running, listenFD >= 0 else { return }
        while true {
            var addr = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let cfd = withUnsafeMutablePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listenFD, $0, &len)
                }
            }
            if cfd < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK { return }
                return
            }
            var on: Int32 = 1
#if os(iOS) || os(macOS)
            setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout.size(ofValue: on)))
#endif
            serveQueue.async { [weak self] in
                self?.serve(clientFD: cfd)
            }
        }
    }

    private func serve(clientFD: Int32) {
        let fl = fcntl(clientFD, F_GETFL, 0)
        _ = fcntl(clientFD, F_SETFL, fl & ~O_NONBLOCK)

        // Bound handshake blocking time so stalled peers cannot pin worker threads.
        var tv = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var greeting = [UInt8](repeating: 0, count: 258)
        let g = read(clientFD, &greeting, greeting.count)
        guard g >= 2, greeting[0] == 0x05 else {
            close(clientFD); return
        }
        _ = TunnelRuntimeCounters.incrementGreet()
        var methodReply: [UInt8] = [0x05, 0x00]
        guard write(clientFD, &methodReply, 2) == 2 else {
            close(clientFD); return
        }

        var req = [UInt8](repeating: 0, count: 512)
        let n = read(clientFD, &req, req.count)
        guard n >= 7, req[0] == 0x05 else {
            close(clientFD); return
        }
        let cmd = req[1]
        let atyp = req[3]
        var offset = 4
        var host = ""
        var port: UInt16 = 0

        switch atyp {
        case 0x01:
            guard n >= 10 else { close(clientFD); return }
            host = (0..<4).map { String(req[offset + $0]) }.joined(separator: ".")
            offset += 4
        case 0x03:
            guard n > offset else { close(clientFD); return }
            let len = Int(req[offset]); offset += 1
            guard n >= offset + len + 2 else { close(clientFD); return }
            host = String(bytes: req[offset..<(offset + len)], encoding: .utf8) ?? ""
            offset += len
        case 0x04:
            guard n >= offset + 18 else { close(clientFD); return }
            let bytes = Array(req[offset..<(offset + 16)])
            host = stride(from: 0, to: 16, by: 2).map { i in
                String(format: "%02x%02x", bytes[i], bytes[i + 1])
            }.joined(separator: ":")
            offset += 16
        default:
            close(clientFD); return
        }
        port = UInt16(req[offset]) << 8 | UInt16(req[offset + 1])

        // Clear handshake timeouts before handing off to long-lived stream.
        var noTimeout = timeval(tv_sec: 0, tv_usec: 0)
        setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &noTimeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &noTimeout, socklen_t(MemoryLayout<timeval>.size))

        switch cmd {
        case 0x01:
            var reply: [UInt8] = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                                  UInt8(self.port >> 8), UInt8(self.port & 0xff)]
            guard write(clientFD, &reply, reply.count) == reply.count else {
                close(clientFD); return
            }
            let count = TunnelRuntimeCounters.incrementAccept(isProbe: isProbeListener)
            let note = isProbeListener ? "PROBE #\(count)" : "CONNECT #\(count)"
            let event = TrafficEvent(
                host: host,
                port: Int(port),
                method: "SOCKS",
                note: note,
                plane: isProbeListener ? "PROBE" : "L3",
                nodeName: bridge.node.name
            )
            TrafficLogStore.append(event)
            bridge.startStream(clientFD: clientFD, host: host, port: Int(port), seed: Data(), event: isProbeListener ? nil : event)
        case 0x03:
            _ = TunnelRuntimeCounters.incrementUdpAssociate()
            if enableUDPRelay,
               let assoc = SOCKS5UDPAssociation(
                   controlFD: clientFD,
                   bindHost: bindHost == "0.0.0.0" ? "127.0.0.1" : bindHost,
                   queue: udpQueue,
                   ruleEngine: bridge.ruleEngine ?? RuleEngine(),
                   fakeIPPool: bridge.fakeIPPool,
                   allowFakeIPDNS: bridge.fakeIPPool != nil
               ) {
                var reply: [UInt8] = [
                    0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                    UInt8(assoc.bindPort >> 8), UInt8(assoc.bindPort & 0xff),
                ]
                guard write(clientFD, &reply, reply.count) == reply.count else {
                    assoc.close()
                    return
                }
                assoc.start()
            } else {
                // Reply Command Not Supported (0x07) so hev reclaims the session immediately
                // and QUIC/HTTP3 clients fail over cleanly to TCP.
                var reply: [UInt8] = [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
                _ = write(clientFD, &reply, reply.count)
                close(clientFD)
            }
        default:
            var reply: [UInt8] = [0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
            _ = write(clientFD, &reply, reply.count)
            close(clientFD)
        }
    }
}

enum SOCKSError: LocalizedError {
    case bindFailed(Int32)
    var errorDescription: String? {
        switch self {
        case .bindFailed(let e): return "SOCKS bind failed errno=\(e)"
        }
    }
}

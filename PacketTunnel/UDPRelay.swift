import Foundation
import Darwin

/// Pure-Swift SOCKS5 UDP datagram header codec (RFC 1928 Section 7)
/// and bounded loopback UDP relay with Fake-IP DNS interception.
enum SOCKS5UDPHeader {
    struct Datagram: Equatable {
        let host: String
        let port: UInt16
        let payload: Data
    }

    static func parse(_ data: Data) -> Datagram? {
        let bytes = [UInt8](data)
        // RSV(2) + FRAG(1) + ATYP(1) + ADDR + PORT(2)
        guard bytes.count >= 7, bytes[0] == 0x00, bytes[1] == 0x00, bytes[2] == 0x00 else {
            return nil
        }
        let atyp = bytes[3]
        var pos = 4
        let host: String
        switch atyp {
        case 0x01:
            guard bytes.count >= pos + 4 + 2 else { return nil }
            host = (0..<4).map { String(bytes[pos + $0]) }.joined(separator: ".")
            pos += 4
        case 0x03:
            guard bytes.count > pos else { return nil }
            let len = Int(bytes[pos]); pos += 1
            guard bytes.count >= pos + len + 2 else { return nil }
            guard let domain = String(bytes: bytes[pos..<(pos + len)], encoding: .utf8) else { return nil }
            host = domain
            pos += len
        case 0x04:
            guard bytes.count >= pos + 16 + 2 else { return nil }
            let raw = Array(bytes[pos..<(pos + 16)])
            host = stride(from: 0, to: 16, by: 2).map { i in
                String(format: "%02x%02x", raw[i], raw[i + 1])
            }.joined(separator: ":")
            pos += 16
        default:
            return nil
        }
        let port = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
        pos += 2
        let payload = pos < bytes.count ? Data(bytes[pos...]) : Data()
        return Datagram(host: host, port: port, payload: payload)
    }

    static func encode(host: String, port: UInt16, payload: Data) -> Data {
        var out = Data([0x00, 0x00, 0x00])
        out.append(ShadowsocksAEAD.encodeAddress(host: host, port: Int(port)))
        out.append(payload)
        return out
    }
}

/// Bounded UDP association handler for SOCKS5 `UDP ASSOCIATE` (CMD 0x03).
/// - Intercepts UDP port 53 A-record queries using `FakeIPPool` (when enabled) so L3 TCP keeps domain info.
/// - Forwards permitted direct UDP datagrams (e.g. LAN/NTP/DNS/direct) via a non-blocking BSD UDP socket.
/// - Strictly caps concurrent associations & enforces idle expiration to protect the 50 MB Jetsam budget.
final class SOCKS5UDPAssociation {
    private static let limitLock = NSLock()
    private static var activeCount = 0
    static let maxAssociations = 64

    let bindPort: UInt16
    private let controlFD: Int32
    private let localFD: Int32
    private let remoteFD: Int32
    private let queue: DispatchQueue
    private let ruleEngine: RuleEngine
    private let fakeIPPool: FakeIPPool?
    private let allowFakeIPDNS: Bool

    private var controlSource: DispatchSourceRead?
    private var localSource: DispatchSourceRead?
    private var remoteSource: DispatchSourceRead?
    private var idleTimer: DispatchSourceTimer?
    private var clientAddr: sockaddr_in?
    private var lastActivity = Date()
    private var closed = false
    private var retainedSelf: SOCKS5UDPAssociation?

    init?(
        controlFD: Int32,
        bindHost: String = "127.0.0.1",
        queue: DispatchQueue,
        ruleEngine: RuleEngine,
        fakeIPPool: FakeIPPool?,
        allowFakeIPDNS: Bool = false
    ) {
        let allowed: Bool = Self.limitLock.withLock {
            guard Self.activeCount < Self.maxAssociations else { return false }
            Self.activeCount += 1
            return true
        }
        guard allowed else { return nil }

        let lfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        let rfd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard lfd >= 0, rfd >= 0 else {
            if lfd >= 0 { Darwin.close(lfd) }
            if rfd >= 0 { Darwin.close(rfd) }
            Self.limitLock.withLock { Self.activeCount = max(0, Self.activeCount - 1) }
            return nil
        }

        _ = fcntl(lfd, F_SETFL, fcntl(lfd, F_GETFL, 0) | O_NONBLOCK)
        _ = fcntl(rfd, F_SETFL, fcntl(rfd, F_GETFL, 0) | O_NONBLOCK)
        _ = fcntl(controlFD, F_SETFL, fcntl(controlFD, F_GETFL, 0) | O_NONBLOCK)

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0 // ephemeral port
        guard inet_pton(AF_INET, bindHost, &addr.sin_addr) == 1 else {
            Darwin.close(lfd); Darwin.close(rfd)
            Self.limitLock.withLock { Self.activeCount = max(0, Self.activeCount - 1) }
            return nil
        }

        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(lfd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0
            }
        }
        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let gotName = withUnsafeMutablePointer(to: &actual) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(lfd, $0, &len) == 0
            }
        }
        guard bound, gotName else {
            Darwin.close(lfd); Darwin.close(rfd)
            Self.limitLock.withLock { Self.activeCount = max(0, Self.activeCount - 1) }
            return nil
        }

        self.bindPort = UInt16(bigEndian: actual.sin_port)
        self.controlFD = controlFD
        self.localFD = lfd
        self.remoteFD = rfd
        self.queue = queue
        self.ruleEngine = ruleEngine
        self.fakeIPPool = fakeIPPool
        self.allowFakeIPDNS = allowFakeIPDNS
    }

    func start() {
        queue.async {
            guard !self.closed else { return }
            self.retainedSelf = self

            let ctrl = DispatchSource.makeReadSource(fileDescriptor: self.controlFD, queue: self.queue)
            ctrl.setEventHandler { [weak self] in self?.handleControlReadable() }
            ctrl.resume()
            self.controlSource = ctrl

            let loc = DispatchSource.makeReadSource(fileDescriptor: self.localFD, queue: self.queue)
            loc.setEventHandler { [weak self] in self?.handleLocalUDP() }
            loc.resume()
            self.localSource = loc

            let rem = DispatchSource.makeReadSource(fileDescriptor: self.remoteFD, queue: self.queue)
            rem.setEventHandler { [weak self] in self?.handleRemoteUDP() }
            rem.resume()
            self.remoteSource = rem

            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            timer.schedule(deadline: .now() + 15, repeating: 15)
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                if Date().timeIntervalSince(self.lastActivity) > 30 {
                    self.close()
                }
            }
            timer.resume()
            self.idleTimer = timer
        }
    }

    func close() {
        queue.async {
            guard !self.closed else { return }
            self.closed = true
            self.idleTimer?.cancel(); self.idleTimer = nil
            self.controlSource?.cancel(); self.controlSource = nil
            self.localSource?.cancel(); self.localSource = nil
            self.remoteSource?.cancel(); self.remoteSource = nil
            Darwin.close(self.controlFD)
            Darwin.close(self.localFD)
            Darwin.close(self.remoteFD)
            Self.limitLock.withLock { Self.activeCount = max(0, Self.activeCount - 1) }
            self.retainedSelf = nil
        }
    }

    private func handleControlReadable() {
        var byte: UInt8 = 0
        let n = Darwin.read(controlFD, &byte, 1)
        if n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            close()
        }
    }

    private func handleLocalUDP() {
        var buf = [UInt8](repeating: 0, count: 4096)
        var src = sockaddr_in()
        var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &src) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                recvfrom(localFD, &buf, buf.count, 0, $0, &srcLen)
            }
        }
        guard n > 0 else { return }
        lastActivity = Date()
        clientAddr = src

        let packet = Data(buf[0..<n])
        guard let datagram = SOCKS5UDPHeader.parse(packet) else { return }

        // Optional Fake-IP DNS interception on UDP :53 A-record queries
        if allowFakeIPDNS, datagram.port == 53, let pool = fakeIPPool,
           let query = DNSMessage.parseQuery(datagram.payload), query.qtype == DNSMessage.typeA {
            let decision = ruleEngine.evaluate(host: query.domain, port: 53)
            if decision.action == .proxy {
                let fakeIP = pool.allocate(domain: query.domain)
                if let dnsReply = DNSMessage.buildARecordResponse(query: datagram.payload, ipv4: fakeIP) {
                    let wrapped = SOCKS5UDPHeader.encode(host: datagram.host, port: datagram.port, payload: dnsReply)
                    sendToClient(wrapped)
                    return
                }
            }
        }

        let decision = ruleEngine.evaluate(host: datagram.host, port: Int(datagram.port))
        guard decision.action != .reject else { return }

        let targetIP = ProxyNode.resolveIPv4(datagram.host) ?? datagram.host
        var dst = sockaddr_in()
        dst.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        dst.sin_family = sa_family_t(AF_INET)
        dst.sin_port = datagram.port.bigEndian
        guard inet_pton(AF_INET, targetIP, &dst.sin_addr) == 1 else { return }

        datagram.payload.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            withUnsafePointer(to: &dst) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(remoteFD, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private func handleRemoteUDP() {
        var buf = [UInt8](repeating: 0, count: 4096)
        var src = sockaddr_in()
        var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let n = withUnsafeMutablePointer(to: &src) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                recvfrom(remoteFD, &buf, buf.count, 0, $0, &srcLen)
            }
        }
        guard n > 0 else { return }
        lastActivity = Date()

        var addr = src.sin_addr
        var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &addr, &ipBuf, socklen_t(INET_ADDRSTRLEN)) != nil else { return }
        let host = String(cString: ipBuf)
        let port = UInt16(bigEndian: src.sin_port)
        let wrapped = SOCKS5UDPHeader.encode(host: host, port: port, payload: Data(buf[0..<n]))
        sendToClient(wrapped)
    }

    private func sendToClient(_ data: Data) {
        guard var target = clientAddr else { return }
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            withUnsafePointer(to: &target) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(localFD, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }
}

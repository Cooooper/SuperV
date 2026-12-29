import Foundation
import Darwin

/// BSD-socket TCP for upstream dials inside the packet tunnel.
/// Binds to a physical (non-utun) interface so replies are not swallowed by the tunnel default route.
final class PosixTCP {
    private var fd: Int32 = -1
    private let queue: DispatchQueue
    private var closed = false
    private var receiveStarted = false

    init(queue: DispatchQueue) {
        self.queue = queue
    }

    deinit { closeSync() }

    func connect(host: String, port: UInt16, timeoutSeconds: Int = 12) throws {
        var hints = addrinfo(
            ai_flags: 0,
            ai_family: AF_INET,
            ai_socktype: SOCK_STREAM,
            ai_protocol: IPPROTO_TCP,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var res: UnsafeMutablePointer<addrinfo>?
        let g = getaddrinfo(host, String(port), &hints, &res)
        guard g == 0, let res else {
            throw POSIXError(.EHOSTUNREACH)
        }
        defer { freeaddrinfo(res) }

        // Try unbound first (Wi‑Fi / excluded /32), then cellular bind. Cap each
        // attempt so a dead cell path cannot burn the whole timeout budget.
        let perAttemptMs = max(1500, (timeoutSeconds * 1000) / 2)
        var lastError: POSIXError = POSIXError(.ECONNREFUSED)
        for attempt in 0..<2 {
            let sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard sock >= 0 else { throw POSIXError(.ECONNREFUSED) }

            var nosig: Int32 = 1
            setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout.size(ofValue: nosig)))
            if attempt == 1 {
                Self.bindCellularInterface(sock)
            }

            let flags = fcntl(sock, F_GETFL, 0)
            _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
            let cr = Darwin.connect(sock, res.pointee.ai_addr, res.pointee.ai_addrlen)
            if cr != 0 && errno != EINPROGRESS {
                lastError = POSIXError(POSIXErrorCode(rawValue: errno) ?? .ECONNREFUSED)
                Darwin.close(sock)
                continue
            }

            var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&pfd, 1, Int32(perAttemptMs))
            if pr <= 0 || (pfd.revents & Int16(POLLOUT)) == 0 {
                lastError = POSIXError(.ETIMEDOUT)
                Darwin.close(sock)
                continue
            }
            var soError: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &soError, &len)
            if soError != 0 {
                lastError = POSIXError(POSIXErrorCode(rawValue: soError) ?? .ECONNREFUSED)
                Darwin.close(sock)
                continue
            }
            _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
            self.fd = sock
            self.closed = false
            self.receiveStarted = false
            NSLog("SuperV PosixTCP connected attempt=%d host=%@:%u", attempt, host, port)
            return
        }
        throw lastError
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            guard self.fd >= 0, !self.closed else {
                completion(POSIXError(.ENOTCONN)); return
            }
            var offset = 0
            let bytes = [UInt8](data)
            let deadline = Date().addingTimeInterval(12)
            while offset < bytes.count {
                if self.closed { completion(POSIXError(.ENOTCONN)); return }
                let n = bytes.withUnsafeBufferPointer { buf in
                    Darwin.write(self.fd, buf.baseAddress!.advanced(by: offset), bytes.count - offset)
                }
                if n < 0 {
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        if Date() > deadline {
                            completion(POSIXError(.ETIMEDOUT)); return
                        }
                        var pfd = pollfd(fd: self.fd, events: Int16(POLLOUT), revents: 0)
                        _ = poll(&pfd, 1, 200)
                        continue
                    }
                    completion(POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO))
                    return
                }
                if n == 0 {
                    completion(POSIXError(.ECONNRESET))
                    return
                }
                offset += n
            }
            completion(nil)
        }
    }

    /// Blocking first-chunk read (call after send). Better signal than a racing async loop.
    func recvFirst(timeoutSeconds: Int, completion: @escaping (Result<Data, Error>) -> Void) {
        queue.async {
            guard self.fd >= 0, !self.closed else {
                completion(.failure(POSIXError(.ENOTCONN))); return
            }
            let sock = self.fd
            DispatchQueue.global(qos: .userInitiated).async {
                var buf = [UInt8](repeating: 0, count: 64 * 1024)
                let deadline = Date().addingTimeInterval(TimeInterval(timeoutSeconds))
                while Date() < deadline {
                    if self.closed {
                        self.queue.async { completion(.failure(POSIXError(.ENOTCONN))) }
                        return
                    }
                    var pfd = pollfd(fd: sock, events: Int16(POLLIN | POLLERR | POLLHUP), revents: 0)
                    let remainMs = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                    let pr = poll(&pfd, 1, min(remainMs, 500))
                    if pr < 0 {
                        if errno == EINTR { continue }
                        let e = errno
                        self.queue.async { completion(.failure(POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO))) }
                        return
                    }
                    if pr == 0 { continue }
                    let n = Darwin.read(sock, &buf, buf.count)
                    if n > 0 {
                        let chunk = Data(buf[0..<n])
                        self.queue.async { completion(.success(chunk)) }
                        return
                    }
                    if n == 0 {
                        self.queue.async { completion(.failure(POSIXError(.ECONNRESET))) }
                        return
                    }
                    if errno == EAGAIN || errno == EWOULDBLOCK { continue }
                    let e = errno
                    self.queue.async { completion(.failure(POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO))) }
                    return
                }
                self.queue.async { completion(.failure(POSIXError(.ETIMEDOUT))) }
            }
        }
    }

    /// Poll-based receive loop for subsequent chunks after recvFirst.
    func startReceive(handler: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async {
            guard self.fd >= 0, !self.closed, !self.receiveStarted else { return }
            self.receiveStarted = true
            let sock = self.fd
            DispatchQueue.global(qos: .userInitiated).async {
                var buf = [UInt8](repeating: 0, count: 64 * 1024)
                while true {
                    if self.closed || self.fd < 0 { return }
                    var pfd = pollfd(fd: sock, events: Int16(POLLIN | POLLERR | POLLHUP), revents: 0)
                    let pr = poll(&pfd, 1, 500)
                    if self.closed || self.fd < 0 { return }
                    if pr < 0 {
                        if errno == EINTR { continue }
                        let e = errno
                        self.queue.async {
                            handler(nil, true, POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO))
                            self.closeSync()
                        }
                        return
                    }
                    if pr == 0 { continue }
                    let n = Darwin.read(sock, &buf, buf.count)
                    if n > 0 {
                        let chunk = Data(buf[0..<n])
                        self.queue.async { handler(chunk, false, nil) }
                    } else if n == 0 {
                        self.queue.async {
                            handler(nil, true, nil)
                            self.closeSync()
                        }
                        return
                    } else if errno == EAGAIN || errno == EWOULDBLOCK {
                        continue
                    } else {
                        let e = errno
                        self.queue.async {
                            handler(nil, true, POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO))
                            self.closeSync()
                        }
                        return
                    }
                }
            }
        }
    }

    func close() {
        queue.async { self.closeSync() }
    }

    func closeSync() {
        guard !closed else { return }
        closed = true
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    /// Bind to cellular (pdp_ip*) when unbound connect fails — corporate Wi‑Fi often
    /// blocks node ports while 5G still reaches them.
    private static func bindCellularInterface(_ sock: Int32) {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return }
        defer { freeifaddrs(ifaddr) }

        var cell: UInt32 = 0
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            let name = String(cString: p.pointee.ifa_name)
            let flags = Int32(p.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0 else { continue }
            guard name.hasPrefix("pdp_ip") else { continue }
            let idx = if_nametoindex(name)
            if idx != 0 { cell = idx; break }
        }
        guard cell != 0 else { return }
        var chosen = cell
        setsockopt(sock, IPPROTO_IP, IP_BOUND_IF, &chosen, socklen_t(MemoryLayout.size(ofValue: chosen)))
        NSLog("SuperV PosixTCP bound cellular ifindex=%u", chosen)
    }
}

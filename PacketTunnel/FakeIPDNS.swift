import Foundation
import Network

/// Bounded LRU Fake-IP pool (`198.18.1.1` – `198.19.255.254`, RFC 2544 benchmarking range)
/// plus a minimal pure-Swift DNS wire codec and in-tunnel split-DNS handler for PacketFlow.
/// Reserves `198.18.0.0/24` for the tunnel interface (`198.18.0.1`) and virtual DNS (`198.18.0.2`).
/// Capped at 4,096 entries (< 512 KB RAM) to stay safely under iOS PacketTunnel's 50 MB Jetsam ceiling.
final class FakeIPPool {
    static let baseAddress: UInt32 = 0xC612_0101 // 198.18.1.1
    static let maxOffset: UInt32 = 0x0001_FEFD   // up to 198.19.255.254

    private let lock = NSLock()
    private let capacity: Int
    private var nextCursor: UInt32 = 0
    private var domainToIP: [String: UInt32] = [:]
    private var ipToDomain: [UInt32: String] = [:]
    private var order: [String] = []

    init(capacity: Int = 4096) {
        self.capacity = max(16, min(capacity, Int(Self.maxOffset)))
    }

    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return domainToIP.count
    }

    static func isFakeIP(_ ip: String) -> Bool {
        guard let value = RuleEngine.parseIPv4(ip) else { return false }
        // 198.18.1.1 – 198.19.255.254 (excluding 198.18.0.0/24 tunnel/DNS subnet)
        return (value & 0xFFFE_0000) == 0xC612_0000 && value >= baseAddress
    }

    static func formatIPv4(_ value: UInt32) -> String {
        "\((value >> 24) & 0xFF).\((value >> 16) & 0xFF).\((value >> 8) & 0xFF).\(value & 0xFF)"
    }

    func allocate(domain rawDomain: String) -> String {
        let domain = rawDomain.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n")).lowercased()
        lock.lock(); defer { lock.unlock() }

        if let existing = domainToIP[domain] {
            if let idx = order.firstIndex(of: domain) {
                order.remove(at: idx)
            }
            order.append(domain)
            return Self.formatIPv4(existing)
        }

        let assigned: UInt32
        if domainToIP.count >= capacity, let evictedDomain = order.first {
            order.removeFirst()
            if let recycled = domainToIP.removeValue(forKey: evictedDomain) {
                ipToDomain.removeValue(forKey: recycled)
                assigned = recycled
            } else {
                assigned = Self.baseAddress + (nextCursor % Self.maxOffset)
                nextCursor &+= 1
            }
        } else {
            var candidate = Self.baseAddress + (nextCursor % Self.maxOffset)
            nextCursor &+= 1
            while ipToDomain[candidate] != nil {
                candidate = Self.baseAddress + (nextCursor % Self.maxOffset)
                nextCursor &+= 1
            }
            assigned = candidate
        }

        domainToIP[domain] = assigned
        ipToDomain[assigned] = domain
        order.append(domain)
        return Self.formatIPv4(assigned)
    }

    func lookupDomain(forIP ip: String) -> String? {
        guard let value = RuleEngine.parseIPv4(ip) else { return nil }
        lock.lock(); defer { lock.unlock() }
        return ipToDomain[value]
    }

    func reset() {
        lock.lock()
        domainToIP.removeAll(keepingCapacity: false)
        ipToDomain.removeAll(keepingCapacity: false)
        order.removeAll(keepingCapacity: false)
        nextCursor = 0
        lock.unlock()
    }
}

/// Minimal RFC 1035 DNS wire parser & A-record synthesizer for Fake-IP DNS handling.
enum DNSMessage {
    struct Query: Equatable {
        let transactionID: UInt16
        let domain: String
        let qtype: UInt16
        let qclass: UInt16
        let questionEndOffset: Int
    }

    static let typeA: UInt16 = 1
    static let typeAAAA: UInt16 = 28
    static let typeSVCB: UInt16 = 64
    static let typeHTTPS: UInt16 = 65

    static func parseQuery(_ data: Data) -> Query? {
        let bytes = [UInt8](data)
        // Header is 12 bytes; QDCOUNT must be >= 1; QR bit (0x80) must be 0 (query)
        guard bytes.count >= 17 else { return nil }
        guard (bytes[2] & 0x80) == 0 else { return nil }
        let qdCount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdCount >= 1 else { return nil }
        let txID = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])

        var pos = 12
        var labels: [String] = []
        while pos < bytes.count {
            let len = Int(bytes[pos])
            pos += 1
            if len == 0 { break }
            // Reject compression pointers in question section
            guard (len & 0xC0) == 0, pos + len <= bytes.count else { return nil }
            guard let label = String(bytes: bytes[pos..<(pos + len)], encoding: .ascii) else { return nil }
            labels.append(label)
            pos += len
        }
        guard !labels.isEmpty, pos + 4 <= bytes.count else { return nil }
        let qtype = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
        let qclass = (UInt16(bytes[pos + 2]) << 8) | UInt16(bytes[pos + 3])
        pos += 4
        return Query(
            transactionID: txID,
            domain: labels.joined(separator: ".").lowercased(),
            qtype: qtype,
            qclass: qclass,
            questionEndOffset: pos
        )
    }

    /// Synthesizes a standard RFC 1035 DNS A-record reply for the given query packet.
    static func buildARecordResponse(query: Data, ipv4: String, ttl: UInt32 = 60) -> Data? {
        guard let parsed = parseQuery(query),
              let ipValue = RuleEngine.parseIPv4(ipv4) else { return nil }
        let bytes = [UInt8](query)
        let rdFlag = bytes[2] & 0x01 // preserve RD (Recursion Desired)

        var out = Data()
        out.reserveCapacity(parsed.questionEndOffset + 16)
        // Header (12 bytes)
        out.append(UInt8(parsed.transactionID >> 8))
        out.append(UInt8(parsed.transactionID & 0xFF))
        out.append(0x81 | rdFlag) // QR=1, Opcode=0, AA=0, TC=0, RD
        out.append(0x80)          // RA=1, RCODE=0 (NOERROR)
        out.append(contentsOf: [0x00, 0x01]) // QDCOUNT = 1
        out.append(contentsOf: [0x00, 0x01]) // ANCOUNT = 1
        out.append(contentsOf: [0x00, 0x00]) // NSCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // ARCOUNT = 0

        // Copy original Question section verbatim
        out.append(contentsOf: bytes[12..<parsed.questionEndOffset])

        // Answer RR: Name pointer to offset 12 (0xC00C)
        out.append(contentsOf: [0xC0, 0x0C])
        out.append(contentsOf: [0x00, 0x01]) // TYPE = A
        out.append(contentsOf: [0x00, 0x01]) // CLASS = IN
        out.append(UInt8((ttl >> 24) & 0xFF))
        out.append(UInt8((ttl >> 16) & 0xFF))
        out.append(UInt8((ttl >> 8) & 0xFF))
        out.append(UInt8(ttl & 0xFF))
        out.append(contentsOf: [0x00, 0x04]) // RDLENGTH = 4
        out.append(UInt8((ipValue >> 24) & 0xFF))
        out.append(UInt8((ipValue >> 16) & 0xFF))
        out.append(UInt8((ipValue >> 8) & 0xFF))
        out.append(UInt8(ipValue & 0xFF))
        return out
    }

    /// Synthesizes an empty `NOERROR` response (ANCOUNT=0) to suppress IPv6 (`AAAA`) or
    /// `HTTPS`/`SVCB` records for proxied domains so iOS 5G does not bypass the IPv4 tunnel.
    static func buildEmptyNoErrorResponse(query: Data) -> Data? {
        guard let parsed = parseQuery(query) else { return nil }
        let bytes = [UInt8](query)
        let rdFlag = bytes[2] & 0x01

        var out = Data()
        out.reserveCapacity(parsed.questionEndOffset)
        out.append(UInt8(parsed.transactionID >> 8))
        out.append(UInt8(parsed.transactionID & 0xFF))
        out.append(0x81 | rdFlag) // QR=1, RD
        out.append(0x80)          // RA=1, RCODE=0 (NOERROR)
        out.append(contentsOf: [0x00, 0x01]) // QDCOUNT = 1
        out.append(contentsOf: [0x00, 0x00]) // ANCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // NSCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // ARCOUNT = 0
        out.append(contentsOf: bytes[12..<parsed.questionEndOffset])
        return out
    }

    /// Synthesizes an `NXDOMAIN` response (RCODE=3) for rejected/ad-blocked domains.
    static func buildNXDomainResponse(query: Data) -> Data? {
        guard let parsed = parseQuery(query) else { return nil }
        let bytes = [UInt8](query)
        let rdFlag = bytes[2] & 0x01

        var out = Data()
        out.reserveCapacity(parsed.questionEndOffset)
        out.append(UInt8(parsed.transactionID >> 8))
        out.append(UInt8(parsed.transactionID & 0xFF))
        out.append(0x81 | rdFlag) // QR=1, RD
        out.append(0x83)          // RA=1, RCODE=3 (NXDOMAIN)
        out.append(contentsOf: [0x00, 0x01]) // QDCOUNT = 1
        out.append(contentsOf: [0x00, 0x00]) // ANCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // NSCOUNT = 0
        out.append(contentsOf: [0x00, 0x00]) // ARCOUNT = 0
        out.append(contentsOf: bytes[12..<parsed.questionEndOffset])
        return out
    }

    static func rewriteTransactionID(_ response: Data, to txID: UInt16) -> Data {
        guard response.count >= 2 else { return response }
        var copy = response
        copy[copy.startIndex] = UInt8(txID >> 8)
        copy[copy.startIndex + 1] = UInt8(txID & 0xFF)
        return copy
    }
}

/// Intercepts IPv4 UDP :53 packets inside `PacketFlowHevBridge` to provide:
/// - Instant Fake-IP (`198.18.1.x`) replies for proxied `A` queries (eliminates DNS poisoning).
/// - Empty `NOERROR` replies for proxied `AAAA`/`HTTPS`/`SVCB` queries (prevents 5G IPv6 tunnel bypass).
/// - Instant `NXDOMAIN` for rejected domains.
/// - Direct upstream resolution (`UDP :53` with RFC 8484 DoH fallback) + bounded cache for direct domains.
final class TunnelDNSHandler {
    static let directUpstreamIPv4s = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    static let directDoHURL = URL(string: "https://1.1.1.1/dns-query")!

    private struct CacheEntry {
        let response: Data
        let expiresAt: Date
    }

    private let ruleEngine: RuleEngine
    private let fakeIPPool: FakeIPPool
    private let queue = DispatchQueue(label: "dev.superv.app.tunnel-dns", attributes: .concurrent)
    private let stateLock = NSLock()
    private var directBypassHost: String
    private var cache: [String: CacheEntry] = [:]
    private var inFlightDirect = 0
    private var stopped = false
    private var ipIDCounter: UInt16 = 1

    private var fakeCount = 0
    private var directCount = 0
    private var suppressedCount = 0
    private var rejectedCount = 0

    private let maxCacheEntries = 256
    private let maxInFlightDirect = 64
    private let directCacheTTL: TimeInterval = 30
    private let dohSession: URLSession

    init(ruleEngine: RuleEngine, fakeIPPool: FakeIPPool, directBypassHost: String = "") {
        self.ruleEngine = ruleEngine
        self.fakeIPPool = fakeIPPool
        self.directBypassHost = directBypassHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 3
        config.timeoutIntervalForResource = 4
        config.allowsCellularAccess = true
        config.allowsExpensiveNetworkAccess = true
        config.allowsConstrainedNetworkAccess = true
        config.connectionProxyDictionary = [:]
        self.dohSession = URLSession(configuration: config)
    }

    deinit {
        dohSession.invalidateAndCancel()
    }

    func setDirectBypassHost(_ host: String) {
        stateLock.lock()
        directBypassHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        stateLock.unlock()
    }

    func clearCache() {
        stateLock.lock()
        cache.removeAll(keepingCapacity: false)
        stateLock.unlock()
    }

    func stop() {
        stateLock.lock()
        stopped = true
        cache.removeAll(keepingCapacity: false)
        stateLock.unlock()
        dohSession.invalidateAndCancel()
    }

    var summary: String {
        stateLock.lock(); defer { stateLock.unlock() }
        return "dns=\(fakeCount)/\(directCount)/\(suppressedCount)/\(rejectedCount)"
    }

    /// Returns `true` if the packet is a DNS UDP :53 query and was handled here.
    func handleIPv4Packet(_ packet: Data, writeReply: @escaping (Data) -> Void) -> Bool {
        guard packet.count >= 28 else { return false }
        let version = packet[packet.startIndex] >> 4
        guard version == 4 else { return false }
        let ihl = Int(packet[packet.startIndex] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 8 else { return false }
        // Protocol 17 = UDP
        guard packet[packet.startIndex + 9] == 17 else { return false }
        // Ignore fragmented IPv4 packets
        let flagsFrag = (UInt16(packet[packet.startIndex + 6]) << 8) | UInt16(packet[packet.startIndex + 7])
        guard (flagsFrag & 0x3FFF) == 0 else { return false }

        let udpStart = packet.startIndex + ihl
        let srcPort = (UInt16(packet[udpStart]) << 8) | UInt16(packet[udpStart + 1])
        let dstPort = (UInt16(packet[udpStart + 2]) << 8) | UInt16(packet[udpStart + 3])
        guard dstPort == 53 else { return false }

        let udpLen = Int((UInt16(packet[udpStart + 4]) << 8) | UInt16(packet[udpStart + 5]))
        guard udpLen >= 8, ihl + udpLen <= packet.count else { return false }

        let dnsPayload = Data(packet[(udpStart + 8)..<(udpStart + udpLen)])
        guard let query = DNSMessage.parseQuery(dnsPayload) else { return false }

        let origSrcIP = Data(packet[(packet.startIndex + 12)..<(packet.startIndex + 16)])
        let origDstIP = Data(packet[(packet.startIndex + 16)..<(packet.startIndex + 20)])

        let emit: (Data) -> Void = { [weak self] dnsReply in
            guard let self else { return }
            let ipID = self.nextIPID()
            let replyPacket = Self.buildIPv4UDPPacket(
                srcIP: origDstIP,
                dstIP: origSrcIP,
                srcPort: dstPort,
                dstPort: srcPort,
                payload: dnsReply,
                ipID: ipID
            )
            writeReply(replyPacket)
        }

        let domain = query.domain
        let bypassDirect = isAlwaysDirectDomain(domain)
        let action: RuleAction = bypassDirect ? .direct : ruleEngine.evaluate(host: domain, port: 443).action

        switch action {
        case .reject:
            stateLock.lock(); rejectedCount += 1; stateLock.unlock()
            if let nx = DNSMessage.buildNXDomainResponse(query: dnsPayload) {
                emit(nx)
            }
            return true

        case .proxy:
            if query.qtype == DNSMessage.typeA {
                stateLock.lock(); fakeCount += 1; stateLock.unlock()
                let fakeIP = fakeIPPool.allocate(domain: domain)
                if let reply = DNSMessage.buildARecordResponse(query: dnsPayload, ipv4: fakeIP, ttl: 15) {
                    emit(reply)
                }
            } else {
                stateLock.lock(); suppressedCount += 1; stateLock.unlock()
                if let empty = DNSMessage.buildEmptyNoErrorResponse(query: dnsPayload) {
                    emit(empty)
                }
            }
            return true

        case .direct:
            stateLock.lock(); directCount += 1; stateLock.unlock()
            let cacheKey = "\(domain)#\(query.qtype)"
            if let cached = lookupCache(key: cacheKey) {
                emit(DNSMessage.rewriteTransactionID(cached, to: query.transactionID))
                return true
            }
            forwardDirectQuery(dnsPayload, cacheKey: cacheKey, txID: query.transactionID, emit: emit)
            return true
        }
    }

    private func isAlwaysDirectDomain(_ domain: String) -> Bool {
        if !domain.contains(".") || domain.hasSuffix(".local") || domain == "cloudflare-dns.com" || domain == "dns.google" {
            return true
        }
        stateLock.lock()
        let bypass = directBypassHost
        stateLock.unlock()
        return !bypass.isEmpty && (domain == bypass || domain.hasSuffix("." + bypass))
    }

    private func nextIPID() -> UInt16 {
        stateLock.lock(); defer { stateLock.unlock() }
        let id = ipIDCounter
        ipIDCounter &+= 1
        return id
    }

    private func lookupCache(key: String) -> Data? {
        let now = Date()
        stateLock.lock(); defer { stateLock.unlock() }
        guard let entry = cache[key] else { return nil }
        if entry.expiresAt > now { return entry.response }
        cache.removeValue(forKey: key)
        return nil
    }

    private func storeCache(key: String, response: Data) {
        guard response.count >= 12 else { return }
        let rcode = response[response.startIndex + 3] & 0x0F
        guard rcode == 0 else { return }
        let expiresAt = Date().addingTimeInterval(directCacheTTL)
        stateLock.lock()
        if cache.count >= maxCacheEntries {
            let now = Date()
            cache = cache.filter { $0.value.expiresAt > now }
            if cache.count >= maxCacheEntries, let victim = cache.keys.first {
                cache.removeValue(forKey: victim)
            }
        }
        cache[key] = CacheEntry(response: response, expiresAt: expiresAt)
        stateLock.unlock()
    }

    private func forwardDirectQuery(
        _ queryData: Data,
        cacheKey: String,
        txID: UInt16,
        emit: @escaping (Data) -> Void
    ) {
        let allowed: Bool = stateLock.withLock {
            guard !stopped, inFlightDirect < maxInFlightDirect else { return false }
            inFlightDirect += 1
            return true
        }
        guard allowed else {
            if let empty = DNSMessage.buildEmptyNoErrorResponse(query: queryData) { emit(empty) }
            return
        }

        let finish: (Data?) -> Void = { [weak self] resp in
            guard let self else { return }
            let isStopped: Bool = self.stateLock.withLock {
                self.inFlightDirect = max(0, self.inFlightDirect - 1)
                return self.stopped
            }
            guard !isStopped else { return }
            if let resp, resp.count >= 12 {
                self.storeCache(key: cacheKey, response: resp)
                emit(DNSMessage.rewriteTransactionID(resp, to: txID))
            }
        }

        sendUDPDirect(queryData, server: Self.directUpstreamIPv4s[0], timeoutSeconds: 1.0) { [weak self] udpResp in
            if let udpResp, udpResp.count >= 12 {
                finish(udpResp)
                return
            }
            guard let self else { return }
            let secondary = Self.directUpstreamIPv4s.count > 2 ? Self.directUpstreamIPv4s[2] : Self.directUpstreamIPv4s[0]
            self.sendUDPDirect(queryData, server: secondary, timeoutSeconds: 1.0) { [weak self] secondResp in
                if let secondResp, secondResp.count >= 12 {
                    finish(secondResp)
                    return
                }
                guard let self else { return }
                // Fallback to RFC 8484 DoH by IP when corporate Wi-Fi blocks outbound UDP :53.
                self.sendDoHDirect(queryData) { dohResp in
                    finish(dohResp)
                }
            }
        }
    }

    private func sendUDPDirect(
        _ queryData: Data,
        server: String,
        timeoutSeconds: Double,
        completion: @escaping (Data?) -> Void
    ) {
        let params = NWParameters.udp
        params.prohibitExpensivePaths = false
        params.prohibitConstrainedPaths = false
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(server), port: NWEndpoint.Port(rawValue: 53)!)
        let conn = NWConnection(to: endpoint, using: params)

        final class Box {
            let lock = NSLock()
            var done = false
            func finish(_ data: Data?, conn: NWConnection, cb: (Data?) -> Void) {
                let shouldRun: Bool = lock.withLock {
                    guard !done else { return false }
                    done = true
                    return true
                }
                guard shouldRun else { return }
                conn.cancel()
                cb(data)
            }
        }
        let box = Box()

        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                conn.send(content: queryData, completion: .contentProcessed { err in
                    if err != nil {
                        box.finish(nil, conn: conn, cb: completion)
                        return
                    }
                    conn.receiveMessage { data, _, _, recvErr in
                        if recvErr == nil, let data, data.count >= 12 {
                            box.finish(data, conn: conn, cb: completion)
                        } else {
                            box.finish(nil, conn: conn, cb: completion)
                        }
                    }
                })
            case .failed:
                box.finish(nil, conn: conn, cb: completion)
            default:
                break
            }
        }
        conn.start(queue: queue)
        queue.asyncAfter(deadline: .now() + timeoutSeconds) {
            box.finish(nil, conn: conn, cb: completion)
        }
    }

    private func sendDoHDirect(_ queryData: Data, completion: @escaping (Data?) -> Void) {
        var req = URLRequest(url: Self.directDoHURL)
        req.httpMethod = "POST"
        req.httpBody = queryData
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        let task = dohSession.dataTask(with: req) { data, resp, err in
            guard err == nil,
                  let http = resp as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode),
                  let data, data.count >= 12 else {
                completion(nil)
                return
            }
            completion(data)
        }
        task.resume()
    }

    /// Builds a valid IPv4 + UDP datagram with RFC 791 header checksum and RFC 768 UDP checksum.
    static func buildIPv4UDPPacket(
        srcIP: Data,
        dstIP: Data,
        srcPort: UInt16,
        dstPort: UInt16,
        payload: Data,
        ipID: UInt16
    ) -> Data {
        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen
        var pkt = [UInt8](repeating: 0, count: totalLen)

        // IPv4 header (20 bytes)
        pkt[0] = 0x45
        pkt[1] = 0x00
        pkt[2] = UInt8((totalLen >> 8) & 0xFF)
        pkt[3] = UInt8(totalLen & 0xFF)
        pkt[4] = UInt8((ipID >> 8) & 0xFF)
        pkt[5] = UInt8(ipID & 0xFF)
        pkt[6] = 0x40 // Don't Fragment
        pkt[7] = 0x00
        pkt[8] = 64   // TTL
        pkt[9] = 17   // UDP
        pkt[10] = 0
        pkt[11] = 0
        for i in 0..<4 {
            pkt[12 + i] = srcIP[srcIP.startIndex + i]
            pkt[16 + i] = dstIP[dstIP.startIndex + i]
        }

        // IPv4 header checksum
        let ipSum = onesComplementChecksum(pkt, offset: 0, length: 20, initialSum: 0)
        pkt[10] = UInt8((ipSum >> 8) & 0xFF)
        pkt[11] = UInt8(ipSum & 0xFF)

        // UDP header (8 bytes)
        pkt[20] = UInt8((srcPort >> 8) & 0xFF)
        pkt[21] = UInt8(srcPort & 0xFF)
        pkt[22] = UInt8((dstPort >> 8) & 0xFF)
        pkt[23] = UInt8(dstPort & 0xFF)
        pkt[24] = UInt8((udpLen >> 8) & 0xFF)
        pkt[25] = UInt8(udpLen & 0xFF)
        pkt[26] = 0
        pkt[27] = 0

        payload.copyBytes(to: &pkt[28], count: payload.count)

        // UDP pseudo-header + UDP segment checksum
        var pseudoSum: UInt32 = 0
        for i in stride(from: 12, to: 20, by: 2) {
            pseudoSum += (UInt32(pkt[i]) << 8) | UInt32(pkt[i + 1])
        }
        pseudoSum += 17 // protocol UDP
        pseudoSum += UInt32(udpLen)
        var udpSum = onesComplementChecksum(pkt, offset: 20, length: udpLen, initialSum: pseudoSum)
        if udpSum == 0 { udpSum = 0xFFFF }
        pkt[26] = UInt8((udpSum >> 8) & 0xFF)
        pkt[27] = UInt8(udpSum & 0xFF)

        return Data(pkt)
    }

    static func onesComplementChecksum(_ bytes: [UInt8], offset: Int, length: Int, initialSum: UInt32) -> UInt16 {
        var sum = initialSum
        let end = offset + length
        var i = offset
        while i + 1 < end {
            sum += (UInt32(bytes[i]) << 8) | UInt32(bytes[i + 1])
            i += 2
        }
        if i < end {
            sum += UInt32(bytes[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}

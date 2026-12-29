import Foundation

/// Bounded LRU Fake-IP pool (`198.18.0.2` – `198.19.255.254`, RFC 2544 benchmarking range)
/// plus a minimal pure-Swift DNS wire codec for intercepting A-record queries inside the tunnel.
/// Capped at 4,096 entries (< 512 KB RAM) to stay safely under iOS PacketTunnel's 50 MB Jetsam ceiling.
final class FakeIPPool {
    static let baseAddress: UInt32 = 0xC612_0002 // 198.18.0.2 (198.18.0.1 is tunnelLocalIPv4)
    static let maxOffset: UInt32 = 0x0001_FFFC   // up to 198.19.255.254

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
        // 198.18.0.0/15 excluding 198.18.0.0 and 198.18.0.1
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
}

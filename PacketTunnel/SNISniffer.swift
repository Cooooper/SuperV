import Foundation

/// Pure-Swift passive sniffer that extracts hostnames from the first bytes of a TCP stream
/// (TLS ClientHello SNI extension or plaintext HTTP `Host:` header) so L3 TUN flows can be
/// matched against domain rules and displayed with real hostnames in Traffic Inspector.
enum SNISniffer {
    static func extractHost(from data: Data) -> String? {
        if let sni = extractTLSSNI(from: data) {
            return sni
        }
        return extractHTTPHost(from: data)
    }

    /// Parse RFC 6066 TLS ClientHello Server Name Indication (extension type 0x0000).
    static func extractTLSSNI(from data: Data) -> String? {
        let bytes = [UInt8](data)
        // TLS Record Header: type(1) == 0x16 (Handshake), version(2), length(2)
        guard bytes.count >= 5, bytes[0] == 0x16 else { return nil }
        let recordLength = Int(bytes[3]) << 8 | Int(bytes[4])
        let recordEnd = min(bytes.count, 5 + recordLength)
        var pos = 5

        // Handshake header: msg_type(1) == 0x01 (ClientHello), length(3)
        guard pos + 4 <= recordEnd, bytes[pos] == 0x01 else { return nil }
        let hsLen = (Int(bytes[pos + 1]) << 16) | (Int(bytes[pos + 2]) << 8) | Int(bytes[pos + 3])
        pos += 4
        let hsEnd = min(recordEnd, pos + hsLen)

        // client_version(2) + random(32)
        guard pos + 34 <= hsEnd else { return nil }
        pos += 34

        // session_id
        guard pos + 1 <= hsEnd else { return nil }
        let sessionIDLen = Int(bytes[pos])
        pos += 1 + sessionIDLen

        // cipher_suites
        guard pos + 2 <= hsEnd else { return nil }
        let cipherSuitesLen = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
        pos += 2 + cipherSuitesLen

        // compression_methods
        guard pos + 1 <= hsEnd else { return nil }
        let compMethodsLen = Int(bytes[pos])
        pos += 1 + compMethodsLen

        // extensions
        guard pos + 2 <= hsEnd else { return nil }
        let extensionsLen = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
        pos += 2
        let extEnd = min(hsEnd, pos + extensionsLen)

        while pos + 4 <= extEnd {
            let extType = Int(bytes[pos]) << 8 | Int(bytes[pos + 1])
            let extLen = Int(bytes[pos + 2]) << 8 | Int(bytes[pos + 3])
            pos += 4
            guard pos + extLen <= extEnd else { return nil }

            if extType == 0x0000 { // server_name
                var sniPos = pos
                guard sniPos + 2 <= pos + extLen else { return nil }
                let listLen = Int(bytes[sniPos]) << 8 | Int(bytes[sniPos + 1])
                sniPos += 2
                let listEnd = min(pos + extLen, sniPos + listLen)

                while sniPos + 3 <= listEnd {
                    let nameType = bytes[sniPos]
                    let nameLen = Int(bytes[sniPos + 1]) << 8 | Int(bytes[sniPos + 2])
                    sniPos += 3
                    guard sniPos + nameLen <= listEnd else { return nil }
                    if nameType == 0x00, nameLen > 0 {
                        let nameBytes = bytes[sniPos..<(sniPos + nameLen)]
                        if let host = String(bytes: nameBytes, encoding: .utf8)?
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                            .lowercased(),
                           !host.isEmpty {
                            return host
                        }
                    }
                    sniPos += nameLen
                }
                return nil
            }
            pos += extLen
        }
        return nil
    }

    /// Extract `Host:` header from plaintext HTTP/1.x requests.
    static func extractHTTPHost(from data: Data) -> String? {
        guard !data.isEmpty else { return nil }
        let prefix = data.prefix(4096)
        guard let text = String(data: prefix, encoding: .ascii) ?? String(data: prefix, encoding: .utf8) else {
            return nil
        }
        let methods = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "]
        guard methods.contains(where: { text.hasPrefix($0) }) else { return nil }
        for line in text.split(separator: "\r\n", omittingEmptySubsequences: false) {
            if line.isEmpty { break }
            let lower = line.lowercased()
            if lower.hasPrefix("host:") {
                let raw = line.dropFirst(5).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !raw.isEmpty else { return nil }
                if raw.hasPrefix("[") {
                    if let close = raw.firstIndex(of: "]") {
                        return String(raw[raw.index(after: raw.startIndex)..<close]).lowercased()
                    }
                }
                if let colon = raw.lastIndex(of: ":") {
                    return String(raw[..<colon]).lowercased()
                }
                return raw.lowercased()
            }
        }
        return nil
    }
}

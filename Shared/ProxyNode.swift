import Foundation
import Darwin
import Network

struct ProxyNode: Codable, Identifiable, Hashable {
    var id: String { name }
    let name: String
    /// http | https | socks5 | ss
    let type: String
    let server: String
    let port: Int
    let username: String?
    let password: String?
    let skipCertVerify: Bool
    /// Shadowsocks cipher, e.g. aes-256-gcm / chacha20-ietf-poly1305
    let cipher: String?

    init(
        name: String,
        type: String,
        server: String,
        port: Int,
        username: String? = nil,
        password: String? = nil,
        skipCertVerify: Bool = false,
        cipher: String? = nil
    ) {
        self.name = name
        self.type = type
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.skipCertVerify = skipCertVerify
        self.cipher = cipher
    }

    var displayTitle: String {
        if type == "ss", let cipher {
            return "\(name) · ss/\(cipher) \(server):\(port)"
        }
        return "\(name) · \(type) \(server):\(port)"
    }

    static func resolveIPv4(_ host: String) -> String? {
        if IPv4Address(host) != nil { return host }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        var results: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &results) == 0, let results else { return nil }
        defer { freeaddrinfo(results) }
        guard let address = results.pointee.ai_addr else { return nil }
        return address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { socketAddress in
            var ipv4 = socketAddress.pointee.sin_addr
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &ipv4, &text, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
            return String(cString: text)
        }
    }
}

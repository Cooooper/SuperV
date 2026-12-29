import Foundation
import Darwin
import Network

struct ProxyNode: Codable, Identifiable, Hashable {
    var id: String { name }
    let name: String
    /// http | https | socks5 | ss | trojan | vless
    let type: String
    let server: String
    let port: Int
    let username: String?
    let password: String?
    let skipCertVerify: Bool
    /// Shadowsocks cipher, e.g. aes-256-gcm / chacha20-ietf-poly1305 / 2022-blake3-aes-256-gcm
    let cipher: String?
    /// Optional TLS SNI override (Trojan / VLESS / HTTPS)
    let sni: String?
    /// Optional UUID (VLESS)
    let uuid: String?
    /// Optional flow control string (VLESS)
    let flow: String?
    /// Whether transport uses TLS (VLESS / HTTPS / Trojan)
    let tls: Bool

    enum CodingKeys: String, CodingKey {
        case name, type, server, port, username, password, skipCertVerify, cipher, sni, uuid, flow, tls
    }

    init(
        name: String,
        type: String,
        server: String,
        port: Int,
        username: String? = nil,
        password: String? = nil,
        skipCertVerify: Bool = false,
        cipher: String? = nil,
        sni: String? = nil,
        uuid: String? = nil,
        flow: String? = nil,
        tls: Bool = false
    ) {
        self.name = name
        self.type = type
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.skipCertVerify = skipCertVerify
        self.cipher = cipher
        self.sni = sni
        self.uuid = uuid
        self.flow = flow
        self.tls = tls
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        type = try c.decode(String.self, forKey: .type)
        server = try c.decode(String.self, forKey: .server)
        port = try c.decode(Int.self, forKey: .port)
        username = try c.decodeIfPresent(String.self, forKey: .username)
        password = try c.decodeIfPresent(String.self, forKey: .password)
        skipCertVerify = try c.decodeIfPresent(Bool.self, forKey: .skipCertVerify) ?? false
        cipher = try c.decodeIfPresent(String.self, forKey: .cipher)
        sni = try c.decodeIfPresent(String.self, forKey: .sni)
        uuid = try c.decodeIfPresent(String.self, forKey: .uuid)
        flow = try c.decodeIfPresent(String.self, forKey: .flow)
        let defaultTLS = type.lowercased() == "trojan" || type.lowercased() == "https"
        tls = try c.decodeIfPresent(Bool.self, forKey: .tls) ?? defaultTLS
    }

    var effectiveSNI: String {
        if let sni, !sni.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return sni
        }
        return server
    }

    var protocolBadge: String {
        switch type.lowercased() {
        case "ss", "shadowsocks":
            if cipher?.lowercased().hasPrefix("2022-blake3-") == true {
                return "SS2022"
            }
            return "SS"
        case "trojan": return "Trojan"
        case "vless": return tls ? "VLESS+TLS" : "VLESS"
        case "socks5": return "SOCKS5"
        case "https": return "HTTPS"
        case "http": return "HTTP"
        default: return type.uppercased()
        }
    }

    var displayTitle: String {
        if type == "ss", let cipher {
            return "\(name) · ss/\(cipher) \(server):\(port)"
        }
        return "\(name) · \(protocolBadge) \(server):\(port)"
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

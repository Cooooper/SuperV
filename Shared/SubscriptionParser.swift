import Foundation

enum SubscriptionParser {
    enum ParseError: LocalizedError {
        case empty
        case noSupportedNodes(total: Int, kinds: String)

        var errorDescription: String? {
            switch self {
            case .empty: return "订阅内容为空"
            case .noSupportedNodes(let total, let kinds):
                return "共 \(total) 个节点（\(kinds)），没有可用的 http/https/socks5/ss(AEAD)"
            }
        }
    }

    /// Auto-detect Clash YAML or Surge conf.
    static func parse(text: String) throws -> [ProxyNode] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw ParseError.empty }

        if trimmed.contains("proxies:") || trimmed.hasPrefix("mixed-port:") || trimmed.hasPrefix("port:") {
            let nodes = try ClashSubscriptionParser.parse(yaml: trimmed)
            if nodes.isEmpty {
                throw ParseError.noSupportedNodes(total: estimateClashProxyCount(trimmed), kinds: "Clash")
            }
            return nodes
        }

        if trimmed.contains("[Proxy]") || trimmed.contains("#!MANAGED-CONFIG") || trimmed.contains("[General]") {
            let (nodes, total) = SurgeSubscriptionParser.parse(conf: trimmed)
            if nodes.isEmpty {
                let inv = SurgeSubscriptionParser.inventory(trimmed)
                throw ParseError.noSupportedNodes(total: total, kinds: inv.isEmpty ? "Surge" : inv)
            }
            return nodes
        }

        if let nodes = try? ClashSubscriptionParser.parse(yaml: trimmed), !nodes.isEmpty {
            return nodes
        }
        let (nodes, total) = SurgeSubscriptionParser.parse(conf: trimmed)
        if nodes.isEmpty {
            throw ParseError.noSupportedNodes(total: max(total, 1), kinds: "未知格式")
        }
        return nodes
    }

    private static func estimateClashProxyCount(_ text: String) -> Int {
        text.components(separatedBy: .newlines)
            .filter { $0.trimmingCharacters(in: .whitespaces).hasPrefix("- name:") || $0.contains("type:") }
            .count / 2
    }
}

enum SurgeSubscriptionParser {
    /// Returns (supported nodes, total proxy lines seen).
    static func parse(conf text: String) -> ([ProxyNode], Int) {
        let lines = text.components(separatedBy: .newlines)
        var inProxy = false
        var nodes: [ProxyNode] = []
        var total = 0

        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { continue }
            if line.hasPrefix("[") {
                inProxy = (line == "[Proxy]" || line.hasPrefix("[Proxy]"))
                continue
            }
            guard inProxy else { continue }
            guard let eq = line.firstIndex(of: "=") else { continue }
            total += 1
            let name = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
            let rhs = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            let parts = splitCSV(rhs)
            guard let type = parts.first?.lowercased() else { continue }
            let kv = parseKV(parts)

            switch type {
            case "http", "https", "socks5", "socks5-tls":
                guard parts.count >= 3, let port = Int(parts[2]) else { continue }
                let server = parts[1]
                var user: String?
                var pass: String?
                if parts.count >= 5, !parts[3].contains("="), !parts[4].contains("=") {
                    user = parts[3]
                    pass = parts[4]
                }
                let mapped = (type == "socks5-tls") ? "socks5" : type
                nodes.append(
                    ProxyNode(
                        name: name,
                        type: mapped,
                        server: server,
                        port: port,
                        username: user,
                        password: pass,
                        skipCertVerify: rhs.contains("skip-cert-verify=true")
                    )
                )
            case "ss", "custom":
                // Surge: name = ss, host, port, encrypt-method=aes-256-gcm|2022-blake3-*, password=xxx
                guard parts.count >= 3, let port = Int(parts[2]) else { continue }
                let server = parts[1]
                let method = (kv["encrypt-method"] ?? kv["method"] ?? "").lowercased()
                let password = kv["password"]
                var methodNorm = method
                if methodNorm == "chacha20-poly1305" { methodNorm = "chacha20-ietf-poly1305" }
                let supported = [
                    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                ]
                guard let password, supported.contains(methodNorm) else { continue }
                nodes.append(
                    ProxyNode(
                        name: name,
                        type: "ss",
                        server: server,
                        port: port,
                        password: password,
                        skipCertVerify: rhs.contains("skip-cert-verify=true"),
                        cipher: methodNorm
                    )
                )
            default:
                continue
            }
        }
        return (uniqueByName(nodes), total)
    }

    /// Count proxy kinds in Surge conf for better errors.
    static func inventory(_ text: String) -> String {
        let lines = text.components(separatedBy: .newlines)
        var inProxy = false
        var counts: [String: Int] = [:]
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                inProxy = line.hasPrefix("[Proxy]")
                continue
            }
            guard inProxy, let eq = line.firstIndex(of: "=") else { continue }
            let rhs = String(line[line.index(after: eq)...])
            let type = rhs.split(separator: ",").first?.trimmingCharacters(in: .whitespaces).lowercased() ?? "?"
            let method: String = {
                for part in rhs.split(separator: ",") {
                    let p = part.trimmingCharacters(in: .whitespaces)
                    if p.lowercased().hasPrefix("encrypt-method=") {
                        return String(p.dropFirst("encrypt-method=".count)).lowercased()
                    }
                }
                return ""
            }()
            let key = method.isEmpty ? type : "\(type)/\(method)"
            counts[key, default: 0] += 1
        }
        return counts.sorted { $0.key < $1.key }.map { "\($0.key)×\($0.value)" }.joined(separator: ", ")
    }

    private static func parseKV(_ parts: [String]) -> [String: String] {
        var map: [String: String] = [:]
        for p in parts {
            guard let idx = p.firstIndex(of: "=") else { continue }
            let k = String(p[..<idx]).trimmingCharacters(in: .whitespaces).lowercased()
            let v = String(p[p.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
            map[k] = v
        }
        return map
    }

    private static func splitCSV(_ s: String) -> [String] {
        var out: [String] = []
        var cur = ""
        var inQuote = false
        for ch in s {
            if ch == "\"" {
                inQuote.toggle()
                continue
            }
            if ch == "," && !inQuote {
                out.append(cur.trimmingCharacters(in: .whitespaces))
                cur = ""
            } else {
                cur.append(ch)
            }
        }
        out.append(cur.trimmingCharacters(in: .whitespaces))
        return out.filter { !$0.isEmpty }
    }

    private static func uniqueByName(_ nodes: [ProxyNode]) -> [ProxyNode] {
        var seen = Set<String>()
        return nodes.filter { seen.insert($0.name).inserted }
    }
}

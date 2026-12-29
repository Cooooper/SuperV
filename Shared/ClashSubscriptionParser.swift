import Foundation

enum ClashSubscriptionParser {
    /// Minimal Clash YAML parser for `proxies:` list.
    /// Supports http / https(tls) / socks5 / ss (AEAD + SS2022) / trojan / vless.
    static func parse(yaml text: String) throws -> [ProxyNode] {
        let lines = text.components(separatedBy: .newlines)
        var nodes: [ProxyNode] = []
        var inProxies = false
        var current: [String: String] = [:]

        func flush() {
            guard let name = current["name"],
                  let type = current["type"]?.lowercased(),
                  let server = current["server"],
                  let portStr = current["port"],
                  let port = Int(portStr) else {
                current.removeAll()
                return
            }

            let tls = (current["tls"]?.lowercased() == "true")
            var mappedType = type
            if type == "http", tls { mappedType = "https" }

            let user = normalized(current["username"])
            let pass = normalized(current["password"])
            let skip = (current["skip-cert-verify"]?.lowercased() == "true")
            let sni = normalized(current["sni"]) ?? normalized(current["servername"])
            let uuid = normalized(current["uuid"])
            let flow = normalized(current["flow"])
            let cipher = normalized(current["cipher"])
                ?? normalized(current["encrypt-method"])
                ?? normalized(current["method"])

            switch mappedType {
            case "http", "https", "socks5":
                nodes.append(
                    ProxyNode(
                        name: cleanName(name, server: server, port: port),
                        type: mappedType,
                        server: server,
                        port: port,
                        username: user,
                        password: pass,
                        skipCertVerify: skip,
                        sni: sni,
                        tls: mappedType == "https"
                    )
                )
            case "ss", "shadowsocks":
                guard let cipher, let pass else {
                    current.removeAll()
                    return
                }
                var method = cipher.lowercased()
                if method == "chacha20-poly1305" { method = "chacha20-ietf-poly1305" }
                let supported = [
                    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                ]
                guard supported.contains(method) else {
                    current.removeAll()
                    return
                }
                nodes.append(
                    ProxyNode(
                        name: cleanName(name, server: server, port: port),
                        type: "ss",
                        server: server,
                        port: port,
                        username: nil,
                        password: pass,
                        skipCertVerify: skip,
                        cipher: method
                    )
                )
            case "trojan":
                guard let pass else {
                    current.removeAll()
                    return
                }
                // Only plain TLS TCP Trojan is supported natively (skip ws/grpc transports cleanly).
                let network = normalized(current["network"])?.lowercased()
                if let network, network != "tcp" {
                    current.removeAll()
                    return
                }
                nodes.append(
                    ProxyNode(
                        name: cleanName(name, server: server, port: port),
                        type: "trojan",
                        server: server,
                        port: port,
                        password: pass,
                        skipCertVerify: skip,
                        sni: sni,
                        tls: true
                    )
                )
            case "vless":
                guard let uuid else {
                    current.removeAll()
                    return
                }
                let network = normalized(current["network"])?.lowercased()
                if let network, network != "tcp" {
                    current.removeAll()
                    return
                }
                // Skip Reality-only nodes that require X25519 reality-opts.
                if normalized(current["public-key"]) != nil || normalized(current["short-id"]) != nil {
                    current.removeAll()
                    return
                }
                let useTLS = tls || current["tls"] == nil && port == 443
                nodes.append(
                    ProxyNode(
                        name: cleanName(name, server: server, port: port),
                        type: "vless",
                        server: server,
                        port: port,
                        skipCertVerify: skip,
                        sni: sni,
                        uuid: uuid,
                        flow: flow,
                        tls: useTLS
                    )
                )
            default:
                break
            }
            current.removeAll()
        }

        for raw in lines {
            let line = raw.replacingOccurrences(of: "\t", with: "    ")
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            if trimmed.hasPrefix("proxies:") {
                inProxies = true
                continue
            }
            if inProxies, trimmed.hasPrefix("proxy-groups:") || trimmed.hasPrefix("rules:") || trimmed.hasPrefix("rule-providers:") {
                flush()
                break
            }
            guard inProxies else { continue }
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }

            if trimmed.hasPrefix("- ") || trimmed == "-" {
                flush()
                if trimmed.dropFirst(2).first(where: { !$0.isWhitespace }) == "{" {
                    let inline = trimmed.dropFirst(2).trimmingCharacters(in: .whitespaces)
                    current = parseInlineMap(inline)
                    flush()
                } else if trimmed.hasPrefix("- ") {
                    let rest = String(trimmed.dropFirst(2))
                    if let idx = rest.firstIndex(of: ":") {
                        let key = String(rest[..<idx]).trimmingCharacters(in: .whitespaces)
                        let value = unquote(String(rest[rest.index(after: idx)...]).trimmingCharacters(in: .whitespaces))
                        current[key] = value
                    }
                }
                continue
            }

            if let idx = trimmed.firstIndex(of: ":") {
                let key = String(trimmed[..<idx]).trimmingCharacters(in: .whitespaces)
                var value = String(trimmed[trimmed.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
                value = unquote(value)
                current[key] = value
            }
        }
        flush()

        var seen = Set<String>()
        return nodes.filter { seen.insert($0.name).inserted }
    }

    private static func normalized(_ v: String?) -> String? {
        guard let v else { return nil }
        let t = v.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty || t.lowercased() == "null" || t.lowercased() == "none" { return nil }
        return t
    }

    private static func unquote(_ value: String) -> String {
        let text = value.trimmingCharacters(in: .whitespaces)
        guard text.count >= 2 else { return text }
        if text.first == "'", text.last == "'" {
            return text.dropFirst().dropLast().replacingOccurrences(of: "''", with: "'")
        }
        guard text.first == "\"", text.last == "\"" else { return text }
        let scalars = Array(text.dropFirst().dropLast().unicodeScalars)
        var result = String.UnicodeScalarView()
        var index = 0
        while index < scalars.count {
            let scalar = scalars[index]
            index += 1
            guard scalar == "\\", index < scalars.count else {
                result.append(scalar)
                continue
            }

            let escape = scalars[index]
            index += 1
            if let length = unicodeEscapeLengths[escape], index + length <= scalars.count,
               let number = UInt32(String(String.UnicodeScalarView(scalars[index..<index + length])), radix: 16),
               let decoded = Unicode.Scalar(number) {
                result.append(decoded)
                index += length
            } else if let decoded = yamlEscapes[escape] {
                result.append(decoded)
            } else {
                result.append(scalar)
                result.append(escape)
            }
        }
        return String(result)
    }

    private static let unicodeEscapeLengths: [Unicode.Scalar: Int] = ["x": 2, "u": 4, "U": 8]
    private static let yamlEscapes: [Unicode.Scalar: Unicode.Scalar] = [
        "0": "\u{0}", "a": "\u{7}", "b": "\u{8}", "t": "\t", "\t": "\t", "n": "\n", "v": "\u{b}", "f": "\u{c}",
        "r": "\r", "e": "\u{1b}", " ": " ", "\"": "\"", "/": "/", "\\": "\\", "N": "\u{85}", "_": "\u{a0}",
        "L": "\u{2028}", "P": "\u{2029}",
    ]

    private static func cleanName(_ name: String, server: String, port: Int) -> String {
        let readable = String(String.UnicodeScalarView(name.unicodeScalars.map { scalar in
            scalar.properties.generalCategory == .control || CharacterSet.newlines.contains(scalar) ? " " : scalar
        })).trimmingCharacters(in: .whitespaces)
        return readable.isEmpty ? "\(server):\(port)" : readable
    }

    private static func parseInlineMap(_ text: String) -> [String: String] {
        guard let end = text.lastIndex(of: "}") else { return [:] }
        let body = text[text.index(after: text.startIndex)..<end]
        var map: [String: String] = [:]
        var fieldStart = body.startIndex
        var quote: Character?
        var escaped = false
        var depth = 0

        func readField(endingAt end: String.Index) {
            let part = body[fieldStart..<end]
            guard let colon = part.firstIndex(of: ":") else { return }
            let key = unquote(String(part[..<colon]))
            let value = unquote(String(part[part.index(after: colon)...]))
            map[key] = value
        }

        for index in body.indices {
            let character = body[index]
            if let activeQuote = quote {
                if escaped {
                    escaped = false
                } else if activeQuote == "\"", character == "\\" {
                    escaped = true
                } else if activeQuote == "'", character == "'",
                          body.index(after: index) < body.endIndex, body[body.index(after: index)] == "'" {
                    escaped = true
                } else if character == activeQuote {
                    quote = nil
                }
            } else if (character == "\"" || character == "'"),
                      let colon = body[fieldStart..<index].firstIndex(of: ":"),
                      body[body.index(after: colon)..<index].allSatisfy(\.isWhitespace) {
                quote = character
            } else if character == "[" || character == "{" {
                depth += 1
            } else if character == "]" || character == "}" {
                depth = max(0, depth - 1)
            } else if character == ",", depth == 0 {
                readField(endingAt: index)
                fieldStart = body.index(after: index)
            }
        }
        readField(endingAt: body.endIndex)
        return map
    }
}

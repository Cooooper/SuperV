package dev.superv.app.core.parser

import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.rules.RuleEngine
import dev.superv.app.core.rules.RoutingRule

object SubscriptionParser {
    class ParseException(message: String) : IllegalArgumentException(message)

    data class ParsedBundle(
        val nodes: List<ProxyNode>,
        val rules: List<RoutingRule>
    )

    fun parse(text: String): List<ProxyNode> = parseWithRules(text).nodes

    fun parseWithRules(text: String): ParsedBundle {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) throw ParseException("订阅内容为空")

        if (trimmed.contains("proxies:") || trimmed.startsWith("mixed-port:") || trimmed.startsWith("port:")) {
            val nodes = ClashSubscriptionParser.parse(trimmed)
            if (nodes.isEmpty()) {
                throw ParseException("未找到可用的 http/https/socks5/ss/trojan/vless 节点（Clash）")
            }
            return ParsedBundle(nodes, RuleEngine.parseClashRules(trimmed))
        }

        if (trimmed.contains("[Proxy]") || trimmed.contains("#!MANAGED-CONFIG") || trimmed.contains("[General]")) {
            val (nodes, total) = SurgeSubscriptionParser.parse(trimmed)
            if (nodes.isEmpty()) {
                throw ParseException("共 $total 个节点（Surge），没有可用的 http/https/socks5/ss/trojan/vless 节点")
            }
            return ParsedBundle(nodes, RuleEngine.parseSurgeRules(trimmed))
        }

        val clashNodes = runCatching { ClashSubscriptionParser.parse(trimmed) }.getOrDefault(emptyList())
        if (clashNodes.isNotEmpty()) {
            return ParsedBundle(clashNodes, RuleEngine.parseClashRules(trimmed))
        }
        val (surgeNodes, total) = SurgeSubscriptionParser.parse(trimmed)
        if (surgeNodes.isEmpty()) {
            throw ParseException("共 ${maxOf(total, 1)} 个节点（未知格式），没有可用节点")
        }
        return ParsedBundle(surgeNodes, RuleEngine.parseSurgeRules(trimmed))
    }
}

object ClashSubscriptionParser {
    private val supportedSSCiphers = setOf(
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"
    )

    fun parse(yaml: String): List<ProxyNode> {
        val nodes = mutableListOf<ProxyNode>()
        var inProxies = false
        val current = mutableMapOf<String, String>()

        fun flush() {
            val name = current["name"]
            val rawType = current["type"]?.lowercase()
            val server = current["server"]
            val port = current["port"]?.toIntOrNull()
            if (name == null || rawType == null || server == null || port == null) {
                current.clear()
                return
            }

            val tls = current["tls"]?.equals("true", ignoreCase = true) == true
            val mappedType = if (rawType == "http" && tls) "https" else rawType
            val user = normalized(current["username"])
            val pass = normalized(current["password"])
            val skip = current["skip-cert-verify"]?.equals("true", ignoreCase = true) == true
            val sni = normalized(current["sni"]) ?: normalized(current["servername"])
            val uuid = normalized(current["uuid"])
            val flow = normalized(current["flow"])
            val cipher = normalized(current["cipher"])
                ?: normalized(current["encrypt-method"])
                ?: normalized(current["method"])

            when (mappedType) {
                "http", "https", "socks5" -> nodes.add(
                    ProxyNode(
                        name = cleanName(name, server, port),
                        type = mappedType,
                        server = server,
                        port = port,
                        username = user,
                        password = pass,
                        skipCertVerify = skip,
                        sni = sni,
                        tls = mappedType == "https"
                    )
                )
                "ss", "shadowsocks" -> {
                    if (cipher != null && pass != null) {
                        var method = cipher.lowercase()
                        if (method == "chacha20-poly1305") method = "chacha20-ietf-poly1305"
                        if (method in supportedSSCiphers) {
                            nodes.add(
                                ProxyNode(
                                    name = cleanName(name, server, port),
                                    type = "ss",
                                    server = server,
                                    port = port,
                                    password = pass,
                                    skipCertVerify = skip,
                                    cipher = method
                                )
                            )
                        }
                    }
                }
                "trojan" -> {
                    val network = normalized(current["network"])?.lowercase()
                    if (pass != null && (network == null || network == "tcp")) {
                        nodes.add(
                            ProxyNode(
                                name = cleanName(name, server, port),
                                type = "trojan",
                                server = server,
                                port = port,
                                password = pass,
                                skipCertVerify = skip,
                                sni = sni,
                                tls = true
                            )
                        )
                    }
                }
                "vless" -> {
                    val network = normalized(current["network"])?.lowercase()
                    val hasReality = normalized(current["public-key"]) != null || normalized(current["short-id"]) != null
                    if (uuid != null && (network == null || network == "tcp") && !hasReality) {
                        val useTLS = tls || (current["tls"] == null && port == 443)
                        nodes.add(
                            ProxyNode(
                                name = cleanName(name, server, port),
                                type = "vless",
                                server = server,
                                port = port,
                                skipCertVerify = skip,
                                sni = sni,
                                uuid = uuid,
                                flow = flow,
                                tls = useTLS
                            )
                        )
                    }
                }
            }
            current.clear()
        }

        for (raw in yaml.lineSequence()) {
            val line = raw.replace("\t", "    ")
            val trimmed = line.trim()
            if (trimmed.startsWith("proxies:")) {
                inProxies = true
                continue
            }
            if (inProxies && (trimmed.startsWith("proxy-groups:") || trimmed.startsWith("rules:") || trimmed.startsWith("rule-providers:"))) {
                flush()
                break
            }
            if (!inProxies || trimmed.isEmpty() || trimmed.startsWith("#")) continue

            if (trimmed.startsWith("- ") || trimmed == "-") {
                flush()
                val afterDash = if (trimmed.length >= 2) trimmed.substring(2).trimStart() else ""
                if (afterDash.startsWith("{")) {
                    current.putAll(parseInlineMap(afterDash))
                    flush()
                } else if (afterDash.isNotEmpty()) {
                    val idx = afterDash.indexOf(':')
                    if (idx > 0) {
                        val key = afterDash.substring(0, idx).trim()
                        val value = unquote(afterDash.substring(idx + 1).trim())
                        current[key] = value
                    }
                }
                continue
            }

            val idx = trimmed.indexOf(':')
            if (idx > 0) {
                val key = trimmed.substring(0, idx).trim()
                val value = unquote(trimmed.substring(idx + 1).trim())
                current[key] = value
            }
        }
        flush()

        val seen = HashSet<String>()
        return nodes.filter { seen.add(it.name) }
    }

    private fun normalized(v: String?): String? {
        val t = v?.trim() ?: return null
        if (t.isEmpty() || t.equals("null", true) || t.equals("none", true)) return null
        return t
    }

    private fun unquote(value: String): String {
        val text = value.trim()
        if (text.length < 2) return text
        if (text.startsWith("'") && text.endsWith("'")) {
            return text.substring(1, text.length - 1).replace("''", "'")
        }
        if (!(text.startsWith("\"") && text.endsWith("\""))) return text
        val inner = text.substring(1, text.length - 1)
        val out = StringBuilder(inner.length)
        var i = 0
        while (i < inner.length) {
            val ch = inner[i++]
            if (ch != '\\' || i >= inner.length) {
                out.append(ch)
                continue
            }
            val esc = inner[i++]
            val hexLen = when (esc) {
                'x' -> 2
                'u' -> 4
                'U' -> 8
                else -> 0
            }
            if (hexLen > 0 && i + hexLen <= inner.length) {
                val cp = inner.substring(i, i + hexLen).toIntOrNull(16)
                if (cp != null && Character.isValidCodePoint(cp)) {
                    out.appendCodePoint(cp)
                    i += hexLen
                    continue
                }
            }
            when (esc) {
                'n' -> out.append('\n')
                'r' -> out.append('\r')
                't' -> out.append('\t')
                '"' -> out.append('"')
                '\\' -> out.append('\\')
                '/' -> out.append('/')
                ' ' -> out.append(' ')
                else -> out.append('\\').append(esc)
            }
        }
        return out.toString()
    }

    private fun cleanName(name: String, server: String, port: Int): String {
        val cleaned = buildString {
            for (ch in name) {
                append(if (ch.isISOControl() || ch == '\n' || ch == '\r') ' ' else ch)
            }
        }.trim()
        return cleaned.ifEmpty { "$server:$port" }
    }

    private fun parseInlineMap(text: String): Map<String, String> {
        val end = text.lastIndexOf('}')
        if (end <= 0) return emptyMap()
        val body = text.substring(1, end)
        val map = mutableMapOf<String, String>()
        var fieldStart = 0
        var quote: Char? = null
        var escaped = false
        var depth = 0

        fun readField(endIdx: Int) {
            val part = body.substring(fieldStart, endIdx)
            val colon = part.indexOf(':')
            if (colon <= 0) return
            val key = unquote(part.substring(0, colon))
            val value = unquote(part.substring(colon + 1))
            map[key] = value
        }

        for (i in body.indices) {
            val ch = body[i]
            val activeQuote = quote
            if (activeQuote != null) {
                if (escaped) {
                    escaped = false
                } else if (activeQuote == '"' && ch == '\\') {
                    escaped = true
                } else if (activeQuote == '\'' && ch == '\'' && i + 1 < body.length && body[i + 1] == '\'') {
                    escaped = true
                } else if (ch == activeQuote) {
                    quote = null
                }
            } else if ((ch == '"' || ch == '\'') && body.substring(fieldStart, i).let { seg ->
                    val colon = seg.indexOf(':')
                    colon >= 0 && seg.substring(colon + 1).isBlank()
                }) {
                quote = ch
            } else if (ch == '[' || ch == '{') {
                depth++
            } else if (ch == ']' || ch == '}') {
                depth = maxOf(0, depth - 1)
            } else if (ch == ',' && depth == 0) {
                readField(i)
                fieldStart = i + 1
            }
        }
        readField(body.length)
        return map
    }
}

object SurgeSubscriptionParser {
    private val supportedSSCiphers = setOf(
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"
    )

    fun parse(conf: String): Pair<List<ProxyNode>, Int> {
        var inProxy = false
        val nodes = mutableListOf<ProxyNode>()
        var total = 0

        for (raw in conf.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) continue
            if (line.startsWith("[")) {
                inProxy = line == "[Proxy]" || line.startsWith("[Proxy]")
                continue
            }
            if (!inProxy) continue
            val eq = line.indexOf('=')
            if (eq <= 0) continue
            total++
            val name = line.substring(0, eq).trim()
            val rhs = line.substring(eq + 1).trim()
            val parts = splitCSV(rhs)
            val type = parts.firstOrNull()?.lowercase() ?: continue
            val kv = parseKV(parts)
            val sni = kv["sni"] ?: kv["servername"]
            val skipCert = rhs.contains("skip-cert-verify=true")

            when (type) {
                "http", "https", "socks5", "socks5-tls" -> {
                    if (parts.size < 3) continue
                    val port = parts[2].toIntOrNull() ?: continue
                    val server = parts[1]
                    var user: String? = null
                    var pass: String? = null
                    if (parts.size >= 5 && !parts[3].contains("=") && !parts[4].contains("=")) {
                        user = parts[3]
                        pass = parts[4]
                    }
                    val mapped = if (type == "socks5-tls") "socks5" else type
                    nodes.add(
                        ProxyNode(
                            name = name, type = mapped, server = server, port = port,
                            username = user, password = pass, skipCertVerify = skipCert,
                            sni = sni, tls = mapped == "https"
                        )
                    )
                }
                "ss", "custom" -> {
                    if (parts.size < 3) continue
                    val port = parts[2].toIntOrNull() ?: continue
                    var method = (kv["encrypt-method"] ?: kv["method"] ?: "").lowercase()
                    if (method == "chacha20-poly1305") method = "chacha20-ietf-poly1305"
                    val pass = kv["password"] ?: continue
                    if (method !in supportedSSCiphers) continue
                    nodes.add(
                        ProxyNode(
                            name = name, type = "ss", server = parts[1], port = port,
                            password = pass, skipCertVerify = skipCert, cipher = method
                        )
                    )
                }
                "trojan" -> {
                    if (parts.size < 3) continue
                    val port = parts[2].toIntOrNull() ?: continue
                    val pass = kv["password"] ?: continue
                    if (kv["ws"]?.equals("true", true) == true) continue
                    nodes.add(
                        ProxyNode(
                            name = name, type = "trojan", server = parts[1], port = port,
                            password = pass, skipCertVerify = skipCert, sni = sni, tls = true
                        )
                    )
                }
                "vless" -> {
                    if (parts.size < 3) continue
                    val port = parts[2].toIntOrNull() ?: continue
                    val uuid = (kv["uuid"] ?: kv["username"])?.takeIf { it.isNotEmpty() } ?: continue
                    if (kv["ws"]?.equals("true", true) == true) continue
                    val useTLS = (kv["tls"]?.lowercase() ?: if (port == 443) "true" else "false") == "true"
                    nodes.add(
                        ProxyNode(
                            name = name, type = "vless", server = parts[1], port = port,
                            skipCertVerify = skipCert, sni = sni, uuid = uuid, flow = kv["flow"], tls = useTLS
                        )
                    )
                }
            }
        }
        val seen = HashSet<String>()
        return nodes.filter { seen.add(it.name) } to total
    }

    private fun parseKV(parts: List<String>): Map<String, String> {
        val map = mutableMapOf<String, String>()
        for (p in parts) {
            val idx = p.indexOf('=')
            if (idx > 0) {
                map[p.substring(0, idx).trim().lowercase()] = p.substring(idx + 1).trim()
            }
        }
        return map
    }

    private fun splitCSV(s: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var inQuote = false
        for (ch in s) {
            if (ch == '"') {
                inQuote = !inQuote
                continue
            }
            if (ch == ',' && !inQuote) {
                val item = cur.toString().trim()
                if (item.isNotEmpty()) out.add(item)
                cur.clear()
            } else {
                cur.append(ch)
            }
        }
        val last = cur.toString().trim()
        if (last.isNotEmpty()) out.add(last)
        return out
    }
}

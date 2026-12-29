package dev.superv.app.core.rules

import java.util.UUID

enum class RoutingMode(val rawValue: String, val displayName: String, val englishName: String) {
    RULE("rule", "规则", "Rule"),
    GLOBAL("global", "全局", "Global"),
    DIRECT("direct", "直连", "Direct");

    companion object {
        fun fromRaw(raw: String?): RoutingMode =
            entries.firstOrNull { it.rawValue.equals(raw, ignoreCase = true) } ?: RULE
    }
}

enum class RuleAction(val rawValue: String) {
    PROXY("PROXY"),
    DIRECT("DIRECT"),
    REJECT("REJECT");

    companion object {
        fun fromPolicy(policy: String): RuleAction? {
            val upper = policy.trim().uppercase()
            return when {
                upper == "DIRECT" -> DIRECT
                upper == "REJECT" || upper == "REJECT-TINYGIF" || upper == "REJECT-DROP" -> REJECT
                upper.isNotEmpty() -> PROXY
                else -> null
            }
        }
    }
}

enum class RuleKind(val rawValue: String) {
    DOMAIN("DOMAIN"),
    DOMAIN_SUFFIX("DOMAIN-SUFFIX"),
    DOMAIN_KEYWORD("DOMAIN-KEYWORD"),
    IP_CIDR("IP-CIDR"),
    FINAL("FINAL")
}

data class RoutingRule(
    val id: String = UUID.randomUUID().toString(),
    val kind: RuleKind,
    val pattern: String,
    val action: RuleAction,
    val raw: String,
    val source: String = "subscription"
)

data class RuleDecision(
    val action: RuleAction,
    val matchedRule: String,
    val source: String,
    val mode: RoutingMode
)

/**
 * Thread-safe split-routing engine aligned with SuperV iOS/macOS RuleEngine:
 * supports Clash YAML `rules:`, Surge `[Rule]`, user custom overrides,
 * and built-in LAN/loopback direct exclusions.
 */
class RuleEngine(
    initialMode: RoutingMode = RoutingMode.RULE,
    subscriptionRules: List<RoutingRule> = emptyList(),
    customRules: List<RoutingRule> = emptyList()
) {
    private val lock = Any()
    private var _mode: RoutingMode = initialMode
    private var _customRules: List<CompiledRule> = customRules.map(::CompiledRule)
    private var _subscriptionRules: List<CompiledRule> = subscriptionRules.map(::CompiledRule)
    private val builtinDirectRules: List<CompiledRule> = defaultBuiltinRules.map(::CompiledRule)

    private class CompiledRule(val rule: RoutingRule) {
        val normalizedPattern: String
        val cidrNetwork: Long?
        val cidrMask: Long?

        init {
            val lower = rule.pattern.trim().lowercase()
            normalizedPattern = lower.removePrefix(".")
            if (rule.kind == RuleKind.IP_CIDR) {
                val parsed = parseIPv4CIDR(lower)
                cidrNetwork = parsed?.first
                cidrMask = parsed?.second
            } else {
                cidrNetwork = null
                cidrMask = null
            }
        }

        fun matches(hostLower: String, ipv4: Long?): Boolean = when (rule.kind) {
            RuleKind.DOMAIN -> hostLower == normalizedPattern
            RuleKind.DOMAIN_SUFFIX -> hostLower == normalizedPattern || hostLower.endsWith(".$normalizedPattern")
            RuleKind.DOMAIN_KEYWORD -> normalizedPattern.isNotEmpty() && hostLower.contains(normalizedPattern)
            RuleKind.IP_CIDR -> ipv4 != null && cidrNetwork != null && cidrMask != null && (ipv4 and cidrMask) == cidrNetwork
            RuleKind.FINAL -> true
        }
    }

    val mode: RoutingMode
        get() = synchronized(lock) { _mode }

    fun setMode(mode: RoutingMode) {
        synchronized(lock) { _mode = mode }
    }

    fun update(
        subscriptionRules: List<RoutingRule>? = null,
        customRules: List<RoutingRule>? = null,
        mode: RoutingMode? = null
    ) {
        synchronized(lock) {
            if (mode != null) _mode = mode
            if (subscriptionRules != null) _subscriptionRules = subscriptionRules.map(::CompiledRule)
            if (customRules != null) _customRules = customRules.map(::CompiledRule)
        }
    }

    fun evaluate(host: String, port: Int = 443, ip: String? = null): RuleDecision {
        val cleanHost = host.trim().trim('[', ']').lowercase()
        val hostIPv4 = parseIPv4(cleanHost) ?: ip?.let(::parseIPv4)

        val currentMode: RoutingMode
        val custom: List<CompiledRule>
        val subscription: List<CompiledRule>
        synchronized(lock) {
            currentMode = _mode
            custom = _customRules
            subscription = _subscriptionRules
        }

        return when (currentMode) {
            RoutingMode.DIRECT -> RuleDecision(RuleAction.DIRECT, "MODE,DIRECT", "mode", RoutingMode.DIRECT)
            RoutingMode.GLOBAL -> {
                for (item in builtinDirectRules) {
                    if (item.matches(cleanHost, hostIPv4)) {
                        return RuleDecision(item.rule.action, item.rule.raw, item.rule.source, RoutingMode.GLOBAL)
                    }
                }
                RuleDecision(RuleAction.PROXY, "MODE,GLOBAL", "mode", RoutingMode.GLOBAL)
            }
            RoutingMode.RULE -> {
                for (item in custom) {
                    if (item.matches(cleanHost, hostIPv4)) {
                        return RuleDecision(item.rule.action, item.rule.raw, item.rule.source, RoutingMode.RULE)
                    }
                }
                for (item in builtinDirectRules) {
                    if (item.matches(cleanHost, hostIPv4)) {
                        return RuleDecision(item.rule.action, item.rule.raw, item.rule.source, RoutingMode.RULE)
                    }
                }
                for (item in subscription) {
                    if (item.matches(cleanHost, hostIPv4)) {
                        return RuleDecision(item.rule.action, item.rule.raw, item.rule.source, RoutingMode.RULE)
                    }
                }
                RuleDecision(RuleAction.PROXY, "FINAL,PROXY", "default", RoutingMode.RULE)
            }
        }
    }

    companion object {
        val defaultBuiltinRules: List<RoutingRule> = listOf(
            RoutingRule(kind = RuleKind.DOMAIN, pattern = "localhost", action = RuleAction.DIRECT, raw = "DOMAIN,localhost,DIRECT", source = "builtin"),
            RoutingRule(kind = RuleKind.DOMAIN_SUFFIX, pattern = "local", action = RuleAction.DIRECT, raw = "DOMAIN-SUFFIX,local,DIRECT", source = "builtin"),
            RoutingRule(kind = RuleKind.IP_CIDR, pattern = "127.0.0.0/8", action = RuleAction.DIRECT, raw = "IP-CIDR,127.0.0.0/8,DIRECT", source = "builtin"),
            RoutingRule(kind = RuleKind.IP_CIDR, pattern = "10.0.0.0/8", action = RuleAction.DIRECT, raw = "IP-CIDR,10.0.0.0/8,DIRECT", source = "builtin"),
            RoutingRule(kind = RuleKind.IP_CIDR, pattern = "172.16.0.0/12", action = RuleAction.DIRECT, raw = "IP-CIDR,172.16.0.0/12,DIRECT", source = "builtin"),
            RoutingRule(kind = RuleKind.IP_CIDR, pattern = "192.168.0.0/16", action = RuleAction.DIRECT, raw = "IP-CIDR,192.168.0.0/16,DIRECT", source = "builtin"),
            RoutingRule(kind = RuleKind.IP_CIDR, pattern = "169.254.0.0/16", action = RuleAction.DIRECT, raw = "IP-CIDR,169.254.0.0/16,DIRECT", source = "builtin")
        )

        fun parseClashRules(yaml: String): List<RoutingRule> {
            val rules = mutableListOf<RoutingRule>()
            var inRules = false
            for (raw in yaml.lineSequence()) {
                val trimmed = raw.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                if (!raw.startsWith(" ") && !raw.startsWith("\t") && !trimmed.startsWith("-")) {
                    inRules = trimmed.startsWith("rules:")
                    continue
                }
                if (!inRules || !trimmed.startsWith("-")) continue
                var body = trimmed.drop(1).trim()
                if ((body.startsWith("'") && body.endsWith("'")) || (body.startsWith("\"") && body.endsWith("\""))) {
                    body = body.substring(1, body.length - 1)
                }
                parseRuleLine(body, "subscription")?.let(rules::add)
            }
            return rules
        }

        fun parseSurgeRules(conf: String): List<RoutingRule> {
            val rules = mutableListOf<RoutingRule>()
            var inRule = false
            for (raw in conf.lineSequence()) {
                val trimmed = raw.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) continue
                if (trimmed.startsWith("[")) {
                    inRule = trimmed.startsWith("[Rule]")
                    continue
                }
                if (!inRule) continue
                parseRuleLine(trimmed, "subscription")?.let(rules::add)
            }
            return rules
        }

        fun parseCustomRules(text: String): List<RoutingRule> {
            val out = mutableListOf<RoutingRule>()
            for (rawLine in text.lineSequence()) {
                val trimmed = rawLine.trim()
                if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("//")) continue
                val standard = parseRuleLine(trimmed, "custom")
                if (standard != null) {
                    out.add(standard)
                    continue
                }
                val sep = when {
                    trimmed.contains("->") -> "->"
                    trimmed.contains("=") -> "="
                    else -> null
                } ?: continue
                val idx = trimmed.indexOf(sep)
                val lhs = trimmed.substring(0, idx).trim()
                val rhs = trimmed.substring(idx + sep.length).trim()
                val action = RuleAction.fromPolicy(rhs) ?: continue
                if (lhs.isEmpty()) continue
                when {
                    lhs.contains("/") && parseIPv4CIDR(lhs) != null ->
                        out.add(RoutingRule(kind = RuleKind.IP_CIDR, pattern = lhs, action = action, raw = "IP-CIDR,$lhs,${action.rawValue}", source = "custom"))
                    lhs.startsWith("*.") -> {
                        val suffix = lhs.drop(2)
                        out.add(RoutingRule(kind = RuleKind.DOMAIN_SUFFIX, pattern = suffix, action = action, raw = "DOMAIN-SUFFIX,$suffix,${action.rawValue}", source = "custom"))
                    }
                    else ->
                        out.add(RoutingRule(kind = RuleKind.DOMAIN_SUFFIX, pattern = lhs, action = action, raw = "DOMAIN-SUFFIX,$lhs,${action.rawValue}", source = "custom"))
                }
            }
            return out
        }

        fun parseRuleLine(line: String, source: String): RoutingRule? {
            val cleaned = line.substringBefore(" //").substringBefore(" #").trim()
            if (cleaned.isEmpty()) return null
            val parts = cleaned.split(",").map { it.trim() }
            val rawType = parts.firstOrNull()?.uppercase() ?: return null
            return when (rawType) {
                "FINAL", "MATCH" -> {
                    if (parts.size < 2) return null
                    val action = RuleAction.fromPolicy(parts[1]) ?: return null
                    RoutingRule(kind = RuleKind.FINAL, pattern = "", action = action, raw = "$rawType,${parts[1]}", source = source)
                }
                "DOMAIN" -> {
                    if (parts.size < 3) return null
                    val action = RuleAction.fromPolicy(parts[2]) ?: return null
                    RoutingRule(kind = RuleKind.DOMAIN, pattern = parts[1], action = action, raw = cleaned, source = source)
                }
                "DOMAIN-SUFFIX" -> {
                    if (parts.size < 3) return null
                    val action = RuleAction.fromPolicy(parts[2]) ?: return null
                    RoutingRule(kind = RuleKind.DOMAIN_SUFFIX, pattern = parts[1], action = action, raw = cleaned, source = source)
                }
                "DOMAIN-KEYWORD" -> {
                    if (parts.size < 3) return null
                    val action = RuleAction.fromPolicy(parts[2]) ?: return null
                    RoutingRule(kind = RuleKind.DOMAIN_KEYWORD, pattern = parts[1], action = action, raw = cleaned, source = source)
                }
                "IP-CIDR" -> {
                    if (parts.size < 3 || parseIPv4CIDR(parts[1]) == null) return null
                    val action = RuleAction.fromPolicy(parts[2]) ?: return null
                    RoutingRule(kind = RuleKind.IP_CIDR, pattern = parts[1], action = action, raw = cleaned, source = source)
                }
                else -> null
            }
        }

        fun parseIPv4(text: String): Long? {
            val parts = text.split(".")
            if (parts.size != 4) return null
            var result = 0L
            for (part in parts) {
                val octet = part.toIntOrNull() ?: return null
                if (octet !in 0..255) return null
                result = (result shl 8) or octet.toLong()
            }
            return result
        }

        fun parseIPv4CIDR(text: String): Pair<Long, Long>? {
            val parts = text.split("/")
            if (parts.size != 2) return null
            val ip = parseIPv4(parts[0]) ?: return null
            val prefix = parts[1].toIntOrNull() ?: return null
            if (prefix !in 0..32) return null
            val mask = if (prefix == 0) 0L else (0xFFFF_FFFFL shl (32 - prefix)) and 0xFFFF_FFFFL
            return (ip and mask) to mask
        }
    }
}

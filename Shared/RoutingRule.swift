import Foundation
import Darwin

enum RoutingMode: String, Codable, CaseIterable, Identifiable, Hashable {
    case rule
    case global
    case direct

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .rule: return "规则"
        case .global: return "全局"
        case .direct: return "直连"
        }
    }

    var englishName: String {
        switch self {
        case .rule: return "Rule"
        case .global: return "Global"
        case .direct: return "Direct"
        }
    }
}

enum RuleAction: String, Codable, Hashable {
    case proxy = "PROXY"
    case direct = "DIRECT"
    case reject = "REJECT"

    init?(policy: String, groupActions: [String: RuleAction] = [:]) {
        let trimmed = policy.trimmingCharacters(in: .whitespacesAndNewlines)
        let upper = trimmed.uppercased()
        if upper == "DIRECT" {
            self = .direct
        } else if upper == "REJECT" || upper == "REJECT-TINYGIF" || upper == "REJECT-DROP" {
            self = .reject
        } else if let mapped = groupActions[trimmed] ?? groupActions[upper] {
            self = mapped
        } else if !upper.isEmpty {
            // Any proxy group / node policy name routes through the selected outbound node.
            self = .proxy
        } else {
            return nil
        }
    }
}

enum RuleKind: String, Codable, Hashable {
    case domain = "DOMAIN"
    case domainSuffix = "DOMAIN-SUFFIX"
    case domainKeyword = "DOMAIN-KEYWORD"
    case ipCIDR = "IP-CIDR"
    case final = "FINAL"
}

struct RoutingRule: Codable, Identifiable, Hashable {
    let id: UUID
    let kind: RuleKind
    let pattern: String
    let action: RuleAction
    let raw: String
    let source: String

    init(
        id: UUID = UUID(),
        kind: RuleKind,
        pattern: String,
        action: RuleAction,
        raw: String,
        source: String = "subscription"
    ) {
        self.id = id
        self.kind = kind
        self.pattern = pattern
        self.action = action
        self.raw = raw
        self.source = source
    }
}

struct RuleDecision: Codable, Hashable {
    let action: RuleAction
    let matchedRule: String
    let source: String
    let mode: RoutingMode
}

/// Thread-safe, pure-Swift split-routing engine supporting Clash YAML `rules:`,
/// Surge `[Rule]`, user custom overrides, and built-in LAN/loopback exclusions.
final class RuleEngine {
    private let lock = NSLock()
    private var _mode: RoutingMode
    private var _customRules: [CompiledRule]
    private var _subscriptionRules: [CompiledRule]
    private let builtinDirectRules: [CompiledRule]

    private struct CompiledRule {
        let rule: RoutingRule
        let normalizedPattern: String
        let cidrNetwork: UInt32?
        let cidrMask: UInt32?

        init(_ rule: RoutingRule) {
            self.rule = rule
            let lower = rule.pattern.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            self.normalizedPattern = lower.hasPrefix(".") ? String(lower.dropFirst()) : lower
            if rule.kind == .ipCIDR, let parsed = RuleEngine.parseIPv4CIDR(lower) {
                self.cidrNetwork = parsed.network
                self.cidrMask = parsed.mask
            } else {
                self.cidrNetwork = nil
                self.cidrMask = nil
            }
        }

        func matches(hostLower: String, ipv4: UInt32?) -> Bool {
            switch rule.kind {
            case .domain:
                return hostLower == normalizedPattern
            case .domainSuffix:
                return hostLower == normalizedPattern || hostLower.hasSuffix("." + normalizedPattern)
            case .domainKeyword:
                return !normalizedPattern.isEmpty && hostLower.contains(normalizedPattern)
            case .ipCIDR:
                guard let ip = ipv4, let net = cidrNetwork, let mask = cidrMask else { return false }
                return (ip & mask) == net
            case .final:
                return true
            }
        }
    }

    init(
        mode: RoutingMode = .rule,
        subscriptionRules: [RoutingRule] = [],
        customRules: [RoutingRule] = []
    ) {
        self._mode = mode
        self._customRules = customRules.map(CompiledRule.init)
        self._subscriptionRules = subscriptionRules.map(CompiledRule.init)
        self.builtinDirectRules = Self.defaultBuiltinRules.map(CompiledRule.init)
    }

    static let defaultBuiltinRules: [RoutingRule] = [
        RoutingRule(kind: .domain, pattern: "localhost", action: .direct, raw: "DOMAIN,localhost,DIRECT", source: "builtin"),
        RoutingRule(kind: .domainSuffix, pattern: "local", action: .direct, raw: "DOMAIN-SUFFIX,local,DIRECT", source: "builtin"),
        RoutingRule(kind: .ipCIDR, pattern: "127.0.0.0/8", action: .direct, raw: "IP-CIDR,127.0.0.0/8,DIRECT", source: "builtin"),
        RoutingRule(kind: .ipCIDR, pattern: "10.0.0.0/8", action: .direct, raw: "IP-CIDR,10.0.0.0/8,DIRECT", source: "builtin"),
        RoutingRule(kind: .ipCIDR, pattern: "172.16.0.0/12", action: .direct, raw: "IP-CIDR,172.16.0.0/12,DIRECT", source: "builtin"),
        RoutingRule(kind: .ipCIDR, pattern: "192.168.0.0/16", action: .direct, raw: "IP-CIDR,192.168.0.0/16,DIRECT", source: "builtin"),
        RoutingRule(kind: .ipCIDR, pattern: "169.254.0.0/16", action: .direct, raw: "IP-CIDR,169.254.0.0/16,DIRECT", source: "builtin"),
    ]

    var mode: RoutingMode {
        lock.lock(); defer { lock.unlock() }
        return _mode
    }

    var ruleCounts: (custom: Int, subscription: Int, builtin: Int) {
        lock.lock(); defer { lock.unlock() }
        return (_customRules.count, _subscriptionRules.count, builtinDirectRules.count)
    }

    func setMode(_ mode: RoutingMode) {
        lock.lock()
        _mode = mode
        lock.unlock()
    }

    func update(subscriptionRules: [RoutingRule]? = nil, customRules: [RoutingRule]? = nil, mode: RoutingMode? = nil) {
        lock.lock()
        if let mode { _mode = mode }
        if let subscriptionRules { _subscriptionRules = subscriptionRules.map(CompiledRule.init) }
        if let customRules { _customRules = customRules.map(CompiledRule.init) }
        lock.unlock()
    }

    /// Reload mode, subscription rules, and custom rules from AppGroup defaults.
    func reloadFromAppGroup() {
        let modeRaw = AppGroup.defaults.string(forKey: AppGroup.Key.routingMode) ?? RoutingMode.rule.rawValue
        let mode = RoutingMode(rawValue: modeRaw) ?? .rule
        let subRules: [RoutingRule] = {
            guard let data = AppGroup.defaults.data(forKey: AppGroup.Key.subscriptionRulesJSON),
                  let decoded = try? JSONDecoder().decode([RoutingRule].self, from: data) else { return [] }
            let repaired = Self.repairLegacySubscriptionRules(decoded)
            if repaired.repairedCount > 0, let encoded = try? JSONEncoder().encode(repaired.rules) {
                AppGroup.defaults.set(encoded, forKey: AppGroup.Key.subscriptionRulesJSON)
            }
            return repaired.rules
        }()
        let customText = AppGroup.defaults.string(forKey: AppGroup.Key.customRulesText) ?? ""
        let customRules = Self.parseCustomRules(customText)
        update(subscriptionRules: subRules, customRules: customRules, mode: mode)
    }

    /// Repairs cached subscription rules saved by older versions that ignored Clash `proxy-groups:`
    /// and YAML `\Uxxxxxxxx` escapes (which mistakenly mapped bypass/adblock policy groups to `.proxy`).
    static func repairLegacySubscriptionRules(_ rules: [RoutingRule]) -> (rules: [RoutingRule], repairedCount: Int) {
        var repairedCount = 0
        let fixed = rules.map { rule -> RoutingRule in
            guard rule.source == "subscription", rule.action == .proxy, !rule.raw.isEmpty else {
                return rule
            }
            let parts = rule.raw.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            let rawTarget: String
            if rule.kind == .final, parts.count >= 2 {
                rawTarget = parts[1]
            } else if parts.count >= 3 {
                rawTarget = parts[2]
            } else {
                return rule
            }
            let target = unquoteYAMLString("\"\(rawTarget)\"")
            let upper = target.uppercased()
            let directMarkers = ["DIRECT", "绕过", "直连", "国内", "BYPASS", "LOCAL", "LAN"]
            let rejectMarkers = ["REJECT", "广告", "拦截", "ADBLOCK", "PRIVACY", "BLOCK"]
            if rejectMarkers.contains(where: { upper.contains($0) }) {
                repairedCount += 1
                return RoutingRule(
                    id: rule.id, kind: rule.kind, pattern: rule.pattern,
                    action: .reject, raw: rule.raw, source: rule.source
                )
            }
            if directMarkers.contains(where: { upper.contains($0) }) {
                repairedCount += 1
                return RoutingRule(
                    id: rule.id, kind: rule.kind, pattern: rule.pattern,
                    action: .direct, raw: rule.raw, source: rule.source
                )
            }
            return rule
        }
        return (fixed, repairedCount)
    }

    static func loadFromAppGroup() -> RuleEngine {
        let engine = RuleEngine()
        engine.reloadFromAppGroup()
        return engine
    }

    func evaluate(host: String, port: Int = 443, ip: String? = nil) -> RuleDecision {
        _ = port
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            .lowercased()
        let hostIPv4 = Self.parseIPv4(cleanHost) ?? ip.flatMap { Self.parseIPv4($0) }

        lock.lock()
        let currentMode = _mode
        let custom = _customRules
        let subscription = _subscriptionRules
        lock.unlock()

        switch currentMode {
        case .direct:
            return RuleDecision(action: .direct, matchedRule: "MODE,DIRECT", source: "mode", mode: .direct)
        case .global:
            // Even in global mode, never loop back LAN / localhost traffic to the remote proxy.
            for item in builtinDirectRules where item.matches(hostLower: cleanHost, ipv4: hostIPv4) {
                return RuleDecision(action: item.rule.action, matchedRule: item.rule.raw, source: item.rule.source, mode: .global)
            }
            return RuleDecision(action: .proxy, matchedRule: "MODE,GLOBAL", source: "mode", mode: .global)
        case .rule:
            for item in custom where item.matches(hostLower: cleanHost, ipv4: hostIPv4) {
                return RuleDecision(action: item.rule.action, matchedRule: item.rule.raw, source: item.rule.source, mode: .rule)
            }
            for item in builtinDirectRules where item.matches(hostLower: cleanHost, ipv4: hostIPv4) {
                return RuleDecision(action: item.rule.action, matchedRule: item.rule.raw, source: item.rule.source, mode: .rule)
            }
            for item in subscription where item.matches(hostLower: cleanHost, ipv4: hostIPv4) {
                return RuleDecision(action: item.rule.action, matchedRule: item.rule.raw, source: item.rule.source, mode: .rule)
            }
            return RuleDecision(action: .proxy, matchedRule: "FINAL,PROXY", source: "default", mode: .rule)
        }
    }

    // MARK: - Rule Parsing

    static func parseClashRules(yaml text: String) -> [RoutingRule] {
        let groupActions = parseClashProxyGroupActions(yaml: text)
        let lines = text.components(separatedBy: .newlines)
        var inRules = false
        var rules: [RoutingRule] = []
        for raw in lines {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            if !raw.hasPrefix(" ") && !raw.hasPrefix("\t") && !trimmed.hasPrefix("-") {
                inRules = trimmed.hasPrefix("rules:")
                continue
            }
            guard inRules else { continue }
            guard trimmed.hasPrefix("-") else { continue }
            let body = unquoteYAMLString(String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces))
            if let rule = parseRuleLine(body, source: "subscription", groupActions: groupActions) {
                rules.append(rule)
            }
        }
        return rules
    }

    /// Parses Clash `proxy-groups:` to resolve each named policy group's default action
    /// (e.g. `🎯 绕过代理 -> DIRECT`, `🛑 广告过滤 -> REJECT`, `🐟 漏网之鱼 -> PROXY`).
    static func parseClashProxyGroupActions(yaml text: String) -> [String: RuleAction] {
        let lines = text.components(separatedBy: .newlines)
        var inGroups = false
        var inGroupProxies = false
        var currentName: String?
        var currentFirstTarget: String?
        var firstTargets: [String: String] = [:]

        func flushGroup() {
            if let name = currentName, !name.isEmpty, let target = currentFirstTarget, !target.isEmpty {
                firstTargets[name] = target
            }
            currentName = nil
            currentFirstTarget = nil
            inGroupProxies = false
        }

        for raw in lines {
            let line = raw.replacingOccurrences(of: "\t", with: "    ")
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let indent = line.prefix { $0 == " " }.count

            if indent == 0 && !trimmed.hasPrefix("-") {
                if inGroups { flushGroup() }
                inGroups = trimmed.hasPrefix("proxy-groups:")
                continue
            }
            guard inGroups else { continue }

            // Inline map item: - { name: "...", type: select, proxies: [DIRECT, PROXY] }
            if trimmed.hasPrefix("- {") || (trimmed.hasPrefix("-") && trimmed.dropFirst().trimmingCharacters(in: .whitespaces).hasPrefix("{")) {
                flushGroup()
                if let nameRange = trimmed.range(of: "name:"),
                   let proxiesRange = trimmed.range(of: "proxies:") {
                    let afterName = trimmed[nameRange.upperBound...]
                    let rawName = afterName.split(separator: ",", maxSplits: 1).first.map(String.init) ?? ""
                    let name = unquoteYAMLString(rawName.trimmingCharacters(in: .whitespaces))
                    let afterProxies = trimmed[proxiesRange.upperBound...]
                    if let open = afterProxies.firstIndex(of: "["), let close = afterProxies.firstIndex(of: "]"), open < close {
                        let firstItem = afterProxies[afterProxies.index(after: open)..<close]
                            .split(separator: ",", maxSplits: 1).first.map(String.init) ?? ""
                        let target = unquoteYAMLString(firstItem.trimmingCharacters(in: .whitespaces))
                        if !name.isEmpty && !target.isEmpty {
                            firstTargets[name] = target
                        }
                    }
                }
                continue
            }

            if trimmed.hasPrefix("- name:") {
                flushGroup()
                let value = String(trimmed.dropFirst("- name:".count)).trimmingCharacters(in: .whitespaces)
                currentName = unquoteYAMLString(value)
                continue
            }
            if trimmed == "-" {
                flushGroup()
                continue
            }
            if trimmed.hasPrefix("name:") {
                let value = String(trimmed.dropFirst("name:".count)).trimmingCharacters(in: .whitespaces)
                currentName = unquoteYAMLString(value)
                inGroupProxies = false
                continue
            }
            if trimmed.hasPrefix("proxies:") {
                let rest = String(trimmed.dropFirst("proxies:".count)).trimmingCharacters(in: .whitespaces)
                if let open = rest.firstIndex(of: "["), let close = rest.firstIndex(of: "]"), open < close {
                    let firstItem = rest[rest.index(after: open)..<close]
                        .split(separator: ",", maxSplits: 1).first.map(String.init) ?? ""
                    let target = unquoteYAMLString(firstItem.trimmingCharacters(in: .whitespaces))
                    if !target.isEmpty && currentFirstTarget == nil {
                        currentFirstTarget = target
                    }
                    inGroupProxies = false
                } else {
                    inGroupProxies = true
                }
                continue
            }
            if inGroupProxies && trimmed.hasPrefix("-") {
                if currentFirstTarget == nil {
                    let item = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
                    let target = unquoteYAMLString(item)
                    if !target.isEmpty { currentFirstTarget = target }
                }
                continue
            }
            if trimmed.contains(":") && !trimmed.hasPrefix("-") {
                inGroupProxies = false
            }
        }
        flushGroup()

        var resolved: [String: RuleAction] = [:]
        func resolve(_ group: String, visited: Set<String> = []) -> RuleAction {
            if let cached = resolved[group] { return cached }
            if visited.contains(group) { return .proxy }
            guard let target = firstTargets[group] else { return .proxy }
            let upper = target.uppercased()
            let action: RuleAction
            if upper == "DIRECT" {
                action = .direct
            } else if upper == "REJECT" || upper == "REJECT-TINYGIF" || upper == "REJECT-DROP" {
                action = .reject
            } else if firstTargets[target] != nil {
                var nextVisited = visited
                nextVisited.insert(group)
                action = resolve(target, visited: nextVisited)
            } else {
                action = .proxy
            }
            resolved[group] = action
            return action
        }

        for name in firstTargets.keys {
            _ = resolve(name)
        }
        return resolved
    }

    private static func unquoteYAMLString(_ value: String) -> String {
        let text = value.trimmingCharacters(in: .whitespaces)
        guard text.count >= 2 else { return text }
        if text.first == "'", text.last == "'" {
            return text.dropFirst().dropLast().replacingOccurrences(of: "''", with: "'")
        }
        guard text.first == "\"", text.last == "\"" else { return unescapeUnicode(text) }
        return unescapeUnicode(String(text.dropFirst().dropLast()))
    }

    private static func unescapeUnicode(_ text: String) -> String {
        guard text.contains("\\") else { return text }
        let scalars = Array(text.unicodeScalars)
        var result = String.UnicodeScalarView()
        var index = 0
        while index < scalars.count {
            let scalar = scalars[index]
            index += 1
            guard scalar == "\\", index < scalars.count else {
                result.append(scalar)
                continue
            }
            let esc = scalars[index]
            index += 1
            let hexLen: Int? = (esc == "x") ? 2 : ((esc == "u") ? 4 : ((esc == "U") ? 8 : nil))
            if let hexLen, index + hexLen <= scalars.count,
               let num = UInt32(String(String.UnicodeScalarView(scalars[index..<(index + hexLen)])), radix: 16),
               let decoded = Unicode.Scalar(num) {
                result.append(decoded)
                index += hexLen
            } else {
                switch esc {
                case "\"": result.append("\"")
                case "\\": result.append("\\")
                case "/": result.append("/")
                case "n": result.append("\n")
                case "r": result.append("\r")
                case "t": result.append("\t")
                default:
                    result.append(scalar)
                    result.append(esc)
                }
            }
        }
        return String(result)
    }

    static func parseSurgeRules(conf text: String) -> [RoutingRule] {
        let lines = text.components(separatedBy: .newlines)
        var inRule = false
        var rules: [RoutingRule] = []
        for raw in lines {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix("//") { continue }
            if trimmed.hasPrefix("[") {
                inRule = trimmed.hasPrefix("[Rule]")
                continue
            }
            guard inRule else { continue }
            if let rule = parseRuleLine(trimmed, source: "subscription") {
                rules.append(rule)
            }
        }
        return rules
    }

    /// Parses user custom rules. Supports standard Clash/Surge syntax (`DOMAIN-SUFFIX,foo.com,DIRECT`)
    /// as well as convenient shorthand (`foo.com -> DIRECT` or `*.foo.com = REJECT`).
    static func parseCustomRules(_ text: String) -> [RoutingRule] {
        var out: [RoutingRule] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix("//") { continue }
            if let standard = parseRuleLine(trimmed, source: "custom") {
                out.append(standard)
                continue
            }
            // Shorthand: "domain.com -> DIRECT" or "*.domain.com = PROXY"
            let sep: String? = trimmed.contains("->") ? "->" : (trimmed.contains("=") ? "=" : nil)
            if let sep, let range = trimmed.range(of: sep) {
                let lhs = String(trimmed[..<range.lowerBound]).trimmingCharacters(in: .whitespaces)
                let rhs = String(trimmed[range.upperBound...]).trimmingCharacters(in: .whitespaces)
                guard !lhs.isEmpty, let action = RuleAction(policy: rhs) else { continue }
                if lhs.contains("/") && parseIPv4CIDR(lhs) != nil {
                    out.append(RoutingRule(kind: .ipCIDR, pattern: lhs, action: action, raw: "IP-CIDR,\(lhs),\(action.rawValue)", source: "custom"))
                } else if lhs.hasPrefix("*.") {
                    let suffix = String(lhs.dropFirst(2))
                    out.append(RoutingRule(kind: .domainSuffix, pattern: suffix, action: action, raw: "DOMAIN-SUFFIX,\(suffix),\(action.rawValue)", source: "custom"))
                } else {
                    out.append(RoutingRule(kind: .domainSuffix, pattern: lhs, action: action, raw: "DOMAIN-SUFFIX,\(lhs),\(action.rawValue)", source: "custom"))
                }
            }
        }
        return out
    }

    static func parseRuleLine(_ line: String, source: String, groupActions: [String: RuleAction] = [:]) -> RoutingRule? {
        let cleaned = line.components(separatedBy: " //").first?
            .components(separatedBy: " #").first?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !cleaned.isEmpty else { return nil }
        let parts = cleaned.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard let rawType = parts.first?.uppercased() else { return nil }

        switch rawType {
        case "FINAL", "MATCH":
            guard parts.count >= 2, let action = RuleAction(policy: parts[1], groupActions: groupActions) else { return nil }
            return RoutingRule(kind: .final, pattern: "", action: action, raw: "\(rawType),\(parts[1])", source: source)
        case "DOMAIN":
            guard parts.count >= 3, let action = RuleAction(policy: parts[2], groupActions: groupActions) else { return nil }
            return RoutingRule(kind: .domain, pattern: parts[1], action: action, raw: cleaned, source: source)
        case "DOMAIN-SUFFIX":
            guard parts.count >= 3, let action = RuleAction(policy: parts[2], groupActions: groupActions) else { return nil }
            return RoutingRule(kind: .domainSuffix, pattern: parts[1], action: action, raw: cleaned, source: source)
        case "DOMAIN-KEYWORD":
            guard parts.count >= 3, let action = RuleAction(policy: parts[2], groupActions: groupActions) else { return nil }
            return RoutingRule(kind: .domainKeyword, pattern: parts[1], action: action, raw: cleaned, source: source)
        case "IP-CIDR":
            guard parts.count >= 3, parseIPv4CIDR(parts[1]) != nil, let action = RuleAction(policy: parts[2], groupActions: groupActions) else { return nil }
            return RoutingRule(kind: .ipCIDR, pattern: parts[1], action: action, raw: cleaned, source: source)
        default:
            return nil
        }
    }

    // MARK: - IPv4 / CIDR math

    static func parseIPv4(_ text: String) -> UInt32? {
        var addr = in_addr()
        guard inet_pton(AF_INET, text, &addr) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    static func parseIPv4CIDR(_ text: String) -> (network: UInt32, mask: UInt32)? {
        let parts = text.split(separator: "/")
        guard parts.count == 2,
              let ip = parseIPv4(String(parts[0])),
              let prefix = Int(parts[1]),
              (0...32).contains(prefix) else { return nil }
        let mask: UInt32 = prefix == 0 ? 0 : (UInt32.max << (32 - prefix))
        return (ip & mask, mask)
    }
}

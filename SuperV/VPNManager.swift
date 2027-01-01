import Foundation
import NetworkExtension
import Network
import Combine
#if canImport(WidgetKit)
import WidgetKit
#endif

struct ConnectivityProbeResult: Identifiable, Equatable {
    var id: String { name }
    let name: String
    let ok: Bool
    let detail: String
}

@MainActor
final class VPNManager: ObservableObject {
    static let shared = VPNManager()

    #if os(macOS)
    static let tunnelBundleID = "dev.superv.app.mac.PacketTunnel"
    #else
    static let tunnelBundleID = "dev.superv.app.PacketTunnel"
    #endif

    static let defaultSubID = UUID(uuidString: "A1111111-1111-1111-1111-111111111111")!

    @Published var status: NEVPNStatus = .invalid
    @Published var lastError: String?
    @Published private(set) var isStarting = false
    @Published var nodes: [ProxyNode] = []
    @Published var selectedNodeID: String?
    @Published var subscriptions: [SubscriptionProfile] = []
    @Published var activeSubscriptionID: UUID?
    @Published var isLoadingSubscription = false
    @Published var traffic: [TrafficEvent] = []
    @Published var trafficQuery: String = ""
    @Published var isProbingConnectivity = false
    @Published var connectivityResults: [ConnectivityProbeResult] = []
    /// One-line live summary, e.g. "8/10 项连通测试通过".
    @Published var connectivityStatusText: String = ""

    /// v0.2+ split routing mode, subscription rules, custom overrides, and node RTT map
    @Published var routingMode: RoutingMode = {
        let raw = AppGroup.defaults.string(forKey: AppGroup.Key.routingMode) ?? RoutingMode.rule.rawValue
        return RoutingMode(rawValue: raw) ?? .rule
    }()
    @Published var customRulesText: String = AppGroup.defaults.string(forKey: AppGroup.Key.customRulesText) ?? ""
    @Published var subscriptionRules: [RoutingRule] = {
        guard let data = AppGroup.defaults.data(forKey: AppGroup.Key.subscriptionRulesJSON),
              let decoded = try? JSONDecoder().decode([RoutingRule].self, from: data) else { return [] }
        let repaired = RuleEngine.repairLegacySubscriptionRules(decoded)
        if repaired.repairedCount > 0, let encoded = try? JSONEncoder().encode(repaired.rules) {
            AppGroup.defaults.set(encoded, forKey: AppGroup.Key.subscriptionRulesJSON)
        }
        return repaired.rules
    }()
    /// Node ID -> TCP handshake RTT in ms (`-1` means timeout/unreachable).
    @Published var nodeLatencies: [String: Int] = [:]
    @Published var isTestingLatencies = false

    /// v0.3+ live PacketTunnel 50 MB memory gauge telemetry
    @Published var latestMemoryMB: Double?
    @Published var latestPeakMemoryMB: Double?
    @Published var latestActiveStreams: Int?

    /// v0.4+ iCloud sync & macOS local developer control API
    @Published var iCloudSyncEnabled: Bool = CloudSyncManager.isEnabled
    @Published var localControlAPIEnabled: Bool = {
        if AppGroup.defaults.object(forKey: AppGroup.Key.localControlAPIEnabled) == nil { return true }
        return AppGroup.defaults.bool(forKey: AppGroup.Key.localControlAPIEnabled)
    }()

    let ruleEngine = RuleEngine.loadFromAppGroup()
    #if os(macOS)
    private let controlServer = LocalControlServer()
    #endif

    var connectivityFailedResults: [ConnectivityProbeResult] {
        connectivityResults.filter { !$0.ok }
    }

    var hasCriticalConnectivityFailure: Bool {
        guard !connectivityResults.isEmpty else { return false }
        if routingMode != .direct {
            if let tcp = connectivityResults.first(where: { $0.name == "节点 TCP" }), !tcp.ok {
                return true
            }
            if let hs = connectivityResults.first(where: { $0.name == "SS 握手" }), !hs.ok {
                return true
            }
            if let google = connectivityResults.first(where: { $0.name == "Google" }), !google.ok {
                return true
            }
        }
        let passed = Set(connectivityResults.filter(\.ok).map(\.name))
        let reachableCount = [
            passed.contains("Google"),
            passed.contains("baidu"),
            passed.contains(ProbeService.github.httpLabel) && passed.contains(ProbeService.github.socksLabel),
            passed.contains(ProbeService.wechat.httpLabel) && passed.contains(ProbeService.wechat.socksLabel),
        ].filter { $0 }.count
        return reachableCount == 0
    }

    private func refreshConnectivityStatus(probing: Bool = false) {
        if probing {
            connectivityStatusText = "正在连通测试…"
        } else if connectivityResults.isEmpty {
            connectivityStatusText = ""
        } else {
            let passed = Set(connectivityResults.filter(\.ok).map(\.name))
            let reachable = [
                ("Google", passed.contains("Google")),
                ("baidu", passed.contains("baidu")),
                ("GitHub", passed.contains(ProbeService.github.httpLabel) && passed.contains(ProbeService.github.socksLabel)),
                ("WeChat", passed.contains(ProbeService.wechat.httpLabel) && passed.contains(ProbeService.wechat.socksLabel)),
            ].compactMap { name, ok in ok ? name : nil }
            if reachable.count == 4 {
                connectivityStatusText = "Google、Baidu、GitHub、WeChat 都可达"
            } else if routingMode != .direct,
                      let tcp = connectivityResults.first(where: { $0.name == "节点 TCP" }), !tcp.ok {
                connectivityStatusText = reachable.isEmpty
                    ? "节点不可达，请切换节点或检查网络"
                    : "代理节点不可达，仅国内直连可达"
            } else if routingMode != .direct,
                      let hs = connectivityResults.first(where: { $0.name == "SS 握手" }), !hs.ok {
                connectivityStatusText = reachable.isEmpty
                    ? "节点握手失败（\(hs.detail)），请切换节点或刷新订阅"
                    : "代理握手失败（\(hs.detail)），外网不可达，请切换节点或刷新订阅"
            } else if routingMode != .direct,
                      let google = connectivityResults.first(where: { $0.name == "Google" }), !google.ok {
                connectivityStatusText = reachable.isEmpty
                    ? "外网不可达，点击查看诊断"
                    : "外网不可达（仅\(reachable.joined(separator: "、"))可达），请切换节点"
            } else if reachable.isEmpty {
                connectivityStatusText = "网络不可达，点击查看诊断"
            } else {
                connectivityStatusText = reachable.joined(separator: "、") + "可达"
            }
        }
    }

    private enum ProbeService: String {
        case github = "GitHub"
        case wechat = "WeChat"

        var httpLabel: String { rawValue + "（HTTP）" }
        var socksLabel: String { rawValue + "（SOCKS）" }
    }

    /// Non-blocking bottom toast (e.g. hot node switch). Nil = hidden.
    @Published var toastMessage: String?
    @Published var trafficInterceptEnabled: Bool = {
        if AppGroup.defaults.object(forKey: AppGroup.Key.trafficInterceptEnabled) == nil { return true }
        return AppGroup.defaults.bool(forKey: AppGroup.Key.trafficInterceptEnabled)
    }()
    @Published var autoRefreshTraffic: Bool = {
        if AppGroup.defaults.object(forKey: AppGroup.Key.autoRefreshTraffic) == nil { return true }
        return AppGroup.defaults.bool(forKey: AppGroup.Key.autoRefreshTraffic)
    }()

    /// Bound to active profile URL for editing.
    var subscriptionURL: String {
        get { activeSubscription?.url ?? "" }
        set {
            guard let id = activeSubscriptionID,
                  let idx = subscriptions.firstIndex(where: { $0.id == id }) else { return }
            subscriptions[idx].url = newValue
            saveSelection()
        }
    }

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?
    private var autoProbeTask: Task<Void, Never>?
    private var manualProbeID: UUID?
    private var toastClearTask: Task<Void, Never>?

    var activeSubscription: SubscriptionProfile? {
        guard let id = activeSubscriptionID else { return nil }
        return subscriptions.first(where: { $0.id == id })
    }

    var selectedNode: ProxyNode? {
        nodes.first(where: { $0.id == selectedNodeID })
    }

    var filteredTraffic: [TrafficEvent] {
        let q = trafficQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let base = traffic.filter { $0.method != "TUNNEL" }
        guard !q.isEmpty else { return base }
        return base.filter {
            $0.host.lowercased().contains(q)
                || $0.method.lowercased().contains(q)
                || String($0.port).contains(q)
                || ($0.rule?.lowercased().contains(q) ?? false)
                || ($0.action?.lowercased().contains(q) ?? false)
        }
    }

    var isConnected: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    var statusText: String {
        if isStarting { return "连接中…" }
        switch status {
        case .invalid: return "未配置"
        case .disconnected: return "已断开"
        case .connecting: return "连接中…"
        case .connected: return "已连接"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        @unknown default: return "未知"
        }
    }

    static let localHTTPPort: UInt16 = 18888
    static let localSOCKSPort: UInt16 = 18889

    var localProxyExportCommand: String {
        "export http_proxy=http://127.0.0.1:\(Self.localHTTPPort) https_proxy=http://127.0.0.1:\(Self.localHTTPPort) all_proxy=socks5://127.0.0.1:\(Self.localSOCKSPort)"
    }

    init() {
        loadSubscriptions()
        selectedNodeID = AppGroup.defaults.string(forKey: AppGroup.Key.selectedNodeID) ?? nodes.first?.id
        ruleEngine.update(
            subscriptionRules: subscriptionRules,
            customRules: RuleEngine.parseCustomRules(customRulesText),
            mode: routingMode
        )
        Task { await reloadManager() }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                guard let self, let connection = self.manager?.connection, self.status != connection.status else { return }
                let previous = self.status
                self.status = connection.status
                if self.status == .connected {
                    self.scheduleAutoProbeIngest()
                } else {
                    self.resetConnectivityProbe()
                    self.latestMemoryMB = nil
                    self.latestPeakMemoryMB = nil
                    self.latestActiveStreams = nil
                }
                self.publishWidgetSnapshot()
                if self.status == .disconnected, previous != .disconnecting, previous != .invalid {
                    do {
                        try await connection.fetchLastDisconnectError()
                    } catch {
                        if self.status == .disconnected, !self.isStarting {
                            self.lastError = "VPN 已断开：\(error.localizedDescription)"
                        }
                    }
                }
            }
        }
        refreshTraffic()
        publishWidgetSnapshot()
        #if os(macOS)
        if localControlAPIEnabled {
            controlServer.start()
        }
        #endif
    }

    private func resetConnectivityProbe() {
        autoProbeTask?.cancel()
        manualProbeID = nil
        isProbingConnectivity = false
        connectivityResults = []
        refreshConnectivityStatus()
    }

    /// The tunnel publishes its first probe shortly after connecting.
    private func scheduleAutoProbeIngest() {
        autoProbeTask?.cancel()
        autoProbeTask = Task { @MainActor [weak self] in
            for _ in 0..<24 {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                guard !Task.isCancelled, let self, self.status == .connected else { return }
                if self.ingestAutoProbeJSON() { return }
            }
        }
    }

    private func ingestAutoProbeJSON() -> Bool {
        guard let data = AppGroup.defaults.data(forKey: AppGroup.Key.lastProbeJSON),
              let outcome = try? JSONDecoder().decode(TunnelProbeDTO.self, from: data) else { return false }
        guard !isProbingConnectivity else { return true }
        connectivityResults = Self.connectivityResults(for: outcome)
        refreshConnectivityStatus()
        return true
    }

    private static func connectivityResults(for outcome: TunnelProbeDTO) -> [ConnectivityProbeResult] {
        var results: [ConnectivityProbeResult] = []
        if !outcome.nodeTCP.contains("跳过") {
            results.append(ConnectivityProbeResult(name: "节点 TCP", ok: outcome.nodeTCP.hasPrefix("OK"), detail: outcome.nodeTCP))
        }
        if !outcome.handshake.contains("跳过") {
            results.append(.init(name: "SS 握手", ok: outcome.handshake.contains("成功"), detail: outcome.handshake))
        }
        let checks: [(name: String, detail: String?, successPrefix: String)] = [
            ("baidu", outcome.baidu, "HTTPS OK"),
            ("Google", outcome.google, "HTTPS OK"),
            (ProbeService.github.httpLabel, outcome.github, "HTTPS OK"),
            (ProbeService.github.socksLabel, outcome.githubSOCKS, "HTTPS OK"),
            (ProbeService.wechat.httpLabel, outcome.wechat, "API 可达"),
            (ProbeService.wechat.socksLabel, outcome.wechatSOCKS, "API 可达"),
        ]
        results.append(contentsOf: checks.compactMap { check in
            guard let detail = check.detail, !detail.hasPrefix("跳过") else { return nil }
            return .init(name: check.name, ok: detail.hasPrefix(check.successPrefix), detail: detail)
        })
        return results
    }

    deinit {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
    }

    // MARK: - Multi subscription

    func loadSubscriptions() {
        // Remove legacy huge raw subscription text from UserDefaults so the App Group plist stays small.
        if AppGroup.defaults.object(forKey: AppGroup.Key.lastRawSubscription) != nil {
            AppGroup.defaults.removeObject(forKey: AppGroup.Key.lastRawSubscription)
        }

        var loadedFromDefaults: [SubscriptionProfile]?
        if let data = AppGroup.defaults.data(forKey: AppGroup.Key.subscriptionsJSON) {
            do {
                let decoded = try JSONDecoder().decode([SubscriptionProfile].self, from: data)
                if !decoded.isEmpty {
                    loadedFromDefaults = ensureSeeded(decoded)
                }
            } catch {
                NSLog("SuperV subscriptionsJSON decode failed: \(error)")
                AppGroup.defaults.set("subscriptionsJSON decode: \(error)", forKey: AppGroup.Key.lastTunnelDiag)
            }
        }

        // Restore from Keychain backup if App Group was reset (e.g. reinstall) or missing user configs.
        let keychainProfiles: [SubscriptionProfile]? = {
            guard let data = SubscriptionKeychainBackup.load(),
                  let decoded = try? JSONDecoder().decode([SubscriptionProfile].self, from: data),
                  !decoded.isEmpty else { return nil }
            return ensureSeeded(decoded)
        }()

        if var current = loadedFromDefaults {
            // Merge Keychain-saved URL/nodes into any empty seeded slot after container reset.
            if let backup = keychainProfiles {
                for saved in backup {
                    if let idx = current.firstIndex(where: { $0.id == saved.id }) {
                        if current[idx].url.isEmpty && !saved.url.isEmpty {
                            current[idx].url = saved.url
                        }
                        if current[idx].nodes.isEmpty && !saved.nodes.isEmpty {
                            current[idx].nodes = saved.nodes
                            current[idx].lastUpdated = saved.lastUpdated
                        }
                    } else if !saved.url.isEmpty || !saved.nodes.isEmpty {
                        current.append(saved)
                    }
                }
            }
            subscriptions = current
        } else if let backup = keychainProfiles {
            subscriptions = backup
        } else {
            subscriptions = defaultSubscriptions()
            // Migrate legacy single-URL + nodes
            let legacyURL = AppGroup.defaults.string(forKey: AppGroup.Key.subscriptionURL)
            if let data = AppGroup.defaults.data(forKey: AppGroup.Key.nodesJSON),
               let legacyNodes = try? JSONDecoder().decode([ProxyNode].self, from: data),
               !legacyNodes.isEmpty {
                if let idx = subscriptions.firstIndex(where: { $0.id == Self.defaultSubID }) {
                    subscriptions[idx].nodes = legacyNodes
                    if let url = legacyURL { subscriptions[idx].url = url }
                    subscriptions[idx].lastUpdated = Date()
                    activeSubscriptionID = subscriptions[idx].id
                }
            }
        }

        if activeSubscriptionID == nil {
            if let raw = AppGroup.defaults.string(forKey: AppGroup.Key.activeSubscriptionID),
               let id = UUID(uuidString: raw),
               subscriptions.contains(where: { $0.id == id }) {
                activeSubscriptionID = id
            } else {
                activeSubscriptionID = subscriptions.first?.id
            }
        }

        sortSubscriptionsByRecentUse()
        applyActiveNodes()
        saveSelection(backupToKeychain: hasMeaningfulSubscriptionData(subscriptions))
    }

    private func sortSubscriptionsByRecentUse() {
        let activeID = activeSubscriptionID
        subscriptions = subscriptions.enumerated().sorted { lhs, rhs in
            let lDate = lhs.element.lastUsedAt
            let rDate = rhs.element.lastUsedAt
            switch (lDate, rDate) {
            case let (l?, r?) where l != r:
                return l > r
            case (.some, .none):
                return true
            case (.none, .some):
                return false
            default:
                if lhs.element.id == activeID && rhs.element.id != activeID { return true }
                if rhs.element.id == activeID && lhs.element.id != activeID { return false }
                return lhs.offset < rhs.offset
            }
        }.map(\.element)
    }

    private func touchSubscriptionUsed(_ id: UUID) {
        guard let idx = subscriptions.firstIndex(where: { $0.id == id }) else { return }
        subscriptions[idx].lastUsedAt = Date()
        sortSubscriptionsByRecentUse()
    }

    private func hasMeaningfulSubscriptionData(_ list: [SubscriptionProfile]) -> Bool {
        list.contains { profile in
            !profile.nodes.isEmpty
                || !profile.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private func defaultSubscriptions() -> [SubscriptionProfile] {
        [
            SubscriptionProfile(id: Self.defaultSubID, name: "Default Subscription", url: ""),
        ]
    }

    private func ensureSeeded(_ existing: [SubscriptionProfile]) -> [SubscriptionProfile] {
        existing.isEmpty ? defaultSubscriptions() : existing
    }

    /// Import Clash YAML / Surge conf text (e.g. pasted from Surge / Clash when URL pull fails).
    func importSubscriptionText(_ raw: String) {
        guard let id = activeSubscriptionID,
              let idx = subscriptions.firstIndex(where: { $0.id == id }) else {
            lastError = "请先选择订阅服务"
            return
        }
        do {
            let bundle = try SubscriptionParser.parseWithRules(text: raw)
            subscriptions[idx].nodes = bundle.nodes
            subscriptions[idx].lastUpdated = Date()
            subscriptions[idx].lastError = nil
            touchSubscriptionUsed(id)
            nodes = bundle.nodes
            selectedNodeID = bundle.nodes.first?.id
            if !bundle.rules.isEmpty {
                applySubscriptionRules(bundle.rules)
            }
            lastError = nil
            saveSelection()
            reloadConnectedNodeIfNeeded()
        } catch {
            lastError = "导入失败：\(error.localizedDescription)"
        }
    }

    func applyActiveNodes() {
        nodes = activeSubscription?.nodes ?? []
        if selectedNodeID == nil || !nodes.contains(where: { $0.id == selectedNodeID }) {
            selectedNodeID = nodes.first?.id
        }
    }

    func selectSubscription(_ id: UUID) {
        guard subscriptions.contains(where: { $0.id == id }) else { return }
        activeSubscriptionID = id
        touchSubscriptionUsed(id)
        applyActiveNodes()
        if let err = activeSubscription?.lastError, !err.isEmpty {
            lastError = err
        } else {
            lastError = nil
        }
        saveSelection()
    }

    func addSubscription(name: String, url: String) {
        let profile = SubscriptionProfile(name: name, url: url)
        subscriptions.append(profile)
        selectSubscription(profile.id)
    }

    func updateActiveURL(_ url: String) {
        guard let id = activeSubscriptionID,
              let idx = subscriptions.firstIndex(where: { $0.id == id }) else { return }
        subscriptions[idx].url = url
        saveSelection()
    }

    func renameActive(_ name: String) {
        guard let id = activeSubscriptionID,
              let idx = subscriptions.firstIndex(where: { $0.id == id }) else { return }
        subscriptions[idx].name = name
        saveSelection()
    }

    func deleteSubscription(_ id: UUID) {
        guard subscriptions.count > 1 else {
            lastError = "至少保留一个订阅服务"
            return
        }
        subscriptions.removeAll { $0.id == id }
        if activeSubscriptionID == id {
            activeSubscriptionID = subscriptions.first?.id
            applyActiveNodes()
        }
        saveSelection()
    }

    func refreshTraffic() {
        traffic = TrafficLogStore.load()
    }

    func clearTraffic() {
        TrafficLogStore.clear()
        traffic = []
    }

    func saveSelection(backupToKeychain: Bool = true) {
        AppGroup.defaults.set(selectedNodeID, forKey: AppGroup.Key.selectedNodeID)
        AppGroup.defaults.set(subscriptionURL, forKey: AppGroup.Key.subscriptionURL)
        if let id = activeSubscriptionID {
            AppGroup.defaults.set(id.uuidString, forKey: AppGroup.Key.activeSubscriptionID)
        }
        AppGroup.defaults.set(trafficInterceptEnabled, forKey: AppGroup.Key.trafficInterceptEnabled)
        AppGroup.defaults.set(autoRefreshTraffic, forKey: AppGroup.Key.autoRefreshTraffic)
        if let data = try? JSONEncoder().encode(nodes) {
            AppGroup.defaults.set(data, forKey: AppGroup.Key.nodesJSON)
        }
        if let data = try? JSONEncoder().encode(subscriptions) {
            AppGroup.defaults.set(data, forKey: AppGroup.Key.subscriptionsJSON)
            if backupToKeychain {
                SubscriptionKeychainBackup.save(data)
            }
        }
    }

    /// Select node; if VPN is up, hot-swap upstream inside the tunnel (no full reconnect).
    /// Existing flows keep the old upstream until they close; new CONNECT / SOCKS use the new node.
    func selectNode(_ nodeID: String) {
        let changed = selectedNodeID != nodeID
        selectedNodeID = nodeID
        if let activeID = activeSubscriptionID {
            touchSubscriptionUsed(activeID)
        }
        saveSelection()
        let name = nodes.first(where: { $0.id == nodeID })?.name ?? nodeID
        guard status == .connected else { return }
        #if os(macOS)
        guard changed else { return }
        reconnectAfterNodeChange()
        #else
        guard let session = manager?.connection as? NETunnelProviderSession else {
            showToast("VPN 会话未就绪，请断开后重连再切换")
            return
        }
        do {
            if changed {
                resetConnectivityProbe()
            }
            try session.sendProviderMessage(Data("switchNode:\(nodeID)".utf8)) { [weak self] data in
                Task { @MainActor in
                    let reply = data.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                    if reply == "missing-node" {
                        self?.showToast("切换失败：扩展找不到该节点")
                    } else if changed {
                        self?.showToast("已切换至 \(name)")
                        self?.scheduleAutoProbeIngest()
                    }
                }
            }
            // Optimistic hint if extension is slow to reply; replaced by reply toast when it arrives.
            if changed {
                showToast("正在切换至 \(name)…")
            }
        } catch {
            showToast("切换失败：\(error.localizedDescription)")
        }
        #endif
    }

    #if os(macOS)
    private func reconnectAfterNodeChange() {
        guard let connection = manager?.connection else { return }
        disconnect()
        Task {
            // The old VPN routes still exempt the previous upstream until it disconnects.
            for _ in 0..<40 {
                if connection.status == .disconnected || connection.status == .invalid {
                    status = connection.status
                    await connect()
                    return
                }
                try? await Task.sleep(for: .milliseconds(250))
            }
            lastError = "等待旧连接断开超时，请重试"
        }
    }
    #endif

    func showToast(_ message: String, duration: TimeInterval = 2.2) {
        toastClearTask?.cancel()
        toastMessage = message
        toastClearTask = Task { @MainActor in
            try? await Task.sleep(nanoseconds: UInt64(duration * 1_000_000_000))
            guard !Task.isCancelled else { return }
            toastMessage = nil
        }
    }

    func applySettings() {
        saveSelection()
    }

    func fetchSubscription() async {
        guard let id = activeSubscriptionID,
              let idx = subscriptions.firstIndex(where: { $0.id == id }) else {
            lastError = "请先选择订阅服务"
            return
        }
        let raw = subscriptions[idx].url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: raw), !raw.isEmpty else {
            lastError = "请填写有效的订阅 URL"
            return
        }
        isLoadingSubscription = true
        lastError = nil
        defer { isLoadingSubscription = false }

        do {
            let data = try await downloadSubscription(from: url)
            let text = decodeSubscriptionBody(data)
            let bundle = try SubscriptionParser.parseWithRules(text: text)
            guard let i = subscriptions.firstIndex(where: { $0.id == id }) else { return }
            subscriptions[i].nodes = bundle.nodes
            subscriptions[i].lastUpdated = Date()
            subscriptions[i].lastError = nil
            touchSubscriptionUsed(id)
            nodes = bundle.nodes
            if selectedNodeID == nil || !bundle.nodes.contains(where: { $0.id == selectedNodeID }) {
                selectedNodeID = bundle.nodes.first?.id
            }
            if !bundle.rules.isEmpty {
                applySubscriptionRules(bundle.rules)
            }
            lastError = nil
            saveSelection()
            reloadConnectedNodeIfNeeded()
            CloudSyncManager.push(subscriptions: subscriptions, customRules: customRulesText, routingMode: routingMode)
        } catch {
            let msg = "拉取失败：\(error.localizedDescription)"
            if let i = subscriptions.firstIndex(where: { $0.id == id }) {
                subscriptions[i].lastError = msg
            }
            lastError = msg
            saveSelection()
        }
    }

    /// Prefer Surge-like client identity; try a couple of UAs if origin is picky.
    private func downloadSubscription(from url: URL) async throws -> Data {
        let userAgents = [
            // Prefer ClashMeta User-Agent so subscription servers return Clash YAML with explicit SS2022 cipher fields.
            "ClashMeta/1.18.0",
            "Surge iOS/2510",
            "Shadowrocket/1896 CFNetwork/1496.0.7 Darwin/23.5.0",
            "Surge Mac/5.8.0",
        ]
        var lastError: Error = URLError(.badServerResponse)
        for (index, ua) in userAgents.enumerated() {
            do {
                return try await performSubscriptionRequest(url: url, userAgent: ua)
            } catch {
                lastError = error
                // Only retry UA on HTTP 403/5xx from origin; network errors stop early after first try.
                if case FetchError.http(let status, _) = error, status == 403 || status >= 500 {
                    if index < userAgents.count - 1 { continue }
                }
                throw error
            }
        }
        throw lastError
    }

    private func performSubscriptionRequest(url: URL, userAgent: String) async throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        config.timeoutIntervalForResource = 90
        config.waitsForConnectivity = true
        config.allowsCellularAccess = true
        config.allowsExpensiveNetworkAccess = true
        config.allowsConstrainedNetworkAccess = true
        config.httpAdditionalHeaders = [
            "User-Agent": userAgent,
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh-Hans;q=0.9,en;q=0.8",
            "Cache-Control": "no-cache",
        ]
        // Avoid system HTTP proxy trapping the subscribe call when possible.
        config.connectionProxyDictionary = [:]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }

        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
        req.httpMethod = "GET"
        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }
        guard (200..<300).contains(http.statusCode) else {
            let body = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let hint = body.isEmpty
                ? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
                : String(body.prefix(200))
            throw FetchError.http(status: http.statusCode, body: hint)
        }
        guard !data.isEmpty else {
            throw FetchError.http(status: http.statusCode, body: "空响应")
        }
        return data
    }

    private func decodeSubscriptionBody(_ data: Data) -> String {
        if let text = String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !text.isEmpty {
            // Some providers wrap whole conf/yaml in base64.
            if !text.contains("proxies:") && !text.contains("[Proxy]") && !text.contains("#!"),
               let decoded = Data(base64Encoded: text, options: [.ignoreUnknownCharacters]),
               let inner = String(data: decoded, encoding: .utf8),
               inner.contains("proxies:") || inner.contains("[Proxy]") || inner.contains("cipher") {
                return inner
            }
            return text
        }
        if let decoded = Data(base64Encoded: data, options: [.ignoreUnknownCharacters]),
           let text = String(data: decoded, encoding: .utf8) {
            return text
        }
        return String(decoding: data, as: UTF8.self)
    }

    func fetchActiveIfNeeded() async {
        guard nodes.isEmpty else { return }
        await fetchSubscription()
    }

    func reloadManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier
                    == Self.tunnelBundleID
            }) {
                manager = existing
            } else {
                let m = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = Self.tunnelBundleID
                proto.serverAddress = "SuperV"
                m.protocolConfiguration = proto
                m.localizedDescription = "SuperV"
                m.isEnabled = true
                manager = m
            }
            status = manager?.connection.status ?? .invalid
        } catch {
            lastError = "读取 VPN 配置失败：\(error.localizedDescription)"
        }
    }

    func connect() async {
        guard !isStarting, !isConnected, status != .disconnecting else { return }
        isStarting = true
        defer { isStarting = false }
        lastError = nil
        resetConnectivityProbe()
        if let activeID = activeSubscriptionID {
            touchSubscriptionUsed(activeID)
        }
        saveSelection()
        guard let selectedNodeID,
              let node = nodes.first(where: { $0.id == selectedNodeID }) else {
            lastError = "请先选择节点"
            return
        }
        var providerConfiguration = ["selectedNodeID": selectedNodeID]
        #if os(macOS)
        // Resolve while the Mac still has its regular DNS configuration.
        let nodeIPv4 = await Task.detached {
            ProxyNode.resolveIPv4(node.server)
        }.value
        guard selectedNode == node else { return }
        guard let nodeIPv4 else {
            lastError = "无法解析节点地址，请检查网络或切换节点"
            return
        }
        providerConfiguration["nodeServer"] = node.server
        providerConfiguration["nodeIPv4"] = nodeIPv4
        #endif
        await reloadManager()
        guard let manager else {
            lastError = "VPN Manager 未就绪"
            return
        }
        do {
            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleID
            proto.serverAddress = node.server
            proto.providerConfiguration = providerConfiguration
            // Keep LAN off-tunnel when possible, but false is safer for L3 bring-up:
            // some iOS builds under-capture app sockets when this is true.
            proto.excludeLocalNetworks = false
            // Do NOT set includeAllNetworks without the dedicated entitlement
            // (com.apple.developer.networking.networkextension…). On this profile
            // it blackholes Safari (TLS fail) while packetFlow only sees ~30 non-TCP
            // packets and syn/socksAccept stay 0. Known-good L3 used default routes only.
            if #available(iOS 14.0, *) {
                proto.includeAllNetworks = false
            }
            #if os(macOS)
            // Apply the upstream host exclusion to connections scoped by macOS as well.
            proto.enforceRoutes = true
            #else
            proto.enforceRoutes = false
            #endif
            manager.protocolConfiguration = proto
            manager.localizedDescription = "SuperV"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            AppGroup.defaults.removeObject(forKey: AppGroup.Key.lastProbeJSON)
            var startOptions: [String: NSObject] = [
                "selectedNodeID": selectedNodeID as NSString
            ]
            #if os(macOS)
            startOptions["nodeServer"] = node.server as NSString
            startOptions["nodeIPv4"] = nodeIPv4 as NSString
            #endif
            try manager.connection.startVPNTunnel(options: startOptions)
            status = manager.connection.status
        } catch {
            lastError = "启动失败：\(error.localizedDescription)"
        }
    }

    func disconnect() {
        resetConnectivityProbe()
        manager?.connection.stopVPNTunnel()
        status = manager?.connection.status ?? .disconnected
    }

    func toggle() async {
        if isConnected {
            disconnect()
        } else {
            await connect()
        }
    }

    func runConnectivityProbe() async {
        guard status == .connected else {
            lastError = "请先连接 VPN 再测连通"
            connectivityResults = []
            connectivityStatusText = ""
            return
        }
        guard manualProbeID == nil else { return }
        autoProbeTask?.cancel()
        let probeID = UUID()
        manualProbeID = probeID
        isProbingConnectivity = true
        lastError = nil
        connectivityResults = []
        refreshConnectivityStatus(probing: true)

        let outcome: TunnelProbeDTO? = await providerResponse(to: "probe")
        guard manualProbeID == probeID else { return }
        manualProbeID = nil
        isProbingConnectivity = false
        guard status == .connected else {
            refreshConnectivityStatus()
            return
        }
        if let outcome {
            connectivityResults = Self.connectivityResults(for: outcome)
        } else {
            connectivityResults = [.init(name: "连通测试", ok: false, detail: "隧道扩展未返回探测结果")]
        }
        refreshConnectivityStatus()
    }

    private struct TunnelProbeDTO: Codable {
        var nodeTCP: String
        var handshake: String
        var baidu: String?
        var google: String?
        var github: String?
        var wechat: String?
        var githubSOCKS: String?
        var wechatSOCKS: String?
    }

    var vpnConnectedSince: Date? { manager?.connection.connectedDate }

    func readTrafficMetrics() async -> TunnelTrafficMetrics? {
        guard status == .connected || status == .reasserting else { return nil }
        let metrics: TunnelTrafficMetrics? = await providerResponse(to: "trafficMetrics")
        if let metrics {
            latestMemoryMB = metrics.memoryFootprintMB
            latestPeakMemoryMB = metrics.peakMemoryMB
            latestActiveStreams = metrics.activeStreams
            publishWidgetSnapshot()
        }
        return metrics
    }

    // MARK: - v0.2+ Split Routing & Rule Explainer

    func setRoutingMode(_ mode: RoutingMode) {
        routingMode = mode
        AppGroup.defaults.set(mode.rawValue, forKey: AppGroup.Key.routingMode)
        ruleEngine.setMode(mode)
        publishWidgetSnapshot()
        CloudSyncManager.push(subscriptions: subscriptions, customRules: customRulesText, routingMode: mode)
        if status == .connected {
            resetConnectivityProbe()
            sendTunnelCommand("setMode:\(mode.rawValue)")
            scheduleAutoProbeIngest()
        }
        showToast("已切换为\(mode.displayName)模式")
    }

    func saveCustomRules(_ text: String) {
        customRulesText = text
        AppGroup.defaults.set(text, forKey: AppGroup.Key.customRulesText)
        let parsed = RuleEngine.parseCustomRules(text)
        ruleEngine.update(customRules: parsed)
        CloudSyncManager.push(subscriptions: subscriptions, customRules: text, routingMode: routingMode)
        if status == .connected {
            sendTunnelCommand("reloadRules")
        }
        showToast("已保存 \(parsed.count) 条自定义规则")
    }

    func appendCustomRule(host: String, action: RuleAction) {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        let line: String
        if RuleEngine.parseIPv4(clean) != nil {
            line = "IP-CIDR,\(clean)/32,\(action.rawValue)"
        } else {
            line = "DOMAIN-SUFFIX,\(clean),\(action.rawValue)"
        }
        let existing = customRulesText.trimmingCharacters(in: .whitespacesAndNewlines)
        let updated = existing.isEmpty ? line : (line + "\n" + existing)
        saveCustomRules(updated)
    }

    func explainRule(host: String, port: Int = 443) -> RuleDecision {
        ruleEngine.evaluate(host: host, port: port)
    }

    private func applySubscriptionRules(_ rules: [RoutingRule]) {
        subscriptionRules = rules
        if let data = try? JSONEncoder().encode(rules) {
            AppGroup.defaults.set(data, forKey: AppGroup.Key.subscriptionRulesJSON)
        }
        ruleEngine.update(subscriptionRules: rules)
        if status == .connected {
            sendTunnelCommand("reloadRules")
        }
    }

    private func sendTunnelCommand(_ message: String) {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage(Data(message.utf8)) { _ in }
    }

    /// Pushes refreshed node credentials/server/port into a running tunnel even when the node name stays identical.
    private func reloadConnectedNodeIfNeeded() {
        guard status == .connected, let nodeID = selectedNodeID else { return }
        #if os(macOS)
        reconnectAfterNodeChange()
        #else
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        resetConnectivityProbe()
        try? session.sendProviderMessage(Data("switchNode:\(nodeID)".utf8)) { [weak self] _ in
            Task { @MainActor in
                self?.scheduleAutoProbeIngest()
            }
        }
        #endif
    }

    // MARK: - v0.2+ Concurrent Node Latency Testing

    func testAllNodesLatency() async {
        guard !isTestingLatencies, !nodes.isEmpty else { return }
        isTestingLatencies = true
        defer { isTestingLatencies = false }

        let targets = nodes
        let useTunnelProbe = (status == .connected)
        let session = useTunnelProbe ? (manager?.connection as? NETunnelProviderSession) : nil
        let maxConcurrent = useTunnelProbe ? 6 : 8

        await withTaskGroup(of: (String, Int).self) { group in
            var iterator = targets.makeIterator()
            func enqueue(_ node: ProxyNode) {
                group.addTask {
                    let ms: Int
                    if let session {
                        ms = await Self.probeNodeViaTunnel(session: session, nodeID: node.id)
                    } else {
                        ms = await NodeProbe.measureHTTP204(node: node)
                    }
                    return (node.id, ms)
                }
            }
            for _ in 0..<min(maxConcurrent, targets.count) {
                if let node = iterator.next() {
                    enqueue(node)
                }
            }
            for await (id, ms) in group {
                nodeLatencies[id] = ms
                if let next = iterator.next() {
                    enqueue(next)
                }
            }
        }
    }

    @discardableResult
    func selectFastestNode() -> Bool {
        let ranked = nodes.compactMap { node -> (ProxyNode, Int)? in
            guard let ms = nodeLatencies[node.id], ms > 0 else { return nil }
            return (node, ms)
        }.sorted { $0.1 < $1.1 }
        guard let best = ranked.first else {
            let testedAny = nodes.contains { nodeLatencies[$0.id] != nil }
            showToast(testedAny
                ? "当前订阅所有节点均无法连通外网，请重新授权更新订阅或切换其他订阅"
                : "请先测速或暂无可达节点", duration: 3.5)
            return false
        }
        selectNode(best.0.id)
        showToast("已选最快节点：\(best.0.name)（\(best.1) ms）")
        return true
    }

    private nonisolated static func probeNodeViaTunnel(session: NETunnelProviderSession, nodeID: String) async -> Int {
        await withCheckedContinuation { cont in
            do {
                try session.sendProviderMessage(Data("probeNode:\(nodeID)".utf8)) { data in
                    let raw = data.flatMap { String(data: $0, encoding: .utf8) }?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? "-1"
                    cont.resume(returning: Int(raw) ?? -1)
                }
            } catch {
                cont.resume(returning: -1)
            }
        }
    }

    // MARK: - v0.4+ iCloud Sync, Widget Snapshot & Local Control API

    func setICloudSyncEnabled(_ enabled: Bool) {
        iCloudSyncEnabled = enabled
        CloudSyncManager.isEnabled = enabled
        if enabled {
            CloudSyncManager.push(subscriptions: subscriptions, customRules: customRulesText, routingMode: routingMode)
            showToast("已开启 iCloud 同步")
        } else {
            showToast("已关闭 iCloud 同步")
        }
    }

    func syncFromCloudNow() {
        guard iCloudSyncEnabled else {
            showToast("请先开启 iCloud 同步")
            return
        }
        guard let payload = CloudSyncManager.pull() else {
            CloudSyncManager.push(subscriptions: subscriptions, customRules: customRulesText, routingMode: routingMode)
            showToast("已将本地配置同步至 iCloud")
            return
        }
        var merged = 0
        for entry in payload.subscriptions {
            if let idx = subscriptions.firstIndex(where: { $0.id == entry.id || $0.url == entry.url }) {
                if subscriptions[idx].url.isEmpty {
                    subscriptions[idx].url = entry.url
                    merged += 1
                }
            } else {
                subscriptions.append(SubscriptionProfile(id: entry.id, name: entry.name, url: entry.url))
                merged += 1
            }
        }
        if !payload.customRules.isEmpty && customRulesText.isEmpty {
            saveCustomRules(payload.customRules)
        }
        if let mode = RoutingMode(rawValue: payload.routingMode) {
            routingMode = mode
            ruleEngine.setMode(mode)
        }
        saveSelection()
        showToast(merged > 0 ? "已从 iCloud 同步 \(merged) 条订阅" : "iCloud 配置已是最新")
    }

    #if os(macOS)
    func setLocalControlAPIEnabled(_ enabled: Bool) {
        localControlAPIEnabled = enabled
        AppGroup.defaults.set(enabled, forKey: AppGroup.Key.localControlAPIEnabled)
        if enabled {
            controlServer.start()
            showToast("已启动本地控制 API（127.0.0.1:\(LocalControlServer.defaultPort)）")
        } else {
            controlServer.stop()
            showToast("已关闭本地控制 API")
        }
    }
    #endif

    func publishWidgetSnapshot() {
        WidgetSnapshot.save(
            WidgetSnapshot(
                updatedAt: Date(),
                status: statusText,
                isConnected: status == .connected,
                nodeName: selectedNode?.name,
                routingMode: routingMode.rawValue,
                memoryFootprintMB: latestMemoryMB,
                peakMemoryMB: latestPeakMemoryMB,
                activeStreams: latestActiveStreams
            )
        )
        #if canImport(WidgetKit)
        WidgetCenter.shared.reloadAllTimelines()
        #endif
    }

    private func providerResponse<Response: Decodable>(to message: String) async -> Response? {
        guard let manager,
              let session = manager.connection as? NETunnelProviderSession else { return nil }
        return await withCheckedContinuation { cont in
            do {
                try session.sendProviderMessage(Data(message.utf8)) { data in
                    guard let data,
                          let dto = try? JSONDecoder().decode(Response.self, from: data) else {
                        cont.resume(returning: nil)
                        return
                    }
                    cont.resume(returning: dto)
                }
            } catch {
                cont.resume(returning: nil)
            }
        }
    }

}

private enum FetchError: LocalizedError {
    case http(status: Int, body: String)

    var errorDescription: String? {
        switch self {
        case .http(let status, let body):
            let lower = body.lowercased()
            if lower.contains("backend timeout") || lower.contains("timeout") {
                return "订阅源超时（HTTP \(status) \(body)），请稍后重试或改用粘贴配置导入。"
            }
            if status == 403 {
                return "订阅源拒绝访问（HTTP 403）：\(body)，请检查订阅链接授权或有效期。"
            }
            return "HTTP \(status) — \(body)"
        }
    }
}

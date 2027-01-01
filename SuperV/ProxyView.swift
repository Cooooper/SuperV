import SwiftUI
#if os(macOS)
import AppKit
import UniformTypeIdentifiers
#else
import UIKit
#endif

struct ProxyView: View {
    @ObservedObject var vpn: VPNManager
    @State private var showSubscriptions = false
    @State private var showConnectivitySheet = false
    @State private var showAddSheet = false
    @State private var showPasteSheet = false
    @State private var showSubscriptionPasteSheet = false
    @State private var subscriptionAuthURL: IdentifiableURL?
    @State private var connectivityAuthURL: IdentifiableURL?
    @State private var rootAuthURL: IdentifiableURL?
    @State private var pausedVPNForAuth = false
    @State private var draftName = ""
    @State private var draftURL = ""
    @State private var pasteText = ""
    @State private var selectedRegion = "全部"
    #if os(macOS)
    @State private var nodeQuery = ""
    @State private var importsFile = false
    @State private var subscriptionToDelete: SubscriptionProfile?
    #endif

    private var regionLabels: [String] {
        var seen = Set<String>()
        var regions: [String] = []
        for node in vpn.nodes {
            let r = Self.inferRegionGroup(node.name)
            if seen.insert(r).inserted { regions.append(r) }
        }
        return regions.count >= 2 ? (["全部"] + regions) : []
    }

    private var visibleNodes: [ProxyNode] {
        var base = vpn.nodes
        if selectedRegion != "全部", !regionLabels.isEmpty {
            base = base.filter { Self.inferRegionGroup($0.name) == selectedRegion }
        }
        #if os(macOS)
        let query = nodeQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !query.isEmpty {
            base = base.filter { $0.name.localizedCaseInsensitiveContains(query) }
        }
        #endif
        return base.sorted { lhs, rhs in
            let l = vpn.nodeLatencies[lhs.id]
            let r = vpn.nodeLatencies[rhs.id]
            let lRank = (l ?? 0) > 0 ? 0 : (l == nil ? 1 : 2)
            let rRank = (r ?? 0) > 0 ? 0 : (r == nil ? 1 : 2)
            if lRank != rRank { return lRank < rRank }
            return (l ?? Int.max) < (r ?? Int.max)
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 16) {
                    if vpn.nodes.isEmpty && !vpn.isLoadingSubscription {
                        onboardingPanel
                    } else {
                        connectionPanel
                        nodeGrid
                    }
                    if let error = vpn.lastError, !error.isEmpty {
                        Label(error, systemImage: "exclamationmark.circle")
                            .font(.footnote)
                            .foregroundStyle(SuperVTheme.danger)
                            .padding(.horizontal, 4)
                    }
                }
                .frame(maxWidth: 720)
                .padding(.horizontal, 18)
                #if os(macOS)
                .padding(.top, 20)
                #else
                .padding(.top, 6)
                #endif
                .padding(.bottom, 20)
                .frame(maxWidth: .infinity)
            }
            .background(SuperVTheme.page.ignoresSafeArea())
            .navigationTitle("SuperV")
            .supervLargeNavigationTitle()
            .toolbar {
                ToolbarItem(placement: SuperVToolbar.trailing) {
                    Button {
                        showSubscriptions = true
                    } label: {
                        Label("订阅", systemImage: "rectangle.stack")
                            .labelStyle(.titleAndIcon)
                    }
                }
            }
            .refreshable {
                await vpn.reloadManager()
                if vpn.status == .connected {
                    await vpn.runConnectivityProbe()
                }
            }
            .sheet(isPresented: $showSubscriptions) { subscriptionSheet }
            .sheet(isPresented: $showConnectivitySheet) { connectivitySheet }
            .sheet(isPresented: $showPasteSheet) { pasteConfigSheet }
            #if os(iOS)
            .sheet(item: $rootAuthURL, onDismiss: {
                handleAuthBrowserDismissed(closeSubscriptionSheetOnSuccess: false)
            }) { item in
                SafariSheetView(url: item.url)
                    .ignoresSafeArea()
            }
            #endif
            .onReceive(NotificationCenter.default.publisher(for: .supervOpenAuthBrowser)) { _ in
                if let url = authPortalURL(for: vpn.activeSubscription) {
                    openInAppAuthBrowser(url, target: .root)
                } else {
                    showSubscriptions = true
                }
            }
            .task {
                while !Task.isCancelled {
                    if vpn.status == .connected || vpn.status == .reasserting {
                        _ = await vpn.readTrafficMetrics()
                    }
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
    }

    private func triggerHaptic(_ style: Int = 0) {
        #if os(iOS)
        let generator = UIImpactFeedbackGenerator(style: style == 0 ? .light : .medium)
        generator.impactOccurred()
        #endif
    }

    private func autoProbeAndSelectFastest() {
        Task {
            guard !vpn.nodes.isEmpty else { return }
            await vpn.testAllNodesLatency()
            vpn.selectFastestNode()
        }
    }

    private func authPortalURL(for profile: SubscriptionProfile?) -> URL? {
        let urlStr = (profile?.url ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard let parsed = URL(string: urlStr),
              let scheme = parsed.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = parsed.host, !host.isEmpty else {
            return nil
        }
        return URL(string: "\(scheme)://\(host)/")
    }

    private enum AuthSheetTarget {
        case subscription
        case connectivity
        case root
    }

    private func openInAppAuthBrowser(_ url: URL, target: AuthSheetTarget = .subscription) {
        let host = url.host ?? ""
        let portalRoutedThroughProxy = !host.isEmpty && vpn.explainRule(host: host, port: 443).action == .proxy
        if vpn.isConnected && (
            vpn.hasCriticalConnectivityFailure
                || vpn.connectivityResults.isEmpty
                || vpn.routingMode == .global
                || portalRoutedThroughProxy
        ) {
            pausedVPNForAuth = true
            vpn.disconnect()
            vpn.showToast("已暂停代理以便完成授权")
        } else {
            pausedVPNForAuth = false
        }
        #if os(iOS)
        switch target {
        case .subscription:
            subscriptionAuthURL = IdentifiableURL(url: url)
        case .connectivity:
            connectivityAuthURL = IdentifiableURL(url: url)
        case .root:
            rootAuthURL = IdentifiableURL(url: url)
        }
        #else
        NSWorkspace.shared.open(url)
        #endif
    }

    private func handleAuthBrowserDismissed(closeSubscriptionSheetOnSuccess: Bool) {
        #if os(iOS)
        let shouldReconnect = pausedVPNForAuth
        pausedVPNForAuth = false

        let finishAfterUpdate: () -> Void = {
            if closeSubscriptionSheetOnSuccess { showSubscriptions = false }
            Task {
                await vpn.testAllNodesLatency()
                let foundWorking = vpn.selectFastestNode()
                if shouldReconnect && foundWorking && !vpn.isConnected {
                    await vpn.connect()
                }
            }
        }

        let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let currentURL = vpn.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let looksLikeSubURL: Bool = {
            guard clip.hasPrefix("http://") || clip.hasPrefix("https://"),
                  let parsed = URL(string: clip),
                  let host = parsed.host?.lowercased(), !host.isEmpty else { return false }
            let currentHost = URL(string: currentURL)?.host?.lowercased()
            let lower = clip.lowercased()
            return (currentHost != nil && host == currentHost)
                || lower.contains("token=")
                || lower.contains("subscribe")
                || lower.contains("clash")
                || lower.hasSuffix(".yaml")
                || lower.hasSuffix(".yml")
                || lower.hasSuffix(".conf")
        }()

        if clip.contains("proxies:") || clip.contains("[Proxy]") {
            vpn.importSubscriptionText(clip)
            if vpn.lastError == nil {
                vpn.showToast("已导入剪贴板配置，正在实测可用节点…")
                finishAfterUpdate()
            }
            return
        }

        if looksLikeSubURL && clip != currentURL {
            vpn.updateActiveURL(clip)
            vpn.showToast("已识别新订阅链接，正在拉取…")
            Task {
                await vpn.fetchSubscription()
                if vpn.lastError == nil {
                    finishAfterUpdate()
                }
            }
            return
        }

        if !currentURL.isEmpty {
            vpn.showToast("正在刷新订阅节点…")
            Task {
                await vpn.fetchSubscription()
                if vpn.lastError == nil {
                    finishAfterUpdate()
                }
            }
        }
        #else
        _ = closeSubscriptionSheetOnSuccess
        #endif
    }

    private func smartImportFromClipboard() {
        let clip: String = {
            #if os(iOS)
            return UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            #else
            return NSPasteboard.general.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            #endif
        }()
        if clip.hasPrefix("http://") || clip.hasPrefix("https://") {
            vpn.updateActiveURL(clip)
            Task {
                await vpn.fetchSubscription()
                if !vpn.nodes.isEmpty {
                    await vpn.testAllNodesLatency()
                    vpn.selectFastestNode()
                }
            }
        } else if clip.contains("proxies:") || clip.contains("[Proxy]") {
            vpn.importSubscriptionText(clip)
            autoProbeAndSelectFastest()
        } else {
            showSubscriptions = true
        }
    }

    private var onboardingPanel: some View {
        VStack(spacing: 14) {
            statusBadge(connected: false)
            Text("开始使用 SuperV")
                .font(.system(.title2, design: .rounded, weight: .bold))
                .foregroundStyle(SuperVTheme.label)
            Text("导入 Clash 或 Surge 订阅，自动测速并选择最快线路")
                .font(.footnote)
                .foregroundStyle(SuperVTheme.secondary)
                .multilineTextAlignment(.center)

            Button {
                triggerHaptic(1)
                smartImportFromClipboard()
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "plus.circle.fill")
                    Text("导入订阅")
                        .fontWeight(.semibold)
                }
                .foregroundStyle(SuperVTheme.onAccent)
                .frame(maxWidth: .infinity, minHeight: 52)
                .background(
                    LinearGradient(
                        colors: [SuperVTheme.adaptive(0x3A82F6, dark: 0x4E92FA), SuperVTheme.adaptive(0x1B56C4, dark: 0x2159C8)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                )
            }
            .buttonStyle(.plain)

            HStack(spacing: 10) {
                Button("填写订阅链接") { showSubscriptions = true }
                    .supervAction()
                Button("粘贴配置") {
                    pasteText = ""
                    showPasteSheet = true
                }
                .supervAction()
            }
        }
        .frame(maxWidth: .infinity)
        .padding(22)
        .supervPanel()
    }

    private var connectionPanel: some View {
        let state = ConnectState(vpn: vpn)
        return VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 5) {
                    Text(vpn.statusText)
                        .font(.system(.title, design: .rounded, weight: .bold))
                        .foregroundStyle(SuperVTheme.label)
                    Text(vpn.selectedNode.map { NodeDisplayName($0.name).title } ?? "选择一个节点")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(state == .blocked ? SuperVTheme.warning : SuperVTheme.label)
                        .lineLimit(1)
                    let metaParts: [String] = {
                        var parts: [String] = []
                        if let node = vpn.selectedNode {
                            parts.append(node.protocolBadge)
                            if let ms = vpn.nodeLatencies[node.id], ms > 0 { parts.append("\(ms) ms") }
                        }
                        if let profile = vpn.activeSubscription { parts.append(profile.name) }
                        return parts
                    }()
                    if !metaParts.isEmpty {
                        Text(metaParts.joined(separator: " · "))
                            .font(.footnote)
                            .foregroundStyle(SuperVTheme.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 0)
                statusBadge(connected: vpn.status == .connected)
            }

            // Quiet inline connectivity status pill (ONLY shown when connected — zero home clutter!)
            if vpn.status == .connected {
                let critical = vpn.hasCriticalConnectivityFailure
                let failed = !vpn.connectivityFailedResults.isEmpty
                let dotColor: Color = vpn.isProbingConnectivity
                    ? SuperVTheme.tint
                    : (critical ? SuperVTheme.danger : (failed ? SuperVTheme.warning : SuperVTheme.success))
                let bgColor: Color = vpn.isProbingConnectivity
                    ? SuperVTheme.fill
                    : (critical ? SuperVTheme.danger.opacity(0.14) : (failed ? SuperVTheme.warning.opacity(0.14) : SuperVTheme.successWash))
                let label = vpn.isProbingConnectivity
                    ? "正在检测网络连通…"
                    : (vpn.connectivityStatusText.isEmpty ? "隧道运行中 · 点击测连通" : vpn.connectivityStatusText)
                Button {
                    showConnectivitySheet = true
                    if vpn.connectivityResults.isEmpty && !vpn.isProbingConnectivity {
                        Task { await vpn.runConnectivityProbe() }
                    }
                } label: {
                    HStack(spacing: 8) {
                        if vpn.isProbingConnectivity {
                            ProgressView().controlSize(.mini)
                        } else {
                            Circle().fill(dotColor).frame(width: 7, height: 7)
                        }
                        Text(label)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(SuperVTheme.label)
                            .lineLimit(1)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(SuperVTheme.secondary)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(bgColor, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            Picker("路由模式", selection: Binding(
                get: { vpn.routingMode },
                set: {
                    triggerHaptic(0)
                    vpn.setRoutingMode($0)
                }
            )) {
                ForEach(RoutingMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)

            ConnectControl(vpn: vpn)

            // Progressive disclosure: keep Home serene when healthy; warn only when approaching 50 MB Jetsam ceiling
            if vpn.status == .connected, let memMB = vpn.latestMemoryMB, memMB >= 38.0 {
                memoryGauge(currentMB: memMB, peakMB: vpn.latestPeakMemoryMB, activeStreams: vpn.latestActiveStreams)
            }
        }
        .padding(16)
        .supervPanel()
    }

    private var connectivitySheet: some View {
        NavigationStack {
            List {
                if vpn.isProbingConnectivity && vpn.connectivityResults.isEmpty {
                    HStack(spacing: 10) {
                        ProgressView()
                        Text("正在探测节点与目标站点连通性…")
                            .foregroundStyle(SuperVTheme.secondary)
                    }
                } else if vpn.connectivityResults.isEmpty {
                    Text("点击右上角开始检测")
                        .foregroundStyle(SuperVTheme.secondary)
                } else {
                    ForEach(vpn.connectivityResults) { item in
                        HStack(spacing: 10) {
                            Image(systemName: item.ok ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                .foregroundStyle(item.ok ? SuperVTheme.success : SuperVTheme.danger)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.name).font(.subheadline.weight(.medium))
                                Text(item.detail).font(.caption).foregroundStyle(SuperVTheme.secondary)
                            }
                        }
                    }

                    if vpn.hasCriticalConnectivityFailure {
                        Section {
                            if let portalURL = authPortalURL(for: vpn.activeSubscription) {
                                Button {
                                    openInAppAuthBrowser(portalURL, target: .connectivity)
                                } label: {
                                    Label("内置浏览器完成订阅授权", systemImage: "safari")
                                }
                                .foregroundStyle(SuperVTheme.tint)
                            }
                            Button {
                                showConnectivitySheet = false
                                showSubscriptions = true
                            } label: {
                                Label("管理或刷新订阅", systemImage: "rectangle.stack")
                            }
                        }
                    }
                }
            }
            .supervGroupedListStyle()
            .navigationTitle("连通性诊断")
            .supervInlineNavigationTitle()
            #if os(iOS)
            .sheet(item: $connectivityAuthURL, onDismiss: {
                handleAuthBrowserDismissed(closeSubscriptionSheetOnSuccess: false)
            }) { item in
                SafariSheetView(url: item.url)
                    .ignoresSafeArea()
            }
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("完成") { showConnectivitySheet = false }
                }
                ToolbarItem(placement: SuperVToolbar.trailing) {
                    Button {
                        Task { await vpn.runConnectivityProbe() }
                    } label: {
                        if vpn.isProbingConnectivity {
                            ProgressView()
                        } else {
                            Label("重测", systemImage: "arrow.clockwise")
                        }
                    }
                    .disabled(vpn.isProbingConnectivity)
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium])
        #else
        .frame(minWidth: 440, minHeight: 320)
        #endif
    }

    private func memoryGauge(currentMB: Double, peakMB: Double?, activeStreams: Int?) -> some View {
        let limitMB = 50.0
        let ratio = min(1.0, max(0.0, currentMB / limitMB))
        let barColor: Color = currentMB < 30 ? SuperVTheme.success : (currentMB < 42 ? SuperVTheme.warning : SuperVTheme.danger)
        return VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text("扩展内存水位")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(SuperVTheme.secondary)
                Spacer()
                Text(String(format: "%.1f / 50 MB", currentMB))
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(barColor)
                if let peak = peakMB, peak > 0 {
                    Text(String(format: "峰值 %.1f", peak))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(SuperVTheme.secondary)
                }
                if let streams = activeStreams {
                    Text("· \(streams) 流")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(SuperVTheme.secondary)
                }
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(SuperVTheme.fill)
                    Capsule()
                        .fill(barColor)
                        .frame(width: max(4, geo.size.width * ratio))
                }
            }
            .frame(height: 6)
        }
        .padding(.top, 2)
    }

    private func statusBadge(connected: Bool) -> some View {
        ZStack {
            Circle().fill(connected ? SuperVTheme.successWash : SuperVTheme.tintWash)
            Circle()
                .strokeBorder(connected ? SuperVTheme.successEdge : SuperVTheme.tintEdge, lineWidth: 1.5)
                .padding(5)
            Image(systemName: connected ? "lock.shield.fill" : "shield")
                .font(.title2.weight(.semibold))
                .foregroundStyle(connected ? SuperVTheme.success : SuperVTheme.tint)
        }
        .frame(width: 64, height: 64)
        .accessibilityHidden(true)
    }

    private var nodeGrid: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Text("节点")
                    .font(.headline)
                Text("\(visibleNodes.count)")
                    .font(.caption.monospacedDigit().weight(.medium))
                    .foregroundStyle(SuperVTheme.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(SuperVTheme.fill, in: Capsule())
                Spacer()
                #if os(macOS)
                if !vpn.nodes.isEmpty {
                    TextField("搜索节点", text: $nodeQuery)
                        .textFieldStyle(.roundedBorder)
                        .frame(maxWidth: 160)
                }
                #endif
                if !vpn.nodes.isEmpty {
                    Button {
                        Task { await vpn.testAllNodesLatency() }
                    } label: {
                        if vpn.isTestingLatencies {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("测速", systemImage: "bolt")
                                .font(.caption.weight(.semibold))
                        }
                    }
                    .supervAction()
                    .disabled(vpn.isTestingLatencies)

                    if vpn.nodeLatencies.values.contains(where: { $0 > 0 }) {
                        Button {
                            vpn.selectFastestNode()
                        } label: {
                            Label("选最快", systemImage: "hare")
                                .font(.caption.weight(.semibold))
                        }
                        .supervAction()
                    }
                }
            }
            .padding(.horizontal, 3)
            .accessibilityAddTraits(.isHeader)

            if !regionLabels.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(regionLabels, id: \.self) { region in
                            let active = region == selectedRegion
                            Button {
                                triggerHaptic(0)
                                selectedRegion = region
                            } label: {
                                Text(region)
                                    .font(.caption.weight(active ? .semibold : .medium))
                                    .foregroundStyle(active ? Color.white : SuperVTheme.secondary)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 6)
                                    .background(active ? SuperVTheme.tint : SuperVTheme.fill, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 2)
                }
            }

            if vpn.isLoadingSubscription {
                ProgressView("正在拉取订阅…")
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
                    .supervPanel()
            } else if vpn.nodes.isEmpty {
                VStack(alignment: .leading, spacing: 8) {
                    Text("暂无节点").foregroundStyle(SuperVTheme.secondary)
                    Button("拉取当前订阅") { Task { await vpn.fetchSubscription() } }
                        .supervAction()
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
                .supervPanel()
            } else if visibleNodes.isEmpty {
                Text("没有匹配的节点")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
            } else {
                LazyVGrid(columns: [GridItem(.flexible(minimum: 0), spacing: 8), GridItem(.flexible(minimum: 0))], spacing: 8) {
                    ForEach(visibleNodes) { node in nodeCard(node) }
                }
            }
        }
    }

    private func nodeCard(_ node: ProxyNode) -> some View {
        let selected = node.id == vpn.selectedNodeID
        let display = NodeDisplayName(node.name)
        let latency = vpn.nodeLatencies[node.id]
        let shape = RoundedRectangle(cornerRadius: 15)
        return Button {
            triggerHaptic(0)
            vpn.selectNode(node.id)
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    if let regionCode = display.regionCode {
                        Text(regionCode)
                            .font(.caption2.monospaced().weight(.semibold))
                            .foregroundStyle(SuperVTheme.secondary)
                            .accessibilityHidden(true)
                    }
                    Text(display.title)
                        .foregroundStyle(SuperVTheme.label)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)
                    Spacer(minLength: 0)
                    if selected {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(SuperVTheme.tint)
                            .accessibilityHidden(true)
                    }
                }
                HStack(spacing: 6) {
                    Text(node.protocolBadge)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(SuperVTheme.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(SuperVTheme.fill, in: Capsule())
                    Spacer(minLength: 0)
                    if let ms = latency {
                        Text(ms > 0 ? "\(ms) ms" : "超时")
                            .font(.caption2.monospacedDigit().weight(.semibold))
                            .foregroundStyle(latencyColor(ms))
                    }
                }
            }
            .font(.subheadline)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: 62, alignment: .leading)
            .background(selected ? SuperVTheme.tintWash : SuperVTheme.row, in: shape)
            .overlay { shape.strokeBorder(selected ? SuperVTheme.tintEdge : SuperVTheme.panelStroke) }
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func latencyColor(_ ms: Int) -> Color {
        if ms <= 0 { return SuperVTheme.danger }
        if ms < 120 { return SuperVTheme.success }
        if ms < 300 { return SuperVTheme.warning }
        return SuperVTheme.danger
    }

    private struct NodeDisplayName {
        let title: String
        let regionCode: String?

        init(_ name: String) {
            let indicators = name.first.map { Array($0.unicodeScalars) } ?? []
            guard indicators.count == 2, indicators.allSatisfy({ (0x1F1E6...0x1F1FF).contains($0.value) }) else {
                title = name
                regionCode = nil
                return
            }
            let code = String(String.UnicodeScalarView(indicators.compactMap { Unicode.Scalar($0.value - 0x1F1E6 + 65) }))
            let remaining = name.dropFirst().trimmingCharacters(in: .whitespacesAndNewlines)
            title = remaining.isEmpty ? code : remaining
            regionCode = remaining.isEmpty ? nil : code
        }
    }

    private var subscriptionSheet: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(vpn.subscriptions) { profile in
                        Button {
                            vpn.selectSubscription(profile.id)
                            showSubscriptions = false
                        } label: {
                            HStack(alignment: .top, spacing: 12) {
                                Image(systemName: vpn.activeSubscriptionID == profile.id ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(
                                        vpn.activeSubscriptionID == profile.id ? SuperVTheme.tint : SuperVTheme.secondary
                                    )
                                    .font(.title3)

                                VStack(alignment: .leading, spacing: 4) {
                                    Text(profile.name)
                                        .foregroundStyle(SuperVTheme.label)
                                        .font(.body.weight(.medium))
                                    Text(subtitle(for: profile))
                                        .font(.footnote)
                                        .foregroundStyle(
                                            profile.lastError == nil ? SuperVTheme.secondary : SuperVTheme.danger
                                        )
                                        .lineLimit(3)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.vertical, 2)
                        }
                        #if os(macOS)
                        .contextMenu {
                            if vpn.subscriptions.count > 1 {
                                Button("删除订阅", role: .destructive) {
                                    subscriptionToDelete = profile
                                }
                            }
                        }
                        #else
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            if vpn.subscriptions.count > 1 {
                                Button(role: .destructive) {
                                    vpn.deleteSubscription(profile.id)
                                } label: {
                                    Label("删除", systemImage: "trash")
                                }
                            }
                        }
                        #endif
                    }

                    Button {
                        draftName = ""
                        draftURL = ""
                        showAddSheet = true
                    } label: {
                        Label("添加订阅服务", systemImage: "plus")
                    }
                    .foregroundStyle(SuperVTheme.tint)
                } header: {
                    Text("订阅服务")
                }

                if vpn.activeSubscription != nil {
                    Section {
                        TextField("订阅链接", text: Binding(
                            get: { vpn.subscriptionURL },
                            set: { vpn.updateActiveURL($0) }
                        ), axis: .vertical)
                        .lineLimit(3...6)
                        .supervNeverAutocapitalize()
                        .autocorrectionDisabled()
                        .font(.footnote)

                        Button {
                            Task {
                                await vpn.fetchSubscription()
                                if vpn.lastError == nil {
                                    showSubscriptions = false
                                    autoProbeAndSelectFastest()
                                }
                            }
                        } label: {
                            HStack {
                                Spacer()
                                if vpn.isLoadingSubscription {
                                    ProgressView()
                                } else {
                                    Text("拉取并更新节点")
                                        .fontWeight(.semibold)
                                }
                                Spacer()
                            }
                        }
                        .foregroundStyle(SuperVTheme.tint)
                        .disabled(vpn.isLoadingSubscription)

                        Button {
                            pasteText = ""
                            showSubscriptionPasteSheet = true
                        } label: {
                            Label("粘贴配置导入", systemImage: "doc.on.clipboard")
                        }
                        .foregroundStyle(SuperVTheme.tint)

                        #if os(macOS)
                        Button {
                            importsFile = true
                        } label: {
                            Label("从文件导入", systemImage: "doc")
                        }
                        #endif

                        if let portalURL = authPortalURL(for: vpn.activeSubscription) {
                            Button {
                                openInAppAuthBrowser(portalURL)
                            } label: {
                                Label("内置浏览器完成授权（更新节点前）", systemImage: "safari")
                            }
                            .foregroundStyle(SuperVTheme.tint)
                        }
                    } header: {
                        Text("当前：\(vpn.activeSubscription?.name ?? "")")
                    }
                }

                if let err = vpn.lastError, !err.isEmpty {
                    Section {
                        Text(err)
                            .font(.footnote)
                            .foregroundStyle(SuperVTheme.danger)
                    }
                }
            }
            .supervGroupedListStyle()
            .navigationTitle("订阅")
            .supervInlineNavigationTitle()
            .sheet(isPresented: $showAddSheet) { addSubscriptionSheet }
            .sheet(isPresented: $showSubscriptionPasteSheet) { pasteConfigSheet }
            #if os(iOS)
            .sheet(item: $subscriptionAuthURL, onDismiss: {
                handleAuthBrowserDismissed(closeSubscriptionSheetOnSuccess: true)
            }) { item in
                SafariSheetView(url: item.url)
                    .ignoresSafeArea()
            }
            #endif
            #if os(macOS)
            .fileImporter(isPresented: $importsFile, allowedContentTypes: [.data]) { result in
                switch result {
                case .success(let url): importConfigurationFile(url)
                case .failure(let error):
                    guard (error as NSError).code != NSUserCancelledError else { return }
                    vpn.lastError = "打开文件失败：\(error.localizedDescription)"
                }
            }
            .alert("删除订阅", isPresented: Binding(
                get: { subscriptionToDelete != nil },
                set: { if !$0 { subscriptionToDelete = nil } }
            ), presenting: subscriptionToDelete) { profile in
                Button("删除", role: .destructive) { vpn.deleteSubscription(profile.id) }
                Button("取消", role: .cancel) {}
            } message: { profile in
                Text(profile.name)
            }
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("完成") { showSubscriptions = false }
                }
                ToolbarItem(placement: SuperVToolbar.trailing) {
                    if vpn.isLoadingSubscription {
                        ProgressView()
                    } else {
                        Button {
                            Task { await vpn.fetchSubscription() }
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .accessibilityLabel("刷新当前订阅")
                    }
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        #else
        .frame(minWidth: 480, minHeight: 440)
        #endif
    }

    #if os(macOS)
    private func importConfigurationFile(_ url: URL) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            vpn.importSubscriptionText(text)
            if vpn.lastError == nil { showSubscriptions = false }
        } catch {
            vpn.lastError = "读取文件失败：\(error.localizedDescription)"
        }
    }
    #endif

    private var pasteConfigSheet: some View {
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $pasteText)
                        .frame(minHeight: 220)
                        .font(.footnote.monospaced())
                        .supervNeverAutocapitalize()
                        .autocorrectionDisabled()
                } header: {
                    Text("Clash YAML / Surge conf")
                }
            }
            .navigationTitle("粘贴配置")
            .supervInlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") {
                        showPasteSheet = false
                        showSubscriptionPasteSheet = false
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        vpn.importSubscriptionText(pasteText)
                        showPasteSheet = false
                        showSubscriptionPasteSheet = false
                        if vpn.lastError == nil {
                            showSubscriptions = false
                            autoProbeAndSelectFastest()
                        }
                    }
                    .disabled(pasteText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium, .large])
        #else
        .frame(minWidth: 480, minHeight: 340)
        #endif
    }

    private var addSubscriptionSheet: some View {
        NavigationStack {
            Form {
                TextField("名称", text: $draftName)
                TextField("订阅 URL", text: $draftURL, axis: .vertical)
                    .lineLimit(2...5)
                    .supervNeverAutocapitalize()
                    .autocorrectionDisabled()
            }
            .navigationTitle("添加订阅")
            .supervInlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showAddSheet = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("添加") {
                        let name = draftName.trimmingCharacters(in: .whitespacesAndNewlines)
                        let url = draftURL.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !url.isEmpty else { return }
                        vpn.addSubscription(
                            name: name.isEmpty ? "订阅 \(vpn.subscriptions.count + 1)" : name,
                            url: url
                        )
                        showAddSheet = false
                        Task {
                            await vpn.fetchSubscription()
                            if vpn.lastError == nil {
                                showSubscriptions = false
                                autoProbeAndSelectFastest()
                            }
                        }
                    }
                    .disabled(draftURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium])
        #else
        .frame(minWidth: 460, minHeight: 220)
        #endif
    }

    private static func inferRegionGroup(_ name: String) -> String {
        let lower = name.lowercased()
        if name.contains("香港") || name.contains("🇭🇰") || lower.contains("hk") || lower.contains("hong kong") { return "香港" }
        if name.contains("日本") || name.contains("东京") || name.contains("大阪") || name.contains("🇯🇵") || lower.contains("jp") || lower.contains("tokyo") { return "日本" }
        if name.contains("新加坡") || name.contains("狮城") || name.contains("🇸🇬") || lower.contains("sg") || lower.contains("singapore") { return "新加坡" }
        if name.contains("美国") || name.contains("美西") || name.contains("洛杉矶") || name.contains("🇺🇸") || lower.contains("us") || lower.contains("united states") { return "美国" }
        if name.contains("台湾") || name.contains("台北") || name.contains("🇹🇼") || lower.contains("tw") || lower.contains("taiwan") { return "台湾" }
        if name.contains("韩国") || name.contains("首尔") || name.contains("🇰🇷") || lower.contains("kr") { return "韩国" }
        if name.contains("英国") || name.contains("伦敦") || name.contains("🇬🇧") || lower.contains("uk") { return "英国" }
        return "其他"
    }

    private func subtitle(for profile: SubscriptionProfile) -> String {
        if let err = profile.lastError, !err.isEmpty {
            return err
        }
        if let updated = profile.lastUpdated {
            let f = RelativeDateTimeFormatter()
            f.unitsStyle = .short
            return "\(profile.usableCount) 节点 · \(f.localizedString(for: updated, relativeTo: Date()))"
        }
        return profile.usableCount > 0 ? "\(profile.usableCount) 节点" : "未拉取"
    }
}

/// 主按钮的五种状态。原来只有「连接/断开连接」两种文案，
/// 连接中时按钮既被禁用又写着「断开连接」，看起来像坏了。
private enum ConnectState: Equatable {
    case blocked
    case ready
    case starting
    case active
    case stopping

    @MainActor
    init(vpn: VPNManager) {
        if vpn.isStarting {
            self = .starting
            return
        }
        switch vpn.status {
        case .connecting, .reasserting: self = .starting
        case .disconnecting: self = .stopping
        case .connected: self = .active
        default: self = vpn.selectedNode == nil ? .blocked : .ready
        }
    }

    var title: String {
        switch self {
        case .blocked: return "请先选择节点"
        case .ready: return "连接"
        case .starting: return "正在连接…"
        case .active: return "断开连接"
        case .stopping: return "正在断开…"
        }
    }

    var icon: String {
        switch self {
        case .blocked: return "exclamationmark.triangle.fill"
        case .active: return "poweroff"
        default: return "power"
        }
    }

    var isBusy: Bool { self == .starting || self == .stopping }

    var isEnabled: Bool { !isBusy && self != .blocked }

    var palette: ConnectPalette {
        switch self {
        case .blocked: return .muted
        case .ready: return .ready
        case .active: return .active
        case .starting, .stopping: return .working
        }
    }

    var hint: String {
        switch self {
        case .blocked: return "在下方节点列表中选择一个节点后即可开启"
        case .ready: return "开启代理隧道"
        case .active: return "关闭代理隧道"
        case .starting, .stopping: return ""
        }
    }
}

/// 填充色一律用饱和色而不是亮色 pastel：上面要压白字，
/// 暗色模式若沿用 pastel 蓝绿，白字对比度会掉到 2:1 以下。
private enum ConnectPalette {
    case ready
    case active
    case working
    case muted

    var gradient: LinearGradient {
        LinearGradient(colors: [fillTop, fillBottom], startPoint: .topLeading, endPoint: .bottomTrailing)
    }

    var fillTop: Color {
        switch self {
        case .ready, .working: return SuperVTheme.adaptive(0x3D86F2, dark: 0x4E92FA)
        case .active: return SuperVTheme.adaptive(0x1FA97C, dark: 0x17B183)
        case .muted: return SuperVTheme.fill
        }
    }

    var fillBottom: Color {
        switch self {
        case .ready, .working: return SuperVTheme.adaptive(0x1A54BE, dark: 0x2159C8)
        case .active: return SuperVTheme.adaptive(0x0C6B4C, dark: 0x0A7355)
        case .muted: return SuperVTheme.fill
        }
    }

    var foreground: Color {
        self == .muted ? SuperVTheme.secondary : SuperVTheme.onAccent
    }

    var badge: Color {
        self == .muted ? SuperVTheme.separator.opacity(0.45) : Color.white.opacity(0.22)
    }

    var stroke: Color {
        self == .muted ? SuperVTheme.panelStroke : Color.white.opacity(0.22)
    }

    var glow: Color {
        switch self {
        case .ready, .working: return SuperVTheme.tint.opacity(0.34)
        case .active: return SuperVTheme.success.opacity(0.40)
        case .muted: return .clear
        }
    }
}

private struct ConnectControl: View {
    @ObservedObject var vpn: VPNManager

    var body: some View {
        let state = ConnectState(vpn: vpn)
        let palette = state.palette
        Button {
            #if os(iOS)
            UIImpactFeedbackGenerator(style: .medium).impactOccurred()
            #endif
            Task { await vpn.toggle() }
        } label: {
            ConnectLabel(state: state, palette: palette)
        }
        .buttonStyle(ConnectButtonStyle(palette: palette))
        .disabled(!state.isEnabled)
        .animation(.smooth(duration: 0.25), value: state)
        .accessibilityLabel(state.title)
        .accessibilityHint(state.hint)
    }
}

private struct ConnectLabel: View {
    let state: ConnectState
    let palette: ConnectPalette

    var body: some View {
        HStack(spacing: 11) {
            badge
            Text(state.title)
                .font(.system(.body, design: .rounded, weight: .semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity)
        .padding(.horizontal, 16)
    }

    private var badge: some View {
        ZStack {
            Circle().fill(palette.badge)
            if state.isBusy {
                ProgressView()
                    .controlSize(.small)
                    .tint(palette.foreground)
            } else {
                Image(systemName: state.icon)
                    .font(.system(size: 15, weight: .bold))
            }
        }
        .frame(width: 32, height: 32)
        .foregroundStyle(palette.foreground)
        .accessibilityHidden(true)
    }
}

private struct ConnectButtonStyle: ButtonStyle {
    let palette: ConnectPalette

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        configuration.label
            .foregroundStyle(palette.foreground)
            .frame(maxWidth: .infinity, minHeight: 58)
            .background(palette.gradient, in: shape)
            .overlay { shape.strokeBorder(palette.stroke, lineWidth: 1) }
            .shadow(
                color: palette.glow,
                radius: configuration.isPressed ? 5 : 14,
                y: configuration.isPressed ? 2 : 7
            )
            .scaleEffect(configuration.isPressed ? 0.98 : 1)
            .animation(.snappy(duration: 0.2), value: configuration.isPressed)
    }
}

import AppIntents
import Foundation

@available(iOS 17.0, macOS 14.0, *)
enum RoutingModeAppEnum: String, AppEnum {
    case rule
    case global
    case direct

    static var typeDisplayRepresentation: TypeDisplayRepresentation {
        TypeDisplayRepresentation(name: "路由模式")
    }

    static var caseDisplayRepresentations: [RoutingModeAppEnum: DisplayRepresentation] {
        [
            .rule: DisplayRepresentation(title: "规则分流"),
            .global: DisplayRepresentation(title: "全局代理"),
            .direct: DisplayRepresentation(title: "全局直连"),
        ]
    }

    var routingMode: RoutingMode {
        switch self {
        case .rule: return .rule
        case .global: return .global
        case .direct: return .direct
        }
    }
}

@available(iOS 17.0, macOS 14.0, *)
struct ConnectVPNIntent: AppIntent {
    static var title: LocalizedStringResource = "连接 SuperV"
    static var description = IntentDescription("启动 SuperV 原生网络隧道。")
    static var openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNManager.shared
        await vpn.reloadManager()
        if !vpn.isConnected {
            await vpn.connect()
        }
        let node = vpn.selectedNode?.name ?? "未选节点"
        return .result(dialog: "SuperV 已发起连接（\(node)）")
    }
}

@available(iOS 17.0, macOS 14.0, *)
struct DisconnectVPNIntent: AppIntent {
    static var title: LocalizedStringResource = "断开 SuperV"
    static var description = IntentDescription("关闭当前活动的 SuperV 代理隧道。")
    static var openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNManager.shared
        await vpn.reloadManager()
        if vpn.isConnected {
            vpn.disconnect()
        }
        return .result(dialog: "SuperV 已断开连接")
    }
}

@available(iOS 17.0, macOS 14.0, *)
struct ToggleVPNIntent: AppIntent {
    static var title: LocalizedStringResource = "切换 SuperV 连接状态"
    static var description = IntentDescription("在连接和断开 SuperV 之间切换。")
    static var openAppWhenRun: Bool = false

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNManager.shared
        await vpn.reloadManager()
        let wasConnected = vpn.isConnected
        await vpn.toggle()
        return .result(dialog: wasConnected ? "正在断开 SuperV" : "正在连接 SuperV")
    }
}

@available(iOS 17.0, macOS 14.0, *)
struct SetRoutingModeIntent: AppIntent {
    static var title: LocalizedStringResource = "设置 SuperV 路由模式"
    static var description = IntentDescription("将 SuperV 切换为规则分流、全局代理或全局直连模式。")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "路由模式")
    var mode: RoutingModeAppEnum

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNManager.shared
        vpn.setRoutingMode(mode.routingMode)
        return .result(dialog: "已切换为\(mode.routingMode.displayName)模式")
    }
}

@available(iOS 17.0, macOS 14.0, *)
struct SwitchNodeIntent: AppIntent {
    static var title: LocalizedStringResource = "切换 SuperV 节点"
    static var description = IntentDescription("按节点名称切换到指定的代理节点。")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "节点名称")
    var nodeName: String

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let vpn = VPNManager.shared
        let query = nodeName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard let match = vpn.nodes.first(where: {
            $0.name.lowercased() == query || $0.name.lowercased().contains(query)
        }) else {
            return .result(dialog: "未找到包含「\(nodeName)」的节点")
        }
        vpn.selectNode(match.id)
        return .result(dialog: "已切换到节点 \(match.name)")
    }
}

@available(iOS 17.0, macOS 14.0, *)
struct SuperVShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: ToggleVPNIntent(),
            phrases: [
                "切换 \(.applicationName)",
                "Toggle \(.applicationName)",
            ],
            shortTitle: "切换 VPN",
            systemImageName: "lock.shield"
        )
        AppShortcut(
            intent: ConnectVPNIntent(),
            phrases: [
                "连接 \(.applicationName)",
                "Connect \(.applicationName)",
            ],
            shortTitle: "连接 VPN",
            systemImageName: "power"
        )
        AppShortcut(
            intent: DisconnectVPNIntent(),
            phrases: [
                "断开 \(.applicationName)",
                "Disconnect \(.applicationName)",
            ],
            shortTitle: "断开 VPN",
            systemImageName: "poweroff"
        )
    }
}

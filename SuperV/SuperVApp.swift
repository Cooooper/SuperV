import SwiftUI
#if os(macOS)
import AppKit
#endif

@main
struct SuperVApp: App {
    @ObservedObject private var vpn = VPNManager.shared
    #if os(macOS)
    @State private var section: MacSection? = .proxy
    #endif

    var body: some Scene {
        #if os(macOS)
        Window("SuperV", id: "main") {
            ContentView(vpn: vpn, section: $section)
        }
        .defaultSize(width: 960, height: 700)
        .commands {
            CommandGroup(after: .sidebar) {
                Button("代理") { section = .proxy }
                    .keyboardShortcut("1")
                Button("诊断") { section = .traffic }
                    .keyboardShortcut("2")
            }
        }

        MenuBarExtra {
            MacMenuBarContent(vpn: vpn)
        } label: {
            Image(systemName: menuBarSymbolName)
                .accessibilityLabel("SuperV \(vpn.statusText)")
        }

        Settings {
            SettingsView(vpn: vpn)
        }
        #else
        WindowGroup {
            ContentView(vpn: vpn)
        }
        #endif
    }

    #if os(macOS)
    private var menuBarSymbolName: String {
        if vpn.isStarting || vpn.status == .connecting || vpn.status == .reasserting || vpn.status == .disconnecting {
            return "shield.lefthalf.filled"
        }
        return vpn.status == .connected ? "lock.shield.fill" : "shield"
    }
    #endif
}

#if os(macOS)
private struct MacMenuBarContent: View {
    @ObservedObject var vpn: VPNManager
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(statusHeader)
        if vpn.status == .connected {
            if let mem = vpn.latestMemoryMB {
                Text(String(format: "模式：%@ · 内存 %.1f / 50 MB", vpn.routingMode.displayName, mem))
            } else {
                Text("模式：\(vpn.routingMode.displayName)")
            }
            if !vpn.connectivityStatusText.isEmpty {
                Text(vpn.connectivityStatusText)
            }
        }

        Divider()

        Button(vpn.isConnected ? "断开连接" : "连接") {
            Task { await vpn.toggle() }
        }
        .disabled(vpn.isStarting || vpn.status == .disconnecting || (!vpn.isConnected && vpn.selectedNode == nil))

        Menu("路由模式（\(vpn.routingMode.displayName)）") {
            ForEach(RoutingMode.allCases) { mode in
                Button {
                    vpn.setRoutingMode(mode)
                } label: {
                    if mode == vpn.routingMode {
                        Label(mode.displayName, systemImage: "checkmark")
                    } else {
                        Text(mode.displayName)
                    }
                }
            }
        }

        if !vpn.nodes.isEmpty {
            Menu("切换节点") {
                ForEach(vpn.nodes.prefix(40)) { node in
                    Button {
                        vpn.selectNode(node.id)
                    } label: {
                        let label = menuNodeTitle(node)
                        if node.id == vpn.selectedNodeID {
                            Label(label, systemImage: "checkmark")
                        } else {
                            Text(label)
                        }
                    }
                }
            }

            Button(vpn.isTestingLatencies ? "正在测速…" : "测速并选择最快节点") {
                Task {
                    await vpn.testAllNodesLatency()
                    vpn.selectFastestNode()
                }
            }
            .disabled(vpn.isTestingLatencies)
        }

        if vpn.status == .connected {
            Button(vpn.isProbingConnectivity ? "正在测试连通…" : "测试连通") {
                Task { await vpn.runConnectivityProbe() }
            }
            .disabled(vpn.isProbingConnectivity)
        }

        Divider()

        Button("复制终端代理命令") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(vpn.localProxyExportCommand, forType: .string)
            vpn.showToast("已复制终端代理环境变量")
        }

        Button("打开 SuperV") {
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "main")
        }

        Divider()

        Button("退出 SuperV") {
            if vpn.isConnected {
                vpn.disconnect()
            }
            NSApp.terminate(nil)
        }
        .keyboardShortcut("q")
    }

    private var statusHeader: String {
        if let node = vpn.selectedNode {
            return "\(vpn.statusText) · \(node.name)"
        }
        return vpn.statusText
    }

    private func menuNodeTitle(_ node: ProxyNode) -> String {
        if let ms = vpn.nodeLatencies[node.id] {
            return ms > 0 ? "\(node.name) (\(ms) ms)" : "\(node.name) (超时)"
        }
        return node.name
    }
}
#endif

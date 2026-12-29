import SwiftUI
#if os(macOS)
import AppKit
#endif

@main
struct SuperVApp: App {
    @StateObject private var vpn = VPNManager()
    #if os(macOS)
    @State private var section: MacSection? = .proxy
    #endif

    var body: some Scene {
        #if os(macOS)
        Window("SuperV", id: "main") {
            ContentView(vpn: vpn, section: $section)
        }
        .defaultSize(width: 920, height: 680)
        .commands {
            CommandGroup(after: .sidebar) {
                Button("代理") { section = .proxy }
                    .keyboardShortcut("1")
                Button("流量") { section = .traffic }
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
        if !vpn.connectivityStatusText.isEmpty && vpn.status == .connected {
            Text(vpn.connectivityStatusText)
        }

        Divider()

        Button(vpn.isConnected ? "断开连接" : "连接") {
            Task { await vpn.toggle() }
        }
        .disabled(vpn.isStarting || vpn.status == .disconnecting || (!vpn.isConnected && vpn.selectedNode == nil))

        if !vpn.nodes.isEmpty {
            Menu("切换节点") {
                ForEach(vpn.nodes.prefix(40)) { node in
                    Button {
                        vpn.selectNode(node.id)
                    } label: {
                        if node.id == vpn.selectedNodeID {
                            Label(node.name, systemImage: "checkmark")
                        } else {
                            Text(node.name)
                        }
                    }
                }
            }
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
}
#endif

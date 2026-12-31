import SwiftUI

struct ContentView: View {
    @ObservedObject var vpn: VPNManager
    #if os(macOS)
    @Binding var section: MacSection?
    #endif

    var body: some View {
        navigation
            .supervToast(vpn: vpn)
            .task {
                await vpn.reloadManager()
                vpn.refreshTraffic()
            }
            .onOpenURL { url in
                // superv://connect | disconnect | toggle | mode/<rule|global|direct> | node/<name> | node?name=
                let host = (url.host ?? "").lowercased()
                Task {
                    switch host {
                    case "connect":
                        if !vpn.isConnected { await vpn.connect() }
                    case "disconnect":
                        if vpn.isConnected { vpn.disconnect() }
                    case "toggle":
                        await vpn.toggle()
                    case "mode":
                        let modeRaw = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/")).lowercased()
                        if let mode = RoutingMode(rawValue: modeRaw) {
                            vpn.setRoutingMode(mode)
                        }
                    case "node":
                        let name = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                            .removingPercentEncoding
                            ?? URLComponents(url: url, resolvingAgainstBaseURL: false)?
                            .queryItems?.first(where: { $0.name == "name" })?.value
                            ?? ""
                        let key = name.lowercased()
                        if let match = vpn.nodes.first(where: {
                            $0.name.lowercased() == key || $0.id.lowercased() == key
                        }) {
                            vpn.selectNode(match.id)
                            if vpn.isConnected {
                                vpn.disconnect()
                                try? await Task.sleep(nanoseconds: 800_000_000)
                                await vpn.connect()
                            }
                        }
                    case "auth":
                        NotificationCenter.default.post(name: .supervOpenAuthBrowser, object: nil)
                    default:
                        break
                    }
                }
            }
    }

    private var navigation: some View {
        #if os(macOS)
        NavigationSplitView {
            List(MacSection.allCases, selection: $section) { item in
                Label(item.title, systemImage: item.icon)
                    .tag(item)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 152, ideal: 168, max: 220)
        } detail: {
            switch section ?? .proxy {
            case .proxy: ProxyView(vpn: vpn)
            case .traffic: TrafficView(vpn: vpn)
            }
        }
        .frame(minWidth: 700, minHeight: 500)
        #else
        TabView {
            ProxyView(vpn: vpn)
                .tabItem {
                    Label("代理", systemImage: "globe")
                }
            TrafficView(vpn: vpn)
                .tabItem {
                    Label("诊断", systemImage: "chart.xyaxis.line")
                }
            SettingsView(vpn: vpn)
                .tabItem {
                    Label("设置", systemImage: "slider.horizontal.3")
                }
        }
        .supervTabBarMinimizeBehavior()
        .tint(SuperVTheme.tint)
        #endif
    }
}

#if os(macOS)
enum MacSection: String, CaseIterable, Identifiable {
    case proxy
    case traffic

    var id: Self { self }

    var title: String {
        switch self {
        case .proxy: return "代理"
        case .traffic: return "诊断"
        }
    }

    var icon: String {
        switch self {
        case .proxy: return "globe"
        case .traffic: return "chart.xyaxis.line"
        }
    }
}
#endif

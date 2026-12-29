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
                // superv://connect | disconnect | toggle | node/<name> | node?name=
                let host = (url.host ?? "").lowercased()
                Task {
                    switch host {
                    case "connect":
                        if !vpn.isConnected { await vpn.connect() }
                    case "disconnect":
                        if vpn.isConnected { vpn.disconnect() }
                    case "toggle":
                        await vpn.toggle()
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
            Tab("代理", systemImage: "network") {
                ProxyView(vpn: vpn)
            }
            Tab("流量", systemImage: "waveform.path.ecg") {
                TrafficView(vpn: vpn)
            }
            Tab("我的", systemImage: "person.crop.circle") {
                SettingsView(vpn: vpn)
            }
        }
        .tabBarMinimizeBehavior(.onScrollDown)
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
        case .traffic: return "流量"
        }
    }

    var icon: String {
        switch self {
        case .proxy: return "network"
        case .traffic: return "waveform.path.ecg"
        }
    }
}
#endif

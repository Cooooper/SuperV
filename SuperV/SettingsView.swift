import SwiftUI
#if os(macOS)
import AppKit
#endif

struct SettingsView: View {
    @ObservedObject var vpn: VPNManager
    #if os(macOS)
    @State private var confirmsClear = false
    #endif

    var body: some View {
        #if os(macOS)
        Form {
            localProxySettings
            trafficSettings
            maintenance
            about
        }
        .formStyle(.grouped)
        .frame(width: 460)
        .alert("清空全部流量记录？", isPresented: $confirmsClear) {
            Button("取消", role: .cancel) {}
            Button("清空", role: .destructive) { vpn.clearTraffic() }
        }
        #else
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 12) {
                        Image(systemName: "network")
                            .font(.title2.weight(.medium))
                            .foregroundStyle(SuperVTheme.tint)
                            .frame(width: 48, height: 48)
                            .background(SuperVTheme.tintWash, in: RoundedRectangle(cornerRadius: 15))
                            .accessibilityHidden(true)
                        appIdentity
                    }
                    .padding(.vertical, 5)
                }
                trafficSettings
                maintenance
                about
            }
            .supervGroupedListStyle()
            .navigationTitle("我的")
            .supervLargeNavigationTitle()
        }
        #endif
    }

    private var appIdentity: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text("SuperV").font(.title3.weight(.semibold))
            if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
                Text("版本 \(version)").font(.footnote).foregroundStyle(SuperVTheme.secondary)
            }
        }
    }

    #if os(macOS)
    private var localProxySettings: some View {
        Section("本地代理端口") {
            LabeledContent("HTTP 代理", value: "127.0.0.1:\(VPNManager.localHTTPPort)")
            LabeledContent("SOCKS5 代理", value: "127.0.0.1:\(VPNManager.localSOCKSPort)")
            Button("复制终端代理环境变量") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(vpn.localProxyExportCommand, forType: .string)
                vpn.showToast("已复制终端代理环境变量")
            }
        }
    }
    #endif

    private var trafficSettings: some View {
        Section {
            Toggle(isOn: $vpn.trafficInterceptEnabled) {
                Label("记录流量", systemImage: "waveform")
            }
            .onChange(of: vpn.trafficInterceptEnabled) { _, _ in vpn.applySettings() }
            Toggle(isOn: $vpn.autoRefreshTraffic) {
                Label("自动刷新记录", systemImage: "arrow.clockwise")
            }
            .onChange(of: vpn.autoRefreshTraffic) { _, _ in vpn.applySettings() }
        } header: {
            Text("流量")
        }
    }

    private var maintenance: some View {
        Section {
            Button {
                Task { await vpn.reloadManager() }
            } label: {
                Label("重新加载 VPN 配置", systemImage: "gearshape")
            }
            Button(role: .destructive) {
                #if os(macOS)
                confirmsClear = true
                #else
                vpn.clearTraffic()
                #endif
            } label: {
                Label("清空流量记录", systemImage: "trash")
            }
        } header: {
            Text("维护")
        }
    }

    private var about: some View {
        Section {
            #if os(macOS)
            appIdentity
            #endif
            LabeledContent("支持协议", value: "HTTP(S)、SOCKS5、SS、SS2022")
        } header: {
            Text("关于")
        }
    }
}

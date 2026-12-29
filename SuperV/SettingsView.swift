import SwiftUI
#if os(macOS)
import AppKit
#endif

struct SettingsView: View {
    @ObservedObject var vpn: VPNManager
    @State private var showCustomRules = false
    @State private var draftCustomRules = ""
    #if os(macOS)
    @State private var confirmsClear = false
    #endif

    var body: some View {
        #if os(macOS)
        Form {
            localProxySettings
            routingAndSyncSettings
            trafficSettings
            maintenance
            about
        }
        .formStyle(.grouped)
        .frame(width: 500)
        .sheet(isPresented: $showCustomRules) { customRulesSheet }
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
                routingAndSyncSettings
                trafficSettings
                maintenance
                about
            }
            .supervGroupedListStyle()
            .navigationTitle("我的")
            .supervLargeNavigationTitle()
            .sheet(isPresented: $showCustomRules) { customRulesSheet }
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
        Section("本地代理与开发者控制") {
            LabeledContent("HTTP 代理", value: "127.0.0.1:\(VPNManager.localHTTPPort)")
            LabeledContent("SOCKS5 代理", value: "127.0.0.1:\(VPNManager.localSOCKSPort)")
            Toggle(isOn: Binding(
                get: { vpn.localControlAPIEnabled },
                set: { vpn.setLocalControlAPIEnabled($0) }
            )) {
                Label("本地控制 API（127.0.0.1:\(LocalControlServer.defaultPort)）", systemImage: "terminal")
            }
            HStack {
                Button("复制终端代理环境变量") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(vpn.localProxyExportCommand, forType: .string)
                    vpn.showToast("已复制终端代理环境变量")
                }
                Button("复制 CLI 状态命令") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString("curl -s http://127.0.0.1:\(LocalControlServer.defaultPort)/status | python3 -m json.tool", forType: .string)
                    vpn.showToast("已复制本地控制 API 查询命令")
                }
            }
        }
    }
    #endif

    private var routingAndSyncSettings: some View {
        Section("分流与同步") {
            Picker("路由模式", selection: Binding(
                get: { vpn.routingMode },
                set: { vpn.setRoutingMode($0) }
            )) {
                ForEach(RoutingMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }

            Button {
                draftCustomRules = vpn.customRulesText
                showCustomRules = true
            } label: {
                LabeledContent("自定义分流规则") {
                    let customCount = RuleEngine.parseCustomRules(vpn.customRulesText).count
                    Text("\(customCount) 条自定义 / \(vpn.subscriptionRules.count) 条订阅")
                        .font(.footnote)
                        .foregroundStyle(SuperVTheme.secondary)
                }
            }

            Toggle(isOn: Binding(
                get: { vpn.iCloudSyncEnabled },
                set: { vpn.setICloudSyncEnabled($0) }
            )) {
                Label("iCloud 同步订阅与规则", systemImage: "icloud")
            }

            if vpn.iCloudSyncEnabled {
                Button {
                    vpn.syncFromCloudNow()
                } label: {
                    Label("立即同步 iCloud", systemImage: "arrow.triangle.2.circlepath")
                }
            }
        }
    }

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
            LabeledContent("支持协议", value: "HTTP(S)、SOCKS5、SS、SS2022、Trojan、VLESS")
            LabeledContent("快捷指令", value: "支持 App Intents / Siri / superv://")
        } header: {
            Text("关于")
        }
    }

    private var customRulesSheet: some View {
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $draftCustomRules)
                        .frame(minHeight: 200)
                        .font(.footnote.monospaced())
                        .supervNeverAutocapitalize()
                        .autocorrectionDisabled()
                } header: {
                    Text("每行一条，优先级高于订阅规则")
                } footer: {
                    Text("支持 Clash/Surge 写法（DOMAIN-SUFFIX,openai.com,PROXY）或简写（internal.corp -> DIRECT / ads.example.com -> REJECT）")
                }
            }
            .navigationTitle("自定义分流规则")
            .supervInlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { showCustomRules = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        vpn.saveCustomRules(draftCustomRules)
                        showCustomRules = false
                    }
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium, .large])
        #else
        .frame(minWidth: 480, minHeight: 360)
        #endif
    }
}

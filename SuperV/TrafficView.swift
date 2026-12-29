import SwiftUI
import Charts

struct TrafficView: View {
    @ObservedObject var vpn: VPNManager
    @State private var metrics: TunnelTrafficMetrics?
    @State private var uploadRate = 0
    @State private var downloadRate = 0
    @State private var now = Date()
    @State private var samples: [TrafficSpeedSample] = []
    @State private var explainInput = ""
    @State private var showRuleTester = false

    #if os(macOS)
    @State private var selectedEventID: TrafficEvent.ID?
    @State private var showsDetail = false
    @State private var confirmsClear = false
    #endif

    var body: some View {
        content
            .task { vpn.refreshTraffic() }
            .onReceive(Timer.publish(every: 2, on: .main, in: .common).autoconnect()) { _ in
                guard vpn.autoRefreshTraffic else { return }
                vpn.refreshTraffic()
            }
            .task {
                while !Task.isCancelled {
                    await refreshMetrics()
                    try? await Task.sleep(for: .seconds(1))
                }
            }
            .sheet(isPresented: $showRuleTester) { ruleTesterSheet }
    }

    private var content: some View {
        #if os(macOS)
        VStack(spacing: 0) {
            trafficSummary
                .padding(16)
            Divider()
            Table(vpn.filteredTraffic, selection: $selectedEventID) {
                TableColumn("目标", value: \.host).width(min: 135, ideal: 210)
                TableColumn("策略") { event in
                    actionBadge(event.action)
                }
                .width(min: 62, ideal: 72)
                TableColumn("命中规则") { event in
                    Text(event.rule ?? "—")
                        .font(.caption)
                        .foregroundStyle(SuperVTheme.secondary)
                        .lineLimit(1)
                }
                .width(min: 95, ideal: 150)
                TableColumn("方式", value: \.method).width(min: 52, ideal: 68)
                TableColumn("端口") { event in
                    Text(String(event.port)).monospacedDigit()
                }
                .width(50)
                TableColumn("时间") { event in
                    Text(event.time, format: .dateTime.hour().minute().second())
                        .monospacedDigit()
                }
                .width(min: 70, ideal: 86)
            }
            .overlay {
                if vpn.filteredTraffic.isEmpty {
                    Text(vpn.trafficQuery.isEmpty ? "暂无访问记录" : "没有匹配的记录")
                        .foregroundStyle(.secondary)
                        .allowsHitTesting(false)
                }
            }
        }
        .background(SuperVTheme.page)
        .navigationTitle("流量")
        .searchable(text: $vpn.trafficQuery, prompt: "搜索主机、规则、动作或端口")
        .toolbar {
            ToolbarItemGroup {
                Button {
                    showRuleTester = true
                } label: {
                    Label("规则测试", systemImage: "magnifyingglass.circle")
                }
                Button {
                    vpn.refreshTraffic()
                } label: {
                    Label("刷新", systemImage: "arrow.clockwise")
                }
                Button {
                    showsDetail.toggle()
                } label: {
                    Label("流量详情", systemImage: "sidebar.trailing")
                }
                .disabled(selectedEventID == nil)
                Button {
                    confirmsClear = true
                } label: {
                    Label("清空记录", systemImage: "trash")
                }
                .disabled(vpn.traffic.isEmpty)
            }
        }
        .onChange(of: selectedEventID) { _, selection in
            showsDetail = selection != nil
        }
        .inspector(isPresented: $showsDetail) {
            if let event = vpn.traffic.first(where: { $0.id == selectedEventID }) {
                TrafficDetailView(event: event, vpn: vpn)
                    .inspectorColumnWidth(min: 235, ideal: 270, max: 350)
            }
        }
        .alert("清空全部流量记录？", isPresented: $confirmsClear) {
            Button("取消", role: .cancel) {}
            Button("清空", role: .destructive) {
                selectedEventID = nil
                vpn.clearTraffic()
            }
        }
        #else
        NavigationStack {
            List {
                Section {
                    trafficSummary
                        .listRowInsets(EdgeInsets(top: 5, leading: 4, bottom: 5, trailing: 4))
                        .listRowBackground(Color.clear)
                }

                Section {
                    Toggle("记录流量", isOn: $vpn.trafficInterceptEnabled)
                        .onChange(of: vpn.trafficInterceptEnabled) { _, _ in
                            vpn.applySettings()
                        }
                    TextField("搜索主机 / 规则 / 策略 / 端口", text: $vpn.trafficQuery)
                        .supervNeverAutocapitalize()
                        .autocorrectionDisabled()
                    Button {
                        showRuleTester = true
                    } label: {
                        Label("规则命中测试器", systemImage: "magnifyingglass.circle")
                    }
                }

                Section {
                    if vpn.filteredTraffic.isEmpty {
                        Text("暂无访问记录")
                            .foregroundStyle(SuperVTheme.secondary)
                    } else {
                        ForEach(vpn.filteredTraffic) { event in
                            NavigationLink(value: event) {
                                HStack(spacing: 10) {
                                    Image(systemName: "arrow.up.right")
                                        .font(.footnote.weight(.medium))
                                        .foregroundStyle(SuperVTheme.tint)
                                        .frame(width: 30, height: 30)
                                        .background(SuperVTheme.tintWash, in: RoundedRectangle(cornerRadius: 8))
                                        .accessibilityHidden(true)
                                    VStack(alignment: .leading, spacing: 4) {
                                        HStack(spacing: 6) {
                                            Text(event.host)
                                                .foregroundStyle(SuperVTheme.label)
                                                .lineLimit(1)
                                            Spacer(minLength: 4)
                                            actionBadge(event.action)
                                        }
                                        Text("\(event.method) · \(String(event.port))\(event.rule.map { " · \($0)" } ?? "") · \(event.time.formatted(date: .omitted, time: .shortened))")
                                            .font(.footnote)
                                            .foregroundStyle(SuperVTheme.secondary)
                                            .lineLimit(1)
                                    }
                                }
                                .padding(.vertical, 2)
                            }
                        }
                    }
                } header: {
                    HStack {
                        Text("访问记录")
                        Spacer()
                        Text(vpn.filteredTraffic.count.formatted())
                            .monospacedDigit()
                    }
                } footer: {
                    if !vpn.traffic.isEmpty {
                        Button("清空全部记录", role: .destructive) {
                            vpn.clearTraffic()
                        }
                    }
                }
            }
            .supervGroupedListStyle()
            .navigationDestination(for: TrafficEvent.self) { event in
                TrafficDetailView(event: vpn.traffic.first(where: { $0.id == event.id }) ?? event, vpn: vpn)
            }
            .navigationTitle("流量")
            .supervLargeNavigationTitle()
            .toolbar {
                ToolbarItem(placement: SuperVToolbar.trailing) {
                    Button {
                        vpn.refreshTraffic()
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                }
            }
        }
        #endif
    }

    private func actionBadge(_ action: String?) -> some View {
        let value = action ?? "PROXY"
        let color: Color = {
            switch value.uppercased() {
            case "DIRECT": return SuperVTheme.success
            case "REJECT": return SuperVTheme.danger
            default: return SuperVTheme.tint
            }
        }()
        return Text(value)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14), in: Capsule())
    }

    private var trafficSummary: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("本次用量").font(.footnote).foregroundStyle(SuperVTheme.secondary)
                    Text(metrics.map { byteCount($0.uploadedBytes + $0.downloadedBytes) } ?? "—")
                        .font(.system(.largeTitle, design: .rounded, weight: .semibold))
                        .monospacedDigit()
                        .foregroundStyle(SuperVTheme.label)
                        .minimumScaleFactor(0.65)
                }
                Spacer(minLength: 8)
                metric("连接时长", value: vpnDuration, alignment: .trailing)
            }

            if let latest = samples.last, samples.count >= 2 {
                VStack(alignment: .trailing, spacing: 4) {
                    Text("最近 30 秒")
                        .font(.caption2)
                        .foregroundStyle(SuperVTheme.secondary)
                    speedChart(endingAt: latest.time)
                        .frame(height: 92)
                        .accessibilityLabel("最近 30 秒的上下行速度")
                }
            } else {
                Text(vpn.status == .connected ? "正在采样" : "连接后显示实时速率")
                    .font(.footnote)
                    .foregroundStyle(SuperVTheme.secondary)
                    .frame(maxWidth: .infinity, minHeight: 92)
                    .background(SuperVTheme.fill, in: RoundedRectangle(cornerRadius: 12))
            }

            HStack(alignment: .top) {
                metric("上行速度", value: speedText(uploadRate), color: SuperVTheme.tint)
                Spacer(minLength: 8)
                metric("下行速度", value: speedText(downloadRate), color: SuperVTheme.download)
                Spacer(minLength: 8)
                metric("连接请求", value: metrics.map { $0.connectionCount.formatted() } ?? "—", alignment: .trailing)
            }

            if let memMB = metrics?.memoryFootprintMB {
                let peak = metrics?.peakMemoryMB ?? memMB
                let ratio = min(1.0, max(0.0, memMB / 50.0))
                let barColor: Color = memMB < 30 ? SuperVTheme.success : (memMB < 42 ? SuperVTheme.warning : SuperVTheme.danger)
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("PacketTunnel 内存水位（50 MB Jetsam 红线）")
                            .font(.caption)
                            .foregroundStyle(SuperVTheme.secondary)
                        Spacer()
                        Text(String(format: "%.1f MB · 峰值 %.1f MB", memMB, peak))
                            .font(.caption.monospacedDigit().weight(.semibold))
                            .foregroundStyle(barColor)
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
            }
        }
        .padding(15)
        .supervPanel()
    }

    private var ruleTesterSheet: some View {
        NavigationStack {
            Form {
                Section("输入域名或 IP") {
                    TextField("例如 api.openai.com 或 192.168.1.1", text: $explainInput)
                        .supervNeverAutocapitalize()
                        .autocorrectionDisabled()
                }
                let trimmed = explainInput.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    let decision = vpn.explainRule(host: trimmed)
                    Section("命中结果") {
                        LabeledContent("当前模式", value: decision.mode.displayName)
                        LabeledContent("执行动作") {
                            actionBadge(decision.action.rawValue)
                        }
                        LabeledContent("命中规则") {
                            Text(decision.matchedRule).font(.footnote.monospaced())
                        }
                        LabeledContent("规则来源", value: decision.source)
                    }
                    Section("快速覆写") {
                        HStack {
                            Button("强制直连") { vpn.appendCustomRule(host: trimmed, action: .direct) }
                            Spacer()
                            Button("强制代理") { vpn.appendCustomRule(host: trimmed, action: .proxy) }
                            Spacer()
                            Button("强制拒绝", role: .destructive) { vpn.appendCustomRule(host: trimmed, action: .reject) }
                        }
                    }
                }
            }
            .navigationTitle("规则命中测试器")
            .supervInlineNavigationTitle()
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { showRuleTester = false }
                }
            }
        }
        #if os(iOS)
        .presentationDetents([.medium])
        #else
        .frame(minWidth: 460, minHeight: 300)
        #endif
    }

    private func speedChart(endingAt sampleTime: TimeInterval) -> some View {
        Chart {
            ForEach(samples) { sample in
                AreaMark(x: .value("时间", sample.time), yStart: .value("基线", 0), yEnd: .value("下行", sample.download))
                    .foregroundStyle(.linearGradient(colors: [SuperVTheme.download.opacity(0.16), .clear], startPoint: .top, endPoint: .bottom))
                LineMark(x: .value("时间", sample.time), y: .value("速率", sample.download))
                    .foregroundStyle(by: .value("方向", "下行"))
                LineMark(x: .value("时间", sample.time), y: .value("速率", sample.upload))
                    .foregroundStyle(by: .value("方向", "上行"))
            }
        }
        .chartForegroundStyleScale(["上行": SuperVTheme.tint, "下行": SuperVTheme.download])
        .chartXScale(domain: (sampleTime - 30)...sampleTime)
        .chartXAxis(.hidden)
        .chartLegend(.hidden)
        .chartYAxis {
            AxisMarks(position: .trailing, values: .automatic(desiredCount: 3)) { value in
                AxisGridLine(stroke: StrokeStyle(dash: [2, 3]))
                    .foregroundStyle(SuperVTheme.separator.opacity(0.35))
                AxisValueLabel {
                    if let rate = value.as(Double.self), rate >= 0 {
                        Text("\(byteCount(Int(rate)))/s")
                            .font(.caption2)
                            .foregroundStyle(SuperVTheme.secondary)
                    }
                }
            }
        }
    }

    private func metric(_ title: String, value: String, color: Color? = nil, alignment: HorizontalAlignment = .leading) -> some View {
        VStack(alignment: alignment, spacing: 4) {
            HStack(spacing: 4) {
                if let color {
                    Circle().fill(color).frame(width: 6, height: 6).accessibilityHidden(true)
                }
                Text(title).font(.caption).foregroundStyle(SuperVTheme.secondary)
            }
            Text(value)
                .font(.subheadline.weight(.semibold).monospacedDigit())
                .foregroundStyle(SuperVTheme.label)
                .minimumScaleFactor(0.75)
        }
        .accessibilityElement(children: .combine)
    }

    private func speedText(_ bytes: Int) -> String {
        metrics == nil ? "—" : "\(byteCount(bytes))/s"
    }

    private var vpnDuration: String {
        guard vpn.status == .connected || vpn.status == .reasserting,
              let since = vpn.vpnConnectedSince else { return "—" }
        return durationText(max(0, now.timeIntervalSince(since)))
    }

    private func refreshMetrics() async {
        let latest = await vpn.readTrafficMetrics()
        guard !Task.isCancelled else { return }
        now = Date()
        if let latest, let previous = metrics,
           latest.sessionID == previous.sessionID, latest.sampleTime > previous.sampleTime {
            let elapsed = latest.sampleTime - previous.sampleTime
            uploadRate = Int(Double(max(0, latest.uploadedBytes - previous.uploadedBytes)) / elapsed)
            downloadRate = Int(Double(max(0, latest.downloadedBytes - previous.downloadedBytes)) / elapsed)
            samples.append(.init(time: latest.sampleTime, upload: uploadRate, download: downloadRate))
            samples.removeAll { $0.time < latest.sampleTime - 30 }
        } else {
            samples.removeAll()
            uploadRate = 0
            downloadRate = 0
        }
        metrics = latest
    }
}

private struct TrafficSpeedSample: Identifiable {
    let time: TimeInterval
    let upload: Int
    let download: Int
    var id: TimeInterval { time }
}

private struct TrafficDetailView: View {
    let event: TrafficEvent
    @ObservedObject var vpn: VPNManager

    var body: some View {
        List {
            Section("连接信息") {
                LabeledContent("目标") {
                    Text(event.host).textSelection(.enabled)
                }
                LabeledContent("端口", value: String(event.port))
                LabeledContent("连接方式", value: event.method)
                if let plane = event.plane {
                    LabeledContent("数据面", value: plane)
                }
                if let action = event.action {
                    LabeledContent("策略动作", value: action)
                }
                if let rule = event.rule {
                    LabeledContent("命中规则") {
                        Text(rule).font(.footnote.monospaced()).textSelection(.enabled)
                    }
                }
                if let nodeName = event.nodeName {
                    LabeledContent("出口节点", value: nodeName)
                }
                if let hs = event.handshakeMs {
                    LabeledContent("握手耗时", value: "\(hs) ms")
                }
                LabeledContent("开始时间", value: event.time.formatted(date: .abbreviated, time: .standard))
            }
            Section("用量") {
                if let duration = event.duration {
                    LabeledContent("上传", value: byteCount(event.bytesOut))
                    LabeledContent("下载", value: byteCount(event.bytesIn))
                    LabeledContent("连接时长", value: durationText(duration))
                } else if event.bytesIn > 0 || event.bytesOut > 0 {
                    LabeledContent("上传", value: byteCount(event.bytesOut))
                    LabeledContent("下载", value: byteCount(event.bytesIn))
                } else {
                    Text("暂无字节统计")
                        .foregroundStyle(SuperVTheme.secondary)
                }
            }
            Section("一键覆写规则") {
                Button("加入直连规则（DIRECT）") {
                    vpn.appendCustomRule(host: event.host, action: .direct)
                }
                Button("加入代理规则（PROXY）") {
                    vpn.appendCustomRule(host: event.host, action: .proxy)
                }
                Button("加入拒绝规则（REJECT）", role: .destructive) {
                    vpn.appendCustomRule(host: event.host, action: .reject)
                }
            }
        }
        .supervGroupedListStyle()
        .navigationTitle("流量详情")
        .supervInlineNavigationTitle()
    }
}

private func byteCount(_ bytes: Int) -> String {
    bytes < 1_024 ? "\(bytes.formatted()) B" : ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .binary)
}

private func durationText(_ duration: TimeInterval) -> String {
    let seconds = Int(duration)
    return String(format: "%02d:%02d:%02d", seconds / 3_600, seconds / 60 % 60, seconds % 60)
}

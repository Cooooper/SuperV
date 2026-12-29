import SwiftUI
import Charts

struct TrafficView: View {
    @ObservedObject var vpn: VPNManager
    @State private var metrics: TunnelTrafficMetrics?
    @State private var uploadRate = 0
    @State private var downloadRate = 0
    @State private var now = Date()
    @State private var samples: [TrafficSpeedSample] = []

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
    }

    private var content: some View {
        #if os(macOS)
        VStack(spacing: 0) {
            trafficSummary
                .padding(16)
            Divider()
            Table(vpn.filteredTraffic, selection: $selectedEventID) {
                TableColumn("目标", value: \.host).width(min: 135, ideal: 220)
                TableColumn("方式", value: \.method).width(min: 55, ideal: 75)
                TableColumn("端口") { event in
                    Text(String(event.port)).monospacedDigit()
                }
                .width(52)
                TableColumn("时间") { event in
                    Text(event.time, format: .dateTime.hour().minute().second())
                        .monospacedDigit()
                }
                .width(min: 74, ideal: 90)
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
        .searchable(text: $vpn.trafficQuery, prompt: "搜索主机、方式或端口")
        .toolbar {
            ToolbarItemGroup {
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
                TrafficDetailView(event: event)
                    .inspectorColumnWidth(min: 220, ideal: 255, max: 340)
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
                    TextField("搜索主机 / 方法 / 端口", text: $vpn.trafficQuery)
                        .supervNeverAutocapitalize()
                        .autocorrectionDisabled()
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
                                        Text(event.host)
                                            .foregroundStyle(SuperVTheme.label)
                                        Text("\(event.method) · \(String(event.port)) · \(event.time.formatted(date: .omitted, time: .shortened))")
                                            .font(.footnote)
                                            .foregroundStyle(SuperVTheme.secondary)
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
                TrafficDetailView(event: vpn.traffic.first(where: { $0.id == event.id }) ?? event)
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
        }
        .padding(15)
        .supervPanel()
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

    var body: some View {
        List {
            Section {
                LabeledContent("目标") {
                    Text(event.host).textSelection(.enabled)
                }
                LabeledContent("端口", value: String(event.port))
                LabeledContent("连接方式", value: event.method)
                LabeledContent("开始时间", value: event.time.formatted(date: .abbreviated, time: .standard))
            }
            Section {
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
            } header: {
                Text("用量")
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

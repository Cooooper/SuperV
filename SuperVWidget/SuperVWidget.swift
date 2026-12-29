import SwiftUI
import WidgetKit

struct SuperVWidgetEntry: TimelineEntry {
    let date: Date
    let isConnected: Bool
    let statusText: String
    let nodeName: String
    let routingMode: RoutingMode
    let memoryMB: Double?
    let activeStreams: Int?

    static func loadCurrent() -> SuperVWidgetEntry {
        if let snap = WidgetSnapshot.load() {
            let mode = RoutingMode(rawValue: snap.routingMode) ?? .rule
            return SuperVWidgetEntry(
                date: snap.updatedAt,
                isConnected: snap.isConnected,
                statusText: snap.status.isEmpty ? (snap.isConnected ? "已连接" : "未连接") : snap.status,
                nodeName: cleanNodeName(snap.nodeName),
                routingMode: mode,
                memoryMB: snap.memoryFootprintMB,
                activeStreams: snap.activeStreams
            )
        }
        let defaults = AppGroup.defaults
        let mode = RoutingMode(rawValue: defaults.string(forKey: AppGroup.Key.routingMode) ?? "") ?? .rule
        var fallbackNode: String?
        if let data = defaults.data(forKey: AppGroup.Key.nodesJSON),
           let nodes = try? JSONDecoder().decode([ProxyNode].self, from: data) {
            if let idStr = defaults.string(forKey: AppGroup.Key.selectedNodeID),
               let match = nodes.first(where: { $0.id == idStr }) {
                fallbackNode = match.name
            } else {
                fallbackNode = nodes.first?.name
            }
        }
        return SuperVWidgetEntry(
            date: Date(),
            isConnected: false,
            statusText: "未连接",
            nodeName: cleanNodeName(fallbackNode),
            routingMode: mode,
            memoryMB: nil,
            activeStreams: nil
        )
    }

    static var placeholder: SuperVWidgetEntry {
        SuperVWidgetEntry(
            date: Date(),
            isConnected: true,
            statusText: "已连接",
            nodeName: "香港 01",
            routingMode: .rule,
            memoryMB: 14.2,
            activeStreams: 12
        )
    }

    private static func cleanNodeName(_ raw: String?) -> String {
        guard let raw, !raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return "打开导入订阅"
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let scalars = trimmed.first.map { Array($0.unicodeScalars) } ?? []
        if scalars.count == 2, scalars.allSatisfy({ (0x1F1E6...0x1F1FF).contains($0.value) }) {
            let rest = trimmed.dropFirst().trimmingCharacters(in: .whitespacesAndNewlines)
            if !rest.isEmpty { return rest }
        }
        return trimmed
    }
}

struct SuperVWidgetProvider: TimelineProvider {
    func placeholder(in context: Context) -> SuperVWidgetEntry {
        .placeholder
    }

    func getSnapshot(in context: Context, completion: @escaping (SuperVWidgetEntry) -> Void) {
        completion(context.isPreview ? .placeholder : .loadCurrent())
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<SuperVWidgetEntry>) -> Void) {
        let entry = SuperVWidgetEntry.loadCurrent()
        let nextRefresh = Calendar.current.date(byAdding: .minute, value: 15, to: Date()) ?? Date().addingTimeInterval(900)
        completion(Timeline(entries: [entry], policy: .after(nextRefresh)))
    }
}

private enum WidgetPalette {
    static let tint = Color(red: 0.141, green: 0.416, blue: 0.878)
    static let tintBright = Color(red: 0.24, green: 0.53, blue: 0.96)
    static let tintDeep = Color(red: 0.09, green: 0.31, blue: 0.75)
    static let success = Color(red: 0.086, green: 0.612, blue: 0.447)
    static let successBright = Color(red: 0.12, green: 0.68, blue: 0.50)
    static let successDeep = Color(red: 0.05, green: 0.44, blue: 0.32)

    static func gradient(connected: Bool) -> LinearGradient {
        LinearGradient(
            colors: connected ? [successBright, successDeep] : [tintBright, tintDeep],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }
}

struct SuperVWidgetView: View {
    @Environment(\.widgetFamily) private var family
    let entry: SuperVWidgetEntry

    var body: some View {
        switch family {
        case .systemSmall:
            smallView
        case .systemMedium:
            mediumView
        case .accessoryCircular:
            circularLockView
        case .accessoryRectangular:
            rectangularLockView
        default:
            smallView
        }
    }

    private var accentColor: Color {
        entry.isConnected ? WidgetPalette.success : WidgetPalette.tint
    }

    private var smallView: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center) {
                ZStack {
                    Circle().fill(accentColor.opacity(0.14))
                    Image(systemName: entry.isConnected ? "lock.shield.fill" : "shield")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(accentColor)
                }
                .frame(width: 34, height: 34)

                Spacer(minLength: 4)

                Text(entry.routingMode.displayName)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(accentColor)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(accentColor.opacity(0.12), in: Capsule())
            }

            Spacer(minLength: 8)

            Text(entry.statusText)
                .font(.system(size: 18, weight: .bold, design: .rounded))
                .foregroundStyle(.primary)
                .lineLimit(1)

            Text(entry.nodeName)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .padding(.top, 2)

            Spacer(minLength: 10)

            HStack(spacing: 5) {
                Image(systemName: entry.isConnected ? "poweroff" : "power")
                    .font(.system(size: 11, weight: .bold))
                Text(entry.isConnected ? "断开连接" : "一键连接")
                    .font(.system(size: 12, weight: .semibold, design: .rounded))
            }
            .foregroundStyle(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 7)
            .background(WidgetPalette.gradient(connected: entry.isConnected), in: Capsule())
        }
        .padding(2)
        .widgetURL(URL(string: "superv://toggle"))
        .containerBackground(for: .widget) {
            Color(.secondarySystemGroupedBackground)
        }
    }

    private var mediumView: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    ZStack {
                        Circle().fill(accentColor.opacity(0.14))
                        Image(systemName: entry.isConnected ? "lock.shield.fill" : "shield")
                            .font(.system(size: 17, weight: .semibold))
                            .foregroundStyle(accentColor)
                    }
                    .frame(width: 36, height: 36)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("SuperV")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Text(entry.statusText)
                            .font(.system(size: 17, weight: .bold, design: .rounded))
                            .foregroundStyle(.primary)
                    }
                }

                Spacer(minLength: 4)

                Text(entry.nodeName)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                HStack(spacing: 6) {
                    Circle()
                        .fill(accentColor)
                        .frame(width: 6, height: 6)
                    if entry.isConnected, let mem = entry.memoryMB {
                        Text(String(format: "%.1f / 50 MB", mem))
                            .font(.system(size: 11, weight: .medium).monospacedDigit())
                            .foregroundStyle(.secondary)
                    } else {
                        Text("\(entry.routingMode.displayName)模式")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VStack(spacing: 8) {
                Link(destination: URL(string: "superv://toggle")!) {
                    HStack(spacing: 6) {
                        Image(systemName: entry.isConnected ? "poweroff" : "power")
                            .font(.system(size: 13, weight: .bold))
                        Text(entry.isConnected ? "断开连接" : "立即连接")
                            .font(.system(size: 14, weight: .semibold, design: .rounded))
                    }
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(
                        WidgetPalette.gradient(connected: entry.isConnected),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                    )
                }

                HStack(spacing: 5) {
                    modeLink(.rule)
                    modeLink(.global)
                    modeLink(.direct)
                }
            }
            .frame(width: 148)
        }
        .padding(2)
        .containerBackground(for: .widget) {
            Color(.secondarySystemGroupedBackground)
        }
    }

    private func modeLink(_ mode: RoutingMode) -> some View {
        let active = entry.routingMode == mode
        return Link(destination: URL(string: "superv://mode/\(mode.rawValue)")!) {
            Text(mode.displayName)
                .font(.system(size: 11, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? .white : .secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background(
                    active ? accentColor : Color.primary.opacity(0.08),
                    in: RoundedRectangle(cornerRadius: 9, style: .continuous)
                )
        }
    }

    private var circularLockView: some View {
        ZStack {
            AccessoryWidgetBackground()
            Image(systemName: entry.isConnected ? "lock.shield.fill" : "shield")
                .font(.system(size: 22, weight: .semibold))
        }
        .widgetURL(URL(string: "superv://toggle"))
        .containerBackground(.clear, for: .widget)
    }

    private var rectangularLockView: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 5) {
                Image(systemName: entry.isConnected ? "lock.shield.fill" : "shield")
                    .font(.caption.weight(.semibold))
                Text("SuperV · \(entry.statusText)")
                    .font(.headline)
                    .lineLimit(1)
            }
            Text("\(entry.nodeName) · \(entry.routingMode.displayName)")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .widgetURL(URL(string: "superv://toggle"))
        .containerBackground(.clear, for: .widget)
    }
}

struct SuperVStatusWidget: Widget {
    let kind: String = "SuperVStatusWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: SuperVWidgetProvider()) { entry in
            SuperVWidgetView(entry: entry)
        }
        .configurationDisplayName("SuperV 代理状态")
        .description("一键开关隧道、切换分流模式并实时查看当前节点与内存状态。")
        .supportedFamilies([.systemSmall, .systemMedium, .accessoryCircular, .accessoryRectangular])
    }
}

@main
struct SuperVWidgetBundle: WidgetBundle {
    var body: some Widget {
        SuperVStatusWidget()
    }
}

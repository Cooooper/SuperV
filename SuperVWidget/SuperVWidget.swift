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
            return "未选择节点"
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

    private var ambientBackground: some View {
        ZStack {
            Color(.secondarySystemGroupedBackground)
            RadialGradient(
                colors: [accentColor.opacity(entry.isConnected ? 0.13 : 0.08), .clear],
                center: .topTrailing,
                startRadius: 4,
                endRadius: 150
            )
        }
    }

    /// 2×2 Small Widget — Apple Home–inspired serene toggle tile (circular power orb + clean typography, zero boxy buttons)
    private var smallView: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top) {
                ZStack {
                    Circle()
                        .fill(WidgetPalette.gradient(connected: entry.isConnected))
                        .shadow(color: accentColor.opacity(0.28), radius: 6, y: 3)
                    Image(systemName: entry.isConnected ? "lock.shield.fill" : "power")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(.white)
                }
                .frame(width: 40, height: 40)

                Spacer(minLength: 6)

                Text(entry.routingMode.displayName)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(accentColor)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(accentColor.opacity(0.12), in: Capsule())
            }

            Spacer(minLength: 10)

            VStack(alignment: .leading, spacing: 3) {
                Text(entry.statusText)
                    .font(.system(size: 18, weight: .bold, design: .rounded))
                    .foregroundStyle(.primary)
                    .lineLimit(1)

                Text(entry.nodeName)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            HStack(spacing: 5) {
                Circle()
                    .fill(accentColor)
                    .frame(width: 6, height: 6)
                if entry.isConnected, let mem = entry.memoryMB {
                    Text(String(format: "%.1f / 50 MB", mem))
                        .font(.system(size: 11, weight: .medium).monospacedDigit())
                        .foregroundStyle(.secondary)
                } else {
                    Text(entry.isConnected ? "轻点断开" : "轻点连接")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .widgetURL(URL(string: "superv://toggle"))
        .containerBackground(for: .widget) { ambientBackground }
    }

    /// 4×2 Medium Widget — Clean top row (identity + compact tactile capsule toggle) + serene bottom Apple segmented pill bar
    private var mediumView: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                ZStack {
                    Circle().fill(accentColor.opacity(0.13))
                    Circle()
                        .strokeBorder(accentColor.opacity(0.26), lineWidth: 1)
                        .padding(3)
                    Image(systemName: entry.isConnected ? "lock.shield.fill" : "shield")
                        .font(.system(size: 17, weight: .semibold))
                        .foregroundStyle(accentColor)
                }
                .frame(width: 42, height: 42)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(entry.statusText)
                            .font(.system(size: 17, weight: .bold, design: .rounded))
                            .foregroundStyle(.primary)
                        if entry.isConnected, let mem = entry.memoryMB {
                            Text(String(format: "%.1f MB", mem))
                                .font(.system(size: 11, weight: .semibold).monospacedDigit())
                                .foregroundStyle(accentColor)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(accentColor.opacity(0.12), in: Capsule())
                        }
                    }
                    Text(entry.nodeName)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                // Compact, proportioned Apple-style Capsule CTA (never a giant square brick)
                Link(destination: URL(string: "superv://toggle")!) {
                    HStack(spacing: 5) {
                        Image(systemName: entry.isConnected ? "poweroff" : "power")
                            .font(.system(size: 12, weight: .bold))
                        Text(entry.isConnected ? "断开" : "连接")
                            .font(.system(size: 13, weight: .semibold, design: .rounded))
                    }
                    .foregroundStyle(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 9)
                    .background(WidgetPalette.gradient(connected: entry.isConnected), in: Capsule())
                    .shadow(color: accentColor.opacity(0.26), radius: 6, y: 3)
                }
            }

            Spacer(minLength: 14)

            // Calm full-width Apple segmented capsule track for routing modes
            HStack(spacing: 4) {
                modeSegment(.rule)
                modeSegment(.global)
                modeSegment(.direct)
            }
            .padding(3)
            .background(Color.primary.opacity(0.06), in: Capsule())
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .containerBackground(for: .widget) { ambientBackground }
    }

    private func modeSegment(_ mode: RoutingMode) -> some View {
        let active = entry.routingMode == mode
        return Link(destination: URL(string: "superv://mode/\(mode.rawValue)")!) {
            Text(mode.displayName)
                .font(.system(size: 12, weight: active ? .semibold : .medium))
                .foregroundStyle(active ? accentColor : .secondary)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 7)
                .background {
                    if active {
                        Capsule()
                            .fill(Color(.systemBackground))
                            .shadow(color: Color.black.opacity(0.06), radius: 2, y: 1)
                    }
                }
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

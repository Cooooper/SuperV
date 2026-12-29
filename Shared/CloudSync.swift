import Foundation

/// Lightweight snapshot persisted to the shared App Group container so
/// WidgetKit widgets, Control Center toggles, and external scripts can read live state.
struct WidgetSnapshot: Codable, Equatable {
    let updatedAt: Date
    let status: String
    let isConnected: Bool
    let nodeName: String?
    let routingMode: String
    let memoryFootprintMB: Double?
    let peakMemoryMB: Double?
    let activeStreams: Int?

    static func save(_ snapshot: WidgetSnapshot) {
        guard let url = AppGroup.widgetSnapshotFileURL,
              let data = try? JSONEncoder().encode(snapshot) else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: url, options: .atomic)
    }

    static func load() -> WidgetSnapshot? {
        guard let url = AppGroup.widgetSnapshotFileURL,
              let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(WidgetSnapshot.self, from: data)
    }
}

/// Optional iCloud Key-Value Store sync for subscription URLs, routing mode, and custom rules.
/// Safely no-ops in test runners or unsigned builds without the iCloud KVS entitlement.
enum CloudSyncManager {
    private static let keySubscriptionURLs = "superv.v1.subscriptionURLs"
    private static let keyCustomRules = "superv.v1.customRules"
    private static let keyRoutingMode = "superv.v1.routingMode"

    struct SyncedSubscriptionEntry: Codable, Equatable {
        let id: UUID
        let name: String
        let url: String
    }

    struct SyncedPayload: Codable, Equatable {
        let subscriptions: [SyncedSubscriptionEntry]
        let customRules: String
        let routingMode: String
    }

    static var isEnabled: Bool {
        get { AppGroup.defaults.bool(forKey: AppGroup.Key.iCloudSyncEnabled) }
        set { AppGroup.defaults.set(newValue, forKey: AppGroup.Key.iCloudSyncEnabled) }
    }

    static func push(subscriptions: [SubscriptionProfile], customRules: String, routingMode: RoutingMode) {
        #if SUPERV_PROXY_TEST
        _ = (subscriptions, customRules, routingMode)
        #else
        guard isEnabled else { return }
        let entries = subscriptions.compactMap { profile -> SyncedSubscriptionEntry? in
            let url = profile.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !url.isEmpty else { return nil }
            return SyncedSubscriptionEntry(id: profile.id, name: profile.name, url: url)
        }
        let store = NSUbiquitousKeyValueStore.default
        if let data = try? JSONEncoder().encode(entries) {
            store.set(data, forKey: keySubscriptionURLs)
        }
        store.set(customRules, forKey: keyCustomRules)
        store.set(routingMode.rawValue, forKey: keyRoutingMode)
        store.synchronize()
        #endif
    }

    static func pull() -> SyncedPayload? {
        #if SUPERV_PROXY_TEST
        return nil
        #else
        guard isEnabled else { return nil }
        let store = NSUbiquitousKeyValueStore.default
        store.synchronize()
        let entries: [SyncedSubscriptionEntry] = {
            guard let data = store.data(forKey: keySubscriptionURLs),
                  let decoded = try? JSONDecoder().decode([SyncedSubscriptionEntry].self, from: data) else {
                return []
            }
            return decoded
        }()
        let customRules = store.string(forKey: keyCustomRules) ?? ""
        let routingMode = store.string(forKey: keyRoutingMode) ?? RoutingMode.rule.rawValue
        guard !entries.isEmpty || !customRules.isEmpty else { return nil }
        return SyncedPayload(subscriptions: entries, customRules: customRules, routingMode: routingMode)
        #endif
    }
}

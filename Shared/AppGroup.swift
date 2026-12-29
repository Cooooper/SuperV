import Foundation
import Security

enum AppGroup {
    #if SUPERV_PROXY_TEST
    static let id = "dev.superv.app.proxy-test"
    #else
    static let id = "group.dev.superv.app"
    #endif
    static var defaults: UserDefaults {
        UserDefaults(suiteName: id) ?? .standard
    }

    enum Key {
        static let subscriptionURL = "subscriptionURL"
        static let nodesJSON = "nodesJSON"
        static let selectedNodeID = "selectedNodeID"
        static let trafficLogJSON = "trafficLogJSON"
        static let trafficInterceptEnabled = "trafficInterceptEnabled"
        static let autoRefreshTraffic = "autoRefreshTraffic"
        static let subscriptionsJSON = "subscriptionsJSON"
        static let activeSubscriptionID = "activeSubscriptionID"
        static let lastRawSubscription = "lastRawSubscription"
        static let proxyHost = "proxyHost"
        static let proxyPort = "proxyPort"
        static let lastTunnelDiag = "lastTunnelDiag"
        static let lastProbeJSON = "lastProbeJSON"
        /// Durable TUN stack status (not overwritten by per-stream handshake lines).
        static let tunMode = "tunMode"
        static let socksAcceptCount = "socksAcceptCount"
        /// v0.2+ rule-based routing & custom rules
        static let routingMode = "routingMode"
        static let subscriptionRulesJSON = "subscriptionRulesJSON"
        static let customRulesText = "customRulesText"
        /// v0.4+ iCloud sync & local developer control API
        static let iCloudSyncEnabled = "iCloudSyncEnabled"
        static let localControlAPIEnabled = "localControlAPIEnabled"
    }

    static var containerURL: URL? {
        #if SUPERV_PROXY_TEST
        nil
        #else
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id)
        #endif
    }

    static var trafficLogFileURL: URL? {
        containerURL?.appendingPathComponent("traffic-log.jsonl")
    }

    static var widgetSnapshotFileURL: URL? {
        containerURL?.appendingPathComponent("widget-snapshot.json")
    }
}

/// Persists subscription profiles (URLs + cached nodes) in Keychain so they survive
/// app reinstalls or App Group container resets.
enum SubscriptionKeychainBackup {
    private static let service = "dev.superv.app.subscriptions"
    private static let account = "profiles.v1"

    static func save(_ data: Data) {
        #if SUPERV_PROXY_TEST
        _ = data
        #else
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var item = query
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            _ = SecItemAdd(item as CFDictionary, nil)
        }
        #endif
    }

    static func load() -> Data? {
        #if SUPERV_PROXY_TEST
        return nil
        #else
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
        #endif
    }
}

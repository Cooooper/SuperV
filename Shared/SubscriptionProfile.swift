import Foundation

struct SubscriptionProfile: Codable, Identifiable, Hashable {
    var id: UUID
    var name: String
    var url: String
    var nodes: [ProxyNode]
    var lastUpdated: Date?
    var lastError: String?
    var lastUsedAt: Date?

    init(
        id: UUID = UUID(),
        name: String,
        url: String,
        nodes: [ProxyNode] = [],
        lastUpdated: Date? = nil,
        lastError: String? = nil,
        lastUsedAt: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.url = url
        self.nodes = nodes
        self.lastUpdated = lastUpdated
        self.lastError = lastError
        self.lastUsedAt = lastUsedAt
    }

    var usableCount: Int { nodes.count }
}

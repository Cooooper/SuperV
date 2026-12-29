import Foundation

struct TrafficEvent: Codable, Identifiable, Hashable {
    let id: UUID
    let time: Date
    let host: String
    let port: Int
    let method: String
    let bytesIn: Int
    let bytesOut: Int
    let note: String?
    let duration: TimeInterval?
    /// Matched routing rule description (e.g. "DOMAIN-SUFFIX,google.com,PROXY")
    let rule: String?
    /// Routing action taken: "PROXY" | "DIRECT" | "REJECT"
    let action: String?
    /// Traffic plane: "L3" | "L7" | "UDP"
    let plane: String?
    /// Upstream handshake / connect latency in milliseconds
    let handshakeMs: Int?
    /// Active outbound node name (when action == "PROXY")
    let nodeName: String?

    init(
        id: UUID = UUID(),
        time: Date = Date(),
        host: String,
        port: Int,
        method: String,
        bytesIn: Int = 0,
        bytesOut: Int = 0,
        note: String? = nil,
        duration: TimeInterval? = nil,
        rule: String? = nil,
        action: String? = nil,
        plane: String? = nil,
        handshakeMs: Int? = nil,
        nodeName: String? = nil
    ) {
        self.id = id
        self.time = time
        self.host = host
        self.port = port
        self.method = method
        self.bytesIn = bytesIn
        self.bytesOut = bytesOut
        self.note = note
        self.duration = duration
        self.rule = rule
        self.action = action
        self.plane = plane
        self.handshakeMs = handshakeMs
        self.nodeName = nodeName
    }

    func completed(bytesIn: Int, bytesOut: Int, handshakeMs: Int? = nil) -> TrafficEvent {
        TrafficEvent(
            id: id,
            time: time,
            host: host,
            port: port,
            method: method,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            note: note,
            duration: max(0, Date().timeIntervalSince(time)),
            rule: rule,
            action: action,
            plane: plane,
            handshakeMs: handshakeMs ?? self.handshakeMs,
            nodeName: nodeName
        )
    }

    func resolved(
        host: String? = nil,
        rule: String? = nil,
        action: String? = nil,
        handshakeMs: Int? = nil,
        nodeName: String? = nil
    ) -> TrafficEvent {
        TrafficEvent(
            id: id,
            time: time,
            host: host ?? self.host,
            port: port,
            method: method,
            bytesIn: bytesIn,
            bytesOut: bytesOut,
            note: note,
            duration: duration,
            rule: rule ?? self.rule,
            action: action ?? self.action,
            plane: plane,
            handshakeMs: handshakeMs ?? self.handshakeMs,
            nodeName: nodeName ?? self.nodeName
        )
    }
}

struct TunnelTrafficMetrics: Codable {
    let sessionID: UUID
    let sampleTime: TimeInterval
    let uploadedBytes: Int
    let downloadedBytes: Int
    let connectionCount: Int
    /// Current PacketTunnel physical memory footprint in MB (iOS Jetsam cap is 50 MB).
    let memoryFootprintMB: Double?
    /// Peak PacketTunnel physical memory footprint observed in this session (MB).
    let peakMemoryMB: Double?
    /// Currently open proxy stream count.
    let activeStreams: Int?
    /// Active routing mode ("rule" | "global" | "direct").
    let routingMode: String?
    /// Active entries in Fake-IP DNS LRU cache.
    let fakeIPCount: Int?

    init(
        sessionID: UUID,
        sampleTime: TimeInterval,
        uploadedBytes: Int,
        downloadedBytes: Int,
        connectionCount: Int,
        memoryFootprintMB: Double? = nil,
        peakMemoryMB: Double? = nil,
        activeStreams: Int? = nil,
        routingMode: String? = nil,
        fakeIPCount: Int? = nil
    ) {
        self.sessionID = sessionID
        self.sampleTime = sampleTime
        self.uploadedBytes = uploadedBytes
        self.downloadedBytes = downloadedBytes
        self.connectionCount = connectionCount
        self.memoryFootprintMB = memoryFootprintMB
        self.peakMemoryMB = peakMemoryMB
        self.activeStreams = activeStreams
        self.routingMode = routingMode
        self.fakeIPCount = fakeIPCount
    }
}

enum TrafficLogStore {
    private static let writeQueue = DispatchQueue(label: "dev.superv.app.traffic-log", qos: .utility)
    private static let maxLogBytes = 256 * 1024
    private static let trimTargetBytes = 128 * 1024

    static var isInterceptEnabled: Bool {
        if AppGroup.defaults.object(forKey: AppGroup.Key.trafficInterceptEnabled) == nil { return true }
        return AppGroup.defaults.bool(forKey: AppGroup.Key.trafficInterceptEnabled)
    }

    static func append(_ event: TrafficEvent) {
        // Always keep tunnel up/down markers; skip per-request noise when intercept disabled.
        if !isInterceptEnabled, event.method != "TUNNEL" { return }
        guard let url = AppGroup.trafficLogFileURL else { return }
        guard let data = try? JSONEncoder().encode(event),
              var line = String(data: data, encoding: .utf8) else { return }
        line.append("\n")
        let entry = Data(line.utf8)
        let isStartEvent = event.duration == nil
        writeQueue.async {
            let dir = url.deletingLastPathComponent()
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                let size = (try? handle.seekToEnd()) ?? 0
                try? handle.write(contentsOf: entry)
                if Int(size) + entry.count > maxLogBytes {
                    trimLogFile(at: url)
                }
            } else if !FileManager.default.fileExists(atPath: url.path), isStartEvent {
                try? entry.write(to: url)
            }
        }
    }

    private static func trimLogFile(at url: URL) {
        guard let full = try? Data(contentsOf: url), full.count > trimTargetBytes else { return }
        let start = full.count - trimTargetBytes
        let slice = full[start...]
        let aligned: Data
        if let nl = slice.firstIndex(of: 0x0A) {
            aligned = Data(full[full.index(after: nl)...])
        } else {
            aligned = Data(slice)
        }
        try? aligned.write(to: url, options: .atomic)
    }

    static func load(limit: Int = 200) -> [TrafficEvent] {
        guard let url = AppGroup.trafficLogFileURL,
              let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        let decoder = JSONDecoder()
        var order: [UUID] = []
        var events: [UUID: TrafficEvent] = [:]
        for line in text.split(separator: "\n") {
            guard let event = try? decoder.decode(TrafficEvent.self, from: Data(line.utf8)) else { continue }
            if events[event.id] == nil {
                // A completion may arrive after the user clears the original connection record.
                guard event.duration == nil else { continue }
                order.append(event.id)
            }
            events[event.id] = event
        }
        return order.suffix(limit).reversed().compactMap { events[$0] }
    }

    static func clear() {
        guard let url = AppGroup.trafficLogFileURL else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

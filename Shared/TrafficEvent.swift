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

    init(
        id: UUID = UUID(),
        time: Date = Date(),
        host: String,
        port: Int,
        method: String,
        bytesIn: Int = 0,
        bytesOut: Int = 0,
        note: String? = nil,
        duration: TimeInterval? = nil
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
    }

    func completed(bytesIn: Int, bytesOut: Int) -> TrafficEvent {
        TrafficEvent(
            id: id, time: time, host: host, port: port, method: method,
            bytesIn: bytesIn, bytesOut: bytesOut, note: note,
            duration: max(0, Date().timeIntervalSince(time))
        )
    }
}

struct TunnelTrafficMetrics: Codable {
    let sessionID: UUID
    let sampleTime: TimeInterval
    let uploadedBytes: Int
    let downloadedBytes: Int
    let connectionCount: Int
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

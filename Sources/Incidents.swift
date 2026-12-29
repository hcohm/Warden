import Foundation

/// A snapshot of the evidence available when an alert fired. It never follows a live PID.
struct Incident: Codable {
    enum Kind: String, Codable, CaseIterable {
        case write = "Heavy writes", drop = "Space drop", low = "Low disk space"
        case upload = "Upload", destination = "New destination"
        var icon: String {
            switch self {
            case .write: return "externaldrive"
            case .drop: return "chart.line.downtrend.xyaxis"
            case .low: return "exclamationmark.triangle"
            case .upload: return "arrow.up.circle"
            case .destination: return "network"
            }
        }
    }
    struct Contributor: Codable {
        let path: String
        let bytes: UInt64
    }
    struct Folder: Codable {
        let path: String
        let bytes: Int64
        let writers: [String]
        let shared: Bool
    }
    let kind: Kind
    let start: Date
    let end: Date
    let subject: String?
    let contributors: [Contributor]
    let folders: [Folder]
    let free: [FreeSample]
    let coverage: String?
}

/// Keep recency across restarts. Age out individual addresses, never forget a whole app at a threshold.
struct DestinationBook: Codable {
    private var entries: [String: [String: Date]] = [:]
    private var count = 0
    var isEmpty: Bool { entries.isEmpty }
    var addressCount: Int { count }

    init(legacy: [String: [String]] = [:], now: Date = Date()) {
        for (path, ips) in legacy {
            for ip in ips { _ = insert(path, ip, at: now) }
        }
    }

    func apps(contacting ip: String) -> [String] { entries.filter { $0.value[ip] != nil }.keys.sorted() }

    mutating func insert(_ path: String, _ ip: String, at date: Date) -> Bool {
        let fresh = entries[path, default: [:]].updateValue(date, forKey: ip) == nil
        guard fresh else { return false }
        count += 1
        if entries[path]!.count > 2000 {
            let oldest = entries[path]!.min { $0.value < $1.value }!.key
            entries[path]![oldest] = nil
            count -= 1
        }
        if count > 20_000 {
            let oldest = entries.flatMap { path, ips in ips.map { (path, $0.key, $0.value) } }
                .sorted { $0.2 < $1.2 }.prefix(1000)
            for (p, addr, _) in oldest {
                entries[p]?[addr] = nil
                if entries[p]?.isEmpty == true { entries[p] = nil }
                count -= 1
            }
        }
        return true
    }
}

extension Monitor {
    func incident(_ kind: Incident.Kind, from start: Date, to end: Date, subject: String? = nil) -> Incident {
        let diskRelated = kind == .write || kind == .drop || kind == .low
        let contributions = kind == .upload ? upWindows : windows
        var ranked = [Incident.Contributor]()
        if kind != .destination {
            for (path, samples) in contributions {
                let bytes = samples.lazy.filter { $0.0 > start && $0.0 <= end }.reduce(UInt64(0)) { $0 + $1.1 }
                if bytes > 0 { ranked.append(.init(path: path, bytes: bytes)) }
            }
            ranked.sort { $0.bytes > $1.bytes }
        }
        let folders: [Incident.Folder] = diskRelated ? files.folders.lazy.filter { $0.bytes > 0 }.prefix(8).map {
            .init(path: $0.folder, bytes: $0.bytes, writers: Array($0.writerNames.prefix(5)), shared: $0.sharedBytes > 0)
        } : []
        let series = diskRelated ? freeHistory.filter { $0.date >= start && $0.date <= end } : []
        var notes = [sampleStatus, diskRelated ? files.status : nil].compactMap { $0 }
        if zip(series, series.dropFirst()).contains(where: { $1.date.timeIntervalSince($0.date) > 90 }) {
            notes.append("Some free-space readings are missing.")
        }
        return Incident(kind: kind, start: start, end: end, subject: subject,
                        contributors: Array(ranked.prefix(8)), folders: folders, free: series,
                        coverage: notes.isEmpty ? nil : notes.joined(separator: " "))
    }
}

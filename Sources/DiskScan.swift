import Foundation
import Darwin

enum DiskLocation: Equatable, Sendable {
    case suspects
    case folder(String)

    var title: String {
        switch self {
        case .suspects: return "Usual suspects"
        case .folder(let path): return Fmt.path(path)
        }
    }

    static let home = FileManager.default.homeDirectoryForCurrentUser.path
    static let roots: [(String, String)] = [
        ("Home", home), ("~/Library", home + "/Library"), ("/Applications", "/Applications"),
        ("/Library", "/Library"), ("/private/var", "/private/var"), ("Data volume", "/System/Volumes/Data"),
    ]
    /// Places that usually explain "where did 80 GB go".
    static let suspectPaths: [String] = [
        home + "/Library/Developer/Xcode/DerivedData",
        home + "/Library/Developer/Xcode/iOS DeviceSupport",
        home + "/Library/Developer/CoreSimulator",
        home + "/Library/Containers/com.docker.docker",
        home + "/.docker", home + "/.orbstack",
        home + "/Library/Caches", home + "/.cache",
        home + "/Library/Application Support/MobileSync/Backup",
        home + "/.ollama", home + "/.lmstudio",
        home + "/.npm", home + "/.cargo", home + "/.rustup", home + "/go/pkg",
        home + "/Library/Group Containers/group.com.apple.CoreSpeech",
        home + "/Library/Mail", home + "/Library/Messages",
        home + "/Downloads", home + "/.Trash",
        "/Library/Caches", "/private/var/vm", "/private/var/folders",
        "/opt/homebrew", "/Library/Developer/CoreSimulator",
    ]
}

struct DirEntry: Identifiable, Sendable {
    let path: String
    let isDirectory: Bool
    var bytes: Int64 = 0
    var change: Int64?
    var removed = false
    var id: String { path }
    var name: String { (path as NSString).lastPathComponent }
}

/// One snapshot in memory. A baseline can be compared again after several rescans.
struct DiskReport: Sendable {
    let location: DiskLocation
    var date = Date()
    var total: Int64 = 0
    var entries: [DirEntry] = []
    var skipped = 0
    var comparedAt: Date?
    var change: Int64?

    mutating func compare(to baseline: DiskReport) {
        // Missing paths in an incomplete scan aren't evidence that anything was removed.
        guard location == baseline.location, skipped == 0, baseline.skipped == 0 else { return }
        var previous = Dictionary(baseline.entries.map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first })
        for i in entries.indices {
            let prior = previous.removeValue(forKey: entries[i].path)
            entries[i].change = entries[i].bytes - (prior?.bytes ?? 0)
        }
        for item in previous.values {
            entries.append(DirEntry(path: item.path, isDirectory: item.isDirectory, change: -item.bytes, removed: true))
        }
        entries.sort { (abs($0.change ?? 0), $0.bytes) > (abs($1.change ?? 0), $1.bytes) }
        change = total - baseline.total
        comparedAt = baseline.date
    }

    /// Like du -x, but include immediate files, preserve newlines in filenames and
    /// check cancellation while walking. Never follow symlinks or change the process cwd.
    static func read(_ location: DiskLocation) throws -> DiskReport {
        let paths: [String]
        let rowDepth: Int16
        switch location {
        case .suspects: paths = DiskLocation.suspectPaths; rowDepth = 0
        case .folder(let path): paths = [path]; rowDepth = 1
        }
        var result = DiskReport(location: location)
        var links = Set<FileID>()
        for path in paths {
            try Task.checkCancellation()
            guard let name = strdup(path) else { throw POSIXError(.ENOMEM) }
            defer { free(name) }
            var args: [UnsafeMutablePointer<CChar>?] = [name, nil]
            guard let tree = fts_open(&args, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV, nil) else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            defer { fts_close(tree) }
            while true {
                try Task.checkCancellation()
                errno = 0
                guard let node = fts_read(tree) else {
                    if errno != 0 { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                    break
                }
                let item = node.pointee
                let kind = Int32(item.fts_info)
                if kind == FTS_DP { continue }  // already counted the directory on descent
                if kind == FTS_DNR || kind == FTS_ERR || kind == FTS_NS || kind == FTS_DC {
                    if item.fts_level == 0 {
                        if location != .suspects { throw POSIXError(POSIXErrorCode(rawValue: item.fts_errno) ?? .EIO) }
                        if item.fts_errno == ENOENT { continue } // optional app not installed
                    }
                    result.skipped += 1
                    continue
                }
                if item.fts_level == 0 && kind != FTS_D && location != .suspects {
                    throw POSIXError(.ENOTDIR)
                }
                // fts walks depth-first. Every descendant contributes to the last row opened.
                if item.fts_level == rowDepth {
                    result.entries.append(DirEntry(path: String(cString: item.fts_path), isDirectory: kind == FTS_D))
                }
                let st = item.fts_statp.pointee
                if kind != FTS_D && st.st_nlink > 1 && !links.insert(FileID(device: st.st_dev, inode: st.st_ino)).inserted {
                    continue
                }
                let bytes = max(0, st.st_blocks) * 512
                result.total += bytes
                if item.fts_level >= rowDepth {
                    result.entries[result.entries.count - 1].bytes += bytes
                }
            }
        }
        result.entries.sort { $0.bytes > $1.bytes }
        result.date = Date()
        return result
    }

    private struct FileID: Hashable {
        let device: dev_t
        let inode: ino_t
    }
}

@MainActor
final class DiskScanner: ObservableObject {
    @Published private(set) var location: DiskLocation?
    @Published private(set) var report: DiskReport?
    @Published private(set) var baseline: DiskReport?
    @Published private(set) var busy = false
    @Published private(set) var message: String?
    @Published private(set) var snapshots: Int?
    private var history: [DiskLocation] = []
    private var task: Task<Void, Never>?
    private var checkingSnapshots = false
    var canGoBack: Bool { !history.isEmpty }

    func open(_ destination: DiskLocation) {
        if let location, location != destination { history.append(location) }
        start(destination)
    }

    func goBack() {
        if let previous = history.popLast() { start(previous) }
    }

    func pin() {
        guard let report, report.skipped == 0, report.comparedAt == nil else { return }
        baseline = report
    }

    func clearBaseline() {
        guard !busy else { return }
        baseline = nil
        guard var current = report, current.comparedAt != nil else { return }
        current.change = nil
        current.comparedAt = nil
        current.entries.removeAll(where: \.removed)
        for i in current.entries.indices { current.entries[i].change = nil }
        current.entries.sort { $0.bytes > $1.bytes }
        report = current
    }

    func cancel() {
        guard busy else { return }
        task?.cancel()
        task = nil
        busy = false
        message = "Scan cancelled."
    }

    private func start(_ destination: DiskLocation) {
        task?.cancel()
        report = nil
        message = nil
        location = destination
        busy = true
        task = Task.detached(priority: .utility) { [weak self, baseline] in
            do {
                var result = try DiskReport.read(destination)
                if let baseline { result.compare(to: baseline) }
                await self?.finish(result, message: nil)
            } catch {
                await self?.finish(nil, message: error.localizedDescription)
            }
        }
    }

    private func finish(_ result: DiskReport?, message: String?) {
        guard !Task.isCancelled else { return } // superseded, even if the same folder was requested
        task = nil
        busy = false
        report = result
        self.message = message
    }

    func checkSnapshots() {
        guard snapshots == nil, !checkingSnapshots else { return }
        checkingSnapshots = true
        Task {
            let count = await Task.detached(priority: .utility) {
                Sampler.run("/usr/bin/tmutil", ["listlocalsnapshots", "/"])
                    .split(separator: "\n").filter { $0.contains("com.apple.TimeMachine") }.count
            }.value
            snapshots = count
            checkingSnapshots = false
        }
    }
}

/// Isolate gaps in the free-space graph and describe the actual period observed.
struct SpaceTrend {
    struct Point: Identifiable {
        let sample: FreeSample
        let series: Int
        var id: Date { sample.date }
    }
    var points: [Point] = []
    var hasGaps: Bool { (points.last?.series ?? 0) > 0 }
    var span: TimeInterval {
        guard let a = points.first, let b = points.last else { return 0 }
        return b.sample.date.timeIntervalSince(a.sample.date)
    }

    init(_ samples: [FreeSample], seconds: TimeInterval) {
        guard let end = samples.last?.date else { return }
        var series = 0
        for s in samples where end.timeIntervalSince(s.date) <= seconds {
            if let last = points.last, s.date.timeIntervalSince(last.sample.date) > 90 { series += 1 }
            points.append(Point(sample: s, series: series))
        }
    }
}

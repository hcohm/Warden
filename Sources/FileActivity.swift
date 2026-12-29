import Foundation
import Darwin
import CoreServices

struct OpenFile: Identifiable, Hashable, Sendable {
    let path: String
    let size: Int64
    var growth: Double = 0   // bytes/s since the previous scan
    var id: String { path }
}

/// Files a process has open for writing. Works for our own processes; others need root.
enum FDScan {
    private static let FWRITE: UInt32 = 0x0002  // sys/fcntl.h, kernel-only in the SDK

    static func writableFiles(_ pid: Int32) -> [OpenFile] {
        let stride = MemoryLayout<proc_fdinfo>.stride
        let bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard bytes > 0 else { return [] }
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(bytes) / stride + 32)
        let got = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count)) }
        guard got > 0 else { return [] }
        var res: [OpenFile] = []
        var seen = Set<String>()
        for fd in fds.prefix(Int(got) / stride) where fd.proc_fdtype == UInt32(PROX_FDTYPE_VNODE) {
            var vi = vnode_fdinfowithpath()
            let size = Int32(MemoryLayout<vnode_fdinfowithpath>.size)
            guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &vi, size) == size,
                  vi.pfi.fi_openflags & FWRITE != 0,
                  UInt32(vi.pvip.vip_vi.vi_stat.vst_mode) & UInt32(S_IFMT) == UInt32(S_IFREG) else { continue }
            let path = withUnsafeBytes(of: vi.pvip.vip_path) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
            if !path.isEmpty, seen.insert(path).inserted {
                res.append(OpenFile(path: path, size: vi.pvip.vip_vi.vi_stat.vst_size))
            }
        }
        return res
    }
}

struct FolderActivity: Identifiable, Sendable {
    let folder: String
    let bytes: Int64      // net growth in the window
    let events: Int
    let pids: Set<Int32>
    var writerNames: [String] = []
    var sharedBytes: Int64 = 0
    var id: String { folder }
}

struct FileTouch: Identifiable, Sendable {
    let path: String
    let bytes: Int64
    let events: Int
    var id: String { "growth " + path }  // process details list the same path under open files
}

struct FileSnapshot: Sendable {
    var folders: [FolderActivity] = []
    var byProcess: [String: [FileTouch]] = [:]
    var status: String?

    /// Compatibility for raw descriptor scans that have only a PID. Production
    /// snapshots are keyed by the full process instance, never by recycled PID.
    var byPid: [Int32: [FileTouch]] {
        var result: [Int32: [FileTouch]] = [:]
        for (key, files) in byProcess {
            if let pid = Int32(key) { result[pid] = files }
        }
        return result
    }
}

struct FileWriter: Hashable, Sendable {
    let pid: Int32
    let key: String
    let name: String

    init(_ p: Proc) {
        pid = p.pid
        key = p.key
        name = p.displayName
    }

    init(pid: Int32) {
        self.pid = pid
        key = String(pid)
        name = "PID \(pid)"
    }
}

struct FileObservation: Sendable {
    let writer: FileWriter
    let path: String
    let size: Int64
}

/// FSEvents can batch a creation until after a descriptor scan has already seen
/// the file. Keep that first size provisional until we know whether it was new.
struct FileSizeHistory {
    struct Initial {
        let date: Date
        let size: Int64
        let owners: Set<FileWriter>
    }

    private var recent: [String: Int64] = [:]
    private var older: [String: Int64] = [:]
    private var pending: [String: Initial] = [:]
    private var lastPrune = Date.distantPast
    private let creationGrace: TimeInterval = 5

    // Two generations keep recent paths hot without an all-at-once reset.
    private mutating func replace(_ path: String, with size: Int64) -> Int64? {
        let previous = recent[path] ?? older[path]
        if recent.count >= 100_000 {
            older = recent
            recent = [:]
        }
        recent[path] = size
        return previous
    }

    mutating func scan(_ path: String, size: Int64, owners: Set<FileWriter>, at now: Date) -> Int64 {
        if now.timeIntervalSince(lastPrune) >= creationGrace || now < lastPrune {
            lastPrune = now
            pending = pending.filter { (0...creationGrace).contains(now.timeIntervalSince($0.value.date)) }
        }
        if let previous = replace(path, with: size) { return size - previous }
        if size > 0 { pending[path] = Initial(date: now, size: size, owners: owners) }
        return 0
    }

    /// Return the uncredited first size separately. A different process may
    /// have written more bytes since that observation.
    mutating func event(_ path: String, size: Int64?, created: Bool, at now: Date) -> (initial: Initial?, delta: Int64) {
        let first = pending.removeValue(forKey: path)
        let previous: Int64?
        if let size {
            previous = replace(path, with: size)
        } else {
            let old = older.removeValue(forKey: path)
            previous = recent.removeValue(forKey: path) ?? old
        }
        guard let previous else { return (nil, created ? (size ?? 0) : 0) }
        let delta = (size ?? 0) - previous
        if created, let first, (0...creationGrace).contains(now.timeIntervalSince(first.date)) {
            return (first, delta)
        }
        return (nil, delta)
    }
}

/// One baseline per file across descriptor scans and FSEvents. We credit
/// intervals, never the full ten-minute delta to everyone who opened a file.
/// All mutable state belongs to the serial queue q, including stream setup
/// and callbacks. Only value snapshots leave that queue for the main actor.
final class FSWatcher: @unchecked Sendable {
    private final class StreamContext {
        weak var owner: FSWatcher?
        init(_ owner: FSWatcher) { self.owner = owner }
    }

    private struct Counter {
        var delta: Int64 = 0
        var events = 0
    }

    private struct Folder {
        var total = Counter()
        var writers: Set<FileWriter> = []
        var shared: Int64 = 0
    }

    private struct Touch: Hashable {
        let writer: FileWriter
        let path: String
    }

    private struct Bucket {
        let start: Date
        var folders: [String: Folder] = [:]
        var touches: [Touch: Counter] = [:]
    }

    private let q = DispatchQueue(label: "warden.fsevents", qos: .utility)
    private var stream: FSEventStreamRef?
    private var sizes = FileSizeHistory()
    private var buckets: [Bucket] = []
    private var writers: [String: Set<FileWriter>] = [:]
    private var lastScan: Date?
    private var gapUntil: Date?
    private var streamUnavailable = false
    private let window: TimeInterval = 600
    private let bucketLimit = 5_000
    private let ignore: [String]

    init(ignore: [String]) { self.ignore = ignore }

    deinit {
        // All queued operations retain self until they finish. The stream
        // retains only its context, so late callbacks see an empty weak ref.
        guard let stream else { return }
        if !streamUnavailable { FSEventStreamStop(stream) }
        FSEventStreamInvalidate(stream)
        FSEventStreamRelease(stream)
    }

    func start() {
        q.async { self.startOnQueue() }
    }

    private func startOnQueue() {
        dispatchPrecondition(condition: .onQueue(q))
        guard stream == nil else { return }
        let context = StreamContext(self)
        var ctx = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(context).toOpaque(),
            retain: { info in
                guard let info else { return nil }
                _ = Unmanaged<StreamContext>.fromOpaque(info).retain()
                return info
            }, release: { info in
                if let info { Unmanaged<StreamContext>.fromOpaque(info).release() }
            }, copyDescription: nil)
        defer { withExtendedLifetime(context) {} }
        let cb: FSEventStreamCallback = { _, info, count, paths, flags, _ in
            guard let info, let me = Unmanaged<StreamContext>.fromOpaque(info).takeUnretainedValue().owner else { return }
            dispatchPrecondition(condition: .onQueue(me.q))
            let arr = unsafeBitCast(paths, to: NSArray.self)
            var native: [String] = []
            native.reserveCapacity(count)
            for case let p as NSString in arr { var s = p as String; s.makeContiguousUTF8(); native.append(s) }
            me.handle(native, Array(UnsafeBufferPointer(start: flags, count: count)))
        }
        let flags = UInt32(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagIgnoreSelf)
        guard let s = FSEventStreamCreate(nil, cb, &ctx, ["/"] as CFArray,
                                          FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 1.0, flags) else {
            streamUnavailable = true
            return
        }
        FSEventStreamSetDispatchQueue(s, q)
        streamUnavailable = !FSEventStreamStart(s)
        stream = s
    }

    /// The current owners and the sizes they observed are one atomic scan.
    func observeScan(_ observations: [FileObservation]) {
        q.async {
            let now = Date()
            self.lastScan = now
            self.writers.removeAll(keepingCapacity: true)
            var sizes: [String: Int64] = [:]
            for item in observations {
                self.writers[item.path, default: []].insert(item.writer)
                sizes[item.path] = item.size
            }
            for (path, size) in sizes {
                self.observeSize(now, path, size, self.writers[path] ?? [])
            }
        }
    }

    /// Raw descriptor API for callers without process-instance metadata.
    func setWriters(_ w: [String: [Int32]]) {
        q.async {
            self.lastScan = Date()
            self.writers = w.mapValues { Set($0.map(FileWriter.init(pid:))) }
        }
    }

    func observe(_ items: [(pid: Int32, path: String, size: Int64)]) {
        q.async {
            let now = Date()
            for item in items {
                let owner = FileWriter(pid: item.pid)
                let candidates = self.writers[item.path] ?? []
                self.observeSize(now, item.path, item.size, candidates.contains(owner) ? candidates : [owner])
            }
        }
    }

    private func observeSize(_ now: Date, _ path: String, _ size: Int64, _ owners: Set<FileWriter>) {
        let delta = sizes.scan(path, size: size, owners: owners, at: now)
        record(now, path, delta, owners: owners, event: false)
    }

    private func record(_ now: Date, _ path: String, _ delta: Int64, owners: Set<FileWriter>, event: Bool) {
        // Metadata churn must not fill the bucket ahead of genuine growth.
        guard delta != 0 else { return }
        if buckets.last.map({ now.timeIntervalSince($0.start) >= 30 }) ?? true {
            buckets.append(Bucket(start: now))
            buckets.removeAll { now.timeIntervalSince($0.start) > window || $0.start > now }
        }
        let i = buckets.count - 1
        let dir = (path as NSString).deletingLastPathComponent
        if buckets[i].folders.count >= bucketLimit && buckets[i].folders[dir] == nil {
            gapUntil = now.addingTimeInterval(window)
            return
        }
        buckets[i].folders[dir, default: Folder()].total.delta += delta
        if event { buckets[i].folders[dir]?.total.events += 1 }
        buckets[i].folders[dir]?.writers.formUnion(owners)
        if owners.count > 1 {
            buckets[i].folders[dir]?.shared += delta
        } else if let writer = owners.first {
            let touch = Touch(writer: writer, path: path)
            if buckets[i].touches.count >= bucketLimit && buckets[i].touches[touch] == nil {
                gapUntil = now.addingTimeInterval(window)
                return
            }
            buckets[i].touches[touch, default: Counter()].delta += delta
            if event { buckets[i].touches[touch]?.events += 1 }
        }
    }

    private func handle(_ paths: [String], _ flags: [FSEventStreamEventFlags]) {
        let now = Date()
        for (path, f) in zip(paths, flags) {
            if f & UInt32(kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagKernelDropped | kFSEventStreamEventFlagUserDropped) != 0 {
                gapUntil = now.addingTimeInterval(window)
                sizes = FileSizeHistory()
            }
            guard f & UInt32(kFSEventStreamEventFlagItemIsFile) != 0,
                  !ignore.contains(where: path.hasPrefix) else { continue }
            var st = stat()
            let exists = lstat(path, &st) == 0
            guard exists || errno == ENOENT else { continue }
            let created = f & UInt32(kFSEventStreamEventFlagItemCreated) != 0
            let change = sizes.event(path, size: exists ? Int64(st.st_size) : nil, created: created, at: now)
            if let first = change.initial {
                record(now, path, first.size, owners: first.owners, event: change.delta == 0)
            }
            let recent = lastScan.map { now.timeIntervalSince($0) < 5 } ?? false
            record(now, path, change.delta, owners: recent ? writers[path] ?? [] : [], event: true)
        }
    }

    func snapshot(includeFiles: Bool = true, _ done: @escaping @MainActor @Sendable (FileSnapshot) -> Void) {
        q.async {
            let now = Date()
            var folders: [String: Folder] = [:]
            var touches: [Touch: Counter] = [:]
            for bucket in self.buckets where now.timeIntervalSince(bucket.start) <= self.window {
                for (path, entry) in bucket.folders {
                    folders[path, default: Folder()].total.delta += entry.total.delta
                    folders[path]?.total.events += entry.total.events
                    folders[path]?.shared += entry.shared
                    folders[path]?.writers.formUnion(entry.writers)
                }
                guard includeFiles else { continue }
                for (touch, counter) in bucket.touches {
                    touches[touch, default: Counter()].delta += counter.delta
                    touches[touch]?.events += counter.events
                }
            }
            var snap = FileSnapshot()
            if self.streamUnavailable {
                snap.status = "File events unavailable. Only open-file scans are shown."
            } else if let until = self.gapUntil, now < until {
                snap.status = "Some file activity is missing from this interval."
            }
            snap.folders = folders.map { path, entry in
                FolderActivity(folder: path, bytes: entry.total.delta, events: entry.total.events,
                               pids: Set(entry.writers.map(\.pid)),
                               writerNames: Set(entry.writers.map(\.name)).sorted(), sharedBytes: entry.shared)
            }.sorted { ($0.bytes, $0.events) > ($1.bytes, $1.events) }
            for (touch, counter) in touches {
                let row = FileTouch(path: touch.path, bytes: counter.delta, events: counter.events)
                snap.byProcess[touch.writer.key, default: []].append(row)
            }
            snap.byProcess = snap.byProcess.mapValues { $0.sorted { ($0.bytes, $0.events) > ($1.bytes, $1.events) } }
            DispatchQueue.main.async { [snap] in done(snap) }
        }
    }
}

import Foundation
import AppKit
import UserNotifications

struct WardenAlert: Identifiable, Codable {
    var id = UUID()
    let date: Date
    let title: String
    let body: String
    var incident: Incident? = nil

    func matches(_ query: String) -> Bool {
        if query.isEmpty || title.localizedCaseInsensitiveContains(query) || body.localizedCaseInsensitiveContains(query) { return true }
        guard let incident else { return false }
        return incident.kind.rawValue.localizedCaseInsensitiveContains(query)
            || incident.subject?.localizedCaseInsensitiveContains(query) == true
            || incident.contributors.contains { $0.path.localizedCaseInsensitiveContains(query) }
            || incident.folders.contains { folder in
                folder.path.localizedCaseInsensitiveContains(query)
                    || folder.writers.contains { $0.localizedCaseInsensitiveContains(query) }
            }
    }
}

struct FreeSample: Codable { let date: Date; let free: Int64 }

enum Keys {
    static let writeAlertGB = "writeAlertGB"
    static let writeWindowMin = "writeWindowMin"
    static let dropAlertGB = "dropAlertGB"
    static let lowFreeGB = "lowFreeGB"
    static let enforce = "enforce"
    static let resolveHosts = "resolveHosts"
    static let uploadAlertGB = "uploadAlertGB"
    static let notifyNewDest = "notifyNewDest"
    static let showFlags = "showFlags"
    static let scale = "scale"

    static func register() {
        UserDefaults.standard.register(defaults: [
            writeAlertGB: 3.0,
            writeWindowMin: 10.0,
            dropAlertGB: 5.0,
            lowFreeGB: 15.0,
            enforce: false,
            resolveHosts: false,
            uploadAlertGB: 1.0,
            notifyNewDest: false,
            showFlags: true,
            scale: 1.0,
            "redactNotifications": true,
        ])
        // macOS reads its undocumented tooltip size once, so tooltips follow the chosen scale from the next launch.
        UserDefaults.standard.register(defaults: ["NSToolTipsFontSize": 11 * Scale.chosen])
    }
}

@MainActor
final class Monitor: ObservableObject {
    #if WARDEN_TESTS
    static let shared = Monitor(preview: true)
    #else
    static let shared = Monitor()
    #endif
    let preview: Bool

    @Published var procs: [Proc] = []
    @Published var cpuTotal: Double = 0
    @Published var memUsed: UInt64 = 0
    @Published var disk = Sampler.Disk()
    @Published var freeHistory: [FreeSample] = []
    @Published var writeRateTotal: Double = 0
    @Published var totals: [String: UInt64] = [:]     // exe path -> bytes written since totalsSince
    @Published var totalsSince = Date()
    @Published var alerts: [WardenAlert] = []
    @Published private(set) var unread = Set<UUID>()
    var unseen: Int { unread.count }
    @Published var alertSearch = ""
    let protectionUnavailable: Bool
    @Published var whitelist: [WLEntry] {
        didSet { if !preview && !protectionUnavailable { WLEntry.save(whitelist) } }
    }
    // network
    @Published var net: [Int32: NetProc] = [:]
    @Published var netRateIn = 0.0
    @Published var netRateOut = 0.0
    @Published var netTotals: [String: NetTotal] = [:]   // exe path -> traffic since networkSince
    @Published var newDests: [NetEvent] = []             // first time an app talked to an address
    // file activity
    @Published var openWrites: [Int32: [OpenFile]] = [:]
    @Published var files = FileSnapshot()
    /// Privacy grants by TCC client; nil = TCC databases unreadable (no Full Disk Access).
    @Published var tccGrants: [String: Set<String>]?
    /// Destructive action awaiting confirmation in the Inspector.
    @Published var confirm: ConfirmRequest?
    /// Processes whose autostart Warden switched off, and those it requests to quit.
    @Published var blocklist: [BlockEntry]
    /// Process shown in the detail view, if any.
    @Published var selectedProcess: Proc?
    @Published var sampleStatus: String?
    @Published var lastSampleAt: Date?
    @Published var networkAvailable = false
    var history = AppHistory()
    /// What the user flagged, newest first.
    @Published var flagged: [UserFlag] = []
    private var flagCache: (sample: Date, context: Flags.Context)?
    /// Shared by every row until the next sample, because building it goes through all processes.
    var flagContext: Flags.Context {
        if let flagCache, flagCache.sample == lastSampleAt { return flagCache.context }
        let context = Flags.Context(procs: procs, net: net, grants: tccGrants)
        if let lastSampleAt { flagCache = (lastSampleAt, context) }
        return context
    }
    @Published var isManagingRules = false
    let ruleSession = RuleSession()

    let memTotal = ProcessInfo.processInfo.physicalMemory
    private let sampler = SamplingWorker()
    private var timer: Timer?
    private var tickCount = 0
    private var sampling = false  // main thread; skip ticks while a sample is still running
    // main-thread state
    var windows: [String: [(Date, UInt64)]] = [:]
    var upWindows: [String: [(Date, UInt64)]] = [:]
    private var netSeeded = false
    private let fs = FSWatcher(ignore: [])
    private var lastAlertAt: [String: Date] = [:]

    /// Test and preview builds use their own bundle ID, so they never touch the real app's data.
    private static let dataName: String = {
        let id = Bundle.main.bundleIdentifier ?? "local.warden.app"
        return id == "local.warden.app" ? "Warden" : id
    }()
    private lazy var supportDir: URL = {
        let d = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(Monitor.dataName, isDirectory: true)
        try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        return d
    }()
    let logURL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/\(Monitor.dataName).log")

    init(preview: Bool = false) {
        self.preview = preview
        let protection = preview ? [] : WLEntry.load()
        protectionUnavailable = protection == nil
        whitelist = protection ?? []
        blocklist = preview ? [] : BlockEntry.load()
        guard !preview else { return }
        loadState()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        timer?.tolerance = 0.3
        fs.start()
        tick()
        observeLaunches()
    }

    // MARK: sampling

    private func tick() {
        guard !sampling else { return }
        sampling = true
        tickCount += 1
        let tick = tickCount
        let inspect = selectedProcess?.key
        Task(priority: .utility) {
            defer { sampling = false }
            guard let frame = await sampler.read(tick: tick, inspect: inspect, watcher: fs) else {
                history.markGap()
                sampleStatus = "Process list unavailable. Showing the last good sample."
                return
            }
            // observeScan has already queued the latest file sizes. Wait for that
            // queue before freezing evidence, including bursts between UI refreshes.
            let includeFiles = inspect != nil
            let refresh = inspectorVisible && inspectorTab == .disk && tick % 5 == 1
            if includeFiles || refresh || frame.disk != nil || needsWriteEvidence(frame.deltas, at: frame.date) {
                files = await withCheckedContinuation { continuation in
                    fs.snapshot(includeFiles: includeFiles) { continuation.resume(returning: $0) }
                }
            }
            publish(frame, tick: tick)
        }
    }

    private func needsWriteEvidence(_ changes: [CounterChange], at now: Date) -> Bool {
        let limit = UserDefaults.standard.double(forKey: Keys.writeAlertGB) * 1e9
        guard limit > 0 else { return false }
        // This is an upper bound. The alert calculation below applies the exact
        // configured interval. Skip folder aggregation for quiet samples.
        var incoming: [String: UInt64] = [:]
        for c in changes { incoming[c.path, default: 0] += c.first }
        return incoming.contains { path, bytes in
            if let last = lastAlertAt["write:" + path], (0..<1800).contains(now.timeIntervalSince(last)) { return false }
            let upper = windows[path]?.reduce(bytes) { $0 + $1.1 } ?? bytes
            return Double(upper) >= limit
        }
    }

    private func publish(_ frame: Reading, tick: Int) {
        let now = frame.date
        lastSampleAt = now
        sampleStatus = frame.status
        procs = frame.list
        enforceBlocks(frame.list)
        cpuTotal = frame.cpu
        memUsed = frame.mem
        writeRateTotal = frame.rateTotal
        openWrites = frame.open
        if tick % 30 == 1 { tccGrants = frame.grants }
        networkAvailable = frame.networkAvailable
        net = frame.net
        netRateIn = frame.netIn
        netRateOut = frame.netOut
        history.record(frame.list, network: frame.net, networkAvailable: frame.networkAvailable, at: now)
        if let disk = frame.disk { appendDisk(disk, at: now) }
        account(changes: frame.deltas, at: now)
        if frame.networkAvailable { accountNet(changes: frame.netDeltas, frame.dests, at: now) }
        if let disk = frame.disk { recordDisk(disk, at: now) }
        if tick % 30 == 0 { saveState() }
    }

    // MARK: Accounting and alert evidence

    @Published var networkSince = Date()
    @Published var mutes: [String: Date] = [:]
    @Published var storageError: String?
    @Published var inspectorTab: Tab = .live
    @Published var selectedAlertID: UUID?
    @Published var inspectorVisible = false
    var diskTotalsSince: Date { totalsSince }
    private var destinations = DestinationBook()
    private let storage = DispatchQueue(label: "warden.storage", qos: .utility)
    private var diskReset: Date?
    private var networkReset: Date?
    private var monitoringSince = Date()
    private var accountingTime: Date?

    /// Ordered, rolling windows cannot span a wall-clock rollback. Preserve
    /// cumulative totals and saved incidents, then start a new alert interval.
    private func advanceClock(to now: Date) {
        defer { accountingTime = now }
        guard let last = accountingTime, now < last else { return }
        windows.removeAll()
        upWindows.removeAll()
        lastAlertAt.removeAll()
        freeHistory.removeAll { $0.date > now }
        monitoringSince = now
        if let reset = diskReset, reset > now { diskReset = now }
        if let reset = networkReset, reset > now { networkReset = now }
        if totalsSince > now { totalsSince = now }
        if networkSince > now { networkSince = now }
    }

    func account(_ deltas: [String: UInt64], at now: Date) {
        account(changes: deltas.map { CounterChange(path: $0.key, start: now, first: $0.value) }, at: now)
    }

    func account(changes: [CounterChange], at now: Date) {
        advanceClock(to: now)
        let d = UserDefaults.standard
        let threshold = d.double(forKey: Keys.writeAlertGB) * 1e9
        let window = d.double(forKey: Keys.writeWindowMin) * 60
        let start = now.addingTimeInterval(-window)
        var deltas: [String: UInt64] = [:]
        for change in changes {
            // A reset changes totals only. Keep the whole interval for alerts.
            if change.countsTowardTotals(after: diskReset, at: now) {
                totals[change.path, default: 0] += change.first
            }
            deltas[change.path, default: 0] += change.first
        }
        for (path, bytes) in deltas {
            windows[path, default: []].append((now, bytes))
        }
        // Keep enough data for a ten-minute free-space incident even with shorter write alerts.
        let cutoff = now.addingTimeInterval(-max(600, window))
        for (path, samples) in windows {
            let kept = samples.drop(while: { $0.0 <= cutoff })
            if kept.isEmpty { windows[path] = nil; continue }
            if kept.count != samples.count { windows[path] = Array(kept) }
            guard threshold > 0, deltas[path] != nil else { continue }
            let sum = kept.lazy.filter { $0.0 > start }.reduce(UInt64(0)) { $0 + $1.1 }
            if Double(sum) >= threshold, cooledDown("write:" + path, 1800, at: now) {
                let evidence = incident(.write, from: max(start, monitoringSince), to: now, subject: path)
                raise("\((path as NSString).lastPathComponent) wrote \(Fmt.bytes(sum)) within \(Int(window / 60)) min",
                      "\(path) · Physical writes across this executable’s processes.", incident: evidence)
            }
        }
    }

    @discardableResult
    func appendDisk(_ disk: Sampler.Disk, at now: Date) -> Bool {
        guard disk.total > 0, disk.free >= 0 else { return false }
        advanceClock(to: now)
        if let last = freeHistory.last, last.date == now {
            if last.free == disk.free && self.disk.total == disk.total { return true }
            freeHistory.removeLast()
        }
        self.disk = disk
        freeHistory.append(FreeSample(date: now, free: disk.free))
        freeHistory.removeAll { now.timeIntervalSince($0.date) > 86400 || $0.date > now }
        return true
    }

    func recordDisk(_ disk: Sampler.Disk, at now: Date) {
        guard appendDisk(disk, at: now) else { return }
        let d = UserDefaults.standard
        let dropGB = d.double(forKey: Keys.dropAlertGB)
        let start = max(monitoringSince, now.addingTimeInterval(-600))
        // Anchor evidence at the most recent peak, even if an earlier reading was lower.
        if dropGB > 0, let old = freeHistory.reversed().prefix(while: { $0.date >= start }).max(by: { $0.free < $1.free }) {
            let drop = old.free - disk.free
            if Double(drop) >= dropGB * 1e9, cooledDown("drop", 900, at: now) {
                let evidence = incident(.drop, from: old.date, to: now)
                let top = evidence.contributors.prefix(3).map { "\(($0.path as NSString).lastPathComponent) \(Fmt.bytes($0.bytes))" }
                raise("Free space dropped \(Fmt.bytes(drop)) within 10 min",
                      "Now \(Fmt.bytes(disk.free)) free." + (top.isEmpty ? "" : " Recent writes by " + top.joined(separator: ", ")),
                      incident: evidence)
            }
        }
        let lowGB = d.double(forKey: Keys.lowFreeGB)
        if lowGB > 0, Double(disk.free) < lowGB * 1e9, cooledDown("low", 3600, at: now) {
            raise("Disk almost full", "Only \(Fmt.bytes(disk.free)) free.", incident: incident(.low, from: start, to: now))
        }
    }

    func accountNet(_ deltas: [String: (UInt64, UInt64)], _ dests: [NetEvent], at now: Date) {
        accountNet(changes: deltas.map { CounterChange(path: $0.key, start: now, first: $0.value.0, second: $0.value.1) },
                   dests, at: now)
    }

    func accountNet(changes: [CounterChange], _ dests: [NetEvent], at now: Date) {
        advanceClock(to: now)
        let d = UserDefaults.standard
        let threshold = d.double(forKey: Keys.uploadAlertGB) * 1e9
        let window = d.double(forKey: Keys.writeWindowMin) * 60
        let start = now.addingTimeInterval(-window)
        var uploads: [String: UInt64] = [:]
        for change in changes {
            if change.countsTowardTotals(after: networkReset, at: now) {
                netTotals[change.path, default: NetTotal()].bytesIn += change.first
                netTotals[change.path, default: NetTotal()].bytesOut += change.second
            }
            if change.second > 0 { uploads[change.path, default: 0] += change.second }
        }
        for (path, bytes) in uploads {
            upWindows[path, default: []].append((now, bytes))
        }
        for (path, samples) in upWindows {
            let kept = samples.drop(while: { $0.0 <= start })
            if kept.isEmpty { upWindows[path] = nil; continue }
            if kept.count != samples.count { upWindows[path] = Array(kept) }
            guard threshold > 0, uploads[path] != nil else { continue }
            let sum = kept.reduce(UInt64(0)) { $0 + $1.1 }
            if Double(sum) >= threshold, cooledDown("up:" + path, 1800, at: now) {
                raise("\((path as NSString).lastPathComponent) uploaded \(Fmt.bytes(sum)) within \(Int(window / 60)) min",
                      path, incident: incident(.upload, from: max(start, monitoringSince), to: now, subject: path))
            }
        }
        let seeding = !netSeeded && destinations.isEmpty
        netSeeded = true
        let notify = d.bool(forKey: Keys.notifyNewDest)
        let resolve = d.bool(forKey: Keys.resolveHosts)
        for e in dests {
            if resolve { HostResolver.shared.request(e.ip) }
            guard destinations.insert(e.path, e.ip, at: now), !seeding else { continue }
            newDests.insert(e, at: 0)
            if notify, cooledDown("dest:" + e.path, 60, at: now) {
                let host = resolve ? (HostResolver.shared.name(e.ip) ?? e.ip) : e.ip
                raise("\((e.path as NSString).lastPathComponent) → \(host)",
                      "New destination \(e.ip):\(e.port) (\(e.proto)). \(e.path)",
                      incident: incident(.destination, from: now, to: now, subject: e.path))
            }
        }
        if newDests.count > 500 { newDests.removeLast(newDests.count - 500) }
    }

    // MARK: alerts

    func acknowledge(_ ids: [UUID]) {
        guard !unread.isDisjoint(with: ids) else { return }
        unread.subtract(ids)
        saveState()
    }

    private func cooledDown(_ key: String, _ secs: TimeInterval, at now: Date) -> Bool {
        if let t = lastAlertAt[key], now.timeIntervalSince(t) < secs { return false }
        lastAlertAt[key] = now
        return true
    }

    func raise(_ title: String, _ body: String, notify: Bool = true, incident: Incident? = nil) {
        let title = Fmt.clean(title), body = Fmt.clean(body)
        let a = WardenAlert(date: incident?.end ?? Date(), title: title, body: body, incident: incident)
        alerts.insert(a, at: 0)
        unread.insert(a.id)
        if alerts.count > 300 {
            alerts = retained(alerts)
            unread.formIntersection(alerts.map(\.id))
        }
        guard !preview else { return }
        let url = logURL
        storage.async { Self.log("\(a.date.ISO8601Format())  \(title) — \(body)", to: url) }
        saveState()
        guard notify else { return }
        if let kind = incident?.kind, muted(kind) { return }
        let c = UNMutableNotificationContent()
        let redact = UserDefaults.standard.bool(forKey: "redactNotifications")
        c.title = redact ? "Warden · " + (incident?.kind.rawValue ?? "Alert") : "Warden · " + title
        c.body = redact ? "Open Warden to inspect this alert." : body
        c.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: a.id.uuidString, content: c, trigger: nil))
    }

    /// The newest 300, plus older ones the user flagged.
    private func retained(_ list: [WardenAlert]) -> [WardenAlert] {
        list.enumerated().filter { $0.offset < 300 || isFlagged(.alert($0.element)) }.map(\.element)
    }

    /// For rules acting on their own. Something that keeps relaunching gets one alert per outcome
    /// every ten minutes, so it can't push saved incidents off the list.
    func raiseOnce(_ title: String, _ body: String, rule: String) {
        if cooledDown("rule:\(rule):\(title)", 600, at: Date()) { raise(title, body, notify: false) }
    }

    func muted(_ kind: Incident.Kind) -> Bool { (mutes[kind.rawValue] ?? .distantPast) > Date() }

    func mute(_ kind: Incident.Kind, seconds: TimeInterval?) {
        mutes[kind.rawValue] = seconds.map { Date().addingTimeInterval($0) }
        saveState()
    }

    nonisolated static func log(_ line: String, to logURL: URL) {
        // A URL caches its resource values, and off the main thread nothing clears them.
        let size = (try? FileManager.default.attributesOfItem(atPath: logURL.path))?[.size] as? Int ?? 0
        if size > 5 << 20 {
            let old = logURL.appendingPathExtension("1")
            try? FileManager.default.removeItem(at: old)
            try? FileManager.default.moveItem(at: logURL, to: old)
        }
        let data = Data((line + "\n").utf8)
        if let h = try? FileHandle(forWritingTo: logURL) {
            defer { try? h.close() }
            do { try h.seekToEnd(); try h.write(contentsOf: data) } catch { return }
        } else {
            try? data.write(to: logURL)
        }
    }

    func clearLog() {
        guard !preview else { return }
        let url = logURL
        storage.async {
            for file in [url, url.appendingPathExtension("1")] where FileManager.default.fileExists(atPath: file.path) {
                do { try FileManager.default.removeItem(at: file) }
                catch { DispatchQueue.main.async { self.storageError = error.localizedDescription } }
            }
        }
    }

    // MARK: persistence

    struct Saved: Codable {
        var totals: [String: UInt64]
        var since: Date
        var alerts: [WardenAlert]
        var netTotals: [String: NetTotal]?
        var knownDests: [String: [String]]? // 0.2
        var newDests: [NetEvent]?
        var destinations: DestinationBook?
        var freeHistory: [FreeSample]?
        var networkSince: Date?
        var mutes: [String: Date]?
        var unseen: Int?
        var unread: Set<UUID>?
        var version: Int?
        var flagged: [UserFlag]?
    }

    private func loadState() {
        let url = supportDir.appendingPathComponent("state.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return }
        do {
            let s = try JSONDecoder().decode(Saved.self, from: Data(contentsOf: url))
            restore(s)
        } catch {
            // Preserve an unreadable checkpoint instead of silently overwriting it.
            storageError = "Could not read the previous history. " + error.localizedDescription
            try? FileManager.default.moveItem(at: url, to: url.appendingPathExtension(UUID().uuidString))
        }
    }

    func restore(_ s: Saved) {
        totals = s.totals
        totalsSince = s.since
        networkSince = s.networkSince ?? s.since
        flagged = s.flagged ?? []
        alerts = retained(s.alerts)
        netTotals = s.netTotals ?? [:]
        destinations = s.destinations ?? DestinationBook(legacy: s.knownDests ?? [:])
        newDests = s.newDests ?? []
        mutes = (s.mutes ?? [:]).filter { $0.value > Date() }
        let legacyUnread = alerts.prefix(max(0, s.unseen ?? 0)).map(\.id)
        unread = (s.unread ?? Set(legacyUnread)).intersection(alerts.map(\.id))
        freeHistory = (s.freeHistory ?? []).filter { (0...86400).contains(-$0.date.timeIntervalSinceNow) }
    }

    func checkpoint() -> Saved {
        if totals.count > 500 {
            totals = Dictionary(uniqueKeysWithValues: totals.sorted { $0.value > $1.value }.prefix(500).map { ($0.key, $0.value) })
        }
        if netTotals.count > 500 {
            let ranked = netTotals.sorted { $0.value.bytesIn + $0.value.bytesOut > $1.value.bytesIn + $1.value.bytesOut }
            netTotals = Dictionary(uniqueKeysWithValues: ranked.prefix(500).map { ($0.key, $0.value) })
        }
        return Saved(totals: totals, since: totalsSince, alerts: alerts, netTotals: netTotals,
                     newDests: newDests, destinations: destinations, freeHistory: freeHistory,
                     networkSince: networkSince, mutes: mutes, unseen: unseen, unread: unread, version: 3, flagged: flagged)
    }

    private var savePending = false
    private var saveFailed = false

    func saveState(flush: Bool = false) {
        guard !preview else { return }
        if flush {
            savePending = false
            enqueueSave()
            storage.sync {}
            return
        }
        // A single sample may raise several alerts. Write only the latest state.
        guard !savePending else { return }
        savePending = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { [weak self] in
            guard let self, self.savePending else { return }
            self.savePending = false
            self.enqueueSave()
        }
    }

    private func enqueueSave() {
        let snapshot = checkpoint()
        let url = supportDir.appendingPathComponent("state.json")
        storage.async {
            do {
                try JSONEncoder().encode(snapshot).write(to: url, options: .atomic)
                DispatchQueue.main.async {
                    if self.saveFailed { self.saveFailed = false; self.storageError = nil }
                }
            } catch {
                DispatchQueue.main.async {
                    self.saveFailed = true
                    self.storageError = "Couldn’t save history. " + error.localizedDescription
                }
            }
        }
    }

    func resetDiskTotals() {
        totals = [:]
        totalsSince = Date()
        diskReset = totalsSince
        saveState()
    }

    func resetNetworkTotals() {
        netTotals = [:]
        networkSince = Date()
        networkReset = networkSince
        saveState()
    }

    func clearAlerts() {
        selectedAlertID = nil
        alertSearch = ""
        alerts.removeAll { !isFlagged(.alert($0)) }
        unread.removeAll()
        saveState()
    }

    /// Executables seen talking to an external address.
    func apps(contacting ip: String) -> [String] { destinations.apps(contacting: ip) }

    func forgetDestinations() {
        destinations = DestinationBook()
        netSeeded = false
        newDests = []
        saveState()
    }
}

import Foundation
import SQLite3

/// A reason to look twice at a process. Heuristics, not verdicts: each carries its explanation.
struct Flag: Hashable, Identifiable {
    enum Kind: Int { case user, suspicious, bloat, permission }
    let kind: Kind
    let label: String
    let why: String
    /// Shown beside the app and picked by Select flagged. The others only appear in process details.
    var counts = true
    var id: String { label }
}

/// Something the user flagged, kept until they remove the flag.
// ponytail: follows a path, so an app that moves or updates into a new folder needs flagging again.
// Match by bundle ID and team like WLEntry if that gets annoying.
struct UserFlag: Codable, Identifiable {
    enum Kind: String, Codable { case path, address, alert }
    let kind: Kind
    let value: String  // path, IP address or alert ID
    var date = Date()
    var id: String { "\(kind.rawValue):\(value)" }
    var name: String {
        switch kind {
        case .path: (value as NSString).lastPathComponent
        case .address: value
        case .alert: "this alert"
        }
    }

    /// An app and its helpers share one flag, whichever executable it's set from.
    static func app(_ path: String) -> UserFlag { .init(kind: .path, value: Proc.bundle(of: path) ?? path) }
    static func file(_ path: String) -> UserFlag { .init(kind: .path, value: path) }
    static func address(_ ip: String) -> UserFlag { .init(kind: .address, value: ip) }
    static func alert(_ alert: WardenAlert) -> UserFlag { .init(kind: .alert, value: alert.id.uuidString) }
}

extension Monitor {
    func isFlagged(_ item: UserFlag) -> Bool {
        flagged.contains { $0.kind == item.kind && $0.value == item.value }
    }

    func toggleFlag(_ item: UserFlag) {
        if isFlagged(item) { flagged.removeAll { $0.id == item.id } } else { flagged.insert(item, at: 0) }
        saveState()
    }

    /// The user's flag, then everything Warden notices about the process.
    func flags(_ p: Proc) -> [Flag] {
        let own = Flag(kind: .user, label: "Flagged by you", why: "You flagged this app and its helpers.")
        return (isFlagged(.app(p.path)) ? [own] : []) + Flags.of(p, flagContext)
    }

    /// Warden's flags to show beside an app outside its details, without repeating what its helpers share.
    /// macOS's own processes are left out: its updaters and helpers would bury the rest.
    func attention(_ processes: [Proc]) -> [Flag] {
        var seen = Set<String>()
        return processes.filter { !Killer.isSystem($0) }.flatMap { Flags.of($0, flagContext) }
            .filter { $0.counts && seen.insert($0.label).inserted }
    }
}

enum Flags {
    /// What Warden looks for. Settings chooses which of these count as flags.
    enum Rule: String, CaseIterable {
        case deleted = "Deleted executables"
        case unsigned = "Unsigned apps and executables"
        case location = "Programs in temporary, cache, shared or Downloads folders"
        case hidden = "Programs in hidden folders"
        case helper = "Helpers of closed apps"
        case updater = "Updaters"
        case quiet = "Quiet processes started over 3 days ago"
        case root = "Processes running as root"
        case listener = "Processes accepting network connections"
        case grant = "Apps with privacy permissions"

        var kind: Flag.Kind {
            switch self {
            case .deleted, .unsigned, .location, .hidden: .suspicious
            case .helper, .updater, .quiet: .bloat
            case .root, .listener, .grant: .permission
            }
        }
        var key: String { "flag.\(self)" }
        /// Permissions are normal for many apps, so flagging them is opt-in.
        var byDefault: Bool { kind != .permission }
        var isOn: Bool { UserDefaults.standard.object(forKey: key) as? Bool ?? byDefault }
    }

    /// Everything the rules need beyond the process itself, built once per refresh.
    struct Context {
        var mainRunning: Set<String> = []        // bundle paths whose main executable is running
        var grants: [String: Set<String>] = [:]  // TCC client (bundle ID or path) -> permission names
        var net: [Int32: NetProc] = [:]
        let rules = Set(Rule.allCases.filter(\.isOn))

        init(procs: [Proc], net: [Int32: NetProc], grants: [String: Set<String>]?) {
            for p in procs {
                if let b = p.bundlePath, Sampler.mainExecutable(b) == p.path { mainRunning.insert(b) }
            }
            self.net = net
            self.grants = grants ?? [:]
        }
    }

    static let idleAfter: TimeInterval = 3 * 86400
    private static let home = FileManager.default.homeDirectoryForCurrentUser.path
    private static let oddPlaces: [(String, String)] = [
        ("/tmp/", "temp folder"), ("/private/tmp/", "temp folder"), ("/private/var/folders/", "temp folder"),
        ("/var/folders/", "temp folder"), ("/Users/Shared/", "/Users/Shared"),
        (home + "/Downloads/", "Downloads"), (home + "/Library/Caches/", "a cache folder"),
    ]
    private static let startFormat: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "EEE MMM d HH:mm:ss yyyy"
        return f
    }()

    static func started(_ p: Proc) -> Date? { startFormat.date(from: p.start) }

    static func of(_ p: Proc, _ ctx: Context) -> [Flag] {
        var f: [Flag] = []
        let n = ctx.net[p.pid]
        func add(_ rule: Rule, _ label: String, _ why: String) {
            f.append(Flag(kind: rule.kind, label: label, why: why, counts: ctx.rules.contains(rule)))
        }

        // suspicious
        if p.exeMissing {
            add(.deleted, "Binary deleted",
                "Its executable no longer exists on disk: an old version still running after an update, or something that removed itself.")
        }
        if p.signed == false {
            add(.unsigned, "Unsigned",
                "No valid signature from an Apple-issued certificate. Normal for things you built or got via Homebrew/pip; worth a look if you don't recognise it.")
        }
        if let place = oddPlaces.first(where: { p.path.hasPrefix($0.0) })?.1 {
            add(.location, "Runs from \(place)", "Installed apps rarely run from \(place); malware and leftover installers often do.")
        }
        if p.path.split(separator: "/").dropLast().contains(where: { $0.hasPrefix(".") }) {
            add(.hidden, "Hidden folder",
                "Runs from a hidden folder. Common for developer tools (~/.cargo, ~/.local), also a classic hiding spot.")
        }

        // bloat / forgotten
        if let b = p.bundlePath, let main = Sampler.mainExecutable(b), main != p.path, !ctx.mainRunning.contains(b) {
            let app = ((b as NSString).lastPathComponent as NSString).deletingPathExtension
            add(.helper, "\(app) isn't open", "A helper from \(app) keeps running although the app itself is closed.")
        }
        if p.name.lowercased().contains("update") {
            add(.updater, "Updater", "Background updater. Usually safe to quit; the app restarts it when needed.")
        }
        // Reading the start date is the slow part, so it comes last.
        if p.cpu < 0.1, p.written != nil, p.writeRate == 0, let n, n.conns.isEmpty, n.rateIn == 0, n.rateOut == 0,
           let s = started(p), Date().timeIntervalSince(s) > idleAfter {
            add(.quiet, "Quiet now",
                "Started \(s.formatted(date: .abbreviated, time: .omitted)). Low CPU and no measured writes or traffic in the latest sample.")
        }

        // permissions
        if p.uid == 0 {
            add(.root, "Root", "Runs with full administrator rights.")
        }
        if let ports = n?.listens, !ports.isEmpty {
            add(.listener, "Listens on :" + ports.prefix(3).joined(separator: ", :"),
                "Accepts incoming connections from other machines on the network.")
        }
        let granted = (p.bundleID.flatMap { ctx.grants[$0] } ?? []).union(ctx.grants[p.path] ?? [])
        for g in granted.sorted() {
            add(.grant, g, TCC.explain[g] ?? "Granted in Privacy & Security.")
        }
        return f
    }
}

/// Reads macOS privacy grants (Full Disk Access, Accessibility, …) from the TCC databases.
/// Both need Full Disk Access to read; without it this returns nil.
enum TCC {
    static let names: [String: String] = [
        "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
        "kTCCServiceAccessibility": "Accessibility",
        "kTCCServiceScreenCapture": "Screen Recording",
        "kTCCServiceListenEvent": "Input Monitoring",
        "kTCCServicePostEvent": "Can send input",
        "kTCCServiceCamera": "Camera",
        "kTCCServiceMicrophone": "Microphone",
        "kTCCServiceEndpointSecurityClient": "Endpoint Security",
    ]
    static let explain: [String: String] = [
        "Full Disk Access": "Can read every file, including mail, messages and other apps' data.",
        "Accessibility": "Can control your Mac: read the screen's UI and click or type in any app.",
        "Screen Recording": "Can see everything on screen.",
        "Input Monitoring": "Can see every keystroke, in every app.",
        "Can send input": "Can type and click as if it were you.",
        "Camera": "Allowed to use the camera.",
        "Microphone": "Allowed to use the microphone.",
        "Endpoint Security": "Can watch every process and file operation on the system.",
    ]
    static let databases = [
        "/Library/Application Support/com.apple.TCC/TCC.db",
        FileManager.default.homeDirectoryForCurrentUser.path + "/Library/Application Support/com.apple.TCC/TCC.db",
    ]

    static func grants(_ paths: [String] = databases) -> [String: Set<String>]? {
        var res: [String: Set<String>] = [:]
        var readable = false
        for path in paths {
            var db: OpaquePointer?
            // immutable=1: read-only snapshot, no -shm/-wal writes into a database we don't own.
            let uri = "file:" + (path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? path) + "?immutable=1"
            defer { sqlite3_close(db) }
            guard sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_URI, nil) == SQLITE_OK else { continue }
            var st: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT service, client FROM access WHERE auth_value >= 2", -1, &st, nil) == SQLITE_OK else { continue }
            defer { sqlite3_finalize(st) }
            readable = true
            while sqlite3_step(st) == SQLITE_ROW {
                guard let s = sqlite3_column_text(st, 0), let c = sqlite3_column_text(st, 1),
                      let name = names[String(cString: s)] else { continue }
                res[String(cString: c), default: []].insert(name)
            }
        }
        return readable ? res : nil
    }
}

import Foundation
import AppKit

enum Killer {
    /// Apple binaries. launchd respawns most of these instantly, and killing the rest
    /// breaks the session, so they're never purge candidates. /usr/local is Homebrew, not Apple.
    static let systemPrefixes = ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/",
                                 "/private/var/db/", "/Library/Developer/CommandLineTools/",
                                 "/Library/SystemExtensions/"]  // drivers managed by sysextd

    static func isSystem(_ p: Proc) -> Bool {
        if p.pid <= 1 || p.pid == getpid() { return true }
        if p.path.hasPrefix("/usr/local/") { return false }
        return systemPrefixes.contains(where: p.path.hasPrefix)
    }

    static func matches(_ p: Proc, _ whitelist: [WLEntry]) -> Bool {
        whitelist.contains { $0.matches(p) }
    }

    enum Group: String, CaseIterable {
        case apps = "Apps"
        case background = "Background (yours)"
        case privileged = "Root / other users — asks for password"
    }

    enum Eligibility: String {
        case eligible = "Would request a quit"
        case system = "System or Warden"
        case protected = "Protected by rule"
        case ancestor = "Protected by parent"
        case pending = "Pending verification"
        case unknown = "Incomplete identity"
    }

    /// One policy for manual selection and automated changes. OS ancestry alone does
    /// not protect a process (most apps descend from launchd).
    static func eligibility(_ procs: [Proc], whitelist: [WLEntry]) -> [Int32: Eligibility] {
        let byPid = Dictionary(procs.map { ($0.pid, $0) }, uniquingKeysWith: { a, _ in a })
        var decisions: [Int32: Eligibility] = [:]
        func inherited(_ pid: Int32, depth: Int = 0) -> Eligibility {
            if pid <= 1 { return .eligible }
            if let cached = decisions[pid] { return cached }
            guard depth < 64, let p = byPid[pid] else { return .unknown }
            let result: Eligibility
            if p.verifying { result = .pending }
            else if p.pid == getpid() || matches(p, whitelist) { result = .protected }
            else if p.start.isEmpty || !p.path.hasPrefix("/") { result = .unknown }
            else {
                let parent = inherited(p.ppid, depth: depth + 1)
                result = parent == .protected ? .ancestor : parent
            }
            decisions[pid] = result
            return result
        }
        for p in procs { _ = inherited(p.pid) }
        for p in procs where isSystem(p) { decisions[p.pid] = .system }
        return decisions
    }

    static func isEligible(_ p: Proc, in procs: [Proc], whitelist: [WLEntry]) -> Bool {
        procs.contains { $0.key == p.key } &&
            eligibility(procs, whitelist: whitelist)[p.pid] == .eligible
    }

    static func blocked(_ procs: [Proc], _ entries: [BlockEntry], whitelist: [WLEntry]) -> [Proc] {
        let active = entries.filter(\.killOnSight)
        guard !active.isEmpty else { return [] }
        let status = eligibility(procs, whitelist: whitelist)
        return procs.filter { p in status[p.pid] == .eligible && active.contains { $0.matches(p) } }
    }

    /// Keys of candidates whose name or path matches `pattern` (case-insensitive; ^ and $ work
    /// per line, so "^/Applications/" anchors to the path); nil if the pattern is invalid.
    static func select(_ pattern: String, in cands: [Candidate]) -> Set<String>? {
        guard let re = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive, .anchorsMatchLines]) else { return nil }
        return Set(cands.filter { c in
            let s = c.proc.displayName + "\n" + c.proc.path
            return re.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil
        }.map(\.id))
    }

    struct Candidate: Identifiable {
        let proc: Proc
        let group: Group
        var id: String { proc.key }
    }

    static func guiAppPids() -> Set<Int32> {
        Set(NSWorkspace.shared.runningApplications.filter { $0.activationPolicy == .regular }.map(\.processIdentifier))
    }

    /// Everything that would die on a purge: not system, not whitelisted, and not a
    /// descendant of anything whitelisted (so whitelisted apps keep their children).
    /// `guiApps` comes from guiAppPids(), fetched on the main thread.
    static func candidates(_ procs: [Proc], whitelist: [WLEntry], guiApps: Set<Int32>) -> [Candidate] {
        let status = eligibility(procs, whitelist: whitelist)
        let me = getuid()
        return procs.compactMap { p in
            guard status[p.pid] == .eligible else { return nil }
            let g: Group = p.uid != me ? .privileged : guiApps.contains(p.pid) ? .apps : .background
            return Candidate(proc: p, group: g)
        }
    }

    enum Origin {
        case manual, purge
        case stopAutostart(saved: BlockEntry?)
        case block(id: String)
        case enforce(session: UUID)

        var label: String? {
            switch self {
            case .manual: nil
            case .purge: "Process review"
            case .stopAutostart: "Stop autostart"
            case .block: "Block"
            case .enforce: "Enforce"
            }
        }

        var permitsForce: Bool {
            switch self {
            case .manual, .purge: true
            default: false
            }
        }

        /// A manual, individual request has an explicit confirmation. All other
        /// requests must still be covered by the current policy after the lookup.
        func permitted(_ targets: [Proc], in snapshot: [Proc], whitelist: [WLEntry],
                       blocks: [BlockEntry], enforceSession: UUID?) -> Set<String> {
            if case .manual = self { return Set(targets.map(\.key)) }
            let status = Killer.eligibility(snapshot, whitelist: whitelist)
            let current = Dictionary(snapshot.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })
            return Set(targets.compactMap { target -> String? in
                guard let p = current[target.pid], p.key == target.key, p.uid == target.uid,
                      status[p.pid] == .eligible else { return nil }
                switch self {
                case .manual, .purge: break
                case .stopAutostart(let saved):
                    if let saved, !blocks.contains(saved) { return nil }
                case .block(let id):
                    guard p.uid == getuid(),
                          blocks.contains(where: { $0.id == id && $0.killOnSight && $0.matches(p) }) else { return nil }
                case .enforce(let session):
                    guard session == enforceSession, p.uid == getuid(),
                          !blocks.contains(where: { $0.killOnSight && $0.matches(p) }) else { return nil }
                }
                return target.key
            })
        }
    }

    /// The slow ps lookup checks the original snapshot. A quick kernel check right
    /// before delivery also catches exit, exec or PID reuse while waiting for main.
    private struct Marker: Equatable {
        let start: UInt64
        let path: String

        static func read(_ p: Proc) -> Marker? {
            var info = proc_bsdinfo()
            let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
            guard proc_pidinfo(p.pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
                  info.pbi_uid == p.uid, let path = Sampler.pidPath(p.pid) else { return nil }
            return Marker(start: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec, path: path)
        }
    }

    typealias Identities = [Int32: (start: String, path: String)]

    static func verified(_ targets: [Proc], against identities: Identities) -> [Proc] {
        targets.filter { p in
            p.pid > 1 && p.pid != getpid() && !p.start.isEmpty &&
                identities[p.pid].map { $0.start == p.start && $0.path == p.path } == true
        }
    }

    private struct Probe {
        let live: [Proc]
        let markers: [String: Marker]

        init(_ targets: [Proc]) {
            var markers: [String: Marker] = [:]
            for p in targets where p.uid == getuid() { markers[p.key] = Marker.read(p) }
            self.markers = markers
            live = verified(targets, against: Sampler.identities(targets.map(\.pid)))
        }
    }

    enum Result { case requested, refused, changed }

    struct Delivery {
        var requested: [Proc] = []
        var refused: [Proc] = []
        var cancelled: [Proc] = []
        var privileged: [Proc] = []
        var changed: [Proc] = []
    }

    /// The callback is the sole local signal path. Report refusals without retrying
    /// or escalating a normal quit, even when the process remains alive.
    static func deliver(_ live: [Proc], allowed: Set<String>, force: Bool, origin: Origin,
                        send: (Proc, Bool) -> Result) -> Delivery {
        var delivery = Delivery()
        for p in live {
            guard allowed.contains(p.key) else { delivery.cancelled.append(p); continue }
            guard p.uid == getuid() else { delivery.privileged.append(p); continue }
            switch send(p, force && origin.permitsForce) {
            case .requested: delivery.requested.append(p)
            case .refused: delivery.refused.append(p)
            case .changed: delivery.changed.append(p)
            }
        }
        return delivery
    }

    @MainActor
    static func kill(_ targets: [Proc], force: Bool, origin: Origin = .manual) {
        guard !targets.isEmpty else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let probe = Probe(targets)
            DispatchQueue.main.async { complete(targets, probe: probe, force: force, origin: origin) }
        }
    }

    @MainActor
    private static func complete(_ targets: [Proc], probe: Probe, force: Bool, origin: Origin) {
        let mon = Monitor.shared
        let session = UserDefaults.standard.bool(forKey: Keys.enforce) ? mon.ruleSession.enforcementID : nil
        let allowed = origin.permitted(probe.live, in: mon.procs, whitelist: mon.whitelist,
                                       blocks: mon.blocklist, enforceSession: session)
        var delivery = deliver(probe.live, allowed: allowed, force: force, origin: origin) { p, force in
            let app = NSRunningApplication(processIdentifier: p.pid)
            if case .enforce = origin, app?.activationPolicy != .regular { return .changed }
            guard let marker = probe.markers[p.key], marker == Marker.read(p) else { return .changed }
            let accepted: Bool
            if let app, app.activationPolicy != .prohibited {
                accepted = force ? app.forceTerminate() : app.terminate()
            } else {
                accepted = Darwin.kill(p.pid, force ? SIGKILL : SIGTERM) == 0
            }
            return accepted ? .requested : .refused
        }
        let privileged = delivery.privileged
        if !privileged.isEmpty {
            if let error = killPrivileged(privileged, force: force && origin.permitsForce) {
                mon.raise("Administrator request incomplete", error + " · " + names(privileged), notify: false)
            } else {
                delivery.requested += privileged
            }
        }
        if !delivery.refused.isEmpty {
            mon.raise("Quit request refused or process exited", names(delivery.refused), notify: false)
        }
        if !delivery.cancelled.isEmpty {
            mon.raise("Quit cancelled after a rule or process change", names(delivery.cancelled), notify: false)
        }
        let skipped = targets.count - probe.live.count + delivery.changed.count
        if skipped > 0 {
            mon.raise("Skipped \(skipped) \(skipped == 1 ? "process" : "processes")", "They exited, changed, or could not be verified.", notify: false)
        }
        let requested = delivery.requested
        guard !requested.isEmpty else { return }
        let title = force && origin.permitsForce ? "Force quit requested" : "Quit requested"
        mon.raise(origin.label.map { "\($0) · \(title)" } ?? title, names(requested), notify: false)
        DispatchQueue.global().asyncAfter(deadline: .now() + 6) {
            let alive = verified(requested, against: Sampler.identities(requested.map(\.pid)))
            guard !alive.isEmpty else { return }
            DispatchQueue.main.async {
                mon.raise("\(alive.count) still running after quit request", names(alive), notify: false)
            }
        }
    }

    private static func names(_ procs: [Proc]) -> String {
        procs.map { "\($0.displayName) (\($0.pid))" }.joined(separator: ", ")
    }

    /// One admin prompt for all root targets. Compare start time and executable again
    /// after authorization. Only use a base64 representation of the path in the shell.
    private static func killPrivileged(_ procs: [Proc], force: Bool) -> String? {
        guard let script = privilegedScript(procs, force: force) else { return "no verifiable targets" }
        return runAsAdmin(script)
    }

    static func privilegedScript(_ procs: [Proc], force: Bool) -> String? {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 :")
        let sig = force ? "-KILL" : "-TERM"
        let lines = procs.compactMap { p -> String? in
            guard p.pid > 1, !p.start.isEmpty, p.start.unicodeScalars.allSatisfy(safe.contains),
                  p.path.hasPrefix("/") else { return nil }
            let expected = Data((p.path + "\n").utf8).base64EncodedString()
            return "[ \"$(echo $(/bin/ps -o lstart= -p \(p.pid)))\" = '\(p.start)' ] && " +
                "[ \"$(echo $(/bin/ps -o uid= -p \(p.pid)))\" = '\(p.uid)' ] && " +
                "[ \"$(/bin/ps -o comm= -p \(p.pid) | /usr/bin/base64)\" = '\(expected)' ] && " +
                "/bin/kill \(sig) \(p.pid) || failed=1"
        }
        guard !lines.isEmpty, lines.count == procs.count else { return nil }
        return "export LC_ALL=C; failed=0; " + lines.joined(separator: "; ") + "; exit $failed"
    }

    /// Runs a shell command as root via the standard macOS password prompt.
    /// Callers must only pass strings they built from validated data.
    @discardableResult
    static func runAsAdmin(_ shell: String) -> String? {
        let esc = shell.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        var err: NSDictionary?
        guard let script = NSAppleScript(source: "do shell script \"\(esc)\" with administrator privileges") else {
            return "Could not prepare the administrator request."
        }
        script.executeAndReturnError(&err)
        if let err { return (err[NSAppleScript.errorMessage] as? String) ?? "failed" }
        return nil
    }
}

import Foundation

/// Discover running services and change their persistent launch state. This is
/// separate from quitting a process, which always goes through Killer.
enum Launchd {
    /// Labels are reverse-DNS names; anything else never reaches a shell.
    static func validLabel(_ l: String) -> Bool {
        !l.isEmpty && l.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || "._-".unicodeScalars.contains($0) }
    }

    /// pid -> service target ("gui/501/label" or "system/label") for running jobs.
    static func jobs() -> [Int32: String] { discover().jobs }

    static func discover(includeSystem: Bool = true) -> (jobs: [Int32: String], warnings: [String]) {
        var jobs: [Int32: String] = [:]
        var warnings: [String] = []
        let user = Sampler.runCommand("/bin/launchctl", ["list"])
        if user.succeeded, user.output.hasPrefix("PID\tStatus\tLabel") {
            jobs = parseList(user.output, domain: "gui/\(getuid())")
        } else {
            warnings.append("Couldn’t read user launch jobs.")
        }
        if includeSystem {
            let system = Sampler.runCommand("/bin/launchctl", ["print", "system"])
            if system.succeeded, system.output.contains("services = {") {
                for (pid, t) in parsePrintSystem(system.output) where jobs[pid] == nil { jobs[pid] = t }
            } else {
                warnings.append("Couldn’t read system launch jobs.")
            }
        }
        return (jobs, warnings)
    }

    /// `launchctl list`: "PID\tStatus\tLabel". "application.*" are per-launch app instances, not jobs.
    static func parseList(_ out: String, domain: String) -> [Int32: String] {
        var res: [Int32: String] = [:]
        for line in out.split(separator: "\n") {
            let f = line.split(separator: "\t")
            guard f.count == 3, let pid = Int32(f[0]), pid > 0 else { continue }
            let label = String(f[2])
            if validLabel(label), !label.hasPrefix("application.") { res[pid] = domain + "/" + label }
        }
        return res
    }

    /// `launchctl print system`: the "services = {" block has "pid status label" rows.
    static func parsePrintSystem(_ out: String) -> [Int32: String] {
        var res: [Int32: String] = [:]
        var inServices = false
        for line in out.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t == "services = {" { inServices = true; continue }
            if inServices && t == "}" { break }
            guard inServices else { continue }
            let f = t.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard f.count == 3, let pid = Int32(f[0]), pid > 0, validLabel(String(f[2])) else { continue }
            res[pid] = "system/" + f[2]
        }
        return res
    }

    enum State { case enabled, disabled, inherited, unknown }

    static func domain(_ target: String) -> String? {
        let parts = target.split(separator: "/", omittingEmptySubsequences: false)
        guard let label = parts.last, validLabel(String(label)) else { return nil }
        let domain = parts.dropLast().joined(separator: "/")
        return domain == "system" || domain == "gui/\(getuid())" ? domain : nil
    }

    /// Missing from a complete override list means launchd uses its default. This is
    /// a possible initial state, but it doesn't prove an enable command succeeded.
    static func parseState(_ output: String, label: String) -> State {
        let lines = output.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard lines.first == "disabled services = {", lines.last == "}" else { return .unknown }
        var state = State.inherited
        for line in lines.dropFirst().dropLast() {
            guard let separator = line.range(of: "=>", options: .backwards) else { return .unknown }
            let name = line[..<separator.lowerBound].trimmingCharacters(in: .whitespaces)
            guard name.hasPrefix("\""), name.hasSuffix("\"") else { return .unknown }
            guard name == "\"\(label)\"" else { continue }
            guard state == .inherited else { return .unknown }
            switch line[separator.upperBound...].trimmingCharacters(in: .whitespaces) {
            case "disabled", "true": state = .disabled
            case "enabled", "false": state = .enabled
            default: return .unknown
            }
        }
        return state
    }

    static func states(_ targets: [String]) -> [String: State] {
        var result: [String: State] = [:]
        for domain in Set(targets.compactMap(domain)) {
            let read = Sampler.runCommand("/bin/launchctl", ["print-disabled", domain])
            for t in targets where Self.domain(t) == domain {
                if read.succeeded, let label = t.split(separator: "/").last {
                    result[t] = parseState(read.output, label: String(label))
                }
            }
        }
        return result
    }

    /// Only previously enabled jobs are ours to restore. Never change a job on an
    /// unreadable domain or make a guessed target from the application's bundle ID.
    struct Plan {
        let change: [String]
        let alreadyDisabled: [String]
        let unavailable: [String]

        init(_ targets: [String], before: [String: State]) {
            let targets = Set(targets).sorted()
            change = targets.filter { before[$0] == .enabled || before[$0] == .inherited }
            alreadyDisabled = targets.filter { before[$0] == .disabled }
            unavailable = targets.filter { before[$0, default: .unknown] == .unknown }
        }
    }

    struct Result {
        var states: [String: State] = [:]
        var errors: [String] = []
        var message: String? { errors.isEmpty ? nil : errors.joined(separator: " · ") }
    }

    /// The app may have exited after saving the recovery record but before
    /// disabling anything. Never create an override when none needs undoing.
    static func restore(_ targets: [String]) -> Result {
        let before = states(targets)
        let toEnable = targets.filter { before[$0] == .disabled }
        var result = change(toEnable, disable: false)
        for target in targets {
            switch before[target, default: .unknown] {
            case .enabled, .inherited:
                // There was no disabled override to restore in the first place.
                result.states[target] = .enabled
            case .unknown:
                result.errors.append("Couldn’t read startup state for \(target)")
            case .disabled: break // leave the verified result or failure intact
            }
        }
        return result
    }

    /// Run on the rule worker. AppKit handles any explicit admin request on main.
    /// Verify each service separately even after a partial or cancelled admin batch.
    static func change(_ targets: [String], disable: Bool) -> Result {
        var result = Result()
        guard !targets.isEmpty else { return result }
        let operation = disable ? "disable" : "enable"
        var system: [String] = []
        for t in targets {
            guard let domain = domain(t) else { result.errors.append("Invalid service target"); continue }
            if domain == "system" {
                system.append("/bin/launchctl \(operation) \(t) || failed=1")
            } else if !Sampler.runCommand("/bin/launchctl", [operation, t]).succeeded {
                result.errors.append("Could not \(operation) \(t)")
            }
        }
        if !system.isEmpty {
            let command = "failed=0; " + system.joined(separator: "; ") + "; exit $failed"
            let error = Thread.isMainThread ? Killer.runAsAdmin(command)
                : DispatchQueue.main.sync { Killer.runAsAdmin(command) }
            if let error { result.errors.append(error) }
        }
        result.states = states(targets)
        for t in targets where result.states[t] != (disable ? .disabled : .enabled) {
            result.errors.append("Could not verify \(t)")
        }
        return result
    }
}

struct BlockEntry: Codable, Hashable, Identifiable {
    var rule: WLEntry
    var jobs: [String] = []
    // Keep the old coding key for existing rules. A block now requests a graceful quit.
    var killOnSight = false
    var recovery: String?
    var recordedPriorState: Bool?
    var id: String { rule.id }

    func matches(_ p: Proc) -> Bool {
        rule.kind == .app ? p.bundleID == rule.value : rule.matches(p)
    }

    /// Remove only verified restores. Partial failure leaves a retryable record
    /// with automatic quitting off, including after relaunch.
    func afterRestore(_ result: Launchd.Result) -> BlockEntry? {
        var pending = self
        pending.killOnSight = false
        pending.jobs.removeAll { result.states[$0] == .enabled }
        guard !pending.jobs.isEmpty else { return nil }
        pending.recovery = result.message ?? "Restoration incomplete"
        return pending
    }

    private static let storeKey = "blocklist.v1"
    private static var url: URL {
        let id = Bundle.main.bundleIdentifier ?? "local.warden.app"
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(id == "local.warden.app" ? "Warden" : id, isDirectory: true)
            .appendingPathComponent("rules.json")
    }

    private static func read() throws -> [BlockEntry] {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            guard let legacy = UserDefaults.standard.data(forKey: storeKey) else { return [] }
            data = legacy
        }
        return try JSONDecoder().decode([BlockEntry].self, from: data)
    }

    @MainActor static private(set) var loadWarning: String?

    @MainActor static func load() -> [BlockEntry] {
        do {
            loadWarning = nil
            return try read()
        } catch {
            loadWarning = "Couldn’t load startup and Block rules. Disabled jobs may still be affected. Check the recovery data and reopen Warden. " + error.localizedDescription
            return []
        }
    }

    /// Persist the recovery list synchronously *before* changing a launch job.
    @MainActor static func save(_ entries: [BlockEntry], replacing previous: [BlockEntry]) throws {
        let file = url
        // A stale or unreadable recovery record must never be replaced with an empty list.
        guard try read() == previous, loadWarning == nil else {
            throw CocoaError(.fileWriteUnknown, userInfo: [NSLocalizedDescriptionKey:
                "The recovery data changed. Reopen Warden to load the latest rules."])
        }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try JSONEncoder().encode(entries).write(to: file, options: .atomic)
        UserDefaults.standard.removeObject(forKey: storeKey)
    }
}

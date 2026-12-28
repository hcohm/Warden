import AppKit

/// Mutable state lives on the main queue. Launchd reads and writes are serialized
/// separately so a slow lookup doesn't block process sampling or the interface.
final class RuleSession {
    let worker = DispatchQueue(label: "warden.launchd", qos: .userInitiated)
    var enforcementID = UUID()
    var launches: [Int32: NSRunningApplication] = [:]
    private(set) var attempted: [String: Date] = [:]

    func remember(_ processes: [Proc], now: Date = Date()) {
        for p in processes { attempted[p.key] = now }
    }

    /// One incomplete process sample mustn't cause another quit request while a
    /// user is still responding to the first one.
    func refreshAttempts(_ processes: [Proc], now: Date = Date()) {
        guard !attempted.isEmpty else { return }
        for p in processes where attempted[p.key] != nil { attempted[p.key] = now }
        attempted = attempted.filter { now.timeIntervalSince($0.value) < 600 }
    }
}

extension Monitor {
    private func persistRules(_ entries: [BlockEntry]) -> Bool {
        guard !preview else { return false }
        do {
            try BlockEntry.save(entries, replacing: blocklist)
            blocklist = entries
            return true
        } catch {
            raise("Couldn’t save rule changes", error.localizedDescription, notify: false)
            return false
        }
    }

    private func storeRule(_ entry: BlockEntry) -> Bool {
        var entries = blocklist.filter { $0.id != entry.id }
        if entry.killOnSight || !entry.jobs.isEmpty { entries.append(entry) }
        return persistRules(entries)
    }

    func stopAutostart(_ p: Proc, killOnSight: Bool, quitNow: Bool = false, reviewed: [Proc]? = nil) {
        guard !isManagingRules else {
            raise("Another rule change is in progress", "Try again when it finishes.", notify: false)
            return
        }
        guard !preview, !protectionUnavailable, (!killOnSight || p.uid == getuid()), Killer.isEligible(p, in: procs, whitelist: whitelist) else {
            raise("Rule skipped", "The process exited, changed or is protected.", notify: false)
            return
        }
        let rule = WLEntry.from(p)
        var entry = blocklist.first { $0.rule.kind == rule.kind && $0.matches(p) }
            ?? BlockEntry(rule: rule, recordedPriorState: true)
        entry.killOnSight = entry.killOnSight || killOnSight
        let targets = (reviewed ?? procs).filter { entry.matches($0) && (!entry.killOnSight || $0.uid == getuid()) }
        applyRule(entry, to: targets, quit: killOnSight || quitNow, manualTarget: p)
    }

    /// Match actual jobs to the processes that were reviewed, then check those
    /// instances against current protection rules again before journaling changes.
    private func applyRule(_ entry: BlockEntry, to targets: [Proc], quit: Bool, manualTarget: Proc?) {
        isManagingRules = true
        let automatic = manualTarget == nil
        ruleSession.worker.async {
            let (jobs, warnings) = Launchd.discover(includeSystem: !automatic)
            let before = Launchd.states(targets.compactMap { jobs[$0.pid] })
            let identities = Sampler.identities(targets.map(\.pid))
            DispatchQueue.main.async {
                let allowed = Killer.eligibility(self.procs, whitelist: self.whitelist)
                let reviewed = Set(targets.map(\.key))
                let current = self.procs.filter { p in
                    reviewed.contains(p.key) && allowed[p.pid] == .eligible && entry.matches(p)
                        && identities[p.pid]?.start == p.start && identities[p.pid]?.path == p.path
                        && (!automatic || p.uid == getuid())
                }
                guard !current.isEmpty, manualTarget.map({ p in current.contains { $0.key == p.key } })
                        ?? self.blocklist.contains(where: { $0.id == entry.id && $0.killOnSight }) else {
                    self.isManagingRules = false
                    if !automatic { self.raise("Rule skipped", "The target exited, changed or is protected.", notify: false) }
                    return
                }
                let services = current.compactMap { jobs[$0.pid] }.filter { !automatic || $0.hasPrefix("gui/") }
                let plan = Launchd.Plan(services, before: before)
                self.commitRule(entry, plan: plan, warnings: warnings, quit: quit ? current : [], jobs: jobs, automatic: automatic)
            }
        }
    }

    private func commitRule(_ entry: BlockEntry, plan: Launchd.Plan, warnings: [String], quit targets: [Proc],
                            jobs: [Int32: String], automatic: Bool) {
        var pending = entry
        if !plan.change.isEmpty {
            // A cancelled or interrupted request should never activate a new block.
            pending.killOnSight = blocklist.first { $0.id == entry.id }?.killOnSight ?? false
            pending.jobs = Array(Set(entry.jobs + plan.change)).sorted()
            pending.recovery = "Change in progress or interrupted. Restore to undo."
        }
        if !automatic || !plan.change.isEmpty {
            guard storeRule(pending) else {
                isManagingRules = false
                // The block itself is already saved. Its launch job stays enabled, because nothing could
                // undo an unrecorded change. Still ask once instead of failing the same save every sample.
                if automatic { requestQuit(targets, for: entry, jobs: jobs, automatic: true) }
                return
            }
        }
        let journal = pending
        ruleSession.worker.async {
            let result = Launchd.change(plan.change, disable: true)
            DispatchQueue.main.async {
                defer { self.isManagingRules = false }
                var final = journal
                // Failed commands with unknown outcomes stay in the recovery file.
                final.jobs.removeAll {
                    (result.states[$0] == .enabled || result.states[$0] == .inherited) && !entry.jobs.contains($0)
                }
                final.recovery = result.message
                if result.errors.isEmpty { final.killOnSight = entry.killOnSight }
                if !plan.change.isEmpty && !self.storeRule(final) { return }
                var notes = result.errors + warnings
                if !plan.unavailable.isEmpty { notes.append("State unavailable for " + plan.unavailable.joined(separator: ", ")) }
                if !plan.alreadyDisabled.isEmpty { notes.append("Already disabled · \(plan.alreadyDisabled.count)") }
                if plan.change.isEmpty && plan.alreadyDisabled.isEmpty && plan.unavailable.isEmpty && warnings.isEmpty {
                    notes.append("No running launch job found. Startup settings are unchanged.")
                }
                let count = result.states.values.filter { $0 == .disabled }.count
                if count > 0 { notes.append("Disabled \(count) launch \(count == 1 ? "job" : "jobs") for future starts.") }
                if !automatic || !result.errors.isEmpty || !plan.unavailable.isEmpty || !warnings.isEmpty {
                    let title = !result.errors.isEmpty ? "Rule change incomplete" :
                        final.killOnSight ? "Block active" : count > 0 ? "Autostart updated" : "No new startup changes"
                    let body = notes.joined(separator: " ")
                    if automatic { self.raiseOnce("\(title) · \(entry.rule.label)", body, rule: entry.id) }
                    else { self.raise("\(title) · \(entry.rule.label)", body, notify: false) }
                }
                if automatic || result.errors.isEmpty { self.requestQuit(targets, for: entry, jobs: jobs, automatic: automatic) }
            }
        }
    }

    /// Check again before quitting: saving the rule and changing its launch jobs takes time.
    private func requestQuit(_ targets: [Proc], for entry: BlockEntry, jobs: [Int32: String], automatic: Bool) {
        let status = Killer.eligibility(procs, whitelist: whitelist)
        let keys = Set(targets.map(\.key))
        let remaining = procs.filter {
            keys.contains($0.key) && status[$0.pid] == .eligible && entry.matches($0)
                && (!automatic || $0.uid == getuid())
        }
        ruleSession.remember(remaining)
        let origin: Killer.Origin = entry.killOnSight
            ? .block(id: entry.id)
            : .stopAutostart(saved: blocklist.first { $0.id == entry.id })
        Killer.kill(remaining, force: false, origin: origin, jobs: jobs)
    }

    func undoBlock(_ entry: BlockEntry) { restoreRules([entry]) }

    func restoreRules(_ reviewed: [BlockEntry]) {
        guard !preview, !reviewed.isEmpty else { return }
        let ids = Set(reviewed.map(\.id))
        // A newly discovered service may have been appended while the sheet was open.
        guard !isManagingRules, Set(blocklist.filter { ids.contains($0.id) }) == Set(reviewed) else {
            raise("Rules changed", "Review the current launch jobs and try again.", notify: false)
            return
        }
        let others = blocklist.filter { !ids.contains($0.id) }
        let retainedJobs = Set(others.flatMap(\.jobs))
        let pending = reviewed.map { e -> BlockEntry in
            var item = e
            item.jobs.removeAll { retainedJobs.contains($0) }
            item.killOnSight = false
            item.recovery = "Restore in progress or interrupted. Retry to finish."
            return item
        }
        guard persistRules(others + pending) else { return }
        isManagingRules = true
        let jobs = Set(pending.flatMap(\.jobs)).sorted()
        ruleSession.worker.async {
            let result = Launchd.restore(jobs)
            DispatchQueue.main.async {
                defer { self.isManagingRules = false }
                let unresolved = pending.compactMap { $0.afterRestore(result) }
                guard self.persistRules(others + unresolved) else { return }
                if unresolved.isEmpty {
                    let message = "Removed \(pending.count) \(pending.count == 1 ? "rule" : "rules")."
                    self.raise("Rules restored", message + (jobs.isEmpty ? "" : " Restored jobs can start again at login or when registered."), notify: false)
                } else {
                    self.raise("Some jobs still need restoration", "Retry from Rules. " + (result.message ?? ""), notify: false)
                }
            }
        }
    }

    func setEnforce(_ enabled: Bool) {
        guard !enabled || !protectionUnavailable else { return }
        ruleSession.enforcementID = UUID()
        ruleSession.launches.removeAll()
        if !preview { UserDefaults.standard.set(enabled, forKey: Keys.enforce) }
    }

    func observeLaunches() {
        guard !protectionUnavailable else { return }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didLaunchApplicationNotification,
                                                          object: nil, queue: .main) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else { return }
            MainActor.assumeIsolated {
                guard let self, UserDefaults.standard.bool(forKey: Keys.enforce),
                      app.activationPolicy == .regular else { return }
                // Keep the launch object until the sampler resolves its signature.
                self.ruleSession.launches[app.processIdentifier] = app
            }
        }
    }

    /// Run once per newly observed instance. Repeated quit requests can otherwise
    /// interrupt an application's save prompt. Never authorize from a background tick.
    func enforceBlocks(_ procs: [Proc]) {
        guard !preview, !protectionUnavailable, !isManagingRules else { return }
        let session = ruleSession
        if !UserDefaults.standard.bool(forKey: Keys.enforce) { session.launches.removeAll() }
        session.launches = session.launches.filter { !$0.value.isTerminated }
        guard !session.launches.isEmpty || blocklist.contains(where: \.killOnSight) else { return }
        session.refreshAttempts(procs)
        let status = Killer.eligibility(procs, whitelist: whitelist)
        var launches: [Proc] = []
        for p in procs where session.launches[p.pid] != nil {
            if status[p.pid] == .pending || status[p.pid] == .unknown { continue }
            guard let app = session.launches.removeValue(forKey: p.pid), !app.isTerminated,
                  p.uid == getuid(), status[p.pid] == .eligible,
                  !blocklist.contains(where: { $0.killOnSight && $0.matches(p) }) else { continue }
            launches.append(p)
        }
        if !launches.isEmpty { Killer.kill(launches, force: false, origin: .enforce(session: session.enforcementID)) }
        let hits = procs.filter { status[$0.pid] == .eligible && session.attempted[$0.key] == nil }
        for entry in blocklist where entry.killOnSight {
            let matches = hits.filter(entry.matches)
            guard !matches.isEmpty else { continue }
            let own = matches.filter { $0.uid == getuid() }
            if own.count < matches.count {
                session.remember(matches.filter { $0.uid != getuid() })
                raise("Block needs approval · \(entry.rule.label)", "Another user owns a matching process. Review it manually.", notify: false)
            }
            if !own.isEmpty {
                applyRule(entry, to: own, quit: true, manualTarget: nil)
                break
            }
        }
    }
}

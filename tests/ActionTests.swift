import Foundation

/// Check policy after a simulated identity lookup. No signals or prompts.
@MainActor
func testActions() {
    let path = "/Applications/Paper.app/Contents/MacOS/Paper"
    let app = Proc(pid: 93001, ppid: 1, uid: getuid(), cpu: 0, rss: 0, start: "one", path: path,
                   bundleID: "test.paper", teamID: "EXAMPLE")
    let other = Proc(pid: 93002, ppid: 1, uid: getuid() + 1, cpu: 0, rss: 0, start: "two", path: path,
                     bundleID: app.bundleID, teamID: app.teamID)
    let changed = Proc(pid: app.pid, ppid: 1, uid: other.uid, cpu: 0, rss: 0, start: app.start, path: app.path)
    let rule = WLEntry.from(app)
    let saved = BlockEntry(rule: rule, killOnSight: true)
    let block = Killer.Origin.block(id: saved.id)
    let session = UUID()
    let enforce = Killer.Origin.enforce(session: session)
    let stop = Killer.Origin.stopAutostart(saved: saved)

    func allowed(_ origin: Killer.Origin, list: [Proc] = [], protected: [WLEntry] = [],
                 rules: [BlockEntry] = [], token: UUID? = nil) -> Set<String> {
        origin.permitted([app, other], in: list.isEmpty ? [app, other] : list,
                         whitelist: protected, blocks: rules, enforceSession: token)
    }
    check(allowed(enforce, token: session) == [app.key], "Enforce applies only to the current account")
    check(allowed(enforce).isEmpty && allowed(enforce, token: UUID()).isEmpty,
          "pausing Enforce or starting another session invalidates queued requests")
    check(allowed(block, rules: [saved]) == [app.key] && allowed(block).isEmpty,
          "Block never quits another user’s process and rechecks the rule after lookup")
    check(allowed(block, protected: [rule], rules: [saved]).isEmpty &&
          allowed(.purge, protected: [rule]).isEmpty && allowed(enforce, protected: [rule], token: session).isEmpty,
          "new protection cancels pending automatic and bulk requests")
    check(allowed(stop).isEmpty && allowed(.purge, list: [changed]).isEmpty && changed.key != app.key,
          "restoring a startup rule or changing owners invalidates a reviewed request")
    let mon = Monitor(preview: true)
    mon.procs = [app, other]
    mon.askStop(app, killOnSight: true)
    check(mon.confirm?.message.contains("93001") == true && mon.confirm?.message.contains("93002") == false,
          "Block confirmation lists only matching processes in this account")
    mon.confirm = nil
    mon.askStop(other, killOnSight: true)
    check(mon.confirm == nil, "another account cannot be targeted through Block")

    let live = Killer.verified([app, other], against: [app.pid: (app.start, app.path), other.pid: ("reused", other.path)])
    check(live.map(\.key) == [app.key], "a survivor check ignores PID replacements")
    for origin in [enforce, block, stop] {
        var calls: [Bool] = []
        let result = Killer.deliver([app, other], allowed: [app.key], force: true, origin: origin) { _, force in
            calls.append(force)
            return .refused
        }
        check(calls == [false] && result.refused.count == 1 && result.cancelled.count == 1 && result.privileged.isEmpty,
              "\(origin.label ?? "Automatic") never escalates or retries a refused quit")
    }
    let confirmed = Killer.deliver([app], allowed: [app.key], force: true, origin: .manual) { _, force in
        force ? .requested : .refused
    }
    check(confirmed.requested.count == 1, "an explicitly approved manual force request uses the selected action")

    let suite = "local.warden.tests." + UUID().uuidString
    guard let store = UserDefaults(suiteName: suite) else { check(false, "isolated preference store"); return }
    defer { store.removePersistentDomain(forName: suite) }
    store.set(["legacy"], forKey: "whitelist")
    check(WLEntry.load(from: store)?.first?.kind == .substring, "legacy protection rules migrate")
    let broken = Data("invalid".utf8)
    store.set(broken, forKey: WLEntry.storeKey)
    check(WLEntry.load(from: store) == nil && store.data(forKey: WLEntry.storeKey) == broken,
          "an unreadable protection list stays intact and never falls back to weaker rules")
    store.set(Data("[]".utf8), forKey: WLEntry.storeKey)
    check(WLEntry.load(from: store)?.isEmpty == true, "an intentionally empty protection list remains valid")
}

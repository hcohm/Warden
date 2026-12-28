import Foundation

/// Pure fixtures. These tests never change real launch jobs or request a quit.
@MainActor
func testRules() {
    var app = Proc(pid: 90051, ppid: 1, uid: getuid(), cpu: 0, rss: 0, start: "one",
                   path: "/Applications/Sample.app/Contents/MacOS/Sample", bundleID: "test.sample", verifying: true)
    let worker = Proc(pid: 90052, ppid: app.pid, uid: getuid(), cpu: 0, rss: 0,
                      start: "two", path: "/opt/tools/worker")
    let allow = WLEntry(kind: .app, value: "test.sample", team: "EXAMPLE", label: "Sample")
    let block = BlockEntry(rule: allow, killOnSight: true)
    let childBlock = BlockEntry(rule: WLEntry.from(worker), killOnSight: true)
    let entries = [block, childBlock]
    check(Killer.blocked([app, worker], entries, whitelist: [allow]).isEmpty,
          "rules: pending app and its child are spared by Block")
    check(Killer.eligibility([app, worker], whitelist: [allow])[worker.pid] == .pending,
          "rules: parent verification is pending in Enforce preview")
    app.verifying = false
    app.teamID = "EXAMPLE"
    check(Killer.blocked([app, worker], entries, whitelist: [allow]).isEmpty,
          "rules: verified protection takes precedence over both blocks")
    check(Killer.eligibility([app, worker], whitelist: [allow])[worker.pid] == .ancestor,
          "rules: child identifies parent protection")
    check(Killer.blocked([app, worker], entries, whitelist: []).count == 2,
          "rules: a newly verified unprotected process becomes eligible")
    check(!Killer.isEligible(worker, in: [worker], whitelist: []),
          "rules: incomplete ancestry defers a decision")
    let changed = Proc(pid: app.pid, ppid: 1, uid: getuid(), cpu: 0, rss: 0, start: "other", path: app.path)
    check(!Killer.isEligible(app, in: [changed], whitelist: []), "rules: a replacement PID cannot receive the earlier rule")
    check(WLEntry.from(app).team == "EXAMPLE", "rules: rule uses the identity in the inspected snapshot")
    let session = RuleSession()
    let now = Date()
    session.remember([app], now: now)
    session.refreshAttempts([], now: now.addingTimeInterval(10))
    check(session.attempted[app.key] != nil && session.attempted[changed.key] == nil,
          "rules: a missed sample cannot cause a second quit request")
    session.refreshAttempts([], now: now.addingTimeInterval(601))
    check(session.attempted.isEmpty, "rules: closed processes leave recent quit history")

    let domain = "gui/\(getuid())/"
    let output = "\n\tdisabled services = {\n\t\t\"one\" => disabled\n\t\t\"two\" => enabled\n\t}\n"
    check(Launchd.parseState(output, label: "one") == .disabled &&
          Launchd.parseState(output, label: "two") == .enabled &&
          Launchd.parseState(output, label: "three") == .inherited,
          "rules: read explicit states and default for a running job")
    check(Launchd.parseState("", label: "three") == .unknown &&
          Launchd.parseState("disabled services = {\nmalformed\n}", label: "three") == .unknown &&
          Launchd.parseState("disabled services = {", label: "three") == .unknown,
          "rules: incomplete state cannot be treated as enabled")
    check(Launchd.domain(domain + "one") != nil && Launchd.domain("system/group/service") == nil,
          "rules: only supported service domains are accepted")
    let plan = Launchd.Plan(["one", "two", "three", "two", "four"], before: ["one": .disabled, "two": .enabled, "four": .inherited])
    check(plan.change == ["four", "two"] && plan.alreadyDisabled == ["one"] && plan.unavailable == ["three"],
          "rules: do not claim a previously disabled job or an unreadable job")
    let saved = BlockEntry(rule: allow, jobs: ["one", "two"], killOnSight: true)
    let partial = saved.afterRestore(Launchd.Result(states: ["one": .enabled, "two": .disabled], errors: ["Cancelled"]))
    check(partial?.jobs == ["two"] && partial?.killOnSight == false && partial?.recovery == "Cancelled",
          "rules: partial restoration stops enforcement and keeps an actionable record")
    let data = try? JSONEncoder().encode(partial)
    let reloaded = data.flatMap { try? JSONDecoder().decode(BlockEntry.self, from: $0) }
    check(reloaded == partial && reloaded?.afterRestore(Launchd.Result())?.jobs == ["two"],
          "rules: retry survives reload and an unavailable job state")
    check(reloaded?.afterRestore(Launchd.Result(states: ["two": .enabled])) == nil,
          "rules: only verified restore removes the last record")
}

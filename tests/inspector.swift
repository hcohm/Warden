import Foundation

@MainActor
func testInspector() {
    let mon = Monitor(preview: true)
    let now = Date()
    let path = "/Applications/Studio.app/Contents/MacOS/Studio"
    let one = Proc(pid: 90001, ppid: 1, uid: getuid(), cpu: 3, rss: 101, start: "one", path: path)
    let helper = Proc(pid: 90002, ppid: 1, uid: getuid(), cpu: 5, rss: 201, start: "two", path: path + " Helper")
    let replacement = Proc(pid: 90001, ppid: 1, uid: getuid(), cpu: 4, rss: 105, start: "reused", path: path)
    let other = Proc(pid: 90003, ppid: 1, uid: getuid() + 1, cpu: 14, rss: 105, start: "third", path: "/opt/other")
    let group = ProcessGroup.grouped([one, helper], sort: .cpu)
    check(group.count == 1 && group.first?.cpu == 8 && group.first?.memory == 302, "live groups app and helper counters")
    let live = [one, other, helper]
    var dashboard = [other]
    for i in 1...35 {
        let process = Proc(pid: Int32(i), ppid: 1, uid: getuid(), cpu: Double(i), rss: UInt64(36 - i), start: "one",
                           path: "/opt/process-\(i)", written: UInt64(i), writeRate: Double(i))
        dashboard.append(process)
    }
    let writes = Dashboard.rows(dashboard, sort: .write)
    check(writes.count == 35 && writes.first?.pid == 35 && writes.last?.pid == 1,
          "dashboard includes every measurable writer beyond the first five in rate order")
    check(Dashboard.rows(dashboard, sort: .mem).count == 36 && Dashboard.rows(dashboard, sort: .cpu).first?.pid == 35,
          "dashboard CPU and memory include processes without write counters")
    check(SortKey.cpu.sorted(live, pinned: one.appKey).map(\.key) == [helper.key, one.key, other.key] &&
          SortKey.cpu.sorted(live, pinned: nil).first?.key == other.key, "pin keeps helpers together in metric order and unpin restores normal sorting")
    check(ProcessGroup.grouped(live, sort: .cpu, pinned: helper.appKey).first?.id == one.appKey &&
          ProcessGroup.grouped([other], sort: .cpu, pinned: one.appKey).map(\.id) == [other.appKey],
          "group pin respects filtering and does not recreate missing processes")
    let attention = Flag(kind: .suspicious, label: "Fixture", why: "")
    let rows = [ReviewRow(candidate: .init(proc: one, group: .apps), flags: [attention]),
                ReviewRow(candidate: .init(proc: helper, group: .background), flags: [.init(kind: .permission, label: "Camera", why: "", counts: false)]),
                ReviewRow(candidate: .init(proc: other, group: .privileged), flags: [attention])]
    let checked = Set(rows.map(\.id))
    let visible = ReviewRow.visible(rows, attentionOnly: true, includeOthers: false)
    check(ReviewRow.targets(visible, checked: checked).map(\.key) == [one.key], "review excludes hidden rows, permissions alone and other users")
    check(ReviewRow.visible(rows, attentionOnly: true, includeOthers: true).count == 2, "other owners require explicit inclusion")
    mon.procs = [one, helper]
    mon.inspect(one)
    mon.review([one], force: true, bulk: true)
    check(mon.confirm?.message.contains("Unsaved") == true && mon.confirm?.message.contains("90001") == true,
          "force requires an explicit confirmation with target and consequences")
    mon.procs = [replacement]
    check(mon.selectedProcess?.key == one.key && !mon.procs.contains(where: { $0.key == mon.selectedProcess?.key }),
          "selected instance stays bound to original when PID is reused")
    mon.confirm?.action()
    mon.confirm = nil
    check(mon.alerts.first?.title == "Selection changed", "review cancels when a selected instance was replaced")
    mon.clearAlerts()
    mon.recordDisk(.init(), at: now)
    check(mon.alerts.isEmpty && mon.freeHistory.isEmpty, "a missing disk reading cannot become a low space alert")
    mon.recordDisk(.init(free: 50_000_000_000, total: 100_000_000_000), at: now)
    mon.files.folders = [.init(folder: "/Movies/Exports", bytes: 4_800_000_000, events: 3, pids: [], writerNames: ["Studio"])]
    mon.windows = ["/old": [(now.addingTimeInterval(-1800), 30_000_000_000)], path: [(now.addingTimeInterval(1), 5_400_000_000)]]
    mon.recordDisk(.init(free: 44_000_000_000, total: 100_000_000_000), at: now.addingTimeInterval(30))
    mon.files = FileSnapshot()
    let event = mon.alerts.first?.incident
    check(event?.kind == .drop && event?.free.count == 2 && event?.folders.first?.bytes == 4_800_000_000,
          "disk incident preserves observed folders and capacity after live data changes")
    check(event?.contributors.count == 1 && event?.contributors.first?.path == path, "drop evidence excludes out-of-window writes")
    let drop = mon.alerts.first!
    check(drop.matches("movies/exports") && drop.matches("Contents/MacOS") && !drop.matches("never-recorded"),
          "search finds saved paths even when absent from the alert summary")
    mon.inspectorTab = .alerts
    mon.selectedAlertID = DiskIncident(drop)?.id
    mon.inspect(replacement)
    mon.selectedProcess = nil
    check(mon.selectedAlertID == drop.id && mon.alerts.first?.incident?.contributors.first?.bytes == 5_400_000_000,
          "inspecting a current process and returning keeps the chart's original incident and totals")
    let upload = mon.incident(.upload, from: now, to: now, subject: path)
    check(DiskIncident(WardenAlert(date: now, title: "Upload", body: "", incident: upload)) == nil,
          "network events stay off the disk chart")
    mon.recordDisk(.init(free: 0, total: 100_000_000_000), at: now.addingTimeInterval(60))
    check(mon.alerts.first?.incident?.kind == .low, "genuine zero free space triggers a warning")
    mon.acknowledge([drop.id])
    check(mon.unseen == 1 && !mon.unread.contains(drop.id), "opening an incident acknowledges only that alert")
    mon.mute(.low, seconds: 3600)
    mon.netTotals[path] = NetTotal(bytesIn: 100, bytesOut: 200)
    let networkStart = mon.networkSince
    mon.resetDiskTotals()
    mon.account([path: 10], at: now)
    check(mon.netTotals[path]?.bytesOut == 200 && mon.networkSince == networkStart && mon.totals.isEmpty,
          "disk reset leaves network totals alone and discards older samples")
    mon.totals[path] = 900
    mon.resetNetworkTotals()
    mon.accountNet([path: (0, 10)], [], at: now)
    check(mon.totals[path] == 900 && mon.netTotals.isEmpty, "traffic reset only affects network totals")
    mon.freeHistory = [FreeSample(date: now, free: 500)]
    do {
        let saved = try JSONEncoder().encode(mon.checkpoint())
        let restored = Monitor(preview: true)
        restored.restore(try JSONDecoder().decode(Monitor.Saved.self, from: saved))
        check(restored.unread == mon.unread, "specific unread alert IDs survive restart")
        check(restored.muted(.low) && restored.freeHistory.count == 1 && restored.alerts.last?.incident?.kind == .drop,
              "history checkpoint preserves incidents, mutes and recent free readings")
        check(restored.networkSince == mon.networkSince && restored.totalsSince == mon.totalsSince, "independent reset times survive saving")
        let oldData = Data(#"{"totals":{"test":5},"since":12,"alerts":[{"id":"00000000-0000-0000-0000-000000000001","date":10,"title":"Previous","body":"Text"}],"knownDests":{"test":["203.0.113.1"]}}"#.utf8)
        restored.restore(try JSONDecoder().decode(Monitor.Saved.self, from: oldData))
        check(restored.totals["test"] == 5 && restored.networkSince == restored.totalsSince && restored.alerts.first?.title == "Previous" && restored.checkpoint().destinations?.addressCount == 1,
              "0.2 checkpoints migrate without discarding history")
    } catch { check(false, "history migration: \(error)") }
    mon.clearAlerts()
    mon.inspectorVisible = true
    mon.selectedProcess = nil
    mon.inspectorTab = .alerts
    mon.raise("Test", "Visible")
    mon.raise("Another", "Hidden")
    mon.acknowledge(mon.alerts.filter { $0.matches("Visible") }.map(\.id))
    check(mon.unseen == 1 && mon.alerts.first?.id == mon.unread.first, "filtered timeline acknowledges only results")
    mon.acknowledge(mon.alerts.map(\.id))
    check(mon.unseen == 0 && mon.alerts.count == 2, "visible timeline acknowledges incoming alerts")
    for i in 0...300 { mon.raise("Test", String(i)) }
    check(mon.unseen == 300 && mon.unread == Set(mon.alerts.map(\.id)), "evicting alerts expires their unread IDs")
    mon.clearAlerts()
    check(mon.alerts.isEmpty && mon.unseen == 0, "clear removes alert count and history")
    var book = DestinationBook()
    for i in 0...2000 { _ = book.insert(path, String(i), at: now.addingTimeInterval(Double(i))) }
    check(!book.insert(path, "1999", at: now) && book.addressCount == 2000, "address limit preserves recent destinations")
    testFlags(app: one, helper: helper, other: other)
}

@MainActor
private func testFlags(app: Proc, helper: Proc, other: Proc) {
    let mon = Monitor(preview: true)
    let now = Date()
    mon.toggleFlag(.app(helper.path))
    check(mon.isFlagged(.app(app.path)) && mon.isFlagged(.file(app.appKey)) && !mon.isFlagged(.app(other.path)),
          "one flag covers an app, its helpers and its bundle on disk")
    check(mon.flags(app).first?.kind == .user &&
          ReviewRow(candidate: .init(proc: app, group: .apps), flags: mon.flags(app)).attention.first?.kind == .user,
          "Select flagged includes apps the user flagged")
    mon.toggleFlag(.file(app.path))
    mon.toggleFlag(.file(app.path))
    check(mon.flagged.count == 1, "flagging again removes only that flag")

    let tool = Proc(pid: 90010, ppid: 1, uid: 0, cpu: 0, rss: 0, start: "four", path: "/opt/.tools/daemon", signed: false)
    let twin = Proc(pid: 90011, ppid: 1, uid: 0, cpu: 0, rss: 0, start: "four", path: tool.path, signed: false)
    let system = Proc(pid: 90012, ppid: 1, uid: 0, cpu: 0, rss: 0, start: "four", path: "/usr/libexec/softwareupdated")
    check(mon.attention([tool, twin]).map(\.label) == ["Unsigned", "Hidden folder"],
          "permissions are not flagged by default and shared flags appear once")
    check(mon.attention([system]).isEmpty && Flags.of(system, mon.flagContext).contains { $0.label == "Updater" },
          "macOS processes keep their explanations but are not flagged in lists")
    // Registered defaults stay in memory, so this leaves no preference file behind.
    let rules: [Flags.Rule] = [.unsigned, .root]
    UserDefaults.standard.register(defaults: [rules[0].key: false, rules[1].key: true])
    check(mon.attention([tool]).map(\.label) == ["Hidden folder", "Root"] &&
          Flags.of(tool, mon.flagContext).contains { $0.label == "Unsigned" },
          "settings choose what counts as a flag while details still list everything")
    UserDefaults.standard.register(defaults: Dictionary(uniqueKeysWithValues: rules.map { ($0.key, $0.byDefault) }))

    mon.accountNet([:], [NetEvent(date: now, path: app.path, ip: "203.0.113.9", port: "443", proto: "tcp4")], at: now)
    check(mon.apps(contacting: "203.0.113.9") == [app.path] && mon.apps(contacting: "203.0.113.8").isEmpty,
          "a flagged address can name the apps that used it")
    mon.raise("Keep", "")
    let kept = mon.alerts[0]
    mon.toggleFlag(.alert(kept))
    for i in 0...300 { mon.raise("Test", String(i)) }
    check(mon.alerts.count == 301 && mon.alerts.last?.id == kept.id, "a flagged alert outlives the 300-alert limit")
    do {
        let restored = Monitor(preview: true)
        restored.restore(try JSONDecoder().decode(Monitor.Saved.self, from: JSONEncoder().encode(mon.checkpoint())))
        check(restored.flagged.map(\.id) == mon.flagged.map(\.id) && restored.alerts.last?.id == kept.id,
              "flags and flagged alerts survive restart")
    } catch { check(false, "flag checkpoint: \(error)") }
    mon.clearAlerts()
    check(mon.alerts.map(\.id) == [kept.id] && mon.unseen == 0, "clearing the list keeps flagged alerts")
    mon.toggleFlag(.alert(kept))
    mon.clearAlerts()
    check(mon.alerts.isEmpty, "an alert can be cleared once its flag is removed")
}

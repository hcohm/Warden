import Foundation

/// Deterministic fixtures. No live sampling, network requests or real files.
@MainActor
func testMeasurements() {
    let date = Date(timeIntervalSince1970: 1_800_000_000)
    let dateFormat = DateFormatter()
    dateFormat.locale = Locale(identifier: "en_US_POSIX")
    dateFormat.dateFormat = "EEE MMM d HH:mm:ss yyyy"
    func proc(_ pid: Int32, _ path: String, age: Double = 60) -> Proc {
        Proc(pid: pid, ppid: 1, uid: 501, cpu: 5, rss: 40,
             start: dateFormat.string(from: date.addingTimeInterval(-age)), path: path)
    }
    let a = proc(41, "/Applications/Studio.app/Contents/MacOS/Studio")
    let b = proc(42, "/Applications/Studio.app/Contents/MacOS/Render")
    let replacement = proc(41, a.path, age: 30)
    check(a.key != replacement.key && a.key != proc(41, "/other/path").key, "instance key includes start and path")
    var counters = CounterWindow()
    counters.begin(at: date)
    check(counters.change(a, 8_000_000_000).first == 0, "existing lifetime bytes start as a baseline")
    counters.begin(at: date.addingTimeInterval(2))
    _ = counters.change(b, 5)
    counters.begin(at: date.addingTimeInterval(4))
    let recovered = counters.change(a, 8_000_000_000)
    check(recovered.first == 0 && recovered.elapsed == 4, "a missing process row cannot replay lifetime bytes")
    counters.begin(at: date.addingTimeInterval(8))
    let afterGap = counters.change(a, 8_000_000_004, 10)
    check(afterGap.first == 4 && afterGap.second == 10 && afterGap.elapsed == 4, "deltas use elapsed valid time after a failed sample")
    counters.begin(at: date.addingTimeInterval(10))
    check(counters.change(a, 5, 1).first == 0, "counter reset rebaselines")
    check(counters.change(replacement, 10_000).first == 0, "same PID with older replacement gets its own baseline")
    let born = proc(43, "/tmp/test", age: -9)
    check(counters.change(born, 20, 30).second == 30, "new process born inside interval contributes lifetime bytes")
    counters.begin(at: date.addingTimeInterval(90))
    check(counters.change(born, 9_000_000).first == 0, "long suspension starts a fresh baseline")
    counters.begin(at: date.addingTimeInterval(92))
    _ = counters.change(a, 123)
    counters.begin(at: date.addingTimeInterval(91))
    check(counters.change(born, 10_000_000).first == 0, "rollback discards all baselines including omitted rows")
    counters = CounterWindow()
    counters.begin(at: date.addingTimeInterval(0.4))
    counters.begin(at: date.addingTimeInterval(2.4))
    check(counters.change(proc(44, "/tmp/copy", age: 0), 4_000_000_000).first == 4_000_000_000 &&
          counters.change(proc(45, "/tmp/older", age: 1), 4_000_000_000).first == 0,
          "a process born in the same second as the last sample counts, an older one does not")
    testAccounting()

    let header = ",bytes_in,bytes_out,\n"
    check(NetSampler.validatedSample("", succeeded: true) == nil &&
          NetSampler.validatedSample(header + "studio.41,40,50,\n", succeeded: false) == nil,
          "failed network sample is unavailable even with partial output")
    check(NetSampler.validatedSample(header, succeeded: true)?.isEmpty == true, "valid empty network read is distinct")
    check(NetSampler.validatedSample(header + "studio.41,40,unknown,\n", succeeded: true) == nil,
          "unparseable totals cannot zero a lifetime counter")
    var history = AppHistory()
    let net = NetProc(pid: b.pid, name: b.name, bytesIn: 100, bytesOut: 200, rateIn: 10, rateOut: 20)
    history.record([a, b], network: [b.pid: net], networkAvailable: true, at: date)
    let app = history[a.appKey]?.first
    check(history.count == 1 && app?.cpu == 10 && app?.rss == 80 && app?.rateOut == 20,
          "trend aggregates all app helpers")
    check(app?.hasWrites == false && app?.networkAvailable == true, "unknown writes differ from a valid traffic reading")
    var readable = b
    readable.written = 10
    readable.writeRate = 4
    history.record([a, readable], network: [:], networkAvailable: false, at: date.addingTimeInterval(2))
    let missing = history[a.appKey]?.last
    check(missing?.networkAvailable == false && missing?.hasWrites == true && missing?.writeRate == 4,
          "write visibility is aggregated independently of network availability")
    history.record([readable], network: [:], networkAvailable: true, at: date.addingTimeInterval(4))
    history.record([readable], network: [:], networkAvailable: true, at: date.addingTimeInterval(6))
    history.markGap()
    history.record([readable], network: [:], networkAvailable: true, at: date.addingTimeInterval(10))
    history.record([readable], network: [:], networkAvailable: true, at: date.addingTimeInterval(20))
    history.record([], network: [:], networkAvailable: true, at: date.addingTimeInterval(22))
    history.record([readable], network: [:], networkAvailable: true, at: date.addingTimeInterval(24))
    check(history[a.appKey]?.map(\.series) == [0, 1, 2, 2, 3, 4, 5],
          "chart breaks on unavailable counters, failed samples, long gaps and app absence")
    history.record([], network: [:], networkAvailable: true, at: date.addingTimeInterval(625))
    check(history.count == 0, "old trend points expire")
    for i in 0..<350 {
        history.append(AppSample(date: date.addingTimeInterval(Double(i))), for: a.appKey)
    }
    let dates = history[a.appKey]?.map(\.date)
    check(dates == (50..<350).map { date.addingTimeInterval(Double($0)) },
          "ring keeps 300 newest samples in chronological order across wrap")
    history.append(AppSample(date: date.addingTimeInterval(946)), for: a.appKey)
    check(history[a.appKey]?.count == 5, "old samples expire even for a running app")
    history.append(AppSample(date: date), for: a.appKey)
    check(history[a.appKey]?.count == 1, "clock rollback cannot mix a future sample into the chart")
    let watcher = FSWatcher(ignore: [])
    let path = "/tmp/sample/project.mov"
    func scan(_ size: Int64, _ owners: [Proc]) {
        watcher.observeScan(owners.map { FileObservation(writer: FileWriter($0), path: path, size: size) })
    }
    scan(0, [a])
    scan(100_000_000, [a])
    scan(101_000_000, [b])
    scan(111_000_000, [a, b])
    scan(111_000_000, [replacement])
    var snap: FileSnapshot?
    watcher.snapshot { snap = $0 }
    let deadline = Date().addingTimeInterval(5)
    while snap == nil, Date() < deadline { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }
    check(snap?.byProcess[a.key]?.first?.bytes == 100_000_000 && snap?.byProcess[b.key]?.first?.bytes == 1_000_000,
          "sequential writers get only their own observed growth")
    check(snap?.folders.first?.bytes == 111_000_000 && snap?.folders.first?.sharedBytes == 10_000_000,
          "ambiguous growth counted once and marked shared")
    check(snap?.byProcess[replacement.key] == nil, "late open on reused PID gets no historical growth")
    var old = Proc(pid: 8, ppid: 1, uid: 501, cpu: 0, rss: 0,
                   start: dateFormat.string(from: Date().addingTimeInterval(-5 * 86400)), path: "/opt/test")
    let quietNet = NetProc(pid: 8, name: old.name, bytesIn: 0, bytesOut: 0)
    let context = Flags.Context(procs: [old], net: [8: quietNet], grants: nil)
    check(!Flags.of(old, context).contains { $0.label == "Quiet now" }, "missing disk counters do not imply quiet")
    old.written = 0
    check(Flags.of(old, context).contains { $0.label == "Quiet now" }, "label describes current quiet without inventing a history")
}

@MainActor
private func testAccounting() {
    let path = "/opt/studio"
    let mon = Monitor(preview: true)
    let before = Date().addingTimeInterval(-2)
    mon.account([path: 10], at: before)
    mon.accountNet([path: (0, 20)], [], at: before)
    mon.resetDiskTotals()
    mon.resetNetworkTotals()
    let after = max(mon.networkSince, mon.totalsSince).addingTimeInterval(1)
    // Same executable, one process returning after a missed read and one with
    // a good baseline since reset. Only the latter belongs in the new totals.
    let changes = [CounterChange(path: path, start: before, first: 300, second: 400),
                   CounterChange(path: path, start: after, first: 3, second: 4)]
    mon.account(changes: changes, at: after.addingTimeInterval(2))
    mon.accountNet(changes: changes, [], at: after.addingTimeInterval(2))
    check(mon.totals[path] == 3 && mon.netTotals[path]?.bytesIn == 3 && mon.netTotals[path]?.bytesOut == 4,
          "mixed process samples keep only post-reset intervals in cumulative totals")
    check(mon.windows[path]?.map({ $0.1 }) == [10, 303] && mon.upWindows[path]?.map({ $0.1 }) == [20, 404],
          "resets preserve earlier and straddling intervals in alert windows")

    let disk = Monitor(preview: true)
    let base = Date()
    func capacity(_ gb: Int64) -> Sampler.Disk { .init(free: gb * 1_000_000_000, total: 100_000_000_000) }
    disk.recordDisk(capacity(30), at: base)
    disk.account(["/before": 20], at: base.addingTimeInterval(1))
    let peak = base.addingTimeInterval(30)
    disk.recordDisk(capacity(50), at: peak)
    disk.account([path: 9], at: peak.addingTimeInterval(5))
    let end = peak.addingTimeInterval(30)
    disk.appendDisk(capacity(40), at: end)
    disk.recordDisk(capacity(40), at: end)
    let drop = disk.alerts.first?.incident
    check(drop?.kind == .drop && drop?.start == peak && drop?.contributors.map(\.path) == [path],
          "drop after space is reclaimed uses only contributors since the peak")
    check(disk.freeHistory.count == 3 && drop?.free.count == 2, "staging a disk reading cannot duplicate incident evidence")
    let expired = Monitor(preview: true)
    expired.recordDisk(capacity(80), at: base)
    expired.recordDisk(capacity(45), at: base.addingTimeInterval(601))
    check(expired.alerts.isEmpty, "peaks before the ten-minute cutoff cannot trigger alerts")

    let rewind = before.addingTimeInterval(-120)
    mon.account([path: 7], at: rewind)
    mon.accountNet([path: (0, 8)], [], at: rewind)
    check(mon.windows[path]?.map({ $0.1 }) == [7] && mon.upWindows[path]?.map({ $0.1 }) == [8],
          "future readings cannot leak into rolled-back write or upload windows")
    mon.account([path: 5], at: rewind.addingTimeInterval(1))
    mon.accountNet([path: (0, 6)], [], at: rewind.addingTimeInterval(1))
    check(mon.totals[path] == 8 && mon.netTotals[path]?.bytesOut == 10,
          "reset timestamps cannot suppress totals indefinitely after a clock rollback")
    disk.recordDisk(capacity(55), at: rewind)
    disk.recordDisk(capacity(45), at: rewind.addingTimeInterval(30))
    check(disk.alerts.count == 2 && disk.alerts.first?.incident?.start == rewind && disk.freeHistory.count == 2,
          "disk monitoring resumes immediately after a rollback without future cooldowns or readings")
}

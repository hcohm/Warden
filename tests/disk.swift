import Foundation

@MainActor
func testDisk() {
    testFileCreationOrder()
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent("warden-disk-" + UUID().uuidString)
    let child = root.appendingPathComponent("child")
    let direct = root.appendingPathComponent("direct\nfile")
    let nested = child.appendingPathComponent("nested")
    let location = DiskLocation.folder(root.path)
    defer { try? fm.removeItem(at: root) }

    do {
        try fm.createDirectory(at: child, withIntermediateDirectories: true)
        try Data(repeating: 71, count: 32_768).write(to: direct)
        try Data(repeating: 77, count: 16_384).write(to: nested)
        try fm.createSymbolicLink(at: child.appendingPathComponent("loop"), withDestinationURL: root)
        try fm.linkItem(at: nested, to: child.appendingPathComponent("second-name"))
        for n in 0..<41 { try Data().write(to: root.appendingPathComponent("empty-\(n)")) }

        let first = try DiskReport.read(location)
        let file = first.entries.first { $0.path == direct.path }
        let folder = first.entries.first { $0.path == child.path }
        check(first.entries.count == 43 && first.skipped == 0 && file?.isDirectory == false && (file?.bytes ?? 0) > 0,
              "disk scan includes direct files, newlines and more than 40 entries")
        check(folder?.isDirectory == true && (folder?.bytes ?? 0) > 0 && first.total >= first.entries.reduce(0) { $0 + $1.bytes },
              "disk scan groups nested files and does not recurse into a symlink loop")
        try fm.removeItem(at: child.appendingPathComponent("second-name"))
        let unlinked = try DiskReport.read(location)
        check(unlinked.total == first.total, "two names of the same file are counted once")
        try fm.removeItem(at: direct)
        try Data(repeating: 99, count: 262_144).write(to: nested)
        var second = try DiskReport.read(location)
        var incomplete = second
        incomplete.skipped = 1
        incomplete.compare(to: first)
        check(incomplete.change == nil && !incomplete.entries.contains(where: \.removed),
              "partial scan never invents removals")
        second.compare(to: first)
        check(second.change == second.total - first.total &&
              second.entries.contains { $0.path == direct.path && $0.removed && $0.change == -(file?.bytes ?? 0) } &&
              second.entries.contains { $0.path == child.path && ($0.change ?? 0) > 0 },
              "disk comparison captures folder growth and direct file removal")
        MainActor.assumeIsolated {
            let scanner = DiskScanner()
            scanner.open(location)
            let timeout = Date().addingTimeInterval(3)
            while scanner.busy && Date() < timeout {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            check(scanner.report?.total == second.total, "background scan publishes its own total")
            scanner.open(.folder(child.path))
            scanner.cancel()
            RunLoop.main.run(until: Date().addingTimeInterval(0.03))
            check(!scanner.busy && scanner.report == nil && scanner.message != nil && scanner.canGoBack,
                  "cancelled scan cannot display the previous or late-arriving total")
        }
        let log = root.appendingPathComponent("rotation.log")
        try Data(repeating: 65, count: 6 << 20).write(to: log)
        for line in ["first", "second"] { Monitor.log(line, to: log) }
        let rotated = try fm.attributesOfItem(atPath: log.path + ".1")[.size] as? Int
        let kept = try String(contentsOf: log, encoding: .utf8)
        check(rotated == 6 << 20 && kept == "first\nsecond\n",
              "a full log rotates once and keeps its history")
        do {
            _ = try DiskReport.read(.folder(direct.path))
            check(false, "missing folder must fail a scan")
        } catch { check(true, "missing folder fails instead of appearing empty") }
    } catch { check(false, "disk fixture: \(error)") }

    let start = Date(timeIntervalSince1970: 1_000)
    let history = [0, 30, 1_140].map { FreeSample(date: start.addingTimeInterval(Double($0)), free: 500) }
    let trend = SpaceTrend(history, seconds: 3_600)
    check(trend.span == 1_140 && trend.hasGaps && trend.points.map(\.series) == [0, 0, 1],
          "chart labels 19 minutes of actual coverage and breaks at sampling gaps")
}

/// Simulate the two inputs without depending on live FSEvents or wall-clock timing.
@MainActor private func testFileCreationOrder() {
    let start = Date(timeIntervalSince1970: 10_000)
    let later = start.addingTimeInterval(1)
    let path = "/sample/export"
    let a = FileWriter(pid: 101)
    let b = FileWriter(pid: 102)
    var history = FileSizeHistory()
    let scan = history.scan(path, size: 100, owners: [a], at: start)
    let create = history.event(path, size: 100, created: true, at: later)
    let duplicate = history.event(path, size: 100, created: true, at: later)
    check(scan == 0 && create.initial?.size == 100 && create.delta == 0 &&
          duplicate.initial == nil && duplicate.delta == 0,
          "a delayed creation credits the entire initial size exactly once")

    history = FileSizeHistory()
    _ = history.scan(path, size: 100, owners: [a], at: start)
    let between = history.scan(path, size: 110, owners: [b], at: later)
    let extended = history.event(path, size: 125, created: true, at: later)
    check(extended.initial?.owners == [a] && extended.initial?.size == 100 && between == 10 && extended.delta == 15,
          "creation keeps the original writer separate from later growth")
    let removal = history.event(path, size: nil, created: false, at: later)
    let recreated = history.event(path, size: 90, created: true, at: later)
    let after = history.scan(path, size: 105, owners: [b], at: later)
    check(removal.delta == -125 && recreated.initial == nil && recreated.delta == 90 && after == 15,
          "event-first creation after removal starts fresh and later scans add only growth")

    history = FileSizeHistory()
    _ = history.scan(path, size: 50, owners: [a, b], at: start)
    let gone = history.event(path, size: nil, created: true, at: later)
    check(gone.initial?.owners == [a, b] && gone.initial?.size == 50 && gone.delta == -50,
          "a shared file created and removed in one batch contributes zero net folder growth")
    _ = history.scan(path, size: 1_000, owners: [a], at: start)
    let existing = history.event(path, size: 1_005, created: false, at: later)
    let other = path + "-old"
    _ = history.scan(other, size: 500, owners: [b], at: start)
    let late = history.event(other, size: 550, created: true, at: start.addingTimeInterval(60))
    check(existing.initial == nil && existing.delta == 5 && late.initial == nil && late.delta == 50,
          "existing files and expired observations never replay the initial size")
}

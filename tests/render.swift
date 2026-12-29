import AppKit
import SwiftUI

/// Optional layout smoke test. Never opens a visible window, subscribes to live
/// samples, changes user preferences, or invokes any of the displayed actions.
@MainActor
func renderFixtures(to directory: URL) throws {
    _ = NSApplication.shared
    NSApp.setActivationPolicy(.prohibited)
    try verifyDashboardWindow()
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    for scheme in [ColorScheme.light, .dark] {
        let mon = sampleMonitor()
        let suffix = scheme == .light ? "light" : "dark"
        func capture<V: View>(_ view: V, _ name: String, contentSize: NSSize? = nil) throws {
            let hosting = NSHostingView(rootView: view.environmentObject(mon)
                .environmentObject(DiskScanner())
                .background(Color(nsColor: .windowBackgroundColor))
                .environment(\.colorScheme, scheme))
            let size: NSSize
            if let contentSize {
                size = contentSize
            } else if name == "confirm" {
                size = NSSize(width: 510, height: ceil(hosting.fittingSize.height))
            } else if name.hasSuffix("-compact") {
                size = NSSize(width: 910, height: 575)
            } else {
                size = NSSize(width: 1080, height: 720)
            }
            let rect = NSRect(origin: .zero, size: size)
            let window = NSWindow(contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
            window.appearance = NSAppearance(named: scheme == .light ? .aqua : .darkAqua)
            window.contentView = hosting
            defer { window.contentView = nil }
            window.setContentSize(size)
            hosting.frame = rect
            window.displayIfNeeded()
            // AppKit lists and chart layout complete on a subsequent main run-loop pass.
            RunLoop.main.run(until: Date().addingTimeInterval(0.20))
            hosting.layoutSubtreeIfNeeded()
            guard let bitmap = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds),
                  bitmap.pixelsWide >= Int(size.width), bitmap.pixelsHigh >= Int(size.height) else {
                throw CocoaError(.coderInvalidValue)
            }
            hosting.cacheDisplay(in: hosting.bounds, to: bitmap)
            guard let data = bitmap.representation(using: .png, properties: [:]) else {
                throw CocoaError(.fileWriteUnknown)
            }
            try data.write(to: directory.appendingPathComponent("\(name)-\(suffix).png"), options: .atomic)
        }

        try capture(Dashboard(), "dashboard", contentSize: Dashboard.initialSize)
        try capture(Dashboard(), "dashboard-compact", contentSize: Dashboard.minimumSize)
        for tab in Tab.allCases {
            mon.inspectorTab = tab
            mon.selectedProcess = nil
            mon.selectedAlertID = nil
            try capture(InspectorView(), tab.rawValue.lowercased().replacingOccurrences(of: " ", with: "-"))
            if tab == .disk { try capture(InspectorView(), "disk-compact") }
        }
        mon.inspectorTab = .alerts
        mon.selectedAlertID = mon.alerts.first?.id
        try capture(InspectorView(), "incident")
        mon.selectedAlertID = nil
        mon.inspectorTab = .live
        mon.selectedProcess = mon.procs.first
        try capture(InspectorView(), "detail")
        mon.selectedProcess = nil
        mon.inspectorTab = .purge
        try capture(InspectorView(), "review-compact")
        mon.review(Array(mon.procs.prefix(2)), force: true, bulk: true)
        if let request = mon.confirm { try capture(ConfirmCard(r: request), "confirm") }
        mon.confirm = nil
    }
}

/// Exercise the actual titled window as well as the offscreen view snapshots.
@MainActor
private func verifyDashboardWindow() throws {
    let monitor = sampleMonitor()
    let name = "DashboardTest-\(UUID().uuidString)"
    defer { NSWindow.removeFrame(usingName: name) }
    let window = DashboardController.makeWindow(monitor: monitor, anchor: nil, frameName: name)
    guard window.styleMask.contains(.resizable), window.contentMinSize == Dashboard.minimumSize,
          window.contentView?.frame.size == Dashboard.initialSize else {
        throw CocoaError(.coderInvalidValue, userInfo: [NSLocalizedDescriptionKey: "Incorrect dashboard sizing constraints"])
    }
    let resized = NSSize(width: 565, height: 585)
    for size in [Dashboard.minimumSize, resized] {
        window.setContentSize(size)
        RunLoop.main.run(until: Date().addingTimeInterval(0.1))
        window.contentView?.layoutSubtreeIfNeeded()
        guard window.contentView?.frame.size == size else {
            throw CocoaError(.coderInvalidValue, userInfo: [NSLocalizedDescriptionKey: "Dashboard did not resize to \(size)"])
        }
    }
    window.saveFrame(usingName: name)
    window.close()
    window.setFrameAutosaveName("")
    let reopened = DashboardController.makeWindow(monitor: monitor, anchor: nil, frameName: name)
    defer { reopened.close() }
    guard reopened.contentView?.frame.size == resized else {
        throw CocoaError(.coderInvalidValue, userInfo: [NSLocalizedDescriptionKey: "Dashboard did not restore its resized frame"])
    }
    print("PASS dashboard window resizes and restores the saved size")
}

@MainActor
private func sampleMonitor() -> Monitor {
    let mon = Monitor(preview: true)
    let now = Date()
    let start = DateFormatter()
    start.locale = Locale(identifier: "en_US_POSIX")
    start.dateFormat = "EEE MMM d HH:mm:ss yyyy"
    mon.lastSampleAt = now
    mon.inspectorVisible = true
    mon.totalsSince = now.addingTimeInterval(-18_000)
    mon.networkSince = mon.totalsSince
    mon.cpuTotal = 24
    mon.memUsed = 11_200_000_000
    mon.disk = Sampler.Disk(free: 74_000_000_000, important: 90_000_000_000, total: 1_000_000_000_000)
    for i in 0...120 {
        let remaining = 120 - i
        let loss = min(20, remaining) * 300_000_000
        let wobble = 180_000_000 * sin(Double(remaining) / 5)
        mon.freeHistory.append(FreeSample(date: now.addingTimeInterval(Double(-30 * remaining)),
                                         free: 74_000_000_000 + Int64(loss) + Int64(wobble)))
    }
    let names = ["Copper Studio", "Render Helper", "Orbit Sync", "Trellis", "Mica", "Harbor Mail",
                 "Mica Updater", "Memo", "Maple", "Pine Player", "Wave Recorder", "Pixel Tools"]
    for (i, name) in names.enumerated() {
        let id = Int32(91_200 + i)
        let app = i == 1 ? names[0] : name
        let bundle = "example." + app.lowercased().replacingOccurrences(of: " ", with: "-")
        let path = "/Applications/\(app).app/Contents/MacOS/\(name)"
        let process = Proc(pid: id, ppid: i == 1 ? id - 1 : 1, uid: getuid(), cpu: 133 / Double(1 + i * 2),
                           rss: UInt64(2_800_000_000 / (i + 1)), start: start.string(from: mon.totalsSince),
                           path: path, bundleID: bundle, teamID: "DEMO123", signed: i != 6,
                           written: UInt64(5_400_000_000 / (1 + i * 4)), writeRate: 62_000_000 / Double(1 + i * i * 2))
        mon.procs.append(process)
        mon.totals[path] = process.written
        mon.writeRateTotal += process.writeRate
        if i < 6 {
            let conn = NetConn(proto: "tcp4", local: "192.168.10.11:\(50100 + i)",
                               remoteIP: "203.0.113.\(10 + i)", remotePort: "443",
                               bytesIn: 380_000_000, bytesOut: 92_000_000)
            let traffic = NetProc(pid: id, name: name, bytesIn: conn.bytesIn, bytesOut: conn.bytesOut,
                                  conns: [conn], rateIn: 6_400_000 / Double(i + 1), rateOut: 570_000 / Double(i + 1))
            mon.net[id] = traffic
            mon.netRateIn += traffic.rateIn
            mon.netRateOut += traffic.rateOut
            mon.netTotals[path] = NetTotal(bytesIn: conn.bytesIn, bytesOut: conn.bytesOut)
            mon.newDests.append(NetEvent(date: now.addingTimeInterval(Double(-130 * i)), path: path,
                                         ip: conn.remoteIP, port: conn.remotePort, proto: conn.proto))
        }
    }
    let studio = mon.procs[0]
    mon.networkAvailable = true
    mon.tccGrants = ["example.copper-studio": ["Camera", "Microphone"], "example.orbit-sync": ["Full Disk Access"]]
    mon.whitelist = [WLEntry(kind: .app, value: "example.harbor-mail", team: "DEMO123", label: "Harbor Mail")]
    let updater = WLEntry(kind: .app, value: "example.mica-updater", team: "DEMO123", label: "Mica Updater")
    mon.blocklist = [BlockEntry(rule: updater, jobs: ["gui/501/example.mica-updater"], recordedPriorState: true)]
    let folder = "/Users/demo/Movies/Exports"
    let output = folder + "/Forest.mov"
    mon.files.folders = [
        FolderActivity(folder: folder, bytes: 4_800_000_000, events: 164, pids: [studio.pid], writerNames: [studio.name]),
        FolderActivity(folder: "/Users/demo/Library/Caches/Orbit", bytes: 760_000_000, events: 29,
                       pids: [mon.procs[2].pid], writerNames: ["Orbit Sync"]),
        FolderActivity(folder: "/private/var/tmp", bytes: 122_000_000, events: 6, pids: [])
    ]
    mon.files.byProcess[studio.key] = [FileTouch(path: output, bytes: 4_800_000_000, events: 164)]
    mon.openWrites[studio.pid] = [OpenFile(path: output, size: 4_800_000_000, growth: 61_000_000)]
    for i in 0...120 {
        let phase = Double(i)
        let sample = AppSample(date: now.addingTimeInterval(5 * (phase - 120)),
                               cpu: 123 + 35 * sin(phase / 8), rss: 3_900_000_000 + UInt64(i * 2_500_000),
                               writeRate: 55_000_000 + 18_000_000 * cos(phase / 6),
                               rateIn: 6_300_000 + 1_000_000 * sin(phase / 9), rateOut: 600_000)
        mon.history.append(sample, for: studio.appKey)
    }
    mon.windows = [studio.path: [(now, 5_400_000_000)], mon.procs[2].path: [(now, 810_000_000)]]
    let incident = mon.incident(.drop, from: now.addingTimeInterval(-600), to: now)
    let earlier = mon.incident(.write, from: now.addingTimeInterval(-780), to: now.addingTimeInterval(-180), subject: studio.path)
    mon.raise("Copper Studio wrote 3.2 GB in 10 minutes", "Large files were observed in Movies/Exports.", incident: earlier)
    mon.raise("Free space dropped 6 GB in 10 minutes", "74 GB free. Copper Studio wrote 5.4 GB.", incident: incident)
    mon.accountNet([:], mon.newDests, at: now)
    mon.flagged = [.alert(mon.alerts[0]), .address("203.0.113.12"), .file(folder), .app(studio.path), .app("/Applications/Lantern.app")]
    return mon
}

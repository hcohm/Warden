import SwiftUI
import AppKit
import Charts

private func revealInFinder(_ path: String) {
    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
}

struct RevealButton: View {
    let path: String
    var body: some View {
        Button { revealInFinder(path) } label: { Image(systemName: "magnifyingglass") }
            .buttonStyle(.borderless)
            .help("Reveal in Finder")
            .accessibilityLabel("Reveal \(Fmt.path(path)) in Finder")
    }
}

struct DiskView: View {
    @EnvironmentObject var mon: Monitor
    @EnvironmentObject var scan: DiskScanner

    var body: some View {
        ScrollViewReader { reader in
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    FreeSpaceView(disk: mon.disk, history: mon.freeHistory,
                                  incidents: mon.alerts.compactMap(DiskIncident.init)) { id in
                        mon.selectedAlertID = id
                        mon.inspectorTab = .alerts
                    }.equatable()
                    Divider()
                    GrowingFolders { path in
                        scan.open(.folder(path))
                        reader.scrollTo("folder-browser", anchor: .top)
                    }
                    Divider()
                    FolderBrowser().id("folder-browser")
                    Divider()
                    TopWriters()
                }
                .padding(20)
            }
        }
        .onAppear { if !mon.preview { scan.checkSnapshots() } }
    }
}

/// Keep saved evidence out of the chart's comparison and rendering work.
struct DiskIncident: Identifiable, Equatable {
    let id: UUID
    let date: Date
    let title: String

    init?(_ alert: WardenAlert) {
        guard let kind = alert.incident?.kind, kind == .drop || kind == .low || kind == .write else { return nil }
        id = alert.id
        date = alert.date
        title = alert.title
    }

    var label: String { "\(date.formatted(date: .omitted, time: .standard)) · \(title)" }
}

private struct FreeSpaceView: View, Equatable {
    let disk: Sampler.Disk
    let history: [FreeSample]
    let incidents: [DiskIncident]
    let openIncident: (UUID) -> Void

    // Disk readings arrive every 30 s. Avoid rebuilding the chart on each process refresh.
    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.disk.free == rhs.disk.free && lhs.disk.total == rhs.disk.total &&
        lhs.disk.important == rhs.disk.important && lhs.history.count == rhs.history.count &&
        lhs.history.last?.date == rhs.history.last?.date && lhs.history.first?.date == rhs.history.first?.date &&
        lhs.incidents == rhs.incidents
    }
    @State private var hours = 24
    @State private var cursor: Date?

    var body: some View {
        let trend = SpaceTrend(history, seconds: Double(hours) * 3600)
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                if disk.total > 0 {
                    Text("\(Fmt.bytes(disk.free)) free of \(Fmt.bytes(disk.total))").font(.title2.bold())
                    if disk.important > disk.free {
                        Text("+\(Fmt.bytes(disk.important - disk.free)) purgeable").foregroundStyle(.secondary)
                    }
                } else {
                    Text("Free space unavailable").font(.headline)
                }
                Spacer()
                Picker("Chart range", selection: $hours) {
                    Text("1 hour").tag(1)
                    Text("24 hours").tag(24)
                }
                .labelsHidden().pickerStyle(.segmented).frame(width: 156)
                .onChange(of: hours) { _, _ in cursor = nil }
            }
            if let first = trend.points.first, let last = trend.points.last, trend.span > 0 {
                let delta = last.sample.free - first.sample.free
                let visible = incidents.filter { (first.sample.date...last.sample.date).contains($0.date) }
                HStack {
                    Text("\(Fmt.signed(delta)) over \(duration(trend.span))").fontWeight(.medium)
                        .foregroundStyle(delta < 0 ? Color.orange : .primary)
                    if trend.hasGaps { Text("Gaps in readings").foregroundStyle(.secondary) }
                    Spacer()
                    let selected = nearest(in: trend) ?? last.sample
                    Text("\(selected.date.formatted(date: .abbreviated, time: .shortened)) · \(Fmt.bytes(selected.free)) free")
                        .foregroundStyle(.secondary)
                }
                .font(.callout.monospacedDigit())
                Chart {
                    // A time marker doesn't imply a capacity reading at that instant.
                    ForEach(visible) { incident in
                        RuleMark(x: .value("Disk incident", incident.date))
                            .lineStyle(StrokeStyle(lineWidth: 1.5, dash: [3, 3]))
                            .foregroundStyle(Color.orange.opacity(0.8))
                            .accessibilityLabel(incident.title)
                    }
                    ForEach(trend.points) { point in
                        LineMark(x: .value("Time", point.sample.date),
                                 y: .value("Free GB", Double(point.sample.free) / 1e9),
                                 series: .value("Period", point.series))
                            .foregroundStyle(Color.accentColor)
                    }
                    if let s = nearest(in: trend) {
                        RuleMark(x: .value("Selected time", s.date)).foregroundStyle(.secondary)
                        PointMark(x: .value("Time", s.date), y: .value("Free GB", Double(s.free) / 1e9))
                            .foregroundStyle(Color.accentColor)
                    }
                }
                .timeAxis()
                .chartXSelection(value: $cursor)
                .chartYScale(domain: .automatic(includesZero: false))
                .frame(height: 110)
                .accessibilityLabel("Free space in gigabytes")
                if let latest = visible.first {
                    HStack {
                        Image(systemName: "exclamationmark.circle.fill").foregroundStyle(.orange)
                            .accessibilityHidden(true)
                        Button(latest.label) { openIncident(latest.id) }
                            .buttonStyle(.link).lineLimit(1)
                            .help("Open incident in Alerts · \(latest.label)")
                        Spacer()
                        if visible.count > 1 {
                            Menu("All \(visible.count) incidents") {
                                ForEach(visible) { incident in
                                    Button(incident.label) { openIncident(incident.id) }
                                }
                            }.fixedSize()
                        }
                    }.font(.callout)
                }
            } else {
                Text("The chart will appear after two free-space readings.").foregroundStyle(.secondary)
            }
        }
    }

    private func duration(_ seconds: TimeInterval) -> String {
        let units: Set<Duration.UnitsFormatStyle.Unit> = seconds < 60 ? [.seconds] : [.hours, .minutes]
        return Duration.seconds(seconds).formatted(.units(allowed: units, width: .abbreviated, fractionalPart: .hide(rounded: .down)))
    }

    private func nearest(in trend: SpaceTrend) -> FreeSample? {
        guard let cursor else { return nil }
        return trend.points.min { abs($0.sample.date.timeIntervalSince(cursor)) < abs($1.sample.date.timeIntervalSince(cursor)) }?.sample
    }
}

private struct GrowingFolders: View {
    @EnvironmentObject var mon: Monitor
    let browse: (String) -> Void
    @State private var expanded = false

    var body: some View {
        let folders = mon.files.folders.filter { $0.bytes > 0 }
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Growing folders").font(.headline)
                Text("Past 10 minutes").foregroundStyle(.secondary)
                Spacer()
                if folders.count > 5 {
                    Button(expanded ? "Show fewer" : "Show all \(folders.count)") { expanded.toggle() }
                        .buttonStyle(.link)
                }
            }
            if let status = mon.files.status {
                Label(status, systemImage: "exclamationmark.triangle").foregroundStyle(.secondary)
            } else if folders.isEmpty {
                Text("No folder growth observed yet.").foregroundStyle(.secondary)
            }
            LazyVStack(alignment: .leading, spacing: 8) {
                ForEach(folders.prefix(expanded ? folders.count : 5)) { f in
                    HStack {
                        Button { browse(f.folder) } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(Fmt.path(f.folder)).lineLimit(1).truncationMode(.head)
                                Text(writerSummary(f)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("Scan \(f.folder)\n\(writerSummary(f))")
                        Text(Fmt.signed(f.bytes)).monospacedDigit()
                        FlagButton(.file(f.folder))
                        RevealButton(path: f.folder)
                    }
                }
            }
            Text("Select a folder to scan it. Growth tracks changes in file size. Listed apps had files open for writing and may share them.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func writerSummary(_ folder: FolderActivity) -> String {
        let apps = folder.writerNames.isEmpty ? "Unattributed" : folder.writerNames.joined(separator: ", ")
        return folder.sharedBytes > 0 ? "\(apps) · \(Fmt.bytes(folder.sharedBytes)) shared" : apps
    }
}

private struct TopWriters: View {
    @EnvironmentObject var mon: Monitor
    @State private var confirming = false
    @State private var expanded = false

    var body: some View {
        let totals = mon.totals.sorted { $0.value > $1.value }
        let processes = Dictionary(grouping: mon.procs, by: \.path)
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Disk writes").font(.headline)
                Text("Since \(mon.diskTotalsSince.formatted(date: .abbreviated, time: .shortened))").foregroundStyle(.secondary)
                Spacer()
                if totals.count > 8 {
                    Button(expanded ? "Show fewer" : "Show all \(totals.count)") { expanded.toggle() }
                        .buttonStyle(.link)
                }
                Button("Reset disk totals…") { confirming = true }
                    .disabled(totals.isEmpty)
                    .confirmationDialog("Reset disk write totals?", isPresented: $confirming) {
                        Button("Reset disk totals", role: .destructive) { mon.resetDiskTotals() }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text("Network totals, alerts and rolling alert windows will be kept.")
                    }
            }
            if totals.isEmpty { Text("No writes counted yet.").foregroundStyle(.secondary) }
            LazyVStack(spacing: 7) {
                ForEach(totals.prefix(expanded ? totals.count : 8), id: \.key) { path, bytes in
                    let matches = processes[path] ?? []
                    HStack {
                        AppIcon(path: path)
                        Text((path as NSString).lastPathComponent).lineLimit(1).help(path)
                        AppFlags(matches)
                        Spacer()
                        if matches.count == 1, let p = matches.first {
                            Button("Inspect live process") { mon.inspect(p) }.buttonStyle(.link)
                        }
                        Text(Fmt.bytes(bytes)).monospacedDigit().frame(minWidth: 88, alignment: .trailing)
                        FlagButton(.app(path))
                        RevealButton(path: path)
                    }
                }
            }
            Text("Physical writes by executable include temporary files, even after deletion. File growth and free space can differ.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }
}

private struct FolderBrowser: View {
    @EnvironmentObject var scan: DiskScanner
    @State private var limit = 30

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("What’s taking space").font(.headline)
                Spacer()
                Button("Usual suspects") { scan.open(.suspects) }
                Menu("Scan location") {
                    ForEach(DiskLocation.roots, id: \.1) { name, path in
                        Button(name) { scan.open(.folder(path)) }
                    }
                    Divider()
                    Button("Choose folder…", action: chooseFolder)
                }
                .fixedSize()
            }
            if let location = scan.location {
                HStack {
                    if scan.canGoBack {
                        Button(action: scan.goBack) { Label("Back", systemImage: "chevron.left") }
                    }
                    Text(location.title).lineLimit(1).truncationMode(.head).help(location.title)
                    Spacer()
                    if scan.busy {
                        ProgressView().controlSize(.small)
                        Button("Stop", action: scan.cancel)
                    } else {
                        if let report = scan.report {
                            Text((report.skipped > 0 ? "At least " : "") + Fmt.bytes(report.total)).fontWeight(.semibold)
                            if let change = report.change { Text(Fmt.signed(change)).monospacedDigit() }
                        }
                        if scan.baseline?.location != location {
                            Button("Rescan") { scan.open(location) }
                        }
                    }
                }
            }
            if let message = scan.message { Text(message).foregroundStyle(.secondary) }
            if let base = scan.baseline {
                HStack {
                    Text("Baseline · \(base.location.title) · \(base.date.formatted(date: .abbreviated, time: .shortened))")
                        .lineLimit(1).truncationMode(.middle).help(base.location.title)
                    Spacer()
                    Button("Rescan and compare") { scan.open(base.location) }
                    Button("Clear baseline", action: scan.clearBaseline)
                }
                .disabled(scan.busy)
            } else if let result = scan.report, result.skipped == 0 {
                HStack {
                    Button("Save baseline", action: scan.pin)
                    Text("Compare this scan with a later scan during this session.").foregroundStyle(.secondary)
                }
            }
            if let result = scan.report {
                if result.skipped > 0 {
                    Label("Partial scan. \(result.skipped) items couldn’t be read. Choose a smaller folder or review Full Disk Access. Comparisons are paused.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.secondary)
                }
                if result.entries.isEmpty {
                    Text(result.skipped > 0 ? "No readable items." : "No items found.").foregroundStyle(.secondary)
                } else {
                    listing(result)
                }
            }
            if let n = scan.snapshots, n > 0 {
                Text("Time Machine local snapshots detected (\(n)). macOS manages their storage automatically.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Text("Scans measure allocated space on the selected volume, including files directly in the folder. Shared storage and filesystem metadata can affect totals.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .onChange(of: scan.report?.date) { _, _ in limit = 30 }
    }

    private func listing(_ result: DiskReport) -> some View {
        let largest = max(result.entries.lazy.map(\.bytes).max() ?? 1, 1)
        return LazyVStack(alignment: .leading, spacing: 7) {
            Text("Scanned \(result.date.formatted(date: .abbreviated, time: .shortened)) · \(result.comparedAt == nil ? "Largest first" : "Largest changes first")")
                .font(.caption).foregroundStyle(.secondary)
            ForEach(result.entries.prefix(limit)) { row in
                HStack {
                    Button {
                        if row.isDirectory { scan.open(.folder(row.path)) }
                        else { revealInFinder(row.path) }
                    } label: {
                        HStack {
                            Image(systemName: row.isDirectory ? "folder" : "doc").foregroundStyle(.secondary)
                                .frame(width: 16)
                            Text(result.location == .suspects ? Fmt.path(row.path) : Fmt.clean(row.name))
                                .lineLimit(1).truncationMode(.middle)
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).disabled(row.removed).help(row.path)
                    if let change = row.change {
                        Text(change == 0 ? "Unchanged" : Fmt.signed(change)).font(.caption.monospacedDigit())
                            .foregroundStyle(change > 0 ? Color.orange : .secondary)
                    }
                    ProgressView(value: Double(row.bytes) / Double(largest))
                        .frame(width: 64).accessibilityHidden(true)
                    Text(row.removed ? "Removed" : Fmt.bytes(row.bytes)).monospacedDigit()
                        .frame(minWidth: 94, alignment: .trailing)
                    FlagButton(.file(row.path))
                    RevealButton(path: row.path).disabled(row.removed)
                }
            }
            if result.entries.count > limit {
                Button("Show more · \(limit) of \(result.entries.count) items") { limit += 100 }
                    .buttonStyle(.link)
            }
        }
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.prompt = "Scan"
        if panel.runModal() == .OK, let url = panel.url { scan.open(.folder(url.path)) }
    }
}

import SwiftUI
import AppKit
import Charts

@MainActor func host(_ ip: String) -> String {
    guard UserDefaults.standard.bool(forKey: Keys.resolveHosts) else { return ip }
    if let n = HostResolver.shared.name(ip) { return n }
    HostResolver.shared.request(ip)
    return ip
}

private enum NetSort: String, CaseIterable {
    case now = "Activity", total = "Since reset", destinations = "Destinations"
}

struct NetView: View {
    @EnvironmentObject var mon: Monitor
    @EnvironmentObject var filters: InspectorFilters
    @AppStorage("networkPage") private var sort: NetSort = .now

    func matches(_ parts: String...) -> Bool {
        filters.netQuery.isEmpty || parts.contains { $0.localizedCaseInsensitiveContains(filters.netQuery) }
    }

    var body: some View {
        VStack(spacing: 12) {
            HStack(spacing: 18) {
                Stat(label: "Download", value: mon.networkAvailable ? Fmt.speed(mon.netRateIn) : "Unavailable", hot: false)
                Stat(label: "Upload", value: mon.networkAvailable ? Fmt.speed(mon.netRateOut) : "Unavailable", hot: false)
                Spacer()
                Picker("Traffic", selection: $sort) {
                    ForEach(NetSort.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.pickerStyle(.segmented).labelsHidden().frame(width: 350)
            }
            SearchBox(prompt: sort == .total ? "Filter by executable or path" : "Find an app, hostname, IP or port", query: $filters.netQuery)
            switch sort {
            case .now: activity
            case .total: totals
            case .destinations: destinations
            }
            Text("Monitoring only · Displayed rates include observed processes. New destinations exclude local addresses.")
                .font(.caption).foregroundStyle(.secondary)
        }.padding(18)
    }

    private var activity: some View {
        let processes = mon.procs.filter { p in
            guard let n = mon.net[p.pid], !n.conns.isEmpty || n.rateIn + n.rateOut > 0 else { return false }
            return matches(p.path) || n.conns.contains { matches($0.remoteIP, $0.remotePort, host($0.remoteIP), $0.local) }
        }
        let groups = Dictionary(grouping: processes, by: \.appKey).map { path, members in
            NetworkGroup(path: path, members: members, network: mon.net)
        }.sorted { $0.traffic > $1.traffic }
        return List {
            ForEach(groups) { group in
                if group.members.count > 1 {
                    DisclosureGroup {
                        ForEach(group.members) { p in connectionRow(p) }
                    } label: {
                        HStack {
                            AppIcon(path: group.path)
                            Text((group.path as NSString).lastPathComponent).fontWeight(.medium)
                            Text("\(group.members.count) processes").foregroundStyle(.secondary)
                            AppFlags(group.members)
                            flaggedAddresses(group.members)
                            Spacer()
                            traffic(Fmt.speed(group.down), Fmt.speed(group.up))
                            FlagButton(.app(group.path))
                        }
                    }
                } else if let p = group.members.first { connectionRow(p) }
            }
        }.listStyle(.inset)
        .overlay { if groups.isEmpty { Text(mon.networkAvailable ? "No matching activity." : "Waiting for a network reading…").foregroundStyle(.secondary) } }
    }

    private func connectionRow(_ p: Proc) -> some View {
        let n = mon.net[p.pid]
        let count = n?.conns.count ?? 0
        let peer = n?.conns.first { matches($0.remoteIP, $0.remotePort, host($0.remoteIP), $0.local) } ?? n?.conns.first
        return HStack {
            Button { mon.inspect(p) } label: {
                HStack {
                    AppIcon(path: p.appKey)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(p.displayName).lineLimit(1)
                        Text((count == 1 ? "1 connection" : "\(count) connections") + (peer.map { " · \(host($0.remoteIP)):\($0.remotePort)" } ?? ""))
                            .lineLimit(1).font(.caption).foregroundStyle(.secondary)
                    }
                    AppFlags([p])
                    flaggedAddresses([p])
                    Spacer()
                    traffic(Fmt.speed(n?.rateIn ?? 0), Fmt.speed(n?.rateOut ?? 0))
                }.contentShape(Rectangle()).padding(.vertical, 4)
            }.buttonStyle(.plain)
            FlagButton(.app(p.path))
        }
    }

    /// Marks an app that's connected to an address the user flagged.
    @ViewBuilder private func flaggedAddresses(_ processes: [Proc]) -> some View {
        let ips = Set(processes.flatMap { mon.net[$0.pid]?.conns ?? [] }.map(\.remoteIP)).filter { mon.isFlagged(.address($0)) }.sorted()
        if let ip = ips.first {
            let shown = ips.count == 1 ? host(ip) : "\(ips.count) flagged addresses"
            Text("\(Image(systemName: "flag.fill")) \(shown)")  // a Label would shift the list's separator
                .font(.caption).lineLimit(1).truncationMode(.middle).foregroundStyle(Color.accentColor)
                .help("Connected to " + ips.joined(separator: ", ") + ", flagged by you")
                .accessibilityLabel("Flagged address · " + shown)
        }
    }

    private func traffic(_ down: String, _ up: String) -> some View {
        HStack {
            Text("↓ " + down).frame(width: 115, alignment: .trailing)
            Text("↑ " + up).frame(width: 115, alignment: .trailing)
        }.monospacedDigit()
    }

    private var totals: some View {
        let entries = mon.netTotals.filter { matches($0.key) }.sorted {
            $0.value.bytesIn + $0.value.bytesOut > $1.value.bytesIn + $1.value.bytesOut
        }
        let live = Dictionary(grouping: mon.procs, by: \.path)
        return VStack {
            HStack {
                Text("Traffic since \(mon.networkSince.formatted(date: .abbreviated, time: .shortened))")
                Spacer()
                Button("Reset traffic…") {
                    mon.confirm = ConfirmRequest(title: "Reset traffic totals?", message: "Disk totals, destinations and alert windows are retained.",
                                                 button: "Reset traffic", action: mon.resetNetworkTotals)
                }
            }
            List(entries, id: \.key) { path, t in
                HStack {
                    AppIcon(path: path)
                    Text((path as NSString).lastPathComponent).lineLimit(1).help(path)
                    AppFlags(live[path] ?? [])
                    Spacer()
                    traffic(Fmt.bytes(t.bytesIn), Fmt.bytes(t.bytesOut))
                    FlagButton(.app(path))
                }.padding(.vertical, 4)
            }.overlay { if entries.isEmpty { Text("No matching traffic totals.").foregroundStyle(.secondary) } }
        }
    }

    private var destinations: some View {
        let events = mon.newDests.filter { matches($0.path, $0.ip, $0.port, host($0.ip), $0.proto) }
        let live = Dictionary(grouping: mon.procs, by: \.path)
        return List(events) { e in
            HStack {
                Text(e.date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                Text((e.path as NSString).lastPathComponent).lineLimit(1).help(e.path)
                if mon.isFlagged(.app(e.path)) { FlagButton(.app(e.path)) }
                AppFlags(live[e.path] ?? [])
                Spacer()
                VStack(alignment: .trailing) {
                    Text(host(e.ip) + " · " + e.port).lineLimit(1).truncationMode(.middle)
                    Text(e.ip + " · " + e.proto).font(.caption).foregroundStyle(.secondary)
                }.textSelection(.enabled)
                FlagButton(.address(e.ip))
            }.padding(.vertical, 3)
        }.overlay { if events.isEmpty { Text("No matching new destinations.").foregroundStyle(.secondary) } }
    }
}

private struct NetworkGroup: Identifiable {
    let path: String
    let members: [Proc]
    let down: Double
    let up: Double
    var id: String { path }
    var traffic: Double { down + up }
    init(path: String, members: [Proc], network: [Int32: NetProc]) {
        self.path = path
        self.members = members
        down = members.reduce(0) { $0 + (network[$1.pid]?.rateIn ?? 0) }
        up = members.reduce(0) { $0 + (network[$1.pid]?.rateOut ?? 0) }
    }
}

private enum TrendMetric: String, CaseIterable {
    case cpu = "CPU %", memory = "Memory MB", disk = "Writes MB/s", down = "Down MB/s", up = "Up MB/s"
    func available(_ s: AppSample) -> Bool {
        switch self {
        case .disk: return s.hasWrites
        case .up, .down: return s.networkAvailable
        case .cpu, .memory: return true
        }
    }

    func value(_ s: AppSample) -> Double {
        switch self {
        case .cpu: return s.cpu
        case .memory: return Double(s.rss) / 1e6
        case .disk: return s.writeRate / 1e6
        case .down: return s.rateIn / 1e6
        case .up: return s.rateOut / 1e6
        }
    }
}

struct ProcessDetailView: View {
    @EnvironmentObject var mon: Monitor
    let original: Proc
    @State private var metric: TrendMetric = .cpu

    var body: some View {
        let current = mon.procs.first { $0.key == original.key }
        let p = current ?? original
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button { mon.selectedProcess = nil } label: { Label("Back", systemImage: "chevron.left") }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                FlagButton(.app(p.path))
                if current != nil {
                    if !Killer.isSystem(p) { Button("Quit…") { mon.review([p], force: false) } }
                    Menu("More") { ProcessActions(p: p) }.fixedSize()
                } else { Label("Exited · read only", systemImage: "clock") }
            }
            HStack {
                Image(nsImage: AppIcon.icon(p.appKey)).resizable().frame(width: 38, height: 38)
                VStack(alignment: .leading) {
                    Text(p.displayName).font(.title3.bold())
                    Text("PID \(String(p.pid)) · \(p.owner) · Started \(p.start)").foregroundStyle(.secondary)
                    Text(p.path).font(.caption).textSelection(.enabled)
                }
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 10) {
                    if current != nil {
                        liveInfo(p)
                        Divider()
                    }
                    trend(p)
                    Divider()
                    if current != nil {
                        Text("Open for writing").font(.headline)
                        let open = mon.openWrites[p.pid] ?? []
                        if p.uid != getuid() {
                            Text("File handles are unavailable for other users.").foregroundStyle(.secondary)
                        } else if open.isEmpty {
                            Text("No writable files observed in the latest scan.").foregroundStyle(.secondary)
                        }
                        ForEach(open) { f in
                            FileRow(path: f.path, right: Fmt.bytes(f.size) + (f.growth > 0 ? " · +" + Fmt.speed(f.growth) : ""))
                        }
                    }
                    Text("Attributed growth · last 10 min").font(.headline)
                    let files = mon.files.byProcess[p.key] ?? []
                    if files.isEmpty { Text("No attributed growth. Shared or brief writes may only appear in Disk.").foregroundStyle(.secondary) }
                    ForEach(files) { t in
                        FileRow(path: t.path, right: Fmt.signed(t.bytes) + (t.events > 0 ? " · \(t.events) events" : ""))
                    }
                    if current != nil { connections(p) }
                }.padding(.trailing, 10)
            }
        }.padding(18)
    }

    @ViewBuilder private func liveInfo(_ p: Proc) -> some View {
        let status = Killer.eligibility(mon.procs, whitelist: mon.whitelist)[p.pid]
        let flags = Flags.of(p, mon.flagContext)
        HStack(spacing: 24) {
            Stat(label: "CPU · per core", value: SortKey.cpu.value(p), hot: false)
            Stat(label: "Memory", value: SortKey.mem.value(p), hot: false)
            Stat(label: "Writing", value: SortKey.write.value(p), hot: false)
            Stat(label: "Lifetime writes", value: p.written.map(Fmt.bytes) ?? "Unavailable", hot: false)
        }
        if let status, status != .eligible { Label(status.rawValue, systemImage: "shield").foregroundStyle(.secondary) }
        ForEach(flags) { flag in
            HStack(alignment: .firstTextBaseline) {
                Text(flag.label).fontWeight(.medium).foregroundStyle(FlagChips.color(flag.kind))
                Text(flag.why).foregroundStyle(.secondary)
            }.font(.callout)
        }
    }

    @ViewBuilder private func trend(_ p: Proc) -> some View {
        let points = (mon.history[p.appKey] ?? []).filter(metric.available)
        HStack {
            Text("App and helpers · last 10 min").font(.headline)
            Spacer()
            Picker("Metric", selection: $metric) {
                ForEach(TrendMetric.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }.frame(width: 180)
        }
        if points.count > 1 {
            Chart(points) { point in
                LineMark(x: .value("Time", point.date), y: .value(metric.rawValue, metric.value(point)),
                         series: .value("Period", point.series))
            }.timeAxis().frame(height: 110).accessibilityLabel("App trend · \(metric.rawValue)")
        } else { Text(points.isEmpty ? "No readings available for this metric." : "Waiting for another reading.").foregroundStyle(.secondary) }
    }

    @ViewBuilder private func connections(_ p: Proc) -> some View {
        Text("Network connections").font(.headline)
        let rows = mon.net[p.pid]?.conns ?? []
        if rows.isEmpty { Text(mon.networkAvailable ? "No active connections." : "Network data unavailable.").foregroundStyle(.secondary) }
        ForEach(rows) { c in
            HStack {
                VStack(alignment: .leading) {
                    Text("\(host(c.remoteIP)) · port \(c.remotePort)").lineLimit(1).truncationMode(.middle)
                    Text("\(c.remoteIP) · \(c.proto) · local \(c.local)").font(.caption).foregroundStyle(.secondary)
                }.textSelection(.enabled)
                Spacer()
                Text("↓ \(Fmt.bytes(c.bytesIn))   ↑ \(Fmt.bytes(c.bytesOut))").monospacedDigit()
                FlagButton(.address(c.remoteIP))
            }
        }
    }
}

struct FileRow: View {
    let path: String
    let right: String
    var app: [Proc]? = nil  // for an executable: its running processes
    var body: some View {
        HStack {
            Text(Fmt.path(path)).lineLimit(1).truncationMode(.head).help(path).textSelection(.enabled)
            AppFlags(app ?? [])
            Spacer()
            Text(right).monospacedDigit().foregroundStyle(.secondary)
            FlagButton(app == nil ? .file(path) : .app(path))
            Button { NSWorkspace.shared.selectFile(path, inFileViewerRootedAtPath: "") } label: {
                Label("Reveal \(Fmt.path(path)) in Finder", systemImage: "magnifyingglass").labelStyle(.iconOnly)
            }.buttonStyle(.borderless)
        }
    }
}

extension View {
    /// Keep the first and last time labels clear of the vertical axis and plot edges.
    func timeAxis() -> some View {
        chartXScale(range: .plotDimension(startPadding: 32, endPadding: 32))
            .chartXAxis {
                AxisMarks(values: .automatic(desiredCount: 5)) { _ in
                    AxisGridLine()
                    AxisValueLabel(anchor: .top)
                }
            }
    }
}

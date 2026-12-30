import SwiftUI

enum SortKey: String, CaseIterable {
    case cpu = "CPU", mem = "Memory", write = "Writes"
    func metric(_ p: Proc) -> Double {
        switch self {
        case .cpu: return p.cpu
        case .mem: return Double(p.rss)
        case .write: return p.written == nil ? -1 : p.writeRate
        }
    }
    func before(_ a: Proc, _ b: Proc) -> Bool {
        let x = metric(a), y = metric(b)
        return x == y ? a.pid < b.pid : x > y
    }
    func sorted(_ rows: [Proc], pinned: String?) -> [Proc] {
        guard let pinned else { return rows.sorted(by: before) }
        // Resolve each app path once, outside the sort comparisons.
        let groups = Dictionary(grouping: rows) { $0.appKey == pinned }
        return (groups[true] ?? []).sorted(by: before) + (groups[false] ?? []).sorted(by: before)
    }
    func value(_ p: Proc) -> String {
        switch self {
        case .cpu: return String(format: "%.1f%%", p.cpu)
        case .mem: return Fmt.bytes(p.rss)
        case .write: return p.written == nil ? "Unavailable" : Fmt.speed(p.writeRate)
        }
    }
}

final class InspectorFilters: ObservableObject {
    @Published var query = ""
    @Published var netQuery = ""
    @Published var expanded = Set<String>()
    @Published var paused: [Proc]?
    @Published var pinnedApp: String?
    @Published var checked = Set<String>()
    @Published var pattern = ""
    @Published var attentionOnly = false
    @Published var includeOthers = false
    @Published var liveAnchor: String?
    @Published var purgeAnchor: String?
}

struct SearchBox: View {
    let prompt: String
    @Binding var query: String
    @FocusState private var active: Bool
    var body: some View {
        TextField(prompt, text: $query).textFieldStyle(.roundedBorder).focused($active)
            .background {
                Button("Find") { active = true }.keyboardShortcut("f").opacity(0).accessibilityHidden(true)
            }
    }
}

struct ProcessGroup: Identifiable {
    let id: String
    let members: [Proc]
    let cpu: Double
    let memory: UInt64
    let writes: Double
    var name: String { ((id as NSString).lastPathComponent as NSString).deletingPathExtension }
    init(id: String, members: [Proc]) {
        self.id = id
        self.members = members
        cpu = members.reduce(0) { $0 + $1.cpu }
        memory = members.reduce(0) { $0 + $1.rss }
        writes = members.reduce(0) { $0 + $1.writeRate }
    }
    func metric(_ sort: SortKey) -> Double {
        switch sort {
        case .cpu: return cpu
        case .mem: return Double(memory)
        case .write: return members.allSatisfy { $0.written == nil } ? -1 : writes
        }
    }
    static func grouped(_ rows: [Proc], sort: SortKey, pinned: String? = nil) -> [ProcessGroup] {
        Dictionary(grouping: rows, by: \.appKey).map { ProcessGroup(id: $0.key, members: $0.value) }
            .sorted { a, b in
                if (a.id == pinned) != (b.id == pinned) { return a.id == pinned }
                let x = a.metric(sort), y = b.metric(sort)
                return x == y ? a.id < b.id : x > y
            }
    }
}

struct LiveView: View {
    @EnvironmentObject var mon: Monitor
    @EnvironmentObject var filters: InspectorFilters
    @AppStorage("sort") private var sort: SortKey = .cpu
    @AppStorage("mineOnly") private var mineOnly = false
    @AppStorage("groupApps") private var grouped = true

    var rows: [Proc] {
        let query = filters.query.trimmingCharacters(in: .whitespacesAndNewlines)
        let matches = (filters.paused ?? mon.procs).filter { p in
            (!mineOnly || p.uid == getuid()) &&
                (query.isEmpty || p.path.localizedCaseInsensitiveContains(query) || String(p.pid) == query)
        }
        return sort.sorted(matches, pinned: grouped ? nil : filters.pinnedApp)
    }

    var body: some View {
        let shown = rows
        VStack(spacing: 12) {
            Overview().padding(.horizontal, 4)
            HStack {
                SearchBox(prompt: "Filter by process, path or PID", query: $filters.query)
                Picker("Sort", selection: $sort) {
                    ForEach(SortKey.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.frame(width: 132)
                Toggle("Mine", isOn: $mineOnly)
                Toggle("Group apps", isOn: $grouped)
                Button(filters.paused == nil ? "Pause" : "Resume") {
                    filters.paused = filters.paused == nil ? mon.procs : nil
                }
            }
            if let pin = filters.pinnedApp {
                HStack {
                    Label("Pinned · \((pin as NSString).lastPathComponent)", systemImage: "pin.fill")
                        .lineLimit(1).truncationMode(.middle).help(pin)
                    if !shown.contains(where: { $0.appKey == pin }) {
                        Text("Outside the current list").foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Unpin") { filters.pinnedApp = nil }.buttonStyle(.link)
                }.font(.callout)
            }
            HStack {
                Text((shown.count == 1 ? "1 process" : "\(shown.count) processes") + (filters.paused != nil ? " · List paused, monitoring continues" : ""))
                Spacer()
                Text("CPU %").frame(width: 74, alignment: .trailing).help("100% is one CPU core")
                Text("Memory").frame(width: 85, alignment: .trailing)
                Text("Writes/s").frame(width: 105, alignment: .trailing)
                Color.clear.frame(width: 48, height: 1)
            }.font(.caption.weight(.medium)).foregroundStyle(.secondary).padding(.horizontal, 10)
            ScrollView {
                LazyVStack(spacing: 0) {
                    if grouped {
                        ForEach(ProcessGroup.grouped(shown, sort: sort, pinned: filters.pinnedApp)) { group in
                            if group.members.count > 1 {
                                groupRow(group)
                            } else if let p = group.members.first { row(p) }
                        }
                    } else {
                        ForEach(shown) { p in row(p) }
                    }
                }.scrollTargetLayout()
            }
            .scrollPosition(id: $filters.liveAnchor)
            .onChange(of: filters.pinnedApp) { _, pin in
                guard let pin, let first = shown.first(where: { $0.appKey == pin }) else { return }
                filters.liveAnchor = grouped ? pin : first.key
            }
            .background(.background, in: RoundedRectangle(cornerRadius: 9))
            .overlay {
                if shown.isEmpty { Text(mon.lastSampleAt == nil ? "Collecting samples…" : "No matching processes").foregroundStyle(.secondary) }
            }
            HStack {
                Text("100% CPU equals one core. Group totals use available counters.").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Review processes…") { mon.inspectorTab = .purge }
            }
        }.padding(18)
    }

    private func groupRow(_ g: ProcessGroup) -> some View {
        let expanded = filters.expanded.contains(g.id)
        return VStack(spacing: 0) {
            HStack {
                Button {
                    if expanded { filters.expanded.remove(g.id) } else { filters.expanded.insert(g.id) }
                } label: {
                    HStack {
                        Symbol(expanded ? "chevron.down" : "chevron.right").frame(width: 12)
                        AppIcon(path: g.id)
                        Text(g.name).fontWeight(.medium).lineLimit(1)
                        Text("\(g.members.count)").foregroundStyle(.secondary)
                        AppFlags(g.members)
                        Spacer()
                        Text(String(format: "%.1f%%", g.cpu)).frame(width: 74, alignment: .trailing)
                        Text(Fmt.bytes(g.memory)).frame(width: 85, alignment: .trailing)
                        Text(g.metric(.write) < 0 ? "Unavailable" : Fmt.speed(g.writes)).frame(width: 105, alignment: .trailing)
                    }.monospacedDigit().contentShape(Rectangle())
                }.buttonStyle(.plain)
                FlagButton(.app(g.id))
                PinButton(app: g.id).labelStyle(.iconOnly).buttonStyle(.borderless).frame(width: 20)
            }.padding(10)
            Divider()
            if expanded { ForEach(g.members) { p in row(p).padding(.leading, 20) } }
        }
    }

    private func row(_ p: Proc) -> some View {
        VStack(spacing: 0) {
            HStack {
                Button { mon.inspect(p) } label: {
                    HStack {
                        AppIcon(path: p.appKey)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(p.displayName).lineLimit(1)
                            Text("PID \(String(p.pid)) · \(p.owner)" + (p.verifying ? " · Verifying" : Killer.matches(p, mon.whitelist) ? " · Protected" : ""))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        AppFlags([p])
                        Spacer()
                        Text(SortKey.cpu.value(p)).frame(width: 74, alignment: .trailing)
                        Text(SortKey.mem.value(p)).frame(width: 85, alignment: .trailing)
                        Text(SortKey.write.value(p)).frame(width: 105, alignment: .trailing)
                            .foregroundStyle(p.written == nil ? .secondary : .primary)
                    }.monospacedDigit().contentShape(Rectangle())
                }.buttonStyle(.plain).help(p.path)
                FlagButton(.app(p.path))
                ProcessMenu(p: p).frame(width: 20)
            }.padding(.horizontal, 10).padding(.vertical, 6)
            .contextMenu { ProcessActions(p: p) }
            Divider()
        }
    }
}

private struct PinButton: View {
    @EnvironmentObject var filters: InspectorFilters
    let app: String

    var body: some View {
        let pinned = filters.pinnedApp == app
        let title = pinned ? "Unpin from Live" : "Pin to top of Live"
        Button { filters.pinnedApp = pinned ? nil : app } label: {
            Label { Text(title) } icon: { Symbol(pinned ? "pin.fill" : "pin") }
        }
        .accessibilityLabel("\(title) · \((app as NSString).lastPathComponent)")
        .help(pinned ? title : "Keep this app and its helpers at the top of Live until Warden quits.")
    }
}

struct ProcessMenu: View {
    let p: Proc
    var body: some View {
        Menu { ProcessActions(p: p) } label: {
            Label("Actions for \(p.displayName)", systemImage: "ellipsis.circle").labelStyle(.iconOnly)
        }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
    }
}

struct ProcessActions: View {
    @EnvironmentObject var mon: Monitor
    let p: Proc
    var body: some View {
        let current = mon.procs.first { $0.key == p.key }
        let flag = UserFlag.app(p.path)
        Button("Details") { mon.inspect(p) }
        Button(mon.isFlagged(flag) ? "Remove flag" : "Flag app") { mon.toggleFlag(flag) }
        PinButton(app: p.appKey)
        Button("Reveal in Finder") { NSWorkspace.shared.selectFile(p.appKey, inFileViewerRootedAtPath: "") }
        Button("Copy path") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(p.path, forType: .string) }
        if let p = current, p.pid > 1 && p.pid != getpid() {
            Divider()
            if !mon.protectionUnavailable, !Killer.isSystem(p), !p.verifying, !Killer.matches(p, mon.whitelist) {
                Button("Protect app or executable") {
                    let entry = WLEntry.from(p)
                    if !mon.whitelist.contains(where: { $0.id == entry.id }) { mon.whitelist.append(entry) }
                }
                if Killer.isEligible(p, in: mon.procs, whitelist: mon.whitelist) {
                    Button("Stop autostart…") { mon.askStop(p, killOnSight: false) }
                    if p.uid == getuid() { Button("Block…") { mon.askStop(p, killOnSight: true) } }
                }
            }
            Button("Quit…") { mon.review([p], force: false) }
            Button("Force quit…", role: .destructive) { mon.review([p], force: true) }
        }
    }
}

struct ReviewRow: Identifiable {
    let candidate: Killer.Candidate
    let flags: [Flag]
    var id: String { candidate.id }
    var proc: Proc { candidate.proc }
    var attention: [Flag] { flags.filter(\.counts) }

    static func visible(_ rows: [ReviewRow], attentionOnly: Bool, includeOthers: Bool) -> [ReviewRow] {
        rows.filter { (includeOthers || $0.proc.uid == getuid()) && (!attentionOnly || !$0.attention.isEmpty) }
    }
    static func targets(_ visible: [ReviewRow], checked: Set<String>) -> [Proc] {
        visible.filter { checked.contains($0.id) }.map(\.proc)
    }
}

enum PurgeSort: String, CaseIterable { case flags = "Flags", name = "Name", memory = "Memory", cpu = "CPU", age = "Oldest" }

struct PurgeView: View {
    @EnvironmentObject var mon: Monitor
    @EnvironmentObject var filters: InspectorFilters
    @AppStorage("purgeSort") private var sort: PurgeSort = .flags
    @State private var error: String?

    private var rows: [ReviewRow] {
        guard !mon.protectionUnavailable else { return [] }
        let candidates = Killer.candidates(mon.procs, whitelist: mon.whitelist, guiApps: Killer.guiAppPids())
        let items = candidates.map { ReviewRow(candidate: $0, flags: mon.flags($0.proc)) }
        return ReviewRow.visible(items, attentionOnly: filters.attentionOnly, includeOthers: filters.includeOthers).sorted { a, b in
            switch sort {
            case .flags: return (a.attention.count, a.proc.rss) > (b.attention.count, b.proc.rss)
            case .name: return a.proc.displayName.localizedCaseInsensitiveCompare(b.proc.displayName) == .orderedAscending
            case .memory: return a.proc.rss > b.proc.rss
            case .cpu: return a.proc.cpu > b.proc.cpu
            case .age: return (Flags.started(a.proc) ?? .distantFuture) < (Flags.started(b.proc) ?? .distantFuture)
            }
        }
    }

    var body: some View {
        let visible = rows
        let selected = ReviewRow.targets(visible, checked: filters.checked)
        let hidden = filters.checked.count - selected.count
        VStack(alignment: .leading, spacing: 12) {
            Text("Only visible, checked processes are included. System, protected and unverified processes are excluded.")
                .foregroundStyle(.secondary)
            HStack {
                Picker("Sort", selection: $sort) {
                    ForEach(PurgeSort.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.frame(width: 135)
                Toggle("Attention flags only", isOn: $filters.attentionOnly)
                Toggle("Include root and other users", isOn: $filters.includeOthers)
                Spacer()
            }
            HStack {
                Button("Select visible") { filters.checked = Set(visible.map(\.id)) }
                Button("Clear") { filters.checked = [] }
                Button("Select flagged") { filters.checked = Set(visible.filter { !$0.attention.isEmpty }.map(\.id)) }
                TextField("Regex for name or path", text: $filters.pattern).textFieldStyle(.roundedBorder)
                    .onSubmit { select(visible) }
                Button("Select matches") { select(visible) }.disabled(filters.pattern.isEmpty)
            }
            if let error { Label(error, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    ForEach(Killer.Group.allCases, id: \.self) { group in
                        let items = visible.filter { $0.candidate.group == group }
                        if !items.isEmpty {
                            Text(group.rawValue).font(.headline).padding(10)
                            ForEach(items) { item in reviewRow(item) }
                        }
                    }
                }.scrollTargetLayout()
            }.scrollPosition(id: $filters.purgeAnchor)
            .background(.background, in: RoundedRectangle(cornerRadius: 9))
            .overlay { if visible.isEmpty { Text("No eligible processes match these filters.").foregroundStyle(.secondary) } }
            HStack {
                Text("\(selected.count) selected").fontWeight(.medium)
                if hidden > 0 {
                    Button("Clear \(hidden) hidden or exited") { filters.checked = Set(selected.map(\.key)) }
                }
                Spacer()
                Button("Review quit…") { review(selected, force: false) }.buttonStyle(.borderedProminent).disabled(selected.isEmpty)
                Menu {
                    Button("Review force quit…", role: .destructive) { review(selected, force: true) }
                } label: { Label("More", systemImage: "ellipsis") }.fixedSize().disabled(selected.isEmpty)
            }
        }.padding(18)
    }

    func reviewRow(_ item: ReviewRow) -> some View {
        let p = item.proc
        let grants = item.flags.filter { $0.kind == .permission && !$0.counts }.count
        return VStack(spacing: 0) {
            HStack {
                Toggle("Select \(p.displayName), PID \(String(p.pid))", isOn: Binding(get: { filters.checked.contains(p.key) }, set: {
                    if $0 { filters.checked.insert(p.key) } else { filters.checked.remove(p.key) }
                })).toggleStyle(.checkbox).labelsHidden()
                AppIcon(path: p.appKey)
                Button { mon.inspect(p) } label: {
                    VStack(alignment: .leading) {
                        Text(p.displayName).lineLimit(1)
                        Text("PID \(String(p.pid)) · \(p.owner)").font(.caption).foregroundStyle(.secondary)
                    }
                }.buttonStyle(.plain).help(p.path)
                Spacer()
                FlagChips(flags: item.attention)
                if grants > 0 { Text(grants == 1 ? "1 permission" : "\(grants) permissions").font(.caption).foregroundStyle(.secondary).help(item.flags.map(\.label).joined(separator: ", ")) }
                Text(Fmt.bytes(p.rss)).monospacedDigit().frame(width: 80, alignment: .trailing)
                ProcessMenu(p: p)
            }.padding(.horizontal, 10).padding(.vertical, 6)
            Divider()
        }
    }

    func select(_ rows: [ReviewRow]) {
        guard !filters.pattern.isEmpty, let keys = Killer.select(filters.pattern, in: rows.map(\.candidate)) else {
            error = "Enter a valid regular expression. Selection unchanged."
            return
        }
        error = nil
        filters.checked = keys
    }

    func review(_ list: [Proc], force: Bool) {
        mon.review(list, force: force, bulk: true) { filters.checked = [] }
    }
}
/// The first few flags as chips, coloured by kind, explanation on hover.
struct FlagChips: View {
    let flags: [Flag]
    var limit = 3
    static func color(_ k: Flag.Kind) -> Color {
        switch k {
        case .user: .accentColor
        case .suspicious: .red
        case .bloat: .orange
        case .permission: .purple
        }
    }
    var body: some View {
        let sorted = flags.sorted { $0.kind.rawValue < $1.kind.rawValue }
        HStack(spacing: 3) {
            ForEach(sorted.prefix(limit)) { f in
                Text(f.label).font(.caption2).lineLimit(1)
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Capsule().fill(Self.color(f.kind).opacity(0.18)))
                    .foregroundStyle(Self.color(f.kind))
                    .help(f.why)
            }
            if sorted.count > limit {
                Text("+\(sorted.count - limit)").font(.caption2).foregroundStyle(.secondary)
                    .help(sorted.dropFirst(limit).map(\.label).joined(separator: ", "))
            }
        }
    }
}

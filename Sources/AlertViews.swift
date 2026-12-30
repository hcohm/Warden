import SwiftUI
import Charts
import ServiceManagement
import UserNotifications

struct AlertsView: View {
    @EnvironmentObject var mon: Monitor
    var body: some View {
        if let selected = mon.alerts.first(where: { $0.id == mon.selectedAlertID }) {
            IncidentDetail(alert: selected)
                .onChange(of: selected.id, initial: true) { _, id in mon.acknowledge([id]) }
        } else {
            let results = mon.alerts.filter { $0.matches(mon.alertSearch) }
            VStack(spacing: 12) {
                HStack {
                    SearchBox(prompt: "Filter alerts by app, file or event", query: $mon.alertSearch)
                    Button("Open log") { NSWorkspace.shared.open(mon.logURL) }
                        .disabled(!FileManager.default.fileExists(atPath: mon.logURL.path))
                    Button("Clear list…") {
                        mon.confirm = ConfirmRequest(title: "Clear alerts and saved incidents?",
                            message: "This clears the timeline except alerts you flagged. Local log files are kept. Manage logs in Settings.",
                            button: "Clear alerts", action: mon.clearAlerts)
                    }.disabled(mon.alerts.allSatisfy { mon.isFlagged(.alert($0)) })
                }
                if results.isEmpty {
                    ContentUnavailableView(mon.alerts.isEmpty ? "No alerts yet" : "No matching alerts",
                        systemImage: "bell", description: Text("Disk, network and process events appear here."))
                } else {
                    Rows(results) { a in
                        HStack(alignment: .top) {
                            Button { mon.selectedAlertID = a.id } label: {
                                HStack(alignment: .top, spacing: 12) {
                                    Symbol(a.incident?.kind.icon ?? "clock.arrow.circlepath")
                                        .foregroundStyle(Color.accentColor).frame(width: 20)
                                    VStack(alignment: .leading, spacing: 5) {
                                        HStack {
                                            Text(a.title).fontWeight(.semibold)
                                            Spacer()
                                            Text(a.date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                                        }
                                        Text(a.body).font(.callout).foregroundStyle(.secondary).lineLimit(2)
                                        if let event = a.incident {
                                            Text(mon.muted(event.kind) ? "Inspect · Notifications muted" : "Inspect incident")
                                                .font(.caption.weight(.medium)).foregroundStyle(Color.accentColor)
                                        }
                                    }
                                    Symbol("chevron.right").foregroundStyle(.secondary)
                                }.contentShape(Rectangle()).padding(.vertical, 7)
                            }.buttonStyle(.plain)
                            FlagButton(.alert(a)).padding(.top, 7)
                        }
                    }
                }
            }.padding(18)
            .onChange(of: results.map(\.id), initial: true) { _, ids in mon.acknowledge(ids) }
        }
    }
}

struct IncidentDetail: View {
    @EnvironmentObject var mon: Monitor
    let alert: WardenAlert
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Button { mon.selectedAlertID = nil } label: {
                        Label(mon.alertSearch.isEmpty ? "All alerts" : "Search results", systemImage: "chevron.left")
                    }.keyboardShortcut(.cancelAction)
                    Spacer()
                    FlagButton(.alert(alert))
                    if let kind = alert.incident?.kind {
                        Menu(mon.muted(kind) ? "Notifications muted" : "Mute notifications…") {
                            Text(kind.rawValue + " · all apps")
                            Button("For 15 minutes") { mon.mute(kind, seconds: 900) }
                            Button("For 1 hour") { mon.mute(kind, seconds: 3600) }
                            Button("For 24 hours") { mon.mute(kind, seconds: 86400) }
                            if mon.muted(kind) { Button("Resume now") { mon.mute(kind, seconds: nil) } }
                        }.fixedSize()
                    }
                }
                Text(alert.title).font(.title2.bold()).textSelection(.enabled)
                Text(alert.date.formatted(date: .long, time: .standard)).foregroundStyle(.secondary)
                Text(alert.body).textSelection(.enabled)
                if let event = alert.incident { evidence(event) }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(20)
        }
    }

    @ViewBuilder private func evidence(_ event: Incident) -> some View {
        let current = Dictionary(grouping: mon.procs, by: \.path)
        if let note = event.coverage {
            Label(note, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
        }
        if event.end > event.start {
            Divider()
            Text("Evidence from \(event.start.formatted(date: .abbreviated, time: .standard)) to \(event.end.formatted(date: .abbreviated, time: .standard))")
                .font(.headline)
        }
        if event.free.count > 1 {
            let trend = SpaceTrend(event.free, seconds: event.end.timeIntervalSince(event.start))
            Chart(trend.points) { point in
                LineMark(x: .value("Time", point.sample.date), y: .value("Free GB", Double(point.sample.free) / 1e9),
                         series: .value("Period", point.series))
            }.timeAxis().chartYScale(domain: .automatic(includesZero: false)).frame(height: 110)
            Text("Free space · GB").font(.caption).foregroundStyle(.secondary)
        }
        if !event.contributors.isEmpty {
            Text(event.kind == .upload ? "Uploads by executable" : "Physical writes by executable").font(.headline)
            ForEach(event.contributors, id: \.path) { row in
                let live = current[row.path] ?? []
                HStack(spacing: 12) {
                    FileRow(path: row.path, right: Fmt.bytes(row.bytes), app: live)
                    InspectLive(instances: live)
                }
            }
        }
        if !event.folders.isEmpty {
            Divider()
            Text("Observed folder growth · last 10 min at capture").font(.headline)
            Text("File growth and physical writes measure different things. Open handles suggest possible writers. Shared growth is counted once.")
                .font(.callout).foregroundStyle(.secondary)
            ForEach(event.folders, id: \.path) { row in
                VStack(alignment: .leading, spacing: 3) {
                    FileRow(path: row.path, right: Fmt.signed(row.bytes))
                    Text((row.shared ? "Shared · " : "") + (row.writers.isEmpty ? "Unknown writer" : row.writers.joined(separator: ", ")))
                        .foregroundStyle(.secondary).font(.caption)
                }
            }
        }
        if let path = event.subject, !event.contributors.contains(where: { $0.path == path }) {
            let live = current[path] ?? []
            Divider()
            HStack(spacing: 12) {
                FileRow(path: path, right: "", app: live)
                InspectLive(instances: live)
            }
        }
    }
}

/// Opens what's running now behind saved evidence or a flag.
struct InspectLive: View {
    @EnvironmentObject var mon: Monitor
    let instances: [Proc]
    var body: some View {
        if instances.isEmpty {
            Text("No live instance").foregroundStyle(.secondary)
        } else if instances.count == 1, let p = instances.first {
            Button("Inspect live process") { mon.inspect(p) }
                .buttonStyle(.link)
                .help("\(p.displayName) · PID \(String(p.pid)) · \(p.owner)")
                .accessibilityLabel("Inspect live \(p.displayName), PID \(String(p.pid))")
        } else {
            Menu("Inspect \(instances.count) live processes") {
                ForEach(instances.sorted { $0.pid < $1.pid }) { p in
                    Button("\(p.displayName) · PID \(String(p.pid)) · \(p.owner)") { mon.inspect(p) }
                }
            }.fixedSize()
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject var mon: Monitor
    @AppStorage(Keys.writeAlertGB) private var writeGB = 3.0
    @AppStorage(Keys.writeWindowMin) private var windowMin = 10.0
    @AppStorage(Keys.dropAlertGB) private var dropGB = 5.0
    @AppStorage(Keys.lowFreeGB) private var lowGB = 15.0
    @AppStorage(Keys.resolveHosts) private var resolveHosts = false
    @AppStorage(Keys.uploadAlertGB) private var uploadGB = 1.0
    @AppStorage(Keys.notifyNewDest) private var notifyNewDest = false
    @AppStorage("redactNotifications") private var redact = true
    @AppStorage(Keys.scale) private var scale = 1.0
    @State private var login: SMAppService.Status = .notRegistered
    @State private var notice: UNAuthorizationStatus = .notDetermined
    @State private var error: String?

    var body: some View {
        Form {
            Section("Size") {
                Picker("Text and controls", selection: $scale) {
                    ForEach(Scale.steps, id: \.self) { Text("\(Int($0 * 100))%").tag($0) }
                }.pickerStyle(.segmented)
                Text("Press ⌘+ or ⌘− in any Warden window, and ⌘0 for normal size. The largest sizes depend on your screen.")
                    .foregroundStyle(.secondary)
            }
            Section("General") {
                UpdateRow()
                Toggle("Start at login", isOn: Binding(get: { login == .enabled || login == .requiresApproval }, set: { updateLogin($0) }))
                if login == .requiresApproval {
                    Button("Approve in Login Items…") { SMAppService.openSystemSettingsLoginItems() }
                }
                Button("Manage protection and automatic quitting…") { mon.inspectorTab = .rules }
                if let error { Text(error).foregroundStyle(.red) }
            }
            Section("Alerts") {
                Text("Set a threshold to zero to disable that alert. Write and upload alerts use the same interval.").foregroundStyle(.secondary)
                Stepper("Write and upload interval · \(Int(windowMin)) min", value: $windowMin, in: 1...120)
                Stepper("Executable writes · \(limit(writeGB))", value: $writeGB, in: 0...100)
                Stepper("Executable uploads · \(limit(uploadGB))", value: $uploadGB, in: 0...100)
                Stepper("Free space drops within 10 min · \(limit(dropGB))", value: $dropGB, in: 0...200)
                Stepper("Low free space · \(limit(lowGB))", value: $lowGB, in: 0...500)
                Toggle("Alert on a new external destination", isOn: $notifyNewDest)
                ForEach(Incident.Kind.allCases, id: \.self) { kind in
                    if mon.muted(kind), let until = mon.mutes[kind.rawValue] {
                        HStack {
                            Text("\(kind.rawValue) muted until \(until.formatted(date: .abbreviated, time: .shortened))")
                            Spacer()
                            Button("Resume") { mon.mute(kind, seconds: nil) }
                        }
                    }
                }
            }
            FlagSettings()
            Section("Notifications") {
                HStack {
                    Text(notice == .notDetermined ? "Get alerts when Warden is in the menu bar." : notice == .denied ? "Notifications are disabled." : "Notifications are allowed.")
                    Spacer()
                    if notice == .notDetermined {
                        Button("Enable notifications…") {
                            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in
                                DispatchQueue.main.async { refresh() }
                            }
                        }
                    } else {
                        Button("System Settings…") { NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!) }
                    }
                }
                Toggle("Hide app names, paths and destinations in notifications", isOn: $redact)
            }
            Section("Privacy and permissions") {
                Toggle("Look up hostnames using reverse DNS", isOn: $resolveHosts)
                Text("When enabled, Warden sends address lookups to your system DNS resolver. Existing history is kept locally.").foregroundStyle(.secondary)
                Button("Open Full Disk Access settings…") {
                    NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
                }
                Text("Optional for sizing protected folders and reading app privacy grants. \(mon.tccGrants == nil ? "Grant data unavailable." : "Grant data available.")")
                    .foregroundStyle(.secondary)
            }
            Section("Local data") {
                Text("Keeps up to 300 alerts plus any you flag, 500 destination events, 20,000 learned addresses, 500 executables per totals list, 24 hours of free space and two rotating logs. App trends stay in memory for 10 minutes.")
                HStack {
                    Button("Forget destinations…") {
                        mon.confirm = ConfirmRequest(title: "Forget destination history?", message: "Clears learned addresses and the event list. The next sample will establish a new baseline. Existing alerts, flags and log files are retained.",
                            button: "Forget", action: mon.forgetDestinations)
                    }
                    Button("Delete logs…") {
                        mon.confirm = ConfirmRequest(title: "Delete both local log files?", message: "The alert timeline is retained.",
                            button: "Delete logs", action: mon.clearLog)
                    }
                    Button("Clear free-space history…") {
                        mon.confirm = ConfirmRequest(title: "Clear free-space readings?", message: "Saved incidents and writer totals are retained.",
                            button: "Clear history", action: { mon.freeHistory = []; mon.saveState() })
                    }
                }
                Text("Before uninstalling, restore disabled startup jobs in Rules and turn off Start at login.").foregroundStyle(.secondary)
            }
        }.formStyle(.grouped).onAppear(perform: refresh)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in refresh() }
    }

    private func limit(_ gb: Double) -> String { gb == 0 ? "Off" : "\(Int(gb)) GB" }
    private func refresh() {
        guard !mon.preview else { return }
        login = SMAppService.mainApp.status
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            let status = settings.authorizationStatus
            DispatchQueue.main.async { notice = status }
        }
    }
    private func updateLogin(_ enabled: Bool) {
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            error = nil
        } catch { self.error = error.localizedDescription }
        refresh()
    }
}

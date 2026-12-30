import SwiftUI
import AppKit
import Combine

enum Tab: String, CaseIterable {
    case live = "Live", disk = "Disk", net = "Network", alerts = "Alerts", flagged = "Flagged"
    case purge = "Review processes", rules = "Rules", settings = "Settings"

    var icon: String {
        switch self {
        case .live: return "waveform.path.ecg"
        case .disk: return "externaldrive"
        case .net: return "network"
        case .alerts: return "bell"
        case .flagged: return "flag"
        case .purge: return "checklist"
        case .rules: return "checkmark.shield"
        case .settings: return "gearshape"
        }
    }
}

@MainActor
final class InspectorController: NSObject, NSWindowDelegate {
    static let shared = InspectorController()
    private var window: NSWindow?
    private var confirming: AnyCancellable?

    func open(_ tab: Tab, process: Proc? = nil, alert: UUID? = nil) {
        let mon = Monitor.shared
        if window == nil {
            let w = Self.makeWindow(monitor: mon)
            w.delegate = self
            confirming = Self.presentConfirmations(monitor: mon, on: w)
            window = w
        }
        if mon.confirm == nil {
            mon.inspectorTab = tab
            mon.selectedProcess = process
            mon.selectedAlertID = mon.alerts.first { $0.id == alert }?.id
            if tab == .alerts && mon.selectedAlertID == nil { mon.alertSearch = "" }
        }
        mon.inspectorVisible = true
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    static func makeWindow(monitor: Monitor, frameName: String = "WardenInspector") -> NSWindow {
        let window = ScaledWindow(InspectorView().environmentObject(monitor).environmentObject(DiskScanner()),
                                  size: NSSize(width: 1080, height: 720), smallest: InspectorView.minimumSize)
        window.center()
        window.restoreFrame(frameName)
        return window
    }

    /// A SwiftUI sheet would open in a window of its own, at normal size.
    static func presentConfirmations(monitor: Monitor, on window: NSWindow) -> AnyCancellable {
        monitor.$confirm.receive(on: DispatchQueue.main).sink { [weak window] request in
            guard let window else { return }
            if let sheet = window.attachedSheet { window.endSheet(sheet) }
            guard let request else { return }
            let card = ConfirmCard(r: request).environmentObject(monitor)
            let size = NSHostingView(rootView: card).fittingSize
            window.beginSheet(ScaledWindow(card, size: size, smallest: size, style: .titled))
        }
    }

    func windowWillClose(_ notification: Notification) {
        let mon = Monitor.shared
        mon.inspectorVisible = false
        mon.selectedProcess = nil
        mon.confirm = nil
        mon.saveState()
    }
}

struct Freshness: View {
    @EnvironmentObject var mon: Monitor
    var body: some View {
        HStack(spacing: 5) {
            if let status = mon.sampleStatus ?? mon.storageError {
                Label(status, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).lineLimit(2).help(status)
            } else if let date = mon.lastSampleAt {
                Text("Updated \(date.formatted(date: .omitted, time: .standard))")
            } else { Text("Starting…") }
        }.font(.caption).foregroundStyle(.secondary)
    }
}

struct EnforcementBanner: View {
    @EnvironmentObject var mon: Monitor
    @AppStorage(Keys.enforce) private var enforce = false
    var body: some View {
        if mon.protectionUnavailable {
            Label("Protection rules unreadable. Automatic and bulk actions paused. See Rules.", systemImage: "exclamationmark.triangle")
                .font(.callout).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        } else if enforce {
            HStack {
                Label("Enforce active", systemImage: "shield.fill").foregroundStyle(.orange)
                Spacer()
                Button("Pause") { mon.setEnforce(false) }.controlSize(.small)
            }.font(.callout.weight(.medium))
        }
    }
}

struct Overview: View {
    @EnvironmentObject var mon: Monitor
    var body: some View {
        HStack(spacing: 12) {
            Stat(label: "CPU · all cores", value: mon.lastSampleAt == nil ? "—" : String(format: "%.0f%%", mon.cpuTotal), hot: mon.cpuTotal > 70)
            Spacer()
            Stat(label: "Memory", value: mon.memUsed == 0 ? "—" : Fmt.bytes(mon.memUsed), hot: Double(mon.memUsed) / Double(mon.memTotal) > 0.85)
                .help("Installed memory · " + Fmt.bytes(mon.memTotal))
            Spacer()
            Stat(label: "Disk free", value: mon.disk.total > 0 ? Fmt.bytes(mon.disk.free) : "—", hot: mon.disk.total > 0 && mon.disk.free < 20_000_000_000)
            Spacer()
            Stat(label: "Writing", value: mon.lastSampleAt == nil ? "—" : Fmt.speed(mon.writeRateTotal), hot: mon.writeRateTotal > 100_000_000)
        }
    }
}

struct Stat: View {
    let label: String, value: String, hot: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.system(.body, design: .rounded).monospacedDigit().weight(.semibold))
                .foregroundStyle(hot ? .red : .primary)
        }.accessibilityElement(children: .combine)
    }
}

struct InspectorView: View {
    static let minimumSize = NSSize(width: 640, height: 400)

    @EnvironmentObject var mon: Monitor
    @StateObject private var filters = InspectorFilters()

    var body: some View {
        // With little room, as at a large scale, the sidebar shrinks to icons and leaves the rest to the page.
        GeometryReader { space in page(compact: space.size.width < 800) }
            .environmentObject(filters)
    }

    private func page(compact: Bool) -> some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                if !compact { Label("Warden", systemImage: "eye").font(.title2.bold()).padding(10) }
                ForEach(Tab.allCases, id: \.self) { tab in
                    if tab == .purge { Divider().padding(.vertical, 8) }
                    if tab == .settings { Spacer() }
                    Button {
                        mon.selectedProcess = nil
                        mon.selectedAlertID = nil
                        mon.inspectorTab = tab
                        if tab == .alerts { mon.alertSearch = "" }
                    } label: {
                        HStack(spacing: 10) {
                            Symbol(tab.icon).frame(width: 18).overlay(alignment: .topTrailing) {
                                if compact && unread(tab) { Circle().fill(.red).frame(width: 7, height: 7).offset(x: 3, y: -2) }
                            }
                            if !compact {
                                Text(tab.rawValue).lineLimit(1)
                                Spacer(minLength: 0)
                                if unread(tab) { Text("\(mon.unseen)").monospacedDigit().font(.caption.bold()) }
                            }
                        }.padding(.horizontal, 10).frame(height: 32)
                            .background(RoundedRectangle(cornerRadius: 7).fill(mon.inspectorTab == tab ? Color.accentColor.opacity(0.17) : .clear))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).help(compact ? tab.rawValue : "")
                    .accessibilityLabel(tab.rawValue + (unread(tab) ? ", \(mon.unseen) unread" : ""))
                    .accessibilityAddTraits(mon.inspectorTab == tab ? .isSelected : [])
                }
            }.padding(12).frame(width: compact ? 62 : 202).background(.bar)
            Divider()
            VStack(spacing: 0) {
                HStack {
                    Text(mon.selectedProcess == nil ? mon.inspectorTab.rawValue : "Process details").font(.title2.bold())
                    Spacer()
                    Freshness()
                }.padding(.horizontal, 20).padding(.vertical, 14)
                EnforcementBanner().padding(.horizontal, 20)
                Divider()
                Group {
                    if !mon.inspectorVisible {
                        Color.clear
                    } else if let p = mon.selectedProcess {
                        ProcessDetailView(original: p).id(p.key)
                    } else {
                        switch mon.inspectorTab {
                        case .live: LiveView()
                        case .disk: DiskView()
                        case .net: NetView()
                        case .alerts: AlertsView()
                        case .flagged: FlaggedView()
                        case .purge: PurgeView()
                        case .rules: RulesView()
                        case .settings: SettingsView()
                        }
                    }
                }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
    }

    private func unread(_ tab: Tab) -> Bool { tab == .alerts && mon.unseen > 0 }
}

struct ConfirmRequest: Identifiable {
    let id = UUID()
    let title: String
    let message: String
    let button: String
    let action: () -> Void
    var alternate: String? = nil
    var alternateAction: (() -> Void)? = nil
}

struct ConfirmCard: View {
    @EnvironmentObject var mon: Monitor
    let r: ConfirmRequest
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(r.title).font(.title3.bold())
            ScrollView {
                Text(r.message).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
            }.frame(maxHeight: 300).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Cancel") { mon.confirm = nil }.keyboardShortcut(.defaultAction)
                Spacer()
                if let title = r.alternate, let action = r.alternateAction {
                    Button(title) { mon.confirm = nil; action() }
                }
                Button(r.button, role: .destructive) {
                    mon.confirm = nil
                    r.action()
                }
            }
        }.padding(24).frame(width: 510)
        .background { Button("Cancel") { mon.confirm = nil }.keyboardShortcut(.cancelAction).hidden() }  // Esc
    }
}

extension Monitor {
    func inspect(_ p: Proc) { selectedProcess = p }

    func askStop(_ p: Proc, killOnSight: Bool) {
        guard !protectionUnavailable, !killOnSight || p.uid == getuid(), Killer.isEligible(p, in: procs, whitelist: whitelist) else { return }
        let name = (p.appKey as NSString).lastPathComponent
        let rule = BlockEntry(rule: WLEntry.from(p))
        let statuses = Killer.eligibility(procs, whitelist: whitelist)
        let targets = procs.filter { rule.matches($0) && statuses[$0.pid] == .eligible && (!killOnSight || $0.uid == getuid()) }
        let preview = targets.map { "\(Fmt.clean($0.displayName)) · PID \($0.pid) · \($0.owner)" }.joined(separator: "\n")
        let scope = rule.rule.kind == .app
            ? "This includes all copies and helpers with bundle ID \(rule.rule.value), regardless of signing team."
            : "This applies to the exact executable path \(rule.rule.value)."
        let account = killOnSight ? " Only matches under your account are targeted." : ""
        let info = "Warden disables detected launch jobs for \(name). \(scope)\(account) Administrator approval may be required. Review or undo changes in Rules."
        let quit = "Warden also requests a normal quit whenever a match appears under your account. Some processes may keep running."
        confirm = ConfirmRequest(title: killOnSight ? "Block \(name)?" : "Stop autostart for \(name)?",
            message: info + "\n\n" + (killOnSight ? quit : "Choose whether to request a normal quit now.") + "\n\n" + preview,
            button: killOnSight ? "Block" : "Disable only",
            action: { self.stopAutostart(p, killOnSight: killOnSight, quitNow: killOnSight, reviewed: targets) },
            alternate: killOnSight ? nil : "Disable and quit",
            alternateAction: { self.stopAutostart(p, killOnSight: false, quitNow: true, reviewed: targets) })
    }

    func review(_ list: [Proc], force: Bool, bulk: Bool = false, completion: @escaping () -> Void = {}) {
        guard !list.isEmpty, !bulk || !protectionUnavailable else { return }
        let heading = force ? "Force quit" : "Quit"
        let summary = list.map { "\(Fmt.clean($0.displayName)) · PID \($0.pid) · \($0.owner)\n\(Fmt.clean($0.path))" }.joined(separator: "\n\n")
        var warnings = force ? "Unsaved changes can be lost. Apps will have no opportunity to save." : "Apps receive a quit request. Background processes receive a termination request."
        if !bulk && list.contains(where: { Killer.matches($0, whitelist) }) {
            warnings += "\nThis individual request overrides protection for the selected process."
        }
        if list.contains(where: Killer.isSystem) { warnings += "\nStopping a system process may end your session." }
        if list.contains(where: { $0.uid != getuid() }) { warnings += "\nOther users’ processes require administrator approval." }
        confirm = ConfirmRequest(title: "\(heading) \(list.count) process\(list.count == 1 ? "" : "es")?",
            message: warnings + "\n\n" + summary, button: heading, action: {
                let current = Set(self.procs.map(\.key))
                let eligible = bulk ? Set(Killer.candidates(self.procs, whitelist: self.whitelist, guiApps: []).map(\.id)) : current
                let targets = list.filter { current.contains($0.key) && eligible.contains($0.key) }
                if targets.count != list.count {
                    self.raise("Selection changed", "Review the current list again. No processes were stopped.", notify: false)
                    return
                }
                guard !self.preview else { return }
                Killer.kill(targets, force: force, origin: bulk ? .purge : .manual)
                completion()
            })
    }
}

extension Proc {
    var owner: String { uid == 0 ? "root" : uid == getuid() ? "you" : "uid \(uid)" }
}

extension Fmt {
    static func speed(_ rate: Double) -> String {
        rate <= 0 ? "0 B/s" : rate < 1000 ? "<1 KB/s" : bytes(Int64(rate)) + "/s"
    }
}

struct AppIcon: View {
    let path: String
    private static var cache: [String: NSImage] = [:]
    var body: some View {
        Image(nsImage: Self.icon(path)).resizable().frame(width: 16, height: 16)
    }
    static func icon(_ path: String) -> NSImage {
        if let i = cache[path] { return i }
        if cache.count > 300 { cache.removeAll() }  // paths churn; don't grow forever
        let i = path.hasPrefix("/") ? NSWorkspace.shared.icon(forFile: path) : NSImage(named: NSImage.applicationIconName)!
        cache[path] = i
        return i
    }
}

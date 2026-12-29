import AppKit
import Combine
import SwiftUI

/// A MenuBarExtra popover sizes itself to its content. A native window gives
/// the process list a user-controlled viewport, independent of the Inspector.
@MainActor
final class DashboardController: NSObject, NSWindowDelegate {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let monitor: Monitor
    private var updates: AnyCancellable?
    private var window: NSWindow?

    init(monitor: Monitor) {
        self.monitor = monitor
        super.init()
        guard let button = item.button else { return }
        button.target = self
        button.action = #selector(toggleDashboard)
        let preferences = NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification)
            .map { _ in () }.prepend(())
        updates = monitor.$unread.map(\.count)
            .combineLatest(monitor.$writeRateTotal.map { $0 > 100_000_000 }, preferences)
            .receive(on: DispatchQueue.main)
            .map { [unavailable = monitor.protectionUnavailable] unread, busy, _ -> (String, String) in
                if unavailable || unread > 0 {
                    return ("eye.trianglebadge.exclamationmark.fill", unavailable
                            ? "Warden, protection rules unreadable" : "Warden, unread alerts, \(unread)")
                }
                if UserDefaults.standard.bool(forKey: Keys.enforce) { return ("eye.fill", "Warden, Enforce active") }
                if busy { return ("externaldrive.fill.badge.exclamationmark", "Warden, high disk write rate") }
                return ("eye", "Warden")
            }
            .removeDuplicates(by: ==)
            .sink { [weak button] symbol, label in
                button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: label)
                    ?? NSImage(systemSymbolName: "eye", accessibilityDescription: label)
                button?.setAccessibilityLabel(label)
                button?.toolTip = label
            }
    }

    @objc private func toggleDashboard() {
        if let window, window.isKeyWindow {
            window.performClose(nil)
            return
        }
        if window == nil {
            window = Self.makeWindow(monitor: monitor, anchor: item.button?.window)
        }
        guard let window else { return }
        window.delegate = self
        if window.isMiniaturized { window.deminiaturize(nil) }
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        // Release the hosted list so a closed dashboard does no sorting on each tick.
        window = nil
    }

    static func makeWindow(monitor: Monitor, anchor: NSWindow?, frameName: String = "WardenDashboard") -> NSWindow {
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: Dashboard.initialSize),
                              styleMask: [.titled, .closable, .resizable, .miniaturizable],
                              backing: .buffered, defer: false)
        window.title = "Warden"
        window.isReleasedWhenClosed = false
        let host = NSHostingView(rootView: Dashboard().environmentObject(monitor))
        host.sizingOptions = []
        window.contentView = host
        window.contentMinSize = Dashboard.minimumSize
        if let anchor, let screen = anchor.screen {
            let bounds = screen.visibleFrame.insetBy(dx: 8, dy: 8)
            var frame = window.frame
            frame.size.height = min(frame.height, bounds.height)
            frame.origin.x = max(bounds.minX, min(anchor.frame.midX - frame.width / 2, bounds.maxX - frame.width))
            frame.origin.y = bounds.maxY - frame.height
            window.setFrame(frame, display: false)
        } else {
            window.center()
        }
        window.setFrameAutosaveName(frameName)
        return window
    }
}

struct Dashboard: View {
    static let minimumSize = NSSize(width: 410, height: 380)
    static let initialSize = NSSize(width: 480, height: 640)

    @EnvironmentObject var mon: Monitor
    @AppStorage("dashboardSort") private var sort: SortKey = .write

    static func rows(_ processes: [Proc], sort: SortKey) -> [Proc] {
        processes.filter { sort != .write || $0.written != nil }.sorted(by: sort.before)
    }

    var body: some View {
        let rows = Self.rows(mon.procs, sort: sort)
        VStack(alignment: .leading, spacing: 13) {
            HStack {
                Label("Overview", systemImage: "eye").font(.title3.bold())
                Spacer()
                Freshness()
                Button { InspectorController.shared.open(.settings) } label: {
                    Label("Settings", systemImage: "gearshape").labelStyle(.iconOnly)
                }.buttonStyle(.borderless)
            }
            EnforcementBanner()
            Overview()
            HStack {
                Picker("Sort processes by", selection: $sort) {
                    ForEach(SortKey.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.pickerStyle(.segmented).labelsHidden()
                Spacer()
                Text(rows.count == 1 ? "1 process" : "\(rows.count) processes")
                    .font(.callout).monospacedDigit().foregroundStyle(.secondary)
            }
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(rows) { p in
                        HStack {
                            Button { InspectorController.shared.open(.live, process: p) } label: {
                                HStack {
                                    AppIcon(path: p.appKey)
                                    Text(p.displayName).lineLimit(1).truncationMode(.middle)
                                    AppFlags([p])
                                    Spacer()
                                    Text(sort.value(p)).monospacedDigit().foregroundStyle(.secondary).fixedSize()
                                }.padding(.vertical, 7).contentShape(Rectangle())
                            }.buttonStyle(.plain).help("PID \(String(p.pid)) · \(p.path)")
                            FlagButton(.app(p.path))
                        }
                    }
                }
            }
            .id(sort)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .overlay {
                if rows.isEmpty {
                    Text(mon.lastSampleAt == nil ? "Collecting the first sample…" : "No counters available.")
                        .foregroundStyle(.secondary)
                }
            }
            Divider()
            if let alert = mon.alerts.first {
                HStack {
                    Button { InspectorController.shared.open(.alerts, alert: alert.id) } label: {
                        HStack {
                            Image(systemName: alert.incident?.kind.icon ?? "bell")
                            VStack(alignment: .leading, spacing: 2) {
                                Text(alert.title).fontWeight(.medium).lineLimit(2)
                                Text(alert.date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right").foregroundStyle(.secondary)
                        }.contentShape(Rectangle())
                    }.buttonStyle(.plain)
                    FlagButton(.alert(alert))
                }
            }
            HStack {
                Button("Open Inspector") { InspectorController.shared.open(.live) }
                    .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                Button("Alerts (\(mon.unseen))") { InspectorController.shared.open(.alerts) }
                Spacer()
                Button("Quit Warden") { NSApp.terminate(nil) }.buttonStyle(.borderless)
            }
        }
        .padding(16)
    }
}

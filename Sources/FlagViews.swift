import SwiftUI

/// The same control wherever something can be flagged.
struct FlagButton: View {
    @EnvironmentObject var mon: Monitor
    let item: UserFlag
    init(_ item: UserFlag) { self.item = item }

    var body: some View {
        let on = mon.isFlagged(item)
        let title = on ? "Remove flag" : "Flag"
        Button { mon.toggleFlag(item) } label: { Image(systemName: on ? "flag.fill" : "flag") }
            .buttonStyle(.borderless).frame(width: 20)
            .foregroundStyle(on ? Color.accentColor : .secondary)
            .help(on ? title : "Flag \(item.name) to find it again in Flagged")
            .accessibilityLabel("\(title) · \(item.name)")
    }
}

/// Warden's flags beside an app, in every view while the setting is on.
struct AppFlags: View {
    @EnvironmentObject var mon: Monitor
    @AppStorage(Keys.showFlags) private var shown = true
    let processes: [Proc]
    init(_ processes: [Proc]) { self.processes = processes }

    var body: some View {
        if shown {
            let flags = mon.attention(processes)
            if !flags.isEmpty { FlagChips(flags: flags, limit: 1) }
        }
    }
}

/// Everything the user flagged, whether or not it's active right now.
struct FlaggedView: View {
    @EnvironmentObject var mon: Monitor

    var body: some View {
        if mon.flagged.isEmpty {
            ContentUnavailableView("Nothing flagged yet", systemImage: "flag",
                description: Text("Click the flag beside an app, file, folder, address or alert to keep track of it here."))
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            List(mon.flagged) { row($0) }.listStyle(.inset).padding(18)
        }
    }

    private func row(_ item: UserFlag) -> some View {
        let alert = item.kind == .alert ? mon.alerts.first { $0.id.uuidString == item.value } : nil
        let live = mon.procs.filter { p in
            switch item.kind {
            case .path: p.appKey == item.value
            case .address: mon.net[p.pid]?.conns.contains { $0.remoteIP == item.value } == true
            case .alert: false
            }
        }
        return HStack(spacing: 12) {
            switch item.kind {
            case .path: AppIcon(path: item.value)
            case .address: Image(systemName: "network").frame(width: 16)
            case .alert: Image(systemName: alert?.incident?.kind.icon ?? "bell").frame(width: 16)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(alert?.title ?? (item.kind == .address ? host(item.value) : item.name)).fontWeight(.medium).lineLimit(1)
                Text(detail(item, alert)).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }.textSelection(.enabled)
            if item.kind == .path { AppFlags(live) }
            Spacer()
            if let alert {
                Button("Open alert") {
                    mon.selectedAlertID = alert.id
                    mon.inspectorTab = .alerts
                }.buttonStyle(.link)
            } else if !live.isEmpty || item.value.hasSuffix(".app") {
                InspectLive(instances: live)
            }
            if item.kind == .path { RevealButton(path: item.value) }
            FlagButton(item)
        }.padding(.vertical, 5)
    }

    private func detail(_ item: UserFlag, _ alert: WardenAlert?) -> String {
        var parts: [String]
        switch item.kind {
        case .path: parts = [Fmt.path(item.value)]
        case .address:
            let apps = Set(mon.apps(contacting: item.value).map { ($0 as NSString).lastPathComponent })
            parts = [item.value].filter { host($0) != $0 } + apps.sorted()
        case .alert: parts = [alert?.date.formatted(date: .abbreviated, time: .shortened) ?? "No longer available"]
        }
        parts.append("Flagged " + item.date.formatted(date: .abbreviated, time: .omitted))
        return parts.joined(separator: " · ")
    }
}

/// The switches for what Warden flags on its own.
struct FlagSettings: View {
    @AppStorage(Keys.showFlags) private var shown = true

    var body: some View {
        Section("Flags") {
            Toggle("Show Warden’s flags in all views", isOn: $shown)
            Text("When off, they only appear in Review processes and process details. Things you flag yourself are always marked.")
                .foregroundStyle(.secondary)
            ForEach(Flags.Rule.allCases, id: \.self) { RuleToggle($0) }
            Text("Process details list everything Warden notices, flagged or not. macOS’s own processes are never flagged outside their details.")
                .foregroundStyle(.secondary)
        }
    }

    private struct RuleToggle: View {
        let rule: Flags.Rule
        @AppStorage private var on: Bool
        init(_ rule: Flags.Rule) {
            self.rule = rule
            _on = AppStorage(wrappedValue: rule.byDefault, rule.key)
        }
        var body: some View { Toggle(rule.rawValue, isOn: $on) }
    }
}

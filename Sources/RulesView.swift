import SwiftUI
import AppKit

struct RulesView: View {
    @EnvironmentObject private var mon: Monitor
    @AppStorage(Keys.enforce) private var enforce = false
    @State private var query = ""
    @State private var input = ""
    @State private var feedback: String?
    @State private var verifying = false
    @State private var previewOpen = false

    private func matches(_ rule: WLEntry) -> Bool {
        query.isEmpty || rule.label.localizedCaseInsensitiveContains(query) || rule.detail.localizedCaseInsensitiveContains(query)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                SearchBox(prompt: "Find a rule by app, path or bundle ID", query: $query)
                if mon.isManagingRules {
                    ProgressView().controlSize(.small)
                    Text("Updating jobs…").font(.callout)
                }
                Button("Restore all…") { confirmRestore(mon.blocklist) }
                    .disabled(mon.blocklist.isEmpty || mon.isManagingRules)
            }.padding(.horizontal, 20).padding(.vertical, 12)
            Divider()
            List {
                Section("Automatic quitting") {
                    if mon.protectionUnavailable {
                        Text("Warden kept the unreadable protection list. Restore your Warden preferences from a backup and reopen the app. You can still undo startup changes below.")
                        if enforce { Button("Turn off Enforce") { mon.setEnforce(false) } }
                    } else { enforcement }
                }

                Section("Stopped & blocked") {
                    let entries = mon.blocklist.filter { matches($0.rule) || (!query.isEmpty && $0.jobs.joined(separator: " ").localizedCaseInsensitiveContains(query)) }
                    if let warning = BlockEntry.loadWarning, !mon.preview {
                        Label(warning, systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange).textSelection(.enabled)
                    } else if entries.isEmpty {
                        Text(query.isEmpty ? "No startup jobs changed or apps blocked. Add a rule from process details." : "No matching startup or block rules.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(entries) { entry in
                        blockRow(entry)
                    }
                }

                Section("Protected apps & processes") {
                    editor.disabled(mon.protectionUnavailable)
                    let rules = mon.whitelist.filter(matches)
                    if rules.isEmpty && !mon.protectionUnavailable {
                        Text(query.isEmpty ? "No custom protection rules." : "No matching protection rules.").foregroundStyle(.secondary)
                    }
                    ForEach(rules) { rule in
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(rule.label).fontWeight(.medium)
                                Text(rule.detail).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                                if rule.isLoose {
                                    Label("Loose match", systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                                }
                            }
                            Spacer()
                            Button("Remove…") {
                                mon.confirm = ConfirmRequest(title: "Remove protection for \(rule.label)?",
                                    message: "Process review, Block and Enforce could then include matching processes and their children.\n\n" + rule.detail,
                                    button: "Remove", action: { mon.whitelist.removeAll { $0.id == rule.id } })
                            }
                            .accessibilityLabel("Remove protection for \(rule.label)")
                            .disabled(mon.isManagingRules)
                        }.padding(.vertical, 5)
                    }
                }
            }
            .listStyle(.inset)
        }
    }

    @ViewBuilder private var enforcement: some View {
        let gui = Killer.guiAppPids()
        let apps = mon.procs.filter { $0.uid == getuid() && gui.contains($0.pid) }
            .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
        let status = Killer.eligibility(mon.procs, whitelist: mon.whitelist)
        let affected = apps.filter { status[$0.pid] == .eligible }
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(enforce ? "Enforce is active" : "Enforce is off", systemImage: enforce ? "shield.fill" : "shield")
                    .font(.headline)
                Spacer()
                Button(enforce ? "Pause Enforce" : "Enable Enforce…") {
                    if enforce { mon.setEnforce(false) }
                    else {
                        let examples = affected.map(\.displayName).joined(separator: "\n")
                        mon.confirm = ConfirmRequest(title: "Enable Enforce?",
                            message: "Warden requests a normal quit when you launch an unprotected app. Your running apps stay open. Pause from the menu bar or Rules.\n\nWould request a quit on next launch if protection stays the same\n" + (examples.isEmpty ? "None of your current apps." : examples),
                            button: "Enable Enforce", action: { mon.setEnforce(true) })
                    }
                }
            }
            Text("Applies to newly launched apps only. A Block rule is independent and can also affect helpers. Neither forces a quit.")
                .font(.callout).foregroundStyle(.secondary)
        }.padding(.vertical, 6)
        // Its own row, because a list can't open a group nested inside one.
        DisclosureGroup("Preview · \(affected.count) of \(apps.count) apps would receive a quit request on relaunch", isExpanded: $previewOpen) {
            ForEach(apps, id: \.key) { p in
                HStack {
                    Text(p.displayName).lineLimit(1)
                    AppFlags([p])
                    Spacer()
                    Text((status[p.pid] ?? .unknown).rawValue).foregroundStyle(.secondary)
                    FlagButton(.app(p.path))
                }.padding(.vertical, 2)
            }
        }
    }

    private var editor: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Protection includes child processes. It takes priority over automatic quitting. Restore disabled startup jobs separately.")
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                TextField("App, bundle ID, /path, /folder/ or *substring", text: $input)
                    .textFieldStyle(.roundedBorder).onSubmit { add([input]) }
                if verifying { ProgressView().controlSize(.small) }
                Button("Add") { add([input]) }.disabled(input.trimmingCharacters(in: .whitespaces).isEmpty)
                Button("Choose app…") {
                    let panel = NSOpenPanel()
                    panel.directoryURL = URL(fileURLWithPath: "/Applications")
                    panel.allowedContentTypes = [.application]
                    panel.allowsMultipleSelection = true
                    if panel.runModal() == .OK { add(panel.urls.map(\.path), fromFiles: true) }
                }
            }.disabled(verifying || mon.isManagingRules)
            if let feedback { Text(feedback).font(.caption).foregroundStyle(.secondary) }
        }.padding(.vertical, 5)
    }

    private func add(_ strings: [String], fromFiles: Bool = false) {
        guard !verifying, !mon.isManagingRules, !strings.isEmpty else { return }
        verifying = true
        feedback = nil
        DispatchQueue.global(qos: .userInitiated).async {
            let entries = strings.compactMap { fromFiles ? WLEntry.app(at: $0) : WLEntry.parse($0) }
            DispatchQueue.main.async {
                verifying = false
                for rule in entries where !mon.whitelist.contains(where: { $0.id == rule.id }) {
                    mon.whitelist.append(rule)
                }
                if entries.count < strings.count { feedback = "Couldn’t identify every app. Check the name or choose it from disk." }
                if !entries.isEmpty { input = ""; query = "" }
            }
        }
    }

    private func blockRow(_ entry: BlockEntry) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 5) {
                Label(entry.rule.label, systemImage: entry.killOnSight ? "nosign" : "power.dotted").fontWeight(.medium)
                Text(entry.killOnSight ? "Block · requests a normal quit for your matching processes" : "Autostart · no automatic quits")
                    .font(.callout).foregroundStyle(.secondary)
                Text(entry.killOnSight && entry.rule.kind == .app
                    ? "All copies and helpers with bundle ID \(entry.rule.value)" : entry.rule.value)
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                if entry.killOnSight && mon.whitelist.contains(where: { $0.kind == entry.rule.kind && $0.value == entry.rule.value }) {
                    Text("Protection takes priority for matching processes.").font(.caption).foregroundStyle(.secondary)
                }
                if let message = entry.recovery {
                    Label(message, systemImage: "exclamationmark.triangle").font(.callout).foregroundStyle(.orange)
                }
                if !entry.jobs.isEmpty {
                    Text("\(entry.jobs.count) saved launch \(entry.jobs.count == 1 ? "job" : "jobs")").font(.caption)
                    ForEach(entry.jobs, id: \.self) { job in
                        Text(job).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            }
            Spacer()
            Button(entry.recovery == nil ? "Undo…" : "Retry restore…") { confirmRestore([entry]) }
                .accessibilityLabel("Restore \(entry.rule.label)").disabled(mon.isManagingRules)
        }.padding(.vertical, 6)
    }

    private func confirmRestore(_ entries: [BlockEntry]) {
        let ids = Set(entries.map(\.id))
        let retained = Set(mon.blocklist.filter { !ids.contains($0.id) }.flatMap(\.jobs))
        let allJobs = Set(entries.flatMap(\.jobs))
        let jobs = allJobs.subtracting(retained).sorted()
        let legacy = entries.contains { $0.recordedPriorState != true && !$0.jobs.isEmpty }
        var body = "Remove the selected startup and Block rules. Protection rules and Enforce stay unchanged."
        if !jobs.isEmpty {
            body += " Re-enable the listed startup jobs if still disabled. System jobs require administrator approval."
        }
        if jobs.count < allJobs.count { body += " Another rule still covers some jobs. Those jobs stay unchanged." }
        if legacy { body += "\n\nEarlier Warden versions did not record the original state. Review these jobs before enabling them." }
        body += "\n\n" + entries.map(\.rule.label).joined(separator: ", ")
        if !jobs.isEmpty { body += "\n\n" + jobs.joined(separator: "\n") }
        mon.confirm = ConfirmRequest(title: entries.count == 1 ? "Restore \(entries[0].rule.label)?" : "Restore all \(entries.count) rules?",
            message: body, button: "Restore", action: { mon.restoreRules(entries) })
    }
}

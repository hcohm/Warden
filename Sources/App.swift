import SwiftUI
import AppKit
import UserNotifications

@main
enum Entry {
    @MainActor static func main() {
        Keys.register()
        if CommandLine.arguments.contains("--dump") {  // dry run: what would a purge kill?
            guard let whitelist = WLEntry.load() else {
                FileHandle.standardError.write(Data("Cannot read protection rules. Review is paused.\n".utf8))
                exit(1)
            }
            for p in Sampler.processes() where p.verifying { _ = Sampler.bundleInfo(p.bundlePath ?? p.path) }  // verify all first
            let procs = Sampler.processes()
            let ctx = Flags.Context(procs: procs, net: NetSampler.sample(), grants: TCC.grants())
            for c in Killer.candidates(procs, whitelist: whitelist, guiApps: Killer.guiAppPids()) {
                let flags = Flags.of(c.proc, ctx).map(\.label).joined(separator: ", ")
                print("\(c.group)\t\(c.proc.pid)\t\(Fmt.clean(c.proc.path))" + (flags.isEmpty ? "" : "\t[\(flags)]"))
            }
            exit(0)
        }
        // One instance only: two would double every alert and race on state.json.
        if let id = Bundle.main.bundleIdentifier,
           NSRunningApplication.runningApplications(withBundleIdentifier: id).contains(where: { $0.processIdentifier != getpid() }) {
            exit(0)
        }
        WardenApp.main()
    }
}

struct WardenApp: App {
    @NSApplicationDelegateAdaptor(WardenDelegate.self) private var delegate

    var body: some Scene {
        // Preferences live in the Inspector. Neither window opens at login.
        Settings { EmptyView() }
            .commands {
                CommandGroup(replacing: .appSettings) {
                    Button("Settings…") { InspectorController.shared.open(.settings) }
                        .keyboardShortcut(",")
                }
            }
    }
}

final class WardenDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    private var dashboard: DashboardController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        UNUserNotificationCenter.current().delegate = self
        dashboard = DashboardController(monitor: .shared)
    }

    func applicationWillTerminate(_ notification: Notification) {
        Monitor.shared.saveState(flush: true)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        InspectorController.shared.open(.live)
        return true
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completion: @escaping (UNNotificationPresentationOptions) -> Void) {
        completion([.banner, .sound])
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completion: @escaping @Sendable () -> Void) {
        let id = UUID(uuidString: response.notification.request.identifier)
        DispatchQueue.main.async {
            InspectorController.shared.open(.alerts, alert: id)
            completion()
        }
    }
}

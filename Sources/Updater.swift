import AppKit
import CryptoKit
import SwiftUI

/// Finds and installs newer releases from GitHub, and only when the user asks.
@MainActor
final class Updater: ObservableObject {
    struct Release: Equatable {
        let version: String, page: URL, download: URL, sha256: String
    }
    enum State: Equatable {
        case idle, checking, current, available(Release), installing(Release), failed(String)
    }
    struct Problem: LocalizedError {
        let errorDescription: String?
        init(_ message: String) { errorDescription = message }
    }

    static let shared = Updater()
    static let page = URL(string: "https://github.com/hcohm/Warden/releases")!
    /// Includes the pre-release part, which macOS's own version fields can't hold.
    static let version = Bundle.main.infoDictionary?["WardenVersion"] as? String ?? "0.0.0"
    /// True when an update has just started this copy.
    static let justUpdated = CommandLine.arguments.contains("--updated")
    private nonisolated static let session = URLSession(configuration: .ephemeral)

    @Published var state: State = justUpdated ? .current : .idle

    func check() async {
        state = .checking
        do {
            let (data, response) = try await Self.session.data(from: URL(string: "https://api.github.com/repos/hcohm/Warden/releases")!)
            let status = (response as? HTTPURLResponse)?.statusCode
            if status == 403 || status == 429 { throw Problem("GitHub is limiting requests from your network. Try again in an hour.") }
            guard status == 200 else { throw Problem("GitHub can’t list the releases right now. Try again later.") }
            state = try Self.newest(in: data, after: Self.version).map(State.available) ?? .current
        } catch { state = .failed(error.localizedDescription) }
    }

    func install(_ release: Release) async {
        state = .installing(release)
        let app = Bundle.main.bundleURL
        do {
            try await Self.install(release, over: app)
            // The new copy asks this one to quit, so this normally never returns. Stay if the new copy didn't.
            guard await Self.opens(app) else {
                throw Problem("Warden \(release.version) is installed. Quit Warden and open it again to use it.")
            }
            NSApp.terminate(nil)
        } catch { state = .failed(error.localizedDescription) }
    }

    /// Opens the new copy and says whether it kept running.
    private nonisolated static func opens(_ app: URL) async -> Bool {
        let options = NSWorkspace.OpenConfiguration()
        options.createsNewApplicationInstance = true
        options.arguments = ["--updated"]
        let copy = try? await NSWorkspace.shared.openApplication(at: app, configuration: options)
        return copy?.isTerminated == false
    }

    /// The newest release after `current`, from GitHub's list. A stable version isn't offered pre-releases.
    nonisolated static func newest(in list: Data, after current: String) throws -> Release? {
        struct Entry: Decodable {
            struct Asset: Decodable { let name: String, browser_download_url: URL, digest: String? }
            let tag_name: String, html_url: URL, draft: Bool, prerelease: Bool, assets: [Asset]
        }
        return try JSONDecoder().decode([Entry].self, from: list).compactMap { entry in
            guard !entry.draft, !entry.prerelease || current.contains("-"),
                  let version = entry.tag_name.wholeMatch(of: #/v(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)/#)?.1, isNewer(String(version), than: current),
                  let zip = entry.assets.first(where: { $0.name == "Warden-universal.zip" }), zip.browser_download_url.scheme == "https",
                  let digest = zip.digest, digest.hasPrefix("sha256:") else { return nil }
            return Release(version: String(version), page: entry.html_url, download: zip.browser_download_url, sha256: String(digest.dropFirst(7)))
        }.max { isNewer($1.version, than: $0.version) }
    }

    /// Orders 0.2.0-alpha.2 before 0.2.0-alpha.10, and both before 0.2.0.
    nonisolated static func isNewer(_ version: String, than other: String) -> Bool {
        func key(_ v: String) -> String { v.contains("-") ? v : v + "-~" }
        return key(version).compare(key(other), options: .numeric) == .orderedDescending
    }

    /// Replaces `app` with a verified copy of `release`. If anything is wrong, it throws and leaves `app` alone.
    // ponytail: trust rests on HTTPS and GitHub's checksum, because builds have no Developer ID.
    // Whoever controls the GitHub account can ship an update. Developer ID signing would close that.
    // macOS may stop these unsigned copies from installing the first signed release, so expect one update by hand.
    nonisolated static func install(_ release: Release, over app: URL) async throws {
        let files = FileManager.default, parent = app.deletingLastPathComponent()
        guard !app.path.contains("/AppTranslocation/") else {
            throw Problem("macOS is running Warden from a temporary copy. Move Warden to your Applications folder, open it there and try again.")
        }
        guard files.isWritableFile(atPath: app.path), files.isWritableFile(atPath: parent.path) else {
            throw Problem("Your account can’t change \(parent.path). Download the new version and replace Warden by hand.")
        }
        let (zip, _) = try await session.download(from: release.download)
        defer { try? files.removeItem(at: zip) }
        guard SHA256.hash(data: try Data(contentsOf: zip)).map({ String(format: "%02x", $0) }).joined() == release.sha256 else {
            throw Problem("The download doesn’t match the published file, so nothing was changed. Try again.")
        }
        // On the same disk as the app, so that the swap is a single rename.
        let folder = try files.url(for: .itemReplacementDirectory, in: .userDomainMask, appropriateFor: app, create: true)
        defer { try? files.removeItem(at: folder) }
        let new = folder.appendingPathComponent("Warden.app")
        guard Sampler.runCommand("/usr/bin/ditto", ["-x", "-k", zip.path, folder.path], timeout: 60).succeeded,
              let info = NSDictionary(contentsOf: new.appendingPathComponent("Contents/Info.plist")),
              let old = NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist")),
              let id = info["CFBundleIdentifier"] as? String, id == old["CFBundleIdentifier"] as? String,
              info["WardenVersion"] as? String == release.version,
              Sampler.runCommand("/usr/bin/codesign", ["--verify", "--strict", "--all-architectures", new.path], timeout: 60).succeeded else {
            throw Problem("The download isn’t a working copy of Warden \(release.version), so nothing was changed.")
        }
        let mac = ProcessInfo.processInfo.operatingSystemVersion
        if let needed = info["LSMinimumSystemVersion"] as? String,
           needed.compare("\(mac.majorVersion).\(mac.minorVersion).\(mac.patchVersion)", options: .numeric) == .orderedDescending {
            throw Problem("Warden \(release.version) needs macOS \(needed) or later.")
        }
        _ = try files.replaceItemAt(app, withItemAt: new, options: .usingNewMetadataOnly)
    }

    /// Only one copy may run: two would double every alert and race on state.json.
    static func leaveIfAlreadyRunning() {
        guard let id = Bundle.main.bundleIdentifier else { return }
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: id).filter { $0.processIdentifier != getpid() }
        func running() -> Bool { others.contains { kill($0.processIdentifier, 0) == 0 } }
        if justUpdated {
            // The old version is waiting for this one to start, so it has to be asked. It saves before it quits.
            others.forEach { $0.terminate() }
            let limit = Date().addingTimeInterval(20)
            while running(), Date() < limit { usleep(50_000) }
        }
        if running() { exit(0) }
    }
}

struct UpdateRow: View {
    @EnvironmentObject var mon: Monitor
    @ObservedObject private var updater = Updater.shared

    var body: some View {
        HStack {
            VStack(alignment: .leading, spacing: 3) {
                Text("Warden \(Updater.version) (build \(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "—"))")
                Text(status).font(.callout).foregroundStyle(failed ? .red : .secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            switch updater.state {
            case .checking, .installing: ProgressView().controlSize(.small)
            case .available(let release):
                Link("What’s new", destination: release.page)
                Button("Update and restart") { Task { await updater.install(release) } }
                    .buttonStyle(.borderedProminent).disabled(mon.isManagingRules)
            case .idle, .current, .failed:
                if failed { Link("Download", destination: Updater.page) }
                Button("Check for updates") { Task { await updater.check() } }
            }
        }
    }

    private var failed: Bool { if case .failed = updater.state { true } else { false } }
    private var status: String {
        switch updater.state {
        case .idle: "Contacts GitHub only when you check."
        case .checking: "Checking GitHub…"
        case .current: "You have the newest version."
        case .available(let release): "Version \(release.version) is available."
        case .installing(let release): "Downloading and checking \(release.version)…"
        case .failed(let message): message
        }
    }
}

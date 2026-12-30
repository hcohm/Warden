import CryptoKit
import Foundation

/// Chooses releases from made-up lists and updates made-up apps in `folder`. Contacts nothing.
@MainActor
func testUpdates(in folder: String) {
    let order = ["0.2.0-alpha.1", "0.2.0-alpha.2", "0.2.0-alpha.10", "0.2.0-beta.1", "0.2.0", "0.2.1-alpha.1", "0.10.0", "1.0.0"]
    check(order.indices.allSatisfy { a in order.indices.allSatisfy { b in Updater.isNewer(order[a], than: order[b]) == (a > b) } },
          "versions are ordered, pre-releases before their final version")

    func entry(_ tag: String, draft: Bool = false, pre: Bool = true, asset: String = "Warden-universal.zip", digest: String? = "sha256:abc", scheme: String = "https") -> [String: Any] {
        ["tag_name": tag, "html_url": "https://example.com/\(tag)", "draft": draft, "prerelease": pre,
         "assets": [["name": asset, "browser_download_url": "\(scheme)://example.com/\(tag).zip", "digest": digest as Any? ?? NSNull()]]]
    }
    func newest(_ entries: [[String: Any]], after version: String = "0.2.0-alpha.1") -> String? {
        try! Updater.newest(in: JSONSerialization.data(withJSONObject: entries), after: version)?.version
    }
    check(newest([entry("v0.2.0-alpha.3"), entry("v0.2.0-alpha.10"), entry("v0.2.0-alpha.2")]) == "0.2.0-alpha.10", "the newest release wins, whatever the order")
    check(newest([entry("v0.2.0-alpha.1"), entry("v0.1.0")]) == nil && newest([]) == nil, "the same or an older version is not an update")
    check(newest([entry("v9.0.0", draft: true), entry("v9.0.1", asset: "Warden-arm64.zip"), entry("v9.0.2", digest: nil),
                  entry("v9.0.3", digest: "md5:abc"), entry("v9.0.4", scheme: "http"), entry("nightly"), entry("v9.0")]) == nil,
          "drafts, odd tags and releases without a verifiable universal download are skipped")
    check(newest([entry("v0.3.0-alpha.1"), entry("v0.2.1", pre: false)], after: "0.2.0") == "0.2.1", "a stable version isn't offered pre-releases")
    check((try? Updater.newest(in: Data("{\"message\":\"no\"}".utf8), after: "0.2.0")) == nil, "an unexpected answer is an error, not “up to date”")

    let files = FileManager.default, id = "local.warden.fixture"
    func make(_ name: String, version: String, id: String = id, needs: String = "14.0", tamper: Bool = false) -> URL {
        let app = URL(fileURLWithPath: "\(folder)/\(name)/Warden.app"), contents = app.appendingPathComponent("Contents")
        try! files.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try! files.copyItem(atPath: "/usr/bin/true", toPath: contents.path + "/MacOS/Warden")
        let info = ["CFBundleIdentifier": id, "CFBundleExecutable": "Warden", "CFBundlePackageType": "APPL", "WardenVersion": version, "LSMinimumSystemVersion": needs]
        (info as NSDictionary).write(to: contents.appendingPathComponent("Info.plist"), atomically: true)
        check(Sampler.runCommand("/usr/bin/codesign", ["-f", "-s", "-", app.path]).succeeded, "fixture \(name) signed")
        if tamper { try! Data("x".utf8).write(to: contents.appendingPathComponent("extra")) }
        return app
    }
    func pack(_ app: URL, version: String = "0.0.2", sha256: String? = nil) -> Updater.Release {
        let zip = app.deletingLastPathComponent().appendingPathComponent("Warden-universal.zip")
        check(Sampler.runCommand("/usr/bin/ditto", ["-c", "-k", "--keepParent", app.path, zip.path]).succeeded, "fixture packed")
        let digest = SHA256.hash(data: try! Data(contentsOf: zip)).map { String(format: "%02x", $0) }.joined()
        return Updater.Release(version: version, page: zip, download: zip, sha256: sha256 ?? digest)
    }
    /// The reason an update was refused, or nil once it's installed.
    func refusal(_ release: Updater.Release, over app: URL) -> String? {
        var reason: String?, done = false
        Task { do { try await Updater.install(release, over: app) } catch { reason = error.localizedDescription }; done = true }
        while !done { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
        return reason
    }
    func version(_ app: URL) -> String? { NSDictionary(contentsOf: app.appendingPathComponent("Contents/Info.plist"))?["WardenVersion"] as? String }
    func intact(_ app: URL) -> Bool {
        version(app) == "0.0.1" && Sampler.runCommand("/usr/bin/codesign", ["--verify", "--strict", app.path]).succeeded
            && (try? files.contentsOfDirectory(atPath: app.deletingLastPathComponent().path)) == ["Warden.app"]
    }

    let installed = make("installed", version: "0.0.1"), parent = installed.deletingLastPathComponent().path
    let good = pack(make("good", version: "0.0.2"))
    let bad: [(String, Updater.Release, String)] = [
        ("a download with the wrong checksum", Updater.Release(version: "0.0.2", page: good.page, download: good.download, sha256: String(repeating: "0", count: 64)), "published file"),
        ("a different version than announced", pack(make("version", version: "0.0.3")), "working copy"),
        ("another app", pack(make("other", version: "0.0.2", id: "example.other")), "working copy"),
        ("a changed app with a broken signature", pack(make("tampered", version: "0.0.2", tamper: true)), "working copy"),
        ("a version for a newer macOS", pack(make("future", version: "0.0.2", needs: "99.0")), "macOS 99.0"),
        ("a missing download", Updater.Release(version: "0.0.2", page: good.page, download: URL(fileURLWithPath: folder + "/missing.zip"), sha256: good.sha256), "")]
    for (name, release, expected) in bad {
        let reason = refusal(release, over: installed)
        check(reason != nil && (expected.isEmpty || reason!.contains(expected)) && intact(installed), "\(name) is refused and leaves the app as it was: \(reason ?? "installed!")")
    }
    chmod(parent, 0o555)
    check(refusal(good, over: installed)?.contains("can’t change") == true && intact(installed), "a folder Warden can’t change is reported")
    chmod(parent, 0o755)
    check(refusal(good, over: URL(fileURLWithPath: "/private/var/folders/x/AppTranslocation/y/d/Warden.app"))?.contains("Applications folder") == true, "a temporary copy made by macOS is reported")

    setxattr(installed.path, "com.apple.quarantine", "0181;0;Test;", 12, 0, 0)
    let reason = refusal(good, over: installed)
    check(reason == nil && version(installed) == "0.0.2" && Sampler.runCommand("/usr/bin/codesign", ["--verify", "--strict", installed.path]).succeeded,
          "a good download replaces the app: \(reason ?? "installed")")
    check(getxattr(installed.path, "com.apple.quarantine", nil, 0, 0, 0) < 0 && (try? files.contentsOfDirectory(atPath: parent)) == ["Warden.app"],
          "nothing of the old copy is left behind")
}

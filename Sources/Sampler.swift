import Foundation
import Darwin
import Security
import os

struct Proc: Identifiable {
    let pid: Int32
    let ppid: Int32
    let uid: UInt32
    let cpu: Double          // % of one core
    let rss: UInt64          // bytes
    let start: String        // ps lstart, normalised; with pid it identifies one process instance
    let path: String
    var bundleID: String? = nil
    var teamID: String? = nil  // only set when the signature is valid and Apple-issued
    /// Signature check still running in the background. Treated as protected until done.
    var verifying = false
    /// Valid signature from an Apple-issued certificate; nil = not checked (system binary or pending).
    var signed: Bool? = nil
    var exeMissing = false
    var written: UInt64?     // lifetime bytes written, nil = unknown (no permission)
    var writeRate: Double = 0

    var id: String { key }
    /// Keep a replaced executable or recycled PID separate in lists, histories and actions.
    var key: String { "\(pid)@\(start):\(uid):\(path)" }
    var appKey: String { bundlePath ?? path }
    var name: String { (path as NSString).lastPathComponent }
    var bundlePath: String? { Self.bundle(of: path) }
    /// Outermost bundle: "/Applications/Foo.app/.../Bar.app/x" -> "/Applications/Foo.app"
    static func bundle(of path: String) -> String? {
        guard let r = path.range(of: ".app/") else { return nil }
        return String(path[..<r.lowerBound]) + ".app"
    }
    var displayName: String {
        if let b = bundlePath {
            let app = ((b as NSString).lastPathComponent as NSString).deletingPathExtension
            return app == name ? app : "\(app) › \(name)"
        }
        return name
    }
}

enum Sampler {
    /// Runs a tool and returns stdout. Killed after `timeout` so a hung tool can't stall the caller.
    @discardableResult
    static func run(_ exe: String, _ args: [String], timeout: TimeInterval = 5) -> String {
        runCommand(exe, args, timeout: timeout).output
    }

    /// Keep a command failure separate from a valid, empty read.
    static func runCommand(_ exe: String, _ args: [String], timeout: TimeInterval = 5)
        -> (output: String, succeeded: Bool) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: exe)
        p.arguments = args
        p.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return ("", false) }
        let watchdog = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        watchdog.cancel()
        return (String(decoding: data, as: UTF8.self), p.terminationReason == .exit && p.terminationStatus == 0)
    }

    private static func tokens(_ line: Substring) -> (next: () -> Substring, rest: () -> String) {
        var s = line
        return ({
            s = s.drop(while: { $0 == " " })
            let t = s.prefix(while: { $0 != " " })
            s = s.dropFirst(t.count)
            return t
        }, { String(s.drop(while: { $0 == " " })) })
    }

    /// Full process list. /bin/ps is setuid root, so this sees every process.
    static func processes() -> [Proc] {
        let result = runCommand("/bin/ps", ["-axo", "pid=,ppid=,uid=,%cpu=,rss=,lstart=,comm="])
        guard result.succeeded else { return [] }
        let out = result.output
        var res: [Proc] = []
        res.reserveCapacity(1024)
        for line in out.split(separator: "\n") {
            let (next, rest) = tokens(line)
            guard let pid = Int32(next()), let ppid = Int32(next()), let uid = UInt32(next()),
                  let cpu = Double(next()), let rss = UInt64(next()) else { continue }
            let start = (0..<5).map { _ in String(next()) }.joined(separator: " ")
            var path = rest()
            // Terminal's `login` is root's and has a bare name. Without its path, nothing started
            // from a terminal has a complete ancestry.
            if !path.hasPrefix("/"), let full = pidPath(pid) { path = full }
            var p = Proc(pid: pid, ppid: ppid, uid: uid, cpu: cpu, rss: rss * 1024, start: start, path: path)
            if let b = p.bundlePath {
                (p.bundleID, p.teamID, p.verifying) = bundleInfoAsync(b)
                p.signed = p.verifying ? nil : signed(b)
            } else if path.hasPrefix("/"), !Killer.isSystem(p) {
                (_, _, p.verifying) = bundleInfoAsync(path)  // plain executable: signature only
                p.signed = p.verifying ? nil : signed(path)
            }
            if path.hasPrefix("/"), !Killer.isSystem(p), access(path, F_OK) != 0 {
                p.exeMissing = errno == ENOENT
            }
            res.append(p)
        }
        return res
    }

    /// Current (start, path) for the given pids, to re-check identity right before signalling.
    static func identities(_ pids: [Int32]) -> [Int32: (start: String, path: String)] {
        guard !pids.isEmpty else { return [:] }
        let out = run("/bin/ps", ["-o", "pid=,lstart=,comm=", "-p", pids.map(String.init).joined(separator: ",")])
        var res: [Int32: (String, String)] = [:]
        for line in out.split(separator: "\n") {
            let (next, rest) = tokens(line)
            guard let pid = Int32(next()) else { continue }
            let start = (0..<5).map { _ in String(next()) }.joined(separator: " ")
            var path = rest()
            if !path.hasPrefix("/"), let full = pidPath(pid) { path = full }
            res[pid] = (start, path)
        }
        return res
    }

    static func pidPath(_ pid: Int32) -> String? {
        var buf = [CChar](repeating: 0, count: 4096)
        return proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) : nil
    }

    // MARK: bundle identity

    private struct SignatureCache {
        var entries: [String: (stamp: String, exe: String?, id: String?, team: String?, signed: Bool)] = [:]
        var pending: Set<String> = []
    }
    private static let signatures = OSAllocatedUnfairLock(initialState: SignatureCache())

    /// Identity of the files the signature check depends on. ctime can't be set by a normal
    /// user, so any in-place edit or replacement of the executable or Info.plist changes it.
    /// A path that isn't an .app bundle is stamped as a single executable file.
    private static func stamp(_ bundlePath: String, exe: String?) -> String {
        let files = bundlePath.hasSuffix(".app")
            ? [bundlePath + "/Contents/Info.plist", exe.map { bundlePath + "/Contents/MacOS/" + $0 }].compactMap { $0 }
            : [bundlePath]
        return files.map { p in
            var st = stat()
            guard stat(p, &st) == 0 else { return "-" }
            return "\(st.st_ino):\(st.st_size):\(st.st_ctimespec.tv_sec).\(st.st_ctimespec.tv_nsec)"
        }.joined(separator: "|")
    }

    /// Bundle ID and signing team of an app bundle. Team is nil unless the signature is intact
    /// and chains to Apple, so it can't be forged with a self-signed certificate. The (expensive)
    /// signature check is redone only when the executable or Info.plist changes.
    static func bundleInfo(_ bundlePath: String) -> (String?, String?) {
        if let c = cachedInfo(bundlePath) { return (c.id, c.team) }
        let plist = NSDictionary(contentsOfFile: bundlePath + "/Contents/Info.plist")
        let exe = plist?["CFBundleExecutable"] as? String
        let st = stamp(bundlePath, exe: exe)
        let id = plist?["CFBundleIdentifier"] as? String
        let (isSigned, team) = signature(bundlePath)
        signatures.withLock { state in
            if state.entries.count >= 2000 { state.entries.removeAll(keepingCapacity: true) }
            state.entries[bundlePath] = (st, exe, id, team, isSigned)
        }
        return (id, team)
    }

    private static func cachedInfo(_ bundlePath: String) -> (id: String?, team: String?)? {
        let c = signatures.withLock { $0.entries[bundlePath] }
        guard let c, c.stamp == stamp(bundlePath, exe: c.exe) else { return nil }
        return (c.id, c.team)
    }

    /// Signature verdict from the cache; nil until checked.
    static func signed(_ path: String) -> Bool? {
        signatures.withLock { $0.entries[path]?.signed }
    }

    /// CFBundleExecutable of an already-checked bundle.
    static func mainExecutable(_ bundlePath: String) -> String? {
        signatures.withLock { $0.entries[bundlePath]?.exe }.map { bundlePath + "/Contents/MacOS/" + $0 }
    }

    private static let verifyQueue = DispatchQueue(label: "warden.codesign", qos: .utility)

    /// Non-blocking variant for the 2 s sampling loop: hashing a multi-GB game binary can take
    /// a minute on a busy disk. Returns verifying=true until the background check has finished.
    static func bundleInfoAsync(_ bundlePath: String) -> (String?, String?, Bool) {
        if let c = cachedInfo(bundlePath) { return (c.id, c.team, false) }
        let first = signatures.withLock { $0.pending.insert(bundlePath).inserted }
        if first {
            verifyQueue.async {
                _ = bundleInfo(bundlePath)
                _ = signatures.withLock { $0.pending.remove(bundlePath) }
            }
        }
        let id = NSDictionary(contentsOfFile: bundlePath + "/Contents/Info.plist")?["CFBundleIdentifier"] as? String
        return (id, nil, true)
    }

    /// Valid Apple-issued signature, and its team. Apple's own apps (Safari…) are signed with no team.
    private static func signature(_ path: String) -> (Bool, String?) {
        var code: SecStaticCode?
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              let appleIssued = requirement,
              SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), appleIssued) == errSecSuccess
        else { return (false, nil) }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return (true, nil) }
        return (true, d[kSecCodeInfoTeamIdentifier as String] as? String)
    }

    // MARK: stats

    /// Lifetime disk bytes written. Works for our own processes; others need root.
    static func diskWritten(_ pid: Int32) -> UInt64? {
        var info = rusage_info_v4()
        let r = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(pid, RUSAGE_INFO_V4, $0)
            }
        }
        return r == 0 ? info.ri_diskio_byteswritten : nil
    }

    /// Roughly what Activity Monitor calls "Memory Used".
    static func memoryUsed() -> UInt64 {
        var stats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64>.size / MemoryLayout<integer_t>.size)
        let r = withUnsafeMutablePointer(to: &stats) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &count)
            }
        }
        guard r == KERN_SUCCESS else { return 0 }
        let page = UInt64(getpagesize())
        let app = UInt64(stats.internal_page_count) - min(UInt64(stats.internal_page_count), UInt64(stats.purgeable_count))
        return (app + UInt64(stats.wire_count) + UInt64(stats.compressor_page_count)) * page
    }

    struct Disk { var free: Int64 = 0; var important: Int64 = 0; var total: Int64 = 0 }

    static func disk() -> Disk? {
        let v = try? URL(fileURLWithPath: "/System/Volumes/Data").resourceValues(forKeys: [
            .volumeAvailableCapacityKey, .volumeAvailableCapacityForImportantUsageKey, .volumeTotalCapacityKey])
        guard let free = v?.volumeAvailableCapacity, let total = v?.volumeTotalCapacity,
              total > 0, (0...total).contains(free) else { return nil }
        return Disk(free: Int64(free), important: v?.volumeAvailableCapacityForImportantUsage ?? 0,
                    total: Int64(total))
    }
}

enum Fmt {
    static func bytes<T: BinaryInteger>(_ b: T) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(b), countStyle: .file)
    }
    static func rate(_ bps: Double) -> String {
        if bps <= 0 { return "0 B/s" }
        return bps < 1000 ? "<1 KB/s" : bytes(Int64(bps)) + "/s"
    }
    static func signed(_ b: Int64) -> String {
        (b >= 0 ? "+" : "−") + bytes(abs(b))
    }
    static let home = FileManager.default.homeDirectoryForCurrentUser.path
    static func path(_ p: String) -> String {
        p.hasPrefix(home + "/") ? "~" + p.dropFirst(home.count) : p
    }
    /// File names can contain newlines and other control characters; never let them into logs.
    static func clean(_ s: String) -> String {
        var out = String.UnicodeScalarView()
        for u in s.unicodeScalars { out.append(CharacterSet.controlCharacters.contains(u) ? "?" : u) }
        return String(out)
    }
}

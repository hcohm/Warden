import Foundation
import Darwin

struct NetConn: Identifiable, Hashable {
    let proto: String        // tcp4 / tcp6 / udp4 / udp6
    let local: String
    let remoteIP: String
    let remotePort: String
    let bytesIn: UInt64
    let bytesOut: UInt64
    var id: String { "\(proto) \(local)>\(remoteIP):\(remotePort)" }
}

struct NetProc {
    let pid: Int32
    let name: String
    let bytesIn: UInt64      // cumulative, as reported by nettop
    let bytesOut: UInt64
    var conns: [NetConn] = []
    var listens: [String] = []   // TCP ports accepting connections from other machines (not loopback)
    var rateIn: Double = 0
    var rateOut: Double = 0
}

struct NetTotal: Codable { var bytesIn: UInt64 = 0; var bytesOut: UInt64 = 0 }

struct NetEvent: Identifiable, Codable {
    var id = UUID()
    let date: Date
    let path: String
    let ip: String
    let port: String
    let proto: String
}

/// Per-process and per-connection traffic from /usr/bin/nettop, which works unprivileged
/// and sees every process. Monitoring only: blocking needs a Network Extension entitlement.
enum NetSampler {
    static func sample() -> [Int32: NetProc] {
        read() ?? [:]
    }

    /// Header-only is a valid observation of no activity. A failed or unrecognized
    /// read must not consume the initial learning pass or reset the counters.
    static func read() -> [Int32: NetProc]? {
        let result = Sampler.runCommand("/usr/bin/nettop", ["-L", "1", "-x", "-n", "-J", "bytes_in,bytes_out"])
        return validatedSample(result.output, succeeded: result.succeeded)
    }

    static func validatedSample(_ text: String, succeeded: Bool) -> [Int32: NetProc]? {
        guard succeeded, let header = text.split(separator: "\n").first,
              header.contains("bytes_in,bytes_out") else { return nil }
        let rows = parse(text)
        if rows.isEmpty && text.split(separator: "\n").count > 1 { return nil }
        return rows
    }

    /// Lines are "name.pid,in,out," for a process, followed by "tcp4 local<->remote,in,out,"
    /// for each of its sockets. Columns are taken from the right so commas in names are harmless.
    static func parse(_ out: String) -> [Int32: NetProc] {
        var res: [Int32: NetProc] = [:]
        var current: Int32?
        for line in out.split(separator: "\n") {
            var cols = line.split(separator: ",", omittingEmptySubsequences: false)
            if cols.last == "" { cols.removeLast() }
            guard cols.count >= 3 else { continue }
            let bout = UInt64(cols.removeLast())
            let bin = UInt64(cols.removeLast())
            let head = cols.joined(separator: ",")
            guard !head.isEmpty else { continue }
            if let sp = head.firstIndex(of: " "), ["tcp4", "tcp6", "udp4", "udp6"].contains(head[..<sp]) {
                guard let pid = current, let arrow = head.range(of: "<->") else { continue }
                let proto = String(head[..<sp])
                let local = String(head[head.index(after: sp)..<arrow.lowerBound])
                guard let (ip, port) = hostPort(head[arrow.upperBound...], v6: proto.hasSuffix("6")) else { continue }
                if ip == "*" {  // unconnected socket; a TCP one is a listener
                    if proto.hasPrefix("tcp"), let (lip, lport) = hostPort(Substring(local), v6: proto.hasSuffix("6")),
                       lip != "127.0.0.1", lip != "::1", res[pid]?.listens.contains(lport) == false {
                        res[pid]?.listens.append(lport)
                    }
                    continue
                }
                res[pid]?.conns.append(NetConn(proto: proto, local: local, remoteIP: ip, remotePort: port, bytesIn: bin ?? 0, bytesOut: bout ?? 0))
            } else {
                // A missing process total cannot reset the next delta to the lifetime counter.
                guard let bin, let bout, let dot = head.lastIndex(of: "."),
                      let pid = Int32(head[head.index(after: dot)...]) else { current = nil; continue }
                current = pid
                res[pid] = NetProc(pid: pid, name: String(head[..<dot]), bytesIn: bin, bytesOut: bout)
            }
        }
        return res
    }

    /// "1.2.3.4:443" (v4) or "2606:4700::1.443" / "fe80::1%en0.5353" (v6).
    static func hostPort(_ s: Substring, v6: Bool) -> (String, String)? {
        guard let i = s.lastIndex(of: v6 ? "." : ":") else { return nil }
        return (String(s[..<i]), String(s[s.index(after: i)...]))
    }

    static func isLocal(_ ip: String) -> Bool {
        if ip.contains(":") {
            let l = ip.lowercased()
            return l == "::1" || l.hasPrefix("fe80") || l.hasPrefix("fc") || l.hasPrefix("fd") || l.hasPrefix("ff")
        }
        let p = ip.split(separator: ".").compactMap { Int($0) }
        guard p.count == 4 else { return false }
        return p[0] == 10 || p[0] == 127 || (p[0] == 172 && (16...31).contains(p[1]))
            || (p[0] == 192 && p[1] == 168) || (p[0] == 169 && p[1] == 254) || p[0] >= 224
    }
}

/// Reverse DNS with a cache. Lookups go to the system resolver, i.e. whatever DNS server
/// the Mac already uses; they can be switched off in Settings.
@MainActor
final class HostResolver {
    static let shared = HostResolver()
    private var cache: [String: String] = [:]
    private var pending: Set<String> = []
    private let queue: OperationQueue = {
        let q = OperationQueue()
        q.qualityOfService = .utility
        q.maxConcurrentOperationCount = 4
        return q
    }()

    func name(_ ip: String) -> String? {
        guard UserDefaults.standard.bool(forKey: Keys.resolveHosts) else { return nil }
        return cache[ip]
    }

    func request(_ ip: String) {
        guard UserDefaults.standard.bool(forKey: Keys.resolveHosts), !NetSampler.isLocal(ip) else { return }
        guard cache[ip] == nil, !pending.contains(ip), pending.count < 256 else { return }
        pending.insert(ip)
        queue.addOperation {
            let enabled = UserDefaults.standard.bool(forKey: Keys.resolveHosts)
            let name = enabled ? Self.reverse(ip) ?? ip : nil
            DispatchQueue.main.async {
                self.pending.remove(ip)
                guard let name, UserDefaults.standard.bool(forKey: Keys.resolveHosts) else { return }
                if self.cache.count >= 5000 { self.cache.removeAll(keepingCapacity: true) }
                self.cache[ip] = name
            }
        }
    }

    nonisolated private static func reverse(_ ip: String) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(ip, nil, &hints, &res) == 0, let ai = res else { return nil }
        defer { freeaddrinfo(res) }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(ai.pointee.ai_addr, ai.pointee.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) == 0 else { return nil }
        return String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

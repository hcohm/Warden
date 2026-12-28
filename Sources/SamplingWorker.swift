import Foundation

/// A single time-aligned batch. The UI never sees half of a new sample and
/// half of the previous one, even when the file watcher has pending events.
struct Reading: Sendable {
    let date: Date
    let list: [Proc]
    let cpu: Double
    let mem: UInt64
    let rateTotal: Double
    let open: [Int32: [OpenFile]]
    let grants: [String: Set<String>]?
    let net: [Int32: NetProc]
    let networkAvailable: Bool
    let netIn: Double
    let netOut: Double
    let deltas: [CounterChange]
    let netDeltas: [CounterChange]
    let dests: [NetEvent]
    let disk: Sampler.Disk?
    let status: String?
}

/// Lifetime counters, scan timestamps and per-file baselines have a single owner.
actor SamplingWorker {
    private var writes = CounterWindow()
    private var network = CounterWindow()
    private var prevOpenSizes: [String: [String: Int64]] = [:]
    private var previousScan: Date?
    private var diskUnavailable = false

    func read(tick: Int, inspect: String?, watcher: FSWatcher) -> Reading? {
        let now = Date()
        var list = Sampler.processes()
        guard !list.isEmpty else { return nil }

        writes.begin(at: now)
        var deltas: [CounterChange] = []
        var rateTotal = 0.0
        for i in list.indices {
            let p = list[i]
            guard let w = Sampler.diskWritten(p.pid) else { continue }
            let delta = writes.change(p, w)
            list[i].written = w
            list[i].writeRate = Double(delta.first) / delta.elapsed
            rateTotal += list[i].writeRate
            if delta.first > 0 { deltas.append(delta) }
        }
        let open = scanFiles(list, inspect: inspect, at: now, watcher: watcher)
        let processes = Dictionary(list.map { ($0.pid, $0) }, uniquingKeysWith: { first, _ in first })

        // Never manufacture a process identity from a nettop name. If the
        // process isn't present in ps, wait for a matching observation.
        let sampled = NetSampler.read()
        var net = sampled ?? [:]
        var netDeltas: [CounterChange] = []
        var dests: [NetEvent] = []
        var netIn = 0.0, netOut = 0.0
        if sampled != nil { network.begin(at: now) }
        for (pid, var np) in net {
            guard let p = processes[pid] else { net[pid] = nil; continue }
            let delta = network.change(p, np.bytesIn, np.bytesOut)
            np.rateIn = Double(delta.first) / delta.elapsed
            np.rateOut = Double(delta.second) / delta.elapsed
            netIn += np.rateIn
            netOut += np.rateOut
            net[pid] = np
            if delta.first > 0 || delta.second > 0 { netDeltas.append(delta) }
            for c in np.conns where !NetSampler.isLocal(c.remoteIP) {
                dests.append(NetEvent(date: now, path: p.path, ip: c.remoteIP, port: c.remotePort, proto: c.proto))
            }
        }

        let cpu = list.reduce(0) { $0 + $1.cpu } / Double(ProcessInfo.processInfo.activeProcessorCount)
        let grants = tick % 30 == 1 ? TCC.grants() : nil
        let mem = Sampler.memoryUsed()
        let sampleDisk = tick % 15 == 1 || diskUnavailable
        let disk = sampleDisk ? Sampler.disk() : nil
        diskUnavailable = sampleDisk && disk == nil
        var problems: [String] = []
        if sampled == nil { problems.append("Network sample unavailable") }
        if diskUnavailable { problems.append("Disk capacity unavailable") }
        let status = problems.isEmpty ? nil : problems.joined(separator: " · ")

        return Reading(date: now, list: list, cpu: cpu, mem: mem, rateTotal: rateTotal, open: open,
                       grants: grants, net: net, networkAvailable: sampled != nil, netIn: netIn, netOut: netOut,
                       deltas: deltas, netDeltas: netDeltas, dests: dests, disk: disk, status: status)
    }

    /// Retain the identity at observation time. An idle open handle from a
    /// previous scan must not claim growth after it closes or the owner exits.
    private func scanFiles(_ list: [Proc], inspect: String?, at now: Date, watcher: FSWatcher) -> [Int32: [OpenFile]] {
        var open: [Int32: [OpenFile]] = [:]
        var sizes: [String: [String: Int64]] = [:]
        var observations: [FileObservation] = []
        let dt = max(0.5, now.timeIntervalSince(previousScan ?? now))
        let me = getuid()
        for p in list where p.uid == me && (p.writeRate > 0 || p.key == inspect) {
            var files = FDScan.writableFiles(p.pid)
            guard !files.isEmpty else { continue }
            let previous = prevOpenSizes[p.key] ?? [:]
            let writer = FileWriter(p)
            for i in files.indices {
                if let old = previous[files[i].path] {
                    files[i].growth = Double(files[i].size - old) / dt
                }
                observations.append(FileObservation(writer: writer, path: files[i].path, size: files[i].size))
            }
            sizes[p.key] = Dictionary(files.map { ($0.path, $0.size) }, uniquingKeysWith: { _, b in b })
            open[p.pid] = files.sorted { ($0.growth, $0.size) > ($1.growth, $1.size) }
        }
        previousScan = now
        prevOpenSizes = sizes
        watcher.observeScan(observations)
        return open
    }
}

import Foundation

/// Keep process intervals separate until the UI queue applies any pending resets.
/// Two processes at the same path can have different last good readings.
struct CounterChange {
    let path: String
    let start: Date
    var first: UInt64 = 0
    var second: UInt64 = 0
    var elapsed: TimeInterval = 1

    func countsTowardTotals(after reset: Date?, at now: Date) -> Bool {
        guard let reset else { return true }
        return now > reset && start >= reset
    }
}

/// A lifetime counter is a baseline until we know the process was born during
/// this interval. A transient omission from ps, nettop or an I/O read isn't a birth.
struct CounterWindow {
    private struct Reading {
        let date: Date
        let first: UInt64
        let second: UInt64
    }

    private var readings: [String: Reading] = [:]
    private var lastSample: Date?
    private var previousSample: Date?
    private let maxGap: TimeInterval = 15

    /// Advance only on a successful sample. Keep omitted rows briefly so a
    /// returning process can use its own last reading and elapsed time.
    mutating func begin(at date: Date) {
        if let lastSample, date < lastSample { readings.removeAll(keepingCapacity: true) }
        previousSample = lastSample
        lastSample = date
        readings = readings.filter { (0...maxGap).contains(date.timeIntervalSince($0.value.date)) }
    }

    mutating func change(_ p: Proc, _ first: UInt64, _ second: UInt64 = 0) -> CounterChange {
        guard let now = lastSample else { return CounterChange(path: p.path, start: .distantPast) }
        let current = Reading(date: now, first: first, second: second)
        if let prior = readings.updateValue(current, forKey: p.key) {
            return CounterChange(path: p.path, start: prior.date,
                                 first: first >= prior.first ? first - prior.first : 0,
                                 second: second >= prior.second ? second - prior.second : 0,
                                 elapsed: max(0.5, now.timeIntervalSince(prior.date)))
        }
        // ps reports whole seconds, so a process born just after the last sample can look older than it.
        // Without a reading of its own, nothing it wrote has been counted yet.
        guard let previousSample, now.timeIntervalSince(previousSample) <= maxGap,
              let start = Flags.started(p), start <= now,
              start.timeIntervalSince1970 >= previousSample.timeIntervalSince1970.rounded(.down) else {
            return CounterChange(path: p.path, start: now)
        }
        return CounterChange(path: p.path, start: start, first: first, second: second,
                             elapsed: max(0.5, now.timeIntervalSince(previousSample)))
    }
}

/// A ten-minute in-memory trend for an application and all of its helpers.
struct AppSample: Identifiable {
    let date: Date
    var cpu = 0.0
    var rss: UInt64 = 0
    var writeRate = 0.0
    var rateIn = 0.0
    var rateOut = 0.0
    var series = 0
    var networkAvailable = true
    var hasWrites = true
    var id: Date { date }
}

/// Main-thread storage. Monitor already publishes the timestamp of every sample.
/// Keep writes constant-time per app and unwrap just the series a chart reads.
struct AppHistory {
    private struct Ring {
        var points: [AppSample] = []
        var head = 0
        var latest: AppSample? { head == 0 ? points.last : points[head - 1] }

        mutating func append(_ sample: AppSample, previousTick: Date?) {
            var point = sample
            if let last = latest {
                let elapsed = point.date.timeIntervalSince(last.date)
                let gap = previousTick != last.date || elapsed > 5 || elapsed <= 0 ||
                    point.networkAvailable != last.networkAvailable || point.hasWrites != last.hasWrites
                point.series = last.series + (gap ? 1 : 0)
                if elapsed <= 0 {
                    points.removeAll(keepingCapacity: true)
                    head = 0
                }
            }
            if points.count < 300 {
                points.append(point)
            } else {
                points[head] = point
                head = (head + 1) % points.count
            }
        }

        func ordered(since cutoff: Date) -> [AppSample] {
            var result: [AppSample] = []
            result.reserveCapacity(points.count)
            result.append(contentsOf: points[head...].drop(while: { $0.date < cutoff }))
            result.append(contentsOf: points[..<head].drop(while: { $0.date < cutoff }))
            return result
        }
    }

    private var rings: [String: Ring] = [:]
    private var lastTick: Date?
    private var interrupted = false
    var count: Int { rings.count }

    subscript(key: String) -> [AppSample]? {
        guard let lastTick else { return nil }
        return rings[key]?.ordered(since: lastTick.addingTimeInterval(-600))
    }

    mutating func markGap() { interrupted = true }

    mutating func append(_ sample: AppSample, for key: String) {
        let previousTick = interrupted ? nil : rings[key]?.latest?.date
        rings[key, default: Ring()].append(sample, previousTick: previousTick)
        finish(at: sample.date)
    }

    mutating func record(_ processes: [Proc], network: [Int32: NetProc], networkAvailable: Bool, at date: Date) {
        var current: [String: AppSample] = [:]
        for p in processes {
            let key = p.appKey
            var point = current[key] ?? AppSample(date: date, networkAvailable: networkAvailable, hasWrites: false)
            point.cpu += p.cpu
            point.rss += p.rss
            if p.written != nil {
                point.hasWrites = true
                point.writeRate += p.writeRate
            }
            if networkAvailable, let net = network[p.pid] {
                point.rateIn += net.rateIn
                point.rateOut += net.rateOut
            }
            current[key] = point
        }
        let previousTick = interrupted ? nil : lastTick
        for (key, point) in current {
            rings[key, default: Ring()].append(point, previousTick: previousTick)
        }
        finish(at: date)
    }

    private mutating func finish(at date: Date) {
        lastTick = date
        interrupted = false
        let cutoff = date.addingTimeInterval(-600)
        let expired = rings.compactMap { key, ring -> String? in
            guard let last = ring.latest, (cutoff...date).contains(last.date) else { return key }
            return nil
        }
        for key in expired { rings[key] = nil }
        // Toolchains can generate thousands of short-lived executable paths.
        if rings.count > 1024 {
            let byRecency = rings.sorted { a, b in
                let left = a.value.latest?.date ?? .distantPast
                let right = b.value.latest?.date ?? .distantPast
                return left == right ? a.key < b.key : left > right
            }
            for item in byRecency.dropFirst(1024) { rings[item.key] = nil }
        }
    }
}

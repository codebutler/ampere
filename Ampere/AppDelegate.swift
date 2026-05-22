//
//  AppDelegate.swift
//  Ampere
//

import Cocoa
import IOKit.ps
import ServiceManagement
import UserNotifications
import Darwin
#if canImport(AppIntents)
import AppIntents
#endif

// libproc functions we use for per-process energy attribution. These are part
// of libSystem but the Swift import surface doesn't auto-expose them.
private let RUSAGE_INFO_V4: Int32 = 4
private let PROC_PIDPATHINFO_MAXSIZE: Int32 = 4096
private let PROC_ALL_PIDS: UInt32 = 1

@_silgen_name("proc_listpids")
private func proc_listpids(_ type: UInt32, _ typeinfo: UInt32,
                           _ buffer: UnsafeMutableRawPointer?, _ buffersize: Int32) -> Int32

@_silgen_name("proc_pidpath")
private func proc_pidpath(_ pid: Int32,
                          _ buffer: UnsafeMutableRawPointer,
                          _ buffersize: UInt32) -> Int32

@_silgen_name("proc_pid_rusage")
private func proc_pid_rusage(_ pid: Int32, _ flavor: Int32,
                             _ buffer: UnsafeMutableRawPointer) -> Int32

// rusage_info_v4 layout (libproc.h). Newer macOS has v6 with ri_energy directly
// but v4 has enough for an Activity-Monitor-style impact score. Treat the
// fields as opaque UInt64s; we only read .ri_interrupt_wkups, .ri_pkg_idle_wkups,
// .ri_user_time, .ri_system_time, and .ri_diskio_bytesread/written.
private struct RUsageInfoV4 {
    var ri_uuid: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                  UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)
    var ri_user_time: UInt64 = 0
    var ri_system_time: UInt64 = 0
    var ri_pkg_idle_wkups: UInt64 = 0
    var ri_interrupt_wkups: UInt64 = 0
    var ri_pageins: UInt64 = 0
    var ri_wired_size: UInt64 = 0
    var ri_resident_size: UInt64 = 0
    var ri_phys_footprint: UInt64 = 0
    var ri_proc_start_abstime: UInt64 = 0
    var ri_proc_exit_abstime: UInt64 = 0
    var ri_child_user_time: UInt64 = 0
    var ri_child_system_time: UInt64 = 0
    var ri_child_pkg_idle_wkups: UInt64 = 0
    var ri_child_interrupt_wkups: UInt64 = 0
    var ri_child_pageins: UInt64 = 0
    var ri_child_elapsed_abstime: UInt64 = 0
    var ri_diskio_bytesread: UInt64 = 0
    var ri_diskio_byteswritten: UInt64 = 0
    var ri_cpu_time_qos_default: UInt64 = 0
    var ri_cpu_time_qos_maintenance: UInt64 = 0
    var ri_cpu_time_qos_background: UInt64 = 0
    var ri_cpu_time_qos_utility: UInt64 = 0
    var ri_cpu_time_qos_legacy: UInt64 = 0
    var ri_cpu_time_qos_user_initiated: UInt64 = 0
    var ri_cpu_time_qos_user_interactive: UInt64 = 0
    var ri_billed_system_time: UInt64 = 0
    var ri_serviced_system_time: UInt64 = 0
}

// MARK: - SMC reader (Apple Silicon-compatible)

// Reads SMC keys via the AppleSMC IOService. Selector 2 = read key.
// SMCParamStruct layout is reverse-engineered (public knowledge — see e.g.
// hholtmann/smcFanControl). On Apple Silicon the AppleSMC interface is the
// same as Intel; the keys differ (B0AC = battery amperage, TB0T = batt temp).
private final class SMCReader {
    private var conn: io_connect_t = 0

    init?() {
        let svc = IOServiceGetMatchingService(kIOMainPortDefault,
                                              IOServiceMatching("AppleSMC"))
        guard svc != 0 else { return nil }
        defer { IOObjectRelease(svc) }
        let kr = IOServiceOpen(svc, mach_task_self_, 0, &conn)
        if kr != KERN_SUCCESS {
            conn = 0
            return nil
        }
    }

    deinit {
        if conn != 0 { IOServiceClose(conn) }
    }

    /// 80-byte SMC param struct.
    private struct SMCParam {
        var key: UInt32 = 0
        var vers: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (0,0,0,0,0,0)
        var pLimitData: (UInt16, UInt16, UInt16, UInt16) = (0,0,0,0)
        var keyInfo: (UInt32, UInt32, UInt8, UInt8) = (0,0,0,0)
        var result: UInt8 = 0
        var status: UInt8 = 0
        var data8: UInt8 = 0
        var data32: UInt32 = 0
        var bytes: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                    UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                    UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8,
                    UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8)
                  = (0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0)
    }

    private func fourCC(_ s: String) -> UInt32 {
        let b = Array(s.utf8)
        guard b.count == 4 else { return 0 }
        return (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16)
             | (UInt32(b[2]) <<  8) |  UInt32(b[3])
    }

    /// Reads a SMC key and returns its raw bytes (up to `dataSize`).
    func read(_ key: String) -> (bytes: [UInt8], type: UInt32)? {
        guard conn != 0 else { return nil }

        // First: query key info (selector 9 = get key info) to learn size + type.
        var infoIn = SMCParam()
        infoIn.key = fourCC(key)
        infoIn.data8 = 9
        var infoOut = SMCParam()
        var inSize = MemoryLayout<SMCParam>.size
        var outSize = MemoryLayout<SMCParam>.size
        var kr = IOConnectCallStructMethod(conn,
            2,                                                 // YPC event method
            &infoIn,  inSize,
            &infoOut, &outSize)
        if kr != KERN_SUCCESS { return nil }
        let dataSize = Int(infoOut.keyInfo.0)
        let dataType = infoOut.keyInfo.1
        guard dataSize > 0, dataSize <= 32 else { return nil }

        // Second: read the actual bytes (selector 5 = read key).
        var readIn = SMCParam()
        readIn.key = infoIn.key
        readIn.keyInfo.0 = UInt32(dataSize)
        readIn.data8 = 5
        var readOut = SMCParam()
        outSize = MemoryLayout<SMCParam>.size
        inSize = MemoryLayout<SMCParam>.size
        kr = IOConnectCallStructMethod(conn,
            2,
            &readIn,  inSize,
            &readOut, &outSize)
        if kr != KERN_SUCCESS { return nil }

        let mirror = Mirror(reflecting: readOut.bytes)
        let allBytes = mirror.children.compactMap { $0.value as? UInt8 }
        return (Array(allBytes.prefix(dataSize)), dataType)
    }

    /// Helpers for the common typed values.

    func readInt16(_ key: String) -> Int16? {
        guard let r = read(key), r.bytes.count >= 2 else { return nil }
        return Int16(bitPattern: (UInt16(r.bytes[0]) << 8) | UInt16(r.bytes[1]))
    }

    /// Apple SP78 fixed-point: signed, 7 integer bits + 8 fraction bits, in 2 bytes.
    func readSP78(_ key: String) -> Double? {
        guard let r = read(key), r.bytes.count >= 2 else { return nil }
        let raw = (UInt16(r.bytes[0]) << 8) | UInt16(r.bytes[1])
        return Double(Int16(bitPattern: raw)) / 256.0
    }

    /// Apple FLT (32-bit IEEE-754 float, big-endian on wire).
    func readFlt(_ key: String) -> Float? {
        guard let r = read(key), r.bytes.count >= 4 else { return nil }
        let raw = (UInt32(r.bytes[0]) << 24) | (UInt32(r.bytes[1]) << 16)
                | (UInt32(r.bytes[2]) <<  8) |  UInt32(r.bytes[3])
        return Float(bitPattern: raw)
    }
}

// <notify.h> isn't surfaced through any Swift module on macOS, so reach into
// libSystem directly. These match the signatures in /usr/include/notify.h.
private let NOTIFY_TOKEN_INVALID: Int32 = -1

@_silgen_name("notify_register_dispatch")
@discardableResult
private func notify_register_dispatch(
    _ name: UnsafePointer<CChar>,
    _ outToken: UnsafeMutablePointer<Int32>,
    _ queue: DispatchQueue,
    _ handler: @convention(block) (Int32) -> Void
) -> UInt32

@_silgen_name("notify_cancel")
@discardableResult
private func notify_cancel(_ token: Int32) -> UInt32

// Short alias for NSLocalizedString. English strings are used as keys directly
// — Xcode auto-extracts them with SWIFT_EMIT_LOC_STRINGS = YES, and additional
// languages can ship as Localizable.strings files in *.lproj/ resources.
private func L(_ key: String, comment: String = "") -> String {
    NSLocalizedString(key, comment: comment)
}

// Runtime detection of whether we're running inside macOS App Sandbox. When
// true, several Ampere features (per-process energy, LPM toggle, SMC sensors)
// are blocked and degrade to "unavailable" UI instead of failing silently.
// The env var is set by the sandbox profile.
private enum Sandbox {
    static let isEnabled: Bool = { getenv("APP_SANDBOX_CONTAINER_ID") != nil }()
}

// MARK: - Shortcuts.app AppIntents (macOS 13+)

#if canImport(AppIntents)

/// Reads the same IOPS data the app does, in a form callable from Shortcuts.
private enum AmpereIntentReads {
    static func snapshot() -> (watts: Int, percent: Int, isSlow: Bool, source: String) {
        let adapter = IOPSCopyExternalPowerAdapterDetails()?.takeRetainedValue() as? [String: Any]
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let tier = adapter?["AdapterPowerTier"] as? Int
        let isSlow = watts > 0 && tier == 1

        var percent = -1
        var source = "Unknown"
        if let snap = IOPSCopyPowerSourcesInfo()?.takeRetainedValue() {
            let sources = IOPSCopyPowerSourcesList(snap).takeRetainedValue() as Array
            for s in sources {
                if let d = IOPSGetPowerSourceDescription(snap, s).takeUnretainedValue() as? [String: Any],
                   (d[kIOPSTypeKey] as? String) == kIOPSInternalBatteryType {
                    percent = d[kIOPSCurrentCapacityKey] as? Int ?? -1
                    break
                }
            }
            let kind = (IOPSGetProvidingPowerSourceType(snap)?.takeUnretainedValue() as String?) ?? ""
            switch kind {
            case kIOPMACPowerKey:      source = "AC"
            case kIOPMUPSPowerKey:     source = "UPS"
            case kIOPMBatteryPowerKey: source = "Battery"
            default: break
            }
        }
        return (watts, percent, isSlow, source)
    }
}

@available(macOS 13.0, *)
struct GetChargingWattageIntent: AppIntent {
    static var title: LocalizedStringResource = "Get charging wattage"
    static var description = IntentDescription(
        "Returns the current charging wattage in watts, or 0 when on battery."
    )
    func perform() async throws -> some IntentResult & ReturnsValue<Int> {
        .result(value: AmpereIntentReads.snapshot().watts)
    }
}

@available(macOS 13.0, *)
struct GetBatteryPercentIntent: AppIntent {
    static var title: LocalizedStringResource = "Get battery percent"
    static var description = IntentDescription("Returns current battery percentage (0–100).")
    func perform() async throws -> some IntentResult & ReturnsValue<Int> {
        .result(value: AmpereIntentReads.snapshot().percent)
    }
}

@available(macOS 13.0, *)
struct IsSlowChargerIntent: AppIntent {
    static var title: LocalizedStringResource = "Is slow charger?"
    static var description = IntentDescription(
        "Returns true if macOS has classified the connected adapter as tier 1 (slow)."
    )
    func perform() async throws -> some IntentResult & ReturnsValue<Bool> {
        .result(value: AmpereIntentReads.snapshot().isSlow)
    }
}

@available(macOS 13.0, *)
struct GetPowerSourceIntent: AppIntent {
    static var title: LocalizedStringResource = "Get power source"
    static var description = IntentDescription("Returns \"AC\", \"Battery\", or \"UPS\".")
    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        .result(value: AmpereIntentReads.snapshot().source)
    }
}

@available(macOS 13.0, *)
struct AmpereShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: GetChargingWattageIntent(),
            phrases: ["Get charging wattage from \(.applicationName)",
                      "What's \(.applicationName) reading?"],
            shortTitle: "Charging wattage",
            systemImageName: "bolt.fill"
        )
        AppShortcut(
            intent: GetBatteryPercentIntent(),
            phrases: ["Get battery percent from \(.applicationName)"],
            shortTitle: "Battery percent",
            systemImageName: "battery.50"
        )
        AppShortcut(
            intent: IsSlowChargerIntent(),
            phrases: ["Is the charger slow in \(.applicationName)?"],
            shortTitle: "Slow charger?",
            systemImageName: "exclamationmark.triangle.fill"
        )
        AppShortcut(
            intent: GetPowerSourceIntent(),
            phrases: ["What power source is \(.applicationName) showing?"],
            shortTitle: "Power source",
            systemImageName: "powerplug.fill"
        )
    }
}

#endif

// MARK: - Per-process energy monitor

/// Activity-Monitor-style "energy impact" estimation using proc_pid_rusage.
/// Not the exact same number macOS shows (Apple combines GPU + thermal + ANE
/// in their proprietary formula), but the dominant ordering matches.
private final class EnergyMonitor {
    struct Entry {
        let pid: Int32
        let name: String
        let energyImpact: Double   // composite "wakeups + CPU" score
        let cpuPercent: Double     // % CPU averaged over the sample window
    }

    private var previousCPU: [Int32: UInt64] = [:]
    private var previousWakeups: [Int32: UInt64] = [:]
    private var lastSampleAt = Date.distantPast
    private static let processNameCache = NSCache<NSNumber, NSString>()

    func sample() -> [Entry] {
        let now = Date()
        let dt = max(0.1, now.timeIntervalSince(lastSampleAt))
        lastSampleAt = now

        // 1. Enumerate all PIDs.
        let cap = proc_listpids(PROC_ALL_PIDS, 0, nil, 0)
        guard cap > 0 else { return [] }
        var pidBuf = [Int32](repeating: 0, count: Int(cap) / MemoryLayout<Int32>.size)
        let got = proc_listpids(PROC_ALL_PIDS, 0, &pidBuf, cap)
        let count = Int(got) / MemoryLayout<Int32>.size
        let pids = Array(pidBuf.prefix(count)).filter { $0 > 0 }

        var entries: [Entry] = []
        var newCPU: [Int32: UInt64] = [:]
        var newWakeups: [Int32: UInt64] = [:]

        for pid in pids {
            var info = RUsageInfoV4()
            let kr = withUnsafeMutablePointer(to: &info) {
                proc_pid_rusage(pid, RUSAGE_INFO_V4, $0)
            }
            if kr != 0 { continue }

            let cpu = info.ri_user_time &+ info.ri_system_time
            let wakeups = info.ri_pkg_idle_wkups &+ info.ri_interrupt_wkups

            newCPU[pid] = cpu
            newWakeups[pid] = wakeups

            // Skip first sample — no delta to compute.
            guard let prevCPU = previousCPU[pid],
                  let prevWk = previousWakeups[pid] else { continue }
            let cpuDeltaNs = Double(cpu &- prevCPU)
            let wkDelta = Double(wakeups &- prevWk)

            // Energy impact heuristic. Idle wakeups are weighted heavily because
            // they prevent the CPU from staying in low-power state. Tuned to land
            // in similar territory to Activity Monitor's column.
            let cpuPct = (cpuDeltaNs / 1e9) / dt * 100.0
            let impact = cpuPct + (wkDelta / dt) * 0.1
            guard impact > 0.1 else { continue }

            let name = processName(pid: pid)
            entries.append(Entry(pid: pid, name: name,
                                 energyImpact: impact, cpuPercent: cpuPct))
        }

        previousCPU = newCPU
        previousWakeups = newWakeups

        return entries.sorted { $0.energyImpact > $1.energyImpact }
    }

    private func processName(pid: Int32) -> String {
        if let cached = Self.processNameCache.object(forKey: NSNumber(value: pid)) {
            return cached as String
        }
        var buf = [Int8](repeating: 0, count: Int(PROC_PIDPATHINFO_MAXSIZE))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        let path = n > 0 ? String(cString: buf) : "pid \(pid)"
        let name = (path as NSString).lastPathComponent
        Self.processNameCache.setObject(name as NSString, forKey: NSNumber(value: pid))
        return name
    }
}

// MARK: - Low Power Mode toggle

// Toggles macOS Low Power Mode by shelling pmset through an authenticated
// admin prompt. NSAppleScript handles the auth dialog (and caches credentials
// for the standard ~5-minute window).
private enum LPMController {
    static func setEnabled(_ enabled: Bool) -> (success: Bool, message: String) {
        let value = enabled ? 1 : 0
        let source = "do shell script \"pmset -a lowpowermode \(value)\" with administrator privileges"
        var errorDict: NSDictionary?
        guard let script = NSAppleScript(source: source) else {
            return (false, "Failed to construct AppleScript.")
        }
        _ = script.executeAndReturnError(&errorDict)
        if let err = errorDict {
            let msg = (err[NSAppleScript.errorMessage] as? String) ?? "Unknown error"
            return (false, msg)
        }
        return (true, enabled ? "Low Power Mode enabled" : "Low Power Mode disabled")
    }
}

// MARK: - Persistent storage helper

// JSON files live in the sandboxed Application Support directory:
//   ~/Library/Containers/com.codebutler.Ampere/Data/Library/Application Support/Ampere/
// Writes are debounced — refresh runs every 2s, but disk hits are throttled.
private final class Storage {
    static let shared = Storage()
    private static let writeDebounce: TimeInterval = 30.0

    private let dir: URL
    private let queue = DispatchQueue(label: "com.codebutler.Ampere.storage", qos: .utility)
    private var pendingWrites: [String: () -> Void] = [:]
    private var flushScheduled = false

    private init() {
        let support = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        dir = support.appendingPathComponent("Ampere", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    func load<T: Decodable>(_ type: T.Type, from filename: String) -> T? {
        let url = dir.appendingPathComponent(filename)
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    func save<T: Encodable>(_ value: T, to filename: String) {
        queue.async { [weak self] in
            guard let self else { return }
            self.pendingWrites[filename] = { [weak self] in
                guard let self else { return }
                let url = self.dir.appendingPathComponent(filename)
                let enc = JSONEncoder()
                enc.outputFormatting = [.prettyPrinted, .sortedKeys]
                if let data = try? enc.encode(value) {
                    try? data.write(to: url, options: .atomic)
                }
            }
            self.scheduleFlush()
        }
    }

    private func scheduleFlush() {
        guard !flushScheduled else { return }
        flushScheduled = true
        queue.asyncAfter(deadline: .now() + Self.writeDebounce) { [weak self] in
            guard let self else { return }
            for (_, write) in self.pendingWrites { write() }
            self.pendingWrites.removeAll()
            self.flushScheduled = false
        }
    }
}

private struct LifetimeStats: Codable {
    var totalPluggedInSeconds: Double = 0
    var totalUnpluggedSeconds: Double = 0
    var firstRecorded: Date = Date()
    var lifetimeMaxWatts: Int = 0
}

private struct DailyEnergy: Codable {
    var today: Day = Day(date: "", wh: 0)
    var history: [Day] = []      // most recent first, capped to 90 days
    struct Day: Codable {
        var date: String
        var wh: Double
    }
}

private struct PlugEventLog: Codable {
    var events: [Event] = []     // most recent first, capped to 100
    struct Event: Codable {
        var at: Date
        var kind: String         // "plug" | "unplug"
        var watts: Int           // adapter rating at the time
        var tier: Int?           // AdapterPowerTier seen at event
        var familyCode: UInt64?  // for adapter identification later
        var batteryPercent: Int?
    }
}

// MARK: - Sparkline view (custom NSView)

private final class SparklineView: NSView {
    var samples: [Int] = [] { didSet { needsDisplay = true } }
    var lineColor: NSColor = .controlAccentColor
    var fillColor: NSColor = .controlAccentColor.withAlphaComponent(0.15)

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        guard samples.count >= 2 else {
            let dim = NSAttributedString(
                string: "(no data yet)",
                attributes: [
                    .foregroundColor: NSColor.tertiaryLabelColor,
                    .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize),
                ]
            )
            dim.draw(at: NSPoint(x: 6, y: (bounds.height - dim.size().height) / 2))
            return
        }

        let pad: CGFloat = 2
        let w = bounds.width - pad * 2
        let h = bounds.height - pad * 2
        let maxV = max(samples.max() ?? 1, 1)
        let stepX = w / CGFloat(samples.count - 1)
        let scaleY = h / CGFloat(maxV)

        let path = NSBezierPath()
        let fill = NSBezierPath()
        for (i, v) in samples.enumerated() {
            let x = pad + CGFloat(i) * stepX
            let y = pad + CGFloat(v) * scaleY
            if i == 0 {
                path.move(to: NSPoint(x: x, y: y))
                fill.move(to: NSPoint(x: x, y: pad))
                fill.line(to: NSPoint(x: x, y: y))
            } else {
                path.line(to: NSPoint(x: x, y: y))
                fill.line(to: NSPoint(x: x, y: y))
            }
        }
        fill.line(to: NSPoint(x: pad + CGFloat(samples.count - 1) * stepX, y: pad))
        fill.close()

        fillColor.setFill()
        fill.fill()

        lineColor.setStroke()
        path.lineWidth = 1.25
        path.stroke()
    }
}

private struct AdapterHistory: Codable {
    var adapters: [String: Entry] = [:]   // keyed by hex FamilyCode
    struct Entry: Codable {
        var watts: Int
        var firstSeen: Date
        var lastSeen: Date
        var sessions: Int
        var lifetimeWh: Double
        var lastTier: Int?
    }
}

// Rolling activity log writer — append-only file at activity.log, rotates at
// configured size to .1 (single backup; older entries lost). No third-party
// logging framework dependency.
private final class ActivityLog {
    static let shared = ActivityLog()
    private static let maxBytes: Int = 1_000_000
    private let queue = DispatchQueue(label: "com.codebutler.Ampere.activitylog", qos: .utility)
    private let url: URL

    private init() {
        let support = FileManager.default
            .urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = support.appendingPathComponent("Ampere", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        url = dir.appendingPathComponent("activity.log")
    }

    func append(_ message: String) {
        queue.async { [url] in
            let ts = ISO8601DateFormatter().string(from: Date())
            let line = "\(ts)  \(message)\n"
            guard let data = line.data(using: .utf8) else { return }
            if let handle = try? FileHandle(forWritingTo: url) {
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: data)
                try? handle.close()
            } else {
                try? data.write(to: url)
            }
            // Rotation
            if let size = try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int,
               size > Self.maxBytes {
                let backup = url.deletingLastPathComponent().appendingPathComponent("activity.log.1")
                try? FileManager.default.removeItem(at: backup)
                try? FileManager.default.moveItem(at: url, to: backup)
            }
        }
    }
}

// MARK: - AppleScript scripting hooks
//
// Bridge between Ampere.sdef's "application" properties and live IOPS reads.
// Cocoa Scripting looks for KVC keys on NSApplication; we route via the
// delegate by implementing `application:delegateHandlesKey:`.

extension AppDelegate {
    // KVC keys must match the .sdef property names exactly (camelCased).
    @objc public var wattage: Int          { AmpereIntentReads.snapshot().watts }
    @objc public var batteryPercent: Int   { AmpereIntentReads.snapshot().percent }
    @objc public var isSlowCharger: Bool   { AmpereIntentReads.snapshot().isSlow }
    @objc public var powerSource: String   { AmpereIntentReads.snapshot().source }

    public func application(_ sender: NSApplication, delegateHandlesKey key: String) -> Bool {
        switch key {
        case "wattage", "batteryPercent", "isSlowCharger", "powerSource":
            return true
        default:
            return false
        }
    }
}

@main
class AppDelegate: NSObject, NSApplicationDelegate {

    // IOPSNotificationCreateRunLoopSource only fires on power-source state
    // transitions (plug/unplug, fully charged, low-battery). It does NOT fire as
    // the negotiated wattage tapers off during a charge cycle, so we poll on a
    // short interval to keep the displayed wattage honest.
    private static let refreshInterval: TimeInterval = 2.0

    // IOReg keys not exposed via kIOPS… constants. Source: reverse-engineering
    // of PowerlogLiteOperators and live IOReg inspection on Apple Silicon.
    private static let adapterPowerTierKey = "AdapterPowerTier"   // Int; 1 = "slow charger" per macOS
    private static let adapterVoltageKey = "AdapterVoltage"       // Int, mV
    private static let usbHvcMenuKey = "UsbHvcMenu"               // [Dict]; advertised PD profiles
    private static let usbHvcIndexKey = "UsbHvcHvcIndex"          // Int; currently active profile index
    private static let pdMaxVoltageKey = "MaxVoltage"             // Int, mV (per profile)
    private static let pdMaxCurrentKey = "MaxCurrent"             // Int, mA (per profile)
    private static let cycleCountKey = "CycleCount"               // Int
    private static let maxCapacityKey = "MaxCapacity"             // Int; on Apple Silicon = % of design
    private static let designCapacityKey = "DesignCapacity"       // Int, mAh
    private static let batteryDataKey = "BatteryData"             // Dict
    private static let avgTempKey = "AverageTemperature"          // Int, 0.1°C (in BatteryData)
    private static let fedDetailsKey = "FedDetails"               // [Dict]; per-port PD state
    private static let fedExternalConnectedKey = "FedExternalConnected"
    private static let fedPdSpecRevisionKey = "FedPdSpecRevision" // Int; 0=PD1, 1=PD2, 2=PD3, 3=PD3.1
    private static let fedVendorIdKey = "FedVendorID"             // USB-IF vendor ID
    private static let fedProductIdKey = "FedProductID"           // adapter product ID
    private static let portControllerInfoKey = "PortControllerInfo"
    private static let portFwVersionKey = "PortControllerFwVersion"
    private static let portMaxPowerKey = "PortControllerMaxPower" // mW currently negotiated on this port
    private static let powerTelemetryKey = "PowerTelemetryData"
    private static let systemPowerInKey = "SystemPowerIn"         // mW
    private static let adapterLossKey = "AdapterEfficiencyLoss"   // mW
    private static let serialKey = "Serial"                       // (in BatteryData)
    private static let mfgDateKey = "ManufactureDate"             // (in BatteryData) packed int
    private static let cellVoltageKey = "CellVoltage"             // [Int] mV per cell
    private static let slowChargerTier = 1
    private static let cellImbalanceWarnMv = 50                   // delta threshold for warning
    private static let chargeSpeedSampleSeconds: TimeInterval = 300  // 5-minute rolling window
    private static let appleSmartBatteryClass = "AppleSmartBattery"

    // Darwin notification posted by PerfPowerServices (PLBatteryAgent) when its
    // debounced slow-charger evaluation flips. Payload is carried in the notify
    // state value: 1 = slow charger active, 0 = not.
    private static let slowChargerNotification = "com.apple.PerfPowerServices.slowChargerUpdatedNotification"

    private var statusItem: NSStatusItem!
    private var batteryItem: NSMenuItem!
    private var powerSourceItem: NSMenuItem!
    private var adapterItem: NSMenuItem!
    private var pdProfileItem: NSMenuItem!
    private var pdSpecItem: NSMenuItem!
    private var healthItem: NSMenuItem!
    private var slowChargerItem: NSMenuItem!
    private var drainingItem: NSMenuItem!
    private var lpmItem: NSMenuItem!
    private var obcPausedItem: NSMenuItem!
    private var chargeSpeedItem: NSMenuItem!
    private var efficiencyItem: NSMenuItem!
    private var cellImbalanceItem: NSMenuItem!
    private var sessionItem: NSMenuItem!
    private var refreshTimer: Timer?
    private var powerSourceRunLoopSource: CFRunLoopSource?
    private var slowChargerNotifyToken: Int32 = NOTIFY_TOKEN_INVALID

    // Rolling samples for charge-rate computation. (timestamp, percent).
    private var capacitySamples: [(Date, Int)] = []

    // Charge-session state. Set on plug-in edge, cleared on unplug.
    private var previousAdapterWatts: Int = 0
    private var sessionStart: Date?
    private var sessionStartPct: Int?
    private var sessionStartEnergyMwh: Int?

    // Wattage extrema observed since this process launched.
    private var sessionMaxWatts: Int = 0

    // Persisted aggregates.
    private var lifetime: LifetimeStats = Storage.shared.load(LifetimeStats.self, from: "lifetime.json")
                                            ?? LifetimeStats()
    private var dailyEnergy: DailyEnergy = Storage.shared.load(DailyEnergy.self, from: "daily-energy.json")
                                            ?? DailyEnergy()
    private var plugLog: PlugEventLog = Storage.shared.load(PlugEventLog.self, from: "plug-events.json")
                                            ?? PlugEventLog()
    private var adapterHistory: AdapterHistory = Storage.shared.load(AdapterHistory.self, from: "adapters.json")
                                            ?? AdapterHistory()
    private var adaptersMenuItem: NSMenuItem!

    // Notifications: opt-in via menu, persisted in UserDefaults.
    @objc dynamic private var notifyOnSlowCharger: Bool {
        get { UserDefaults.standard.bool(forKey: "Ampere.notifyOnSlowCharger") }
        set { UserDefaults.standard.set(newValue, forKey: "Ampere.notifyOnSlowCharger") }
    }
    @objc dynamic private var notifyOnFullCharge: Bool {
        get { UserDefaults.standard.bool(forKey: "Ampere.notifyOnFullCharge") }
        set { UserDefaults.standard.set(newValue, forKey: "Ampere.notifyOnFullCharge") }
    }
    @objc dynamic private var notifyOnUnplug: Bool {
        get { UserDefaults.standard.bool(forKey: "Ampere.notifyOnUnplug") }
        set { UserDefaults.standard.set(newValue, forKey: "Ampere.notifyOnUnplug") }
    }
    private var previousSlowChargerState: Bool = false
    private var previousChargedState: Bool = false
    private var notificationsAuthorized = false
    private var notifySlowChargerItem: NSMenuItem!
    private var notifyFullItem: NSMenuItem!
    private var notifyUnplugItem: NSMenuItem!
    private var portItem: NSMenuItem!   // shows active charging port in main menu
    private var usbDrawItem: NSMenuItem!

    @objc dynamic private var showPercentageInMenuBar: Bool {
        get {
            if UserDefaults.standard.object(forKey: "Ampere.showPercentage") == nil { return true }
            return UserDefaults.standard.bool(forKey: "Ampere.showPercentage")
        }
        set { UserDefaults.standard.set(newValue, forKey: "Ampere.showPercentage") }
    }
    private var showPercentageItem: NSMenuItem!

    // Power-user override: a printf-style template like "${watts}W ${volts}V"
    // set via `defaults write com.codebutler.Ampere Ampere.menuBarTemplate '...'`.
    // Supported tokens:
    //   ${watts}   — adapter wattage (or 0)
    //   ${volts}   — adapter voltage formatted as "%.1f"
    //   ${amps}    — adapter current formatted as "%.2f"
    //   ${percent} — battery percent (or 0)
    //   ${tier}    — AdapterPowerTier (or "?")
    //   ${state}   — "charging" | "battery" | "—"
    private var menuBarTemplate: String? {
        UserDefaults.standard.string(forKey: "Ampere.menuBarTemplate")
    }

    @objc dynamic private var electricityCostPerKwh: Double {
        get { UserDefaults.standard.double(forKey: "Ampere.kwhCost") }
        set { UserDefaults.standard.set(newValue, forKey: "Ampere.kwhCost") }
    }
    private var costItem: NSMenuItem!
    private var setCostItem: NSMenuItem!

    // Sparkline (custom view embedded in an NSMenuItem) of last 60 wattage samples.
    private var sparklineItem: NSMenuItem!
    private var sparklineView: SparklineView!
    private var wattageSamples: [Int] = []
    private static let sparklineSampleCap = 60

    // Debug window — single tabbed window that consolidates Inspector,
    // Debug dump, Recent plug events, and All ports.
    private var debugWindowController: NSWindowController?
    private var debugInspectorTextView: NSTextView?
    private var debugDumpTextView: NSTextView?
    private var debugPlugEventsTextView: NSTextView?
    private var debugPortsTextView: NSTextView?

    // Animated charging icon (subtle pulse via opacity toggle).
    private var iconPulseTimer: Timer?
    private var iconPulseIsHigh = true

    private var fullMenu: NSMenu!

    // Per-process energy + SMC sensors (require non-sandboxed build).
    private var energyMonitor = EnergyMonitor()
    private var energyMenuItem: NSMenuItem!
    private lazy var smcReader = SMCReader()

    // Tracking state for the persisted aggregates.
    private var lastRefreshAt: Date?
    private var lastWallEnergyMwh: Int?
    private var todayItem: NSMenuItem!
    private var lifetimeItem: NSMenuItem!
    private var launchAtLoginItem: NSMenuItem!

    static func main() {
        // Without a storyboard/nib, NSApplicationMain has no way to find the delegate.
        // Wire it up explicitly and run the loop ourselves.
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }

    func applicationDidFinishLaunching(_ aNotification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)

        batteryItem = makeInfoItem()
        powerSourceItem = makeInfoItem()
        adapterItem = makeInfoItem()
        pdProfileItem = makeInfoItem()
        pdSpecItem = makeInfoItem()
        healthItem = makeInfoItem()
        slowChargerItem = makeWarningItem("⚠︎ Slow Charger")
        slowChargerItem.attributedTitle = NSAttributedString(
            string: "⚠︎ Slow Charger",
            attributes: [.foregroundColor: NSColor.systemOrange]
        )
        drainingItem = makeWarningItem("⚠︎ Drawing from battery — adapter underpowered")
        lpmItem = NSMenuItem(title: "Low Power Mode",
                             action: #selector(toggleLowPowerMode),
                             keyEquivalent: "")
        lpmItem.target = self
        obcPausedItem = makeInfoItem(); obcPausedItem.isHidden = true
        obcPausedItem.title = L("Charging on hold (Optimized Battery Charging)")
        chargeSpeedItem = makeInfoItem(); chargeSpeedItem.isHidden = true
        efficiencyItem = makeInfoItem(); efficiencyItem.isHidden = true
        cellImbalanceItem = makeWarningItem(L("⚠︎ Cell voltage imbalance detected"))
        sessionItem = makeInfoItem(); sessionItem.isHidden = true
        energyMenuItem = NSMenuItem(title: L("Apps using significant energy"),
                                    action: nil, keyEquivalent: "")
        todayItem = makeInfoItem()
        lifetimeItem = makeInfoItem()
        launchAtLoginItem = NSMenuItem(title: L("Launch Ampere at Login"),
                                       action: #selector(toggleLaunchAtLogin),
                                       keyEquivalent: "")
        launchAtLoginItem.target = self
        adaptersMenuItem = NSMenuItem(title: L("Known adapters"), action: nil, keyEquivalent: "")
        notifySlowChargerItem = NSMenuItem(title: L("Notify on slow charger"),
                                           action: #selector(toggleNotify(_:)),
                                           keyEquivalent: "")
        notifySlowChargerItem.target = self
        notifySlowChargerItem.tag = 1
        notifyFullItem = NSMenuItem(title: L("Notify when fully charged"),
                                    action: #selector(toggleNotify(_:)),
                                    keyEquivalent: "")
        notifyFullItem.target = self
        notifyFullItem.tag = 2
        notifyUnplugItem = NSMenuItem(title: L("Notify when unplugged"),
                                      action: #selector(toggleNotify(_:)),
                                      keyEquivalent: "")
        notifyUnplugItem.target = self
        notifyUnplugItem.tag = 3
        portItem = makeInfoItem(); portItem.isHidden = true
        usbDrawItem = makeInfoItem(); usbDrawItem.isHidden = true
        showPercentageItem = NSMenuItem(title: L("Show percentage in menu bar"),
                                        action: #selector(toggleShowPercentage),
                                        keyEquivalent: "")
        showPercentageItem.target = self
        costItem = makeInfoItem(); costItem.isHidden = true
        setCostItem = NSMenuItem(title: L("Set electricity cost…"),
                                 action: #selector(promptForKwhCost),
                                 keyEquivalent: "")
        setCostItem.target = self

        sparklineView = SparklineView(frame: NSRect(x: 0, y: 0, width: 220, height: 28))
        sparklineItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
        sparklineItem.view = sparklineView
        sparklineItem.isHidden = true

        let menu = NSMenu()
        menu.addItem(batteryItem)
        menu.addItem(powerSourceItem)
        menu.addItem(adapterItem)
        menu.addItem(pdProfileItem)
        menu.addItem(pdSpecItem)
        menu.addItem(portItem)
        menu.addItem(usbDrawItem)
        menu.addItem(chargeSpeedItem)
        menu.addItem(efficiencyItem)
        menu.addItem(sessionItem)
        menu.addItem(sparklineItem)
        menu.addItem(healthItem)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(slowChargerItem)
        menu.addItem(drainingItem)
        menu.addItem(cellImbalanceItem)
        menu.addItem(obcPausedItem)
        menu.addItem(lpmItem)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(todayItem)
        menu.addItem(lifetimeItem)
        menu.addItem(costItem)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: L("Open Battery Settings…"),
                     action: #selector(openBatterySettings),
                     keyEquivalent: "")
        menu.addItem(launchAtLoginItem)
        menu.addItem(notifySlowChargerItem)
        menu.addItem(notifyFullItem)
        menu.addItem(notifyUnplugItem)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: L("Hide system Battery menu…"),
                     action: #selector(openControlCenterSettings),
                     keyEquivalent: "")
        menu.addItem(adaptersMenuItem)
        menu.addItem(energyMenuItem)
        menu.addItem(showPercentageItem)
        menu.addItem(setCostItem)
        menu.addItem(withTitle: L("Open Debug Window…"),
                     action: #selector(toggleDebugWindow),
                     keyEquivalent: "i")
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: L("About Ampere"),
                     action: #selector(showAbout),
                     keyEquivalent: "")
        menu.addItem(withTitle: L("Quit Ampere"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        fullMenu = menu

        statusItem.menu = fullMenu

        let context = UnsafeMutableRawPointer(Unmanaged.passUnretained(self).toOpaque())
        if let source = IOPSNotificationCreateRunLoopSource({ context in
            guard let context else { return }
            let delegate = Unmanaged<AppDelegate>.fromOpaque(context).takeUnretainedValue()
            delegate.refresh()
        }, context)?.takeRetainedValue() {
            powerSourceRunLoopSource = source
            CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        }

        notify_register_dispatch(Self.slowChargerNotification, &slowChargerNotifyToken, .main) { [weak self] _ in
            self?.refresh()
        }

        let timer = Timer(timeInterval: Self.refreshInterval, repeats: true) { [weak self] _ in
            self?.refresh()
        }
        RunLoop.main.add(timer, forMode: .common)
        refreshTimer = timer

        // If any notification toggle is already on, ensure we're authorized.
        if notifyOnSlowCharger || notifyOnFullCharge || notifyOnUnplug {
            requestNotificationsAuthorizationIfNeeded()
        }

        refresh()
        showFirstRunWelcomeIfNeeded()
    }

    private func showFirstRunWelcomeIfNeeded() {
        let key = "Ampere.hasShownWelcome"
        guard !UserDefaults.standard.bool(forKey: key) else { return }
        UserDefaults.standard.set(true, forKey: key)
        let alert = NSAlert()
        alert.messageText = L("Welcome to Ampere")
        alert.informativeText = """
            Ampere lives in your menu bar. It shows wattage when charging, battery percent when on battery, and warns when something's off — slow charger, draining despite an adapter, cell voltage imbalance, etc.

            Built to replace the system Battery menu: once you've used it for a bit, you can hide macOS's Battery menu from Control Center settings (there's a shortcut for that in the menu).

            All data comes from public IOKit APIs and reverse-engineered IOReg keys. Nothing leaves your Mac.
            """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "Got it")
        alert.addButton(withTitle: "Hide System Battery Menu…")
        if alert.runModal() == .alertSecondButtonReturn {
            openControlCenterSettings()
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        refreshTimer?.invalidate()
        refreshTimer = nil
        if let source = powerSourceRunLoopSource {
            CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes)
            powerSourceRunLoopSource = nil
        }
        if slowChargerNotifyToken != NOTIFY_TOKEN_INVALID {
            notify_cancel(slowChargerNotifyToken)
            slowChargerNotifyToken = NOTIFY_TOKEN_INVALID
        }
    }

    // MARK: - Refresh

    private func refresh() {
        let adapter = IOPSCopyExternalPowerAdapterDetails()?.takeRetainedValue() as? [String: Any]
        let battery = readBattery()
        let asb = readAppleSmartBattery()

        updateStatusBar(adapter: adapter, battery: battery)
        updateBatteryItem(battery)
        updatePowerSourceItem(battery)
        updateAdapterItem(adapter)
        updatePDProfileItem(adapter)
        updatePDSpecItem(asb)
        updateHealthItem(asb, battery)
        updateSlowChargerItem(adapter)
        updateDrainingItem(adapter: adapter, battery: battery)
        updateOBCPausedItem(adapter: adapter, battery: battery)
        updateLPMItem()
        updateChargeSpeedItem(battery: battery)
        updateEfficiencyItem(adapter: adapter, asb: asb)
        updateCellImbalanceItem(asb: asb)
        trackSession(adapter: adapter, battery: battery, asb: asb)
        updateSessionItem(battery: battery, asb: asb)
        trackPersistedAggregates(adapter: adapter, asb: asb)
        updateLifetimeItems()
        updateLaunchAtLoginItem()
        updateNotifyItems()
        updateShowPercentageItem()
        checkNotificationTriggers(adapter: adapter, battery: battery)
        let ports = enumeratePorts(asb: asb)
        updatePortItem(ports: ports)
        updateUsbDrawItem(battery: battery)
        updateEnergyMenu()
        updateAdaptersMenu()
        updateSparkline(adapter: adapter)
        updateDebugWindow(adapter: adapter, asb: asb, ports: ports)
        updateIconPulse(adapter: adapter, battery: battery)
        updateTooltip(adapter: adapter, battery: battery)
    }

    private func updateSparkline(adapter: [String: Any]?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        wattageSamples.append(watts)
        if wattageSamples.count > Self.sparklineSampleCap {
            wattageSamples.removeFirst(wattageSamples.count - Self.sparklineSampleCap)
        }
        // Only show sparkline when there's something interesting (currently
        // charging or any nonzero sample in the recent window).
        if wattageSamples.contains(where: { $0 > 0 }) {
            sparklineView.samples = wattageSamples
            sparklineItem.isHidden = false
        } else {
            sparklineItem.isHidden = true
        }
    }

    // Subtle pulse on the bolt icon while actively charging — toggles button
    // alphaValue between 0.65 and 1.0 every ~1.2 s. Disabled when not charging
    // (icon stays solid).
    private func updateIconPulse(adapter: [String: Any]?, battery: Battery?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let actively = watts > 0 && (battery?.isCharging ?? false)
        if actively && iconPulseTimer == nil {
            iconPulseTimer = Timer.scheduledTimer(withTimeInterval: 1.2, repeats: true) { [weak self] _ in
                guard let self else { return }
                self.iconPulseIsHigh.toggle()
                self.statusItem.button?.animator().alphaValue = self.iconPulseIsHigh ? 1.0 : 0.65
            }
            RunLoop.main.add(iconPulseTimer!, forMode: .common)
        } else if !actively, let timer = iconPulseTimer {
            timer.invalidate()
            iconPulseTimer = nil
            statusItem.button?.alphaValue = 1.0
        }
    }

    @objc private func toggleDebugWindow() {
        if let wc = debugWindowController {
            wc.window?.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 760, height: 560),
            styleMask: [.titled, .closable, .resizable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = "Ampere — Debug"
        window.isReleasedWhenClosed = false

        let tabView = NSTabView(frame: window.contentView!.bounds)
        tabView.autoresizingMask = [.width, .height]

        debugInspectorTextView = Self.addTab(to: tabView, label: "Inspector")
        debugDumpTextView      = Self.addTab(to: tabView, label: "Debug")
        debugPlugEventsTextView = Self.addTab(to: tabView, label: "Recent plug events")
        debugPortsTextView      = Self.addTab(to: tabView, label: "Ports")

        window.contentView?.addSubview(tabView)

        let wc = NSWindowController(window: window)
        debugWindowController = wc
        wc.window?.center()
        wc.window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        refresh()
    }

    private static func addTab(to tabView: NSTabView, label: String) -> NSTextView {
        let item = NSTabViewItem(identifier: label)
        item.label = label
        let container = NSView(frame: tabView.bounds)
        container.autoresizingMask = [.width, .height]

        let scroll = NSScrollView(frame: container.bounds)
        scroll.autoresizingMask = [.width, .height]
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true

        let textView = NSTextView(frame: scroll.bounds)
        textView.autoresizingMask = [.width]
        textView.isEditable = false
        textView.isSelectable = true
        textView.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        textView.textContainerInset = NSSize(width: 8, height: 8)
        scroll.documentView = textView

        container.addSubview(scroll)
        item.view = container
        tabView.addTabViewItem(item)
        return textView
    }

    private func updateDebugWindow(adapter: [String: Any]?,
                                   asb: [String: Any]?,
                                   ports: [PortInfo]) {
        guard debugWindowController?.window?.isVisible == true else { return }
        debugInspectorTextView?.string  = buildInspectorJSON(adapter: adapter, asb: asb)
        debugDumpTextView?.string       = buildDebugDump(adapter: adapter, asb: asb)
        debugPlugEventsTextView?.string = buildPlugEventsText()
        debugPortsTextView?.string      = buildPortsText(ports: ports)
    }

    private func buildInspectorJSON(adapter: [String: Any]?, asb: [String: Any]?) -> String {
        let combined: [String: Any] = [
            "AdapterDetails": sanitize(adapter ?? [:]),
            "AppleSmartBattery": sanitize(asb ?? [:]),
        ]
        guard let data = try? JSONSerialization.data(
                withJSONObject: combined,
                options: [.prettyPrinted, .sortedKeys]),
              let json = String(data: data, encoding: .utf8) else { return "" }
        return json
    }

    private func buildDebugDump(adapter: [String: Any]?, asb: [String: Any]?) -> String {
        var out = "Decoded summary\n"
        out += decodedSummaryText(adapter: adapter, asb: asb)
        out += "\nAdapterDetails\n"
        out += dictText(adapter)
        out += "\nAppleSmartBattery\n"
        out += dictText(asb)
        return out
    }

    private func decodedSummaryText(adapter: [String: Any]?,
                                    asb: [String: Any]?) -> String {
        var lines: [String] = []

        if let bd = asb?[Self.batteryDataKey] as? [String: Any] {
            if let serial = bd[Self.serialKey] as? String, !serial.isEmpty {
                lines.append("  Battery serial: \(serial)")
            }
            if let mfg = bd[Self.mfgDateKey] {
                lines.append("  Manufacture date: \(decodeManufactureDate(mfg))")
            }
            if let cells = bd[Self.cellVoltageKey] as? [Int], !cells.isEmpty {
                let voltsStr = cells.enumerated()
                    .map { String(format: "C%d=%.3fV", $0.offset + 1, Double($0.element) / 1000.0) }
                    .joined(separator: "  ")
                lines.append("  Per-cell: \(voltsStr)")
                if let lo = cells.min(), let hi = cells.max() {
                    lines.append("  Imbalance: \(hi - lo) mV")
                }
            }
        }

        if let pci = asb?[Self.portControllerInfoKey] as? [[String: Any]],
           let active = pci.first(where: { ($0[Self.portMaxPowerKey] as? Int ?? 0) > 0 }),
           let fw = active[Self.portFwVersionKey] as? Int {
            let major = (fw >> 16) & 0xFFFF
            let minor = (fw >> 8) & 0xFF
            let patch = fw & 0xFF
            lines.append("  Port controller FW: \(major).\(minor).\(patch) (0x\(String(fw, radix: 16)))")
        }

        if let asb,
           let feds = asb[Self.fedDetailsKey] as? [[String: Any]],
           let active = feds.first(where: { ($0[Self.fedExternalConnectedKey] as? Int) == 1 }) {
            if let vid = active[Self.fedVendorIdKey] as? Int {
                lines.append(String(format: "  Adapter VID: 0x%04X", vid))
            }
            if let pid = active[Self.fedProductIdKey] as? Int {
                lines.append(String(format: "  Adapter PID: 0x%04X", pid))
            }
        }

        if let adapter, let family = adapter[kIOPSPowerAdapterFamilyKey] as? UInt64 {
            lines.append(String(format: "  FamilyCode: 0x%016llX", family))
        }

        if let smc = smcReader {
            if let amp = smc.readInt16("B0AC") {
                lines.append(String(format: "  Battery current (B0AC): %+d mA (%@)",
                                    amp, amp >= 0 ? "charging" : "discharging"))
            }
            if let t = smc.readSP78("TB0T") {
                lines.append(String(format: "  Battery temp (TB0T): %.2f°C", t))
            }
            if let t = smc.readSP78("Tp0T") {
                lines.append(String(format: "  CPU prox temp (Tp0T): %.2f°C", t))
            }
            if let v = smc.readFlt("VP0R") {
                lines.append(String(format: "  Wall voltage (VP0R): %.2f V", v))
            }
        } else {
            lines.append("  SMC: unavailable (sandboxed build, or no AppleSMC)")
        }

        if let bd = asb?[Self.batteryDataKey] as? [String: Any] {
            if let chemId = bd["ChemID"] as? Int {
                lines.append("  Chemistry ID: \(chemId)")
            }
            if let algoId = bd["AlgoChemID"] as? Int, algoId != bd["ChemID"] as? Int {
                lines.append("  Algo Chem ID: \(algoId)")
            }
            if let qmax = bd["Qmax"] as? [Int], !qmax.isEmpty {
                let cells = qmax.enumerated()
                    .map { "C\($0.offset + 1)=\($0.element)" }
                    .joined(separator: " ")
                lines.append("  Qmax (per cell): \(cells)")
            }
            if let dod = bd["PresentDOD"] as? [Int], !dod.isEmpty {
                lines.append("  Present DOD: " + dod.map { String($0) }.joined(separator: ", "))
            }
            if let dod0 = bd["DOD0"] as? [Int], !dod0.isEmpty {
                lines.append("  DOD₀: " + dod0.map { String($0) }.joined(separator: ", "))
            }
            if let passed = bd["PassedCharge"] as? Int {
                lines.append("  Passed charge: \(passed) mAh")
            }
        }

        return lines.joined(separator: "\n") + "\n"
    }

    private func dictText(_ dict: [String: Any]?) -> String {
        guard let dict, !dict.isEmpty else { return "  (no data)\n" }
        return dict.keys.sorted()
            .map { "  \($0): \(formatDebugValue(dict[$0]!))" }
            .joined(separator: "\n") + "\n"
    }

    private func buildPlugEventsText() -> String {
        if plugLog.events.isEmpty { return "(no events recorded yet)\n" }
        let df = DateFormatter()
        df.dateFormat = "MMM d  HH:mm"
        var lines: [String] = []
        for event in plugLog.events.prefix(50) {
            let when = df.string(from: event.at)
            var bits = ["\(when)  \(event.kind == "plug" ? "▲ plug" : "▼ unplug")"]
            if event.watts > 0 { bits.append("\(event.watts) W") }
            if let pct = event.batteryPercent { bits.append("\(pct)%") }
            if event.tier == 1 { bits.append("⚠︎ slow") }
            lines.append(bits.joined(separator: "  ·  "))
        }
        if plugLog.events.count > 50 {
            lines.append("+ \(plugLog.events.count - 50) older")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private func buildPortsText(ports: [PortInfo]) -> String {
        if ports.isEmpty { return "(no ports detected)\n" }
        return ports
            .map { p in
                let mark = p.isActiveCharging ? "⚡ " : "   "
                return "\(mark)\(portLabel(p, ports: ports))   [\(p.className)]"
            }
            .joined(separator: "\n") + "\n"
    }

    @objc private func toggleShowPercentage() {
        showPercentageInMenuBar.toggle()
        refresh()
    }

    private func updateShowPercentageItem() {
        showPercentageItem.state = showPercentageInMenuBar ? .on : .off
    }

    private func updateAdaptersMenu() {
        let submenu = NSMenu(title: "Known adapters")
        if adapterHistory.adapters.isEmpty {
            let item = NSMenuItem(title: "  (no adapters seen yet)", action: nil, keyEquivalent: "")
            item.isEnabled = false
            submenu.addItem(item)
        } else {
            let df = DateFormatter()
            df.dateStyle = .short
            // Sort: highest session count first.
            let sorted = adapterHistory.adapters.sorted { $0.value.sessions > $1.value.sessions }
            for (family, entry) in sorted {
                addMonoItem(submenu,
                            String(format: "  %@  %dW  ·  %d session%@  ·  %.0f Wh  ·  first %@",
                                   family, entry.watts,
                                   entry.sessions, entry.sessions == 1 ? "" : "s",
                                   entry.lifetimeWh,
                                   df.string(from: entry.firstSeen)))
            }
        }
        adaptersMenuItem.submenu = submenu
    }

    @objc private func openBatterySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.battery") {
            NSWorkspace.shared.open(url)
        }
    }

    // The system Battery menu extra is controlled from Control Center settings.
    // No public API to programmatically hide it; best we can do is jump the
    // user there with a brief explanation.
    @objc private func openControlCenterSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.controlcenter") {
            NSWorkspace.shared.open(url)
        }
        let alert = NSAlert()
        alert.messageText = "Hide the system Battery menu"
        alert.informativeText = """
            In Control Center settings, scroll to Battery and set "Show in Menu Bar" to Off.
            Ampere shows everything that menu shows (plus more), so you only need one.
            """
        alert.alertStyle = .informational
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    // MARK: - Notifications

    private func requestNotificationsAuthorizationIfNeeded() {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            switch settings.authorizationStatus {
            case .notDetermined:
                UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
                    DispatchQueue.main.async { self.notificationsAuthorized = granted }
                }
            case .authorized, .provisional, .ephemeral:
                DispatchQueue.main.async { self.notificationsAuthorized = true }
            default:
                DispatchQueue.main.async { self.notificationsAuthorized = false }
            }
        }
    }

    @objc private func toggleNotify(_ sender: NSMenuItem) {
        switch sender.tag {
        case 1: notifyOnSlowCharger.toggle()
        case 2: notifyOnFullCharge.toggle()
        case 3: notifyOnUnplug.toggle()
        default: break
        }
        if notifyOnSlowCharger || notifyOnFullCharge || notifyOnUnplug {
            requestNotificationsAuthorizationIfNeeded()
        }
        updateNotifyItems()
    }

    private func updateNotifyItems() {
        notifySlowChargerItem.state = notifyOnSlowCharger ? .on : .off
        notifyFullItem.state = notifyOnFullCharge ? .on : .off
        notifyUnplugItem.state = notifyOnUnplug ? .on : .off
    }

    private func postNotification(title: String, body: String, identifier: String) {
        guard notificationsAuthorized else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }

    private func checkNotificationTriggers(adapter: [String: Any]?, battery: Battery?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int
        let isSlow = watts > 0 && tier == Self.slowChargerTier
        if notifyOnSlowCharger, isSlow, !previousSlowChargerState {
            postNotification(title: "Slow charger detected",
                             body: "macOS has classified this adapter as tier 1 (slow). Charging will be much slower than usual.",
                             identifier: "ampere.slowCharger")
        }
        previousSlowChargerState = isSlow

        let charged = battery?.isCharged ?? false
        if notifyOnFullCharge, charged, !previousChargedState {
            postNotification(title: "Battery fully charged",
                             body: "Your Mac is at 100%.",
                             identifier: "ampere.full")
        }
        previousChargedState = charged
    }

    @objc private func showAbout() {
        NSApplication.shared.activate(ignoringOtherApps: true)
        let credits = NSAttributedString(string: """
            Originally inspired by WhatWatt by Jiawei Chen.
            Reverse-engineering and rewrite by @codebutler.
            """, attributes: [
                .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize),
                .foregroundColor: NSColor.secondaryLabelColor
            ])
        NSApplication.shared.orderFrontStandardAboutPanel(options: [
            .credits: credits
        ])
    }

    // MARK: - Status bar title

    private func updateStatusBar(adapter: [String: Any]?, battery: Battery?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int
        let drawingFromBattery = battery?.providingSource == .battery && watts > 0
        let pct = battery?.capacityPercent ?? 100
        let isLowBattery = battery?.providingSource == .battery && pct <= 10

        let text: String
        if let template = menuBarTemplate, !template.isEmpty {
            text = " " + applyMenuBarTemplate(template, adapter: adapter, battery: battery)
        } else if watts > 0 {
            text = " \(watts) W"        // leading space gives breathing room from the icon
        } else if let pctVal = battery?.capacityPercent, showPercentageInMenuBar {
            text = " \(pctVal)%"
        } else if showPercentageInMenuBar {
            text = " —"
        } else {
            text = ""                   // icon only
        }

        let color: NSColor
        if drawingFromBattery || isLowBattery {
            color = .systemRed
        } else if watts > 0 && tier == Self.slowChargerTier {
            color = .systemOrange
        } else {
            color = .labelColor
        }

        statusItem.button?.attributedTitle = NSAttributedString(
            string: text,
            attributes: [
                .foregroundColor: color,
                .font: NSFont.menuBarFont(ofSize: 0),
            ]
        )

        // Pick the SF Symbol for charging vs battery state.
        let symbolName: String
        if watts > 0 && tier == Self.slowChargerTier {
            symbolName = "exclamationmark.triangle.fill"
        } else if watts > 0 {
            symbolName = "bolt.fill"
        } else {
            // battery.0..battery.100 in 25% increments.
            switch pct {
            case ...10:  symbolName = "battery.0"
            case ...30:  symbolName = "battery.25"
            case ...60:  symbolName = "battery.50"
            case ...85:  symbolName = "battery.75"
            default:     symbolName = "battery.100"
            }
        }
        if let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: "Ampere") {
            if watts > 0 && tier == Self.slowChargerTier {
                let cfg = NSImage.SymbolConfiguration(paletteColors: [.systemOrange])
                statusItem.button?.image = img.withSymbolConfiguration(cfg) ?? img
            } else {
                img.isTemplate = true
                statusItem.button?.image = img
            }
            statusItem.button?.imagePosition = .imageLeft
        }
    }

    // MARK: - Menu items

    private func updateBatteryItem(_ battery: Battery?) {
        guard let battery, let pct = battery.capacityPercent else {
            batteryItem.title = "Battery: —"
            return
        }
        var parts: [String] = ["Battery: \(pct)%"]
        if battery.isCharged {
            parts.append("fully charged")
        } else if let mins = battery.timeToFullMinutes, battery.isCharging {
            parts.append("\(formatMinutes(mins)) to full")
        } else if let mins = battery.timeToEmptyMinutes, !battery.isOnAC {
            parts.append("\(formatMinutes(mins)) remaining")
        }
        batteryItem.title = parts.joined(separator: " — ")
    }

    private func updatePowerSourceItem(_ battery: Battery?) {
        let label: String
        switch battery?.providingSource {
        case .ac: label = "Power: AC"
        case .battery: label = "Power: Battery"
        case .ups: label = "Power: UPS"
        case .none: label = "Power: —"
        }
        powerSourceItem.title = label
    }

    private func updateAdapterItem(_ adapter: [String: Any]?) {
        guard let adapter, let watts = adapter[kIOPSPowerAdapterWattsKey] as? Int, watts > 0 else {
            adapterItem.title = "Adapter: not connected"
            return
        }
        let voltageMv = adapter[Self.adapterVoltageKey] as? Int
        let currentMa = adapter[kIOPSPowerAdapterCurrentKey] as? Int
        if let mv = voltageMv, let ma = currentMa, mv > 0, ma > 0 {
            adapterItem.title = String(format: "Adapter: ⎓ %.2f V, %.2f A (%d W)",
                                       Double(mv) / 1000.0, Double(ma) / 1000.0, watts)
        } else {
            adapterItem.title = "Adapter: \(watts) W"
        }
    }

    private func updatePDProfileItem(_ adapter: [String: Any]?) {
        guard let adapter,
              let menu = adapter[Self.usbHvcMenuKey] as? [[String: Any]],
              !menu.isEmpty,
              let activeIdx = adapter[Self.usbHvcIndexKey] as? Int,
              activeIdx >= 0, activeIdx < menu.count else {
            pdProfileItem.isHidden = true
            return
        }
        pdProfileItem.isHidden = false

        let profile = menu[activeIdx]
        let mv = profile[Self.pdMaxVoltageKey] as? Int ?? 0
        let ma = profile[Self.pdMaxCurrentKey] as? Int ?? 0

        // Compute the adapter's most powerful advertised profile for the
        // "you could get up to X W" comparison.
        let maxWatts = menu.compactMap { p -> Int? in
            guard let v = p[Self.pdMaxVoltageKey] as? Int,
                  let a = p[Self.pdMaxCurrentKey] as? Int else { return nil }
            return (v * a) / 1_000_000
        }.max() ?? 0

        pdProfileItem.title = String(
            format: "USB-PD: profile %d of %d (%.0f V / %.2f A, %d W max)",
            activeIdx + 1, menu.count,
            Double(mv) / 1000.0, Double(ma) / 1000.0, maxWatts
        )
    }

    private func updateSlowChargerItem(_ adapter: [String: Any]?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int
        slowChargerItem.isHidden = !(watts > 0 && tier == Self.slowChargerTier)
    }

    // Adapter plugged in, but system has switched to battery to keep up with
    // the load — unambiguous "your charger can't supply enough" signal. Distinct
    // from slow-charger tier (which is about advertised capability).
    private func updateDrainingItem(adapter: [String: Any]?, battery: Battery?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let drawingFromBattery = battery?.providingSource == .battery && watts > 0
        drainingItem.isHidden = !drawingFromBattery
    }

    // OBC pauses charging at ~80% to extend long-term battery health. We can
    // detect the "currently paused" state from public IOPS, but the predicted
    // resume time isn't exposed publicly (see task #47 / RE task #56).
    private func updateOBCPausedItem(adapter: [String: Any]?, battery: Battery?) {
        guard let battery,
              battery.providingSource == .ac,
              !battery.isCharging,
              !battery.isCharged,
              (battery.capacityPercent ?? 100) < 100 else {
            obcPausedItem.isHidden = true
            return
        }
        obcPausedItem.isHidden = false
    }

    private func updateLPMItem() {
        let enabled = ProcessInfo.processInfo.isLowPowerModeEnabled
        lpmItem.state = enabled ? .on : .off
        if Sandbox.isEnabled {
            // We can read the state but the toggle (via pmset shell-out) is
            // blocked. Disable the menu item with a tooltip explaining why.
            lpmItem.title = enabled ? "Low Power Mode: on  (toggle requires non-sandboxed build)"
                                     : "Low Power Mode: off  (toggle requires non-sandboxed build)"
            lpmItem.target = nil
            lpmItem.action = nil
            lpmItem.toolTip = "Sandboxed builds can't shell out to pmset. Open Battery Settings to toggle."
        } else {
            lpmItem.title = enabled ? L("Low Power Mode (on — click to disable)")
                                     : L("Low Power Mode (off — click to enable)")
            lpmItem.target = self
            lpmItem.action = #selector(toggleLowPowerMode)
        }
        lpmItem.isHidden = false
    }

    @objc private func toggleLowPowerMode() {
        let target = !ProcessInfo.processInfo.isLowPowerModeEnabled
        let result = LPMController.setEnabled(target)
        if !result.success {
            let alert = NSAlert()
            alert.messageText = "Couldn't toggle Low Power Mode"
            alert.informativeText = result.message
            alert.alertStyle = .warning
            alert.runModal()
        }
        // Refresh so the new state reflects in the menu.
        refresh()
    }

    private func updateEnergyMenu() {
        let submenu = NSMenu(title: "Apps using significant energy")

        // Sandboxed builds can't enumerate other processes — skip sampling and
        // tell the user honestly.
        guard !Sandbox.isEnabled else {
            let item = NSMenuItem(title: "  Unavailable in sandboxed build",
                                  action: nil, keyEquivalent: "")
            item.isEnabled = false
            submenu.addItem(item)
            energyMenuItem.submenu = submenu
            return
        }

        let entries = energyMonitor.sample()
        let header = NSMenuItem(title: "  Top energy consumers (last refresh)", action: nil, keyEquivalent: "")
        header.isEnabled = false
        header.attributedTitle = NSAttributedString(
            string: "  Top energy consumers (last refresh)",
            attributes: [.font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize),
                         .foregroundColor: NSColor.secondaryLabelColor]
        )
        submenu.addItem(header)

        if entries.isEmpty {
            let item = NSMenuItem(title: "  (sampling…)", action: nil, keyEquivalent: "")
            item.isEnabled = false
            submenu.addItem(item)
        } else {
            for entry in entries.prefix(15) {
                addMonoItem(submenu,
                            String(format: "  %5.1f  %5.1f%% CPU   %@",
                                   entry.energyImpact, entry.cpuPercent, entry.name))
            }
        }
        energyMenuItem.submenu = submenu
    }

    // Rolling charge-rate calculation. Sample current %, retain only the last
    // 5 minutes' worth, slope a line through them, scale to %/hr.
    private func updateChargeSpeedItem(battery: Battery?) {
        let now = Date()
        capacitySamples.removeAll { now.timeIntervalSince($0.0) > Self.chargeSpeedSampleSeconds }

        guard let battery, let pct = battery.capacityPercent else {
            chargeSpeedItem.isHidden = true
            return
        }
        if capacitySamples.last?.1 != pct {
            capacitySamples.append((now, pct))
        }

        // Only show while plugged in AND charging (negative rates while
        // discharging are covered by time-to-empty in the battery line).
        guard battery.isCharging,
              capacitySamples.count >= 2,
              let first = capacitySamples.first, let last = capacitySamples.last else {
            chargeSpeedItem.isHidden = true
            return
        }
        let dt = last.0.timeIntervalSince(first.0)
        guard dt > 30 else {                            // need at least 30 s of signal
            chargeSpeedItem.isHidden = true
            return
        }
        let dPct = Double(last.1 - first.1)
        let rate = dPct * 3600.0 / dt
        chargeSpeedItem.title = String(format: "Charging speed: %+.1f%%/hr", rate)
        chargeSpeedItem.isHidden = false
    }

    // Instantaneous adapter+cable+regulator efficiency, derived from
    // PowerTelemetryData.AdapterEfficiencyLoss / SystemPowerIn.
    private func updateEfficiencyItem(adapter: [String: Any]?, asb: [String: Any]?) {
        guard let asb,
              let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int, watts > 0,
              let pt = asb[Self.powerTelemetryKey] as? [String: Any],
              let inMw = pt[Self.systemPowerInKey] as? Int, inMw > 0,
              let lossMw = pt[Self.adapterLossKey] as? Int else {
            efficiencyItem.isHidden = true
            return
        }
        let efficiency = max(0.0, min(100.0,
            Double(inMw - lossMw) / Double(inMw) * 100.0))
        efficiencyItem.title = String(format: "Efficiency: %.1f%% (%.1f W in → %.1f W loss)",
                                      efficiency,
                                      Double(inMw) / 1000.0,
                                      Double(lossMw) / 1000.0)
        efficiencyItem.isHidden = false
    }

    // Detect plug-in / unplug edges, then keep running min/max watt observations
    // and snapshot session-start state for the elapsed-time + energy display.
    private func trackSession(adapter: [String: Any]?, battery: Battery?, asb: [String: Any]?) {
        let nowWatts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let wasConnected = previousAdapterWatts > 0
        let isConnected = nowWatts > 0

        if isConnected && !wasConnected {
            // Plug-in edge: snapshot start state and record event.
            sessionStart = Date()
            sessionStartPct = battery?.capacityPercent
            sessionStartEnergyMwh = (asb?[Self.powerTelemetryKey] as? [String: Any])?["AccumulatedWallEnergyEstimate"] as? Int
            sessionMaxWatts = nowWatts
            recordPlugEvent(kind: "plug", adapter: adapter, battery: battery)
        } else if !isConnected && wasConnected {
            // Unplug edge: record event, then clear session state.
            recordPlugEvent(kind: "unplug", adapter: adapter, battery: battery,
                            adapterWattsOverride: previousAdapterWatts)
            sessionStart = nil
            sessionStartPct = nil
            sessionStartEnergyMwh = nil
            sessionMaxWatts = 0
        }

        if isConnected {
            sessionMaxWatts = max(sessionMaxWatts, nowWatts)
        }
        previousAdapterWatts = nowWatts
    }

    private func recordPlugEvent(kind: String,
                                 adapter: [String: Any]?,
                                 battery: Battery?,
                                 adapterWattsOverride: Int? = nil) {
        let watts = adapterWattsOverride
                    ?? (adapter?[kIOPSPowerAdapterWattsKey] as? Int)
                    ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int
        let family = adapter?[kIOPSPowerAdapterFamilyKey] as? UInt64
        let event = PlugEventLog.Event(
            at: Date(), kind: kind, watts: watts, tier: tier,
            familyCode: family,
            batteryPercent: battery?.capacityPercent
        )
        plugLog.events.insert(event, at: 0)
        if plugLog.events.count > 100 {
            plugLog.events = Array(plugLog.events.prefix(100))
        }
        Storage.shared.save(plugLog, to: "plug-events.json")

        // Per-adapter history bookkeeping (only on plug-in).
        if kind == "plug", let family, watts > 0 {
            let key = String(format: "0x%016llX", family)
            var entry = adapterHistory.adapters[key] ?? AdapterHistory.Entry(
                watts: watts, firstSeen: Date(), lastSeen: Date(),
                sessions: 0, lifetimeWh: 0, lastTier: tier
            )
            entry.watts = watts
            entry.lastSeen = Date()
            entry.sessions += 1
            entry.lastTier = tier
            adapterHistory.adapters[key] = entry
            Storage.shared.save(adapterHistory, to: "adapters.json")
        }

        ActivityLog.shared.append(
            "\(kind) watts=\(watts) tier=\(tier?.description ?? "?") "
            + "family=\(family.map { String(format: "0x%016llX", $0) } ?? "?") "
            + "battery=\(battery?.capacityPercent?.description ?? "?")%"
        )

        if kind == "unplug", notifyOnUnplug {
            postNotification(title: "Unplugged",
                             body: "Now on battery — \(battery?.capacityPercent.map { "\($0)%" } ?? "unknown %")",
                             identifier: "ampere.unplug.\(Int(Date().timeIntervalSince1970))")
        }

    }

    // MARK: - Persisted aggregates

    private func trackPersistedAggregates(adapter: [String: Any]?, asb: [String: Any]?) {
        let now = Date()
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let connected = watts > 0

        if let last = lastRefreshAt {
            let dt = now.timeIntervalSince(last)
            // Guard against suspend/wake jumps — skip anything > 60s.
            if dt > 0, dt < 60 {
                if connected {
                    lifetime.totalPluggedInSeconds += dt
                } else {
                    lifetime.totalUnpluggedSeconds += dt
                }
            }
        }
        lastRefreshAt = now

        if watts > lifetime.lifetimeMaxWatts {
            lifetime.lifetimeMaxWatts = watts
        }

        // Daily energy: accumulate deltas of AccumulatedWallEnergyEstimate (mWh).
        if let pt = asb?[Self.powerTelemetryKey] as? [String: Any],
           let nowMwh = pt["AccumulatedWallEnergyEstimate"] as? Int {
            let today = todayString()
            if dailyEnergy.today.date != today {
                if !dailyEnergy.today.date.isEmpty {
                    dailyEnergy.history.insert(dailyEnergy.today, at: 0)
                    if dailyEnergy.history.count > 90 {
                        dailyEnergy.history = Array(dailyEnergy.history.prefix(90))
                    }
                }
                dailyEnergy.today = DailyEnergy.Day(date: today, wh: 0)
            }
            if let prev = lastWallEnergyMwh, nowMwh > prev {
                let deltaWh = Double(nowMwh - prev) / 1000.0
                // Sanity cap: real-world max is ~150W for a few seconds = ~0.4 Wh.
                if deltaWh < 100 {
                    dailyEnergy.today.wh += deltaWh
                    // Attribute to currently-plugged adapter, if any.
                    if connected,
                       let family = adapter?[kIOPSPowerAdapterFamilyKey] as? UInt64 {
                        let key = String(format: "0x%016llX", family)
                        if var entry = adapterHistory.adapters[key] {
                            entry.lifetimeWh += deltaWh
                            adapterHistory.adapters[key] = entry
                            Storage.shared.save(adapterHistory, to: "adapters.json")
                        }
                    }
                }
            }
            lastWallEnergyMwh = nowMwh
        }

        Storage.shared.save(lifetime, to: "lifetime.json")
        Storage.shared.save(dailyEnergy, to: "daily-energy.json")
    }

    private func updateLifetimeItems() {
        let todayWh = dailyEnergy.today.wh
        let weekWh = dailyEnergy.today.wh +
                     dailyEnergy.history.prefix(6).map(\.wh).reduce(0, +)
        todayItem.title = String(format: "Today: %.1f Wh   ·   7-day: %.1f Wh", todayWh, weekWh)

        let pluggedH = lifetime.totalPluggedInSeconds / 3600.0
        let unpluggedH = lifetime.totalUnpluggedSeconds / 3600.0
        let totalH = pluggedH + unpluggedH
        if totalH > 0.1 {
            let pct = pluggedH / totalH * 100.0
            lifetimeItem.title = String(format: "Lifetime: %.0fh plugged / %.0fh unplugged (%.0f%%) · peak %d W",
                                        pluggedH, unpluggedH, pct, lifetime.lifetimeMaxWatts)
        } else {
            lifetimeItem.title = "Lifetime: collecting…"
        }

        // Cost line, only if user has set a rate.
        let rate = electricityCostPerKwh
        if rate > 0 {
            let todayCost = (todayWh / 1000.0) * rate
            let weekCost = (weekWh / 1000.0) * rate
            costItem.title = String(format: "Cost @ $%.3f/kWh: today $%.3f · 7-day $%.3f",
                                    rate, todayCost, weekCost)
            costItem.isHidden = false
        } else {
            costItem.isHidden = true
        }
    }

    private func applyMenuBarTemplate(_ template: String,
                                      adapter: [String: Any]?,
                                      battery: Battery?) -> String {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let mv = adapter?[Self.adapterVoltageKey] as? Int ?? 0
        let ma = adapter?[kIOPSPowerAdapterCurrentKey] as? Int ?? 0
        let pct = battery?.capacityPercent ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int
        let state: String
        if watts > 0 { state = "charging" }
        else if battery?.providingSource == .battery { state = "battery" }
        else { state = "—" }
        return template
            .replacingOccurrences(of: "${watts}", with: "\(watts)")
            .replacingOccurrences(of: "${volts}", with: String(format: "%.1f", Double(mv) / 1000.0))
            .replacingOccurrences(of: "${amps}", with: String(format: "%.2f", Double(ma) / 1000.0))
            .replacingOccurrences(of: "${percent}", with: "\(pct)")
            .replacingOccurrences(of: "${tier}", with: tier.map { "\($0)" } ?? "?")
            .replacingOccurrences(of: "${state}", with: state)
    }


    @objc private func promptForKwhCost() {
        let alert = NSAlert()
        alert.messageText = "Electricity cost per kWh"
        alert.informativeText = "Enter your local rate in dollars (e.g. 0.18). Leave blank to disable cost tracking."
        alert.alertStyle = .informational
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 200, height: 24))
        field.placeholderString = "0.18"
        if electricityCostPerKwh > 0 {
            field.stringValue = String(format: "%.3f", electricityCostPerKwh)
        }
        alert.accessoryView = field
        alert.addButton(withTitle: "Save")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        let entered = field.stringValue.trimmingCharacters(in: .whitespaces)
        electricityCostPerKwh = Double(entered) ?? 0
        refresh()
    }

    private func todayString() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        f.timeZone = TimeZone.current
        return f.string(from: Date())
    }

    // MARK: - Launch at login (SMAppService, macOS 13+)

    @objc private func toggleLaunchAtLogin() {
        guard #available(macOS 13.0, *) else { return }
        let svc = SMAppService.mainApp
        do {
            if svc.status == .enabled {
                try svc.unregister()
            } else {
                try svc.register()
            }
        } catch {
            NSLog("Ampere: launch-at-login toggle failed: \(error)")
        }
        updateLaunchAtLoginItem()
    }

    private func updateLaunchAtLoginItem() {
        guard #available(macOS 13.0, *) else {
            launchAtLoginItem.isHidden = true
            return
        }
        launchAtLoginItem.state = SMAppService.mainApp.status == .enabled ? .on : .off
    }

    private func updateSessionItem(battery: Battery?, asb: [String: Any]?) {
        guard let start = sessionStart else {
            sessionItem.isHidden = true
            return
        }
        var parts: [String] = []
        let elapsed = Int(Date().timeIntervalSince(start) / 60.0)
        parts.append("Charging for \(formatMinutes(max(elapsed, 0)))")
        if let endPct = battery?.capacityPercent, let startPct = sessionStartPct {
            let delta = endPct - startPct
            if delta != 0 {
                parts.append("\(delta >= 0 ? "+" : "")\(delta)%")
            }
        }
        if let startMwh = sessionStartEnergyMwh,
           let pt = asb?[Self.powerTelemetryKey] as? [String: Any],
           let nowMwh = pt["AccumulatedWallEnergyEstimate"] as? Int,
           nowMwh > startMwh {
            let wh = Double(nowMwh - startMwh) / 1000.0
            parts.append(String(format: "%.1f Wh", wh))
        }
        if sessionMaxWatts > 0 {
            parts.append("peak \(sessionMaxWatts) W")
        }
        sessionItem.title = "Session: " + parts.joined(separator: ", ")
        sessionItem.isHidden = false
    }

    private func updateCellImbalanceItem(asb: [String: Any]?) {
        guard let asb,
              let bd = asb[Self.batteryDataKey] as? [String: Any],
              let cells = bd[Self.cellVoltageKey] as? [Int],
              cells.count >= 2,
              let lo = cells.min(), let hi = cells.max() else {
            cellImbalanceItem.isHidden = true
            return
        }
        let delta = hi - lo
        if delta >= Self.cellImbalanceWarnMv {
            cellImbalanceItem.title = "⚠︎ Cell voltage imbalance: \(delta) mV (cells: \(cells.map { "\($0)" }.joined(separator: ", ")))"
            cellImbalanceItem.isHidden = false
        } else {
            cellImbalanceItem.isHidden = true
        }
    }

    // MARK: - Debug window helpers

    // Apple packs ManufactureDate as a 16-bit value: bits 9-15 = year-1980,
    // bits 5-8 = month (1-12), bits 0-4 = day (1-31). Same format SmartBattery
    // spec uses. Sometimes returned as Int, sometimes as larger packed value.
    private func decodeManufactureDate(_ value: Any) -> String {
        let raw: UInt64
        switch value {
        case let n as NSNumber: raw = n.uint64Value
        default: return "\(value)"
        }
        // Try low 16 bits first (standard SBS format).
        let packed = raw & 0xFFFF
        let day = Int(packed & 0x1F)
        let month = Int((packed >> 5) & 0x0F)
        let year = Int((packed >> 9) & 0x7F) + 1980
        if (1...12).contains(month), (1...31).contains(day), year >= 2000, year <= 2099 {
            return String(format: "%04d-%02d-%02d", year, month, day)
        }
        return "\(raw)"
    }

    private func addMonoItem(_ submenu: NSMenu, _ text: String) {
        let item = NSMenuItem(title: text, action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.attributedTitle = NSAttributedString(
            string: text,
            attributes: [.font: NSFont.monospacedSystemFont(
                                ofSize: NSFont.smallSystemFontSize, weight: .regular)]
        )
        submenu.addItem(item)
    }

    private func formatDebugValue(_ value: Any) -> String {
        switch value {
        case let n as NSNumber: return n.stringValue
        case let s as String: return "\"\(s)\""
        case let d as [String: Any]:
            return "{ \(d.count) keys }"
        case let a as [Any]:
            return "[ \(a.count) items ]"
        case let d as Data:
            return "<\(d.count) bytes>"
        default:
            return String(describing: value)
        }
    }

    @objc private func copyDebugJSON() {
        let adapter = IOPSCopyExternalPowerAdapterDetails()?.takeRetainedValue() as? [String: Any] ?? [:]
        let asb = readAppleSmartBattery() ?? [:]
        let combined: [String: Any] = [
            "AdapterDetails": sanitize(adapter),
            "AppleSmartBattery": sanitize(asb),
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: combined,
                                                     options: [.prettyPrinted, .sortedKeys]),
              let json = String(data: data, encoding: .utf8) else { return }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(json, forType: .string)
    }

    // JSONSerialization rejects non-JSON types (Data, etc.). Coerce them.
    private func sanitize(_ value: Any) -> Any {
        switch value {
        case let d as [String: Any]:
            return d.mapValues { sanitize($0) }
        case let a as [Any]:
            return a.map { sanitize($0) }
        case let d as Data:
            return "<\(d.count) bytes>"
        case let n as NSNumber:
            return n
        case let s as String:
            return s
        default:
            return String(describing: value)
        }
    }

    // MARK: - Tooltip

    private func updateTooltip(adapter: [String: Any]?, battery: Battery?) {
        var parts: [String] = []
        if let pct = battery?.capacityPercent {
            parts.append("\(pct)%")
        }
        if let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int, watts > 0 {
            parts.append("\(watts) W charging")
        } else if battery?.providingSource == .battery {
            parts.append("on battery")
        }
        if let mins = battery?.timeToFullMinutes, (battery?.isCharging ?? false) {
            parts.append("\(formatMinutes(mins)) to full")
        } else if let mins = battery?.timeToEmptyMinutes, battery?.providingSource == .battery {
            parts.append("\(formatMinutes(mins)) remaining")
        }
        statusItem.button?.toolTip = parts.isEmpty ? "Ampere" : "Ampere — " + parts.joined(separator: ", ")
    }

    private func updatePDSpecItem(_ asb: [String: Any]?) {
        // FedDetails is an array of per-port USB-PD state. The active port is
        // the one with FedExternalConnected == 1; its FedPdSpecRevision tells
        // us which PD spec version negotiated this contract.
        guard let asb,
              let fedDetails = asb[Self.fedDetailsKey] as? [[String: Any]] else {
            pdSpecItem.isHidden = true
            return
        }
        let active = fedDetails.first { ($0[Self.fedExternalConnectedKey] as? Int) == 1 }
        guard let active, let rev = active[Self.fedPdSpecRevisionKey] as? Int else {
            pdSpecItem.isHidden = true
            return
        }
        let revString: String
        switch rev {
        case 0: revString = "PD 1.0"
        case 1: revString = "PD 2.0"
        case 2: revString = "PD 3.0"
        case 3: revString = "PD 3.1 (EPR)"
        default: revString = "PD rev \(rev)"
        }
        pdSpecItem.title = "USB-PD spec: \(revString)"
        pdSpecItem.isHidden = false
    }

    private func updateHealthItem(_ asb: [String: Any]?, _ battery: Battery? = nil) {
        guard let asb else {
            healthItem.title = "Health: —"
            return
        }
        var parts: [String] = []

        // Condition first, since it's the user-facing summary that matches what
        // System Settings shows ("Normal" / "Service Recommended").
        if let condition = battery?.healthCondition, !condition.isEmpty {
            parts.append(condition)
        } else if let h = battery?.health {
            // No fine-grained condition string — fall back to coarse health bucket.
            switch h {
            case "Good": parts.append("Normal")
            case "Fair": parts.append("Service Recommended")
            case "Poor": parts.append("Replace Soon")
            default:     parts.append(h)
            }
        }

        // BatteryData.AverageTemperature is in tenths of a degree Celsius.
        if let bd = asb[Self.batteryDataKey] as? [String: Any],
           let tempTenths = bd[Self.avgTempKey] as? Int {
            parts.append(String(format: "%.1f°C", Double(tempTenths) / 10.0))
        }
        if let cycles = asb[Self.cycleCountKey] as? Int {
            parts.append("\(cycles) cycle\(cycles == 1 ? "" : "s")")
        }
        // On Apple Silicon, MaxCapacity is normalized to a 0–100 health %.
        // (Pre-Apple-Silicon Macs reported mAh here — accept either.)
        if let maxCap = asb[Self.maxCapacityKey] as? Int {
            if maxCap <= 100 {
                parts.append("\(maxCap)% capacity")
            } else if let design = asb[Self.designCapacityKey] as? Int, design > 0 {
                let pct = Int(round(Double(maxCap) / Double(design) * 100.0))
                parts.append("\(pct)% capacity")
            }
        }
        if parts.isEmpty {
            healthItem.title = "Health: —"
        } else {
            healthItem.title = "Health: " + parts.joined(separator: ", ")
        }
    }

    // MARK: - USB bus-powered peripheral draw

    private struct USBDevice {
        let name: String
        let requestedMa: Int
    }

    // Walks IOUSBDevice services and sums advertised RequestedCurrent for any
    // device that is bus-powered (not self-powered). Public IOKit, sandbox-safe.
    private func enumerateBusPoweredUSB() -> [USBDevice] {
        var iter: io_iterator_t = 0
        guard let match = IOServiceMatching("IOUSBDevice") else { return [] }
        guard IOServiceGetMatchingServices(kIOMainPortDefault, match, &iter) == KERN_SUCCESS else {
            return []
        }
        defer { IOObjectRelease(iter) }

        var devices: [USBDevice] = []
        while true {
            let svc = IOIteratorNext(iter)
            if svc == 0 { break }
            defer { IOObjectRelease(svc) }

            let nameRef = IORegistryEntryCreateCFProperty(svc, "USB Product Name" as CFString, kCFAllocatorDefault, 0)
                          ?? IORegistryEntryCreateCFProperty(svc, "kUSBProductString" as CFString, kCFAllocatorDefault, 0)
            let curRef = IORegistryEntryCreateCFProperty(svc, "RequestedCurrent" as CFString, kCFAllocatorDefault, 0)
            let busPoweredRef = IORegistryEntryCreateCFProperty(svc, "BusPowered" as CFString, kCFAllocatorDefault, 0)

            let cur = curRef?.takeRetainedValue() as? Int ?? 0
            let name = (nameRef?.takeRetainedValue() as? String) ?? "USB device"
            let busPowered = (busPoweredRef?.takeRetainedValue() as? Bool) ?? (cur > 0)

            if busPowered, cur > 0 {
                devices.append(USBDevice(name: name, requestedMa: cur))
            }
        }
        return devices
    }

    private func updateUsbDrawItem(battery: Battery?) {
        // Only relevant while on battery — that's when peripheral draw eats
        // your runtime. Hide otherwise to keep the menu tidy.
        guard battery?.providingSource == .battery else {
            usbDrawItem.isHidden = true
            return
        }
        let devs = enumerateBusPoweredUSB()
        let totalMa = devs.reduce(0) { $0 + $1.requestedMa }
        guard totalMa > 0 else {
            usbDrawItem.isHidden = true
            return
        }
        usbDrawItem.title = "USB peripherals: \(devs.count) device\(devs.count == 1 ? "" : "s"), \(totalMa) mA requested"
        usbDrawItem.isHidden = false
    }

    // MARK: - Port enumeration (USB-C vs MagSafe 3 vs … detection)

    private struct PortInfo {
        let description: String          // "MagSafe 3" / "USB-C" / etc
        let className: String            // "AppleTCControllerType11" / "AppleTCControllerType2" / …
        let portNum: Int?                // stable per-port index from IOReg ("AppleTCPort@N" / PortNum)
        let isActiveCharging: Bool
    }

    // Append a "(Port N)" disambiguator when the description doesn't already
    // identify the port uniquely (e.g. several ports labeled just "USB-C").
    private func portLabel(_ port: PortInfo, ports: [PortInfo]) -> String {
        let duplicates = ports.filter { $0.description == port.description }.count > 1
        guard duplicates, let n = port.portNum else { return port.description }
        return "\(port.description) (Port \(n + 1))"
    }

    private func updatePortItem(ports: [PortInfo]) {
        if let active = ports.first(where: { $0.isActiveCharging }) {
            portItem.title = "Connected via: \(portLabel(active, ports: ports))"
            portItem.isHidden = false
        } else {
            portItem.isHidden = true
        }
    }

    // Walk IORegistry for any service exposing a PortTypeDescription property
    // (these are AppleTCController* port instances). Cross-reference order
    // with AppleSmartBattery.PortControllerInfo to flag the active one.
    private func enumeratePorts(asb: [String: Any]?) -> [PortInfo] {
        var iter: io_iterator_t = 0
        let kr = IORegistryCreateIterator(kIOMainPortDefault,
                                          "IOService",
                                          IOOptionBits(kIORegistryIterateRecursively),
                                          &iter)
        guard kr == KERN_SUCCESS else { return [] }
        defer { IOObjectRelease(iter) }

        var ports: [(description: String, className: String, portNum: Int?)] = []
        while true {
            let svc = IOIteratorNext(iter)
            if svc == 0 { break }

            let descUnmanaged = IORegistryEntryCreateCFProperty(
                svc, "PortTypeDescription" as CFString, kCFAllocatorDefault, 0)
            if let desc = descUnmanaged?.takeRetainedValue() as? String, !desc.isEmpty {
                var clsBuf = [CChar](repeating: 0, count: 256)
                IOObjectGetClass(svc, &clsBuf)
                let className = String(cString: clsBuf)
                // The SD card slot also publishes PortTypeDescription, but it's
                // not a charging port and would corrupt PortControllerInfo index
                // alignment below. Drop any non-USB-C ports.
                let lcDesc = desc.lowercased()
                let lcCls = className.lowercased()
                let isSDCard = lcDesc.contains("sd card") || lcDesc.contains("sdxc")
                             || lcCls.contains("sdxc") || lcCls.contains("sdcard")
                if !isSDCard {
                    // Derive a stable per-port identifier. Prefer an explicit
                    // PortNum property; fall back to the @N suffix from the
                    // IORegistry entry name (e.g. "AppleTCPort@0").
                    var portNum: Int? = (IORegistryEntryCreateCFProperty(
                        svc, "PortNum" as CFString, kCFAllocatorDefault, 0)?
                        .takeRetainedValue() as? Int)
                    if portNum == nil {
                        var nameBuf = [CChar](repeating: 0, count: 256)
                        IORegistryEntryGetName(svc, &nameBuf)
                        let entryName = String(cString: nameBuf)
                        if let at = entryName.lastIndex(of: "@") {
                            let suffix = String(entryName[entryName.index(after: at)...])
                            portNum = Int(suffix, radix: 16) ?? Int(suffix)
                        }
                    }
                    ports.append((desc, className, portNum))
                }
            }
            IOObjectRelease(svc)
        }

        // Determine active charging port by index in AppleSmartBattery's
        // PortControllerInfo array (entry with nonzero PortControllerMaxPower).
        // Hypothesis: array order matches IOReg enumeration order. Best-effort.
        var activeIndex: Int? = nil
        if let pci = asb?[Self.portControllerInfoKey] as? [[String: Any]] {
            for (idx, entry) in pci.enumerated()
            where (entry[Self.portMaxPowerKey] as? Int ?? 0) > 0 {
                activeIndex = idx
                break
            }
        }

        return ports.enumerated().map { idx, p in
            PortInfo(description: p.description,
                     className: p.className,
                     // Fall back to enumeration order when neither PortNum nor
                     // the @N suffix were available, so we still produce a
                     // stable per-launch label when multiple ports share a
                     // description.
                     portNum: p.portNum ?? idx,
                     isActiveCharging: idx == activeIndex)
        }
    }

    // MARK: - AppleSmartBattery direct read

    // Reads the AppleSmartBattery IOService's full property dictionary. Public
    // IOKit, sandbox-safe. This is the same source AdapterDetails comes from
    // — but reading the IOService directly gives us all the surrounding keys
    // (CycleCount, BatteryData, FedDetails, PortControllerInfo, …) too.
    private func readAppleSmartBattery() -> [String: Any]? {
        let svc = IOServiceGetMatchingService(kIOMainPortDefault,
                                              IOServiceMatching(Self.appleSmartBatteryClass))
        guard svc != 0 else { return nil }
        defer { IOObjectRelease(svc) }

        var unmanagedProps: Unmanaged<CFMutableDictionary>?
        let kr = IORegistryEntryCreateCFProperties(svc, &unmanagedProps, kCFAllocatorDefault, 0)
        guard kr == KERN_SUCCESS else { return nil }
        return unmanagedProps?.takeRetainedValue() as? [String: Any]
    }

    // MARK: - Battery state read (IOPS public API)

    private struct Battery {
        let capacityPercent: Int?
        let timeToFullMinutes: Int?
        let timeToEmptyMinutes: Int?
        let isCharging: Bool
        let isCharged: Bool
        let isOnAC: Bool
        let providingSource: ProvidingSource
        let health: String?              // "Good" / "Fair" / "Poor"
        let healthCondition: String?     // broader condition (often "Normal" or service hint)
    }

    private enum ProvidingSource { case ac, battery, ups }

    private func readBattery() -> Battery? {
        guard let snap = IOPSCopyPowerSourcesInfo()?.takeRetainedValue() else { return nil }
        let sources = IOPSCopyPowerSourcesList(snap).takeRetainedValue() as Array

        // For laptops there is typically exactly one internal battery; use it.
        var batteryDict: [String: Any]?
        for src in sources {
            if let dict = IOPSGetPowerSourceDescription(snap, src).takeUnretainedValue() as? [String: Any] {
                let type = dict[kIOPSTypeKey] as? String
                if type == kIOPSInternalBatteryType {
                    batteryDict = dict
                    break
                }
                if batteryDict == nil { batteryDict = dict }
            }
        }

        let providing = (IOPSGetProvidingPowerSourceType(snap)?.takeUnretainedValue() as String?) ?? ""
        let providingSource: ProvidingSource
        switch providing {
        case kIOPMACPowerKey: providingSource = .ac
        case kIOPMUPSPowerKey: providingSource = .ups
        default: providingSource = .battery
        }

        guard let b = batteryDict else {
            return Battery(capacityPercent: nil, timeToFullMinutes: nil, timeToEmptyMinutes: nil,
                           isCharging: false, isCharged: false,
                           isOnAC: providingSource == .ac, providingSource: providingSource,
                           health: nil, healthCondition: nil)
        }

        let pct = b[kIOPSCurrentCapacityKey] as? Int
        let isCharging = b[kIOPSIsChargingKey] as? Bool ?? false
        let isCharged = b[kIOPSIsChargedKey] as? Bool ?? false
        let stateString = b[kIOPSPowerSourceStateKey] as? String
        let onAC = stateString == kIOPSACPowerValue

        // Time keys return -1 while the system is still computing; treat as nil.
        let ttf = (b[kIOPSTimeToFullChargeKey] as? Int).flatMap { $0 > 0 ? $0 : nil }
        let tte = (b[kIOPSTimeToEmptyKey] as? Int).flatMap { $0 > 0 ? $0 : nil }

        // Public health keys, populated by powerd on Apple Silicon. Values come
        // through as "Good" / "Fair" / "Poor" — same source PowerPreferences uses
        // to decide between "Normal" and "Service Recommended" in the Battery
        // System Settings pane.
        let health = b[kIOPSBatteryHealthKey] as? String
        let condition = b[kIOPSBatteryHealthConditionKey] as? String

        return Battery(capacityPercent: pct,
                       timeToFullMinutes: ttf,
                       timeToEmptyMinutes: tte,
                       isCharging: isCharging,
                       isCharged: isCharged,
                       isOnAC: onAC,
                       providingSource: providingSource,
                       health: health,
                       healthCondition: condition)
    }

    // MARK: - Helpers

    private func makeInfoItem() -> NSMenuItem {
        let item = NSMenuItem(title: "—", action: nil, keyEquivalent: "")
        item.isEnabled = false
        return item
    }

    private func makeWarningItem(_ title: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.isHidden = true
        return item
    }

    private func formatMinutes(_ minutes: Int) -> String {
        if minutes < 60 { return "\(minutes) min" }
        let h = minutes / 60
        let m = minutes % 60
        return m == 0 ? "\(h) h" : "\(h) h \(m) m"
    }
}

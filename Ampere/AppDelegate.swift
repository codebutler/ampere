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

    func readUInt8(_ key: String) -> UInt8? {
        guard let r = read(key), r.bytes.count >= 1 else { return nil }
        return r.bytes[0]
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
    // Anything tier >= this is treated as the macOS "Fast Charge" class on
    // 96 W / 140 W adapters. The exact semantics of higher tier values aren't
    // documented; observation says tier 2 = normal, tier ≥ 3 = fast.
    private static let fastChargerTier = 3
    private static let cellImbalanceWarnMv = 50                   // delta threshold for warning
    private static let appleSmartBatteryClass = "AppleSmartBattery"

    // Darwin notification posted by PerfPowerServices (PLBatteryAgent) when its
    // debounced slow-charger evaluation flips. Payload is carried in the notify
    // state value: 1 = slow charger active, 0 = not.
    private static let slowChargerNotification = "com.apple.PerfPowerServices.slowChargerUpdatedNotification"

    private var statusItem: NSStatusItem!
    private var adapterRow: InfoRow!
    private var pdProfileRow: InfoRow!
    private var portRow: InfoRow!
    private var usbDrawRow: InfoRow!
    private var efficiencyRow: InfoRow!
    private var emptyStateItem: NSMenuItem!
    private var slowChargerBanner: Banner!
    private var fastChargerBanner: Banner!
    private var drainingBanner: Banner!
    private var obcPausedBanner: Banner!
    private var cellImbalanceBanner: Banner!
    private var refreshTimer: Timer?
    private var powerSourceRunLoopSource: CFRunLoopSource?
    private var slowChargerNotifyToken: Int32 = NOTIFY_TOKEN_INVALID

    // Tracks adapter connect/disconnect edges for the "Notify when unplugged"
    // notification. In-memory only.

    // Notifications: opt-in via menu, persisted in UserDefaults.
    private var previousSlowChargerState: Bool = false
    private var notificationsAuthorized = false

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

    // Sparkline (custom view embedded in an NSMenuItem) of last 60 wattage samples.

    // Debug window — single tabbed window that consolidates Inspector,
    // Debug dump, Recent plug events, All ports, and Known adapters.
    // Inspector / Debug are text views; the rest are tables.
    private var debugWindowController: NSWindowController?
    private var aboutWindowController: NSWindowController?
    private var debugInspectorTextView: NSTextView?
    private var debugDumpTextView: NSTextView?
    private var debugPortsTable: NSTableView?
    private var debugPDProfilesTable: NSTableView?
    private var debugEmptyLabels: [String: NSTextField] = [:]

    // Snapshots backing the tables (read on the main queue during refresh).
    private var portsRows: [PortInfo] = []
    private var pdProfilesRows: [(index: Int, mv: Int, ma: Int, watts: Int, active: Bool)] = []

    private var fullMenu: NSMenu!

    // Per-process energy + SMC sensors (require non-sandboxed build).
    private lazy var smcReader = SMCReader()

    // Tracking state for the persisted aggregates.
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

        slowChargerBanner = makeBanner()
        fastChargerBanner = makeBanner()
        drainingBanner = makeBanner()
        cellImbalanceBanner = makeBanner()
        obcPausedBanner = makeBanner()

        adapterRow = makeInfoRow()
        pdProfileRow = makeInfoRow(); pdProfileRow.isHidden = true
        portRow = makeInfoRow(); portRow.isHidden = true
        usbDrawRow = makeInfoRow(); usbDrawRow.isHidden = true
        efficiencyRow = makeInfoRow(); efficiencyRow.isHidden = true

        emptyStateItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
        emptyStateItem.isEnabled = false
        emptyStateItem.view = EmptyStateView()
        emptyStateItem.isHidden = true

        launchAtLoginItem = NSMenuItem(title: L("Launch at Login"),
                                       action: #selector(toggleLaunchAtLogin),
                                       keyEquivalent: "")
        launchAtLoginItem.target = self

        let menu = NSMenu()
        menu.addItem(slowChargerBanner.item)
        menu.addItem(fastChargerBanner.item)
        menu.addItem(drainingBanner.item)
        menu.addItem(cellImbalanceBanner.item)
        menu.addItem(obcPausedBanner.item)
        menu.addItem(emptyStateItem)
        menu.addItem(adapterRow.item)
        menu.addItem(portRow.item)
        menu.addItem(pdProfileRow.item)
        menu.addItem(usbDrawRow.item)
        menu.addItem(efficiencyRow.item)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(launchAtLoginItem)
        menu.addItem(withTitle: L("About Ampere"),
                     action: #selector(showAbout),
                     keyEquivalent: "")
        // Tahoe auto-assigns SF Symbol icons to standard selectors like
        // `terminate:`. Routing through our own selector skips the heuristic
        // while still terminating cleanly.
        let quitItem = menu.addItem(withTitle: L("Quit Ampere"),
                                    action: #selector(quitAmpere),
                                    keyEquivalent: "q")
        quitItem.target = self
        quitItem.image = nil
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

        requestNotificationsAuthorizationIfNeeded()

        refresh()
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
        updateAdapterItem(adapter)
        updatePDProfileItem(adapter, asb)
        updateSlowChargerItem(adapter)
        updateDrainingItem(adapter: adapter, battery: battery)
        updateOBCPausedItem(adapter: adapter, battery: battery)
        updateEfficiencyItem(adapter: adapter, asb: asb)
        updateCellImbalanceItem(asb: asb)
        updateLaunchAtLoginItem()
        checkNotificationTriggers(adapter: adapter, battery: battery)
        let ports = enumeratePorts(asb: asb)
        updatePortItem(ports: ports)
        updateUsbDrawItem(battery: battery)
        updateDebugWindow(adapter: adapter, asb: asb, ports: ports)
        updateTooltip(adapter: adapter, battery: battery)
        synchronizeMenuRowWidths()
    }

    // Custom NSMenuItem views drive their host menu's content width from
    // their own frame size. Align every visible row to the widest one so
    // right-aligned values stay flush right instead of drifting per row.
    private func synchronizeMenuRowWidths() {
        let rows: [InfoRow] = [adapterRow, pdProfileRow, portRow, usbDrawRow, efficiencyRow]
        let banners: [Banner] = [slowChargerBanner, fastChargerBanner, drainingBanner,
                                 cellImbalanceBanner, obcPausedBanner]
        var maxW: CGFloat = 0
        for row in rows where !row.isHidden { maxW = max(maxW, row.view.intrinsicContentSize.width) }
        for banner in banners where !banner.isHidden {
            maxW = max(maxW, banner.view.intrinsicContentSize.width)
        }
        guard maxW > 0 else { return }
        for row in rows {
            row.view.setFrameSize(NSSize(width: maxW, height: row.view.frame.height))
        }
        for banner in banners {
            banner.view.setFrameSize(NSSize(width: maxW, height: banner.view.frame.height))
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

        debugInspectorTextView = addTextTab(to: tabView, label: "Inspector")
        debugDumpTextView      = addTextTab(to: tabView, label: "Debug")
        debugPortsTable = addTableTab(
            to: tabView, label: "Ports", identifier: "ports",
            columns: [("active", "", 30), ("label", "Port", 240),
                      ("class", "Class", 240)])
        debugPDProfilesTable = addTableTab(
            to: tabView, label: "PD profiles", identifier: "pdProfiles",
            columns: [("active", "", 30), ("idx", "#", 40),
                      ("v", "Volts", 70), ("a", "Amps", 70),
                      ("w", "Watts", 70)])

        window.contentView?.addSubview(tabView)

        let wc = NSWindowController(window: window)
        debugWindowController = wc
        wc.window?.center()
        wc.window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        refresh()
    }

    private func addTextTab(to tabView: NSTabView, label: String) -> NSTextView {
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

    private func addTableTab(to tabView: NSTabView,
                             label: String,
                             identifier id: String,
                             columns: [(id: String, title: String, width: CGFloat)]) -> NSTableView {
        let item = NSTabViewItem(identifier: id)
        item.label = label
        let container = NSView(frame: tabView.bounds)
        container.autoresizingMask = [.width, .height]

        let scroll = NSScrollView(frame: container.bounds)
        scroll.autoresizingMask = [.width, .height]
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.borderType = .noBorder

        let table = NSTableView(frame: scroll.bounds)
        table.identifier = NSUserInterfaceItemIdentifier(id)
        table.usesAlternatingRowBackgroundColors = true
        table.gridStyleMask = []
        table.allowsMultipleSelection = false
        table.allowsColumnReordering = false
        table.style = .inset
        table.rowSizeStyle = .small
        table.dataSource = self
        table.delegate = self
        for col in columns {
            let tc = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(col.id))
            tc.title = col.title
            tc.width = col.width
            tc.minWidth = 30
            tc.resizingMask = [.userResizingMask, .autoresizingMask]
            table.addTableColumn(tc)
        }
        scroll.documentView = table
        container.addSubview(scroll)

        // Centered empty-state label (hidden when there are rows).
        let empty = NSTextField(labelWithString: "")
        empty.textColor = .tertiaryLabelColor
        empty.alignment = .center
        empty.font = NSFont.systemFont(ofSize: NSFont.systemFontSize)
        empty.frame = container.bounds
        empty.autoresizingMask = [.width, .height]
        empty.isHidden = true
        container.addSubview(empty)
        debugEmptyLabels[id] = empty

        item.view = container
        tabView.addTabViewItem(item)
        return table
    }

    private func updateDebugWindow(adapter: [String: Any]?,
                                   asb: [String: Any]?,
                                   ports: [PortInfo]) {
        guard debugWindowController?.window?.isVisible == true else { return }
        debugInspectorTextView?.string = buildInspectorJSON(adapter: adapter, asb: asb)
        debugDumpTextView?.string      = buildDebugDump(adapter: adapter, asb: asb)

        portsRows = ports
        pdProfilesRows = extractPDProfiles(adapter: adapter)

        debugPortsTable?.reloadData()
        debugPDProfilesTable?.reloadData()

        debugEmptyLabels["ports"]?.stringValue = "No ports detected."
        debugEmptyLabels["ports"]?.isHidden = !portsRows.isEmpty
        debugEmptyLabels["pdProfiles"]?.stringValue = "No USB-PD adapter connected."
        debugEmptyLabels["pdProfiles"]?.isHidden = !pdProfilesRows.isEmpty
    }

    private func extractPDProfiles(adapter: [String: Any]?)
        -> [(index: Int, mv: Int, ma: Int, watts: Int, active: Bool)] {
        guard let adapter,
              let menu = adapter[Self.usbHvcMenuKey] as? [[String: Any]],
              !menu.isEmpty else { return [] }
        let activeIdx = adapter[Self.usbHvcIndexKey] as? Int ?? -1
        return menu.enumerated().map { (i, p) in
            let mv = p[Self.pdMaxVoltageKey] as? Int ?? 0
            let ma = p[Self.pdMaxCurrentKey] as? Int ?? 0
            return (index: i, mv: mv, ma: ma,
                    watts: (mv * ma) / 1_000_000,
                    active: i == activeIdx)
        }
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
            // Per-port adapter power tier — the raw SMC byte that
            // AppleSmartBatteryManager republishes as IOReg's AdapterPowerTier
            // for the actively-charging port. SMC key shape: "D{N}pt".
            // 1 = slow (PowerlogLite's only documented case), higher values
            // are SMC-firmware-defined and undocumented at the OS layer.
            var tierParts: [String] = []
            for n in 0..<4 {
                if let t = smc.readUInt8("D\(n)pt") {
                    tierParts.append("D\(n)pt=\(t)")
                }
            }
            if !tierParts.isEmpty {
                lines.append("  Per-port power tier: " + tierParts.joined(separator: "  "))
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

    private func postNotification(title: String, body: String, identifier: String) {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            let authorized: Bool
            switch settings.authorizationStatus {
            case .authorized, .provisional, .ephemeral: authorized = true
            default: authorized = false
            }
            DispatchQueue.main.async { self.notificationsAuthorized = authorized }
            guard authorized else { return }
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            content.sound = .default
            let uniqueID = "\(identifier).\(Int(Date().timeIntervalSince1970))"
            let request = UNNotificationRequest(identifier: uniqueID, content: content, trigger: nil)
            center.add(request, withCompletionHandler: nil)
        }
    }

    private func checkNotificationTriggers(adapter: [String: Any]?, battery: Battery?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int
        let isSlow = watts > 0 && tier == Self.slowChargerTier
        if isSlow, !previousSlowChargerState {
            postNotification(title: "Slow charger detected",
                             body: "macOS has classified this adapter as tier 1 (slow). Charging will be much slower than usual.",
                             identifier: "ampere.slowCharger")
        }
        previousSlowChargerState = isSlow
    }

    @objc private func quitAmpere() {
        NSApp.terminate(nil)
    }

    @objc private func showAbout() {
        NSApplication.shared.activate(ignoringOtherApps: true)
        if let wc = aboutWindowController {
            wc.window?.makeKeyAndOrderFront(nil)
            return
        }

        let info = Bundle.main.infoDictionary ?? [:]
        let appName = (info["CFBundleName"] as? String) ?? "Ampere"
        let shortVersion = (info["CFBundleShortVersionString"] as? String) ?? ""
        let build = (info["CFBundleVersion"] as? String) ?? ""

        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 360, height: 280),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        window.title = ""
        window.isReleasedWhenClosed = false

        let icon = NSImageView(image: NSApplication.shared.applicationIconImage)
        icon.imageScaling = .scaleProportionallyUpOrDown
        icon.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            icon.widthAnchor.constraint(equalToConstant: 96),
            icon.heightAnchor.constraint(equalToConstant: 96),
        ])

        let nameField = NSTextField(labelWithString: appName)
        nameField.font = .boldSystemFont(ofSize: 18)

        let versionField = NSTextField(labelWithString:
            shortVersion.isEmpty ? "" : "Version \(shortVersion)\(build.isEmpty ? "" : " (\(build))")")
        versionField.textColor = .secondaryLabelColor
        versionField.font = .systemFont(ofSize: NSFont.smallSystemFontSize)

        let credits = NSTextField(wrappingLabelWithString:
            "Originally inspired by WhatWatt by Jiawei Chen.\nReverse-engineering and rewrite by @codebutler.")
        credits.alignment = .center
        credits.textColor = .secondaryLabelColor
        credits.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        credits.preferredMaxLayoutWidth = 300

        let debugButton = NSButton(title: "Open Debug Window…",
                                   target: self,
                                   action: #selector(openDebugFromAbout(_:)))
        debugButton.bezelStyle = .rounded

        let stack = NSStackView(views: [icon, nameField, versionField, credits, debugButton])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 8
        stack.setCustomSpacing(2, after: nameField)
        stack.setCustomSpacing(14, after: versionField)
        stack.setCustomSpacing(18, after: credits)
        stack.edgeInsets = NSEdgeInsets(top: 24, left: 24, bottom: 24, right: 24)
        stack.translatesAutoresizingMaskIntoConstraints = false

        let content = NSView()
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: content.topAnchor),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
        ])
        window.contentView = content
        window.center()

        let wc = NSWindowController(window: window)
        aboutWindowController = wc
        wc.window?.makeKeyAndOrderFront(nil)
    }

    @objc private func openDebugFromAbout(_ sender: Any?) {
        aboutWindowController?.window?.performClose(nil)
        toggleDebugWindow()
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
        } else {
            text = ""                   // icon only when on battery; system menu shows %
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
        if watts > 0 {
            symbolName = "powerplug.portrait.fill"
        } else {
            symbolName = "powerplug.portrait"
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

    private func updateAdapterItem(_ adapter: [String: Any]?) {
        guard let adapter, let watts = adapter[kIOPSPowerAdapterWattsKey] as? Int, watts > 0 else {
            adapterRow.isHidden = true
            emptyStateItem.isHidden = false
            return
        }
        emptyStateItem.isHidden = true
        adapterRow.isHidden = false
        let voltageMv = adapter[Self.adapterVoltageKey] as? Int
        let currentMa = adapter[kIOPSPowerAdapterCurrentKey] as? Int
        let value: String
        if let mv = voltageMv, let ma = currentMa, mv > 0, ma > 0 {
            value = String(format: "⎓ %.1f V, %.2f A (%d W)",
                           Double(mv) / 1000.0, Double(ma) / 1000.0, watts)
        } else {
            value = "\(watts) W"
        }
        adapterRow.set(icon: "powerplug.fill", tint: .systemPurple,
                       label: L("Drawing"), value: value)
    }

    private func updatePDProfileItem(_ adapter: [String: Any]?, _ asb: [String: Any]?) {
        guard let adapter,
              let menu = adapter[Self.usbHvcMenuKey] as? [[String: Any]],
              !menu.isEmpty,
              let activeIdx = adapter[Self.usbHvcIndexKey] as? Int,
              activeIdx >= 0, activeIdx < menu.count else {
            pdProfileRow.isHidden = true
            return
        }
        pdProfileRow.isHidden = false

        let profile = menu[activeIdx]
        let mv = profile[Self.pdMaxVoltageKey] as? Int ?? 0
        let ma = profile[Self.pdMaxCurrentKey] as? Int ?? 0

        // Most powerful advertised profile, for the "up to X W" headroom.
        let maxWatts = menu.compactMap { p -> Int? in
            guard let v = p[Self.pdMaxVoltageKey] as? Int,
                  let a = p[Self.pdMaxCurrentKey] as? Int else { return nil }
            return (v * a) / 1_000_000
        }.max() ?? 0

        // PD spec revision from FedDetails (active port).
        var label = L("USB-PD")
        if let asb,
           let fedDetails = asb[Self.fedDetailsKey] as? [[String: Any]],
           let active = fedDetails.first(where: { ($0[Self.fedExternalConnectedKey] as? Int) == 1 }),
           let rev = active[Self.fedPdSpecRevisionKey] as? Int {
            let revString: String
            switch rev {
            case 0: revString = "1.0"
            case 1: revString = "2.0"
            case 2: revString = "3.0"
            case 3: revString = "3.1 (EPR)"
            default: revString = "rev \(rev)"
            }
            label = "USB-PD \(revString)"
        }

        let value = String(format: "⎓ %.1f V, %.2f A (%d W max)",
                           Double(mv) / 1000.0, Double(ma) / 1000.0, maxWatts)
        pdProfileRow.set(icon: "bolt.fill", tint: .systemPurple, label: label, value: value)
    }

    private func updateSlowChargerItem(_ adapter: [String: Any]?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let tier = adapter?[Self.adapterPowerTierKey] as? Int ?? 0
        guard watts > 0 else {
            slowChargerBanner.isHidden = true
            fastChargerBanner.isHidden = true
            return
        }
        if tier == Self.slowChargerTier {
            slowChargerBanner.set(tint: .systemOrange, icon: "speedometer",
                                  title: L("Slow Charger"))
            slowChargerBanner.isHidden = false
            fastChargerBanner.isHidden = true
        } else if tier >= Self.fastChargerTier {
            fastChargerBanner.set(tint: .systemGreen, icon: "bolt.fill",
                                  title: L("Fast Charger"))
            fastChargerBanner.isHidden = false
            slowChargerBanner.isHidden = true
        } else {
            slowChargerBanner.isHidden = true
            fastChargerBanner.isHidden = true
        }
    }

    // Adapter plugged in, but system has switched to battery to keep up with
    // the load — unambiguous "your charger can't supply enough" signal. Distinct
    // from slow-charger tier (which is about advertised capability).
    private func updateDrainingItem(adapter: [String: Any]?, battery: Battery?) {
        let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
        let drawingFromBattery = battery?.providingSource == .battery && watts > 0
        if drawingFromBattery {
            drainingBanner.set(tint: .systemRed, icon: "exclamationmark.triangle.fill",
                               title: L("Drawing from battery — adapter underpowered"))
            drainingBanner.isHidden = false
        } else {
            drainingBanner.isHidden = true
        }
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
            obcPausedBanner.isHidden = true
            return
        }
        obcPausedBanner.set(tint: .systemBlue, icon: "pause.circle.fill",
                            title: L("Charging on hold (Optimized Battery Charging)"))
        obcPausedBanner.isHidden = false
    }


    // Instantaneous adapter+cable+regulator efficiency, derived from
    // PowerTelemetryData.AdapterEfficiencyLoss / SystemPowerIn.
    private func updateEfficiencyItem(adapter: [String: Any]?, asb: [String: Any]?) {
        guard let asb,
              let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int, watts > 0,
              let pt = asb[Self.powerTelemetryKey] as? [String: Any],
              let inMw = pt[Self.systemPowerInKey] as? Int, inMw > 0,
              let lossMw = pt[Self.adapterLossKey] as? Int else {
            efficiencyRow.isHidden = true
            return
        }
        let efficiency = max(0.0, min(100.0,
            Double(inMw - lossMw) / Double(inMw) * 100.0))
        let efficiencyColor: NSColor =
            efficiency >= 95 ? .systemGreen :
            efficiency >= 85 ? .systemYellow : .systemOrange
        let value = NSMutableAttributedString()
        let baseAttrs: [NSAttributedString.Key: Any] = [
            .font: InfoRowView.valueFont,
            .foregroundColor: NSColor.secondaryLabelColor,
        ]
        value.append(NSAttributedString(
            string: String(format: "%.1f W in → %.1f W loss (",
                           Double(inMw) / 1000.0, Double(lossMw) / 1000.0),
            attributes: baseAttrs))
        value.append(NSAttributedString(
            string: String(format: "%.1f%%", efficiency),
            attributes: [
                .font: InfoRowView.valueBoldFont,
                .foregroundColor: efficiencyColor,
            ]))
        value.append(NSAttributedString(string: ")", attributes: baseAttrs))
        efficiencyRow.set(icon: "chart.line.uptrend.xyaxis", tint: .systemGreen,
                          label: L("Efficiency"), value: value)
        efficiencyRow.isHidden = false
    }


    // Stable history key for an adapter, preferring the most specific
    // identifier available. Apple chargers expose FamilyCode; most third-party
    // USB-PD bricks publish VendorID/ProductID via AppleSmartBattery.FedDetails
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

    private func updateCellImbalanceItem(asb: [String: Any]?) {
        guard let asb,
              let bd = asb[Self.batteryDataKey] as? [String: Any],
              let cells = bd[Self.cellVoltageKey] as? [Int],
              cells.count >= 2,
              let lo = cells.min(), let hi = cells.max() else {
            cellImbalanceBanner.isHidden = true
            return
        }
        let delta = hi - lo
        if delta >= Self.cellImbalanceWarnMv {
            cellImbalanceBanner.set(
                tint: .systemRed, icon: "exclamationmark.triangle.fill",
                title: String(format: L("Cell voltage imbalance: %d mV"), delta))
            cellImbalanceBanner.isHidden = false
        } else {
            cellImbalanceBanner.isHidden = true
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
            usbDrawRow.isHidden = true
            return
        }
        let devs = enumerateBusPoweredUSB()
        let totalMa = devs.reduce(0) { $0 + $1.requestedMa }
        guard totalMa > 0 else {
            usbDrawRow.isHidden = true
            return
        }
        let value = "\(devs.count) device\(devs.count == 1 ? "" : "s"), \(totalMa) mA"
        usbDrawRow.set(icon: "externaldrive.connected.to.line.below",
                       tint: .systemGray, label: L("USB peripherals"), value: value)
        usbDrawRow.isHidden = false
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
            portRow.set(icon: "cable.connector", tint: .systemPurple,
                        label: L("Connected via"), value: portLabel(active, ports: ports))
            portRow.isHidden = false
        } else {
            portRow.isHidden = true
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

    // Read-only menu row: rounded icon tile + bold label on the left,
    // right-aligned value on the right, with a hairline divider below.
    // Disabled NSMenuItem so the menu doesn't draw a hover highlight.
    private final class InfoRowView: NSView {
        private static let rowHeight: CGFloat = 32
        private static let horizontalPadding: CGFloat = 14
        private static let iconSize: CGFloat = 20
        private static let iconGap: CGFloat = 10
        private static let valueGap: CGFloat = 16

        private let iconBackground: NSView = {
            let v = NSView()
            v.wantsLayer = true
            v.layer?.cornerRadius = 5
            return v
        }()
        private let iconView: NSImageView = {
            let v = NSImageView()
            v.imageScaling = .scaleProportionallyUpOrDown
            return v
        }()
        private let labelView: NSTextField = {
            let f = NSTextField(labelWithString: "")
            f.font = NSFont.systemFont(ofSize: 13, weight: .semibold)
            f.textColor = .labelColor
            f.lineBreakMode = .byTruncatingTail
            return f
        }()
        static let valueFont = NSFont.monospacedDigitSystemFont(ofSize: 13, weight: .regular)
        static let valueBoldFont = NSFont.monospacedDigitSystemFont(ofSize: 13, weight: .semibold)

        private let valueView: NSTextField = {
            let f = NSTextField(labelWithString: "")
            f.font = InfoRowView.valueFont
            f.textColor = .secondaryLabelColor
            f.alignment = .right
            f.lineBreakMode = .byTruncatingTail
            return f
        }()
        init() {
            super.init(frame: NSRect(x: 0, y: 0, width: 360, height: Self.rowHeight))
            autoresizingMask = [.width]
            addSubview(iconBackground)
            addSubview(iconView)
            addSubview(labelView)
            addSubview(valueView)
        }

        required init?(coder: NSCoder) { fatalError() }

        func set(icon: String, tint: NSColor, label: String, value: NSAttributedString) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 11, weight: .semibold)
            let img = NSImage(systemSymbolName: icon, accessibilityDescription: nil)?
                .withSymbolConfiguration(cfg)
            iconView.image = img
            iconView.contentTintColor = .white
            iconBackground.layer?.backgroundColor = tint.withAlphaComponent(0.85).cgColor
            labelView.stringValue = label
            valueView.attributedStringValue = value
            invalidateIntrinsicContentSize()
            let size = intrinsicContentSize
            setFrameSize(NSSize(width: size.width, height: size.height))
            needsLayout = true
        }

        func set(icon: String, tint: NSColor, label: String, value: String) {
            set(icon: icon, tint: tint, label: label,
                value: NSAttributedString(string: value, attributes: [
                    .font: Self.valueFont,
                    .foregroundColor: NSColor.secondaryLabelColor,
                ]))
        }

        private var labelWidth: CGFloat {
            ceil(labelView.cell?.cellSize.width ?? labelView.intrinsicContentSize.width)
        }
        private var valueWidth: CGFloat {
            ceil(valueView.cell?.cellSize.width ?? valueView.intrinsicContentSize.width)
        }

        override var intrinsicContentSize: NSSize {
            let width = Self.horizontalPadding * 2 + Self.iconSize + Self.iconGap
                + labelWidth + Self.valueGap + valueWidth
            return NSSize(width: width, height: Self.rowHeight)
        }

        override func layout() {
            super.layout()
            let h = bounds.height
            let iconY = (h - Self.iconSize) / 2
            iconBackground.frame = NSRect(
                x: Self.horizontalPadding, y: iconY,
                width: Self.iconSize, height: Self.iconSize)
            iconView.frame = iconBackground.frame.insetBy(dx: 3, dy: 3)

            let labelX = Self.horizontalPadding + Self.iconSize + Self.iconGap
            let valueW = valueWidth
            let valueX = max(labelX + 40, bounds.width - Self.horizontalPadding - valueW)
            let textH: CGFloat = 18
            let textY = (h - textH) / 2
            labelView.frame = NSRect(
                x: labelX, y: textY,
                width: max(0, valueX - labelX - Self.valueGap), height: textH)
            valueView.frame = NSRect(
                x: valueX, y: textY,
                width: bounds.width - Self.horizontalPadding - valueX, height: textH)
        }
    }

    // Alert banner shown above the info rows. Vertical accent stripe on the
    // left, large rounded icon tile, bold tinted title, dimmer subtitle.
    private final class BannerView: NSView {
        private static let bannerHeight: CGFloat = 36
        private static let horizontalPadding: CGFloat = 14
        private static let iconSize: CGFloat = 20
        private static let iconGap: CGFloat = 10

        private let background: NSView = {
            let v = NSView()
            v.wantsLayer = true
            return v
        }()
        private let iconBackground: NSView = {
            let v = NSView()
            v.wantsLayer = true
            v.layer?.cornerRadius = 8
            return v
        }()
        private let iconView: NSImageView = {
            let v = NSImageView()
            v.imageScaling = .scaleProportionallyUpOrDown
            return v
        }()
        private let titleView: NSTextField = {
            let f = NSTextField(labelWithString: "")
            f.lineBreakMode = .byTruncatingTail
            return f
        }()

        init() {
            super.init(frame: NSRect(x: 0, y: 0, width: 360, height: Self.bannerHeight))
            autoresizingMask = [.width]
            addSubview(background)
            addSubview(iconBackground)
            addSubview(iconView)
            addSubview(titleView)
        }

        required init?(coder: NSCoder) { fatalError() }

        func set(tint: NSColor, icon: String, title: String) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
            iconView.image = NSImage(systemSymbolName: icon, accessibilityDescription: nil)?
                .withSymbolConfiguration(cfg)
            iconView.contentTintColor = tint
            iconBackground.layer?.backgroundColor = tint.withAlphaComponent(0.18).cgColor
            background.layer?.backgroundColor = tint.withAlphaComponent(0.08).cgColor
            titleView.attributedStringValue = NSAttributedString(
                string: title,
                attributes: [
                    .font: NSFont.systemFont(ofSize: 13, weight: .bold),
                    .foregroundColor: tint,
                ])
            invalidateIntrinsicContentSize()
            let size = intrinsicContentSize
            setFrameSize(NSSize(width: size.width, height: size.height))
            needsLayout = true
        }

        private var titleWidth: CGFloat {
            ceil(titleView.cell?.cellSize.width ?? titleView.intrinsicContentSize.width)
        }

        override var intrinsicContentSize: NSSize {
            let w = Self.horizontalPadding * 2 + Self.iconSize + Self.iconGap + titleWidth
            return NSSize(width: w, height: Self.bannerHeight)
        }

        override func layout() {
            super.layout()
            background.frame = bounds

            let h = bounds.height
            let iconY = (h - Self.iconSize) / 2
            iconBackground.frame = NSRect(
                x: Self.horizontalPadding, y: iconY,
                width: Self.iconSize, height: Self.iconSize)
            iconView.frame = iconBackground.frame.insetBy(dx: 3, dy: 3)

            let textX = Self.horizontalPadding + Self.iconSize + Self.iconGap
            let textW = max(0, bounds.width - textX - Self.horizontalPadding)
            let titleH: CGFloat = 18
            titleView.frame = NSRect(x: textX, y: (h - titleH) / 2,
                                     width: textW, height: titleH)
        }
    }

    // Empty-state row shown when no adapter is connected. Replaces the
    // info-row stack so the menu isn't cluttered with "not connected" lines.
    private final class EmptyStateView: NSView {
        private static let height: CGFloat = 120
        private let iconView: NSImageView = {
            let v = NSImageView()
            v.imageScaling = .scaleProportionallyUpOrDown
            v.contentTintColor = .tertiaryLabelColor
            let cfg = NSImage.SymbolConfiguration(pointSize: 36, weight: .light)
            v.image = NSImage(systemSymbolName: "powerplug.portrait.slash", accessibilityDescription: nil)?
                .withSymbolConfiguration(cfg)
                ?? NSImage(systemSymbolName: "powerplug.portrait", accessibilityDescription: nil)?
                .withSymbolConfiguration(cfg)
            return v
        }()
        private let labelView: NSTextField = {
            let f = NSTextField(labelWithString: L("No adapter connected"))
            f.font = NSFont.systemFont(ofSize: 13, weight: .medium)
            f.textColor = .secondaryLabelColor
            f.alignment = .center
            return f
        }()

        init() {
            super.init(frame: NSRect(x: 0, y: 0, width: 360, height: Self.height))
            autoresizingMask = [.width]
            addSubview(iconView)
            addSubview(labelView)
        }

        required init?(coder: NSCoder) { fatalError() }

        override var intrinsicContentSize: NSSize {
            NSSize(width: 360, height: Self.height)
        }

        override func layout() {
            super.layout()
            let w = bounds.width
            let h = bounds.height
            let iconSize: CGFloat = 44
            let labelH: CGFloat = 18
            let gap: CGFloat = 10
            let blockH = iconSize + gap + labelH
            let topY = (h - blockH) / 2 + blockH
            iconView.frame = NSRect(x: (w - iconSize) / 2, y: topY - iconSize,
                                    width: iconSize, height: iconSize)
            labelView.frame = NSRect(x: 0, y: topY - iconSize - gap - labelH,
                                     width: w, height: labelH)
        }
    }

    private struct InfoRow {
        let item: NSMenuItem
        let view: InfoRowView

        var isHidden: Bool {
            get { item.isHidden }
            nonmutating set { item.isHidden = newValue }
        }

        func set(icon: String, tint: NSColor, label: String, value: String) {
            view.set(icon: icon, tint: tint, label: label, value: value)
        }

        func set(icon: String, tint: NSColor, label: String, value: NSAttributedString) {
            view.set(icon: icon, tint: tint, label: label, value: value)
        }
    }

    private struct Banner {
        let item: NSMenuItem
        let view: BannerView

        var isHidden: Bool {
            get { item.isHidden }
            nonmutating set { item.isHidden = newValue }
        }

        func set(tint: NSColor, icon: String, title: String) {
            view.set(tint: tint, icon: icon, title: title)
        }
    }

    private func makeInfoRow() -> InfoRow {
        let view = InfoRowView()
        let item = NSMenuItem(title: "", action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.view = view
        return InfoRow(item: item, view: view)
    }

    private func makeBanner() -> Banner {
        let view = BannerView()
        let item = NSMenuItem(title: "", action: nil, keyEquivalent: "")
        item.isEnabled = false
        item.isHidden = true
        item.view = view
        return Banner(item: item, view: view)
    }

    private func formatMinutes(_ minutes: Int) -> String {
        if minutes < 60 { return "\(minutes) min" }
        let h = minutes / 60
        let m = minutes % 60
        return m == 0 ? "\(h) h" : "\(h) h \(m) m"
    }
}

extension AppDelegate: NSTableViewDataSource, NSTableViewDelegate {
    func numberOfRows(in tableView: NSTableView) -> Int {
        switch tableView.identifier?.rawValue {
        case "ports":      return portsRows.count
        case "pdProfiles": return pdProfilesRows.count
        default:           return 0
        }
    }

    func tableView(_ tableView: NSTableView,
                   viewFor tableColumn: NSTableColumn?,
                   row: Int) -> NSView? {
        guard let colId = tableColumn?.identifier.rawValue else { return nil }
        let value = stringValue(table: tableView, column: colId, row: row)
        let cell = NSTextField(labelWithString: value)
        cell.font = NSFont.systemFont(ofSize: NSFont.systemFontSize)
        cell.lineBreakMode = .byTruncatingTail
        cell.isBordered = false
        cell.drawsBackground = false
        return cell
    }

    private func stringValue(table: NSTableView, column: String, row: Int) -> String {
        switch table.identifier?.rawValue {
        case "ports":
            guard row < portsRows.count else { return "" }
            let p = portsRows[row]
            switch column {
            case "active": return p.isActiveCharging ? "⚡" : ""
            case "label":  return portLabel(p, ports: portsRows)
            case "class":  return p.className
            default:       return ""
            }
        case "pdProfiles":
            guard row < pdProfilesRows.count else { return "" }
            let p = pdProfilesRows[row]
            switch column {
            case "active": return p.active ? "⚡" : ""
            case "idx":    return "\(p.index + 1)"
            case "v":      return String(format: "%.1f V", Double(p.mv) / 1000.0)
            case "a":      return String(format: "%.2f A", Double(p.ma) / 1000.0)
            case "w":      return "\(p.watts) W"
            default:       return ""
            }
        default:
            return ""
        }
    }
}


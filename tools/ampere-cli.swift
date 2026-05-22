#!/usr/bin/env swift
//
// ampere-cli — command-line companion to the Ampere menu bar app
//
// Self-contained Swift script. Run directly:
//     swift tools/ampere-cli.swift              # human-readable output
//     swift tools/ampere-cli.swift --json       # JSON, one object per refresh
//     swift tools/ampere-cli.swift --watch      # repeat every 2s
//     swift tools/ampere-cli.swift --watt       # just the wattage, nothing else
//     swift tools/ampere-cli.swift --slow       # exit 0 if slow charger, else 1
//
// Or compile to a binary you can drop into ~/bin:
//     swiftc tools/ampere-cli.swift -o /usr/local/bin/ampere
//
// Reads the same IOKit data Ampere does. No private API.

import Foundation
import IOKit
import IOKit.ps

// MARK: - Data fetch (shared logic with the app)

struct ChargingSnapshot {
    var watts: Int
    var voltageMv: Int?
    var currentMa: Int?
    var tier: Int?
    var isSlowCharger: Bool
    var batteryPercent: Int?
    var isCharging: Bool
    var timeToFullMinutes: Int?
    var timeToEmptyMinutes: Int?
    var powerSource: String   // "AC" | "Battery" | "UPS" | "—"
}

func readSnapshot() -> ChargingSnapshot {
    let adapter = IOPSCopyExternalPowerAdapterDetails()?.takeRetainedValue() as? [String: Any]
    let watts = adapter?[kIOPSPowerAdapterWattsKey] as? Int ?? 0
    let voltageMv = adapter?["AdapterVoltage"] as? Int
    let currentMa = adapter?[kIOPSPowerAdapterCurrentKey] as? Int
    let tier = adapter?["AdapterPowerTier"] as? Int
    let isSlow = (watts > 0 && tier == 1)

    var pct: Int?, charging = false, ttf: Int?, tte: Int?
    var providingSource = "—"

    if let snap = IOPSCopyPowerSourcesInfo()?.takeRetainedValue() {
        let sources = IOPSCopyPowerSourcesList(snap).takeRetainedValue() as Array
        for src in sources {
            if let d = IOPSGetPowerSourceDescription(snap, src).takeUnretainedValue() as? [String: Any],
               (d[kIOPSTypeKey] as? String) == kIOPSInternalBatteryType {
                pct = d[kIOPSCurrentCapacityKey] as? Int
                charging = (d[kIOPSIsChargingKey] as? Bool) ?? false
                if let v = d[kIOPSTimeToFullChargeKey] as? Int, v > 0 { ttf = v }
                if let v = d[kIOPSTimeToEmptyKey] as? Int, v > 0 { tte = v }
                break
            }
        }
        let kind = (IOPSGetProvidingPowerSourceType(snap)?.takeUnretainedValue() as String?) ?? ""
        switch kind {
        case kIOPMACPowerKey:     providingSource = "AC"
        case kIOPMUPSPowerKey:    providingSource = "UPS"
        case kIOPMBatteryPowerKey: providingSource = "Battery"
        default:                  providingSource = "—"
        }
    }

    return ChargingSnapshot(
        watts: watts,
        voltageMv: voltageMv,
        currentMa: currentMa,
        tier: tier,
        isSlowCharger: isSlow,
        batteryPercent: pct,
        isCharging: charging,
        timeToFullMinutes: ttf,
        timeToEmptyMinutes: tte,
        powerSource: providingSource
    )
}

// MARK: - Output

func human(_ s: ChargingSnapshot) -> String {
    var lines: [String] = []
    if s.watts > 0 {
        let v = s.voltageMv.map { String(format: "%.2f V", Double($0) / 1000.0) } ?? "—"
        let a = s.currentMa.map { String(format: "%.2f A", Double($0) / 1000.0) } ?? "—"
        lines.append("⎓ \(s.watts) W  ·  \(v) × \(a)")
    } else {
        lines.append("Not charging")
    }
    if let p = s.batteryPercent {
        var bat = "Battery: \(p)%"
        if let ttf = s.timeToFullMinutes, s.isCharging {
            bat += " (\(ttf / 60)h\(ttf % 60)m to full)"
        } else if let tte = s.timeToEmptyMinutes {
            bat += " (\(tte / 60)h\(tte % 60)m remaining)"
        }
        lines.append(bat)
    }
    lines.append("Power: \(s.powerSource)")
    if s.isSlowCharger {
        lines.append("⚠︎ Slow charger (tier \(s.tier ?? -1))")
    }
    return lines.joined(separator: "\n")
}

func json(_ s: ChargingSnapshot) -> String {
    var dict: [String: Any] = [
        "watts": s.watts,
        "isCharging": s.isCharging,
        "isSlowCharger": s.isSlowCharger,
        "powerSource": s.powerSource,
    ]
    if let v = s.voltageMv { dict["voltageMv"] = v }
    if let a = s.currentMa { dict["currentMa"] = a }
    if let t = s.tier { dict["adapterPowerTier"] = t }
    if let p = s.batteryPercent { dict["batteryPercent"] = p }
    if let m = s.timeToFullMinutes { dict["timeToFullMinutes"] = m }
    if let m = s.timeToEmptyMinutes { dict["timeToEmptyMinutes"] = m }
    let data = try! JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys])
    return String(data: data, encoding: .utf8)!
}

// MARK: - Args

let args = CommandLine.arguments
let asJson = args.contains("--json")
let watch = args.contains("--watch")
let wattOnly = args.contains("--watt") || args.contains("-w")
let slowCheck = args.contains("--slow")

func emit() {
    let s = readSnapshot()
    if slowCheck {
        // Exit-status-only mode for shell scripting.
        exit(s.isSlowCharger ? 0 : 1)
    }
    if wattOnly {
        print(s.watts)
        return
    }
    print(asJson ? json(s) : human(s))
}

if watch {
    while true {
        emit()
        if !asJson { print("") }
        Thread.sleep(forTimeInterval: 2.0)
    }
} else {
    emit()
}

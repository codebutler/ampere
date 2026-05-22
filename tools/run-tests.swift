#!/usr/bin/env swift
//
// Standalone test runner for Ampere's parsing logic. Run with:
//     swift tools/run-tests.swift
// Exits 0 on success, 1 on any failure. Each assertion prints PASS/FAIL.
//
// This duplicates the pure parsing functions from AppDelegate.swift so
// they can be unit-tested without bringing in IOKit / AppKit / the full
// Xcode target. Update in lockstep when you change the corresponding code
// in the app (or extract to a shared Sources/ + Package.swift later).
//

import Foundation

// MARK: - Functions under test (verbatim from AppDelegate.swift)

let SLOW_CHARGER_TIER = 1
let ADAPTER_POWER_TIER_KEY = "AdapterPowerTier"
let ADAPTER_WATTS_KEY = "Watts"            // matches kIOPSPowerAdapterWattsKey
let ADAPTER_CURRENT_KEY = "Current"        // matches kIOPSPowerAdapterCurrentKey
let ADAPTER_VOLTAGE_KEY = "AdapterVoltage"
let USB_HVC_MENU_KEY = "UsbHvcMenu"
let USB_HVC_INDEX_KEY = "UsbHvcHvcIndex"
let PD_MV_KEY = "MaxVoltage"
let PD_MA_KEY = "MaxCurrent"
let CELL_IMBALANCE_WARN_MV = 50

func isSlowCharger(adapter: [String: Any]?) -> Bool {
    let watts = adapter?[ADAPTER_WATTS_KEY] as? Int ?? 0
    let tier = adapter?[ADAPTER_POWER_TIER_KEY] as? Int
    return watts > 0 && tier == SLOW_CHARGER_TIER
}

func decodeManufactureDate(_ value: Any) -> String {
    let raw: UInt64
    switch value {
    case let n as NSNumber: raw = n.uint64Value
    default: return "\(value)"
    }
    let packed = raw & 0xFFFF
    let day = Int(packed & 0x1F)
    let month = Int((packed >> 5) & 0x0F)
    let year = Int((packed >> 9) & 0x7F) + 1980
    if (1...12).contains(month), (1...31).contains(day), year >= 2000, year <= 2099 {
        return String(format: "%04d-%02d-%02d", year, month, day)
    }
    return "\(raw)"
}

struct PDProfileInfo {
    let activeIndex: Int
    let totalProfiles: Int
    let activeMv: Int
    let activeMa: Int
    let maxAdvertisedWatts: Int
}

func decodePDProfile(adapter: [String: Any]?) -> PDProfileInfo? {
    guard let adapter,
          let menu = adapter[USB_HVC_MENU_KEY] as? [[String: Any]],
          !menu.isEmpty,
          let activeIdx = adapter[USB_HVC_INDEX_KEY] as? Int,
          activeIdx >= 0, activeIdx < menu.count else { return nil }
    let profile = menu[activeIdx]
    let mv = profile[PD_MV_KEY] as? Int ?? 0
    let ma = profile[PD_MA_KEY] as? Int ?? 0
    let maxW = menu.compactMap { p -> Int? in
        guard let v = p[PD_MV_KEY] as? Int,
              let a = p[PD_MA_KEY] as? Int else { return nil }
        return (v * a) / 1_000_000
    }.max() ?? 0
    return PDProfileInfo(activeIndex: activeIdx, totalProfiles: menu.count,
                         activeMv: mv, activeMa: ma, maxAdvertisedWatts: maxW)
}

func cellImbalanceMv(cells: [Int]) -> Int? {
    guard cells.count >= 2, let lo = cells.min(), let hi = cells.max() else { return nil }
    return hi - lo
}

func batteryConditionLabel(health: String?, condition: String?) -> String? {
    if let c = condition, !c.isEmpty { return c }
    switch health {
    case "Good": return "Normal"
    case "Fair": return "Service Recommended"
    case "Poor": return "Replace Soon"
    case let other?: return other
    case nil: return nil
    }
}

// MARK: - Test harness

var passed = 0
var failed = 0

func expect<T: Equatable>(_ actual: T, _ expected: T, _ label: String,
                          file: StaticString = #file, line: UInt = #line) {
    if actual == expected {
        print("✅ \(label)")
        passed += 1
    } else {
        print("❌ \(label)")
        print("   expected: \(expected)")
        print("   actual:   \(actual)")
        print("   at \(file):\(line)")
        failed += 1
    }
}

// MARK: - Tests

print("Running Ampere parsing tests…\n")

// Slow charger detection
do {
    let slow: [String: Any] = ["Watts": 20, "AdapterPowerTier": 1]
    let fast: [String: Any] = ["Watts": 96, "AdapterPowerTier": 2]
    let unknown: [String: Any] = ["Watts": 96]
    let unplugged: [String: Any] = ["Watts": 0, "AdapterPowerTier": 1]   // weird but possible
    expect(isSlowCharger(adapter: slow), true, "tier 1 + watts > 0 → slow")
    expect(isSlowCharger(adapter: fast), false, "tier 2 → not slow")
    expect(isSlowCharger(adapter: unknown), false, "no tier key → not slow")
    expect(isSlowCharger(adapter: unplugged), false, "watts == 0 → never slow (even tier 1)")
    expect(isSlowCharger(adapter: nil), false, "nil dict → not slow")
}

// Manufacture date decode (SBS-packed 16-bit)
do {
    //  bits: 7-bit year (since 1980) | 4-bit month | 5-bit day
    //  2025-03-15 → year=45 (101101), month=3 (0011), day=15 (01111)
    //  = 101101 0011 01111 = 0x5A6F
    let packed: UInt64 = (45 << 9) | (3 << 5) | 15
    expect(decodeManufactureDate(NSNumber(value: packed)), "2025-03-15",
           "manufacture date 2025-03-15")
    // Garbage: year out of range → return raw string
    let bad: UInt64 = 0
    expect(decodeManufactureDate(NSNumber(value: bad)), "0", "zero packed → raw string")
}

// PD profile decoding
do {
    let menu: [[String: Any]] = [
        ["MaxVoltage": 5000,  "MaxCurrent": 3000],   // 15W
        ["MaxVoltage": 9000,  "MaxCurrent": 3000],   // 27W
        ["MaxVoltage": 15000, "MaxCurrent": 3000],   // 45W
        ["MaxVoltage": 20000, "MaxCurrent": 4850],   // 97W
    ]
    let active: [String: Any] = ["UsbHvcMenu": menu, "UsbHvcHvcIndex": 3]
    let profile = decodePDProfile(adapter: active)!
    expect(profile.activeIndex, 3, "PD active index")
    expect(profile.totalProfiles, 4, "PD total profiles")
    expect(profile.activeMv, 20000, "PD active MV")
    expect(profile.activeMa, 4850, "PD active MA")
    expect(profile.maxAdvertisedWatts, 97, "PD max advertised W")

    // Active index out of range → nil
    let bad: [String: Any] = ["UsbHvcMenu": menu, "UsbHvcHvcIndex": 99]
    expect(decodePDProfile(adapter: bad) == nil, true, "out-of-range active index → nil")

    expect(decodePDProfile(adapter: nil) == nil, true, "nil adapter → nil profile")
    expect(decodePDProfile(adapter: ["UsbHvcMenu": []]) == nil, true, "empty menu → nil")
}

// Cell imbalance
do {
    expect(cellImbalanceMv(cells: [4312, 4311, 4310]), 2, "tightly balanced cells")
    expect(cellImbalanceMv(cells: [4400, 4300, 4200]), 200, "200 mV imbalance")
    expect(cellImbalanceMv(cells: [4312]), nil, "single cell → nil")
    expect(cellImbalanceMv(cells: []), nil, "empty cells → nil")
}

// Battery condition label
do {
    expect(batteryConditionLabel(health: "Good", condition: nil), "Normal", "Good → Normal")
    expect(batteryConditionLabel(health: "Fair", condition: nil), "Service Recommended",
           "Fair → Service Recommended")
    expect(batteryConditionLabel(health: "Poor", condition: nil), "Replace Soon", "Poor → Replace Soon")
    expect(batteryConditionLabel(health: nil, condition: "Normal"), "Normal",
           "explicit condition overrides health")
    expect(batteryConditionLabel(health: nil, condition: nil), nil, "no input → nil")
}

print("\n\(passed) passed, \(failed) failed")
exit(failed == 0 ? 0 : 1)

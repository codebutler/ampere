# Ampere

A macOS menu bar app that gives you the full charging picture — wattage, voltage, current, the USB-PD profile your adapter negotiated, the tier macOS itself has classified it as, real-time efficiency, per-cell battery voltage, cycle count, and warnings when your adapter is too weak. Built to be a complete replacement for the system Battery menu, not something you run alongside it.

USB-C and MagSafe charging is mostly opaque. Apple's Battery menu shows you a percentage and "Power Source: Power Adapter." Ampere shows you what your Mac actually negotiated with the adapter, what's limiting you if anything is, and whether the system's hidden internal classification has flagged your charger as slow.

## Why "built on reverse-engineering" matters

Most macOS battery / charger menu bar apps wrap public IOKit APIs and add some heuristics. Ampere is built differently: the slow-charger detection, the 60-second debounce, the USB-PD profile decoding, the per-cell voltage thresholds, the battery serial encoding — these come from disassembling Apple's own power-management code (`PerfPowerServices`, `PowerlogLiteOperators`, `AppleSmartBattery`).

Concrete examples:
- **Slow-charger flag**: Apple computes this in `-[PLBatteryAgent slowChargerIsDebounced]` inside `PowerlogLiteOperators` as `[adapterPowerTier isEqualToNumber:@1]`. Ampere reads the same `AdapterDetails["AdapterPowerTier"]` value the system does — same source the Battery menu uses. No guessing thresholds from advertised wattage.
- **60-second debounce**: surfaced from `fmov d0, #60.0` in the disassembly of `startSlowChargerDebounce`. Ampere reads the raw tier immediately (no debounce) AND subscribes to `com.apple.PerfPowerServices.slowChargerUpdatedNotification` for the debounced flip — both states are available.
- **USB-PD profile decode**: the `UsbHvcMenu` / `UsbHvcHvcIndex` keys aren't in any public IOKit header. Documented by reading the kernel's adapter dictionary directly.
- **Battery cell voltages, manufacture date, chemistry ID, port firmware versions**: all surface from IOReg keys nobody has documented publicly. Ampere ships with a Debug submenu showing them, raw and decoded.

The disassembly work happened against macOS 26 (Tahoe) and the findings are documented inline in `Ampere/AppDelegate.swift` next to the keys they reference.

## What you see

```
Battery: 78% — 23 min to full
Power: AC
Adapter: ⎓ 20.00 V, 4.85 A (97 W)
USB-PD: profile 4 of 4 (20 V / 4.85 A, 97 W max)
USB-PD spec: PD 3.0
Charging speed: +14.3 %/hr
Efficiency: 96.8% (35.8 W in → 1.1 W loss)
Session: Charging for 23 min, +12%, 3.4 Wh, peak 97 W
Health: 22.7°C, 134 cycles, 100% health
──
⚠︎ Slow Charger                                   (auto-hides when adapter is fine)
⚠︎ Drawing from battery — adapter underpowered   (when system has switched to battery despite AC)
⚠︎ Cell voltage imbalance: 67 mV                   (when cells diverge — early degradation signal)
Charging on hold (Optimized Battery Charging)    (when OBC is pausing at ~80%)
Low Power Mode: on                                (when LPM enabled)
──
Today: 18.4 Wh   ·   7-day: 124 Wh
Lifetime: 64h plugged / 28h unplugged (70%) · peak 97 W
Cost @ $0.180/kWh: today $0.003 · 7-day $0.022     (optional, when rate set)
──
Open Battery Settings…
Launch Ampere at Login                            (toggle)
Low Power Mode (off — click to enable)            (admin auth prompt on toggle)
Notify on slow charger / fully charged / unplug   (toggleable)
Recent plug events                                (submenu, last 25)
Known adapters                                    (submenu, per-adapter history)
All ports                                         (submenu, USB-C + MagSafe enumeration)
Apps using significant energy                     (submenu, top-15 by CPU + wakeups)
Set electricity cost…                             (per-kWh rate for cost line)
Debug                                             (submenu, decoded + raw IOReg dump, SMC sensors, copy-as-JSON)
Open Inspector Window                             (separate window, full IOReg)
──
About Ampere
Quit Ampere
```

Menu bar text adapts: wattage in white when charging cleanly, orange when the system has flagged your charger as slow tier, red when you're actively draining despite an adapter being plugged in. Battery % shown when on battery.

## Compatibility

Apple Silicon and Intel portable Macs running **macOS 12 Monterey** or newer. Designed for USB-C / MagSafe 3 (Apple Silicon); also runs on older MagSafe 1/2 Macs where some readings (USB-PD profile, port firmware) are absent.

## Building

Open `Ampere.xcodeproj` in Xcode, set the Signing team under the Ampere target (or use "Sign to Run Locally" for personal builds), then Run. The app runs as an `LSUIElement` — no Dock icon, menu bar only.

## Sandbox + entitlements

**Not** App-sandboxed. Ampere ships as a Developer-ID-signed app distributed outside the Mac App Store, and intentionally runs without the sandbox so it can:

- Read per-process energy via `proc_pid_rusage` (the "Apps using significant energy" feature)
- Open the AppleSMC IOService for instantaneous battery amperage + cell temperatures
- Toggle Low Power Mode via an admin-authenticated `pmset` shell-out
- Allow direct AppleScript / Shortcuts / CLI integration without an IPC layer

Hardened Runtime stays on (required for notarization). **No network access of any kind** — Ampere does not have a `URLSession`, does not make outbound connections, and does not require `com.apple.security.network.client`. Everything on screen comes from IOKit and Mach calls against the local kernel.

If you want a sandboxed App Store build, add `com.apple.security.app-sandbox` back to `Ampere/Ampere.entitlements`. The energy / SMC / LPM features auto-detect the sandbox at runtime and degrade to honest "unavailable" UI rather than failing silently. Everything else (battery %, wattage, adapter info, USB-PD profile, port enumeration, IOReg debug, notifications, launch-at-login, AppleScript, Shortcuts) keeps working.

## Automation surfaces

Three ways to talk to Ampere from other tools:

1. **Shortcuts.app** — built-in intents: "Get charging wattage", "Get battery percent", "Is slow charger?", "Get power source".
2. **AppleScript** — `tell application "Ampere" to get wattage` (also `battery percent`, `is slow charger`, `power source`).
3. **CLI** — `swift tools/ampere-cli.swift --json` (or compile to a binary; supports `--watch`, `--watt`, `--slow` for exit-status scripting). Same IOPS reads as the app.

For plug/unplug event hooks (run arbitrary shell scripts when the charger is connected/disconnected), see `docs/HOOKS.md` — install a user LaunchAgent that watches Ampere's activity log.

## Data Ampere stores

Under `~/Library/Application Support/Ampere/`:
- `lifetime.json` — total seconds plugged in vs unplugged, peak wattage ever observed
- `daily-energy.json` — daily Wh delivered, 90-day rolling history
- `plug-events.json` — last 100 plug/unplug events with adapter info
- `adapters.json` — per-adapter accumulated session count and lifetime Wh
- `activity.log` — rolling event log, 1 MB cap with single backup

Nothing leaves your Mac. Ampere makes no network connections.

## Tests

`swift tools/run-tests.swift` runs the parsing-logic test suite — slow-charger classification, USB-PD profile decoding, manufacture-date decoding, cell imbalance, battery condition mapping. CI runs this on every push (`.github/workflows/ci.yml`).

## Credits

This project began as a fork of [WhatWatt](https://github.com/SomeInterestingUserName/WhatWatt) by Jiawei Chen, used as a reference for the initial menu bar wattage display. Ampere has since been rewritten and substantially extended — the reverse-engineering, Battery-menu-replacement design, persistent statistics, and charging diagnostics are new.

Maintained by [@codebutler](https://github.com/codebutler).

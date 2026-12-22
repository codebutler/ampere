# Ampere

A macOS menu bar app for live USB-C and MagSafe charging diagnostics.

<p align="center">
  <img src="docs/screenshot.png" alt="Ampere in the macOS menu bar" width="494">
</p>

macOS's Battery menu only tells you a percentage and whether an adapter is connected. Ampere sits alongside it to show what your Mac actually negotiated with the charger — wattage, voltage, current, active port, USB-PD profile, conversion efficiency, and whether macOS has flagged the adapter as a slow charger.

## Features

- **Menu bar readout** — shows live wattage when plugged in, turns orange if macOS flags the adapter as slow, red if the battery is draining despite AC (or at ≤ 10%), and drops to a minimal icon when on battery.
- **Charger & port telemetry** — negotiated voltage, current, and wattage; active physical port (`MagSafe 3`, `USB-C (Port 3)`, etc.); USB-PD spec revision (1.0–3.1 EPR) and profile headroom; real-time wall-in vs. adapter loss efficiency; and USB power draw while on battery.
- **Contextual alerts** — surfaces banners only when relevant: slow/fast charger, draining on AC, cell voltage imbalance, and Optimized Battery Charging hold.
- **Debug window** (*About Ampere → Debug…*) — raw IORegistry JSON inspector, decoded battery/adapter/SMC summary (per-cell voltages, temperatures, manufacture date, SMC `D0pt`–`D3pt` power tiers), port list, and full USB-PD profile table.
- **Customizable menu bar text** — override the status bar format with `defaults write com.codebutler.Ampere Ampere.menuBarTemplate '${watts}W ${volts}V'`.

## How it works

Rather than guessing charger quality from wattage thresholds, Ampere reads the same kernel and system signals macOS itself uses:

- **Slow-charger detection** reads `AdapterDetails["AdapterPowerTier"]` (where `1` is the exact condition `PowerlogLiteOperators` checks in `-[PLBatteryAgent slowChargerIsDebounced]`) and subscribes to `com.apple.PerfPowerServices.slowChargerUpdatedNotification` for the 60-second debounced transition.
- **USB-PD profiles & ports** are decoded directly from `AppleSmartBattery`'s `UsbHvcMenu`, `UsbHvcHvcIndex`, `FedDetails`, and `PortControllerInfo` dictionaries.
- **Per-port SMC tiers & sensors** are read via `AppleSMC` (`D0pt`–`D3pt`, cell telemetry) for the Debug window.

The reverse-engineering notes and IORegistry key reference live in [docs/RE_NOTES.md](docs/RE_NOTES.md), [docs/adapter-power-tier-re.md](docs/adapter-power-tier-re.md), and [docs/IOREG_KEYS.md](docs/IOREG_KEYS.md).

## Automation

- **Shortcuts.app** — built-in actions: *Get charging wattage*, *Get battery percent*, *Is slow charger?*, and *Get power source*.
- **AppleScript** — `tell application "Ampere" to get wattage` (also `battery percent`, `is slow charger`, and `power source`).
- **CLI** — `swift tools/ampere-cli.swift` supports `--json`, `--watch`, `--watt`, and `--slow` (exit status 0/1 for scripts), or compile it with `swiftc`.

## Building

Requires macOS 12 Monterey or newer (Apple Silicon or Intel; USB-PD and port-controller fields require USB-C / MagSafe 3 Macs).

Open `Ampere.xcodeproj` in Xcode, choose a signing team (or **Sign to Run Locally**), and run. Or build from the terminal:

```bash
xcodebuild -project Ampere.xcodeproj -scheme Ampere -configuration Debug \
  -destination 'platform=macOS' CODE_SIGN_IDENTITY="-" CODE_SIGNING_REQUIRED=NO build
```

Ampere runs as an `LSUIElement` (menu bar only, no Dock icon) with Hardened Runtime enabled and App Sandbox disabled so it can open `AppleSMC` and expose direct scripting. It makes no network connections and collects no telemetry. If you add `com.apple.security.app-sandbox` back to `Ampere/Ampere.entitlements`, SMC reads degrade gracefully and all IOKit/IORegistry features continue to work.

For Developer ID signing, notarization, and release packaging, see [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md).

## Tests

```bash
swift tools/run-tests.swift
```

## Credits & License

Originally inspired by [WhatWatt](https://github.com/SomeInterestingUserName/WhatWatt) by Jiawei Chen. Rewritten and maintained by [@codebutler](https://github.com/codebutler).

Released under the [MIT License](LICENSE).

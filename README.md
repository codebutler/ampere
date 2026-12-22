# Ampere

A macOS menu bar utility that complements the system Battery menu with live charger and power diagnostics — negotiated wattage, voltage, current, active port, USB-PD profile & spec revision, real-time adapter efficiency, and macOS's internal slow-charger classification.

<p align="center">
  <img src="docs/screenshot.png" alt="Ampere in the macOS menu bar" width="494">
</p>

USB-C and MagSafe charging is mostly opaque. Apple's Battery menu tells you a percentage and "Power Source: Power Adapter." Ampere shows what your Mac actually negotiated with the charger, which port is carrying power, how much energy is lost in conversion, and when macOS's internal power-tier check has flagged your adapter as slow.

## Why "built on reverse-engineering" matters

Most macOS battery and charger menu bar apps wrap public IOKit APIs and guess thresholds from wattage. Ampere reads the same internal signals macOS uses — grounded in disassembling Apple's power-management stack (`PerfPowerServices`, `PowerlogLiteOperators`, `AppleSmartBatteryManager`):

- **Slow-charger flag**: Apple computes this in `-[PLBatteryAgent slowChargerIsDebounced]` inside `PowerlogLiteOperators` as `[adapterPowerTier isEqualToNumber:@1]`. Ampere reads the exact same `AdapterDetails["AdapterPowerTier"]` value the system does — no hardcoded wattage heuristics.
- **60-second debounce**: surfaced from `fmov d0, #60.0` in `startSlowChargerDebounce`. Ampere reads the raw tier immediately AND subscribes to `com.apple.PerfPowerServices.slowChargerUpdatedNotification` for the debounced system transition.
- **USB-PD profile decode**: `UsbHvcMenu`, `UsbHvcHvcIndex`, and `FedDetails` aren't in any public IOKit header. Ampere reads the kernel's adapter and port dictionaries directly to show the active profile, adapter max wattage, and USB-PD spec revision (1.0 through 3.1 EPR).
- **Hardware & SMC diagnostics**: battery cell voltages, manufacture date, chemistry ID, port controller firmware, and per-port SMC power-tier bytes (`D0pt`–`D3pt`) are surfaced in the tabbed Debug window.

See [docs/RE_NOTES.md](docs/RE_NOTES.md), [docs/adapter-power-tier-re.md](docs/adapter-power-tier-re.md), and [docs/IOREG_KEYS.md](docs/IOREG_KEYS.md) for the full technical writeups.

## What you see

- **Menu bar**: plug icon + live wattage (e.g. `100 W`) when plugged in; orange when macOS flags the adapter as slow tier; red when actively draining despite AC or at ≤ 10% battery; minimal outline icon only when on battery. Power users can customize the format via `defaults write com.codebutler.Ampere Ampere.menuBarTemplate '${watts}W ${volts}V'`.
- **Live telemetry rows**:
  - **Drawing** — negotiated voltage, current, and wattage (e.g. `⎓ 20.0 V, 5.00 A (100 W)`)
  - **Connected via** — active physical port (`MagSafe 3`, `USB-C (Port 3)`, etc.)
  - **USB-PD** — negotiated spec revision and active profile vs. adapter max wattage
  - **Efficiency** — live wall power in, adapter/regulator loss, and efficiency percentage
  - **USB draw** — shown when drawing power while on battery
- **Contextual banners** (shown only when relevant):
  - Slow Charger / Fast Charger
  - Drawing from battery — adapter underpowered
  - Cell voltage imbalance (early battery degradation signal)
  - Charging on hold (Optimized Battery Charging)
- **Debug window** (*About Ampere → Debug…*): tabbed **Inspector** (raw IOReg JSON), **Debug** (decoded battery/adapter/SMC summary), **Ports**, and **PD profiles** views.

## Compatibility

Apple Silicon and Intel portable Macs running **macOS 12 Monterey** or newer. Designed for USB-C and MagSafe 3 on Apple Silicon; also runs on older MagSafe 1/2 Macs where USB-PD profile and port-controller fields are absent.

## Building

Open `Ampere.xcodeproj` in Xcode, pick your signing team under the `Ampere` target (or **Sign to Run Locally** for personal builds), and run. Ampere is an `LSUIElement` app — menu bar only, no Dock icon.

From the command line:

```bash
xcodebuild -project Ampere.xcodeproj -scheme Ampere -configuration Debug \
  -destination 'platform=macOS' CODE_SIGN_IDENTITY="-" CODE_SIGNING_REQUIRED=NO build
```

For Developer ID signing, notarization, and release packaging, see [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md).

## Sandbox & privacy

Ampere is **not** App-sandboxed (Hardened Runtime stays on for Developer ID notarization) so it can:

- Open the `AppleSMC` IOService for instantaneous SMC readings and per-port power-tier bytes (`D0pt`–`D3pt`)
- Expose direct AppleScript and Shortcuts integration without a separate IPC helper

**No network access of any kind** — Ampere does not use `URLSession`, makes zero outbound connections, and collects no analytics. Everything comes directly from local IOKit, SMC, and Darwin notification APIs.

If you want a sandboxed build, add `com.apple.security.app-sandbox` to `Ampere/Ampere.entitlements`. SMC reads degrade gracefully when sandboxed while all IOKit/IOReg telemetry continues to work.

## Automation surfaces

1. **Shortcuts.app** — built-in intents: *Get charging wattage*, *Get battery percent*, *Is slow charger?*, and *Get power source*.
2. **AppleScript** — `tell application "Ampere" to get wattage` (also `battery percent`, `is slow charger`, `power source`).
3. **CLI** — `swift tools/ampere-cli.swift` (supports `--json`, `--watch`, `--watt`, and `--slow` for exit-status scripting; can also be compiled with `swiftc`).

## Tests

```bash
swift tools/run-tests.swift
```

Runs the parsing test suite (slow-charger classification, USB-PD profile decoding, manufacture-date decoding, cell voltage imbalance, and battery condition mapping). CI runs these alongside Swift type-checking, plist linting, and Debug/Release builds (`.github/workflows/ci.yml`).

## Credits & License

Originally inspired by [WhatWatt](https://github.com/SomeInterestingUserName/WhatWatt) by Jiawei Chen, used as a reference for the initial menu bar wattage display. Rewritten and extended by [@codebutler](https://github.com/codebutler).

Released under the [MIT License](LICENSE).

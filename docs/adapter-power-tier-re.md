# Apple Silicon `AdapterPowerTier` — Reverse-Engineering Notes

A self-contained writeup of everything reverse-engineered about the
`AdapterPowerTier` IOReg property on Apple Silicon Macs, what's known
vs. unknown, and open follow-up paths.

---

## TL;DR

`AdapterPowerTier` is a single byte the macOS kernel publishes in IO
Registry under each connected adapter, used by macOS to surface the
"Slow Charger" warning. We proved by binary RE that:

- Apple's userspace code recognizes **exactly one tier value: `1` = slow.**
  Nothing in any shipped Apple framework or daemon checks for any
  other value.
- The kernel kext `AppleSmartBatteryManager` is a **passthrough** — it
  reads SMC key `D{N}pt` (one per port) and republishes the byte as
  the IOReg property without interpretation.
- The actual classification logic — what makes the SMC return 1 vs 2
  vs 3 vs … — lives in the **SoC's SMC subsystem firmware**, which on
  Apple Silicon does not ship as a separable artifact in any IPSW
  component we've been able to find. It's almost certainly in mask
  ROM / hardware on the SoC die.
- No prior public RE of this specific chain exists; even the
  Asahi Linux project (the most extensive public Apple Silicon RE
  effort) has not surfaced these keys.

The practical path forward is **empirical**: read the per-port SMC
bytes directly across many adapter types and conditions, build a
real-world tier-value → meaning table.

Ampere already has the SMC reader code and shows `D0pt..D3pt` in its
Debug window. Wiring a per-event logger is a straightforward next step
for gathering empirical multi-charger data.

---

## Hardware / software context

- Machine: `Mac16,6` (modern Apple Silicon, ARM64e)
- OS: macOS 26.4, build 25E246
- Kernel collection: `/private/var/db/KernelExtensionManagement/KernelCollections/BootKernelCollection.kc` (arm64e). Note the file at `/System/Library/KernelCollections/BootKernelExtensions.kc` is *x86_64* (a stub) — easy gotcha.
- Tools used: Ghidra 12.1 (`brew install --cask ghidra`), `ipsw` (`brew install blacktop/tap/ipsw`), standard macOS dev tools (`otool`, `lipo`, `nm`, `strings`, `xxd`, `file`).
- Analyzed binaries in Ghidra: `PowerlogLiteOperators`, `PowerlogHelperdOperators`, and `AppleSmartBatteryManager.kext`.

---

## The full data chain (confirmed)

```
┌────────────────────────────────────────────────────────────────┐
│ SoC SMC subsystem (silicon / mask-ROM firmware — INACCESSIBLE) │
│   • observes USB-PD negotiation, voltage, current, cable info  │
│   • computes a 1-byte "tier" per port                          │
│   • exposes via SMC keys "D0pt", "D1pt", "D2pt", "D3pt"        │
│     (where N is the port index)                                │
└────────────────────────┬───────────────────────────────────────┘
                         │ smcReadKey via private MMIO bus
                         ▼
┌────────────────────────────────────────────────────────────────┐
│ AppleSMC.kext (kernel driver)                                  │
│   • generic SMC key↔userspace bridge                           │
│   • has error string "(AppleSMCChargerUtil): Read D%dPt key    │
│     failed dock:%d! ret:%s"                                    │
│   • exposes keys via SMCConnect IOConnect interface            │
└────────────────────────┬───────────────────────────────────────┘
                         │
                         ▼
┌────────────────────────────────────────────────────────────────┐
│ AppleSmartBatteryManager.kext                                  │
│   AppleSmartBattery::copySMCAdapterInfo(uint8_t port):         │
│     smcReadKey(port*0x10000 + 0x44307074, 1, &val);            │
│     // 0x44307074 = ASCII "D0pt"  (D, 0, p, t)                 │
│     // port*0x10000 increments the digit: D0pt, D1pt, D2pt…    │
│     setProperty("AdapterPowerTier", uint8_to_NSNumber(val));   │
└────────────────────────┬───────────────────────────────────────┘
                         │ IOServiceMatching("AppleSmartBattery")
                         │   → IORegistryEntryCreateCFProperties
                         │     → adapterDetails["AdapterPowerTier"]
                         ▼
┌────────────────────────────────────────────────────────────────┐
│ IOPSCopyExternalPowerAdapterDetails (public API)               │
│   Returns the AppleSmartBattery property dict, which contains  │
│   the per-active-port AdapterPowerTier value as an NSNumber.   │
└────────────────────────┬───────────────────────────────────────┘
                         │
        ┌────────────────┴───────────────────┐
        ▼                                    ▼
┌──────────────────────────┐    ┌──────────────────────────────┐
│ PowerlogLiteOperators    │    │ PowerlogHelperdOperators     │
│   .framework             │    │   .framework                 │
│ (dyld shared cache)      │    │ (clone of PowerlogLite)      │
│                          │    │                              │
│ +[PLBatteryAgent          │    │ Same selectors, same logic. │
│   getAdapterPowerTier]   │    │                              │
│   reads property → tier  │    └──────────────────────────────┘
│                          │
│ -[PLBatteryAgent         │
│   slowChargerIsDebounced]│
│   tier = [self getAdapterPowerTier];
│   isSlow = [tier isEqualToNumber:@1];   ← THE ONLY COMPARISON
│   [self setIsSlowCharger:isSlow];
│   [self updateAndNotifySlowChargerState];
│     → notify_post(
│         "com.apple.PerfPowerServices.slowChargerUpdatedNotification")
└──────────────────────────┘
                          │
                          ▼
┌────────────────────────────────────────────────────────────────┐
│ macOS UI surfaces "Slow Charger" only when tier == 1.          │
│ Tier values 0, 2, 3, ≥4 produce no system-side differentiation.│
└────────────────────────────────────────────────────────────────┘
```

---

## Reverse-engineering steps reproduced (recipe)

### 1. AppleSmartBatteryManager kext

```bash
# Get the arm64 kernel collection (the file under /System/Library/
# KernelCollections is x86_64-only on this Mac — wrong arch).
KC=/private/var/db/KernelExtensionManagement/KernelCollections/BootKernelCollection.kc
ipsw kernel extract "$KC" com.apple.driver.AppleSmartBatteryManager \
  --imports -o /tmp/re/kexts
# Verify arm64e: file /tmp/re/kexts/com.apple.driver.AppleSmartBatteryManager
```

Function of interest: `AppleSmartBattery::copySMCAdapterInfo(uint8_t)`. Address in our build was `0xfffffe0009ac1eec` (will shift between OS versions). String it references inside: `"Port:%d power tier: %d"` and `"Failed to read power tier (%#x)=%s"`. The SMC-key construction `iVar3 + 0x44307074` is the decisive line — that's how we proved the key is `D{N}pt`.

Static guard `copySMCAdapterInfo(unsigned_char)::adapterPowerTierSupported` is set to 1 when the SMC returns error 0x84 ("key not present"), so the kext gracefully no-ops on hardware that doesn't expose the keys.

### 2. PowerlogLiteOperators (the consumer)

The framework lives only in the dyld shared cache. Extract with ipsw:

```bash
DSC=/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e
ipsw dyld extract "$DSC" PowerlogLiteOperators \
  --objc --slide --stubs -o /tmp/re/dsc
```

Key functions (addresses from our build, will shift per OS version):

| Symbol | Addr | What it does |
|---|---|---|
| `+[PLBatteryAgent getAdapterPowerTier]` | 0x1c5ac60c4 | `IORegistryEntryCreateCFProperty(AppleSmartBattery, "AdapterDetails")["AdapterPowerTier"]` |
| `-[PLBatteryAgent slowChargerIsDebounced]` | 0x1c5ac6548 | Calls `getAdapterPowerTier`, compares against `@1`, updates `isSlowCharger`, posts notification |
| `-[PLBatteryAgent updateAndNotifySlowChargerState]` | 0x1c5ac6348 | `notify_set_state` + `notify_post("com.apple.PerfPowerServices.slowChargerUpdatedNotification")` |
| `-[PLBatteryAgent startSlowChargerDebounce]` | 0x1c5ac639c | Schedules NSTimer for debounced slow-charger evaluation |
| `_objc_msgSend$getAdapterPowerTier` | 0x1c5c3e280 | dispatch stub |
| `_objc_msgSend$isEqualToNumber:` | 0x1c5c40ca0 | dispatch stub |
| Constant NSNumber `@1` | 0x1f3397860 | The single comparand. Bytes: `isa(0x1ec329fc0)` + `meta(0x1c5bc88bc)` + `val(0x0000000000000001)` |

The decisive disassembly inside `slowChargerIsDebounced`:

```
1c5ac6578  bl   0x1c5c3e280            ; objc_msgSend$getAdapterPowerTier → x0 = tier
1c5ac6584  mov  x19, x0                 ; save tier
1c5ac6588  adrp x2, 0x1f3397000
1c5ac658c  add  x2, x2, #0x860          ; x2 = &constantNSNumber{1}
1c5ac6590  bl   0x1c5c40ca0             ; objc_msgSend$isEqualToNumber: → x0 = BOOL
1c5ac6594  mov  x2, x0                  ; pass BOOL...
1c5ac6598  mov  x0, x20
1c5ac659c  bl   0x1c5c4a1a0             ; ...to setIsSlowCharger:
```

`PowerlogHelperdOperators` is a clone of `PowerlogLiteOperators` (same symbols, equivalent code at addresses around `0x262...`). Same logic, no different comparisons. `PowerlogCore` has the literal string `"AdapterPowerTier"` only as a CFString constant shared with the others — no comparison logic of its own.

### 3. Ghidra headless automation tips

Useful Ghidra headless invocation pattern for scripting `PowerlogLiteOperators` and `AppleSmartBatteryManager`:

```bash
HEADLESS=/opt/homebrew/Cellar/ghidra/12.1/libexec/support/analyzeHeadless
$HEADLESS ~/ghidra-tier-proj plo \
  -process PowerlogLiteOperators -noanalysis \
  -postScript DumpTier.java -scriptPath /tmp/re
# Multi-line script output goes through Ghidra's logger, not stdout.
```

Ghidra 12 dropped Jython; use Java scripts (`.java`) or PyGhidra (`pyghidraRun -H ...`). Plain `.py` files require the `#@runtime PyGhidra` annotation AND launching via pyghidraRun.

### 4. Firmware extraction exhaustively attempted

Source: `/System/Volumes/Preboot/<GUID>/restore-staged/Firmware/` — the on-disk staging dir contains every firmware blob the system installs during the boot-firmware-update process. We extracted and grepped each blob for the SMC key (as 4-byte ASCII in either endianness: `44307074` BE = `74703044` LE for `D0pt`):

| Blob set | Result |
|---|---|
| `AOP/aopfw-mac{13,14,15,16,17}{g,j,s}aop.RELEASE.im4p` (every AOP variant Apple ships) | No D{N}pt, no AdapterPowerTier |
| `AOP2/aop2fw-*.im4p` | No |
| `all_flash/iBoot.{j704,j813,j815}.RELEASE.im4p` (decompressed; magic `1f 21 1c d5` = arm64 `pacibsp`) | No |
| `all_flash/iBootData.*.RELEASE.im4p` (60+ variants) | No |
| `sptm.{t6020,t6050,t8112,t8122,t8132,t8140,t8142}.release.im4p` (Secure Page Table Monitor) | No |
| `txm.macosx.release.im4p` (Trusted Exception Monitor) | No |
| `SmartIOFirmware_ASCv{4,5,6,7}.im4p` (~1.15 MB each, despite the suggestive name, no SMC keys) | No |
| `agx/`, `ane/`, `ave/`, `dcp/`, `image4/`, `isp_bni/` subdirs | No |
| `*_MtpFirmware.im4p`, `*_Multitouch.im4p`, `*_InputDevice.im4p` (touch hardware) | Only false positives |
| `BootKernelCollection.kc` (the kernel itself) | "AdapterPowerTier" appears 3× as a property name string, but `D{N}pt` does not appear as a literal — the kext computes the key at runtime from `port*0x10000 + 0x44307074` |

Tooling check:
```bash
ipsw img4 im4p extract "$blob" -o "$out"  # strips IMG4 wrapper
file "$out"                                # confirm arm64e Mach-O / raw
python3 -c "d=open('$out','rb').read(); print(d.count(bytes.fromhex('44307074')))"
```

### 5. Userspace consumer sweep

```bash
# Standalone binaries on disk
for d in /usr/libexec /usr/sbin /usr/bin /sbin /System/Library/CoreServices; do
  find "$d" -type f -perm +111 2>/dev/null
done | xargs -I{} sh -c 'grep -aqF AdapterPowerTier "{}" && echo HIT: {}'
# Result: only PerfPowerServices, which itself imports the literal from PowerlogLite/Core via dyld.

# dyld shared cache via ipsw's fast string search
ipsw dyld str "$DSC" "AdapterPowerTier"
# Result: PowerlogCore (1), PowerlogLiteOperators (4), PowerlogHelperdOperators (3),
#         and ObjC selector-table mirrors in libobjc.A.dylib + ANECompiler (artifacts of
#         the frameworks being linked there).

# Asahi Linux macsmc-power driver (most thorough public RE of Apple Silicon SMC):
curl -sL https://raw.githubusercontent.com/AsahiLinux/linux/asahi/drivers/power/supply/macsmc-power.c
grep -E 'tier|D[0-9]pt|AdapterPower|slowCharger' macsmc-power.c
# Result: empty. Asahi has not surfaced these keys.
```

---

## Empirically observed SMC keys (for context)

From Asahi Linux's macsmc-power driver — confirmed real keys the SoC SMC responds to:

| Key | Type | Meaning |
|---|---|---|
| `AC-i` | uint64 / flag | Adapter info bitfield |
| `AC-n` | string | Adapter name |
| `CHNC` | uint64 | Charger no-charge flags. Bits: BIT(0)=BATTERY_FULL, BIT(7)=NO_CHARGER, BIT(14)=NOCHG_CH0C, BIT(15)=NOCHG_CH0B_CH0K, BIT(18)=BATTERY_FULL_2, BIT(23)=BMS_BUSY, BIT(24)=CHLS_LIMIT, BIT(53)=NOAC_CH0J, BIT(54)=NOAC_CH0I |
| `CH0R` | uint16 | Various charger rate flags; BIT(11)=NOAC_CHWA |
| `CHWA` | flag | Charge limit "wait" flag (80% threshold logic) |
| `D1in` | string | Connected charger model name (from Asahi docs) |
| `D1is` | string | Connected charger serial number (from Asahi docs) |

Keys we identified via Apple's binaries that Asahi has not documented:

| Key | Type | Meaning (from our RE) |
|---|---|---|
| `D{N}pt` | uint8 | **Power tier byte per port.** Apple uses tier == 1 as "slow"; higher values are firmware-defined. |
| `D{N}Pt` | unknown | Capital-P variant referenced in AppleSMC error log `(AppleSMCChargerUtil): Read D%dPt key failed dock:%d!`. Possibly per-dock variant. |
| `D{N}ST` | unknown | `(AppleSMCChargerUtil): Read D%dST key failed!` — likely per-port status byte. |
| `ANWP` | unknown | `(AppleSMCChargerUtil): Read ANWP key failed!` — "Adapter Negotiated Wattage Profile" speculative meaning. |

---

## How Ampere consumes this

Single-file Swift app: `Ampere/AppDelegate.swift`. Built via `xcodebuild -project Ampere.xcodeproj -scheme Ampere -configuration Debug build` (sandbox-disabled).

Tier-related code in Ampere:

- `SMCReader` (top of `AppDelegate.swift`) is an IOConnect interface to `AppleSMC`. Reads keys via `SMCParam` (`read(key) -> (bytes, type)`, `readInt16`, `readUInt8`, `readSP78`, `readFlt`).
- The Debug window's **Debug** tab summary reads `D0pt` through `D3pt` via `smc.readUInt8("D\(n)pt")` and displays `Per-port power tier: D0pt=X  D1pt=Y  …`.
- `updateSlowChargerItem` maps `tier == 1` → orange `Slow Charger` banner (proven from `PowerlogLiteOperators`) and `tier >= 3` → green `Fast Charger` banner (**heuristic — no Apple binary checks for tier ≥ 3**; subject to refinement once empirical multi-charger data is collected).

Caveat: `SMCReader.init?()` returns `nil` when App-sandboxed (`IOServiceOpen` on `AppleSMC` is gated). Ampere ships unsandboxed with Hardened Runtime enabled so SMC reads succeed.

---

## What we *do not* know

1. **What tier values other than 1 mean.** No Apple binary checks for any other value. The SMC firmware is the only authority and we cannot read it.
2. **What inputs the SMC uses to classify.** Hypothesis from context: negotiated USB-PD wattage, voltage profile chosen, cable e-marker capability (EPR vs SPR), measured current, port type (MagSafe vs USB-C). No proof.
3. **Whether tier shifts dynamically during a session.** May change as PD contract re-negotiates, battery state changes, or thermal envelope shifts. Currently untested.
4. **Whether `D{N}pt` (lowercase) and `D{N}Pt` (uppercase) are distinct keys.** SMC keys are case-sensitive; both spellings appear in different parts of Apple's code (kext uses lowercase, AppleSMCChargerUtil logs uppercase). They might be the same data through different code paths, or two separate keys.
5. **Where on the SoC the SMC firmware lives.** AOP, AOP2, or a dedicated SMC microcontroller? On Intel Macs it was a Cortex-M3/M4 chip. On Apple Silicon Apple has not documented this; based on exclusion (not in AOP firmware blobs, not in iBoot, not in SPTM), our best guess is mask ROM inside the SoC's SMC subsystem.

---

## Next steps menu

Ranked from cheapest/likeliest to expensive/research-grade.

### Tier 1 — empirical observation (zero hardware cost)

1. **Add a tier logger to Ampere.** ~30 lines of Swift. On every refresh tick with a non-zero adapter, append a JSON line to `~/Desktop/ampere-tier-log.jsonl` containing: timestamp, `D0pt..D3pt`, `AdapterPowerTier` from IOReg, adapter wattage, AdapterVoltage, AdapterCurrent, FamilyCode hex, battery percent, isCharging. Optionally also `UsbHvcMenu` profile index and PD spec rev. Then plug-test across many adapters.
2. **Multi-charger comparison.** Target adapters:
   - Apple 5W cube (USB-A → USB-C cable)
   - Apple 30W, 67W, 96W USB-C
   - Apple 140W MagSafe (M3+ MacBook Pro 16″)
   - Third-party 100W GaN
   - Third-party 240W EPR brick if available
   - Powered hub with passthrough (e.g., CalDigit TS4)
   - USB-A adapter via USB-C dongle
   - Dying / faulty adapter (low-voltage rail, missing E-marker, etc.)
3. **Vary one factor at a time.**
   - Same brick, different cable (3A vs 5A vs EPR-rated)
   - Same brick, different port (front vs back on Studio; left vs right on MBP)
   - Same brick through a hub vs directly
   - Same brick at battery 5% vs 95% (load demand differs)
   - Same brick lid open vs closed (sleep contract differs)
4. **Time-series logging during a single session.** Run the logger for an entire charge cycle and look for tier shifts.

This is where the ROI is highest. Two days of plug-testing yields a real-world tier→meaning table.

### Tier 2 — live kernel introspection (a day of work)

5. **dtrace `_smcReadKey`.** Requires SIP off (`csrutil disable` in Recovery). Probe every SMC key read by the kernel, with key + returned bytes. Useful to see *what else* gets read alongside `D{N}pt` — possibly revealing what data the tier classification draws on.
   ```dtrace
   fbt:com.apple.driver.AppleSmartBatteryManager:_smcReadKey:entry { … }
   ```
6. **Full Ghidra disasm of `AppleSMC.kext`.** We extracted `com.apple.driver.AppleSMC` and confirmed it has the relevant error strings, but haven't fully analyzed it in Ghidra yet. If `AppleSMC` synthesizes `D{N}pt` from other reads (rather than passing through to the SMC bus 1:1), the tier classification might be partly *in the kernel*. Worth disassembling its `smcReadKey` implementation.
7. **`ioreg -k AdapterPowerTier -l -w0` snapshots.** Across different chargers, capture the full adapter property dict and diff. May reveal co-varying properties that hint at what drives the tier.

### Tier 3 — firmware-level RE (week+)

8. **Older IPSWs.** Download an early macOS 11.x / 12.x IPSW for an original M1 MacBook Air (Mac BoardID J313ap or similar). Apple may have shipped a standalone `smcfirmware.im4p` in early Apple Silicon that got merged into AOP firmware on later models. Worth a 15 GB download.
   ```bash
   ipsw download macos --version 11.0.1 --device MacBookAir10,1
   ```
9. **AOP firmware structural analysis.** Even though plain-text `D{N}pt` doesn't appear in `aopfw-mac*.RELEASE` blobs, the SMC handler could construct keys at runtime from a base + offset (same pattern the kext uses). Load `aopfw-mac17jaop.RELEASE.bin` into Ghidra with Cortex-M / ARMv8-M / arm64 architecture (try each; the actual ARM core variant for AOP isn't publicly documented but bytes `cffa edfe 0c 00 00 01` indicate arm64 / cputype 0x0c). Look for SMC dispatch tables structurally:
   - A function reading a 4-byte key from a fixed register/stack offset
   - A jump table or switch keyed on that value
   - Adjacent constant tables that might hold key→handler pointers
10. **Asahi Linux community engagement.** OFTC `#asahi` / `#asahi-dev`. The Asahi developers have spent years reverse-engineering this SoC; some of them may have unpublished notes on `D{N}pt` or know which AOP variant hosts the SMC. Post a summary of:
    - The kext disassembly that proved `D{N}pt` is the key
    - The negative result on AOP firmware grep
    - Question: where does the SMC implementation actually live on M-series, and is anyone aware of prior tier-byte work?

### Tier 4 — original research (weeks–months, $)

11. **USB-PD bus capture.** Beagle USB 5000 v2 (~$1000) or Saleae logic analyzer with PD decode capability. Insert between the brick and Mac. Capture every source-capability message and contract negotiation. Compare against the tier byte the SMC publishes after each negotiation. If the tier is purely a function of advertised PDOs + measured current, the analyzer reveals the classification empirically.
12. **JTAG / SWD onto the SoC's SMC subsystem.** Apple disables external debug. Would require either an internal dev board or a yet-undiscovered exploit that re-enables debug. Effectively impossible without inside access.
13. **Silicon decap + IR microscopy of mask ROM.** Take a dead M-series die, decap with HF acid, image with SEM, OCR the ROM bits. Done by groups like Joachim Pfeil for older ARM chips. Cost: $10–50k, 4–8 weeks, destroys hardware. Yields firmware bytes for disassembly. **The only path that guarantees access to the actual classification logic.**

---

## Summary

macOS reads a per-port byte from the SoC's SMC at key `D{N}pt` and republishes it in IORegistry as `AdapterPowerTier`. Apple's own userspace code only does one check on that byte — it shows "Slow Charger" if and only if the byte equals 1. The classification logic — what makes the SMC return 1 for a slow brick vs 2 for a normal one vs other values for higher classes — lives in the SoC's SMC subsystem and on Apple Silicon doesn't ship as a disassemblable artifact; it appears to be in mask ROM or silicon. We've proven the chain by static RE of the kernel kext (`AppleSmartBatteryManager::copySMCAdapterInfo`) and the userspace consumer (`-[PLBatteryAgent slowChargerIsDebounced]`); Ampere reads `D0pt..D3pt` directly via the SMC to expose values that aren't otherwise visible. The realistic next step is multi-charger empirical observation — there's no shortcut to the firmware.

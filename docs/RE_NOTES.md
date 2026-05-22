# Reverse-engineering notes

Findings from disassembling Apple's power-management code on macOS 26 (Tahoe, build 25E253). All addresses are from extracted-and-extracted-again Mach-Os, not on-system. Apple may change any of this in any release.

## Slow-charger detection — `PowerlogLiteOperators`

**Where**: `/usr/libexec/PerfPowerServices` daemon, which links `PowerlogLiteOperators` private framework (lives in the dyld shared cache).

**Class**: `PLBatteryAgent`

**Key methods** (extracted via `nm`):

| Symbol | Purpose |
|---|---|
| `-[PLBatteryAgent updateAndNotifySlowChargerState]` | Publishes the current state via `notify_set_state` + `notify_post`. Tiny — just plumbing. |
| `-[PLBatteryAgent startSlowChargerDebounce]` | Called when something might be slow — resets state to NO immediately, fires the notification (so observers see NO during transition), and starts a 60-second `PLTimer`. |
| `-[PLBatteryAgent slowChargerIsDebounced]` | Timer callback. Reads tier, computes final state, publishes. **This is the decision function.** |
| `-[PLBatteryAgent registerSlowChargerNotificationToken]` | Subscribes a notify token for `com.apple.PerfPowerServices.slowChargerUpdatedNotification`. |
| `+[PLBatteryAgent getAdapterPowerTier]` | Reads tier from IOReg. |

**Debounce window**: exactly 60.0 seconds. Decoded from `fmov d0, #0x404e000000000000` inside `startSlowChargerDebounce`.

**Decision algorithm** (after the 60s debounce):

```objc
- (void)slowChargerIsDebounced {
    NSNumber *tier = [PLBatteryAgent getAdapterPowerTier];
    [self setIsSlowCharger:[tier isEqualToNumber:@1]];   // ⇐ the entire test
    [self setSlowChargerDebouncingTimer:nil];
    [self updateAndNotifySlowChargerState];
}
```

The literal `@1` was identified by dumping the constant `NSNumber` object the disassembly compares against — its value field (offset 0x10 in the `__NSCFNumber` constant layout) is the integer `1`.

**Tier source**:

```objc
+ (NSNumber *)getAdapterPowerTier {
    io_service_t svc = IOServiceGetMatchingService(0,
        IOServiceMatching("AppleSmartBattery"));
    CFDictionaryRef adapterDetails = IORegistryEntryCreateCFProperty(
        svc, CFSTR("AdapterDetails"), NULL, 0);
    IOObjectRelease(svc);
    return [(__bridge NSDictionary *)adapterDetails
        objectForKeyedSubscript:@"AdapterPowerTier"];
}
```

Same `AdapterDetails` dictionary returned by the public `IOPSCopyExternalPowerAdapterDetails()`, just read directly from the IOService. The `"AdapterPowerTier"` key isn't in any public `kIOPS…Key` header.

**Notification**:
- Name: `com.apple.PerfPowerServices.slowChargerUpdatedNotification`
- Posted via `notify_post`
- State carries the boolean: `notify_get_state(token, &state)` returns `1` for slow, `0` otherwise. **No XPC needed to read the state — just BSD notify.**

## Where the tier actually gets assigned — `AppleSmartBatteryManager.kext`

**Status**: partially mapped. Full algorithm not yet pinpointed; pasting what we found.

**Where it's published into IOReg**: the `AdapterPowerTier` key is a property on `AppleSmartBattery` (the IOService instance). The kext holds an `OSSymbol` global named `_AdapterPowerSym` (mangled: `__ZL16_AdapterPowerSym`) which gets `setObject(_AdapterPowerSym, value)`'d into the adapter dict at some point.

**Functions of interest**:
- `AppleSmartBattery::readAdapterInfo()` — entry point that orchestrates SMC reads and populates the adapter dict.
- `AppleSmartBattery::copySMCAdapterInfo(uint8_t)` — large (1472 instructions) helper that constructs SMC keys (4-char codes like `"CH0V"`) from constants and reads each. Key construction uses `movw / movk` with `#0x5344` and `#0x4400` halves — translated, that's SMC key fragments. Many of these SMC keys are documented in community sources (`https://logi.wiki/index.php/SMC_Keys`).
- A static `_ZZN17AppleSmartBattery18copySMCAdapterInfoEhE25adapterPowerTierSupported` flag tracks whether the platform supports the tier classification at all (so older hardware just doesn't populate the key).

**What we don't yet know**:
- The actual classification function (the code that takes adapter wattage / family / negotiated PD profile and outputs an integer tier).
- The set of valid tier values. We've empirically observed tier 1 (slow) and tier 2 (current Mac's behavior with 97W adapter). Higher tiers likely exist for higher-rated adapters; macOS's classification probably ladders by adapter rating relative to what the Mac wants.

**To finish**: needs deeper disassembly of `copySMCAdapterInfo` to trace which SMC key produces the tier value, OR find a different function that writes `_AdapterPowerSym`. Both would benefit from loading the kext into IDA / Hopper / Ghidra rather than continuing with `ipsw macho disass`.

## Apparatus

All readings reproducible on macOS 26.x. Tools used:

- `ipsw` (Blacktop) — `brew install blacktop/tap/ipsw`
  - `ipsw dyld str` to find strings inside the dyld shared cache
  - `ipsw dyld extract <cache> PowerlogLiteOperators` to pull individual frameworks
  - `ipsw dyld disass <cache> --symbol '<sym>' --symbol-image <image>` for cache disassembly (slow first run)
  - `ipsw kernel dec` to decompress the kernelcache
  - `ipsw kernel extract <kc> com.apple.driver.<name>` for kexts
  - `ipsw macho disass <macho> --symbol <sym> --quiet` for fast targeted disassembly once extracted
- `ioreg -c AppleSmartBattery -r -d 1` for live observation of the published dictionary.
- `notify_get_state / notify_register_dispatch` from `<notify.h>` for the Darwin notification side.

## Other RE leads pending

See the project's task list for the longer queue:
- Battery condition string ("Normal" / "Service Recommended") source
- OBC resume-time prediction source
- LPM toggle API
- USB-C cable e-marker data location
- Apple UVDM message decoding
- Sandbox SMC access surface
- Apps using significant energy data source

# IOReg keys Ampere reads

Documentation of every IOKit registry key Ampere consumes, where each one comes from, and what it actually means. Most of these are *not* in any Apple-published header — they were either reverse-engineered from `PowerlogLiteOperators` / `PerfPowerServices` / `PowerPreferences.appex` or observed empirically on Apple Silicon Macs.

This file is the companion to the source comments — the source has the *what we do with it*, this has the *what it is*.

## Top-level on `AppleSmartBattery`

`AppleSmartBattery` is the IOService instance representing the laptop battery. Read with `IOServiceMatching("AppleSmartBattery") + IORegistryEntryCreateCFProperties(...)`.

| Key | Type | Source | Meaning |
|---|---|---|---|
| `AdapterDetails` | dict | public IOPS aliases | The same dict `IOPSCopyExternalPowerAdapterDetails()` returns. Adapter snapshot. |
| `AppleRawAdapterDetails` | dict | observed | Pre-filter version of AdapterDetails. Slightly more keys; not always present. |
| `CycleCount` | Int | public-ish | Battery charge cycle counter. |
| `MaxCapacity` | Int | observed | On Apple Silicon: normalized to 0–100 (health %). Pre-AS: mAh capacity. |
| `DesignCapacity` | Int | observed | Original design capacity in mAh. |
| `CurrentCapacity` | Int | public | Current state of charge (depends on Apple Silicon era for units). |
| `BatteryData` | dict | observed | Big nested dict — see "Inside BatteryData" below. |
| `FedDetails` | [dict] | RE'd in PowerlogLiteOperators | Per-port USB-PD state — see "Inside FedDetails". |
| `PortControllerInfo` | [dict] | observed | Per-port controller stats and runtime info — see "Inside PortControllerInfo". |
| `PowerTelemetryData` | dict | observed | Power/energy accumulators — see "Inside PowerTelemetryData". |
| `BestAdapterIndex` | Int | observed | Index into PortControllerInfo / FedDetails identifying the active charging port. |

## Inside `AdapterDetails`

Returned by both `IOPSCopyExternalPowerAdapterDetails()` and as the `AdapterDetails` key on `AppleSmartBattery`. The two paths return the same dict.

| Key | Type | Source | Meaning |
|---|---|---|---|
| `Watts` | Int | public `kIOPSPowerAdapterWattsKey` | Currently negotiated wattage with the adapter. |
| `Current` | Int | public `kIOPSPowerAdapterCurrentKey` | Negotiated current, **mA**. |
| `AdapterVoltage` | Int | observed | Negotiated voltage, **mV**. Not a public `kIOPS…` constant. |
| `FamilyCode` | UInt64 | public `kIOPSPowerAdapterFamilyKey` | Hardware family identifier. Apple uses different values per adapter model; the mapping table isn't public. |
| `AdapterID` | Int | observed | Apple adapter ID. |
| `AdapterPowerTier` | Int | **RE'd, key fact** | macOS's classification. `1` = slow charger (the system shows the "slow charger" UI). `2+` = adequate. The decision is made by `-[PLBatteryAgent slowChargerIsDebounced]` in `PowerlogLiteOperators` as `[adapterPowerTier isEqualToNumber:@1]`. |
| `IsWireless` | Bool | observed | Always false on Macs; field exists because the same code path runs on iOS where MagSafe / Qi makes sense. |
| `UsbHvcMenu` | [dict] | observed | USB-PD profile menu the adapter advertises. Each entry has `Index`, `MaxVoltage` (mV), `MaxCurrent` (mA). |
| `UsbHvcHvcIndex` | Int | observed | Index into `UsbHvcMenu` of the currently active profile. |
| `PMUConfiguration` | Int | observed | Bitfield used by the PMU; meaning undocumented. |

## Inside `BatteryData`

| Key | Type | Source | Meaning |
|---|---|---|---|
| `CellVoltage` | [Int] | observed | Per-cell voltage in mV. Length = number of cells (3 on most Apple Silicon MacBooks). |
| `AverageTemperature` | Int | observed | Battery temperature in **tenths of a degree Celsius** (so 227 = 22.7°C). |
| `Voltage` | Int | observed | Pack voltage in mV. |
| `Serial` | String | observed | Battery cell-pack serial number. |
| `ManufactureDate` | Int | observed | Smart Battery System packed date: bits 9–15 = year − 1980, bits 5–8 = month (1–12), bits 0–4 = day (1–31). |
| `MfgData` | Data | observed | Raw manufacturer bytes. |
| `ChemID` | Int | observed | Battery chemistry identifier. |
| `AlgoChemID` | Int | observed | Charge-algorithm chemistry identifier (usually matches ChemID). |
| `Qmax` | [Int] | observed | Per-cell maximum capacity in mAh. |
| `DOD0`, `PresentDOD` | [Int] | observed | Depth-of-discharge values. |
| `PassedCharge` | Int (often hugely positive due to signedness) | observed | Cumulative charge passed through the cells, mAh. |
| `WeightedRa`, `Ra00`–`Ra14` | Int / [Int] | observed | Internal cell resistance estimates. |
| `LifetimeData` | dict | observed | Long-term battery health diagnostics — total operating time, max/min temperature, max charge/discharge currents, time-at-high-SOC histograms. Real meat for battery-health nerds. |
| `CycleCountLastQmax` | Int | observed | Cycle count at last Qmax recalibration. |

## Inside `FedDetails`

Array of per-port USB-PD state dicts. The active charging port has `FedExternalConnected = 1`.

| Key | Type | Source | Meaning |
|---|---|---|---|
| `FedExternalConnected` | Int | observed | 1 = adapter connected to this port. |
| `FedPdSpecRevision` | Int | RE'd | USB-PD spec rev. 0 = PD 1.0, 1 = PD 2.0, 2 = PD 3.0, 3 = PD 3.1 (EPR). |
| `FedVendorID` | Int | observed | USB-IF vendor ID of the adapter. |
| `FedProductID` | Int | observed | Product ID of the adapter. |
| `FedPortPowerRole` | Int | observed | 0 = sink, 1 = source. |
| `FedDualRolePower` | Int | observed | DRP support flag. |
| `FedStateOfCharge` | Int | observed | Adapter's own reported state of charge (for power banks). |
| `FedDesignCapacity` | Int | observed | Adapter's design capacity (battery banks). |
| `FedRemainingCapacity` | Int | observed | Battery bank remaining capacity. |
| `FedPwrPolicySt` | Int | observed | Power-policy state machine value. |
| `FedSrcConfReason`, `FedSnkConfReason` | Int | observed | Source / sink configuration reason codes. |

## Inside `PortControllerInfo`

Array of per-port controller dicts. Many fields are statistics counters (Irq count, attach count, etc.); the interesting ones:

| Key | Type | Source | Meaning |
|---|---|---|---|
| `PortControllerMaxPower` | Int | observed | Currently negotiated max power on this port, in mW. Nonzero = active. |
| `PortControllerFwVersion` | Int | observed | Port controller firmware version, packed: `(major << 16) \| (minor << 8) \| patch`. |
| `PortControllerEvtBuffer` | Data | observed | Raw byte log of USB-PD message activity. Bytes appear to be event codes; full decoding pending (see project task #49). |
| `PortControllerPortPDO` | [Int] | observed | Power Data Objects advertised by the source (per USB-PD spec). Each is a packed 32-bit value. |
| `PortControllerActiveContractRdo` | Int | observed | Active Request Data Object (packed). |
| `PortControllerNPDOs` | Int | observed | Number of PDOs in the list. |
| `PortControllerSrcTypes` | Int | observed | Bitmap of supported source types. |
| `PortControllerAttachCount`, `…DetachCount` | Int | observed | Lifetime counters. |
| `PortControllerIrqCnt*` | Int | observed | Interrupt counters per event type. Useful for protocol debugging. |

## Inside `PowerTelemetryData`

Power and energy accumulators. All `Accumulated*` keys are cumulative since power-on or last reset; instantaneous keys are point-in-time.

| Key | Type | Meaning |
|---|---|---|
| `SystemPowerIn` | Int | Instantaneous wall input power, mW. |
| `SystemVoltageIn` | Int | Wall input voltage, mV. |
| `SystemCurrentIn` | Int | Wall input current, mA. |
| `SystemLoad` | Int | Instantaneous system load, mW. |
| `BatteryPower` | Int | Instantaneous power into / out of the battery, mW. Negative = discharging. |
| `AdapterEfficiencyLoss` | Int | Instantaneous power lost in adapter / cable / regulator, mW. |
| `AccumulatedWallEnergyEstimate` | Int | Lifetime wall energy consumed, mWh. |
| `AccumulatedSystemEnergyConsumed` | Int | Lifetime system energy consumed, mWh. |
| `AccumulatedBatteryPower` | Int | Lifetime battery energy in/out, mWh (signed accumulator). |
| `AccumulatedAdapterEfficiencyLoss` | Int | Lifetime adapter loss, mWh. |
| `*AccumulatorCount` | Int | Sample counts for each accumulator (for averaging). |

## Per-port `Port-*` IOService

Walked via `IORegistryCreateIterator(.recursive)`. Any service exposing `PortTypeDescription` is a physical port.

| Key | Type | Source | Meaning |
|---|---|---|---|
| `PortTypeDescription` | String | observed | Human-readable port type, e.g. `"MagSafe 3"`. |
| `Description`, `PortDescription` | String | observed | Generated port name, e.g. `"Port-MagSafe 3@1"`. |
| (class name) | String | via `IOObjectGetClass` | `AppleTCControllerType11` = MagSafe 3; other `AppleTCControllerTypeN` = USB-C variants. |

## Darwin notifications

| Name | Source | Meaning |
|---|---|---|
| `com.apple.PerfPowerServices.slowChargerUpdatedNotification` | RE'd in `PowerlogLiteOperators` | Posted by `-[PLBatteryAgent updateAndNotifySlowChargerState]` when the debounced (60-second) slow-charger evaluation flips. Carries the current value (`0` or `1`) in the notify state — readable via `notify_get_state(token, &state)`. |

## Notes on units and signedness

- **mW, mV, mA, mWh** throughout. Multiply or divide by 1000 to get the engineering unit a human expects.
- The accumulators are 64-bit but Swift often imports them as `Int` (signed). Cumulative `PassedCharge` and similar can appear as huge negative numbers when the underlying value is a `uint64` whose top bit is set — interpret with care.
- `AverageTemperature` is in 0.1°C, not Kelvin and not 0.01°C. Empirically verified against ambient.

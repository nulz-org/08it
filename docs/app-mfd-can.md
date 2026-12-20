# APP.BIN MFD CAN input path

## Evidence boundary

This document describes static behavior in the exact `X2J/APP/APP.BIN` input
with SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
The application is mapped at `0x08002000`.

`tools/app_mfd_can.py` verifies the input against the HDD1 manifest, checks the
12 compiled registration calls, binds every registration to its getter and
ring buffer, verifies the identifying diagnostic strings, and emits the
declared decoder and current-data contracts as deterministic JSON:

```sh
python3 tools/app_mfd_can.py work/hdd1-root/X2J/APP/APP.BIN \
  --manifest refs/mk4050gac-hdd1-manifest.json \
  --output refs/app-mfd-can-evidence.json
```

The result is byte-identified static evidence. It is not a vehicle capture and
does not prove signal availability on the V36 bus.

The independent platform cross-check in
[`app-mfd-can-platform.md`](app-mfd-can-platform.md) compares this exact frame
set with an owned V36 ECM ROM, the official V36 network signal matrix, and
homologous Z34 observations without weakening this evidence boundary.

The lower registration and callback analysis in
[`app-mfd-can-manager.md`](app-mfd-can-manager.md) recovers the manager ABI,
`NoticeType` semantics, generation route, table capacities, and SCPU identifier
encoding.

The downstream analysis in [`app-mfd-can-hmi.md`](app-mfd-can-hmi.md) follows
the APP-only `0x59a` and `0x2d5` fields through Getval conversion, unit-mode
helpers, and packed HMI results.

## Compiled subscriptions

`HDLMFD_VcanInit` at `0x09208148` performs exactly 12 calls to the registration
helper at `0x092082f4`. Each call supplies a standard 11-bit CAN identifier, a
`NoticeType`, and a dedicated ring-buffer address.

| CAN ID | Diagnostic interface | `NoticeType` | Ring buffer | Getter | Accepted bytes | Referenced bytes |
|---|---|---:|---:|---:|---:|---:|
| `0x180` | `VcanInfoGet_TrqCtrl_RN1` | `0x31` | `0x0c9d075c` | `0x0920493c` | 7 | 7 |
| `0x2de` | `VcanInfoGet_METMSG1` | `0x31` | `0x0c9d13ec` | `0x09204c20` | 8 | 8 |
| `0x280` | `VcanInfoGet_BscInfo1` | `0x30` | `0x0c9d1a3c` | `0x09204e60` | 6 | 6 |
| `0x292` | `VcanInfoGet_VclDynam02` | `0x31` | `0x0c9d208c` | `0x092050cc` | 7 | 7 |
| `0x355` | `VcanInfoGet_BscInfo2` | `0x31` | `0x0c9d23bc` | `0x092053e0` | 7 | 7 |
| `0x551` | `VcanInfoGet_ECM_GenStat` | `0x31` | `0x0c9d250c` | `0x092055d0` | 6 | 6 |
| `0x580` | `VcanInfoGet_ECM_to_ITM` | `0x30` | `0x0c9d265c` | `0x0920585c` | 2 | 3 |
| `0x59a` | `VcanInfoGet_METER_MFData1` | `0x31` | `0x0c9d27ac` | `0x09205aac` | 7 | 7 |
| `0x002` | `VcanInfoGet_LWSOUT` | `0x31` | `0x0c9d343c` | `0x09205dd8` | 2 | 5 |
| `0x2d5` | `VcanInfoGet_CLST_MFFastData1` | `0x31` | `0x0c9d3a8c` | `0x0920619c` | 7 | 7 |
| `0x354` | `VcanInfoGet_Brake_GenData` | `0x31` | `0x0c9d3dbc` | `0x09206494` | 7 | 3 |
| `0x5c5` | `VcanInfoGet_CLST_GenStat` | `0x31` | `0x0c9d3f0c` | `0x092066d4` | 1 | 4 |

The compiled diagnostic contract identifies `0x30` as every-frame delivery,
`0x31` as difference delivery, and `0x32` as cycle delivery. `0x280` and
`0x580` use every-frame delivery; the other ten MFD IDs use difference
delivery. These values do not select a physical bus. All MFD registrations use
CAN generation `1`, which routes to the GDIC SCPU virtual CAN implementation.

## Decoder contracts

`B0` is the first payload byte. `s16` denotes signed two's-complement
interpretation. A conversion shown as `raw` means that the decoded integer is
copied without compiled floating-point scaling. Current-data offsets are
relative to `0x0ec45cb4`. `req` is the directly associated numeric
`HDLMFD_Getval` request. A missing request does not mean that the field is
unused; it means no verified numeric request from cases 1 through 31 selects it
directly.

| CAN ID | Decoded signal | Raw extraction | Compiled conversion | Current-data binding |
|---|---|---|---|---|
| `0x180` | `EngineRPM` | `(B0 << 8) \| B1` | `raw * 0.125` | `eg_rpm[0] +0x06`, `eg_rpm[1] +0x08`, req 1 |
| `0x180` | `MeanEffectiveTorque` | `(B2 << 4) \| (B3 >> 4)` | `raw * 0.5 - 400` | `eg_trq[0] +0x0a`, `eg_trq[1] +0x0c`, req 2 |
| `0x180` | `RawSensor` | `(B5 << 2) \| (B6 >> 6)` | `raw * 0.125` | `open_accele_pedal[0] +0x02`, `[1] +0x04`, req 11 |
| `0x2de` | `DistanceToEmpty` | `(B6 << 8) \| B7` | `raw * 0.1` | `running_range[0] +0x12`, `[1] +0x14`, req 26 |
| `0x280` | `FuelGauge` | `B1 \| ((B2 & 0xc0) << 2)` | `raw` | `fuel_gauge_meter +0x42` |
| `0x280` | `VehicleSpeed_CLUSTER_cpy` | `(B4 << 8) \| B5` | `raw * 0.01` | `vcl_speed +0x2c`, req 13 |
| `0x292` | `LONG_ACC_02` | `(B0 << 4) \| (B1 >> 4)` | `raw * 0.001 - 2.048` | `g_force_accele +0x34`, req 15 |
| `0x292` | `TRANS_ACC_02` | `((B1 & 0x0f) << 8) \| B2` | `raw * 0.001 - 2.048` | `g_force_corner +0x36`, req 16 |
| `0x292` | `YawRate02` | `(B3 << 4) \| (B4 >> 4)` | `raw * 0.1 - 204.8` | `yaw_rate +0x38`, req 18 |
| `0x292` | `PSS_02` | `B6` | `raw` | `bk_fluid_press +0x22`, req 9 |
| `0x355` | `MarketInformation` | `B6` | `raw` | `unit_info +0x30` |
| `0x551` | `EngineCoolantTemp` | `B0` | `raw - 40` | `eg_coolant_temp_100 +0x18` |
| `0x551` | `RequestedSpeed` | `B4` | `raw` | none verified |
| `0x551` | `EngineStatusCpy` | `B5 & 0x03` | `raw` | none verified |
| `0x551` | `ASCD` | `(B5 >> 4) & 0x07` | `raw` | `actv_ascd +0x3e` |
| `0x580` | `FuelConsumptionFine` | `(B0 << 8) \| B1` | `raw * 0.3125` | `fuel_consump_fine +0x44`, req 20 |
| `0x580` | `EngineType` | `B2 & 0x03` | `raw` | none verified |
| `0x59a` | `ENG_OIL_TEMP` | `B0` | `raw - 50` | `eg_oil_temp +0x1a`, req 4 |
| `0x59a` | `ENG_OIL_PRESSURE` | `B1` | `raw * 0.003847 - 0.098` | `eg_oil_press +0x1c`, req 5 |
| `0x59a` | `Trans_oil_Press` | `B2 >> 2` | `raw * 0.1` | `tm_oil_press +0x20`, req 8 |
| `0x59a` | `Trans_oil_Temp` | `B3` | `raw - 40` | `tm_oil_temp +0x1e`, req 7 |
| `0x59a` | `Display_Speed` | `(B5 << 8) \| B6` | `raw * 0.01` | `vcl_speed_index +0x2e`, req 12 |
| `0x002` | `SteeringAngle` | `s16(B0 \| (B1 << 8))` | `raw * 0.1` | `rudder_strg[0] +0x0e`, `[1] +0x10`, req 17 |
| `0x002` | `SteeringAngleVelocity` | `B2` | `raw * 4` | none verified |
| `0x002` | `Testbit5` | `(B3 >> 7) & 1` | `raw` | none verified |
| `0x002` | `Testbit4` | `(B3 >> 6) & 1` | `raw` | none verified |
| `0x002` | `Testbit3` | `(B3 >> 5) & 1` | `raw` | none verified |
| `0x002` | `Testbit2` | `(B3 >> 4) & 1` | `raw` | none verified |
| `0x002` | `Testbit1` | `(B3 >> 3) & 1` | `raw` | none verified |
| `0x002` | `InitialSetFlag` | `(B3 >> 2) & 1` | `raw` | none verified |
| `0x002` | `CaribrationFlag` | `(B3 >> 1) & 1` | `raw` | none verified |
| `0x002` | `SteeringSensorFailFlag` | `B3 & 1` | `raw` | none verified |
| `0x002` | `CheckSumofthisID` | `B4 >> 4` | `raw` | none verified |
| `0x002` | `MessageCounter` | `B4 & 0x0f` | `raw` | none verified |
| `0x2d5` | `BOOST_pressure` | `B0` | `raw` | `boost_press +0x26`, req 6 |
| `0x2d5` | `ATCVT_RangeIndication` | `(B2 >> 1) & 0x1f` | `raw` | `gear_pos +0x28` |
| `0x2d5` | `RGB_GearShiftRefused` | `B2 & 1` | `raw` | `gear_shift +0x2a` |
| `0x2d5` | `METER_TrqDstriRation` | `B3` | `raw * 0.5` | `frt_trq_ratio +0x32`, req 14 |
| `0x2d5` | `FuelGauge` | `((B4 & 0x03) << 8) \| B5` | `raw` | `fuel_gauge +0x40`, req 25 |
| `0x2d5` | `EngineCoolantTemp` | `B6` | `raw - 40` | `eg_coolant_temp_20 +0x16`, req 3 |
| `0x354` | `ESPStateLamp` | `(B0 >> 5) & 0x07` | `raw` | `actv_vdc +0x3a` |
| `0x354` | `ABSinRegulation` | `(B2 >> 6) & 1` | `raw` | `actv_abs +0x3c` |
| `0x5c5` | `FuelLow_84` | `(B0 >> 5) & 1` | `raw` | `fuel_propelled +0x46` |
| `0x5c5` | `DistanceTotalizer_84` | `(B1 << 16) \| (B2 << 8) \| B3` | `raw` | none verified |

The compiled arithmetic is direct static evidence. Physical units are a
separate interpretation boundary. RPM, degrees Celsius, degrees, degrees per
second, acceleration in g, torque-distribution percent, and destination or
speed units are supported by diagnostic names and field consumers. Downstream
HMI analysis additionally verifies the pressure-mode arithmetic and constrains
the APP-only pressure, boost, speed, torque, and fuel encodings with unit
resources. Sender-side boost and fuel scales, yaw-rate and totalizer units,
and destination-specific presentation still require external evidence.

## Receive, length, and loss behavior

Each getter clears a local eight-byte payload before calling its dedicated ring
reader. The reader returns a byte count, and the shared function at
`0x092073bc` copies exactly that number of bytes. Getter return values have the
following static meanings:

| Return | Meaning |
|---:|---|
| 0 | No unread ring record |
| 1 | Frame decoded |
| 2 | Received length below the getter guard |
| 3 | Ring metadata status differs from `0x33` |
| 4 | Null output pointer |

The 20 ms update function at `0x09201db8` drains unread records from all 12
getters. A decoded result updates the corresponding current-data fields and
status. The loss result follows the loss/reset path. Runtime timeout thresholds
and the producer of ring metadata status `0x33` remain unresolved.

Three getters accept a payload shorter than the last byte they decode:

- `0x580` accepts 2 bytes but reads through `B2`.
- `0x002` accepts 2 bytes but reads through `B4`.
- `0x5c5` accepts 1 byte but reads through `B3`.

This does not produce an out-of-bounds read in the getter: missing accepted
tail bytes remain zero in the cleared local buffer. It does mean that truncated
frames can be reported as successfully decoded with zero-valued tail fields.

## Consequences for custom instruments

The recovered path has two distinct layers:

1. Twelve fixed compiled subscriptions decode CAN payloads into the current-data
   structure.
2. `HDLMFD_Getval` exposes selected current-data fields to higher MFD consumers.

Twenty of the 44 decoded signals have a verified direct numeric request, and 29
write at least one current-data field. Other numeric requests consume derived
values such as fuel-history calculations rather than a raw signal from one of
these 12 getters.

No data-driven CAN registration table has been identified in this path. A
fixed rebind can reuse an existing registration, ring, decoder, and
current-data field. Adding a new identifier through the existing registration
helper alone is insufficient because the callback rejects unknown IDs before
reading them. A complete fixed extension needs a callback case, ring state,
and consumer path, or a separate callback. The recovered manager ABI also
supports a compact descriptor producer with one registration per unique
standard ID. Both designs remain architectural candidates rather than patch or
runtime proof.

## Unresolved work

- Determine the physical bus and gateway topology behind generation-1 SCPU
  virtual CAN, and measure live manager and lower-driver capacity.
- Recover producer-side periods, ring-overrun behavior, timeout thresholds,
  validity rules, and all loss/reset values.
- Bind source ECUs and compare every identifier and payload contract with owned
  V36 captures plus traceable native firmware, definitions, or existing
  capture artifacts.
- Confirm remaining physical units, reserved values, checksum algorithms, and
  counters with passive V36 captures and traceable external source evidence.
- Extend the verified HMI encoding work beyond the `0x59a` and `0x2d5`
  content paths, including formatting, limits, and history behavior.
- Validate the decoder behavior in a software-equivalent harness before any
  duplicate-media or vehicle test.

No CAN frame was transmitted, and no application, configuration, storage
medium, or target hardware was modified while producing this result.

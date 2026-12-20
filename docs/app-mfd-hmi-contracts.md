# APP.BIN MFD HMI content, scale/unit, and CAN loss contracts

## Evidence boundary

This document covers byte-identified static evidence from `X2J/APP/APP.BIN`
(SHA-256 `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`,
mapped at `0x08002000`) and `X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL`.

Regenerate and verify the deterministic report with:

```sh
uv run python tools/app_mfd_hmi_contracts.py \
  --output refs/app-mfd-hmi-contracts-evidence.json \
  --check refs/app-mfd-hmi-contracts-evidence.json
```

No source image was modified, no console command was executed, and no CAN frame
was captured or transmitted.

## 1. Complete 31-slot HMI content matrix and Input Value type safety

`MFD_HMI_retrieveMetric` (`0x091e44b8`) dispatches internal content IDs `2..32`
(external `3..33`) via its 31-entry switch table at `0x091e4518`. Live widget
drawing dispatches internal IDs `0..32` through the switch table at
`0x091efd9c` (`braf` base `0x091efd9a`). Periodic polling dividers live in the
33-entry table at `0x0a170b6c` (`0x091e6f98`), and the 11-scene x 7-palette
default layout lives at `0x0a170880`.

Auditing the downstream draw functions proves that the 19 slots that consume
the `Input Value` source table (`0x0a1709e0`, `mode == 2`) fall into **four
distinct value-representation classes**:

| Input Value class | Count | Internal IDs (External IDs) | Runtime contract |
|---|---:|---|---|
| `scalar_int32` | 10 | `2..7, 9, 10, 13, 22` (`3..8, 10, 11, 14, 23`) | Plain 32-bit integer in `value0`; safe for scalar producers |
| `packed_u32_value0` | 2 | `11, 21` (`12, 22`) | Single 32-bit packed word in `value0`: Fuel/Range `(low<<31)\|(fuel<<16)\|dte` and Steering `((s16(deg*10))<<16)\|u16(speed)` |
| `packed_pair_v0_v1` | 2 | `8, 20` (`9, 21`) | Packed `((value0 & 0xffff)<<16) \| (value1 & 0xffff)` for Speed and Gear |
| `pointer_float32_array_unsafe_for_int` | 5 | `15..19` (`16..20`, G-force) | Renderers (`0x091f6e04`, `0x091f057c`, `0x091f0fb4`, `0x091f5bcc`, `0x091fe1a0`) **dereference `value0` directly as `float32*`** (210 samples for Abs/Accel/Brake/Long, 119 for Lat). Supplying a plain integer in `value0` causes an invalid memory access on SH-4. |
| `zero_in_input_mode` | 6 | `14, 23, 25, 27, 28, 29` (`15, 24, 26, 28, 29, 30`) | Returns `0` in Input Value mode |
| `source_table_bypassed` | 6 | `12, 24, 26, 30, 31, 32` (`13, 25, 27, 31, 32, 33`) | Ignores the source table (`12, 24, 26, 30, 31` fall through to dummy `0x091e56a4`; `32` returns `*(u32*)0x0a17087c`) |

### Notable per-slot V-CAN details outside `0x59a` / `0x2d5`

- **Accelerator opening (`internal 9`, `ext 10`)**: `HDLMFD_Getval(11)` scales
  `RawSensor` (`0x180`, valid `0..1000`) by `0.125`, and `0x091e44b8` multiplies
  that value by the exact float64 constant **`1.03`** at `0x091e4f30` before
  truncation.
- **Steering angle (`internal 21`, `ext 22`)**: `0x091e44b8` calls
  `HDLMFD_Getval(17)` (`SteeringAngle`, `s16` valid `-7560..+7560`, `* 0.1`),
  scales by `10.0` (`0x091e4ee0`) into bits `16..31`, and packs `Getval(13)`
  (`VehicleSpeed_CLUSTER_cpy`, `0x280`) into bits `0..15`. Renderer `0x091f50f0`
  divides the signed upper half by `10` and compares the lower half against `50`
  (`0x32` km/h) to select steering-angle visualization curves from `0x0a17364c`.
- **Brake fluid pressure (`internal 22`, `ext 23`)**: `Getval(9)` accepts raw
  `PSS_02` (`0x292 B6`) in `0..254` (`255` rejected); active gauge scale
  `0x0a1730e8` maps raw `0..80` onto the `0..100%` tick marks (`0x0a173274`).
- **Fuel consumption flow (`internal 13`, `ext 14`)**: `Getval(20)` scales
  `FuelConsumptionFine` (`0x580`) by `0.3125`; active gauge scale maps
  `0..4611` to `Lo..Hi`.
- **Previously unnamed internal slots `25..32` (`ext 26..33`)**:
  - `25` (`0x091fb5e8`): Time Logger lap history list (scene 10, palette 0).
  - `26` (`0x091fbd74`): Time Logger split/best lap variant (unused in default layout).
  - `27` (`0x091fc338`): Time Logger active/last lap stopwatch (`360000` 10 ms ticks/hour, capped at `[9, 59, 59, 99]` = `9:59:59.99`, scene 10, palette 6).
  - `28` (`0x091fc7c0`): Drivers Notes travel history list (scene 11, palette 0).
  - `29` (`0x091fd648`): Drivers Notes travel distance (`Getval(31)`, invalid `"****"`, scene 11, palette 6).
  - `30` (`0x091fc4c8`): Drivers Notes date/time header (`%04d.%02d.%02d %s:%s-`).
  - `31` (`0x091fd998`): Drivers Notes fuel/economy summary (`getDistUnit` + `convertFuelUnit`).
  - `32` (`0x091fdfa0`): Circuit mode (`*(u32*)0x0a17087c`).

## 2. Gauge scales, warning zones, and `KPA` / `BAR` / `PSI` / `KGF` unit selection

Standard bar/dial gauges (`internal 2..7, 9, 11, 13, 22`, drawn by `0x091f28ac`)
read 9-float records (`id, scale_min, scale_max, zone_a_min, zone_a_max,
zone_b_min, zone_b_max, clip_min, clip_max`) from `0x0a172dd0` via `0x091f3c68`
and tick/title/unit UI string IDs from the 10-record table at `0x0a173274`.

On sheet setup (referenced at `0x091e2ff0`), `0x091f3cc8` queries
`getPressureUnit()` (`0x091e8cf8`) and copies matching records from the 14-entry
scale variant table (`0x09f0147c` via `0x091f3d80`) and 14-entry resource
variant table (`0x09f016d4` via `0x091f3e20`). Its 6-byte switch table at
`0x091f3d0c` (`[0x3a, 0x3a, 0x06, 0x3a, 0x3a, 0x06]`) updates **only** internal
IDs `4` (`ENG OIL PRES`) and `7` (`BOOST`), leaving temperatures (`2, 3, 6`) in
`deg C` alongside the no-op temperature helper `0x091e8e8c`:

| Pressure mode | Name | Oil Press scale | Boost scale | Unit string ID | Resolved unit label |
|---:|---|---|---|---|---|
| `0` | `PSI` | `0..120` | `-1500..2000` | `0x3ec3` | `psi` |
| `1` | `KPA` | `0..800` | `-10000..15000` | `0x206d` | `x100kPa` |
| `2` | `BAR` | `0..800` | `-10000..15000` | `0x32fe` | `bar` |
| `3` | `KGF` | `0..800` | `-10000..15000` | `0x32fd` | `kgf/cm^2` (`enc=4` override at `0x098d9230`) |

This resolves the downstream distinction between `KPA` and `BAR`: both share the
same numeric conversion in `0x091e8de8` and identical scale ticks, while
`0x091f3e20` selects string ID `0x206d` (`x100kPa`) vs `0x32fe` (`bar`).

## 3. Gear position and speed renderer bindings

Gear renderer `0x091f574c` maps `ATCVT_RangeIndication` (`0x2d5 B2[5:1]`) via
icon table `0x0a1737ac` and two mode-badge pools (`0x091f58ac`, `0x091f58b0`)
directly to section 15 records `0x1d..0x28` of
`X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL`:

| Raw `0x2d5 B2[5:1]` | Digit icon (`76x88`) | Mode badge (`36x36`) |
|---|---|---|
| `1`, `2`, `3` | `0x00f10027` (`P`), `0x00f10028` (`R`), `0x00f10026` (`N`) | none |
| `8..13` | `0x00f1001d..0x00f10022` (`1..6`) | none |
| `16..21` | `0x00f1001d..0x00f10022` (`1..6`) | `0x00f10025` (`M`) |
| `22..23` | none (`99`) | `0x00f10025` (`M`) |
| `24..29` | `0x00f1001d..0x00f10022` (`1..6`) | `0x00f10024` (`A`) |
| `0, 4..7` | none | none |
| `14, 15, 30, 31` | rejected in `HDLMFD_Getval(51)` | none |

Speed renderer `0x091f591c` rounds `(centi_speed + 50) / 100`, clamps display to
`340 km/h` or `215 mph`, and prints `"***"` when widget flag bit 0 is set.

## 4. CAN frame loss, SCPU status `0x33`/`0x34`/`0x35`, `IGN OFF`, and `RPM == 0`

### Sub-CPU diagnostic status producer (`0x0885b62c -> 0x0885b764`)

Per-CAN-ID reception timeouts are monitored in the Sub-CPU (`VCAN_SUB`), not by
an SH-4 timer inside `HDLMFD`. The Sub-CPU sends command `0x64` (`RX: 診断エラー通知応答`,
`[0x64, id_hi, id_lo, diag_code]`) to `0x0885b62c`, which calls `0x0885b764`:

- `0x30`, `0x31`, `0x32` -> returns `0` (TX diagnostic callback only).
- `0x33` -> returns `1`, stores `0x33` in receive-ID group `+0x14`, and
  dispatches `MGR_CAN` event `0x0400` to all subscribers of that ID.
  `HDLMFD_Vcan_Callback` (`0x09207548`) treats `0x33` as RX OK.
- `0x34`, `0x35` -> returns `1`, stores the error code, and dispatches event
  `0x0400`. `HDLMFD_Vcan_Callback` logs `HDLMFD_Vcan_Callback ERROR!!` and
  stores the non-`0x33` code in the ring metadata; the next 20 ms getter call
  returns `3` (loss).

### Ring capacities, per-frame resets, and HMI invalid fallback

- Ring capacities in `0x09207548`: `200` (`0x180`, `0x2de`, `0x002`), `100`
  (`0x280`, `0x292`, `0x2d5`), `50` (`0x355`, `0x354`), `20` (`0x551`, `0x580`,
  `0x59a`, `0x5c5`). Overrun uses drop-oldest (advancing tail when head/tail
  separation reaches `2`).
- On getter loss (`3`), `HDLMFD_CurrentDataUpdate` (`0x09201db8`) writes status
  `4` and executes the frame's dedicated reset helper (`0x09202890..0x09202a00`):
  neutral values are `0x320` (`0.0 Nm`) for `0x180` torque, `0x800` (`0.0 G` /
  `0.0 deg/s`) for `0x292` G/Yaw, `0x19` (`-0.001825 ~= 0`) for `0x59a` oil
  pressure, `0x65` (`101 -> 0.0`) for `0x2d5` boost, `1` for `0x354`
  `ESPStateLamp`, and `0` for all other fields. Loss of `0x280` or `0x580` also
  marks derived fuel statuses `+0x25..+0x28` as `4` and zeroes `+0x4c/+0x50/+0x54`.
- On `IGN OFF` (`HDLMFD_OBJ_CarInfoSet` `0x0920c378` writes `2`), `0x09201db8`
  writes status `6` across all 12 frames and runs all 12 reset helpers.
- When `0x180` `EngineRPM == 0`, `0x09201db8` forces `eg_oil_press = 0x19`,
  `tm_oil_press = 0`, and `boost_press = 0x65` regardless of `0x59a`/`0x2d5`.
- Every `HDLMFD_Getval` (`0x0920f8e0`, `0x0920ffd4`) check rejects `status > 2`
  (`3` initial, `4` loss, `6` IGN OFF) and out-of-range raw values (including
  `48..4048` for `0x292` G/Yaw and `-7560..+7560` for `0x002` steering) by
  returning `-1`.
- Both HMI callers of `MFD_HMI_retrieveMetric` (`0x091e3158` and `0x091e38dc`)
  OR bit `0` (`| 1`) onto the widget flags from `0x091e6824` (`0x10` ASCD,
  `0x100` ABS, `0x1000` VDC), causing standard gauges (`0x091f28ac`) and speed
  (`0x091f591c`) to display `"***"`, gear (`0x091f574c`) to hide digits and mode
  badges, and steering (`0x091f50f0`) to skip wheel rendering.

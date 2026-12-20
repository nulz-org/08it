# VQ ECU Control (`0x6FF` TX / `0x6F8` ACK) Protocol & 08IT Fullscreen UI

## Overview

This specification defines the complete `0x6FF` CAN control wire contract and the
native `800 x 480` `VQ ECU Control` screen hosted inside `X2J92044 APP.BIN`.

- **TX path (`08IT -> JK08A`)**: lazy TX-only `MGR_CAN` registration on standard
  11-bit ID `0x6FF` (`rx_can_id = 0xFFFFFFFF`, allocating 0 Sub-CPU RX buffers),
  sending DLC-8 frames with big-endian `CRC-16/CCITT-FALSE` (`init = 0xFFFF`,
  `poly = 0x1021`) over bytes `0..5` in bytes `6..7` via `MGR_Can_write`
  (`0x08B3EC38`) from `HDLMFD_Task` (`intContext() == 0`) with `>= 20 ms`
  inter-frame spacing.
- **RX feedback path (`JK08A -> 08IT`)**:
  - `0x6F8` (`12.21 Hz`, phase 7): `protocol_version`, `schema_crc16` (`0x94E7`),
    `telemetry_status` (`bit4 = autostart_eeprom`, `bit6 = rotational_idle_active`),
    `snapshot_overrun_count`, `tx_abort_count`, `watch_state` (`bits 0..5 = watch_gen`),
    and `cmd_status` (`bits 0..3 = last error 0..5`, `bits 4..7 = wrapping 4-bit reject count`).
  - `0x6F3[7]`: `active_map_index` (`0..4` -> Maps `1..5`).
  - `0x6F2[7]`: `rolling_launch_phase` (`0=IDLE, 1=ACTIVE, 2=COOLDOWN`).
  - `0x6F7[3]`: `rolling_launch_abort_reason`.
  - `0x280[4..5]`: vehicle speed (`0.01 km/h`, used for `STOPPED` / `MOVING`
    indicator).

## `0x6FF` Wire Contract (DLC = 8, Big-Endian CRC-16/CCITT-FALSE)

### Existing JK08A Telemetry v3 Opcodes (Live on JK08A)

| Opcode | Name | Bytes `1..5` | Behavior |
| ---: | --- | --- | --- |
| `0x01` | `START` | `00 00 00 00 00` | Enable CAN telemetry streaming (`0x6F0..0x6F8`) until ignition reset (`0100000000004BB0`). |
| `0x02` | `STOP` | `00 00 00 00 00` | Disable CAN telemetry streaming until ignition reset (`0200000000008550`). |
| `0x03` | `AUTOSTART` | `<enable:0\|1> 00 00 00 00` | Update EEPROM v2 persistent autostart (`OFF = 030000000000C0F0`, `ON = 0301000000006AA1`). |
| `0x10` | `WATCH_CLEAR` | `00 00 00 00 00` | Disable Dynamic Watch `0x6F9` immediately (`1000000000001494`). |
| `0x11` | `WATCH_SLOT` | `<gen> <meta> <a2> <a1> <a0>` | Stage one Dynamic Watch RAM slot (`gen` in `1..63`). |
| `0x12` | `WATCH_COMMIT` | `<gen> <div_grp> <n01> <n23> 00` | Atomically activate staged Dynamic Watch layout. |

### Extended ECU Control Opcodes (`0x40..0x42`, Live on JK08A)

Opcodes `0x20..0x2F` are owned by JK08A Live Tuning (`LTCF` v1), so ECU Control
uses `0x40..0x42` handled by `telemetry_ecu_control_dispatch` (`0x000D5040`):

| Opcode | Name | Bytes `1..5` | Behavior (JK08A Receiver Contract) |
| ---: | --- | --- | --- |
| `0x40` | `MAP_SELECT` | `<slot:0..4> <persist:0\|1> 00 00 00` | Select active Map Switching slot (`0..4` -> Maps `1..5`) via `limiter_commit` (`0x000D3660`) while the cruise-free menu is closed (`0xFFFF600A == 0`); stock `MSPE` v1 auto-persists stationary map changes to EEPROM. 08IT always sends `persist = 1`. |
| `0x41` | `LAUNCH_RPM_ADJ` | `<mode:0\|1> <delta_steps:s8> 00 00 00` | Adjust active map's Stationary Launch live RPM offset in `0xFFFF6120`: `mode = 0` adds `delta_steps` (`-1` / `+1`, clamped to ROM min/max); `mode = 1` resets offset to `0` (`delta_steps = 0`), arming the 2 s cluster tach readout when stationary with pedal released. |
| `0x42` | `ROTATIONAL_IDLE` | `<mode:0\|1\|2> 00 00 00 00` | Queue Rotational Idle command (`0 = OFF`, `1 = ON`, `2 = TOGGLE`) via `0xFFFF622B` for `ri_engine` under all fail-closed `RICF` safety gates; live active state (`phase == 1`) is mirrored back in `0x6F8[3]` (`telemetry_status` bit 6, `0x40`). |

### `0x6F8` ACK Status Codes (`cmd_status & 0x0F`)

| Code | Meaning | 08IT UI Status |
| ---: | --- | --- |
| `0` | Accepted (`OK`) | `APPLIED` |
| `1` | CRC-16 mismatch | `REJECTED` |
| `2` | Unknown / unsupported opcode | `UNSUPPORTED` |
| `3` | Invalid argument | `INVALID ARG` |
| `4` | Invalid watch slot | `INVALID SLOT` |
| `5` | Invalid watch commit | `SAVE FAILED` |

## 08IT Memory Placement & Runtime Hooks

The standalone companion module `patches/app-mfd-ecu-control.s` is built by
`tools/app_mfd_ecu_control.py` and placed in the free tail of the dead `INDEX`
pointer table (`[0x0A010000..0x0A017F0C)`, `32,524` B free, zero overlap with
`PHASE_C` `[0x09FFF500..0x0A010000)` and zero growth of `MFDM` or `MFDC`):

- `0x0A010000..0x0A015FFF`: header (`"ECUC"` magic + entry dispatch table) +
  SH-4 code + unified top-down relative button tables for Small (`260 x 182`)
  and Big (`522 x 366`) widget sizes.
- `0x0A016000..0x0A0167FF`: `ECU_STATE` static BSS (`2,048` B, initialized once
  via `"ECU1"` sentinel so restore/reinstall preserves `tx_handle`,
  `page_enabled` at `0x0A016164`, and persistent Page `H` layout state).

### First-Class Modular ECU Control Widgets (`cid 56..59`)

On install, `ecu_ctrl_install` binds UI string IDs `0x5F08..0x5F0F` in
`0x09FE6A60` and dynamically injects four `CAP_SPECIAL` records into Phase B
`view_meta[56..59]` (`heap_buf + 0x4640`), so all four ECU controls appear as
regular placeable widgets in Picker Step 1 for any MFD page (`1..4, A..G, H`)
and adapt automatically to both Small (`260 x 182`, bezel `0x0080000D`) and Big
(`522 x 366`, bezel `0x00800001`) blocks:

| `cid` | Picker Name (`0x5F08..0B`) | Controls & OEM RCL Sprites |
| ---: | --- | --- |
| `56` | `ECU: Engine Map` | `MAP 1..5` (`43 x 43` GT-R carbon circles `0x0080001C`/`1D`/`1A`) centered vertically; always sends `0x40` with `persist = 1`. |
| `57` | `ECU: Launch Control` | Live phase/offset status (`IDLE`/`ACTIVE`/`COOLDOWN +/-N`) + `RPM -`, `RPM +`, `RESET` obsidian bevel buttons (`0x41`). |
| `58` | `ECU: Rotational Idle` | Large `OFF`/`ACTIVE` readout + `ROT. IDLE` obsidian bevel button with halo LED (`0x0180000F`) driven directly by live `0x6F8[3] & 0x40` (`0x42`). |
| `59` | `ECU: Telemetry` | `ONLINE`/`OFFLINE` link status + `STREAM` and `AUTOSTART` obsidian bevel buttons with halo LEDs (`0x0180000F`). |

### Customizable 12th Page `(H)` via Host-Scene Swapping

Page `(H)` (`x = 572, y_bu = 426`, stock `43 x 43` circular carbon tab
`0x0080001C`/`0x0080001D`) operates as a permanent customizable 12th MFD page
over Scene 11's native HMS gauge container (`0x01A02714`).
`Page F -> Settings -> ECU Control Widgets` (`0x0A016164`) toggles visibility
of `cid 56..59` in the Picker and gates `0x6FF` CAN TX while keeping Page `(H)`
available as a regular customizable page:

- Default layout: `6small` pre-loaded with `[56, 57, 58, 59, 1 (Empty), 1 (Empty)]`
  and title `"ECU CONTROL"`.
- Supports Picker widget replacement, `6small <-> 1+2` layout switching, factory
  QWERTY `Rename Page`, and `Reset Page to Default` (restoring Page `H` defaults
  without disturbing Page `G`).
- Page layouts and bank definitions persist through the unified ABI v2.0
  Layer 2 persistence path (`/dev4/USER/MFD/MTR/MFDBANK.dat`), keeping stock
  `MTRINFO.dat` untouched.

### Installed Hooks (13 hooks, restored atomically on `ecu_ctrl_restore`)

1. `0x09990D3C`, `0x09990D40`, `0x09990D44` (L0/L1/L2 widget paint, chained before `MFDM` -> `ecu_w_l0_hook`, `ecu_w_l1_hook`, `ecu_w_l2_hook`)
2. `0x09A815BC` (`RES_ID_PICTURE_STANDARD_HEADER_` `0x01602B15`, `0x08B12FF0` -> `ecu_ctrl_paint_hdr_hook`, draws circular `(H)` tab)
3. `0x09EFD214` (gauge container OPEN, chained before `PHASE_C` -> `ecu_sheet_open_hook`)
4. `0x091E22B4`, `0x091E2840` (native `set_scene` literal inside footer `<`/`>` `0x091E2234` and native `goto_sheet` literal inside top-bar `1..G` touch handler `0x091E24E4` -> `ecu_set_scene_step_hook`, `ecu_tab_goto_hook`, preserving native `HMI_Button` beep and focus flow)
5. `0x09EFD424` (`0x01A02711` 50 Hz periodic timer -> `ecu_main_msg_hook`)
6. `0x09EFD1FC` (`0x01A02711` sheet close -> `ecu_main_close_hook`)
7. `0x09EFD9F4` (Picker Select, chained before `MFDM` -> `ecu_pkr_sel_hook`, 1-click commit for `cid 56..59` + Page `H` persistence)
8. `0x098A4E68` (Keyboard OK, chained before `MFDM` -> `ecu_kbd_ok_hook`, Page `H` rename persistence)
9. `0x08338C30` (`IOM_Sw_touchDispatch` literal -> `ecu_ctrl_touch_hook`)
10. `0x0914C664` (`HMI_Sw` caller literal -> `ecu_ctrl_sw_hook`)

## Concurrency & Focus Mechanics

- **Idle / Touch**: zero focus borders are rendered. Tapping any interactive
  button inside a visible ECU widget (`dy >= 40`) consumes the touch in
  `ecu_ctrl_touch_hook` (`IOM_Sw`) and dispatches the `0x6FF` command in
  `ecu_ctrl_tick_20ms` (`HDLMFD_Task`) without opening the Picker. Tapping the
  widget's title header (`dy < 40`) passes through to stock 08IT and opens the
  standard Picker.
- **Stock D-pad / Rotary Focus**: outside Edit Mode (`*(u32*)0x0A170CF8 == 0`),
  D-pad Left/Right cycles seamlessly across `G <-> H <-> 1` and D-pad Up/Down
  enters native stock block focus (`0x0080000C` Small / `0x00800007` Big glossy
  blue-white focus frame drawn in `ecu_w_l2_hook` matching `FUN_091efcc0`).
  Pressing `ENTER` on a focused ECU widget enters inner control focus (amber
  circle `0x0080001A` / steel-blue bevel highlight), where D-pad or menu rotary
  (`0x01040000`) steps buttons, `ENTER` triggers the command, and `BACK` exits
  back to stock block focus.
- **50 Hz Reactive Redraw**: `ecu_ctrl_tick_20ms` publishes a monotonic
  `ecu_state_rev` into `EXT_INPUT_VALUE[22..25]` (`*(u32*)0x0ECCDB18 + 0x108`,
  `cid 56..59`), so stock `0x091E38DC` + `v6_perf_redraw_hook` automatically
  redraws only changed ECU widgets at 50 Hz with zero wasted CPU when idle.

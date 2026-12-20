# X2J92044 Platform Occupancy, PROM Persistence, and VehicleType Tails

## Evidence identity

This document records three static platform contracts verified against exact
`X2J/APP/APP.BIN` (35,443,668 bytes, SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`, mapped at
`0x08002000`) and cross-checked against `X2ED0001 BOT0001` (4,127,476 bytes,
SHA-256 `3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b`).

Reproducible generator and verifier:
- Tool: [`tools/app_platform_contracts.py`](../tools/app_platform_contracts.py)
- Report: [`refs/app-platform-contracts-evidence.json`](../refs/app-platform-contracts-evidence.json)
- Tests: [`tests/test_app_platform_contracts.py`](../tests/test_app_platform_contracts.py)

## 1. Exhaustive `MGR_CAN` / SCPU occupancy and handle lifecycle

### No unregister or handle-recycling path exists

`MGR_CAN` stores active registrations in a 64-entry table at `0x0c1d2498`
(handles `1..63`, stride `0x20`) indexed by monotonic counter `0x0a01ead4`.
Scanning the entire 35.4 MB binary for little-endian references proves:

- `0x0a01ead4` has exactly **three** literal references in `APP.BIN`:
  1. `0x08b3e59c` (`MGR_Can_Init` `0x08b3e53c`) – initializes counter to `1`;
  2. `0x08b3e7e0` (`MGR_Can_Regist` `0x08b3e600`) – checks `< 0x40`, increments;
  3. `0x08b3e9ec` (`MGR_Can_RegistDiag` `0x08b3e820`) – checks `< 0x40`, increments.
- Every literal reference to `0x0c1d2498..0x0c1d24b4` lies strictly inside
  `MGR_CAN` (`0x08b3e53c..0x08b3f4e4`).

No decrement, slot clear, `close()`, or indirect handle free exists anywhere in
`APP.BIN`.

### Complete binary registration inventory

All **22** little-endian literal references to `MGR_Can_Regist` (`0x08b3e600`)
and all **2** literal references to `MGR_Can_RegistDiag` (`0x08b3e820`) resolve
to 17 runtime registrations plus 1 manual console test command (`0x08b3f19e` /
`0x08b3f45c`, 0 handles at boot):

| Subsystem | Entry VA | Bus | Dir | CAN IDs | Max handles | V36 + `0x5245` | Gate / notes |
|---|---|---|---:|---|---:|---:|---|
| `SGNL_Mcan` | `0x0831b494` | M-CAN | RX | `0x548, 0x558` | 2 | 2 | `(param_1 & 7) == 4` |
| `IOM_SW` | `0x0833703c` | M-CAN | RX | `0x58f` | 1 | 1 | Switch/steering M-CAN |
| `IOM_SENSOR` | `0x0836139c` | M-CAN | RX | `0x548` | 1 | 1 | Unindexed sensor init |
| `LR_LaneRecog` | `0x08423b9c` | V-CAN | RX | `0x5ea` | 1 | 1 | Unindexed LR callback |
| `CRM_CarInfo` | `0x086156a8` | V-CAN | RX | `0x180, 0x280, 0x354, 0x35d, 0x421, 0x54a, 0x551, 0x580, 0x5c5, 0x625` | 10 | 10 | `0x421` uses `MGR_Can_RegistDiag`; `0x54a` needs Aircon `!= 0`; `0x580` skipped for HEV L53H |
| `HMI_AVM` (4 sites) | `0x08c462d0`, `0x08c4639c`, `0x08c46524`, `0x08c4660c` | V/M | RX+TX | `0x002, 0x286` (V->M gateway) | 4 | 0 | AVM camera controller only |
| `HMI_Camera_SteeringGuide` | `0x08c504a8` | V-CAN | RX | `0x002` | 1 | 1 | Re-registers via `0x08c50554`/`0x08c50598` on notice toggle (leaks 1 handle/toggle) |
| `HVAC_HEV_OffRoad` | `0x08c7588c` | V-CAN | RX | `0x528, 0x50d, 0x1f9, 0x5e1, 0x245` | 5 | 0 | HEV (`DataId 20/21`) and Off-road (`DataId 15`) only |
| `HMI_Vmenu_Roof` | `0x08f626c4` | V-CAN | RX | `0x56a` | 1 | 0 | Convertible roof interlock (`DataId 24`) |
| `HDLMFD_VcanInit` | `0x092082f4` | V-CAN | RX | 12 MFD IDs | 12 | 12 | `VehicleType == 0x5245` |
| `IPV_vcan` | `0x09238be4` | V-CAN | RX+TX | RX `0x2b3, 0x355, 0x5ea`; TX `0x544, 0x5b4..0x5b7` | 8 | 6 | `0x5ea` dynamic on `0x2b3` flag |
| `IPV_Eco` | `0x09239db4` | V-CAN | RX | `0x580, 0x421` | 2 | 2 | `0x421` dynamic on `0x580` flag |
| `ITS_DsssCarinfo` | `0x0923dcb8` | V-CAN | RX | `0x280, 0x35d, 0x180` (mode 1: `0x280, 0x2de, 0x181`) | 3 | 3 | Non-`0x1143` uses mode 0 |
| `ITS_IsaCarInfo` | `0x09252fc8` | V-CAN | RX | `0x280, 0x35d, 0x180` (mode 1: `0x280, 0x2de, 0x181`) | 3 | 3 | Non-`0x1143` uses mode 0 |

### Capacity budget for `MFM1`

- **Theoretical maximum (every option enabled)**: `54 / 63` `MGR_CAN` handles
  (**9 free**), `25 / 64` unique V-CAN RX SCPU groups (**39 free**).
- **V36 with `VehicleType = 0x5245` (non-HEV, no AVM, no convertible roof, no
  off-road)**: upper bound **`42 / 63`** `MGR_CAN` handles (**>= 21 free**,
  covering the 17-ID `MFM1` maximum with at least 4 spare handles) and
  **`18 / 64`** unique V-CAN RX SCPU groups (**46 free** on the APP side).
  Note that V-CAN Sub-CPU firmware (`VCAN_SUB.BIN` v19) enforces a stricter
  **31-slot hardware `AFCAN0` RX ceiling** (`MB0..MB30`, shared with `IOM_AC`
  HVAC RX `0x54a..0x54e`), leaving **`10..12` safe brand-new unique CAN RX IDs**
  (see [`subcpu-vcan-contracts.md`](subcpu-vcan-contracts.md)).
- **Runtime caveat**: `0x08c50554` / `0x08c50598` in the predictive camera
  steering guide call `MGR_Can_Regist` again when switching between cyclic
  (`0x32`) and every-frame (`0x30`) notification without releasing the previous
  handle, leaking 1 handle per toggle.

## 2. `SYS_CNF` persistence and the 9-block `OSM_prom` NOR Flash layout

### Identical 9-block `PROM` descriptor table (`0xa0380000`)

Both `X2J92044 APP.BIN` (`0x093a55d4`) and `X2ED0001 BOT0001` (`0x00111238`)
contain the exact same 144-byte, 9-entry `OSM_prom` descriptor table mapping
internal NOR Flash region `0xa0380000..0xa0400000` (512 KB, top-boot parameter
sectors) to RAM work buffer `0x0cb6de4c`. Each block begins with a 16-byte
`OSM_prom` header: magic `"CMPL"` (`0x434d504c`), version `0x00003401`,
end-around-carry checksum (`0x0820d774`), and `used_size`. Mirror table
`0x09f67724` (`{0, 1, 0, 0}`) designates Block `1` as the mirror of Block `0`
(`0x0820e068` prints `(#1 is Mirror)` in `proms`, and `0x0820e0a4` skips
loading Blocks `0` and `1` in `OSM_PromInit` `0x0820d7bc`):

| Block | NOR Flash VA | Size (B) | RAM work VA | Mirror | Verified owner |
|---:|---|---:|---|---|---|
| 0 | `0xa0380000` | `131,056` (`0x1fff0`) | `0x0cb6de4c` | `#1` | `SYS_ctrl` full 128 KB SRAM (`0xb5fe0000`) flash backup |
| 1 | `0xa03a0000` | `131,056` (`0x1fff0`) | `0x0cb6de4c` | Mirror of `#0` | Redundant SRAM flash backup mirror |
| 2 | `0xa03f4000` | `8,176` (`0x1ff0`) | `0x0cbade4c` | Internal 2x `0x0ff0` | **`SYS_CNF DefaultTable`** (`0x082c5ec8`/`0x082c55b4`/`0x082c562c`) |
| 3 | `0xa03f6000` | `8,176` (`0x1ff0`) | `0x0cbafe4c` | Internal 2x `0x0ff0` | **`SYS_CNF ConfigTable`** (exact NOR Flash target of `sys 2 7` / `sys 2 9`) |
| 4 | `0xa03f8000` | `32` (`0x20`) | `0x0cbb1e4c` | None | Reserved / unused in `APP.BIN` |
| 5 | `0xa03fa000` | `32` (`0x20`) | `0x0cbb1e7c` | None | Reserved / unused in `APP.BIN` |
| 6 | `0xa03fc000` | `8,176` (`0x1ff0`) | `0x0cbb1eac` | None | `SETUP_INFO` (`0x082cee20`/`0x082ceed2`) |
| 7 | `0xa03fe000` | `8,176` (`0x1ff0`) | `0x0cbb3eac` | None | `SETUP_INFO2` (`0x082cee20`/`0x082ceed2`; cleared by `sys_init_FlashClear` `0x082bf546`) |
| 8 | `0xa03f2000` | `688` (`0x2b0`) | `0x0cbb5eac` | None | `DNK` / `ACL_SecureData` (`0x086a682c`, `0x0869fd58`, `0x084fa106`) |

### `SYS_CNF_write` persistence and `sys 2 7` vs `sys 2 9` safety contract

1. `SYS_CNF_write` (`0x082c5754`) validates `(table < 2, data_id < 0x26, size)`
   via `0x082c4fac`, copies the new item directly into RAM (`0x0a680168` for
   `DefaultTable`, `0x0a680944` for `ConfigTable`), and posts asynchronous
   message `0x7f/1` via `0x082c5560` to `*0x0cbfed24`.
2. The `SYS_CNF` writer task (`0x082c6240`) calls `0x082c55b4` -> `0x082c4a04`,
   which writes both internal `0x0ff0`-byte mirrors (`"CNF 04.03.00"` header +
   `0x082bcda0` checksum) into `0x0cbade4c` / `0x0cbafe4c` and calls
   `OSM_prom_write(table_id + 2, 0x1fe0)` (`0x0820da34`).
3. `OSM_prom_write` posts message `type=4` to the `OSM_prom` task
   (`*0x0cbfedd0`), which erases and programs NOR Flash sector `0xa03f4000`
   (Block 2) or `0xa03f6000` (Block 3) with its 16-byte `CMPL`/`0x3401` header.
4. **Effect timing**: RAM `ConfigTable` (`0x0a680944`) updates immediately; boot-only
   `VehicleType` gates (`secondary_app_entry`, `HDLMFD_RootInit`,
   `IOM_Sns_filterInit`) apply after reboot.
5. **Critical `sys 2 7` vs `sys 2 9` distinction** (`0x082c65f8` / `0x082c6eb0`):
   - `sys 2 7 1 1 <val>` checks `SYS_CNF_isTableValid(1)` (`0x082c5928`, tests
     `"CMPL"` magic `0x096251e0` at `0x0a680944`): if `ConfigTable` is currently
     invalid while `DefaultTable` is valid, it copies the entire `DefaultTable`
     into `ConfigTable` first before writing `DataId 1`.
   - `sys 2 9 1 1 <val>` calls `SYS_CNF_write` directly without that copy guard
     and is therefore only appropriate when `ConfigTable` is already valid.
   - `sys 2 8` fills the entire `0x07b6`-byte table with a single repeated byte,
     and `sys 2 99 0|1` zeroes `0x1fe0` bytes and erases the entire PROM block;
     neither should be used for activation or rollback.
   - Rollback is restoring the saved 2-byte original `VehicleType` via
     `sys 2 9 1 1 <saved_hex>`, verifying with `sys 2 1 1 1` and `sys 2 4 1`,
     and rebooting.

## 3. Resolved `VehicleType = 0x5245` tails

### Complete 26-entry `VehicleType -> label` formatter

Exact SH-4 evaluation of the binary-search switch at `[0x084f846e, 0x084f8750)`
over all 65,536 `u16` values resolves all 26 compiled labels, proving:

- **`0x5245 -> "D52E"`** (R35 GT-R): loaded via `mov.w @(0x084f864c),r1`
  (`0x5248`, `"UpperEnd"`) followed by `add #-3,r1` at `0x084f8556` -> `bra
  0x084f86ac` -> `0x096c8a04` (`"D52E"`).
- **`0x5341 -> "L53A,D53A,E53A"`** (V36 / G37 / EX35 family),
  `0x5342 -> "P53B"`, `0x5343 -> "P53C"`, `0x5344 -> "C53D,E53D"`,
  `0x5345 -> "L53E"`.
- `0x4244 -> "P42D,E42D"` (Z51), `0x6141 -> "X61A"`, `0x6142 -> "X61B"`.

All 26 entries follow Nissan's 2-digit BCD platform + ASCII suffix encoding.

### Hidden INFO kind-7 sheet `0x01a011d3`

- Global `0x099d5b58` (`0x01a011d3`) is **`"エコスコア"` (EcoScore)**: its
  handler `0x0928ed74` loads UI string ID `0x21ba` (`index="B2z"`,
  `0x098c21f4`) and score suffix `"/ 100"` (`0x09f450b8`), while `0x0928ee78`
  refreshes the `0..100` score and three sub-indicators every 200 ms.
- Action `0x64` in `0x0928f078` opens sub-sheet `0x099d5b50` (`0x01a011d1`),
  whose handler `0x0928ce14` binds title bar strings `0x21b5` (`"情報"`) and
  `0x21c3` (`"エコスコア履歴"`, EcoScore History).
- INFO filter `0x08ee489c` (at `0x08ee494a..0x08ee495c`) evaluates
  `0x08a841f0` (`VehicleType == 0x5245 && HevType == 0`) for kind `7` and
  computes `r8 &= -(r0 != 0)`, **showing** EcoScore when true and hiding it
  when false.

### `IOM_Sns_filterPls` (`0x0836171c`) physical signal and bypass rationale

- Caller `0x0835b87e` passes the hardware **vehicle speed pulse count**
  (`車速パルス`, forwarded to dead-reckoning sensor manager `"msg->A/sns"`) to
  `IOM_Sns_filterPls` (`0x0836171c`).
- When enabled (`*(u16*)0x09f7cd0a == 1`), if either the 1000 ms (`0x03e8`)
  timer (`0x09f7cd0c`, armed by `IOM_Sns_filterTimerSet` `0x08361840` on IGN
  bit `0x0100` transition at `0x0835fc6c..0x0835fc7c`) is active or
  `IOM_Sns_ReadSignalIgn` (`0x083616a8`) reports IGN-OFF (`0`), any non-zero
  pulse count is decremented by `1` (`add #-1, r8` at `0x0836179e`) and the
  timer is canceled (`0x083617e8`) to suppress a single spurious IGN-switching
  pulse edge.
- `IOM_Sns_filterInit` (`0x08361584`) disables this 1-pulse suppression
  (`*(u16*)0x09f7cd0a = 0`) on Navi family `3` (`M3H`/`PREMIUM`) for
  `HevType == 1` or `VehicleType in {0x5245, 0x5231, 0x5232}`. For a non-HEV
  V36 switched to `0x5245`, bypassing this filter affects only a single
  stationary IGN-transient speed pulse edge and has no impact on normal driving
  or CAN/MFD operation.

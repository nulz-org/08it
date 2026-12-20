# X2J92044 MFD Physical Entry, HDM/Override Gates, and V36 Hardware Contracts

## Evidence identity

This specification applies to `X2J/APP/APP.BIN` (`x2j-app-x2j92044`,
`35,443,668` bytes, mapped at `0x08002000`, SHA-256
`b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`).

Regenerate and verify the machine-readable report with:

```sh
uv run python tools/app_mfd_entry_v36_contracts.py
```

Tracked output: `refs/app-mfd-entry-v36-contracts-evidence.json`.

## 1. Physical and Alternate Entry to `MFD_ID_SHEET_MULTI_METER`

An exhaustive aligned-literal scan of the `MFD_ID_SHEET_MULTI_METER` sheet
global (`0x09990ef4`) across `APP.BIN` establishes that **exactly two** code
entry paths exist outside the MFD HMI module (`0x091e2230..0x091ef600`):

| Entry path | Function | Literal | Module | Trigger |
|---|---|---:|---:|---|
| Hard button `FUNCTION` | `0x08a8dcec` | `0x08a8ddac` | `0x35` | Kind-1 HMI event `0x105c` |
| Voice Menu (`Vmenu`) | `0x08f3da8c` (`Vmenu_GUI_hideSheet`) | `0x08f3de70` | `0x30` | Voice Menu policy `2`, category `0x12` (`"gotonext MFD \n"`) |

No touchscreen `INFO` / `STATUS` menu item opens `MFD_ID_SHEET_MULTI_METER`.

### 1.1 Exhaustive Center-Switch Table Audit (`0x09ec605c` -> `0x09ec6130`)

Both Center Switch (`0x0914c8bc`, `HMI_Sw_CenterSwCheckEvent`, `r3 == 0x0200,
r2 == 0x01000000`) and Keymicom (`0x0914cee0`, `HMI_Sw_Keymicom_CheckEvent`)
translate a physical switch code `key_no in 0..99` through the same 212-byte
`unit_id` lookup map (`0x09ec605c`, indexed by `HMI_sw_unitid.csw` at
`0x0a10ed0c`, default `0xd0`, updated by `HMI_Sw_InfoRpt` `0x0914d034` from
`IOM_SW:Notify_MmiInfoReport` `0x08339038`) into 12 tables of 100 `uint32`
event IDs (`0x09ec6130`, stride `0x190`):

- **Only 3 of 12 tables emit `0x105c` (`FUNCTION`)**, always at **`key_no = 0x3f` (`63`)**:
  - `Table[7]` (`0x09ec6c20`, 11 unit IDs: `0x11, 0x12, 0x1f, 0x26, 0x33, 0x34, 0x3b, 0x46, 0x5e, 0xb4, 0xc4`)
  - `Table[9]` (`0x09ec6f40`, 25 unit IDs: `0x20, 0x25, 0x29..0x2c, 0x30, 0x32, 0x35, 0x36, 0x39, 0x3d, 0x3f, 0x42, 0x5c, 0x72, 0x80..0x85, 0xc3, 0xc5, 0xc7`)
  - `Table[11]` (`0x09ec7260`, fallback `unit_id = 0xd0`, 70 active keys)
- All other 9 center-switch tables (`0..6, 8, 10`) have zero `0x105c` entries
  (`key[0x3f]` is `0x1000` inactive, except `Table[5]` `0x1053`).
- All 8 non-center switch tables – rotary (`0x09ec5e6c`), sub-`0x0202`
  (`0x09ec73f0`), rear (`0x09ec7410`, `0x09ec744c`), IR (`0x09ec746c`), front
  remote (`0x09ec786c`), secondary center (`0x09ec7c6c`), and steering wheel
  (`0x09ec80a4`, `HMI_Sw_StrSwCheckEvent` `0x0914cb50`) – contain **zero**
  `0x105c` entries. Steering wheel buttons cannot directly emit `0x105c`,
  though Voice Menu remains reachable via voice recognition.

### 1.2 Built-in `switch` Console Command and Hardware Secret Key Combos

`FUN_0914e900` implements the `switch [p1] [p2]` debug console command:

| Command | Effect | RAM / helper |
|---|---|---|
| `switch 1 <SWNo>` | Remaps center-switch `[I<<]` (`0x01020011`) to `<SWNo>` inside `0x0914c684` (`HMI SWITCH KEY CHG [I<<]->SWNo0x%x`). On Tables 7/9/11, `switch 1 0x3f` turns `[I<<]` into `FUNCTION` (`0x105c`). | `0x0a10ed50` |
| `switch 2` | Prints all five `HMI_sw_unitid` bytes (`csw`, `cswsc`, `sc`, `rsw`, `rrcsw`). | `0x0914e7c4`, `0x0a10ed0c..0x0a10ed10` |
| `switch 3 0 <uid>` | Overrides `HMI_sw_unitid.csw` (e.g. `switch 3 0 0xd0` selects Table 11). | `0x0914e7c4`, `0x0a10ed0c` |
| `switch 8 1` | Enables verbose HMI switch trace logging. | `0x0a10ed54` |

Four hardware button-combo state machines run in `0x0914d390..0x0914dc04`
(6000 ms window `0x1770`):

| Mode | Handler | Table | Sequence | Action |
|---|---|---|---|---|
| `console_mode` | `0x0914d390` | `0x09ec8524` (2x7) | `PUSHAUDIO` (`0x4a3b`) x3 -> `MAP` (`0x0102000c`) x3 -> `PUSHAUDIO` x3 | Calls `0x084ef81c(2)` (debug console enable) |
| `self_mode` | `0x0914d57c` | `0x09ec8644` (2x5) | `MAP` x3 -> `PUSHAUDIO` x2 -> `MAP` | Emits `0x1122` (`SELFCHK`) |
| `dev_mode` | `0x0914d57c` | `0x09ec866c` (2x4) | `PUSHAUDIO` x1 -> `MAP` x1 -> `PUSHAUDIO` x3 | Emits `0x1136` (learning data collection) |
| `func_mode` | `0x0914dc04` | `0x09ec87f0` (2x8) | `FUNCTION` (`0x0102003f`) x5 -> `ENTER` (`0x01020000`) x1 -> `FUNCTION` x2 | Emits `0x1137` (`SFUNCTIONNSM`) |

### 1.3 Action 9 (`aLONGTOUCH`)

`FUN_08ad3860` (`/SI/08/X2J9/SOFT/APP0044/HMI/HMS/SRC/hms_picture.c`) reads the
`hms_picture` widget tag at `*(uint32_t *)(widget + 0x98)`. Action 9 inside the
shared MFD sheet callback `0x091ec3dc` is a touchscreen picture-widget long
touch emitting kind-5 event `0x105c` (dispatched to terminal `0x08a8ea60`, not
to the kind-1 MFD entry selector).

## 2. Navigation Override (`0x090c740c`) and `HDM_Screen_JudgeInterrupt`

Both previously unresolved predicates inside `0x090c740c` are now closed:

1. **`0x08d55fe0` (`*(uint32_t *)0x0a067bc8`)**: HDD Map Update (`HUP`) active
   flag. Its only three literal references in `APP.BIN` are `0x08d55fcc` (clear
   to `0`, sole caller `0x090c19f4` in `HUP` `0x090c0a6c`), `0x08d55fe0`
   (getter), and `0x08d56000` (set to `1`, sole caller `0x090c3e34` in `HUP`
   `0x090c37dc`). During normal operation `*0x0a067bc8 == 0`; it is `1` only
   during an active HDD map update (`HUP`), when `0x090c740c` diverts `0x105c`
   to `SMNU_ID_SHEET_AREA_SELECT_LIST` or `NAVI_ID_SHEET_ISA_DIRECTION` via
   module `0x5b`.
2. **`0x08a84b50 -> 0x08a84960`**: queries `OBJ` slot 2 (`0x0a884b78[2]`,
   created by `0x083a4578` when `0x09f7cf48 == 1`) via `0x083a467c` /
   `0x083a4920` / `0x08368188` and returns true iff field `+0x04` is in
   `{5, 6}`.

`HDM_Screen_JudgeInterrupt` (`0x08c1648c -> 0x08c14c84 -> 0x08c1675e &
0x08c14d70`) maps module IDs through the 112-entry table at `0x09bcf968` and
evaluates a 30-predicate runtime state vector (`0x0a046058`) against the row
pointer in `0x09bd05dc[f1]`:

- `MFD` (`0x35`, `idx=67, f1=0x42, row=0x0a0403a4`) and `Vmenu` (`0x30`,
  `idx=61, f1=0x3c, row=0x0a0400d4`) have **byte-identical** 30-entry rows:
  18 blocking slots (`-1`, of which 16 have non-null predicates including
  reverse-driving alert `cond[19]=0x092a350c`, `HUP` map update
  `cond[20..21]=0x090c72dc/31c`, CDDB lookup `cond[8]=0x08ebd738`, and
  camera/AV/disclaimer/error overlays `cond[0..1, 7, 9, 12, 18, 23..28]`) and
  12 allowing slots (`6`, including `cond[13]=0x08a84c04`).
- `NavOvr` (`0x5b`, `idx=63, f1=0x3e, row=0x0a0401c4`) allows `cond[20..22]`
  (`6`), matching its role as the `HUP` map-update diversion target.

## 3. `HDLMFD` Startup Dependencies and Exhaustive `SYS_CNF` Audit

- `HDLMFD_RootInit` (`0x09200ecc`, gated on `VehicleType == 0x5245`) calls
  `SYS_Pwr_notifyReq` (`0x082c8d54`, 32-slot table `0x0a6813ec`), `0x09209508`
  (`bzero` `0x1b70` bytes at `0x0c9d68a8`), and `HDLMFD_OBJ_MapInfoSetEvt`
  (`0x09209cc8`, `OBJ_MapInfo` event 6).
- `HDLMFD_Task` (`0x09200c1c`) calls `0x09200f28 -> 0x09200f58(1)`
  (`_HDLMFD_Init`, 11 subsystem initializers `0x09201218..0x0921b934`, sets
  `*0x0ec44b08 = 1`, starts 20 ms timer `0x09201040`), then enters the
  `OSM_MsgRecv` (`0x08209e4c`) -> `0x09200c70` loop. Timer dispatcher
  `0x092010b4` schedules 20 ms (`0x09201178`), 100 ms (`0x092011a4`), 1 s
  (`0x092011c4`), and 60 s (`0x092011f8`) ticks.
- `EMS_Mgr_initByRoot` (`0x0928953c`) is a 20-byte print-only stub
  (`"EMS_Mgr_initByRoot() called\n"`) with zero runtime dependencies.
- **Exhaustive `SYS_CNF_autoSelRead` (`0x082c5330`) audit**: all 88 aligned
  literal slots in `APP.BIN` are referenced by SH-4 PC-relative `mov.l`
  instructions (`0` unreferenced function-pointer table entries). The central
  22-case feature-flag gate (`0x08c6c474 -> 0x08c6c48c`, cache `0x0a0480ec`)
  is the sole runtime reader of `DataId 10` (`Drive information`, case 1),
  `DataId 12`, `14`, `17`, `18`, and `19`, and has **zero** references in the
  MFD code range (`0x091e0000..0x09230000`), confirming statically that `Drive
  information` is not an MFD activation prerequisite. Multi-byte blocks
  (`Camera` lens/line, `Hands Free` zlib, `Parts Number`) are read through
  `0x082c53f4` / `0x082c503e` / `0x082c5128`.

## 4. Software-Side V36 Hardware Subsystem Contracts

### 4.1 Parking Brake (`BRK` / `PKB`) Polarity and Signal Routing

- `/SIGNAL` (`[PDIC_SGNL]` `0x08301f48 -> 0x08302110`) polls 13 MMIO
  descriptors at `0x0963ac60` (`0xb80f0002..0xb80f0042` and `0xff94100c`)
  covering all 18 hardware vehicle signals (`USBACQ..CDMACC`) through a
  5-sample debounce filter (`0x083021e8`). `BRK` (bit 6, `0x00040`), `RV`
  (bit 7, `0x00080`), `IGN` (bit 8, `0x00100`), and `MR` (bit 9, `0x00200`)
  are read together as a 4-bit field from `0xb80f0022` bits `6..9`.
- `GMGR_SGNL` (`0x0831a0b4`) applies a **hardcoded** polarity inversion in
  `0x0831a970`:
  - **Software-inverted (`0x00020390`)**: `TEL_EXIST`, `RV`, `IGN`, `MR`, `CDMACC`.
  - **Software-non-inverted (`0x0001fc6f`)**: `USBACQ`, `CCU`, `ILL_DET`, `DISP_OPEN`, `SDC`, **`BRK`**, `R_LAMP`, `FS_CONT`, `RESIN1..3`, `ACC`, `EJECT`.
  - **No `SYS_CNF` polarity toggle exists.** `BRK` has fixed hardware polarity
    opposite in software inversion to `RV`/`IGN` (matching standard 08IT
    ground-active `PKB` input vs +12V active `RV`/`IGN` inputs; harness pin
    `36 -> 65` must match this hardware polarity).
- The CAN fallback for `RV`/`BRK`/`ILL_DET` (`0x0831b680`, table `0x09642d08`:
  `0x548` byte 3 bits `0..1` = `RV`, bits `2..3` = `BRK`, `0x558` byte 1 bits
  `4..5` = `ILL_DET`) is gated on `(SYS_InfoRead(0x3e) & 7) == 4` (**Renault
  only**). On all Nissan/Infiniti units (`!= 4`), hardware mask `0x0003fdff`
  applies and `BRK`/`RV`/`IGN`/`ACC`/`SDC` come exclusively from `/SIGNAL`
  MMIO (with `iomsgi` debug override `0x09f769cc/d0` available in console).
- Driving-regulation gates (`0x08a84794` NAVI, `0x08a847c4` AUDIO) read
  `HMI_Global_Values` (`0x0e74627c[0..1]`, updated by `0x08a84a68`) and check
  bypass flags `0x082c03d8` (`*0x09f7480d & 0x40`) and `0x082c02fc`
  (`*0x09f7480d & 1`).

### 4.2 Camera (`DataId 27`/`28`, `SYS_INF_NAVT_SCAMERA`, `PMGR_CAMERA_DEV`)

- Hardware strap `SYS_InfoRead(0x3e)` encodes `CLASS = val & 0x18`,
  `TYPE = val & 7` (`2 = TM3H`, `3 = TPRE`), and **`SYS_INF_NAVT_SCAMERA =
  val & 0x20`** (JDM side-camera switch presence, printed by `0x0888b15c /
  0x0888b220 / 0x0888b2dc`).
- `0x08d7a294` reads `DataId 27` (`Camera system`) – when `DataId 27 == 3`,
  `0x08c4ea58() == 5`, or `0x082c22e8(8, 1) == 1`, it samples `GMGR_SGNL`
  `0x12` (`SDC`, masked off by `0x0831a9bc` for `SYS_InfoRead(0x3e) in {1, 9}`)
  and `0x17` (`R_LAMP`).
- `0x08d7b29c` reads `DataId 28` (`With or without anticipatory line`) and
  `0x082c22e8(8, 0)` (AVM bit) before calling `PMGR_Camera_CenterPNTStart`
  (`0x09264c2c`), which requires IGN-ON (`0x08319f48() == 1`) plus CAN handles
  `0x002` (steering angle) and `0x7c0` (camera/AVM calibration).
- `GMGR_SGNL` video-mux (`0x0831aa28`) switches GPIO ports directly between
  `MAP_RGB` (`case 1`), `REAR_CAMERA` (`case 2`: `0x14=0, 0x18=1, 0x27=0,
  0x28=1`), `SIDE_CAMERA` (`case 3`: `0x14=1, 0x18=1, 0x27=1, 0x28=0`), and
  `AUX_VIDEO` (`case 4`: `0x15=0, 0x18=1, 0x27=1, 0x28=1`).

### 4.3 Audio and Amplifier (`DataId 31 Output information`)

- `0x08d7ebac` packs an 18-byte Audio/Amp configuration frame at `0x0c645c5c`
  (byte-sum checksum at `+0x11`) from `DataId 3` (`destination`), **`DataId 31`
  (`Output information`, bits `1..2`, valid values `{0, 1, 2}`, rejects `val &
  3 == 3`)**, `DataId 4` (`Steering SW`), `SYS_InfoRead(0x3e)` (including
  `SCAMERA` bit `0x20`), `DataId 32/33` (`Antenna 1/2`), and `DataId 5`
  (`Steering`).
- `0x084805a0` caches `DataId 31` into `0x0d3ca590`.
- `0x08814a24` delegates `DataId 31 == 0` to `0x088149dc -> 0x0881493c`
  (`/AUDIO/PLAYER/SNDTN/SRC/acl_sndtn_cmn.c`), and returns `0` for `DataId 31
  in {1, 2}`.
- `0x08830488` returns mode `1` on Renault (`type == 4`) or `PREMIUM`
  (`type == 3`) when external/Bose amplifier feature `0x082c22e8(4, 0) == 1`
  and `DataId 31 == 1`, and mode `2` for `DataId 31 in {0, 2}` or non-`PREMIUM`
  / no-external-amp configurations.

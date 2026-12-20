# Option A Font Metrics, Option B Hardware Diff, BOT0001 Dual-Bank Flash, and /LOADING.DAT Contracts

This document records the static reverse-engineering contracts verified by
[`tools/app_localization_bot_contracts.py`](../tools/app_localization_bot_contracts.py)
and captured in
[`refs/app-localization-bot-contracts-evidence.json`](../refs/app-localization-bot-contracts-evidence.json).
All claims are derived read-only from the hash-verified source images registered
in [`defs/firmware-images.toml`](../defs/firmware-images.toml) (`x2j-app-x2j92044`,
`x2e-app-x2ed2001`, `x2e-app-x2ec2001`, and all six European `BOT` images).

## 1. Option A Font Engine, Glyph Metrics, Word-Wrap, and Regional Unit Audit

### 1.1 Embedded DynaComware `FDL Font` Tables

`X2J92044 APP.BIN` embeds six DynaComware (`DCW`) outline font blobs (`FDL Font`,
format `0x0100`, direct 4-byte Unicode offset table, `1000` units/em) directly
in the binary rather than in separate HDD files:

| Font role | `X2J92044` VA | Span (bytes) | Glyph count | Notes |
|---|---:|---:|---:|---|
| `jp_gothic_main` | `0x080cd024` | `1,111,681` | `65,510` | Full JIS/CJK kanji (`adv_x = 0` -> `1.0 em`), proportional kana, ASCII, `²`, `®` |
| `aux_symbol_1..4` | `0x081dc6a5..0x081df9af` | `2,190..6,082` | `112..127` | Specialized ASCII/symbol glyph subsets |
| `proportional_latin` | `0x081e023d` | `57,647` | `12,289` | **100% byte-identical** to `X2ED2001` `0x080ea760` (`78` printable ASCII + `℃`/`℉`) |

Master font table `0x0939b9dc` (`67` entries, stride `0x14`) and selector
`FONT_selectTable` (`0x080cbbd4`) govern glyph lookup:

- In proportional modes (`font_type == 0x80000002` or `2`), printable ASCII
  `0x20..0x7a` (except `#$&<>?@[\]^_\``) and `℃`/`℉` (`0x2103`/`0x2109`) route
  directly to the embedded European proportional Latin font at `0x081e023d`; all
  other glyphs fall back to `0x080cd024`.
- `DCW_GetGlyphMetrics` (`0x081efb78`) reads `flags = u32 >> 24` and
  `advance_x = i16` (units per `1000` em) when `flags & 1 != 0`.
- `DCW_GetCharWidth` (`0x081ee970`) computes pixel advance as
  `font_w if adv_x == 0 else (adv_x * font_w + 999) // 1000`.
- In fixed-width mode (`font_type == 0`), `getOutlineInfo` (`0x080cca98`) maps
  ASCII `A-Z`/`a-z` to fullwidth `U+FF21..U+FF5A` (`+0xfee0`) while halving the
  horizontal size (`font_w >> 1`), producing exact half-width Latin.

### 1.2 Word-Wrap Divergence (`0x08ade16c` vs `0x08adce70`)

The multiline text wrapper `HMI_wrapText` (`0x08ade16c`, `3,364` bytes) in
`X2J92044` has **zero non-address differences** relative to `X2ED2001`
(`0x0885f5f4`, `80` relocated 32-bit address literals only). Both builds share
the identical line-wrapping engine and space/boundary backtracker (`0x08adcb00`).

However, the codec predicate invoked at `0x08ade16c + 0xab8` diverges:

- **`X2J92044` `0x08adce70` (`18` B)**: returns true **only** for codec
  `0x80ff0003` (`Latin-1`, `encoding_id = 4`).
- **`X2ED2001` `0x0885e2f0` (`24` B)**: returns true for `0x80ff0003` (`Latin-1`)
  **or** `0x00040010` (`UTF-8`, `encoding_id = 7`).

Under Option A (`encoding_id = 2`, EUC-JP -> codec `0x80ff0002`), `0x08adce70`
returns `0`: `HMI_wrapText` still performs automatic line wrapping at the widget
margin, **but skips word-boundary backtracking (`0x08adcb00`)**, splitting words
at character boundaries for the **`256` strings** where European English omits
Japanese hard `\r` line breaks (for example `0x217a`, `0x217b`, and navigation
help dialogs). Two clean mitigations exist:

1. Data-only (zero code patches): pre-insert explicit `0x0d` (`\r`) breaks at
   ASCII word boundaries for those `256` multi-line paragraphs during Option A
   string packing.
2. Narrow code patch: extend the 18-byte predicate `0x08adce70` to also accept
   `0x80ff0002` (`EUC-JP`).

### 1.3 Exhaustive 5,630-String Width & Regional Unit Audit

Running the exact `DCW` width engine over all **`5,630`** Option A aligned
strings (with `OPTION_A_NON_ASCII_EUC_JP_MAP` applied to the 13 non-ASCII slots)
establishes:

- **Glyph coverage**: **`0` missing glyphs** across all `5,630` strings.
- **Proportional widths at `24` px**: median EN/JP max-line ratio = **`1.056x`**
  (`2,535 <= 1.00x`, `3,669 <= 1.25x`, `4,581 <= 1.50x` (`81.4%`),
  `1,049 > 1.50x`, `417 > 2.00x`, p90 = `1.834x`).
- **Fixed-width mode at `24` px**: median ratio = **`1.009x`**
  (`4,689 <= 1.50x`, `83.3%`).
- **Explicit `\r` line-break changes**: `25` increase, `5,349` equal, `256`
  decrease (candidates for pre-wrapping under EUC-JP).
- **11 regional metric unit / dash slots that Option A must preserve unchanged**:
  `0x00cd` (`Gk5`: `℃` -> `°F`), `0x2044`/`0x24d6` (`km/l` -> `-`),
  `0x2045`/`0x24d7` (`-` -> `l/100km`), `0x204f`/`0x4089` (`-` -> `MPH`),
  `0x206d`/`0x3f0a` (`x100kPa` -> `psi`), and `0x207a`/`0x3f2a` (`MPa` -> `psi`).
  Overwriting `0x206d` or `0x2044` would mislabel `X2J92044`'s metric gauge math
  (`0x091f3cc8` selects `0x206d` specifically for `KPA` mode).

## 2. Option B Hardware Subsystem Diff (`X2J92044` vs `X2ED2001` / `X2EC2001`)

### 2.1 OS Task Tables & Compiled Modules

Comparing the compiled OS task tables (`0x093a664c` in `X2J92044`: `114` tasks;
`0x090e59c8` in `X2ED2001`: `98` tasks) and normalized `.c`/`.h` build paths
(`402` common, `126` X2J-only, `52` X2ED-only) isolates the exact regional
hardware split:

- **Shared core (`89` tasks)**: `SYS_ctrl`, `SYS_Config`, `OSM_prom`, `PLD_Mgr`,
  `PLD_Exe`, `HDLMFD_Task`, `HDLMFD_File`, `MGR_BT`/`MGR_BT_TxRx`, `IOM_hdd`,
  `IOM_dvd`, `IOM_mec`, `IOM_aux`, `IOM_sns`, `UCM_mgr`, `ACL_task`/HDD/CD/USB
  players, `PMGR_AUDIO`, and `PMGR_CAMERA_DEV`.
- **`X2J92044`-only (`25` tasks + modules)**:
  - **ISDB-T DTV**: `AUDIO/PLAYER/DTV/SRC/acl_dtv_*.c` (`6` files, `ACL_Dtv_*`,
    `B-CAS`, `1SEG`, `XTP_DTV`).
  - **FM-Multiplex & Optical Beacon VICS**: `IOM_ifm`, `IOM_beacon`, `IOM_FMT`,
    `HDL_VICS`, `HDL_VICS_tcnv`, `VXS_ctrl`, `VXS_conv`, `trf_dat_vics_own.c`,
    `trf_vix_route.c`.
  - **ETC / ITS / DSSS**: `ITS_ARS`, `ITS_ARU`, `ITS_isa`, `ITS_dsss`,
    `mnu_etcs_common.c`, `HDLMFD_OBJ_ETCInfo*`.
  - **CarWings / DCM Telematics**: `10` `CWS_*` tasks, `TEL_dlc`, `PRB_task`,
    `PRB_CMP_task`, `CRM_task`, `hnw_{dat,voi}_dcm_mtx.c`.
  - **JDM Side Camera & HEV**: `SYS_INF_NAVT_SCAMERA`, `SYS_INF_NAVT_SUNCAMERA`,
    `EMS_mgr` (absent in `X2ED2001`).
- **`X2ED2001`-only (`9` tasks + modules)**:
  - **European RDS-TMC**: `HDL_TMC`, `HDL_TMC_Ccm`, `TMS_ctrl`, `TMS_conv`,
    `trf_ctl_tmc_route.c`, `res_navi_tmc_view.c`.
  - **European Radio / Rear Display**: `acl_radio_RDSplayinfo.c`,
    `acl_radio_hdplayinfo.c`, `AUDIO/PLAYER/DDU/SRC/acl_ddu_*.c` (`3` files).
  - **European Low-Price AVM**: `LPAVM_mgr` (`VCAN_R_LPAVM`).
  - **European VR/Media helpers**: `HIF_task`, `VGP_task`, `MUM_media`, `MUM_hdd`.

### 2.2 Compile-Time Hardcoded AM/FM Tuner Band Validators

Tuner band limits in `acl_radio` are **hardcoded at compile time** and are not
switchable via `SYS_CNF`:

| Build | AM/LW/MW Validator | Range (kHz) | FM Validator | Range (MHz) |
|---|---|---:|---|---:|
| `X2J92044` | `0x08808ae0` (`521 < f <= 1629`) | `522..1629` (step `9`) | `0x08808b06` (`7599 < f <= 9000`) | `76.0..90.0` |
| `X2ED2001` | `0x085ab024`/`0x085ab050` (`152 < f <= 1602`) | `153..1602` (LW+MW) | `0x085ab080` (`8749 < f <= 10800`) | `87.5..108.0` |

Running rebased `X2ED2001` (Option B) on JDM V36 hardware leaves only
`87.5..90.0` MHz of FM overlap with a JDM `76..90` MHz tuner front-end and drops
DTV, VICS, ETC, CarWings, and JDM Side Camera support. Option A on native
`X2J92044` avoids all of these regressions.

## 3. `BOT0001` Dual-Bank / `OPNG` Flash Architecture

The `4.13` MB `BOT` container (`4,127,476` B in `X2ED0001`/`X1EH0001`/`X3E80002`,
`4,127,188` B in `X2EC0001`/`X1EG0001`/`X3E50002`) is defined by the 4-entry
table at `0x0962d724` (queried by `pld_exe_boot_getAddr` `0x082df838`):

| Region ID | File offset | Size | Target NOR Flash (`P2`) | Contents |
|---:|---:|---:|---:|---|
| `0` | `0x000000` | `0x010000` (`64` KB) | `0xa0000000` | Immutable bank-select reset trampoline (byte-identical across all 6 BOTs) |
| `1` | `0x010000` | `0x170000` (`1,472` KB) | `0xa0010000` | Primary Bank 0 BOT linked at `0x00010000` (blank `0xffffffff` CMPL slot at `0x011000`) |
| `2` | `0x180000` | `0x100000` (`1,024` KB) | `0xa0180000` | `OPNG`/Boot-UI/HVAC-overlay/Error-screen module (`39` embedded PNGs; CMPL slot at `0x180000`) |
| `3` | `0x280000` | `EOF - 0x280000` (`~1,471` KB) | `0xa0180000` | Relinked Bank 1 failsafe BOT linked at `0x00180000` (exact `+0x170000` reloc on `27,353` u32 words vs Bank 0; CMPL slot at `0x281000`) |

### 3.1 Bank-Select Reset Stub & Three-Phase Fail-Safe Flash Commit

The `64` KB stub at `0xa0000000` exposes cold entry `0x000000` (`r2 = 0`) and
warm-reboot entry `0x000030` (`r2 = 0x30`, jumped to by `APP.BIN` `0x080037a0`).
At `0x000082..0x00009c`, it compares `*(u32*)0xa0181000` against `0x434d504c`
(`"CMPL"`):

- If `"CMPL"` is present at `0xa0181000`, it boots **Bank 1** (`0xa0180000 + r2`).
- Otherwise, it boots **Bank 0** (`0xa0010000 + r2`).

`DPLD_MGR_LOCAL_STS_BOT_PROG` (`0x082da2d8`, state table `0x0962b024`) validates
all three payload regions independently via `0x082df2b8 -> 0x082bcd14`
(`[0x011004..0x180000)`, `[0x180004..0x280000)`, `[0x281004..EOF)`, each summing
to `0x00000001` LE end-around carry across all `6 / 6` European BOT images) and
executes a power-fail-safe 3-phase commit without ever erasing region `0`:

1. **States 2–3 (`0x082df3d8` / `0x082df658`, region `3`)**: erase
   `0xa0180000..0xa02effff`, flash Bank 1 (`file 0x280000..EOF`), write `"CMPL"`
   at `0xa0181000`. Power loss during Phase 2 now boots Bank 1 safely.
2. **States 4–5 (region `1`)**: erase `0xa0010000..0xa017ffff`, flash Bank 0
   (`file 0x010000..0x180000`), write `"CMPL"` at `0xa0011000`.
3. **States 6–7 (region `2`)**: erase `0xa0180000..0xa027ffff` (atomically
   clearing Bank 1 `"CMPL"` at `0xa0181000` to switch boot back to Bank 0),
   flash `OPNG`/Boot-UI (`file 0x180000..0x280000`), write `"CMPL"` at
   `0xa0180000`.
4. **State 8 (`0x082df8f4`)**: verify regions `0`, `1`, and `2` in NOR Flash
   (`0x082def64`) and delete the staged `/<candidate>/BOT` directory
   (`0x082df978`).

Additionally, `SPLASH` loader `0x082e7050` refuses to flash SPLASH if
`*(u32*)0xa0181000 == "CMPL"`, preventing splash writes during an interrupted
BOT commit.

## 4. `/LOADING.DAT` Lifecycle & Resolution of Component 9 (`ECU`)

### 4.1 Complete `/LOADING.DAT` Lifecycle

Exactly six functions in `X2J92044 APP.BIN` reference `/LOADING.DAT` (path
selector `0x59` via `0x082dd74c`, `92`-byte record printed by `0x082db634` with
statuses `0=INIT`, `1=LOAD`, `2=OK`, `3=ERROR`, `4=SKIP`):

1. **Create (`0x082db2e0`)**: called solely by `0x082de8d0` (`PLD_Mgr` start in
   mode `0`).
2. **Write `old_cu`/`new_cu` (`0x082db350`)**: called solely by `0x082ddf5c`
   (`LOAD_MODE`).
3. **Update per-component status (`0x082db470`)**: called by `0x082de528` /
   `0x082de60c` (`1 = LOAD`) and `0x082de302` (`2 = OK`, `3 = ERROR`, `4 = SKIP`).
4. **Post-restart startup probe (`0x082c8cb4`)**: probes `/LOADING.DAT` (`0x59`),
   `/<family>/ECU_UP/DVD_MEC` (`0x1c`), `/<family>/BOT/BOT.BIN` (`9`), and
   `/<family>/ECU_UP` (`0x11`) in priority order and posts message `0x00a5` to
   `SYS_Load` (`0x082d2534`):
   - `1`: `/LOADING.DAT` present (no `DVD_MEC`) -> enters recovery/SAFE route
     (`state 0x10`, mode `0`).
   - `2`: `/LOADING.DAT` + `DVD_MEC` present -> resumes `ECU`/`ECU_AFTER`
     (`mode 4`, path `0x1c`).
   - `3`: no `/LOADING.DAT`, but `BOT.BIN` or `/ECU_UP` present -> resumes
     `BOT`/`SPLASH`/`ECU` (`mode 3`, path `0x0b`).
   - `0`: normal boot.
5. **Cleanup (`0x082db310`)**: called solely by `0x082de458` (`PLD_Mgr` terminal
   completion). Unlinks `/LOADING.DAT` only when `result == 0` or skippable
   `result == 8` (where `mode != 5`), and `mode != 4`. Real failures preserve
   `/LOADING.DAT` so the next reboot triggers recovery.
6. **Diagnostic dump (`0x082db634`)**: prints all 20 fields to console.

### 4.2 No Separate Proprietary `ECU` Binary Format

Component `9` (`DPLD_MGR_LOCAL_STS_ECU_PROG`, `0x082da438`, state table
`0x0962b15c`) does **not** parse a separate undocumented ECU binary container:

- `0x082e26b4` -> `0x082e2600` checks medium presence (missing medium returns
  fatal result `1` rather than skip `8`).
- `0x082e2794` -> `0x082e1c3c` recursively copies the source `/<family>/ECU_UP`
  directory (`selector 0x11`) onto HDD. Each peripheral file inside `ECU_UP` is
  then consumed by components `10..17` (common segment format) or dedicated
  background `DVD_MEC` (common segment format) and `BTFW` (two-record format).
- Component `18` (`DPLD_MGR_LOCAL_STS_ECU_AF_PROG`, `0x082da6f8`) waits for
  background `DVD_MEC`/`BTFW` completion (`0x082e6324`, `0x082e639c` msg `0x6e`)
  and deletes the staged `/<candidate>/ECU_UP` directory (`0x082e6408`).
- Component `20` (`DPLD_MGR_LOCAL_STS_AFTER_PROC`, `0x082dae54` -> `0x082e0be4`)
  reads `old_cu` (`selector 0x51`) and deletes the superseded family directory
  under `/dev1`.

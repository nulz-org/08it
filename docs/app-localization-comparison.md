# X2J92044 vs. European APP English Localization Analysis

## Scope and Evidence Identity

This analysis compares the owned Japanese `X2J92044` system application,
language tree, and skin tree against all six exact European `APP` images
registered in [`defs/firmware-images.toml`](../defs/firmware-images.toml)
(`X1EH2001`, `X2ED2001`, `X3E82004` from `NISSAN_LOADING` and `X1EG2001`,
`X2EC2001`, `X3E52005` from `X2EC2001`) plus their `X2E/LANG` and `X2E/SKIN`
trees.

Reproduce and verify the deterministic machine-readable report
[`refs/app-localization-comparison.json`](../refs/app-localization-comparison.json)
with:

```sh
uv run python tools/app_localization_compare.py \
  --output refs/app-localization-comparison.json
uv run python tools/app_localization_compare.py \
  --check refs/app-localization-comparison.json
```

No source image is modified, no patched binary is emitted, and no map, POI,
CDDB, OpenMG, phone, or personal data is accessed.

## 1. Extra European Family-Bound Runtime Paths

Normalizing the three-byte family token yields 46 unique family-bound paths in
`X2J92044`, 81 in `X2ED2001` (+35), and 88 in `X2EC2001` (+42). Every extra
European path lies strictly under `/<FAMILY>/LANG`:

- `X2ED2001` adds 35 paths covering `/<FAMILY>/LANG`, `/<FAMILY>/LANG/VOICE`,
  `/<FAMILY>/LANG/VOICE/USR`, and regional voice subtrees (`CC`, `DT`, `FR`,
  `GE`, `IT`, `KR`, `MC`, `PR`, `RU`, `SA`, `SP`, `UK`).
- `X2EC2001` adds 7 additional paths over `X2ED2001`: voice-recognition
  grammar files `/<FAMILY>/LANG/VOICE/USR/R{FR,GE,IT,NL,PO,SP,UK}00261.TGM`.
- Zero extra paths belong to `CNFTBL`, `SKIN`, `BOT`, `DSP`, `ECU_UP`, radio,
  or Bluetooth.

## 2. CNFTBL, SYS_CNF, and MFD Startup Compatibility Across All Seven APPs

Every one of the seven registered APP binaries (`X2J92044` and all six
European APPs) compiles the exact same configuration reader and `SYS_CNF`
binary layout:

| Component | Status across all 7 APPs |
|---|---|
| `CONF08_*.BIN` and `FAC_DEBUG.BIN` filenames | Identical (`CONF08_M3H.BIN`, `CONF08_N2DIN.BIN`, `CONF08_PREMIUM.BIN`, `CONF08_W2DIND.BIN`, `CONF08_W2DINM.BIN`, `FAC_DEBUG.BIN`) |
| `CNFTBL` selector (`128 B`, `0x08d7e99e` in X2J) | Byte-identical |
| `CNFTBL` validator (`40 B` instruction body + `0x07bc` check) | Byte-identical (only the trailing 4-byte helper literal pointer differs per link layout) |
| `CNFTBL` transformer (`128 B`, `0x07d0` -> `0x07b6`) | Byte-identical |
| `SYS_CNF_loadTable` (`96 B`) and `SYS_CNF_autoSelRead` (`128 B`) | Byte-identical |
| `SYS_CNF` metadata table (`43` entries: `0..37` items + `38..42` block views) | Identical sizes, relative offsets, and `0x7dc` `DefaultTable`-to-`ConfigTable` stride |
| `root_getVehicleType` (`SYS_CNF` data ID `1`) | Byte-identical (`50 B`) |
| `HDLMFD_RootInit` (`64 B`) and `VehicleType == 0x5245` near `HDLMFD_Task` | Present in all 7 APPs |

Two structural differences distinguish the three builds:

1. `root_getHevType` (`SYS_CNF` data ID `20`) exists in `X2J92044`
   (`root_getter_data_ids = [62, 1, 20, 22, 10]`) and is absent in all six
   2014 European APPs (`[62, 1, 22, 10]`). The 43-entry `SYS_CNF` metadata table
   does not shift; European builds simply omit that root getter and the
   corresponding `EMS_mgr` branch on the startup gate.
2. `NISSAN_LOADING` APPs (`X1EH2001`, `X2ED2001`, `X3E82004`) compile the same
   12 `VcanInfoGet_*` getters and a byte-identical `342 B` `HDLMFD_VcanInit` as
   `X2J92044`. `X2EC2001` ISO APPs (`X1EG2001`, `X2EC2001`, `X3E52005`) add a
   13th getter, `VcanInfoGet_HEV_GenStat_ITM` (CAN ID `0x36d`), alongside the
   7 `.TGM` grammars and 58 additional PNG assets per RCL skin cluster.

## 3. Persistent-State Schema Tags (SRAM, BT, GAP, MUM)

All six European APPs retain `X2J`-prefixed persistent-state tags internally,
which is why earlier `X2E`-only token scans did not flag them:

| Persistent contract | `X2J92044` | `X2ED2001` / `X2EC2001` | Runtime consequence |
|---|---|---|---|
| SRAM layout schema (`310 B` byte-identical consumer) | `X2J02-00SRAM` | `X2J03-00SRAM` | Bytes `0..5` differ (`X2J02-` vs `X2J03-`), triggering the SRAM major-reset route on transition in either direction |
| SRAM directory debug label (`26 B` byte-identical consumer) | `X2J02-00` | `X2J03-00` | Diagnostic formatter output only |
| Bluetooth SRAM record schema | `X2J1` | `X2J1` | Exact match; record-format migration is not triggered |
| Bluetooth GAP config schema | `X2J1` (adjacent `0100`) | `X2J1` (adjacent `0100`) | Exact match; GAP default reset is not triggered |
| MUM `SYSTEM_AREA` adjacent release | `X2J92044` | None | Release reporting metadata only |

## 4. Compiled UI String Tables and INDEX (0x58) Alignment

`LANG/` does not hold UI text in either region (`9` JP voice files in `X2J` vs
`96` byte-identical EU voice/TTS/VR files across `X2ED` and `X2EC`). All
application UI strings are compiled into `APP.BIN` and indexed by a 24-byte
language descriptor table paired with a 12-byte console metadata table:

- Every language pointer table has exactly `25,236` (`0x6294`, stride `0x18a50`)
  `uint32_t` entries.
- `X2J92044` (`0x098ea228`) compiles one active language (`lang_id 0x01`/`0x02`
  `JAPANESE`, `encoding_id = 2`, EUC-JP, table at `0x09fe6a60`, `8,815` non-null
  slots) plus the diagnostic `INDEX (for NAVI UNIT)` table (`lang_id 0x58` at
  `0x09fff4b0`, `17,359` non-null 3-character resource codes).
- `X2ED2001` (`0x09724c70`) and `X2EC2001` (`0x097301a8`) compile eight active
  UTF-8 languages (`encoding_id = 26` / `0x1a`: `0x03` English, `0x04` French,
  `0x07` German, `0x08` Spanish, `0x09` Italian, `0x0b` Dutch, `0x0c`
  Portuguese, `0x0d` Russian) plus `lang_id 0x58` `INDEX`.

Aligning `X2J92044` and `X2ED2001` via their shared `INDEX` (`0x58`) tables
shows a single one-slot insertion in `X2ED2001` at slot `7848`
(`Rearwide Camera`):

- Slots `0..7847` align at shift `0`; slots `7849..25234` align at shift `+1`.
- Out of `8,815` non-null `X2J92044` UI slots:
  - `8,037` match an explicit non-null `INDEX` code (`5,304` have an `X2ED2001`
    English string).
  - `732` have null `INDEX` codes in both binaries at the same aligned slot
    (`326` have verified `X2ED2001` English translations such as `Low Cost AVM`,
    `Buzzer Volume`, `Parking Sensors`, and `Moving Object Detection(MOD)`).
  - Total factory English coverage is `5,630 / 8,815` (`63.87%`). The remaining
    `3,185` slots are primarily Japan-specific features (DTV/B-CAS, VICS,
    CARWINGS, ETC, katakana CDDB reading).
  - Inside the MFD UI window (`X2J` slots `8080..8164`), `36 / 43` non-null
    entries match official `X2ED2001` English strings directly (including all
    core gauges, NISMO, stopwatch/USB export, preset resets, and detailed log
    output).
- Only `13` of the `5,630` matched English strings contain non-ASCII characters
  (`°`, `°C`, `°F`, `Français`, `·`, `Ãã-`, and three `☼/\uf082` icon glyphs).
  The remaining `5,617` strings are pure 7-bit ASCII, which is a strict subset
  of EUC-JP and is already rendered by `X2J92044` (for example
  `OIL TEMP：エンジン油温` and `BOOST：ブースト圧`).

### Language Runtime Stack and Codec Parity

Decompilation and binary comparison confirm that `X2J92044` and `X2ED2001` link
the exact same language-selection and text-decoding stack:

| Routine | `X2J92044` VA | `X2ED2001` match | Role |
|---|---:|---:|---|
| `HMI_LANG_selectLanguage` (`156 B`) | `0x08aea774` | `0x0886bcfc` (exact) | Loads encoding ID, slot count (`25,236`), override count, main pointer table, and override table into globals `0x09fe6a48..0x09fe6a58` |
| `HMI_LANG_getStringEncoding` (`174 B`) | `0x08aead84` | `0x0886c30c` (exact) | Returns active encoding ID (`2` = EUC-JP) or per-string override encoding ID from `0x098d9230` |
| `HMI_LANG_getStringById` (`114 B`) | `0x08aeaf0c` | `0x0886c494` (exact) | Resolves string pointer from `0x09fe6a60` with per-ID override lookup in `0x098d9230` |
| `HMI_encodingToCodecId` (`186 B`) | `0x08ae8b5c` | `0x0886a004` (exact) | Maps `2 -> 0x80ff0002` (EUC-JP), `4 -> 0x80ff0003` (Latin-1), `0x1a -> 0x00040010` (UTF-8) |
| `EUC_JP_decoder` (`264 B`) | `0x083ba74c` | `0x082c33f4` (prefix24) | Decodes 7-bit ASCII (`0x00..0x7f`) directly to UCS-32 and multibyte EUC-JP (`>= 0x80`) |
| `Latin1_decoder` (`24 B`) | `0x083ba854` | `0x082c34fc` (exact) | Used by the 4 Latin-1 override entries at `0x098d9230` (`2005` `TM`, `2006` `®`, `11360`/`13053` `kgf/cm²`) |
| `UTF8_decoder` (`200 B`) | `0x083bad40` | `0x082c37dc` (exact) | Compiled into `X2J92044` codec table `0x0966ed3c` (`24` entries) |

Keeping `encoding_id = 2` (EUC-JP) and leaving the 4 Latin-1 override entries
at `0x098d9230` untouched allows all `5,617` pure-ASCII English strings, the
`13` non-ASCII slots mapped to native X2J EUC-JP/ASCII bytes (`°` -> `0xa1eb`,
`℃` -> `0xa1ee`, `°F` -> `0xa1eb 0x46`, `Francais`, `・` -> `0xa1a6`,
`゜` -> `0xa1ac`, `Symbols`, and ASCII `DISP`/`STATUS` button prompts), and all
`3,185` kept Japan-only EUC-JP strings to coexist in the stock JDM font without
mojibake.

### String-Pool Capacity, Pointer-Isolation Proof, and In-Memory Option A Projection

In-place byte overwrite fails for `1,661` of the `5,630` matched strings whose
English text is longer than the EUC-JP original (`3,643` fit in place).
However, repacking the deduplicated string pool and updating pointers inside
the `0x09fe6a60` table fits without relocating code or adding memory sections:

- Current `X2J92044` JP string pool `[0x098ad1c8, 0x098d922e)`: `180,326 B`
  (`7,010` unique strings).
- Non-emitting in-memory Option A projection
  (`project_option_a_x2j_english_repack`):
  - Repacks `6,948` unique 4-byte-aligned EUC-JP/ASCII strings (`5,630`
    translated English slots including all `13` mapped non-ASCII entries +
    `3,185` preserved JP-only slots) into `173,444 B` (`+6,882 B` headroom
    inside `[0x098ad1c8, 0x098d922e)`, plus `69,436 B` spare in the diagnostic
    `INDEX` pool).
  - Updates `8,812` pointer slots in `0x09fe6a60` and recomputes the trailing
    end-around-carry checksum word (`0x8ca412d7`, valid), projecting to SHA-256
    `d93bdd084735c873ff03aa48273d9e8a7387f196fb39810229e143ec7553d556`.
  - Changes zero bytes outside the string pool, the `0x09fe6a60` pointer table,
    and the final 4-byte checksum word; all `8,815` active slots pass strict
    EUC-JP round-trip readback.
- Scanning every aligned 32-bit word outside `[0x09fe6a60, 0x09fff4b0)` finds
  only three coincidental values matching string addresses (`0x081b7ec4`,
  `0x0862efd0`, `0x08b89fb4`), and **zero (`0`)** SH-4 `mov.l @(disp,PC),Rn`
  instructions load any of them (`0x08b89fb4` is loaded only as 16-bit `mov.w`
  constants). Every runtime reference into the JP UI string pool passes through
  the `0x09fe6a60` pointer table.

## 5. SKIN/ RCL Cluster and Regional Subsystem Comparison

- `SKIN/SPLASH/`: 9 of 12 splash files (`SPLASH_N.RCL` and `SPLASH_G.RCL`) are
  byte-identical between `X2J` and `X2ED`/`X2EC`. Only `TYPE0`, `TYPE4`, and
  `TYPE8` (`SPLASH_I.RCL`, `475,764 B` vs `483,540 B`) differ, and only in the
  final three Infiniti opening-animation fade-out frames (zero text glyphs).
- `SKIN/IMAGE/COLOR0..5/CLUSTER*.RCL`: All six cluster containers use four
  big-endian sub-tables (sub-tables `0` and `1` hold Day/Night assets; `2` and
  `3` are empty) organized into `69` sections in `X2J` vs `73` sections in
  `X2ED`/`X2EC`, with 16-byte `(day_off, night_off, day_size, night_size)`
  records per section. In `COLOR0/CLUSTER1.RCL`:
  - `X2J`: `5,026` unique PNGs (`3,477` in sub-table 0, `1,552` in sub-table 1),
    index table at `0x57c`, `287` non-zero section header words, `21` records
    in group 0.
  - `X2ED`: `5,071` unique PNGs (`4,579` shared with `X2J`, `447` X2J-only,
    `492` X2ED-only), index table at `0x5bc`, `303` section header words, `5`
    records in group 0.
  - Section alignment across `X2J` (`69` sections) vs `X2ED` (`73` sections):
    `40` `X2J` sections are 100% byte-identical to `X2ED` (including all
    `800x480` full-screen backgrounds in sections `4`, `5`, and `46`), `8`
    partial sections contain zero `X2J`-only PNGs (strict subsets of `X2ED`),
    `5` sections are `X2J`-only (`0, 1, 3, 10, 11` = `145` unique PNGs), `8`
    sections are `X2ED`-only (`1, 24, 27, 28, 32, 51, 59, 60` = `314` unique
    PNGs), and `16` partial sections carry the remaining `302` `X2J`-only PNGs.
    All six color themes (`COLOR0..5`) share the exact same `21`
    `X2J`-only-bearing sections (`[0, 1, 3, 5, 6, 10, 11, 25, 34, 38, 39, 46,
    50, 52, 55, 56, 58, 59, 61, 62, 67]`).
  - Complete visual and hash-bound audit of all `447` `X2J`-only PNGs in
    `COLOR0/CLUSTER1.RCL` (`x2j_only_graphics_audit`):
    - **Zero (`0`)** MFD graphics, audio graphics, settings graphics, or
      standard menu buttons carry embedded Japanese text (all UI button labels
      are drawn dynamically from the `APP.BIN` string table over blank chrome
      frames).
    - `420 / 447` (`93.96%`) of `X2J`-only PNGs are completely text-free
      (blank chrome button frames, progress bars, dividers, `47` Japanese
      prefecture silhouettes in section `59`, DTV colored buttons in section
      `38`, CarWings operator icons in section `39`, and facility pictograms).
    - Only **`27` unique PNGs** (`19` section/record slots, `0.54%` of all
      `5,026` PNGs) contain embedded Japanese text:
      - `23` unique PNGs (`15` slots) belong exclusively to Japan navigation,
        highway toll gates, and map previews (`s10:r3` stop sign `止まれ`, `s52`
        12 JP highway/parking/Rurubu POI badges, `s58:r96..97` `ETC 一般`/`一般`,
        and `s62:r107..111` 8 Tokyo/Yokohama map previews).
      - Only `4` unique PNGs (`4` slots) appear outside navigation: `s46:r14`
        (`圏外` out of service, `50x30`), `s46:r15` (`圏内` in service, `50x30`),
        `s58:r102` (`情報・` + CarWings header emblem, `140x40`, the sole
        color-themed slot varying across `COLOR0..5`), and `s67:r21` (`重複`
        phonebook duplicate badge, `45x30`).
    - All `43` unique PNGs (`44` occurrences) embedded inside `X2J92044 APP.BIN`
      itself are text-free (LHD lane-guidance arrows/junctions, dividers,
      no-entry signs, and blank blue Japanese route shields).
    - Consequently, Option A requires **no modification** to `SKIN/` RCL files.
  - `X2EC`: `5,129` unique PNGs (exact superset of `X2ED` + `58` PNGs confined
    solely to section `55`, aligned with `0x36d` HEV support).
  - Because RCL section counts and indices are shifted per region, a European
    APP cannot be paired safely with `X2J` `SKIN/IMAGE/*.RCL` files; Option B
    requires its matching European `SKIN/` tree, while Option A keeps `X2J`
    `SKIN/` completely untouched.
- Regional hardware/service strings confirm substantial non-UI divergence:
  `X2J92044` emphasizes `DTV_` (`530` vs `177`), `VICS` (`758` vs `314`), and
  `CARWINGS` (`158` vs `41`), whereas `X2ED2001`/`X2EC2001` emphasize `TMC_`
  (`361` vs `11`), `RDS_` (`14` vs `5`), and `XMRADIO` (`15` vs `3`).

## 6. Option A vs. Option B Decision Matrix

| Criterion | Option A: `X2J92044` String-Table Localization (Primary) | Option B: Rebased `X2ED2001` APP + EU `SKIN`/`LANG` (Experimental) |
|---|---|---|
| Base executable | Preserved owned `X2J92044` (`2016-02-23`) | Rebased `X2ED2001` (`2014-08-20`, `243` family-token edits) |
| `CNFTBL` / `SYS_CNF` / `BOT` / `DSP` | 100% native | `CNFTBL`/`SYS_CNF`/`DSP` compatible; `BOT` mismatch and `X2J03-00SRAM` major reset |
| Persistent SRAM state | Preserved (`X2J02-00SRAM`) | Major SRAM reset (`X2J02-` -> `X2J03-`) on switch and rollback |
| MFD `0x5245` + 12 CAN frames + Stage-0/1/MFM1 hooks | 100% preserved and verified | `0x5245` and 12 CAN frames present in `X2ED2001`, but all hook/RAM addresses require re-porting |
| English UI coverage | `5,630 / 8,815` (`63.87%`) factory English directly from `X2ED2001` (`36 / 43` MFD slots); `+6,882 B` pool headroom + `69 KB` `INDEX` pool; all `13` non-ASCII slots mapped cleanly to native EUC-JP/ASCII | Native 8-language UI (`EN/FR/DE/ES/IT/NL/PT/RU`) + `Select Language` menu |
| Pre-rendered graphic buttons (`SKIN/IMAGE/*.RCL`) | No RCL edits required: `0` MFD/menu JP-text PNGs; only `4` non-navigation JP badges (`圏外`/`圏内`/`情報・`/`重複`) and `23` JP-only navigation/ETC/map PNGs out of `5,026` (`0.54%`); `0` JP-text PNGs in `APP.BIN` | Fully English/EU when paired with `X2ED` `SKIN/` (`492` EU-only PNGs) |
| Regional hardware risk (FM band, Japanese tuner, DTV/VICS, display/camera board) | Zero regression (native Japanese hardware drivers retained) | Compile-time hardcoded EU FM `87.5..108.0 MHz` / LW+MW `153..1602 kHz` (only `2.5 MHz` overlap with JDM `76.0..90.0 MHz`), `25` X2J-only OS tasks and `126` X2J-only `.c`/`.h` modules absent (DTV, VICS/FM-Mux/Beacon, ETC, CarWings/DCM, JDM Side Camera, HEV `EMS_mgr`) |
| Remaining verification before hardware test | Pre-break the `256` EU EN strings without `\r` (or patch 18-byte `0x08adce70`), preserve `11` regional metric unit slots (`0x00cd`, `0x2044`/`0x24d6`, `0x2045`/`0x24d7`, `0x204f`/`0x4089`, `0x206d`/`0x3f0a`, `0x207a`/`0x3f2a`), and visually check top proportional-overflow strings on bench hardware | Obtain target `X2J` BOT dump, accept EU radio-band & JDM peripheral loss, verify SRAM reset recovery and rollback on duplicate HDD |

## Summary

Option A (repacking the isolated `X2J92044` UI string pool `[0x098ad1c8,
0x098d922e)` and updating `0x09fe6a60` pointers with `INDEX`-aligned factory
English strings from `X2ED2001`, while leaving executable code, `BOT`, `DSP`,
`CNFTBL`, SRAM, BT, and Japanese hardware drivers untouched) is structurally
feasible without code relocation and preserves all verified MFD and stage-0/1
work. Embedded DynaComware `FDL Font` metrics (`0x081e023d`, byte-identical to
`X2ED2001` `0x080ea760`), zero missing glyphs across all `5,630` Option A
strings, the `0x08adce70` word-wrap codec gate divergence (`0x80ff0003` vs
`0x80ff0003 | 0x00040010`), the `11` metric unit slots to preserve, and the
complete Option B OS-task/source/tuner hardware diff are documented in
[`app-localization-bot-contracts.md`](app-localization-bot-contracts.md).
Option B (`X2ED2001` rather than `X2EC2001`, because `X2ED2001` shares
the exact 12-frame `HDLMFD_VcanInit`) is confirmed compatible at the `CNFTBL`
and `SYS_CNF` layer, but requires paired `X2ED` `SKIN/` RCLs, triggers a major
SRAM reset (`X2J02-` -> `X2J03-`), hardcodes European FM/MW/LW tuner bounds,
and omits JDM DTV, VICS, ETC, CarWings, Side Camera, and `EMS_mgr`.

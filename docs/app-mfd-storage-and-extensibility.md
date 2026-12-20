# APP.BIN MFD Storage Formats (`MTRINFO.dat`, `TIME`, `TLOG`) and Extensibility Bounds

## Evidence boundary

This contract applies strictly to `X2J/APP/APP.BIN` (`x2j-app-x2j92044`,
SHA-256 `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`,
mapped at `0x08002000`). Regenerate and verify the deterministic report with:

```sh
uv run python tools/app_mfd_storage_and_extensibility.py \
  --output refs/app-mfd-storage-extensibility-evidence.json \
  --check refs/app-mfd-storage-extensibility-evidence.json
```

All binary codecs (`parse_mtrinfo`/`build_mtrinfo`, `parse_time_records`/
`build_time_records`/`format_time_csv`, `parse_tlog`/`build_tlog`,
`parse_file_list`/`build_file_list`) live in
`tools/app_mfd_storage_and_extensibility.py`.

## 1. `/USER/MFD/MTR/MTRINFO.dat` (124 bytes, HDD drive 4, descriptor 11)

`MTRINFO.dat` stores the active MFD scene, the four editable Custom pages
(scenes `1..4`, each with 7 palette slots), Nismo mode, and `LapLogSw`:

| Offset | Size | Type | Field | Runtime contract |
|---|---:|---|---|---|
| `0x00` | 4 | `u32` | `active_scene` | Normalized via `active_scene % 11` (`0x092f3880`) in `0x091e7040` |
| `0x04` | 28 | `u32[7]` | `custom_scene_1_palettes` | Copied directly to `0x0c821dfc + 0x00` (`[7, 0, 0, 3, 0, 0, 4]` default) |
| `0x20` | 28 | `u32[7]` | `custom_scene_2_palettes` | Copied directly to `0x0c821dfc + 0x1c` (`[0, 2, 3, 4, 10, 6, 5]` default) |
| `0x3c` | 28 | `u32[7]` | `custom_scene_3_palettes` | Copied directly to `0x0c821dfc + 0x38` (`[1, 0, 0, 1, 0, 0, 1]` default) |
| `0x58` | 28 | `u32[7]` | `custom_scene_4_palettes` | Copied directly to `0x0c821dfc + 0x54` (`[0, 1, 1, 1, 1, 1, 1]` default) |
| `0x74` | 4 | `u32` | `nismo_mode` | `0` or `1` -> `0x0a171c44` (`0x091e9170`) |
| `0x78` | 4 | `u32` | `lap_log_sw` | Forced to `0` on restore unless `nismo_mode == 1` (`0x091e9134`) |

Palette index mapping (from `mfd 6` help in `0x091e1028`):
`0 = Meter Big`, `1 = Small Left Top`, `2 = Small Center Top`,
`3 = Small Right Top`, `4 = Small Left Bottom`, `5 = Small Center Bottom`,
`6 = Small Right Bottom`.

Key integrity and lifecycle findings:

- **No magic, version, or checksum**: `0x09218e2c` enforces only `file_size == 124`
  (or `0` for an empty file). Any other size returns error `9`, unlinks the file
  (`IOM_Stg_unlinkFunc`), and recreates an empty placeholder (`0x09218570`).
- **No content-ID range validation on restore**: `0x091e7040` copies all 28
  palette words verbatim into `0x0c821dfc`.
- **Save-time Circuit mode sanitization**: Before sending `0x119e` SAVE,
  `0x091e5904` calls `0x091e5a98(buf, 0x20)` to replace any temporary Circuit
  mode entry (`internal 32 / 0x20`) across all four custom scenes with empty
  slot `1` (`NONE`).

## 2. `/MFD/TLOG/TLOG*.dat` (USB drive 7, descriptors 0..2, 50 Hz)

Nismo Detailed LapLog writes a pure binary little-endian stream composed of an
8-byte file header (descriptor `0`), a `1,048`-byte (`0x418`) session metadata
block (descriptor `1`, offset `0x08`), and a stream of `68`-byte (`0x44`) 50 Hz
telemetry records (descriptor `2`, starting at offset `0x420` = `1,056` bytes):

- **Buffering and flush policy**: `0x09210a1c` fills a `1,000`-entry ring at
  `0x0ec68538`; once `>= 950` (`> 949`, ~19 s) samples accumulate, it copies
  `900` samples (`0x384 * 68 = 61,200` B) into one half of the `0x21778`-byte
  double buffer at `0x0ec46dc0` (`0x0428 + 2 * 0x109a8`) and schedules a USB
  write (`0x09212ab8`).
- **Single-session cap**: `0x09212ab8` enforces `sample_count <= 179,999`
  (`0x0002bf1f`), capping each file at **`180,000` samples = exactly 1 hour at
  20 ms** (`12,241,056` bytes ~= `11.67 MiB`) before terminating logging with
  error `32` (`0x20`, popup `0x217b`).

### File prefix (`0x000..0x41f`, `1,056` bytes)

| Offset | Size | Type | Field | Source |
|---|---:|---|---|---|
| `0x000` | 4 | `u32` | `format_version` | Constant `1` written at `0x0ec46dc0 + 0x08` by `0x09210dcc` |
| `0x004` | 4 | `u32` | `reserved` | Zeroed by `0x0921078c` |
| `0x008` | 2 | `u16` | `vcl_id` | `*(u16*)0x0ec45cb4` copied by `0x09210dcc` |
| `0x00a` | 2 | `u16` | `pad` | `0` |
| `0x00c` | 8 | `GpsDateTime` | `start_time_local` | `s16 year, u8 month, day, hour, min, sec, pad` from `0x0ec45cb4 + 0x70` |
| `0x014` | 128 | `u8[128]` | `cleared_block` | Zeroed by `bzero(..., 0x80)` in `0x09210dcc` |
| `0x094` | 908 | `u8[908]` | `metadata_tail` | Zeroed by `bzero(0x0ec46dc0, 0x21778)` |

### 68-byte (`0x44`) telemetry sample (`0x09210a1c` + `0x09210f58`)

| Offset | Size | Type | Field | Source in `0x0ec45cb4` (`HDLMFD_current_data`) |
|---|---:|---|---|---|
| `0x00` | 4 | `u32` | `tick_10ms` | `0x09370340` 10 ms system tick (`+0xf80`) |
| `0x04` | 4 | `u8[4]` | `lap_time_mark` | `section_time` `HH,MM,SS,CC` (`+0xf78`, written by `0x09210f58` on lap marker) |
| `0x08` | 2 | `u16` | `lap_separator` | `0` normal, else `1=START, 2=STOP, 3=MARKER, 9=END` (`0x09210f58`) |
| `0x0a` | 2 | `u16` | `eg_rpm_0` | `+0x06` (`0x180 EngineRPM` sample 0) |
| `0x0c` | 2 | `u16` | `open_accele_pedal_0` | `+0x02` (`0x180 RawSensor` sample 0) |
| `0x0e` | 2 | `s16` | `rudder_strg_0` | `+0x0e` (`0x002 SteeringAngle` sample 0) |
| `0x10` | 2 | `u16` | `eg_rpm_1` | `+0x08` (`0x180 EngineRPM` sample 1) |
| `0x12` | 2 | `u16` | `open_accele_pedal_1` | `+0x04` (`0x180 RawSensor` sample 1) |
| `0x14` | 2 | `s16` | `rudder_strg_1` | `+0x10` (`0x002 SteeringAngle` sample 1) |
| `0x16` | 2 | `u16` | `eg_coolant_temp_20` | `+0x16` (`0x2d5 EngineCoolantTemp`) |
| `0x18` | 2 | `u16` | `g_force_accele` | `+0x34` (`0x292 LONG_ACC_02`) |
| `0x1a` | 2 | `u16` | `g_force_corner` | `+0x36` (`0x292 TRANS_ACC_02`) |
| `0x1c` | 2 | `u16` | `boost_press` | `+0x26` (`0x2d5 BOOST_pressure`) |
| `0x1e` | 2 | `u16` | `gear_pos` | `+0x28` (`0x2d5 ATCVT_RangeIndication`) |
| `0x20` | 2 | `u16` | `bk_fluid_press` | `+0x22` (`0x292 PSS_02`) |
| `0x22` | 2 | `u16` | `vcl_speed_index` | `+0x2e` (`0x59a Display_Speed`) |
| `0x24` | 2 | `u16` | `eg_oil_temp` | `+0x1a` (`0x59a ENG_OIL_TEMP`) |
| `0x26` | 2 | `u16` | `tm_oil_temp` | `+0x1e` (`0x59a Trans_oil_Temp`) |
| `0x28` | 2 | `s16` | `eco_level` | `+0x64` (`eco_level`) |
| `0x2a` | 2 | `u16` | `reserved_zero` | Constant `0` |
| `0x2c` | 4 | `f32` | `gps_speed` | `+0x88` (`GPSInfo + 0x18`) |
| `0x30` | 4 | `f32` | `gps_direct` | `+0x8c` (`GPSInfo + 0x1c`) |
| `0x34` | 4 | `u32` | `gps_dimension` | `+0x84` (`GPSInfo + 0x14`) |
| `0x38` | 4 | `s32` | `gps_latitude_raw` | `+0x90` (`GPSInfo + 0x20`, `1/512 arcsec` = `deg * 1,843,200`) |
| `0x3c` | 4 | `s32` | `gps_longitude_raw` | `+0x94` (`GPSInfo + 0x24`, `1/512 arcsec` = `deg * 1,843,200`) |
| `0x40` | 4 | `s32` | `gps_altitude_raw` | `+0x98` (`GPSInfo + 0x28`) |

## 3. `/USER/MFD/TIME/TIME*.dat`, CSV export (`0x09219f68`), and directory lists

Each binary `TIME` record is `32` bytes (`0x20`, descriptor `3`, built by
`0x09210920`):

- `0x00..0x03`: `u32 record_flag` (`1`)
- `0x04..0x0b`: `GpsDateTime gps_time_gmt` (`0x0ec45cb4 + 0x78`, read by `0x09219428`)
- `0x0c..0x13`: `GpsDateTime gps_time_local` (`0x0ec45cb4 + 0x70`)
- `0x14..0x15`: `u16 button` (`1 = START`, `2 = STOP`, `3 = MARKER`, `9 = END`)
- `0x16..0x17`: `u16 sect` (sector number)
- `0x18..0x1b`: `u8[4] section_time` (`HH, MM, SS, CC`)
- `0x1c..0x1f`: `u8[4] total_time` (`HH, MM, SS, CC`, capped at `3,599,999` 10 ms ticks = `9:59:59'99` in `0x09210504`/`0x0921064c`)

`0x092190dc` loads record `0` (`START`) plus up to `99` trailing records for
the HMI lap history list. CSV serializer `0x09219f68` writes header
`"Date,Clock,Button,Sect,Section Time,Total Time \n"` followed by formatted rows
and appends `1..3` extra `'\n'` bytes whenever output length is not a multiple
of 4 bytes.

`TIMELIST.dat` (`0x0c9e6a70`, max `255` files), `TRV1LIST.dat` (`0x0c9e8a54`,
max `10`), and `TRV2LIST.dat` (`0x0c9eaa38`, max `10`) share one layout:
`u32 count` followed by `count * 32`-byte NUL-terminated ASCII filenames
(`4 + 255 * 32 = 8,164 = 0x1fe4`, matching the exact RAM buffer stride).

## 4. Extensibility bounds and safe runtime configuration storage

- **Adding a 34th `content_id` is NOT a data-only change**: the count `33`
  (`internal 0..32`) is hard-coded across five adjacent structures/switches:
  `0x091e4518` (retrieve switch), `0x091efd9c` (draw switch), `0x0a1709e0`
  (`33 * 12` B `Input Value` table, immediately followed by `0x0a170b6c`),
  `0x0a170b6c` (`33 * 8` B polling divider table with `< 0x21` loop in
  `0x091e6f98`), and the 10-entry gauge scale/resource tables (`0x0a172dd0` /
  `0x0a173274`).
- **Adding a 12th scene breaks `MTRINFO.dat`**: the count `11` is hard-coded in
  `0x0a170880` (`11 * 32` B, immediately followed by `0x0a1709e0`), loops
  `< 0xc` in `0x091e5730`/`0x091e5904`, range check `param_2 - 1U < 0xb` in
  `0x091e5b08`, modulo `active_scene % 11` in `0x091e7040`, and the strict
  124-byte `MTRINFO.dat` size check in `0x09218e2c`.
- **Supported V36 extension strategy**: Repurpose existing `content_id` slots via
  `Input Value` (`0x0a1709e0`) + `MFM1`/`MFDP` + pure-data Option A labels and
  scale tables (`0x0a172dd0`/`0x09f0147c`/`0x0a173274`), arranged on `Custom 1..4`
  within standard 124-byte `MTRINFO.dat`.
- **Safe runtime configuration paths**: `HDLMFD_File` `0x11da` (`CLEAR_ALL`,
  `0x09218344`) recursively deletes `/USER/MFD` (HDD) and `/MFD` (USB). Storing
  runtime configuration under `/USER/MFD/*` or `/MFD/*` is therefore unsafe.
  The existing USB root paths `/x/MFD1`, `/x/MFDM`, and
  `/x/V36MFD/mfd-parameters.app.bin` sit outside both deleted trees, carry
  explicit magic + exact size + CRC-32 + `APP.BIN` SHA-256 verification, and
  fail closed to native V-CAN (`mode = 0`).

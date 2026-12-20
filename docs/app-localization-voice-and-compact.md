# `LANG/VOICE` loader contracts and Option A Compact profile

Machine-verified static audit of the `X2J92044 APP.BIN` `LANG/VOICE` subsystem against European `X2E` voice packages, plus the verified native-ASCII compact Option A localization profile (`deployable: false`).

Reproduce and verify:

```sh
uv run python tools/app_localization_voice_and_compact.py --check refs/app-localization-voice-compact-evidence.json
uv run pytest tests/test_app_localization_voice_compact.py -v
```

## 1. `SKIN/IMAGE` summary (previously closed)

As proven in [`app-localization-comparison.md`](app-localization-comparison.md), `X2J/SKIN/IMAGE/COLOR0..5/CLUSTER1.RCL` contains `0` MFD, audio, settings, or standard menu button PNGs with embedded Japanese text (only `4` non-navigation JP badges `圏外`/`圏内`/`情報・`/`重複` and `23` Japan-only navigation/toll/map PNGs out of `5,026` unique PNGs, `0.54%`). Option A requires zero `SKIN/` edits.

## 2. `LANG/VOICE` binary contracts and cross-region incompatibility

Static inspection of `X2J92044 APP.BIN` (`VOC/VFM` `0x08b4da98` and GID entry-name resolver `0x08b636ec`) and all nine binary voice containers (`X2J/LANG/VOICE/JP/*`, `X2E/LANG/VOICE/UK/*`, `X2E/LANG/VOICE/RU/GUIDE/VSRUX000.GID`) establishes that European voice packs are **not** drop-in compatible with `X2J92044`:

1. **VFM language table (`0x08b4da98`)**: dispatches only four language IDs (`1=US`, `2=CF`, `3=MS`, `4=JP`); `UK` and `RU` have no VFM path entries in `X2J92044`.
2. **Hardcoded JP-only GID internal entry resolver (`0x08b636ec -> 0x0a021a80`)**: accepts **only `language_id == 4` (JP)** and returns `NULL` for any other language ID. For `language_id == 4`, it requires exact container member names `JPINDEX0.GID` and `JPPDATA0.GID`.
3. **Incompatible GID phrase tables**:
   - `X2J JP` (`VSJPX000.GID`, `39,169,724` B): `4,000` index slots (`tbl_end = 16,064 = 4000*4 + 64`), `lang_flag = 0`, `20` groups, `2,177` phrases (`codec_id = 2`).
   - `X2E UK` (`VSUKX000.GID`, `22,511,888` B): `5,000` index slots (`tbl_end = 20,064`), `lang_flag = 1`, `19` groups, `2,015` phrases (`UKINDEX0.GID`/`UKPDATA0.GID`).
   - `X2E RU` (`VSRUX000.GID`, `13,020,312` B): `3,000` index slots (`tbl_end = 12,064`), `lang_flag = 1`, `10` groups, `1,020` phrases (`RUINDEX0.GID`/`RUPDATA0.GID`).
4. **Incompatible TTS engines**: `X2J` uses `.TTS` (`VSJPX001.TTS`, `87,215,220` B, `18` `JP000001.DDT..` records), whereas `X2E`/`US` use `.SDB` (`VSUKX001.SDB`, `55,284,084` B, `5` `UK000001.SDB..` records + `TTSSA001.SDB`).
5. **Incompatible VR models**: `X2J` uses `VRJPC001.AMO`/`.GRM` (`5`/`22` `JP*` records), whereas `X2E` uses `VRUK0001.AMO`/`.GRM` (`3` `RUKA*.ACM` / `44` `RUK*.AGM` records).

Policy: under Option A, `X2J/LANG/VOICE/JP` remains completely unmodified alongside `X2J/SKIN/`.

## 3. Option A Compact profile (`24` preserved native-ASCII slots)

Auditing all translated Option A slots against the exact `X2J` DynaComware `FDL Font` metrics at `@24px` identifies **`24` slots** where `X2J92044` already contains concise pure-ASCII English text tailored to JDM button widths, while `X2ED2001` expands them by `> 1.50x` (up to `10.483x`):

- Worst global overflows eliminated: `0x0722` (`AF` vs `AF (Alternative Frequency)` `10.483x`), `0x07dd` (`TA` vs `TA (Traffic Announcement)` `9.688x`), `0x2d55` (`IC` vs `Inter Change` `5.875x`), `0x079b` (`REG` vs `REG (Regional)` `4.024x`).
- Full MFD window (`0x1fd0..0x2090`) overflows eliminated: `0x2081` (`BRAKE` vs `BRAKE PEDAL` `2.113x`), `0x207f` (`ACCEL` vs `ACCEL PEDAL` `2.097x`), `0x200c..0x200f` (`PRESET 1..4` vs `CUSTOM VIEW 1..4` `1.788x`), `0x2087` (`ECO LEVEL` vs `FUEL EFFICIENCY` `1.588x`), `0x205a`/`0x208c` (`DISTANCE` vs `TRIP DISTANCE` `1.522x`).

Preserving these `24` native-ASCII slots yields the **Option A Compact** pure-data profile (`0` code bytes modified):

| Metric | Baseline Option A | Option A Compact |
|---|---:|---:|
| MFD slots `> 2.00x` (`0x1fd0..0x2090`) | `2` (`0x207f`, `0x2081`) | **`0`** |
| Global `max_ratio` (`@24px`) | `10.483x` | **`6.104x`** |
| Global slots `> 2.00x` | `235` | **`223`** |
| Pool used / headroom | `172,280` B / `8,046` B | **`172,092` B / `8,234` B** |
| Standalone SHA-256 (`deployable: false`) | `a02e9120...` (`0x73bf6732`) | `9c5daa79a8be30f8612e92298e20e7cdb365263024798aff767aa61505534901` (`0x861f9b50`) |
| Disjoint `stage-0` composite SHA-256 | `adb1975b...` (`0x296907e3`) | `3c765578aaf3e898df58bfe11ac8f4680c7d006cff9cef9b3176250a4f6e3921` (`0x3bc93c01`) |

The Option A Compact + `stage-0` + `4 KiB` RAM reservation composite remains strictly disjoint (`530,708` B minimum span separation) and order-commutative.

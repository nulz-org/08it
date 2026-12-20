# Full English Option A + JDM/VR Localization Overlay

This specification documents the pure-data English localization overlay that
translates all remaining Japanese kana/kanji entries in `X2J92044 APP.BIN`'s
active UI string table (`X2J_JP_TABLE_VA`, `0x09fe6a60`, `8,815` active slots)
on top of the Option A Compact (`X2ED2001`-aligned) baseline.

- Canonical dictionary: [`defs/option-a-jdm-en-translations.csv`](../defs/option-a-jdm-en-translations.csv)
- Builder and verifier: [`tools/app_localization_full_en.py`](../tools/app_localization_full_en.py)
- Hash-bound evidence: [`refs/app-localization-full-en-evidence.json`](../refs/app-localization-full-en-evidence.json)
- Persistent bundle integration: [`tools/app_mfd_persistent_bundle.py`](../tools/app_mfd_persistent_bundle.py)
- Tests: [`tests/test_app_localization_full_en.py`](../tests/test_app_localization_full_en.py), [`tests/test_app_mfd_persistent_bundle.py`](../tests/test_app_mfd_persistent_bundle.py)

## Coverage and safety invariants

After Option A Compact applies `X2ED2001` English translations and native ASCII
width protection, `3,191` active slots (`2,788` unique EUC-JP strings) remain in
Japanese script: `2,635` unmatched JDM-only slots (Circuit Mode dialogs,
settings, audio/DTV/B-CAS, phone/BT, Eco Score, ETC, VICS, CarWings, navigation)
plus `554` Voice Recognition `NULL`-index slots (`[17241..18202]`).

The overlay dictionary keys each entry by its exact stock `X2J92044` EUC-JP byte
sequence (`jp_euc_jp_hex`) and enforces:

1. **Zero remaining Japanese script in `X2J_JP_TABLE_VA`**: all `3,191`
   remaining Japanese kana/kanji slots are translated (`0` remaining across all
   `8,815` active slots).
2. **Regional metric unit protection**: all `11` slots in
   `REGIONAL_UNIT_PRESERVE_SLOTS` (`0x00cd`, `0x2044`, `0x2045`, `0x204f`,
   `0x206d`, `0x207a`, `0x24d6`, `0x24d7`, `0x3f0a`, `0x3f2a`, `0x4089`) remain
   byte-identical to stock `X2J92044`.
3. **Encoding and glyph safety**: pure printable ASCII (`0x20..0x7E`) plus `\r`
   only on multi-line (`jp_lines >= 2`) originals, zero `\n`, and zero missing
   glyphs in embedded `FDL Font` (`0x080cd024` / `0x081e023d`).
4. **Placeholder invariance**: exact `printf` specifier preservation (`39`
   format-bearing entries) and exact `*` wildcard count preservation (`0` diffs).
5. **Proportional `@24px` width and byte-pool budget**:
   - Overlay raw bytes shrink from `66,567` B (EUC-JP) to `53,242` B (ASCII), a
     net savings of **`-13,325` B** (`0.800x`).
   - Overlay `@24px` proportional width ratio: median **`0.896x`**, p90
     **`1.352x`**, p95 **`1.625x`** (`2,613 / 2,788` = `93.7%` `<= 1.50x`).
   - Full byte-packed pool (`6,722` unique strings) occupies `145,688` B
     (`0x098ad1c8..0x098d0ae0`), increasing slack before persistent
     `EMBEDDED_CODE_VA` (`0x098d4700`) from `16` B to **`15,392` B**.
   - Standalone 4-byte-aligned pool occupies `155,500` B (`24,826` B headroom).

## Scope boundary outside `X2J_JP_TABLE_VA`

Static cross-reference auditing of non-table EUC-JP blocks in `APP.BIN` confirms
that `0x0a01c9d8` (startup greeting strings), `0x09eff708` (29 Japanese GT-R
Circuit Mode GPS geofence names), and `0x09d937d8` (software keypad key-name
table whose UI strings come from `X2J_JP_TABLE_VA` slots `0x4159`/`0x415a`,
already `AM`/`PM`) are internal/debug or metadata tables rather than primary HMI
label sources and are intentionally left unmodified.

Graphical PNG sprites in `X2J/SKIN/IMAGE/COLOR*/CLUSTER*.RCL` remain untouched
in `APP.BIN`-only updates (`27` JP-text sprites out of `5,026`, only `4` outside
Japanese navigation/ETC/POI: `圏外`, `圏内`, `情報` CarWings header emblem, and
`重複` phonebook duplicate badge). `X2J/LANG/VOICE/JP` remains unchanged per the
voice container incompatibility contract.

## Verification commands

```sh
uv run python tools/app_localization_full_en.py \
  --check refs/app-localization-full-en-evidence.json
uv run pytest tests/test_app_localization_full_en.py tests/test_app_mfd_persistent_bundle.py
```

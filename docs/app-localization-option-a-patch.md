# Option A English Localization Patch and Stage-0 Composite Verification

This specification documents the reproducible pure-data Option A English
localization patch on owned `X2J92044 APP.BIN` and its disjoint composition
with the MFD `stage-0` + `4 KiB` RAM reservation patch.

- Generator and verifier: [`tools/app_localization_option_a_patch.py`](../tools/app_localization_option_a_patch.py)
- Hash-bound evidence: [`refs/app-localization-option-a-patch-evidence.json`](../refs/app-localization-option-a-patch-evidence.json)
- Tests: [`tests/test_app_localization_option_a_patch.py`](../tests/test_app_localization_option_a_patch.py)

## Target and source identities

- Target `X2J92044 APP.BIN`: `35,443,668` bytes, SHA-256
  `b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6`.
- Source English table `X2ED2001 APP0001`: `32,126,640` bytes, SHA-256
  `0267d6eb1eb80137e4144b572496f85c488f5a673977b8876d508d8553d605b1`.
- Stage-0 blob (384 bytes at `0x082d9680..0x082d9800`): verified from
  `refs/app-mfd-ram-module-evidence.json`, SHA-256
  `49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c`.

## Slot alignment and safety policy

Across all `8,815` active non-null slots in `X2J92044` (with the verified
piecewise shift-0 -> shift-+1 breakpoint at slot `7849`, `Ahd`, after the
`X2ED2001`-inserted slot `7848` `"Rearwide Camera"`):

1. **Exact non-null `INDEX` match (`5,293` translated slots)**: every translated
   non-null `INDEX`-matched slot has **zero** `printf` format-specifier
   mismatches, **zero** non-`\r` control characters, and **zero** missing
   embedded `FDL Font` glyphs.
2. **Audited non-VR NULL-index allowlist (`39` translated slots)**: the 39
   non-VR NULL-index slots (`6091`, `6516`, `11128..11166`, `11834..11861`,
   `13304..13313`, `18398..18437`) cover AVM/MOD/Sonar/Parking Guidance and
   phone status messages with exact 1:1 semantic alignment and zero `printf`
   divergence.
3. **Excluded misaligned VR NULL-index block (`287` slots, `[17241..18202]` /
   `0x4359..0x471a`)**: kept verbatim as stock `X2J92044` Japanese. Static
   auditing revealed that direct shift-+1 mapping in this Voice Recognition
   NULL-index block overwrites unrelated strings (for example `Bluetooth` ->
   `km` and `不在着信履歴` -> a navigation POI prompt) and drops **`30` `printf`
   `%s` format specifiers**.
4. **Protected regional metric unit slots (`11` slots)**: `0x00cd` (`℃`),
   `0x2044`/`0x24d6` (`km/l`), `0x2045`/`0x24d7` (`-`), `0x204f`/`0x4089`
   (`-`), `0x206d`/`0x3f0a` (`x100kPa`), and `0x207a`/`0x3f2a` (`MPa`) remain
   byte-identical to `X2J92044` so displayed labels match `X2J92044` numeric
   gauge scaling.
5. **Native EUC-JP non-ASCII mapping (`12` translated slots)**: slots `198`,
   `204`, `6802`, `8426`, `9975`, `12694`, `13072`, `15889`, `16002`, `16093`,
   `16528`, and `16811` use native `X2J92044` EUC-JP/ASCII byte sequences while
   preserving `encoding_id = 2` (EUC-JP) untouched. Slot `205` (`0x00cd`) is
   preserved as native `℃` under rule 4.
6. **Unmatched JDM-only slots (`3,185` slots)**: kept verbatim as stock
   `X2J92044` EUC-JP.

## Word-wrap runtime hazard (`0x08adce70` vs `0x08adcb74`) and CR pre-wrapping

Decompilation and byte verification of the HMI word-wrap stack in `X2J92044`
(`0x08adce70`, `0x08adcb00`, `0x08adcbec`, `0x08adcd1c`, `0x08adcb74`,
`0x08adca74`, `0x08adcac0`, `0x08adcaea`) establishes why patching `0x08adce70`
alone to accept EUC-JP (`0x80ff0002`) is **unsafe** for kept-Japanese strings:

- `0x08adcb00` (`hmi_find_word_boundary`) calls both `0x08adcbec` (1-byte ISO
  backward scan) and `0x08adcd1c` (multibyte forward scan).
- `0x08adcd1c` calls `0x08adcb74(ptr, codec_id)` to compute character byte
  length.
- `0x08adcb74` checks `codec_id != 0x80ff0003` (Latin-1) and parses **every
  other codec as UTF-8**, returning `255` (`DAT_08adcbe6`) for lead bytes
  `0x8e..0xc1` (aborting the line scan) and returning `3` instead of `2` for
  EUC-JP kanji lead bytes `0xe0..0xef` (desynchronizing onto a trail byte and
  risking mid-character splits).

Therefore, Option A uses **pure-data word-boundary `\r` pre-wrapping with zero
executable code changes**:

- For every translated slot whose stock `X2J92044` JP original already has
  explicit multi-line breaks (`jp_lines >= 2`, proving a multi-line container)
  and whose proportional `@24px` max line width exceeds `jp_max_px`, each
  `\r`-delimited paragraph is wrapped at ASCII space (`0x20 -> 0x0d`) to budget
  `jp_max_px`.
- Single-line JP slots (`jp_lines == 1`) are never given extra `\r` breaks so
  single-line UI labels and scrolling footer strips cannot clip vertically.
- **`242` slots** are pre-wrapped (`224` where `en_lines < jp_lines` plus `18`
  already multi-line strings containing wide lines), with a net raw byte delta
  of **`-163` bytes**.

## Proportional `@24px` width audit

Across all `5,332` translated slots:

| Metric | Before CR pre-wrap | After CR pre-wrap |
|---|---:|---:|
| `<= 1.00x` | `2,381` (`44.7%`) | `2,623` (`49.2%`) |
| `<= 1.25x` | `3,489` (`65.4%`) | `3,702` (`69.4%`) |
| `<= 1.50x` | `4,380` (`82.1%`) | `4,567` (`85.7%`) |
| `> 2.00x` | `355` (`6.7%`) | `235` (`4.4%`, all `jp_lines == 1`) |
| Median ratio | `1.058x` | `1.012x` |
| p90 / p95 ratio | `1.782x` / `2.135x` | `1.641x` / `1.955x` |

In the MFD window `[0x1fd0..0x2080]`: `51` slots are translated, `5` regional
metric unit slots are preserved verbatim, `9` translated labels exceed `1.50x`,
and only `1` label exceeds `2.00x` (`0x207f` `ACCEL` -> `ACCEL PEDAL`,
`72px` -> `151px`, `2.097x`).

## Standalone Option A and `stage-0` composite outputs

Both outputs are verified in memory against the exact `X2J92044 APP.BIN` hash
and remain marked `deployable: false` until bench/target validation on
duplicate media.

### 1. Standalone Option A (`zero_code_bytes_modified: true`)

- Mutated spans:
  - `option_a_jp_string_pool`: `[0x098ad1c8, 0x098d922e)` (`180,326` B capacity,
    `172,280` B used across `6,993` deduplicated 4-byte-aligned strings,
    **`8,046` B headroom**).
  - `option_a_jp_pointer_table`: `[0x09fe6a60, 0x09fff4b0)` (`100,944` B,
    `8,815` active pointers updated, all `16,421` inactive slots remain `0`).
  - `trailing_checksum`: `[0x0a1cf3d0, 0x0a1cf3d4)` (`0x73bf6732`, valid).
- Total changed bytes vs stock `X2J92044`: `198,916`.
- Deterministic output SHA-256:
  `a02e9120daeb1bc4d360939043bb820b3c59ca0e83a1d26dff96bec591dbe400`.

### 2. Composite `Option A + stage-0 + 4 KiB RAM reservation`

- Combines all `2` Option A non-checksum spans with all `7` `stage-0`
  non-checksum spans (`0x08002024`, `0x080022d8`, `0x082d9680..0x082d9800`,
  `0x089d9acc`, `0x09200ff0`, `0x09201198`, `0x09f65148`) plus a single
  recomputed trailing end-around-carry checksum (`0x296907e3`, valid).
- **Strict byte-range disjointness**: zero overlap between Option A and
  `stage-0` non-checksum spans; minimum separation is **`530,708` bytes**
  (`0x09f6514c` to `0x09fe6a60`).
- **Commutativity verified**: applying `stage-0` after Option A produces the
  exact same byte image as applying Option A after `stage-0`.
- Total changed bytes vs stock `X2J92044`: `199,281`.
- Deterministic composite SHA-256:
  `adb1975b63436aeeff5126fdda79a3fdebd32b5ca8ae9749aee3b470e783cb0f`.

## Verification commands

```sh
uv run python tools/app_localization_option_a_patch.py \
  --check refs/app-localization-option-a-patch-evidence.json
uv run pytest tests/test_app_localization_option_a_patch.py
```

Optional disposable emission into ignored `work/` (never modifies source
`APP.BIN` and refuses to overwrite a differing existing file):

```sh
uv run python tools/app_localization_option_a_patch.py \
  --emit-option-a work/option-a/APP-option-a.bin \
  --emit-composite work/option-a/APP-option-a-stage0.bin
```

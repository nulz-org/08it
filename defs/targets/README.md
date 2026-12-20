# Multi-Target 08IT APP.BIN Address Maps

This directory stores deterministic, byte-verified symbol and layout maps for
all analyzed Nissan/Infiniti 08IT `APP.BIN` executables (SH-4 little-endian,
runtime base `0x08002000`), together with the self-contained masked-opcode
signature database used to resolve unseen 08IT builds without requiring a local
`X2J92044` binary on disk.

## Files

- `signatures.json`: Compact X2J92044 SH-4 masked-opcode signatures and
  iterative caller/callee/literal-pool derivation rules.
- `X2J92044.toml`: Reference JDM 2016 build (`support_tier = "hardware_verified"`).
- `X2ED2001.toml`, `X3E82004.toml`, `X1EH2001.toml`: EU 2014 `nissan-loading`
  builds (`support_tier = "experimental_qemu"`, `mtrinfo_size_bytes = 152`,
  `input_value_slots = 33`, `scene_count = 11`, `hdlmfd_curr_gps_offset = 0x90`).
  `X3E82004` and `X2ED2001` share identical code, data, layout, and cave maps.
- `X2EC2001.toml`, `X3E52005.toml`, `X1EG2001.toml`: EU 2014 `x2ec2001` builds
  (`support_tier = "experimental_qemu"`, `mtrinfo_size_bytes = 156`,
  `input_value_slots = 36`, `scene_count = 12`, `hdlmfd_curr_gps_offset = 0x94`).
  `X3E52005` and `X2EC2001` share identical code, data, layout, and cave maps.

## Schema (`schema_version = 1`)

Each `<RELEASE>.toml` contains:

- `[image]`: Header-parsed release, 3-byte family (`+0x110`), firmware ID,
  build metadata, file size, SHA-256, trailing end-around-carry checksum
  validity, `entry_va`, and `.text`/`.data`/`.bss` bounds.
- `[status]`: `support_tier`, `sfl1_ready`, resolved/total counts for
  `sfl1_primitives`, `functions`, and `globals`, and `layer2_struct_delta`
  (true whenever MFD struct sizes or offsets differ from `X2J92044`).
- `[layout]`: Auto-detected `fixed_ram_va` (`bss_end`), `input_value_slots`,
  `scene_count`, `mtrinfo_size_bytes`, and `hdlmfd_curr_gps_offset`.
- `[caves.*]`: Auto-detected static caves (`stage0_nop_cave`, `index_str_pool`,
  `index_ptr_table` for debug language ID `0x58`, and `vmenu_tts_tail` with
  `present = true` in `X2J92044` and `present = false` in EU 2014 builds).
- `[sfl1_primitives]`: All 17 `SFL1`/`MRL1` + reboot runtime primitives
  (`patches/app-serial-flasher.s` also uses 6 Plane 3 HUD DU/XGL symbols from
  `[functions]`, verified together by `status.sfl1_ready`).
- `[functions]`: Core Stage0, Stage1, Autoload, PLD, USB, CAN/SCPU, HDLMFD,
  MFD_HMI, HMI_Sw, HMS, XGL, and DU function VAs.
- `[globals]`: Data/BSS tables, state globals, and format strings.
- `[unresolved]`: Explicit list of symbols absent or not uniquely resolved in
  this build (for example `Vmenu_IFC_chkUSBMedia = "absent"` on EU 2014 builds).

## Commands

Resolve all 7 local images under `work/` and regenerate `defs/targets/*.toml`
(pass `--build-signatures` to also rebuild `signatures.json` from `X2J92044`):

```sh
uv run python tools/resolve_target.py --all-local
```

Resolve any new user-supplied `APP.BIN` (requires only `signatures.json`):

```sh
uv run python tools/resolve_target.py --input path/to/APP.BIN --output out.toml
```

Validate all tracked target maps offline (schema, bounds, uniqueness, parity):

```sh
uv run python tools/resolve_target.py --check
```

Rewrite an X2J92044 reference `.s` assembly file (or `@SYM` template) for any
target release (supports `--ref` to pick a custom reference TOML and
`--rewrite-org` to relocate `.org` directives):

```sh
uv run python tools/patch_template.py \
  --target X2ED2001 \
  --input patches/app-serial-flasher.s \
  --output work/serial-flasher/app-serial-flasher-X2ED2001.s \
  --strict --report
```

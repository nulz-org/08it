# Persistent Serial `APP.BIN` Flasher (`SFL1`)

Standalone, position-independent SH-4 RAM stager (`patches/app-serial-flasher.s`)
and host CLI (`tools/bench_serial_flash.py`) for updating
`/dev1/X2J/APP/APP.BIN` persistently over the `X2J92044` USB CDC-ACM
`xanavi>` console (`/tyCo/usb`) without switching USB back to Host/Mass-Storage
mode or physically inserting a USB flash drive.

## 1. Design overview

1. **Fast two-stage RAM staging over `xanavi>` (~1.6 s on live 08IT)**:
   - Allocates one 16 KiB buffer (`alloc_va`) via `OSM_Malloc` (`0x08209608`).
   - Uploads the PIC SH-4 raw-binary micro-loader `MRL1`
     (`patches/app-serial-miniloader.s`) to `alloc_va + 0x3F00` via
     lockstep `m`, verifies its RAM CRC-32 (`0x0905d4e0`), and syncs I-cache
     via `cacheTextUpdate` (`0x092e2e40`).
   - Streams the PIC SH-4 `SFL1` stager (`patches/app-serial-flasher.s`;
     canonical size and SHA-256 pinned in
     `tools/_bench_serial_flash/protocol.py`) into `alloc_va` in `<= 1024`-byte
     raw-binary chunks via `MRL1`, verifies full RAM CRC-32 (`0x0905d4e0`),
     syncs I-cache via `cacheTextUpdate` (`0x092e2e40`), and invokes
     `call <alloc_va>,0x314c4653,<alloc_va>`.
2. **Framed raw-binary `SFL1`/`SFR1` session over `/tyCo/usb`**:
   - Acquires the console lock `co(0x1e)` (`0x0820b010`) to silence background
     APP `printf` output and switches `fd 0` to `OPT_RAW` via `ioctl(0, 3, 0)`
     (`0x0933fb00`), keeping stop-and-wait packet sizes `<= 1,048` B (below the
     2,048 B `/tyCo/usb` ring buffer).
   - Every request (`SFL1`, 24 B header + `0..1024` B payload) and response
     (`SFR1`, 24 B) carries an IEEE CRC-32 with automatic host retry on
     `ERR_CRC` (`-2`).
3. **Delta staging and dual-checksum HDD read-back verification**:
   - `CMD_PROBE` (`1`) hashes `/dev1/X2J/APP/APP.BIN` (or `APP.BAK`/`APP.TMP`)
     read-only and returns `(size, crc32)`.
   - When a local base matches `(live_size, live_crc32)` (checked against
     `--base`, `work/serial-flasher/last-flashed-app.bin`, and stock
     `work/hdd1-root/X2J/APP/APP.BIN`), the host emits a pre-verified
     `COPY_BASE` + `WRITE_DATA` delta plan (e.g. `459.3 KiB` / `541` packets
     from stock `X2J92044` to the full persistent bundle; `~12 KiB` between
     incremental UI builds). If no local base matches, it falls back to full
     streaming write unless `--delta-only` is set.
   - `CMD_CLOSE_AND_VERIFY_TMP` (`5`) closes `/dev1/X2J/APP/APP.TMP`, re-opens
     it fresh from HDD1, and verifies exact size, full IEEE CRC-32, and the
     native 08IT trailing end-around-carry checksum (`validation_value == 0`).
   - `CMD_READ_MEM` (`9`) performs read-only streaming reads of arbitrary
     SH-4 memory regions (such as NOR Flash at `0xa0000000`) into the `io_buf`,
     returns the read length in `SFR1.val0` and IEEE CRC-32 in `SFR1.val1`,
     and streams the raw bytes back over `/tyCo/usb` without touching HDD or
     NOR state.
4. **Atomic `PLD_Exe`-equivalent promotion and clean teardown**:
   - `CMD_PROMOTE` (`6`) requires the single-use `VERI` verification token,
     matching CRC-32, and `COMT` commit magic (`0x434F4D54`), then executes:
     `unlink(APP.BAK)` -> `rename(APP.TMP, APP.BAK)` ->
     `rename(APP.BIN, APP.TMP)` -> `rename(APP.BAK, APP.BIN)` (automatic
     `APP.TMP -> APP.BIN` rollback on failure) -> `unlink(APP.TMP)` -> verified
     `APP.BIN -> APP.TMP -> APP.BAK` copy using VxWorks `rename` (`0x0933f9a0`,
     `ioctl(FIORENAME=10)`) and `unlink` (`0x0933f820`).
   - `CMD_QUIT` (`7`) waits `taskDelay(10)` (`0x0936f580`, ~100 ms) so the
     asynchronous `/tyCo/usb` TX ring drains the 24-byte `SFR1` reply before
     restoring `ioctl(0, 3, 0x7f)` (`OPT_TERMINAL` / `OPT_CRMOD`), then calls
     `cf()`, frees the 67,584 B workspace, returns `0` to `xanavi>`, and the
     host frees the stager allocation via `OSM_Free` (`0x082096bc`).

## 2. Commands

```sh
# Assemble the SH-4 stager via Ghidra
uv run python tools/bench_serial_flash.py --assemble

# Run live QEMU SH7751R verification
uv run python tools/bench_serial_flash.py --verify-qemu

# Run unit + QEMU test suite
uv run pytest tests/test_bench_serial_flash.py -v

# Read-only probe of live /dev1/X2J/APP/APP.BIN & APP.BAK over USB CDC
uv run python tools/bench_serial_flash.py --probe

# Read-only dump of NOR Flash Bank 0 (1.5 MiB) verified against a sector CRC map
uv run python tools/bench_serial_flash.py \
  --dump-mem work/x2j-bot-x2j90012-bank0.bin \
  --mem-addr 0xa0000000 --mem-size 0x180000 \
  --verify-nor-map work/x2j-nor-crc32-map.json

# Standalone read-only verification of all static 4 MiB NOR sectors in one SFL1 session,
# skipping the 4 rotating A/B OSM_prom SRAM-backup sectors (0xa0380000..0xa03bffff)
uv run python tools/bench_serial_flash.py \
  --verify-nor-map work/x2j-nor-crc32-map.json \
  --skip-nor-range 0xa0380000:0x40000

# Stage & verify APP.TMP without promoting (cautious dry-stage)
uv run python tools/bench_serial_flash.py --stage-only work/app-mfd-persistent-bundle/APP0001

# Full delta flash, verify, atomic promote, and clean normal reboot (`0x082bdd5c(0)` + `0x082be0e4()`)
uv run python tools/bench_serial_flash.py --reboot work/app-mfd-persistent-bundle/APP0001
```

## 3. Universal strictly read-only USB CDC dumper (`URD1` / `UMRL`)

For unknown or non-`X2J92044` 08IT builds (such as `X1E`/`X2E`/`X3E`, `X1G`, or
`X1U`/`X2U`), [`tools/bench_dump.py`](../tools/bench_dump.py) (`make dump`) and
`tools/install.py --backup-only` perform a strictly read-only backup without
relying on hardcoded `X2J92044` addresses or `/dev1/X2J/...` paths:

1. **Read-only `d` bootstrap discovery (~1.5 KB read, zero RAM writes)**:
   - Reads the live `APP.BIN` header at `0x08002000` (`entry_va`, section
     bounds, 3-byte `family` at `+0x110`, release string at `+0x160`).
   - Follows `entry_va -> usrInit -> cacheEnable -> cacheLib + 0x1c` for live
     `cacheSh7750TextUpdate` and `usrInit -> usrRoot` for `memLib`
     `malloc`/`free` and `ioLib` (`open`, `close`, `read`, `write`, `ioctl`,
     `lseek`, plus fast-path `taskDelay`).
   - Verifies every discovered primitive against masked SH-4 opcode signatures
     from `defs/targets/signatures.json` before allocating RAM or staging code.
2. **Target-independent `UMRL` + `URD1` staging (zero write opcodes)**:
   - Allocates 8 KiB via discovered `malloc`, uploads `UMRL`
     (`patches/app-universal-miniloader.s`) and its 16-byte `ioLib` pointer
     struct via `m`, verifies exact readback via `d`, syncs I-cache, and streams
     `URD1` (`patches/app-universal-dumper.s`) + its 128-byte `urd1_param`
     struct (holding verified primitive VAs and dynamic
     `/dev1/<FAMILY>/APP/APP.{BIN,BAK}` paths) with per-chunk inline IEEE
     CRC-32 verification.
   - `URD1` computes IEEE CRC-32 inline, optionally resolves `co`/`cf` (and
     shifted `taskDelay`) on-device via unique 16-instruction masked signature
     scans over `[text_start, text_end)`, and implements only `CMD_PROBE`,
     `CMD_READ_BASE` (`O_RDONLY = 0`), `CMD_READ_MEM`, and `CMD_QUIT`
     (unconditionally rejecting all write/promote commands with `ERR_CMD`).

```sh
# Universal read-only APP.BIN dump + target map resolution (no Ghidra needed with sh4-blobs.zip)
uv run python tools/bench_dump.py --blobs-dir sh4-blobs.zip --resolve

# Optional: read-only NOR Flash BOT Bank 0 dump (0xa0000000+0x180000) on any 08IT build
uv run python tools/bench_dump.py --blobs-dir sh4-blobs.zip --dump-bot work/backups/bot-bank0.bin

# Live QEMU SH7751R verification of UMRL and URD1
uv run python tools/bench_dump.py --verify-qemu
```

## 4. Why runtime USB CDC -> Mass Storage switching is not used

Static audit of `X2J92044 APP.BIN` shows that both USB Host (`s2r72c05` + OTG +
`USB2_mscd` + `catFsUsb`) and USB Function/CDC (`0x084ef81c(2)` -> `0x084ece70`
+ `0x084ec810`) share a single Epson `S2R72C05` USB 2.0 OTG LSI (`0xbbe00000`)
and a single external IRQ slot `0x0001000b` (`0x084e0428` vs `0x084ec868`).
Entering CDC resets and reprograms `S2R72C05` out from under the running Host
stack, overwrites IRQ `0x0001000b`, and sets one-way init flags (`0x09f83e40`,
`0x09f83d4c`, `0x09f842dc`); the teardown stubs (`0x084ed044`, `0x084f0734`,
`0x084f098c`) have zero callers in `APP.BIN`. Updating `/dev1/X2J/APP/APP.BIN`
directly over CDC serial eliminates the need for USB Host mode during bench
iteration.

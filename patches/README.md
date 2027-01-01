# SH-4 assembly patch sources

This directory contains reviewed SuperH4 little-endian (`.s`) assembly sources
targeting the Nissan/Infiniti 08IT platform (reference build `X2J92044`,
runtime base `0x08002000`). Assembled blobs, listings, and modified firmware
images belong under ignored `work/` directories and are not committed.

## Active modules

| Source | Module / ABI | Role |
|---|---|---|
| [`app-mfd-ram-module-stage0.s`](app-mfd-ram-module-stage0.s) | Stage-0 bootstrap | 382-byte hook shim placed in the verified `0x082d9680` NOP cave; validates and dispatches Stage 1 from fixed RAM |
| [`app-mfd-stage1.s`](app-mfd-stage1.s) | `MFD1` / `MFS1` | 1,394-byte persistent Stage-1 core initializing the versioned service table, stable CAN callback handles, and worker-owned module replacement |
| [`app-mfd-embedded-autoload.s`](app-mfd-embedded-autoload.s) | Autoload + hooks | Cold-boot embedded loader for `MFD1`/`MFDM-v6`/default `MFDC`, USB PLD/eject wrappers, per-dial digital readout formatter, and Stage 2 slot hooks |
| [`app-mfd-v6-config-module.s`](app-mfd-v6-config-module.s) | `MFDM-v6` | Unified custom MFD runtime: `MFDC` config loader, 64-bit fixed-point CAN decoder (zero FPU), Stage 2 custom slots, scrolling graphs, and USB hot-reload |
| [`app-mfd-toml-compiler.s`](app-mfd-toml-compiler.s) | `TOML` v1 | On-device SH-4 TOML parser and `MFDC` overlay compiler enabling `/MFD/config.toml` hot-reload directly on the head unit |
| [`app-mfd-ui.s`](app-mfd-ui.s) | `MFD_UI` (ABI v2.0) | Vehicle-agnostic MFD UI plugin: 3-Bank Page Multiplier (up to 33 pages), 3-Step in-car picker, bank focus, and atomic A/B persistence (`MFDBNK.A/B`) |
| [`app-mfd-phase-c.s`](app-mfd-phase-c.s) | `MFD_LOG` (ABI v2.0) | 44-channel 50 Hz MLVLG v2 HDD data logger with automatic USB offload and Acceleration Timer (0-60 / 0-100 / 100-200 km/h, 0-400 m + trap speed) |
| [`app-mfd-ecu-control.s`](app-mfd-ecu-control.s) | `ECU_CTRL` (ABI v2.0) | Modular ECU Control widgets (Engine Map, Launch Control, Rotational Idle, live telemetry) with touch and rotary-dial focus |
| [`app-mfd-monitor.s`](app-mfd-monitor.s) | `MFD_MON` (ABI v2.0) | Multi-parameter tabular views (4 customizable tables), TOML warning thresholds and audible alerts, Peak Hold / Peak Replay, and atomic A/B persistence (`MFDMON.A/B`) |
| [`app-serial-flasher.s`](app-serial-flasher.s) | `SFL1` | Position-independent RAM serial flasher and read-only dumper over USB CDC-ACM (`/tyCo/usb`): CRC-32 framed delta/full flashing, HDD1 readback verification, and atomic commit |
| [`app-serial-miniloader.s`](app-serial-miniloader.s) | `MRL1` | Compact raw-binary micro-loader for fast USB 2.0 HS RAM staging of `SFL1` |
| [`app-universal-dumper.s`](app-universal-dumper.s) | `URD1` | Position-independent read-only USB CDC dumper for `APP.BIN`, `APP.BAK`, and NOR Flash on any 08IT build (runtime-resolved primitives and `/dev1/<FAMILY>/` paths) |
| [`app-universal-miniloader.s`](app-universal-miniloader.s) | `UMRL` | Raw-binary micro-loader for staging `URD1` into RAM with runtime-supplied `ioLib` pointers and inline CRC-32 checks |
| [`bench-can-feeder.s`](bench-can-feeder.s) | `DFED` | Position-independent background CAN mailbox feeder for bench demo recording over USB CDC without external CAN hardware |
| [`app-carplay-streamer.s`](app-carplay-streamer.s) | `CARPLAY` / `CP08` (ABI v2.0) | Layer 2 USB 2.0 HS Bulk CarPlay streamer plugin (`0x0A0EEC00`, PIC body `[0x20:]`): RGB565 `800 x 480` Plane 3 rendering, `IOM_Dsp` PCM audio, chained touch/switch/encoder hooks, and warm hot-reload preservation |

Memory placement, cave bounds, and headroom invariants for all Layer 2 slots
are declared in [`../defs/mfd-abi.toml`](../defs/mfd-abi.toml) and enforced by
`make check`.

## Assembling and building

Assemble all active SH-4 modules incrementally through Ghidra `AssembleSh4.java`
(requires Ghidra 12.1.4 and JDK 21+):

```sh
make assemble
```

Package assembled blobs into a portable ZIP for Ghidra-free installations:

```sh
make package-blobs OUTPUT=work/out/sh4-blobs.zip
```

Compose a complete patched `APP0001` and USB update tree (using either local
`work/` blobs or `--blobs-dir` via `BLOBS=`):

```sh
make build APP=path/to/APP.BIN CONFIG=configs/custom-mfd.toml
```

Retarget an `X2J92044` assembly source to another build listed in
[`../defs/targets/`](../defs/targets/README.md) with
[`../tools/patch_template.py`](../tools/patch_template.py):

```sh
uv run python tools/patch_template.py \
  --target X2ED2001 \
  --input patches/app-serial-flasher.s \
  --output work/serial-flasher/app-serial-flasher-X2ED2001.s \
  --strict --report
```

All executable modules carry offline QEMU SH7751R (`qemu-system-sh4`)
instruction and branch-outcome tests under [`../tests/`](../tests/README.md).

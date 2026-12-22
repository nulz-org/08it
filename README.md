<div align="center">

<img src="docs/assets/logo.svg" width="96" alt="nulz 08it logo" />

# nulz 08it

**A custom firmware platform that extends and transforms the Nissan/Infiniti 08IT GT-R Multi-Function Display into a genuinely useful in-car telemetry, logging, and control instrument.**
Build custom CAN gauge screens, track live warnings and peaks, log runs at 50 Hz, and control your ECU directly from the factory touchscreen.

</div>

<br>

<img src="docs/assets/demo.gif" alt="nulz 08it live on 08IT hardware: custom dials with Peak Hold and warnings, 6-gauge fuel and trims, bar graphs, 20-second scrolling AFR graph, 14-channel live tables, ECU Control widgets, and Acceleration Timer" width="100%" />

> [!WARNING]
> This is a personal research project.
> Use it at your own risk. A bad flash or configuration can brick the head
> unit, disrupt vehicle CAN communication, or create distractions while
> driving. Keep a verified backup of your stock firmware and validate changes
> on a bench before road use.

**Contents:** [At a glance](#at-a-glance) · [Features](#features) · [Supported firmware](#supported-firmware) · [Quick start](#quick-start) · [Customizing gauges](#customizing-gauges) · [Building from source](#building-from-source) · [Repository map](#repository-map) · [License](#license)

## At a glance

```text
Problem  Activating the factory R35 GT-R MFD on other Nissan/Infiniti 08IT head units is
         nothing new, but the stock display is stuck showing a handful of fixed factory
         signals in a rigid layout. In practice, it is mostly eye candy.

nulz     Replaces those limits with a full native runtime: arbitrary CAN signals, 33
         screens across 3 banks, live multi-parameter tables, Peak Hold / Peak Replay,
         visual and audible warnings, 50 Hz HDD logging with an Acceleration Timer,
         modular ECU Control widgets, English UI for JDM units, and USB serial flashing.

Setup    Connect a USB cable to the head unit, open the console, and run
         `make install BLOBS=sh4-blobs.zip`. It backs up your stock firmware, patches it,
         flashes only the changed delta with readback verification, and reboots cleanly.
```

## Features

| | |
| --- | --- |
| **Custom CAN gauges & 3 banks** | Up to 33 screens across 3 banks, native 3-step in-car gauge picker, custom scales, dials, bar graphs, and numeric tiles |
| **Tabular monitor & Peak Replay** | Multi-parameter live tables with per-channel status, Peak Hold ticks on dials and bars, and full Peak Max / Peak Min replay |
| **Warnings & audible alerts** | Configurable min/max thresholds with crimson tile/footer alerts, buzzer cues, and off-page warning carousel |
| **Any CAN sensor, USB hot-reload** | Add any OEM or aftermarket sensor available on the vehicle CAN bus via a plain `/MFD/config.toml` file on a FAT32 USB stick; compiled on-device with no reflashing |
| **50 Hz logger & Accel Timer** | 44-channel MLVLG v2 HDD data logger with automatic USB offload plus 0-60, 0-100, 100-200 km/h, and 0-400 m timing |
| **Modular ECU Control widgets** | Native touchscreen and rotary controls for Map Switching, Launch Control, Rotational Idle, and live telemetry; integrates with [`nulz-org/vq`](https://github.com/nulz-org/vq) |
| **English localization (JDM)** | Self-contained translation dictionaries in [`defs/`](defs/README.md) for JDM `X2J92044` with regional metric units preserved; no European firmware image required |
| **USB CDC flasher & dumper** | Cross-platform Windows, macOS, and Linux serial flasher (`SFL1`/`MRL1`) with `04A4:0083` auto-detection, read-only `APP.BIN` backup, and CRC-32 verified delta flashing |
| **Bench panel & screenshots** | Interactive desktop control panel for bench testing plus tear-free `800 x 480` PNG screenshot capture directly from the Display Unit |
| **USB CarPlay streamer 🚧** | Position-independent SH-4 USB 2.0 High-Speed bulk RGB565/PCM client (`CP08`) paired with a Linux FunctionFS USB gadget ([`tools/carplay-gadget/`](tools/carplay-gadget/README.md)) |

## Supported firmware

Match the exact 08IT `APP.BIN` build before flashing. Target address maps and
structural layout checks live in [`defs/targets/`](defs/targets/README.md).

| Firmware build | Region / family | Status | Software support |
| --- | --- | --- | --- |
| `X2J92044` | JDM 2016 (`X2J`) | Hardware verified | Full Layer 1/2 MFD, English localization, USB CDC dump/flash (`SFL1`) |
| `X2ED2001`, `X3E82004`, `X1EH2001`, `X2EC2001`, `X3E52005`, `X1EG2001` | EU 2014 (`X1E`/`X2E`/`X3E`) | Experimental / QEMU | Target maps in [`defs/targets/`](defs/targets/README.md), serial dump/flash (`SFL1`) ready, Layer 2 structural deltas documented |
| Other 08IT `APP.BIN` builds | Any | Discovery | Generate a target map offline with [`tools/resolve_target.py`](tools/resolve_target.py) using `defs/targets/signatures.json` (no reference binary required) |

## Quick start

### 1. Prerequisites

Install Git, Make (optional on Windows), and [`uv`](https://docs.astral.sh/uv/)
(Python 3.11 is managed automatically). Download a prebuilt SH-4 blobs archive
(`sh4-blobs.zip`) from GitHub Releases to skip Ghidra; Ghidra 12.1.4 with
JDK 21+ and `qemu-system-sh4` are only needed when assembling or verifying
custom SH-4 modules from source.

### 2. One-command install over USB (`X2J92044`)

Connect a USB data cable to the 08IT head unit, open the USB CDC console via
the front-panel sequence (`PUSHAUDIO` x3 -> `MAP` x3 -> `PUSHAUDIO` x3), and
run:

```sh
make setup
make install BLOBS=sh4-blobs.zip
```

On Windows without `make` (PowerShell / Command Prompt), run the installer
directly:

```sh
uv sync --frozen
uv run python tools/install.py --blobs-dir sh4-blobs.zip
```

`make install` auto-detects the 08IT USB CDC interface (`04A4:0083`), dumps a
CRC-verified backup of your stock `APP.BIN` into `work/backups/`, patches it,
delta-flashes the updated image with readback verification, and performs a
clean normal reboot. Omit `BLOBS=...` when building locally with Ghidra, or
pass `APP=path/to/APP.BIN` to build from an existing dump.

## Customizing gauges

Place `/MFD/config.toml` on any FAT32 USB stick to compile and hot-reload
custom gauges, tables, and warnings when the stick is inserted (or copy a
precompiled `/MFD/config.bin`).

To bake your own defaults into `APP0001`, edit
[`configs/custom-mfd.toml`](configs/custom-mfd.toml) using signals from
[`configs/signals-catalog.toml`](configs/signals-catalog.toml) (`nissan.*`,
`jk08a.*`, or inline `[signal.<name>]` blocks) and pass
`CONFIG=configs/custom-mfd.toml` to `make install` or `make build`.

## Building from source

```sh
make assemble
make build APP=work/backups/APP_<crc32>.bin CONFIG=configs/custom-mfd.toml
make config-build CONFIG=configs/custom-mfd.toml OUTPUT=work/out/config.bin
make panel
make screenshot
```

- `make assemble` incrementally assembles all active SH-4 `.s` modules via
  Ghidra `AssembleSh4.java` (`make package-blobs` exports a portable ZIP).
- `make build` composes a patched `APP0001` and USB update tree into `work/out`
  (accepts `BLOBS=sh4-blobs.zip` to skip Ghidra).
- `make config-build` compiles a TOML MFD configuration into a standalone
  `MFDC` binary (`/MFD/config.bin`).
- `make panel` launches the interactive desktop bench control panel over USB
  CDC (`PORT=...` overrides auto-detection).
- `make screenshot` captures a tear-free `800 x 480` PNG screenshot from the
  Display Unit (`work/out/screenshot.png`).

```sh
make check
make test
make verify
```

- `make check` runs parallel offline bytecode, JSON/TOML syntax,
  `[tool.file_limits]`, single-source ABI/pin, and static analysis checks
  (`ruff`, `ty`, `deptry`, `vulture`, `actionlint`, `shellcheck`, `tombi`) via
  `tools/run_checks.py` (`make hooks-install` installs local pre-commit hooks).
- `make test` runs the fast offline test tier (`make test-changed` narrows by
  modified files; `make test-full` runs all offline tests including QEMU).
- `make verify` runs `make check` followed by `make test-full`.

Run `make help` for the complete list of targets and variables (including
`make flash`, `make graph-preflight`, and `make graph-sync`).

## Repository map

| Path | Contents |
| --- | --- |
| [`configs/`](configs/README.md) | Declarative MFD TOML configurations (`custom-mfd.toml`) and CAN signal catalog (`signals-catalog.toml`) |
| [`defs/`](defs/README.md) | Canonical Layer 2 ABI (`mfd-abi.toml`), English localization dictionaries, multi-target maps (`targets/`), and Memgraph semantic sources |
| [`docs/`](docs/README.md) | Byte-identified reverse-engineering findings, binary contracts, update analysis, and protocol specifications |
| [`patches/`](patches/README.md) | SH-4 assembly sources for Stage 0/1, `MFDM-v6`, Layer 2 plugins (`MFD_UI`, `MFD_LOG`, `ECU_CTRL`, `MFD_MON`), `SFL1`/`MRL1`, and `CP08` |
| [`refs/`](refs/README.md) | Hash-bound provenance records, extraction manifests, and deterministic JSON evidence reports |
| [`tests/`](tests/README.md) | Offline unit, contract, and QEMU SH7751R verification suites |
| [`tools/`](tools/README.md) | Firmware builder, USB CDC installer, target resolver, bench GUI/flasher/screenshot utilities, CarPlay gadget, Ghidra and Memgraph tooling |
| [`Makefile`](Makefile) | Entry points for setup, installation, assembly, builds, bench tools, checks, tests, and Memgraph projections |

## License

This project is **free for noncommercial use** under the
[PolyForm Noncommercial License 1.0.0](LICENSE):

- **You can** use, study, modify, and share the code for personal, hobby,
  research, educational, charitable, or other noncommercial purposes.
- **You must** include a copy of [LICENSE](LICENSE) (or its URL) and keep
  existing notices whenever you distribute copies or derivative works.
- **You can't** use, distribute, or bundle this project for commercial
  purposes, sell firmware or paid flashing/tuning services built from it, or
  include it in a for-profit product without separate written permission.

Third-party firmware and reference materials remain subject to their respective
terms.

> Required Notice: Copyright 2026 Ivan Rudoy

<div align="center">

<img src="docs/assets/logo.svg" width="96" alt="nulz 08it logo" />

# nulz 08it

**Custom firmware platform for the Nissan/Infiniti 08IT GT-R Multi-Function Display.**
Build custom CAN gauges and live tables, track warnings and peaks, log runs at 50 Hz, and control your ECU from the factory touchscreen.

<p>
  <img src="docs/assets/demo.gif" alt="nulz 08it live on 08IT hardware: custom dials with Peak Hold and warnings, 20-second scrolling AFR graph, 6-gauge fuel and trims, 14-channel live tables, ECU Control widgets, and Acceleration Timer alongside the compact header bank button and stock Clock and Phone Antenna" width="100%" />
</p>

</div>

> [!WARNING]
> This is a personal research project.
> Use it at your own risk. A bad flash or configuration can brick the head
> unit, disrupt vehicle CAN communication, or create distractions while
> driving. Keep a verified backup of your stock firmware and validate changes
> on a bench before road use.

**Contents:** [Features](#features) · [Supported firmware](#supported-firmware) · [Engineering platform](#engineering-platform) · [Quick start](#quick-start) · [Customizing gauges](#customizing-gauges) · [Build and verify](#build-and-verify) · [Repository map](#repository-map) · [Support](#support) · [License](#license)

## Features

Platform capabilities for Nissan and Infiniti 08IT head units. Status: ✅ Implemented · 🛠️ In development. See [Supported firmware](#supported-firmware) for per-build coverage.

| Feature | Status | What you can do |
| --- | :---: | --- |
| [**Custom CAN Gauges & 3-Bank Layouts**](patches/README.md#active-modules) | ✅ | Activate and extend the factory R35 GT-R MFD with up to 33 screens across 1-3 selectable banks plus a customizable Page `H`. Mix analog dials (with linearized needles and per-dial digital readouts), segmented/gradient bars, numeric tiles, and 20-second scrolling graphs in `6-small` or `1-big + 2-small` layouts using the native 3-step in-car picker, page renaming, and atomic A/B persistence. |
| [**Any CAN Sensor & USB Hot-Reload**](configs/README.md) | ✅ | Map any OEM, aftermarket, or computed dual-bank CAN signal (custom bitfields, scaling, offsets, validity bounds, `avg`/`diff`/`hypot`) from [`signals-catalog.toml`](configs/signals-catalog.toml) or inline TOML definitions. Drop a plain `/MFD/config.toml` (or precompiled `/MFD/config.bin`) onto a FAT32 USB stick and let the on-device SH-4 TOML compiler apply it in seconds with no reflashing. |
| **Multi-Parameter Tables & Inspector** | ✅ | Monitor up to 6 live channels in Big slots or 4 in Small slots across 4 customizable tables (`Table 1..4`), edit table rows directly on the head unit via a native checkbox picker, and inspect active CAN scaling and thresholds in `Settings -> Other -> GT-R MFD -> Parameter Config`. |
| **Warnings & Audible Alerts** | ✅ | Set per-channel min/max warning thresholds with style-matched visual alerts (red dial readouts and peak ticks, crimson numeric cards, tinted table rows, bar highlights), a footer warning carousel for off-page alarms (with instant knock trigger), and optional buzzer cues (`OFF` / `Once` / `Repeat`). |
| **Peak Hold & Peak Replay** | ✅ | Track session or 5-second decaying peaks with arc ticks on dials, peak lines on bars, and corner readouts on numeric tiles. Cycle `Live -> Peak Max -> Peak Min` replay directly from the MFD button and long-press to reset peaks. |
| **50 Hz HDD Data Logger & USB Offload** | ✅ | Record 44-channel, 50 Hz **MLVLG v2** (`.mlg`) logs continuously to a rotating internal HDD ring buffer (`32 x 16 MB`) ready for [`nulz studio`](https://github.com/nulz-org/studio) or MegaLogViewer, with automatic background offload to `/MFD/MLOG/` whenever a FAT32 USB stick is inserted. |
| **Acceleration Timer** | ✅ | Automatically time `0-60`, `0-100`, `100-200 km/h`, and `0-400 m` runs (with trap speed) from raw `0.01 km/h` CAN vehicle speed using `1 ms` linear interpolation and trapezoidal distance integration. |
| [**Modular ECU Control Widgets**](docs/app-ecu-control-0x6ff.md) | ✅ | Place native touchscreen and IT-Commander rotary/D-pad widgets for **Engine Map (1-5)**, **Launch Control RPM**, **Rotational Idle**, and **Telemetry Stream/Autostart** on any MFD page or dedicated Page `H`, exchanging CRC-protected `0x6FF`/`0x6F8` frames with [`nulz-org/vq`](https://github.com/nulz-org/vq). |
| [**Full English Localization (JDM)**](docs/app-localization-full-en.md) | ✅ | Translate all 8,815 active Japanese UI string slots in `X2J92044` (including JDM-only menus and Voice Recognition entries) into pure ASCII English while preserving metric units (`km/h`, `°C`, `km/L`) and `printf` format safety – self-contained in [`defs/`](defs/README.md) with no EU firmware image required. |
| [**USB CDC Flasher, Cold-Boot USB & Backup**](docs/bench-serial-flasher.md) | ✅ | Back up stock `APP.BIN` read-only with SHA-256 receipts and delta-flash updates over the built-in USB CDC console (`04A4:0083`) on Windows, macOS, and Linux (`SFL1`/`MRL1`) with HDD1 readback verification, atomic rollback, OEM progress HUD, and clean reboot – plus [cold-boot FAT32 USB install/recovery](docs/update-without-hdd.md#cold-boot-fat32-usb-packaging-and-rollback) via the native `BOT` loader (with default-on in-`APP` `0x5245` MFD gate activation), a 14-byte [USB PLD update patch](docs/app-pld-usb-object5-patch.md), and `Auto USB Serial`. |
| [**USB CarPlay Streamer (`CP08`)**](docs/carplay-usb-protocol.md) | 🛠️ | Layer 2 SH-4 USB 2.0 High-Speed bulk client rendering double-buffered `800 x 480` RGB565 video on hardware `Plane 3` (with volume/climate OSD clipping), streaming digital `48 kHz` PCM to `IOM_Dsp`, and forwarding touch, buttons, steering-wheel keys, and rotary dial input to a Linux FunctionFS USB gadget + Carlinkit CPC200-CCPA bridge ([`tools/carplay-gadget/`](tools/carplay-gadget/README.md)). |

## Supported firmware

Match the exact 08IT `APP.BIN` build before flashing. Target address maps,
masked-opcode signatures, and structural layout checks live in
[`defs/targets/`](defs/targets/README.md).

| Firmware build | Region / family | Status | Software support |
| --- | --- | :---: | --- |
| `X2J92044` | JDM 2016 (`X2J`) | ✅ | Hardware verified: full Layer 1/2 MFD runtime, all plugins, full English localization, USB PLD patch, and USB CDC dump/flash (`SFL1`) |
| `X2ED2001`, `X3E82004`, `X1EH2001`, `X2EC2001`, `X3E52005`, `X1EG2001` | EU 2014 (`X1E`/`X2E`/`X3E`) | 🛠️ | Experimental / QEMU: complete target maps in [`defs/targets/`](defs/targets/README.md) and `SFL1` serial dump/flash ready; Layer 2 structural deltas documented |
| Other 08IT `APP.BIN` builds | Any | 🔍 | USB CDC backup (`make dump BLOBS=sh4-blobs.zip`) and offline target-map generation ([`tools/resolve_target.py`](tools/resolve_target.py)) |

## Engineering platform

| Component | Details |
| --- | --- |
| **Layer 2 SH-4 plugin runtime (`ABI v2.0`)** | Fixed-RAM Stage 0/1 bootstrap (`MFD1`/`MFS1`), zero-FPU `MFDM-v6` CAN decoder, on-device SH-4 TOML compiler, and five decoupled plugins (`MFD_UI`, `MFD_LOG`, `ECU_CTRL`, `MFD_MON`, `CP08`) communicating over typed `ctrl_cmd` RPCs with static cave bounds enforced by [`defs/mfd-abi.toml`](defs/mfd-abi.toml) |
| **Multi-target resolver & retargeting** | Offline masked-opcode signature database (`defs/targets/signatures.json`) in [`tools/resolve_target.py`](tools/resolve_target.py) and assembly symbol rewriter in [`tools/patch_template.py`](tools/patch_template.py) to map and retarget `APP.BIN` builds without a local reference binary |
| **Bench panel, screenshots & replay** | Interactive desktop bench control panel (`make panel`) replicating the 08IT touchscreen, IT-Commander rotary dial, and console switches, tear-free `800 x 480` Display Unit PNG capture (`make screenshot`), PCAN `.trc` V-CAN replay ([`tools/bench_can_trc_player.py`](tools/bench_can_trc_player.py)), and live `CP08` desktop viewer ([`tools/carplay_mac_viewer.py`](tools/carplay_mac_viewer.py)) |
| **QEMU SH7751R verification & semantic graph** | Independent instruction-level [`qemu-system-sh4`](docs/app-mfd-qemu-execution.md) test harnesses tracking instruction and branch-outcome coverage across SH-4 modules, paired with a preflighted [Memgraph](tools/memgraph/README.md) projection over pinned Ghidra exports and hash-bound evidence in [`defs/`](defs/README.md) and [`refs/`](refs/README.md) |

## Quick start

### 1. Prerequisites

Install Git, Make (optional on Windows), and [`uv`](https://docs.astral.sh/uv/)
(Python 3.11 is managed automatically). Download a prebuilt SH-4 blobs archive
(`sh4-blobs.zip`) from GitHub Releases to skip Ghidra; Ghidra with JDK 21+
(see [`tools/ghidra/`](tools/ghidra/README.md) for the pinned release) and
`qemu-system-sh4` are only needed when assembling or verifying custom SH-4
modules from source.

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
CRC-verified backup of your stock `APP.BIN` into `work/backups/`, patches it
(including the default-on in-`APP` bypass of the two `VehicleType == 0x5245`
MFD startup gates, keeping NOR PROM Block 3 and `EMS_mgr` untouched),
delta-flashes the updated image with readback verification, and performs a
clean normal reboot. Omit `BLOBS=...` when building locally with Ghidra, or
pass `APP=path/to/APP.BIN` to build from an existing dump.

### 3. Cold-boot FAT32 USB install & recovery (`X2J92044`)

When you already have a verified local backup of your stock `APP.BIN`, you can
install or recover `APP.BIN` from a dedicated FAT32 USB flash drive via the
native `BOT` cold-boot USB loader (no USB A-to-A cable or `xanavi>` session
required; use `make install` above first if you do not yet have a stock
backup, because the `BOT` loader recursively deletes every non-`X2J`
subdirectory under `/dev1/` and wipes `/dev1/X2J/APP` without backup before
checking the `APP0001` size or checksum):

```sh
# 1. Build patched APP0001 plus validated cold-boot install and stock rollback trees
make build-bot-usb APP=work/backups/APP_<crc32>.bin BLOBS=sh4-blobs.zip

# 2. Write and SHA-256-verify X2J/APP/APP0001 onto a dedicated FAT32 USB drive
make write-bot-usb USB=/Volumes/08IT_USB

# Optional: write the stock rollback tree instead for recovery
make write-bot-usb USB=/Volumes/08IT_USB BOT_USB_TREE=work/out/bot-usb-rollback
```

- **Install procedure:** safely eject the FAT32 drive, insert it into the 08IT
  USB port with IGN OFF, and turn IGN ON. `BOT` draws no progress bar or
  on-screen completion notice (its halt loop toggles only the internal
  development-board LED register `0xb8020000`). The boot splash turns into a
  black screen after ~1 minute independently of HDD writes, and any USB drive
  activity LED stops as soon as the USB-to-RAM read completes while `APP.BIN`
  and `APP.BAK` (70.8 MB total) are still being written to HDD1. Wait **3-5
  minutes from IGN ON**, then turn IGN OFF, unplug the USB drive, and turn IGN
  ON to boot the newly written `APP.BIN`. If power is removed too early, NOR
  Flash (`BOT`) remains intact and repeating cold-boot recovers cleanly.
- **Safety rules enforced by `build-bot-usb` / `verify-bot-usb` /
  `write-bot-usb`:** keeps cold-boot trees (`work/out/bot-usb-install/` and
  `work/out/bot-usb-rollback/`) strictly separate from the post-install
  runtime PLD tree (`work/out/usb-update/`), omits `BOT/` and `SKIN/` so NOR
  Flash is never modified, validates exact family (`X2J`), size bounds
  `[0x80, 0x03ffe000]`, and 32-bit LE end-around-carry checksum, and strips
  hidden macOS `._*` AppleDouble files inside `X2J/APP/`, `X2J/`, and the
  root `._X2J` sidecar (files inside `X2J/APP/` would otherwise break `BOT`'s
  first-regular-file scanner).
- **Non-GT-R activation:** built images patch the two `0x5245` MFD startup
  gates inside `APP.BIN` by default (opt out with `--no-mfd-gate-patch`), so
  MFD activates after a USB-only install without writing `VehicleType = 0x5245`
  to NOR PROM Block 3.
- **Post-install workflow:** once patched, subsequent firmware updates can be
  applied at runtime via `work/out/usb-update/` (patched USB PLD `object 5`)
  and gauge/CAN layouts hot-reload directly from `/MFD/config.toml`.

## Customizing gauges

Place `/MFD/config.toml` on any FAT32 USB stick to compile and hot-reload
custom gauges, tables, and warnings when the stick is inserted (or copy a
precompiled `/MFD/config.bin`). Page layouts, display styles, titles, and
table rows can also be edited directly on the head unit through the in-car
picker.

To bake your own defaults into `APP0001`, edit
[`configs/custom-mfd.toml`](configs/custom-mfd.toml) using signals from
[`configs/signals-catalog.toml`](configs/signals-catalog.toml) (`nissan.*`,
`jk08a.*`, computed signals, or inline `[signal.<name>]` blocks) and pass
`CONFIG=configs/custom-mfd.toml` to `make install` or `make build`.

## Build and verify

```sh
make dump BLOBS=sh4-blobs.zip
make assemble
make build APP=work/backups/APP_<crc32>.bin CONFIG=configs/custom-mfd.toml
make build-bot-usb APP=work/backups/APP_<crc32>.bin CONFIG=configs/custom-mfd.toml
make verify-bot-usb USB=/Volumes/08IT_USB
make config-build CONFIG=configs/custom-mfd.toml OUTPUT=work/out/config.bin
make panel
make screenshot
make demo-gif
```

- `make dump` backs up stock `APP.BIN` over USB CDC on any 08IT build
  (accepts `BLOBS=sh4-blobs.zip`; use [`tools/bench_dump.py`](tools/bench_dump.py)
  for `--resolve` or `--dump-bot`).
- `make assemble` incrementally assembles all active SH-4 `.s` modules via
  Ghidra `AssembleSh4.java` (`make package-blobs` exports a portable ZIP).
- `make build` composes a patched `APP0001` and runtime USB PLD update tree
  into `work/out` (accepts `BLOBS=sh4-blobs.zip` to skip Ghidra).
- `make build-bot-usb` additionally emits validated cold-boot `BOT` FAT32 USB
  install (`work/out/bot-usb-install/`) and stock rollback
  (`work/out/bot-usb-rollback/`) trees (`make verify-bot-usb` validates a tree
  or mounted USB volume; `make write-bot-usb USB=/Volumes/...` copies and
  readback-verifies it without AppleDouble dotfiles).
- `make config-build` compiles a TOML MFD configuration into a standalone
  `MFDC` binary (`/MFD/config.bin`).
- `make panel` launches the interactive desktop bench control panel over USB
  CDC (`PORT=...` overrides auto-detection).
- `make screenshot` captures a tear-free `800 x 480` PNG screenshot from the
  Display Unit (`work/out/screenshot.png`).
- `make demo-gif` records the 6-screen live showcase (`docs/assets/demo.gif`)
  over a single USB CDC cable using the temporary SH-4 `DFED` CAN mailbox
  feeder and restores head unit state on exit.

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
| [`patches/`](patches/README.md) | SH-4 assembly sources for Stage 0/1, `MFDM-v6`, on-device `TOML` compiler, Layer 2 plugins (`MFD_UI`, `MFD_LOG`, `ECU_CTRL`, `MFD_MON`, `CP08`), and `SFL1`/`MRL1` |
| [`refs/`](refs/README.md) | Hash-bound provenance records, extraction manifests, and deterministic JSON evidence reports |
| [`tests/`](tests/README.md) | Offline unit, contract, and QEMU SH7751R verification suites |
| [`tools/`](tools/README.md) | Firmware builder, USB CDC installer, target resolver, bench GUI/flasher/screenshot utilities, CarPlay gadget, Ghidra and Memgraph tooling |
| [`Makefile`](Makefile) | Entry points for setup, installation, assembly, builds, bench tools, checks, tests, and Memgraph projections |

## Support

`nulz 08it` is developed and maintained independently. If this firmware platform helps your build or research, you can support ongoing development at [nulz.org/support](https://nulz.org/support/?from=08it).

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

# Tools

This directory contains reproducible build, installation, bench control,
extraction, static verification, and QEMU SH7751R testing tools for the
Nissan/Infiniti 08IT platform. All Python tools run through the locked `uv`
environment (`make setup`).

## Build, installation, and multi-target resolution

| Tool | Responsibility |
|---|---|
| [`build_firmware.py`](build_firmware.py) | Unified SH-4 build CLI: list modules (`--list`), incrementally assemble via Ghidra (`--assemble`), package prebuilt blobs ZIP (`--package-blobs`), build patched `APP0001` + runtime USB PLD tree (`--build`, optional `--bot-usb` cold-boot install/rollback trees, `--blobs-dir` without Ghidra, `--no-mfd-gate-patch`), validate/stage cold-boot FAT32 USB media (`--verify-bot-usb`, `--write-bot-usb`), and compile standalone `MFDC` configs (`--config-only`) |
| [`install.py`](install.py) | Cross-platform one-command USB CDC installer (`make install`): auto-detects `04A4:0083`, uses strictly read-only `URD1` for `--backup-only` and non-`X2J92044` builds, or stages `SFL1` on `X2J92044` to back up, patch, delta-flash, and trigger clean normal reboot |
| [`bench_dump.py`](bench_dump.py) | Target-independent strictly read-only USB CDC dumper (`make dump`): discovers family, section bounds, and signature-verified VxWorks primitives via `d`, stages `UMRL`/`URD1` with zero write opcodes, streams `APP.BIN`/`APP.BAK`/NOR Flash `BOT` with SHA-256 receipts, and optionally runs `resolve_target.py` (`--resolve`) |
| [`resolve_target.py`](resolve_target.py) | Deterministic multi-target `APP.BIN` symbol and layout resolver using compact `defs/targets/signatures.json` masked-opcode signatures (`--all-local`, `--input <APP.BIN>`, `--check`) |
| [`patch_template.py`](patch_template.py) | SH-4 assembly symbol and family-path preprocessor rewriting `X2J92044` `.s` sources or `@SYM` templates for any target map in [`../defs/targets/`](../defs/targets/README.md) |
| [`mfd_abi.py`](mfd_abi.py) | Canonical loader and invariant checker for [`../defs/mfd-abi.toml`](../defs/mfd-abi.toml) |
| [`mfd_config.py`](mfd_config.py) | Declarative TOML-to-`MFDC` binary compiler and validator for [`../configs/custom-mfd.toml`](../configs/custom-mfd.toml) and [`../configs/signals-catalog.toml`](../configs/signals-catalog.toml) |
| [`serial_transport.py`](serial_transport.py) | Cross-platform (`pyserial`) USB CDC-ACM transport for Windows, macOS, and Linux with automatic `VID 0x04A4 / PID 0x0083` discovery |

## Bench and hardware tools

| Tool | Responsibility |
|---|---|
| [`bench_serial_flash.py`](bench_serial_flash.py) | Persistent `SFL1` / `MRL1` USB CDC flasher and read-only dumper (`make flash`): CRC-32 framed delta/full write to `APP.TMP`, HDD1 readback and trailing-checksum verification, atomic promote, fullscreen OEM update display, read-only arbitrary SH-4 memory/NOR Flash dumping (`CMD_READ_MEM`, `--dump-mem`, `--verify-nor-map`), and clean reboot |
| [`gen_sfl1_oem_font.py`](gen_sfl1_oem_font.py) | Generator for the 4-bit antialiased RLE font tables and XRGB1555 LUTs embedded in `patches/app-serial-flasher.s` |
| [`bench_control_panel.py`](bench_control_panel.py) | Desktop GUI bench control panel (`make panel`) replicating the 08IT touchscreen, IT-Commander rotary dial, and center-console switches with press-hold-release over USB CDC |
| [`bench_screenshot.py`](bench_screenshot.py) | Tear-free `800 x 480` SH7770 Display Unit front-buffer PNG capture over USB CDC (`make screenshot`) |
| [`bench_demo_gif.py`](bench_demo_gif.py) | Reproducible 6-screen live showcase GIF generator (`make demo-gif`) using the temporary SH-4 `DFED` RAM CAN feeder (`patches/bench-can-feeder.s`) and 2-pass palette encoding |
| [`bench_can_trc_player.py`](bench_can_trc_player.py) | PCAN `.trc` v1.1/v2.1 bench V-CAN replay over PCAN-USB (`PCANBasic` on Windows, macOS, and Linux) |
| [`app_console_serial_adapter.py`](app_console_serial_adapter.py) | Read-only `xanavi>` bench telemetry collector (`ver`, `proms`, `xrcnf`, `sys 2`, `switch 2`) and resumable CRC-32-verified NOR Flash / PROM dumper |
| [`app_console_ram_transport.py`](app_console_ram_transport.py) | Bounded `xanavi>` `m`, `d`, and `call` RAM-staging transcript generator |

## Layer 2 runtime, localization, and QEMU verification

| Tool | Responsibility |
|---|---|
| [`app_mfd_persistent_bundle.py`](app_mfd_persistent_bundle.py) | Composes and QEMU-verifies the persistent `X2J92044 APP0001` bundle (Full EN + Stage 0/1 + `MFDM-v6` + `MFD_UI` + `MFD_LOG` + `ECU_CTRL` + `MFD_MON` + on-device TOML compiler + `PLD` USB patch) |
| [`app_mfd_v6_config_module.py`](app_mfd_v6_config_module.py) | Builds and QEMU-verifies the `MFDM-v6` unified custom MFD runtime module |
| [`app_mfd_toml_compiler.py`](app_mfd_toml_compiler.py) | Host loader and QEMU SH7751R verification harness for the on-device SH-4 TOML-to-`MFDC` compiler |
| [`app_mfd_ui.py`](app_mfd_ui.py) | Builder and verifier for `MFD_UI` (3-Bank Page Multiplier, 3-Step picker, bank focus, atomic `MFDBNK.A/B`) |
| [`app_mfd_phase_c.py`](app_mfd_phase_c.py) | Builder and MLVLG v2 validator/decoder for `MFD_LOG` (44-channel 50 Hz logger + Acceleration Timer) |
| [`app_mfd_ecu_control.py`](app_mfd_ecu_control.py) | Builder and verifier for `ECU_CTRL` modular ECU Control widgets |
| [`app_mfd_monitor.py`](app_mfd_monitor.py) | Builder and verifier for `MFD_MON` (tabular views, warning thresholds, Peak Hold / Peak Replay, atomic `MFDMON.A/B`) |
| [`app_mfd_ram_layout.py`](app_mfd_ram_layout.py) | Verifies the kernel memory-pool contract and fixed 4 KiB RAM reservation |
| [`app_mfd_ram_module.py`](app_mfd_ram_module.py) | Verifies the aligned NOP cave, allocator/cache primitives, and 382-byte Stage-0 bootstrap |
| [`app_mfd_stage1.py`](app_mfd_stage1.py) | Verifies the 1,394-byte Stage-1 core (`MFD1`), `MFS1` service ABI, and `MFM1` container contract |
| [`app_pld_usb_object5_patch.py`](app_pld_usb_object5_patch.py) | Audits and QEMU-verifies the 14-byte `PLD object 5 -> USB slot 3` update patch |
| [`app_localization_option_a_patch.py`](app_localization_option_a_patch.py) | Builds and verifies the pure-data Option A English localization baseline |
| [`app_localization_voice_and_compact.py`](app_localization_voice_and_compact.py) | Verifies `LANG/VOICE` (`VOC/VFM`) loader contracts and Option A Compact native-ASCII preservation |
| [`app_localization_full_en.py`](app_localization_full_en.py) | Builds and verifies the self-contained Full English `X2J92044` localization overlay from [`../defs/`](../defs/README.md) |
| [`qemu_sh4_execution.py`](qemu_sh4_execution.py) | Independent `qemu-system-sh4` (`sh7751r`) GDB remote runner recording instruction-address and conditional-branch coverage |

## CarPlay USB streamer (WIP)

| Tool / Directory | Responsibility |
|---|---|
| [`app_carplay_streamer.py`](app_carplay_streamer.py) | Builds, QEMU-verifies (`100%` instruction and branch coverage), and generates RAM-staging scripts for `patches/app-carplay-streamer.s` |
| [`carplay_protocol.py`](carplay_protocol.py) | Canonical Python reference model for the `CP08` v1 USB 2.0 HS Bulk binary protocol |
| [`carplay_mac_viewer.py`](carplay_mac_viewer.py) | Live macOS/Linux Tk `800 x 480` RGB565 display and `ffplay` PCM audio host emulator for `CP08` testing |
| [`carplay-gadget/`](carplay-gadget/README.md) | Linux ConfigFS/FunctionFS USB 2.0 HS Gadget (`nulz` manufacturer) and `CP08` test/Carlinkit streamers for Radxa ZERO 3E |

## Static firmware verifiers

| Tool | Evidence output |
|---|---|
| [`hdd1_manifest.py`](hdd1_manifest.py), [`graphics_extract.py`](graphics_extract.py) | `refs/mk4050gac-hdd1-manifest.json`, extracted PNG galleries under `work/` |
| [`app_image.py`](app_image.py), [`cnftbl_decoder.py`](cnftbl_decoder.py) | `refs/app-bin-layout.json`, `refs/cnftbl-transform-evidence.json` |
| [`app_console_evidence.py`](app_console_evidence.py), [`bot_console_evidence.py`](bot_console_evidence.py) | `refs/app-bin-console-evidence.json`, `refs/bot-console-evidence.json` |
| [`app_config_selection.py`](app_config_selection.py), [`app_vehicle_type_consumers.py`](app_vehicle_type_consumers.py) | `refs/app-config-selection-evidence.json`, `refs/app-vehicle-type-consumers-evidence.json` |
| [`app_platform_contracts.py`](app_platform_contracts.py), [`app_runtime_contracts.py`](app_runtime_contracts.py) | `refs/app-platform-contracts-evidence.json`, `refs/app-runtime-contracts-evidence.json` |
| [`app_sh4_core_bot_contracts.py`](app_sh4_core_bot_contracts.py), [`app_usb_console_runtime_contracts.py`](app_usb_console_runtime_contracts.py) | `refs/app-sh4-core-bot-contracts-evidence.json`, `refs/app-usb-console-runtime-contracts-evidence.json` |
| [`app_mfd_activation.py`](app_mfd_activation.py), [`app_mfd_entry.py`](app_mfd_entry.py), [`app_mfd_entry_v36_contracts.py`](app_mfd_entry_v36_contracts.py) | `refs/app-mfd-activation-evidence.json`, `refs/app-mfd-entry-evidence.json`, `refs/app-mfd-entry-v36-contracts-evidence.json` |
| [`app_mfd_can.py`](app_mfd_can.py), [`app_mfd_can_manager.py`](app_mfd_can_manager.py), [`app_mfd_can_platform.py`](app_mfd_can_platform.py), [`app_mfd_can_hmi.py`](app_mfd_can_hmi.py), [`subcpu_vcan_contracts.py`](subcpu_vcan_contracts.py) | `refs/app-mfd-can*-evidence.json`, `refs/subcpu-vcan-contracts-evidence.json` |
| [`app_mfd_hmi_sources.py`](app_mfd_hmi_sources.py), [`app_mfd_hmi_contracts.py`](app_mfd_hmi_contracts.py), [`app_mfd_ui_touch_contracts.py`](app_mfd_ui_touch_contracts.py) | `refs/app-mfd-hmi-*-evidence.json`, `refs/app-mfd-ui-touch-contracts-evidence.json` |
| [`app_mfd_nismo.py`](app_mfd_nismo.py), [`app_mfd_laplog.py`](app_mfd_laplog.py), [`app_mfd_nismo_laplog_contracts.py`](app_mfd_nismo_laplog_contracts.py), [`app_mfd_parameter_hooks.py`](app_mfd_parameter_hooks.py), [`app_mfd_storage_and_extensibility.py`](app_mfd_storage_and_extensibility.py) | `refs/app-mfd-nismo*-evidence.json`, `refs/app-mfd-laplog-evidence.json`, `refs/app-mfd-parameter-hooks-evidence.json`, `refs/app-mfd-storage-extensibility-evidence.json` |
| [`app_update_path.py`](app_update_path.py), [`firmware_package.py`](firmware_package.py), [`app_localization_compare.py`](app_localization_compare.py), [`app_localization_bot_contracts.py`](app_localization_bot_contracts.py) | `refs/app-update-path-evidence.json`, `refs/firmware-package-evidence.json`, `refs/app-localization-comparison.json`, `refs/app-localization-bot-contracts-evidence.json` |

## Ghidra, Memgraph, and repository verification

- [`ghidra/`](ghidra/README.md): pinned Ghidra `12.1.4` headless wrapper
  (`headless-analyze.sh`), cached read-only decompiler (`decompile.sh`),
  `AssembleSh4.java`, `AuditPaddingRegion.java`, `ExportGraph.java`, and
  `ExportXrefs.java`.
- [`memgraph/`](memgraph/README.md): project-scoped Memgraph MAGE/Lab Compose
  stack (`bolt://127.0.0.1:7688`, opt-in `--profile lab`), on-demand lifecycle
  helper and idle auto-stop watchdog (`lifecycle.py`, `mcp_launcher.py`),
  preflighted loader (`ingest.py`), repeatable Cypher queries
  (`queries.cypher`), and offline provenance audits (`provenance.py`).
- [`run_checks.py`](run_checks.py): parallel offline checks (`compileall`,
  tracked JSON/TOML syntax, and `single_source.py --check`) for `make check`.
- [`single_source.py`](single_source.py): enforces Memgraph image/port pins,
  Ghidra release pin, `defs/mfd-abi.toml` slot invariants, and projection-lock
  consistency.
- [`changed_tests.py`](changed_tests.py) + [`test-map.toml`](test-map.toml):
  AST-narrowed test selection for `make test-changed`.
- [`pytest_timeout_guard.py`](pytest_timeout_guard.py): enforces
  `fast_test_timeout` and `fast_test_budget` and groups `setUpClass` tests
  under `pytest-xdist`.

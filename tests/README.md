# Test suite

This directory contains offline unit, contract, and QEMU SH7751R verification
tests covering firmware parsers, Layer 2 SH-4 modules, localization overlays,
multi-target address resolution, USB CDC serial tools, and the semantic graph.

## Running tests

```sh
make test          # fast offline tier (-m "not slow and not graph")
make test-changed  # AST-narrowed fast tests for modified files (tools/test-map.toml)
make test-full     # full offline suite across pytest-xdist workers
make verify        # make check + make test-full
```

Long-running integration and QEMU execution suites carry `@pytest.mark.slow`.
Tests requiring a live Memgraph instance carry `@pytest.mark.graph`. Fast tests
are bounded by `fast_test_timeout` and `fast_test_budget` in
[`../pyproject.toml`](../pyproject.toml) (enforced by
`tests/test_pytest_timeout_guard.py`).

## Suite coverage

- **Build, install, and multi-target resolution**: `test_build_and_install.py`,
  `test_resolve_target.py`, `test_mfd_abi.py`, `test_serial_transport.py`.
- **Layer 2 SH-4 runtime and plugins**: `test_app_mfd_ram_layout.py`,
  `test_app_mfd_ram_module.py`, `test_app_mfd_stage1.py`,
  `test_app_mfd_v6_config_module.py`, `test_app_mfd_toml_compiler.py`,
  `test_app_mfd_ui.py`, `test_app_mfd_phase_c.py`,
  `test_app_mfd_ecu_control.py`, `test_app_mfd_monitor.py`,
  `test_app_mfd_persistent_bundle.py`, `test_qemu_sh4_execution.py`, and
  `test_mfd_config.py`.
- **Bench and serial tooling**: `test_bench_serial_flash.py`,
  `test_bench_screenshot.py`, `test_bench_control_panel.py`,
  `test_bench_can_trc_player.py`, `test_app_console_serial_adapter.py`,
  `test_app_console_ram_transport.py`.
- **CarPlay USB streamer (WIP)**: `test_carplay_streamer.py`.
- **Localization and update path**: `test_app_localization_compare.py`,
  `test_app_localization_bot_contracts.py`,
  `test_app_localization_option_a_patch.py`,
  `test_app_localization_voice_compact.py`, `test_app_localization_full_en.py`,
  `test_app_update_path.py`, `test_app_pld_usb_object5_patch.py`,
  `test_firmware_package.py`, `test_firmware_update_sources.py`.
- **Static firmware, CAN, HMI, and platform contracts**:
  `test_hdd1_manifest.py`, `test_graphics_extract.py`, `test_app_image.py`,
  `test_cnftbl_decoder.py`, `test_app_console_evidence.py`,
  `test_bot_console_evidence.py`, `test_app_config_selection.py`,
  `test_app_vehicle_type_consumers.py`, `test_app_platform_contracts.py`,
  `test_app_runtime_contracts.py`, `test_app_sh4_core_bot_contracts.py`,
  `test_app_usb_console_runtime_contracts.py`, `test_app_mfd_activation.py`,
  `test_app_mfd_entry.py`, `test_app_mfd_entry_v36_contracts.py`,
  `test_app_mfd_can.py`, `test_app_mfd_can_manager.py`,
  `test_app_mfd_can_platform.py`, `test_app_mfd_can_hmi.py`,
  `test_subcpu_vcan_contracts.py`, `test_app_mfd_hmi_sources.py`,
  `test_app_mfd_hmi_contracts.py`, `test_app_mfd_ui_touch_contracts.py`,
  `test_app_mfd_nismo.py`, `test_app_mfd_laplog.py`,
  `test_app_mfd_nismo_laplog_contracts.py`, `test_app_mfd_parameter_hooks.py`,
  `test_app_mfd_storage_and_extensibility.py`.
- **Repository platform, Ghidra, and Memgraph**: `test_run_checks.py`,
  `test_single_source.py`, `test_test_map.py`, `test_test_hygiene.py`,
  `test_ghidra_decompile.py`, `test_memgraph_lifecycle.py`,
  `test_memgraph_model.py`, `test_memgraph_provenance.py`.

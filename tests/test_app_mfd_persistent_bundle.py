"""Tests for the Stage 1 persistent X2J92044 APP.BIN bundle."""

from __future__ import annotations

from pathlib import Path
import shutil
import struct

import pytest

from tools import app_mfd_persistent_bundle as _b
from tools._app_mfd_persistent_bundle.qemu_coldboot_and_pld import (
    run_scenario_mfd_vehicle_type_gates,
)
from tools._app_mfd_persistent_bundle.qemu_harness import (
    extract_qemu_bundle_context,
    install_bundle_breakpoints,
)
from tools.app_localization_option_a_patch import (
    APP_RUNTIME_BASE,
    DEFAULT_X2J_APP,
)
from tools.app_mfd_persistent_bundle import (
    CARWINGS_PATCH_SITES,
    DEFAULT_AUTOLOAD_BIN,
    DIAL_DIGITAL_FMT_HOOK_VA,
    DIAL_L0_GUARD_HOOK_VA,
    DIAL_READOUT_DEFAULT_BRA_PATCHED,
    DIAL_READOUT_DEFAULT_BRA_VA,
    DIAL_READOUT_JT_PATCHED,
    DIAL_READOUT_JT_VA,
    DIAL_READOUT_SNPRINTF_LITERALS,
    EMBEDDED_CODE_VA,
    EMBEDDED_MFD1_VA,
    EMBEDDED_MFDC_SIZE,
    EMBEDDED_MFDC_VA,
    EMBEDDED_MFDM_SIZE,
    EMBEDDED_MFDM_VA,
    EVENT_FUNCTION,
    HDDCHECK_REMOVE_LITERAL_VA,
    MFD_ROOT_INIT_GATE_BRANCH_VA,
    MFD_ROOT_INIT_GATE_ORIG,
    MFD_ROOT_INIT_GATE_PATCHED,
    MFD_TASK_GATE_BRANCH_VA,
    MFD_TASK_GATE_ORIG,
    MFD_TASK_GATE_PATCHED,
    NEEDLE_LINEAR_EXT6_PATCHED,
    NEEDLE_LINEAR_EXT6_VA,
    NEEDLE_LINEAR_EXT8_PATCHED,
    NEEDLE_LINEAR_EXT8_VA,
    PICKER_CID_LIT_PATCHED,
    PICKER_CID_LIT_VA,
    PICKER_COUNT_PATCHED,
    PICKER_COUNT_VAS,
    PICKER_HIGHLIGHT_COUNT_PATCHED,
    PICKER_HIGHLIGHT_COUNT_VA,
    PICKER_STR_LIT_PATCHED,
    PICKER_STR_LIT_VA,
    PLD_COPY_READ_LITERAL_VA,
    PLD_OPEN_APP_LITERAL_VA,
    PLD_OPEN_CNF_LITERAL_VA,
    PLD_OPEN_NONEMPTY_VA,
    PLD_READ_CHUNKED_EXACT_VA,
    PLD_SUM_READ_LITERAL_VA,
    RETRIEVE_METRIC_HOOK_VA,
    STAGE2_LAYER0_GUARD_LIT_VA,
    STAGE2_LAYER0_SW_PATCHED,
    STAGE2_LAYER0_SW_VA,
    STAGE2_LAYER1_SW_PATCHED,
    STAGE2_LAYER1_SW_VA,
    STAGE2_LAYER2_SW_PATCHED,
    STAGE2_LAYER2_SW_VA,
    STAGE2_RETRIEVE_LITERALS,
    UNIT_UPDATER_TBL_PATCHED,
    UNIT_UPDATER_TBL_VA,
    USB_EJECT_REBOOT_WRAPPER_VA,
    USB_HDDCHECK_REMOVE_WRAPPER_VA,
    USB_HOOK_LITERAL_VA,
    USB_PLD_AUTO_WRAPPER_VA,
    USB_REMOVE_WARNING_LITERALS,
    WORKER_HOOK_LITERAL_VA,
    compose_persistent_app,
    diff_non_checksum_offsets,
    emit_pld_tree,
    verify_persistent_bundle_in_qemu,
)
from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1
from tools.app_mfd_v6_config_module import DEFAULT_CUSTOM_TOML, DEFAULT_V6_CODE_BIN
from tools.mfd_config import compile_mfd_config_toml
from tools.qemu_sh4_execution import REGISTER_SR, SPECIAL_SEEDS, QemuProcess


def _has_local_inputs() -> bool:
    required = (
        DEFAULT_X2J_APP,
        DEFAULT_AUTOLOAD_BIN,
        DEFAULT_V6_CODE_BIN,
        DEFAULT_STAGE1_MFD1,
        _b.DEFAULT_TOML_COMPILER_BIN,
        _b.DEFAULT_MFD_UI_BIN,
        _b.DEFAULT_PHASE_C_BIN,
        _b.DEFAULT_ECU_CTRL_BIN,
        _b.DEFAULT_MFD_MON_BIN,
    )
    return all(Path(p).is_file() for p in required)


def _assert_persistent_app_binary_patches(
    app_bytes: bytes, meta: dict[str, object]
) -> None:
    assert meta["output_size_bytes"] == 35_443_668
    checksum = meta["trailing_checksum"]
    loc = meta["localization"]
    assert isinstance(checksum, dict)
    assert isinstance(loc, dict)
    assert checksum["valid_as_complete_descriptor_region"] is True
    assert loc["remaining_japanese_script_slots"] == 0
    assert loc["overlay_translated_slots"] == 3191
    assert loc["pool_budget"]["slack_before_embedded_code_bytes"] > 10_000

    # Verify CARWINGS -> FUNCTION (0x105c) in both Table[7] and Table[11]
    for _label, va in CARWINGS_PATCH_SITES:
        got = struct.unpack_from("<I", app_bytes, va - APP_RUNTIME_BASE)[0]
        assert got == EVENT_FUNCTION

    # Verify default-on 0x5245 MFD startup gate bypasses
    gate_meta = meta["mfd_vehicle_type_gate_patch"]
    assert isinstance(gate_meta, dict)
    assert gate_meta["enabled"] is True
    assert (
        app_bytes[
            MFD_TASK_GATE_BRANCH_VA - APP_RUNTIME_BASE : MFD_TASK_GATE_BRANCH_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == MFD_TASK_GATE_PATCHED
    )
    assert (
        app_bytes[
            MFD_ROOT_INIT_GATE_BRANCH_VA
            - APP_RUNTIME_BASE : MFD_ROOT_INIT_GATE_BRANCH_VA - APP_RUNTIME_BASE + 2
        ]
        == MFD_ROOT_INIT_GATE_PATCHED
    )

    # Verify descriptor_worker and usb_warning_publication hook literals
    assert (
        struct.unpack_from("<I", app_bytes, WORKER_HOOK_LITERAL_VA - APP_RUNTIME_BASE)[
            0
        ]
        == EMBEDDED_CODE_VA
    )
    assert (
        struct.unpack_from("<I", app_bytes, USB_HOOK_LITERAL_VA - APP_RUNTIME_BASE)[0]
        == USB_PLD_AUTO_WRAPPER_VA
    )

    # Verify permanent chunked PLD_read, non-empty PLD_openStg, and eject-reboot literals
    for lit_va in (PLD_SUM_READ_LITERAL_VA, PLD_COPY_READ_LITERAL_VA):
        assert (
            struct.unpack_from("<I", app_bytes, lit_va - APP_RUNTIME_BASE)[0]
            == PLD_READ_CHUNKED_EXACT_VA
        )
    for lit_va in (PLD_OPEN_APP_LITERAL_VA, PLD_OPEN_CNF_LITERAL_VA):
        assert (
            struct.unpack_from("<I", app_bytes, lit_va - APP_RUNTIME_BASE)[0]
            == PLD_OPEN_NONEMPTY_VA
        )
    for lit_va in USB_REMOVE_WARNING_LITERALS:
        assert (
            struct.unpack_from("<I", app_bytes, lit_va - APP_RUNTIME_BASE)[0]
            == USB_EJECT_REBOOT_WRAPPER_VA
        )
    assert (
        struct.unpack_from(
            "<I", app_bytes, HDDCHECK_REMOVE_LITERAL_VA - APP_RUNTIME_BASE
        )[0]
        == USB_HDDCHECK_REMOVE_WRAPPER_VA
    )

    # Verify Stage 1 permanent MFD presentation patches
    assert (
        app_bytes[
            UNIT_UPDATER_TBL_VA - APP_RUNTIME_BASE : UNIT_UPDATER_TBL_VA
            - APP_RUNTIME_BASE
            + 6
        ]
        == UNIT_UPDATER_TBL_PATCHED
    )
    assert (
        app_bytes[
            NEEDLE_LINEAR_EXT6_VA - APP_RUNTIME_BASE : NEEDLE_LINEAR_EXT6_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == NEEDLE_LINEAR_EXT6_PATCHED
    )
    assert (
        app_bytes[
            NEEDLE_LINEAR_EXT8_VA - APP_RUNTIME_BASE : NEEDLE_LINEAR_EXT8_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == NEEDLE_LINEAR_EXT8_PATCHED
    )
    for pcnt_va in PICKER_COUNT_VAS:
        assert (
            app_bytes[pcnt_va - APP_RUNTIME_BASE : pcnt_va - APP_RUNTIME_BASE + 2]
            == PICKER_COUNT_PATCHED
        )
    assert (
        app_bytes[
            PICKER_HIGHLIGHT_COUNT_VA - APP_RUNTIME_BASE : PICKER_HIGHLIGHT_COUNT_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == PICKER_HIGHLIGHT_COUNT_PATCHED
    )
    assert (
        struct.unpack_from("<I", app_bytes, PICKER_STR_LIT_VA - APP_RUNTIME_BASE)[0]
        == PICKER_STR_LIT_PATCHED
    )
    assert (
        struct.unpack_from("<I", app_bytes, PICKER_CID_LIT_VA - APP_RUNTIME_BASE)[0]
        == PICKER_CID_LIT_PATCHED
    )
    assert (
        app_bytes[
            DIAL_READOUT_DEFAULT_BRA_VA - APP_RUNTIME_BASE : DIAL_READOUT_DEFAULT_BRA_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == DIAL_READOUT_DEFAULT_BRA_PATCHED
    )
    assert (
        app_bytes[
            DIAL_READOUT_JT_VA - APP_RUNTIME_BASE : DIAL_READOUT_JT_VA
            - APP_RUNTIME_BASE
            + 18
        ]
        == DIAL_READOUT_JT_PATCHED
    )
    for lit_va in DIAL_READOUT_SNPRINTF_LITERALS:
        assert (
            struct.unpack_from("<I", app_bytes, lit_va - APP_RUNTIME_BASE)[0]
            == DIAL_DIGITAL_FMT_HOOK_VA
        )

    # Verify Stage 2 permanent custom-slot hooks
    for lit_va in STAGE2_RETRIEVE_LITERALS:
        assert (
            struct.unpack_from("<I", app_bytes, lit_va - APP_RUNTIME_BASE)[0]
            == RETRIEVE_METRIC_HOOK_VA
        )
    assert (
        app_bytes[
            STAGE2_LAYER0_SW_VA - APP_RUNTIME_BASE : STAGE2_LAYER0_SW_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == STAGE2_LAYER0_SW_PATCHED
    )
    assert (
        struct.unpack_from(
            "<I", app_bytes, STAGE2_LAYER0_GUARD_LIT_VA - APP_RUNTIME_BASE
        )[0]
        == DIAL_L0_GUARD_HOOK_VA
    )
    assert (
        app_bytes[
            STAGE2_LAYER1_SW_VA - APP_RUNTIME_BASE : STAGE2_LAYER1_SW_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == STAGE2_LAYER1_SW_PATCHED
    )
    assert (
        app_bytes[
            STAGE2_LAYER2_SW_VA - APP_RUNTIME_BASE : STAGE2_LAYER2_SW_VA
            - APP_RUNTIME_BASE
            + 2
        ]
        == STAGE2_LAYER2_SW_PATCHED
    )

    # Verify embedded MFD1, MFDM-v6, and MFDC headers are intact in APP.BIN
    assert (
        app_bytes[
            EMBEDDED_MFD1_VA - APP_RUNTIME_BASE : EMBEDDED_MFD1_VA
            - APP_RUNTIME_BASE
            + 4
        ]
        == b"MFD1"
    )
    assert (
        app_bytes[
            EMBEDDED_MFDM_VA - APP_RUNTIME_BASE : EMBEDDED_MFDM_VA
            - APP_RUNTIME_BASE
            + 4
        ]
        == b"MFM1"
    )
    assert (
        app_bytes[
            EMBEDDED_MFDC_VA - APP_RUNTIME_BASE : EMBEDDED_MFDC_VA
            - APP_RUNTIME_BASE
            + 4
        ]
        == b"MFDC"
    )
    autoload = meta["embedded_autoload"]
    assert isinstance(autoload, dict)
    assert autoload["mfdm_size"] == EMBEDDED_MFDM_SIZE
    assert autoload["mfdc_size"] == EMBEDDED_MFDC_SIZE
    assert autoload["remaining_pool_headroom_bytes"] > 0


def _assert_no_mfd_gate_patch_opt_out(app_bytes: bytes, qemu: str | None) -> None:
    app_no_gate, meta_no_gate = compose_persistent_app(
        bypass_mfd_vehicle_type_gate=False
    )
    assert meta_no_gate["mfd_vehicle_type_gate_patch"]["enabled"] is False
    assert (
        meta_no_gate["trailing_checksum"]["valid_as_complete_descriptor_region"] is True
    )
    task_off = MFD_TASK_GATE_BRANCH_VA - APP_RUNTIME_BASE
    root_off = MFD_ROOT_INIT_GATE_BRANCH_VA - APP_RUNTIME_BASE
    assert app_no_gate[task_off : task_off + 2] == MFD_TASK_GATE_ORIG
    assert app_no_gate[root_off : root_off + 2] == MFD_ROOT_INIT_GATE_ORIG
    assert diff_non_checksum_offsets(app_bytes, app_no_gate) == [
        task_off,
        task_off + 1,
        root_off,
        root_off + 1,
    ]
    if qemu is not None:
        ctx_no_gate = extract_qemu_bundle_context(
            app_no_gate, compile_mfd_config_toml(DEFAULT_CUSTOM_TOML)
        )
        with QemuProcess(qemu) as (remote, _supported):
            remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
            install_bundle_breakpoints(remote)
            gate_off = run_scenario_mfd_vehicle_type_gates(remote, ctx_no_gate)
        assert gate_off["bypass_enabled"] is False
        assert gate_off["cases"]["non_gtr_0x5341"]["mfd_tasks_created"] == 0
        assert gate_off["cases"]["non_gtr_0x5341"]["hdlmfd_root_init_called"] is False
        assert gate_off["cases"]["non_gtr_0x5341"]["ems_root_init_called"] is True
        assert gate_off["cases"]["gtr_0x5245"]["mfd_tasks_created"] == 2
        assert gate_off["cases"]["gtr_0x5245"]["hdlmfd_root_init_called"] is True
        assert gate_off["cases"]["gtr_0x5245"]["ems_root_init_called"] is False


@pytest.mark.slow
@pytest.mark.skipif(
    not _has_local_inputs(), reason="local APP/autoload/v6 work inputs absent"
)
def test_compose_persistent_app_and_verify_qemu(tmp_path: Path) -> None:
    app_bytes, meta = compose_persistent_app()
    _assert_persistent_app_binary_patches(app_bytes, meta)

    # Emit PLD tree
    tree_hashes = emit_pld_tree(tmp_path / "pld", app_bytes)
    assert tree_hashes["ZZPROG/X2J/APP/APP0001"] == meta["output_sha256"]

    # Live QEMU SH-4 verification if qemu-system-sh4 is available
    qemu = shutil.which("qemu-system-sh4")
    if qemu is not None:
        qreport = verify_persistent_bundle_in_qemu(app_bytes, qemu_executable=qemu)
        assert len(qreport["cold_boot_no_usb"]["registered_can_ids"]) == 16
        assert "0x6f8" in qreport["cold_boot_no_usb"]["registered_can_ids"]
        assert qreport["cold_boot_no_usb"]["usb_file_open_calls"] == 0
        assert qreport["cold_boot_no_usb"]["ram_cursor_cleared"] is True
        assert qreport["cold_boot_no_usb"]["custom_strings_bound"] >= 40
        assert qreport["hmi_slots_decoded"]["3"]["value"] == 89
        assert qreport["hmi_slots_decoded"]["4"]["value"] == 92
        assert qreport["hmi_slots_decoded"]["5"]["value"] == 100
        assert qreport["hmi_slots_decoded"]["6"]["value"] == 147
        assert qreport["hmi_slots_decoded"]["7"]["value"] == 25
        assert qreport["hmi_slots_decoded"]["8"]["value"] == 24
        assert qreport["hmi_slots_decoded"]["11"]["value"] == 25
        assert qreport["hmi_slots_decoded"]["23"]["value"] == 50
        assert set(qreport["graph_slots_decoded"].keys()) == {"19"}
        assert qreport["dial_digital_fmt_hook"]["stock_default_id11"] == "42"
        assert qreport["dial_digital_fmt_hook"]["dec1_pos"] == "14.7"
        assert qreport["dial_digital_fmt_hook"]["dec1_neg"] == "-0.5"
        assert qreport["dial_digital_fmt_hook"]["dec1_int32_min"] == "-99999.9"
        assert qreport["dial_digital_fmt_hook"]["dec1_clamped_pos"] == "99999.9"
        assert qreport["dial_digital_fmt_hook"]["dec2_pos"] == "14.70"
        assert qreport["dial_digital_fmt_hook"]["dec2_int32_min"] == "-9999.99"
        assert qreport["dial_digital_fmt_hook"]["signed_pos"] == "+24"
        assert qreport["dial_digital_fmt_hook"]["signed_neg"] == "-5"
        assert qreport["dial_digital_fmt_hook"]["map_3"] == "M3"
        gate_q = qreport["mfd_vehicle_type_gates"]
        assert gate_q["bypass_enabled"] is True
        assert gate_q["cases"]["non_gtr_0x5341"]["mfd_tasks_created"] == 2
        assert gate_q["cases"]["non_gtr_0x5341"]["hdlmfd_root_init_called"] is True
        assert gate_q["cases"]["non_gtr_0x5341"]["ems_root_init_called"] is True
        assert gate_q["cases"]["gtr_0x5245"]["mfd_tasks_created"] == 2
        assert gate_q["cases"]["gtr_0x5245"]["hdlmfd_root_init_called"] is True
        assert gate_q["cases"]["gtr_0x5245"]["ems_root_init_called"] is False
        assert qreport["usb_mfdc_hot_reload_verified"] is True
        assert qreport["usb_pld_auto_trigger_verified"] is True

    _assert_no_mfd_gate_patch_opt_out(app_bytes, qemu)

"""Tests for X2J92044 MFD physical/alternate entry, HDM/override gates, and V36 hardware contracts."""

from __future__ import annotations

import json
from pathlib import Path
import struct
from typing import Any

import pytest

from tools.app_mfd_entry_v36_contracts import (
    BASE_ADDRESS,
    analyze_mfd_entry_and_hdm,
    analyze_switch_tables,
    analyze_v36_hardware_subsystems,
    build_report,
)

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "app-mfd-entry-v36-contracts-evidence.json"


def _load_tracked() -> dict[str, Any]:
    data = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_tracked_evidence_matches_live_regeneration() -> None:
    app_path = ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN"
    if not app_path.is_file():
        pytest.skip("local X2J APP.BIN not present")
    tracked = _load_tracked()
    regenerated = build_report(ROOT)
    assert tracked == regenerated


def test_physical_switch_tables_and_console_controls() -> None:
    rep = _load_tracked()
    sw = rep["physical_switch_and_console_entry"]

    assert sw["hmi_sw_unitid_csw_default"] == "0xd0"
    assert sw["center_tables_emitting_0x105c"] == [7, 9, 11]
    assert sw["function_0x105c_fixed_key_no"] == "0x3f"
    assert sw["non_center_tables_zero_0x105c"] is True
    assert len(sw["center_tables"]) == 12
    assert len(sw["non_center_tables"]) == 8

    for tbl in sw["center_tables"]:
        if tbl["table_index"] in (7, 9, 11):
            assert tbl["key_0x3f_value"] == "0x105c"
            assert tbl["function_0x105c_key_indices"] == [0x3F]
        else:
            assert tbl["function_0x105c_key_indices"] == []

    # Table 11 must contain the fallback unit_id 0xd0.
    assert "0xd0" in sw["center_tables"][11]["unit_ids"]
    # Console `switch` remap and secret modes.
    assert sw["console_switch_command"]["handler_va"] == "0x0914e900"
    assert sw["console_switch_command"]["remap_global_va"] == "0x0a10ed50"
    mode_names = [m["name"] for m in sw["secret_key_combo_modes"]]
    assert mode_names == ["console_mode", "self_mode", "dev_mode", "func_mode"]


def test_dual_mfd_entry_override_and_hdm_matrix() -> None:
    rep = _load_tracked()
    ent = rep["mfd_entry_override_and_hdm"]

    # Exactly two external code entry paths to MFD_ID_SHEET_MULTI_METER (0x09990ef4).
    funcs = [r["function_va"] for r in ent["external_code_entry_refs"]]
    assert funcs == ["0x08a8dcec", "0x08f3da8c"]

    # Navigation override HUP flag (0x0a067bc8) + OBJ[2] predicate.
    ovr = ent["navigation_override_0x090c740c"]
    assert ovr["hup_flag_va"] == "0x0a067bc8"
    assert ovr["hup_flag_clear_va"] == "0x08d55fcc"
    assert ovr["hup_flag_set_va"] == "0x08d56000"
    assert ovr["obj2_true_range"] == [5, 6]

    # HDM 30-predicate matrix: MFD 0x35 and Vmenu 0x30 are identical.
    hdm = ent["hdm_screen_judge"]
    assert hdm["predicate_count"] == 30
    assert hdm["mfd_and_vmenu_rows_identical"] is True
    mfd_mod = hdm["modules"]["mfd_0x35"]
    assert mfd_mod["blocking_slot_count"] == 18
    assert mfd_mod["non_null_blocking_predicate_count"] == 16
    assert mfd_mod["row_values_30"][13] == 6  # cond[13] = 0x08a84c04 allows MFD
    assert (
        mfd_mod["row_values_30"][19] == -1
    )  # cond[19] = 0x092a350c reverse-driving alert blocks MFD


def test_hdlmfd_startup_and_exhaustive_syscnf_audit() -> None:
    rep = _load_tracked()
    hs = rep["hdlmfd_startup_and_syscnf_audit"]

    startup = hs["hdlmfd_startup"]
    assert startup["root_init_va"] == "0x09200ecc"
    assert len(startup["init_subsystem_callees"]) == 11
    assert startup["ems_mgr_init_is_print_only_stub"] is True
    assert startup["timer_periods_ms"] == {
        "base": 20,
        "div5": 100,
        "div50": 1000,
        "div3000": 60000,
    }

    audit = hs["sys_cnf_exhaustive_audit"]
    assert audit["aligned_literal_slot_count"] == 88
    assert audit["unreferenced_function_pointer_slots"] == 0
    assert audit["data_id_count"] == 38
    fg = audit["central_feature_gate"]
    assert fg["case_count"] == 22
    assert fg["mfd_range_refs"] == 0
    assert fg["drive_information_case_id"] == 1
    assert fg["drive_information_required_for_mfd"] is False
    assert fg["cases"][1]["data_id"] == 10


def test_v36_hardware_subsystems_pkb_camera_audio() -> None:
    rep = _load_tracked()
    hw = rep["v36_hardware_subsystems"]

    pkb = hw["parking_brake_and_signals"]
    assert pkb["gpio_descriptor_count"] == 13
    assert pkb["debounce_samples"] == 5
    assert pkb["software_inverted_mask"] == "0x20390"
    assert pkb["software_non_inverted_mask"] == "0x1fc6f"
    assert pkb["brk_polarity_configurable_via_sys_cnf"] is False
    assert pkb["brk_software_inverted"] is False
    assert pkb["rv_and_ign_software_inverted"] is True
    assert [(e["can_id"], e["signal_name"]) for e in pkb["can_signal_entries"]] == [
        ("0x548", "RV"),
        ("0x548", "BRK"),
        ("0x558", "ILL_DET"),
    ]

    cam = hw["camera_subsystem"]
    assert cam["pmgr_camera_center_pnt_start_va"] == "0x09264c2c"
    assert cam["video_mux_va"] == "0x0831aa28"
    assert (
        cam["video_mux_modes"]["2_REAR_CAMERA"]
        != cam["video_mux_modes"]["3_SIDE_CAMERA"]
    )

    aud = hw["audio_amp_subsystem"]
    assert aud["data_id"] == 31
    assert aud["frame_packer_va"] == "0x08d7ebac"
    assert aud["frame_valid_data_id_31_values"] == [0, 1, 2]
    assert aud["mode_selector_va"] == "0x08830488"


def test_tampered_polarity_and_switch_table_fail_verification() -> None:
    app_path = ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN"
    if not app_path.is_file():
        pytest.skip("local X2J APP.BIN not present")
    blob = bytearray(app_path.read_bytes())

    # Tamper GMGR_SGNL polarity mask at 0x0831a99c -> must fail.
    tampered_pkb = bytearray(blob)
    struct.pack_into("<I", tampered_pkb, 0x0831A99C - BASE_ADDRESS, 0x0001FC2F)
    with pytest.raises(ValueError, match="polarity masks"):
        analyze_v36_hardware_subsystems(bytes(tampered_pkb))

    # Tamper non-center steering switch table to emit 0x105c -> must fail.
    tampered_sw = bytearray(blob)
    struct.pack_into("<I", tampered_sw, 0x09EC80A4 - BASE_ADDRESS, 0x105C)
    with pytest.raises(ValueError, match="Unexpected 0x105c"):
        analyze_switch_tables(bytes(tampered_sw))

    # Tamper HUP flag getter literal -> must fail.
    tampered_hup = bytearray(blob)
    struct.pack_into("<I", tampered_hup, 0x08D55FFC - BASE_ADDRESS, 0x0A067BCC)
    with pytest.raises(ValueError, match="0x0a067bc8"):
        analyze_mfd_entry_and_hdm(bytes(tampered_hup))

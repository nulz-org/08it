"""Tests for tools/app_mfd_hmi_contracts.py and refs/app-mfd-hmi-contracts-evidence.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tools.app_mfd_hmi_contracts import build_report

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "refs/app-mfd-hmi-contracts-evidence.json"


def _load_report() -> dict[str, Any]:
    data = json.loads(REPORT_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_checked_in_report_matches_live_binary_verification() -> None:
    if not (ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN").is_file():
        pytest.skip("local X2J APP.BIN not present")
    expected = _load_report()
    actual = build_report(ROOT)
    assert actual == expected


def test_content_slots_cover_all_31_internal_ids_and_classify_input_value_safety() -> (
    None
):
    report = _load_report()
    cs = report["content_slots"]
    assert cs["slot_count"] == 31
    ids = [s["internal_id"] for s in cs["slots"]]
    assert ids == list(range(2, 33))

    counts = cs["input_value_type_counts"]
    assert counts == {
        "scalar_int32": 10,
        "packed_u32_value0": 2,
        "packed_pair_v0_v1": 2,
        "pointer_float32_array_unsafe_for_int": 5,
        "zero_in_input_mode": 6,
        "source_table_bypassed": 6,
    }

    by_id = {s["internal_id"]: s for s in cs["slots"]}
    # Verify all 5 G-force slots are explicitly flagged as pointer-dereferencing
    for gid in (15, 16, 17, 18, 19):
        assert by_id[gid]["input_value_type"] == "pointer_float32_array_unsafe_for_int"
    # Verify Steering angle (internal 21, ext 22) is packed u32 (angle << 16 | speed)
    assert by_id[21]["input_value_type"] == "packed_u32_value0"
    assert by_id[21]["draw_func_va"] == "0x091f50f0"
    # Verify Accelerator x1.03 factor
    assert abs(cs["verified_constants"]["accel_pedal_multiplier"] - 1.03) < 1e-12
    assert cs["verified_constants"]["g_force_long_abs_samples"] == 210
    assert cs["verified_constants"]["g_force_lat_samples"] == 119
    # Verify previously unnamed slots 25..32 have explicit draw funcs and semantics
    for cid in range(25, 33):
        assert by_id[cid]["draw_func_va"] is not None


def test_pressure_modes_distinguish_kpa_bar_psi_kgf_and_temperature_stays_celsius() -> (
    None
):
    report = _load_report()
    su = report["scales_and_units"]
    assert su["unit_updater_active_internal_ids"] == [4, 7]
    pm = su["pressure_modes"]
    assert pm["0"]["unit_text"] == "psi"
    assert pm["1"]["unit_text"] == "x100kPa"
    assert pm["2"]["unit_text"] == "bar"
    assert pm["3"]["unit_text"] == "kgf/cm\xb2"
    assert pm["1"]["unit_string_id"] == "0x206d"
    assert pm["2"]["unit_string_id"] == "0x32fe"
    assert pm["3"]["unit_string_id"] == "0x32fd"
    assert len(su["variant_scales"]) == 14
    assert len(su["variant_resources"]) == 14


def test_gear_icons_bind_exact_rcl_section_15_pngs_and_speed_clamps() -> None:
    report = _load_report()
    gs = report["gear_and_speed_renderers"]
    icons = {i["resource_id"]: i for i in gs["rcl_section_15_icons"]}
    assert len(icons) == 12
    assert icons["0x00f10024"]["label"] == "A"
    assert icons["0x00f10025"]["label"] == "M"
    assert icons["0x00f10026"]["label"] == "N"
    assert icons["0x00f10027"]["label"] == "P"
    assert icons["0x00f10028"]["label"] == "R"
    assert (icons["0x00f10024"]["width"], icons["0x00f10024"]["height"]) == (36, 36)
    assert (icons["0x00f1001d"]["width"], icons["0x00f1001d"]["height"]) == (76, 88)
    assert gs["speed_renderer"]["max_kmh"] == 340
    assert gs["speed_renderer"]["max_mph"] == 215
    assert gs["speed_renderer"]["invalid_text"] == "***"
    assert gs["speed_renderer"]["std_gauge_invalid_text"] == "***"


def test_can_loss_scpu_protocol_and_12_frame_reset_contracts() -> None:
    report = _load_report()
    cl = report["can_loss_and_status"]
    assert cl["scpu_diag_protocol"]["command_byte"] == "0x64"
    assert cl["scpu_diag_protocol"]["handler_va"] == "0x0885b62c"
    assert cl["scpu_diag_protocol"]["translator_va"] == "0x0885b764"
    assert cl["scpu_diag_protocol"]["event_code"] == "0x0400"
    assert len(cl["frames"]) == 12

    by_can = {f["can_id"]: f for f in cl["frames"]}
    assert by_can["0x180"]["reset_values"]["+0x0a"] == 0x320
    assert by_can["0x292"]["reset_values"]["+0x34"] == 0x800
    assert by_can["0x59a"]["reset_values"]["+0x1c"] == 0x19
    assert by_can["0x2d5"]["reset_values"]["+0x26"] == 0x65
    assert by_can["0x354"]["reset_values"]["+0x3a"] == 1
    assert by_can["0x180"]["ring_capacity"] == 200
    assert by_can["0x280"]["ring_capacity"] == 100
    assert by_can["0x354"]["ring_capacity"] == 50
    assert by_can["0x59a"]["ring_capacity"] == 20

    guards = cl["getval_raw_range_guards"]
    assert guards["req_15_LONG_ACC_02"] == [48, 4048]
    assert guards["req_17_SteeringAngle_s16"] == [-7560, 7560]
    assert guards["req_11_RawSensor_Accel"] == [0, 1000]
    assert guards["req_09_PSS_02_BrakePress"] == [0, 254]

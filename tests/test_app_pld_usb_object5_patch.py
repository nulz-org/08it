"""Tests for tools/app_pld_usb_object5_patch.py (Package S)."""

from __future__ import annotations

import json
import shutil

import pytest

from tools.app_pld_usb_object5_patch import (
    DEFAULT_OUTPUT_PATH,
    ROOT,
    build_pld_usb_patch_report,
)
from tools.app_sh4_core_bot_contracts import DEFAULT_APP_PATH


def test_pld_usb_object5_patch_evidence_structure() -> None:
    evidence_path = ROOT / DEFAULT_OUTPUT_PATH
    assert evidence_path.is_file()
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["schema_version"] == 1

    audit = evidence["exhaustive_sys_load_audit"]
    assert audit["get_obj_va"] == "0x082d1d80"
    assert audit["get_obj_ref_count"] == 24
    assert audit["set_obj_va"] == "0x082d1d94"
    assert audit["set_obj_ref_count"] == 6

    patch = evidence["patch"]
    assert patch["deployable"] is False
    assert patch["total_code_bytes_modified"] == 14
    assert len(patch["spans"]) == 3
    assert patch["trailing_checksum"]["valid_as_complete_descriptor_region"] is True
    assert patch["trailing_checksum"]["validation_value"] == "0x00000000"

    assert evidence["disjoint_from_option_a_and_stage0"] is True
    assert evidence["min_gap_bytes_from_composite_spans"] > 20_000

    q = evidence["qemu_verification"]
    assert q["all_cases_passed"] is True
    res = q["results"]
    assert res["sys_load_get_drive_obj_id"]["dvd_param0_handle"] == "0x55000000"
    assert res["sys_load_get_drive_obj_id"]["usb_param1_handle"] == "0x55000003"
    assert res["sys_load_classify_source"]["dvd_obj6"] == 1
    assert res["sys_load_classify_source"]["usb_obj5"] == 1
    assert res["sys_load_classify_source"]["hdd_obj1_mode6"] == 2
    assert res["sys_load_classify_source"]["sentinel_obj7"] == 0
    assert res["pld_get_obj_id"]["usb_obj5_slot3"] == "0x55000003"
    assert res["pld_get_obj_id"]["dvd_obj6_slot0"] == "0x55000000"
    assert res["pld_get_obj_id"]["hdd_obj1_slot2"] == "0x55000002"


@pytest.mark.slow
def test_pld_usb_object5_patch_live_qemu_reproducibility() -> None:
    if (
        not (ROOT / DEFAULT_APP_PATH).is_file()
        or shutil.which("qemu-system-sh4") is None
    ):
        pytest.skip("local APP.BIN or qemu-system-sh4 absent")
    expected = json.loads((ROOT / DEFAULT_OUTPUT_PATH).read_text(encoding="utf-8"))
    rebuilt = build_pld_usb_patch_report(ROOT)
    assert rebuilt == expected

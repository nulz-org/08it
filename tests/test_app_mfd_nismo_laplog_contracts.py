"""Tests for Package G: HDLMFD status word (0x05f0 / 0x17 / 0x19 / 0x28),
OBJ_DriveInfo enums, Time Logger USB UI bindings, HDLMFD_File errors,
MTRINFO.dat persistence, and Nismo gate absence.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.app_mfd_nismo_laplog_contracts import (
    DEFAULT_OUTPUT,
    LAPLOG_READINESS_MASK,
    build_report,
    encode_hdlmfd_status,
    reduce_hmi_status,
    select_time_logger_usb_banner,
)

ROOT = Path(__file__).resolve().parent.parent


def test_checked_nismo_laplog_contracts_report_matches_live_generation() -> None:
    if not (ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN").is_file():
        pytest.skip("local X2J APP.BIN not present")
    expected = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    actual = build_report()
    assert actual == expected
    assert actual["image"]["id"] == "x2j-app-x2j92044"


def test_obj_driveinfo_usb_and_obst_enums() -> None:
    report = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    di = report["obj_driveinfo_enums"]
    assert di["external_drive_index"] == 3
    assert di["required_recog_sts"] == {"value": 2, "name": "RECOGCOMP"}
    assert di["required_media_type"] == {"value": 8, "name": "USB"}

    recog = {e["value"]: e["name"] for e in di["recog_sts_bitmask"]}
    assert recog[0x01] == "RECOGWAY"
    assert recog[0x02] == "RECOGCOMP"
    assert recog[0x10] == "NODISC"

    obst = {e["value"]: e["name"] for e in di["obst_sts_enum"]}
    assert obst[0] == "NOERR"
    assert obst[3] == "POWEROFF"
    assert obst[9] == "READWRITEERR"
    assert obst[14] == "NOTSUPORTDEVICE"

    media = {e["value"]: e["name"] for e in di["media_type_enum"]}
    assert media[5] == "HDD"
    assert media[6] == "CF"
    assert media[7] == "CF ADAPTER"
    assert media[8] == "USB"
    assert media[9] == "IPOD"
    assert media[10] == "MTPOTHER"


def test_status_word_0x05f0_and_hmi_reducer_equivalence_and_boundaries() -> None:
    # Clean ready state
    clean = encode_hdlmfd_status()
    assert clean == 0
    assert reduce_hmi_status(clean) == 0

    # Bit 8 (NO USB) precedence over Bit 10 (USB FULL) and Bits 4..7 (cf_err_info)
    no_usb_cf = encode_hdlmfd_status(
        cf_insert_st=2, media_type=6, cf_remain_bytes=0, cf_err_info=9
    )
    assert (no_usb_cf & 0x0100) == 0x0100
    assert (no_usb_cf & 0x0400) == 0x0400
    assert (no_usb_cf & 0x00F0) == 0x0090
    assert reduce_hmi_status(no_usb_cf) == 0x17

    # Bit 10 (USB FULL) precedence over Bits 4..7 (cf_err_info)
    usb_full_100k = encode_hdlmfd_status(cf_remain_bytes=100_000, cf_err_info=4)
    assert (usb_full_100k & 0x0400) == 0x0400
    assert (usb_full_100k & 0x00020000) == 0
    assert reduce_hmi_status(usb_full_100k) == 0x19

    # Low-space warning boundary (100,001..1,000,000) sets bit 17, NOT bit 10, NOT 0x05f0
    usb_low = encode_hdlmfd_status(cf_remain_bytes=100_001)
    assert (usb_low & 0x0400) == 0
    assert (usb_low & 0x00020000) == 0x00020000
    assert (usb_low & LAPLOG_READINESS_MASK) == 0
    assert reduce_hmi_status(usb_low) == 0

    # Bits 4..7 (cf_err_info) alone -> 0x28
    usb_err = encode_hdlmfd_status(cf_err_info=9)
    assert (usb_err & LAPLOG_READINESS_MASK) == 0x0090
    assert reduce_hmi_status(usb_err) == 0x28

    # HDD-only and GPS-only flags are outside 0x05f0
    hdd_and_gps = encode_hdlmfd_status(
        hdd_err_info=2,
        hdd_remain_bytes=50_000,
        file_num_laplog_cf=255,
        file_num_laplist_hdd=255,
        file_num_trvsect_hdd=10,
        file_num_trvmark_hdd=10,
        gps_time_valid=5,
    )
    assert (hdd_and_gps & 0x000F) == 2
    assert (hdd_and_gps & 0x0200) == 0x0200
    assert (hdd_and_gps & 0x0800) == 0x0800
    assert (hdd_and_gps & 0x1000) == 0x1000
    assert (hdd_and_gps & 0x2000) == 0x2000
    assert (hdd_and_gps & 0x4000) == 0x4000
    assert (hdd_and_gps & 0x8000) == 0x8000
    assert (hdd_and_gps & LAPLOG_READINESS_MASK) == 0
    assert reduce_hmi_status(hdd_and_gps) == 0

    # Unreachable quirk on bits 20 & 21: > 9 branch always preempts > 239
    for count in (0, 9, 10, 239, 240, 300):
        w = encode_hdlmfd_status(file_num_trvsect_hdd=count, file_num_trvmark_hdd=count)
        assert (w & 0x00300000) == 0


def test_ui_bindings_banners_popups_and_gate_absence() -> None:
    report = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    ui = report["ui_bindings_and_gates"]

    assert ui["footer_menu_item_binding"]["ui_string"]["string_id"] == "0x1fd4"
    assert ui["footer_menu_item_binding"]["ui_string"]["text_jp"] == "詳細ログ出力"

    assert (
        select_time_logger_usb_banner(
            lap_log_sw=0, reduced_status=0x17, recording_active=1
        )
        is None
    )
    assert (
        select_time_logger_usb_banner(
            lap_log_sw=1, reduced_status=0x17, recording_active=0
        )
        == "NO USB"
    )
    assert (
        select_time_logger_usb_banner(
            lap_log_sw=1, reduced_status=0x19, recording_active=0
        )
        == "USB FULL"
    )
    assert (
        select_time_logger_usb_banner(
            lap_log_sw=1, reduced_status=0x00, recording_active=1
        )
        == "USB LOGGING"
    )
    assert (
        select_time_logger_usb_banner(
            lap_log_sw=1, reduced_status=0x00, recording_active=0
        )
        is None
    )
    assert (
        select_time_logger_usb_banner(
            lap_log_sw=1, reduced_status=0x28, recording_active=1
        )
        is None
    )

    popups = ui["async_error_popups"]["by_error_factor"]
    assert popups["23_0x17"]["string_id"] == "0x2171"
    assert popups["25_0x19"]["string_id"] == "0x2179"
    assert popups["32_0x20"]["string_id"] == "0x217b"
    assert popups["default_transfer_error"]["string_id"] == "0x217a"

    assert len(ui["nismo_gate_audit"]) == 5
    assert all(
        cb["regional_or_can_gate_found"] is False for cb in ui["nismo_gate_audit"]
    )


def test_hdlmfd_file_error_isolation_and_mtrinfo_persistence() -> None:
    report = json.loads(DEFAULT_OUTPUT.read_text(encoding="utf-8"))
    fm = report["hdlmfd_file_and_mtrinfo"]

    assert len(fm["hdlmfd_file_dispatch_table"]) == 10
    assert len(fm["hdlmfd_file_descriptors"]) == 16
    assert fm["stg_poweroff_retry_errno"] == -221
    assert fm["stg_get_errno_trigger"] == -237

    iso = fm["tlog_write_error_isolation"]
    assert iso["max_retries"] == 10
    assert iso["missing_usb_post_retry_factor"] == 23
    assert iso["post_write_usb_full_factor"] == 25
    assert iso["hmi_async_error_msg"] == "0x11c5"
    assert iso["cleared_state_va"] == "0x0c9e63e8"
    assert iso["ordinary_hdd_lap_timer_preserved"] is True

    mtr = fm["mtrinfo_persistence"]
    assert mtr["physical_path"] == "/USER/MFD/MTR/MTRINFO.dat"
    assert mtr["descriptor_index"] == 11
    assert mtr["drive_id"] == 4
    assert mtr["file_size_bytes"] == 124
    assert mtr["save_request_id"] == "0x119e"
    assert mtr["restore_request_id"] == "0x119f"
    assert sum(f["size_bytes"] for f in mtr["layout"]) == 124

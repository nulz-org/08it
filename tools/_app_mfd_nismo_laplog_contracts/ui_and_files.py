"""UI bindings, Nismo gate audit, HDLMFD_File errors, and MTRINFO persistence."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_nismo_laplog_contracts.common import (
    FOOTER_MENU_DESC_VA,
    HDLMFD_FILE_DESC_TABLE_VA,
    HDLMFD_FILE_DISPATCH_TABLE_VA,
    MTRINFO_BUF_VA,
    MTRINFO_SIZE_BYTES,
    lookup_ui_string,
    r16,
    r32,
    read_cstr,
    site_digest,
)

EXPECTED_FILE_DISPATCH = (
    (0x11D1, 0x0921662C, "READ"),
    (0x11D2, 0x09216874, "WRITE"),
    (0x11D3, 0x09217530, "DELETE_OR_LIST"),
    (0x11D4, 0x092175F0, "COPY_CF_TO_HDD"),
    (0x11D5, 0x09217990, "COPY_HDD_TO_CF"),
    (0x11D6, 0x09217A7C, "HDD_READY_SCAN"),
    (0x11D7, 0x09217D50, "LIST_SYNC"),
    (0x11D8, 0x09218164, "TRV_SUMMARY_READ"),
    (0x11D9, 0x0921822C, "CF_READY_SCAN"),
    (0x11DA, 0x09218344, "CLEAR_ALL_MFD_DIRS"),
)

FILE_ERROR_CODES = [
    {"code": 0, "meaning": "Success"},
    {"code": 3, "meaning": "IOM_Stg_openFunc (0x0844edf0) failure"},
    {
        "code": 4,
        "meaning": "IOM_Stg_closeFunc (0x0844eed0) failure (after optional -221 retry)",
    },
    {"code": 5, "meaning": "IOM_Stg_lseekFunc (0x0844f184) failure"},
    {"code": 6, "meaning": "IOM_Stg_writeFunc (0x0844f094) failure"},
    {
        "code": 8,
        "meaning": "IOM_Stg_readFunc (0x0844efa4) or open-for-read failure",
    },
    {
        "code": 9,
        "meaning": "CTLINFO.dat / MTRINFO.dat size mismatch -> auto-unlink (0x0844f358) + recreate via 0x09218570",
    },
    {
        "code": 10,
        "meaning": "IOM_Stg_creatFunc (0x0844f274) failure or sequence exhaustion (> 999 files in 0x092187c0)",
    },
    {"code": 11, "meaning": "IOM_Stg_unlinkFunc (0x0844f358) failure"},
    {
        "code": 18,
        "meaning": "IOM_StgFunc_rmdirFunc (0x0844f720) failure during 0x11da clear",
    },
    {
        "code": 20,
        "meaning": "0x14: HDLMFD_FileReqEnd override when abort/cancel flag 0x092120ec() != 0",
    },
    {
        "code": 40,
        "meaning": "0x28: Invalid request parameter / null pointer (0x09218448)",
    },
]


def _verify_footer_and_banner_ui(
    app: bytes,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    assert r32(app, 0x091EF1EC) == FOOTER_MENU_DESC_VA
    assert r32(app, 0x091EF1F4) == 0x091E9148
    footer_item_sid = r32(app, FOOTER_MENU_DESC_VA + 0x08)
    assert footer_item_sid == 0x1FD4
    footer_label = lookup_ui_string(app, footer_item_sid)
    assert footer_label["index_key"] == "H88"
    assert footer_label["text_jp"] == "詳細ログ出力"

    assert r16(app, 0x091FBBB8) == 0x8801
    assert r16(app, 0x091FBBC2) == 0x8817
    assert r16(app, 0x091FBBCC) == 0x8819
    assert r16(app, 0x091FBC36) == 0x204A
    assert r16(app, 0x091FBC38) == 0x2049
    assert r16(app, 0x091FBCF4) == 0x2048
    assert r32(app, 0x091FBC64) == 0x00F70000
    assert r32(app, 0x091FBC68) == 0x00C60000
    assert r32(app, 0x091FBC6C) == 0x00D6D6D6
    assert r32(app, 0x091FBC70) == 0x00ADADAD
    assert r32(app, 0x091FBD00) == 0x00D6D6D6
    assert r32(app, 0x091FBD04) == 0x00ADADAD
    assert r32(app, 0x091E53AC) == 0x091E8344
    assert r32(app, 0x091E8354) == 0x0A171BEE

    s_usb_full = lookup_ui_string(app, 0x2048)
    s_no_usb = lookup_ui_string(app, 0x2049)
    s_usb_logging = lookup_ui_string(app, 0x204A)
    assert s_usb_full["text_jp"] == "USB FULL"
    assert s_no_usb["text_jp"] == "NO USB"
    assert s_usb_logging["text_jp"] == "USB LOGGING"
    return footer_label, s_usb_full, s_no_usb, s_usb_logging


def _verify_popups_and_nismo_gates(
    app: bytes,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    assert r32(app, 0x091E8134) == 0x091E8358
    assert r16(app, 0x091E807C) == 0x8819
    assert r16(app, 0x091E8086) == 0x8820
    assert r16(app, 0x091E8088) == 0x8817
    assert r16(app, 0x091E80E8) == 0x2179
    assert r16(app, 0x091E80EA) == 0x2171
    assert r16(app, 0x091E80EC) == 0x217B
    assert r16(app, 0x091E80EE) == 0x217A

    popups = {
        "23_0x17": lookup_ui_string(app, 0x2171),
        "25_0x19": lookup_ui_string(app, 0x2179),
        "32_0x20": lookup_ui_string(app, 0x217B),
        "default_transfer_error": lookup_ui_string(app, 0x217A),
    }

    assert r16(app, 0x091EF3F4) == 0x16BC
    assert r16(app, 0x091EF3F6) == 0x169D
    nismo_headers = [lookup_ui_string(app, 0x16BC), lookup_ui_string(app, 0x169D)]
    assert read_cstr(app, r32(app, 0x091EF418)) == "NISMO[ON]"
    assert read_cstr(app, r32(app, 0x091EF41C)) == "NISMO[OFF]"

    def extract_long_literals(start: int, end: int) -> list[int]:
        vals: set[int] = set()
        for pc in range(start, end, 2):
            w = r16(app, pc)
            if (w >> 12) == 0xD:
                ea = ((pc + 4) & ~3) + (w & 0xFF) * 4
                vals.add(r32(app, ea))
        return sorted(vals)

    forbidden_gate_addrs = {
        0x082C562C,
        0x082C5728,
        0x084F846E,
        0x08B3E600,
    }
    audited_callbacks = [
        ("footer_menu_sheet_init", 0x091EF11C, 0x091EF1C2),
        ("footer_menu_laplog_toggle", 0x091EF20C, 0x091EF276),
        ("nismo_sheet_render", 0x091EF374, 0x091EF3F4),
        ("nismo_button_toggle", 0x091EF430, 0x091EF4EC),
        ("nismo_sheet_handler", 0x091EF5D0, 0x091EF66C),
    ]
    callback_audit = []
    for name, start, end in audited_callbacks:
        lits = extract_long_literals(start, end)
        assert not (set(lits) & forbidden_gate_addrs), f"Unexpected gate in {name}"
        callback_audit.append(
            {
                "name": name,
                **site_digest(app, start, end - start),
                "external_literals": [f"0x{v:08x}" for v in lits],
                "regional_or_can_gate_found": False,
            }
        )
    return popups, nismo_headers, callback_audit


def build_ui_bindings_and_gates(app: bytes) -> dict[str, Any]:
    footer_label, s_usb_full, s_no_usb, s_usb_logging = _verify_footer_and_banner_ui(
        app
    )
    popups, nismo_headers, callback_audit = _verify_popups_and_nismo_gates(app)

    return {
        "footer_menu_item_binding": {
            "descriptor_va": f"0x{FOOTER_MENU_DESC_VA:08x}",
            "laplog_getter_va": "0x091e9148",
            "ui_string": footer_label,
        },
        "time_logger_banner_binding": {
            "widget_draw_va": "0x091fb5e8",
            "banner_branch_region": site_digest(
                app, 0x091FBBB0, 0x091FBCD8 - 0x091FBBB0
            ),
            "recording_active_flag_va": "0x0a171bee",
            "states": {
                "0x17": {"ui_string": s_no_usb, "gradient_rgb": ["#d6d6d6", "#adadad"]},
                "0x19": {
                    "ui_string": s_usb_full,
                    "gradient_rgb": ["#d6d6d6", "#adadad"],
                },
                "0x00_active": {
                    "ui_string": s_usb_logging,
                    "gradient_rgb": ["#f70000", "#c60000"],
                },
                "0x00_idle": {"ui_string": None},
                "0x28": {"ui_string": None},
            },
        },
        "async_error_popups": {
            "hmi_handler_region": site_digest(app, 0x091E8068, 0x091E80F0 - 0x091E8068),
            "by_error_factor": popups,
        },
        "nismo_sheet_headers": nismo_headers,
        "nismo_gate_audit": callback_audit,
        "gate_audit_conclusion": (
            "None of the Nismo sheet, Nismo toggle, or Time Logger footer-menu callbacks "
            "reference SYS_CNF, regional/destination tables, or CAN gates. Once the MFD "
            "subsystem is enabled via VehicleType == 0x5245, Nismo visibility is governed "
            "solely by scene 8 (Gear Position, event 0x1137) and scene 10 (Time Logger, "
            "Nismo == 1)."
        ),
    }


def _decode_file_dispatch_and_descriptors(
    app: bytes,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    file_dispatch = []
    for idx, (msg_id, handler_va, role) in enumerate(EXPECTED_FILE_DISPATCH):
        ea = HDLMFD_FILE_DISPATCH_TABLE_VA + idx * 8
        assert r32(app, ea) == msg_id
        assert r32(app, ea + 4) == handler_va
        file_dispatch.append(
            {
                "index": idx,
                "record_va": f"0x{ea:08x}",
                "message_id": f"0x{msg_id:04x}",
                "handler_va": f"0x{handler_va:08x}",
                "role": role,
            }
        )

    descriptors = []
    for idx in range(16):
        ea = HDLMFD_FILE_DESC_TABLE_VA + idx * 0x24
        drive_id = r32(app, ea)
        slot_id = r32(app, ea + 0x04)
        dir_ptr = r32(app, ea + 0x08)
        temp_name_ptr = r32(app, ea + 0x0C)
        temp_path_ptr = r32(app, ea + 0x10)
        prefix_ptr = r32(app, ea + 0x14)
        list_ptr = r32(app, ea + 0x18)
        record_size = r32(app, ea + 0x1C)
        header_offset = r32(app, ea + 0x20)
        descriptors.append(
            {
                "index": idx,
                "address": f"0x{ea:08x}",
                "drive_id": drive_id,
                "drive_role": "USB/external (device 7)"
                if drive_id == 7
                else "HDD /USER (device 4)",
                "handle_slot": slot_id,
                "directory": read_cstr(app, dir_ptr) if dir_ptr else None,
                "temp_name": read_cstr(app, temp_name_ptr) if temp_name_ptr else None,
                "temp_path": read_cstr(app, temp_path_ptr) if temp_path_ptr else None,
                "prefix": read_cstr(app, prefix_ptr) if prefix_ptr else None,
                "list_buffer_va": f"0x{list_ptr:08x}" if list_ptr else None,
                "record_size": record_size,
                "header_offset": header_offset,
            }
        )

    expected_paths = (
        (0, 7, "/MFD/TLOG/TLOGTEMP.dat"),
        (3, 4, "/USER/MFD/TIME/TIMETEMP.dat"),
        (10, 4, "/USER/MFD/CTL/CTLINFO.dat"),
        (11, 4, "/USER/MFD/MTR/MTRINFO.dat"),
        (13, 4, "/USER/MFD/CTL/TIMELIST.dat"),
    )
    for index, drive_id, temp_path in expected_paths:
        assert descriptors[index]["drive_id"] == drive_id
        assert descriptors[index]["temp_path"] == temp_path
    return file_dispatch, descriptors


def _verify_mtrinfo_and_reset_paths(app: bytes) -> None:
    assert r32(app, 0x09F03AD0) == 0x119E
    assert r32(app, 0x09F03AD4) == 0x09213E54
    assert r32(app, 0x09F03AD8) == 0x119F
    assert r32(app, 0x09F03ADC) == 0x09213EE4
    assert r16(app, 0x09213E7A) == 0xE10C
    assert r16(app, 0x09213ED2) == 0x11D2
    assert r16(app, 0x09213ED4) == 0x11BC
    assert r16(app, 0x09213F0A) == 0xE10C
    assert r16(app, 0x09213F5E) == 0x11D1
    assert r16(app, 0x09213F60) == 0x11BD
    assert r16(app, 0x0921679E) == 0xE40B
    assert r32(app, 0x0921685C) == 0x09218E2C
    assert r32(app, 0x09216864) == 0x09F0D23C
    assert read_cstr(app, 0x09F0D23C) == "[WAR] STG POWEROFF METER_INFO READ Retry \n"

    assert r32(app, 0x091E3114) == 0x0A170CE8
    assert r32(app, 0x091E3118) == MTRINFO_BUF_VA
    assert r16(app, 0x091E3094) == 0xE17C
    assert r16(app, 0x091E3112) == 0x119F
    assert r32(app, 0x091E8138) == 0x091E703C
    assert r32(app, 0x091E3E74) == 0x09EFD908
    assert (
        read_cstr(app, 0x09EFD908)
        == "MSG_TYPE_HDLMFD_METER_READ_ANS ERROR!! \tCode = %d\n"
    )
    assert r32(app, 0x091E3E9C) == 0x0A170CE8

    assert r32(app, 0x09218F8C) == 0x0844EFA4
    assert r32(app, 0x09218F9C) == 0x0844F358
    assert r32(app, 0x09218FA0) == 0x09218570

    assert r32(app, 0x09218420) == 0x0844F720
    assert read_cstr(app, r32(app, 0x09218414)) == "/USER/MFD"
    assert read_cstr(app, r32(app, 0x09218438)) == "/MFD"


def _verify_file_errors_and_tlog_isolation(app: bytes) -> None:
    assert r32(app, 0x0921AA60) == 0x0A176718
    assert r32(app, 0x0921AA64) == 0x0A17671C
    assert r16(app, 0x0921AA5C) == 0xFF13
    assert r32(app, 0x0921AA68) == 0x0844FC24
    assert r16(app, 0x09216828) == 0xFF23
    assert r16(app, 0x092174D8) == 0xFF23
    assert r32(app, 0x09219F58) == 0x0844FBC8
    assert r32(app, 0x09219F5C) == 0x0C9E6A60
    assert r32(app, 0x09219F60) == 0x0920CCF0
    assert r32(app, 0x09219F64) == 0x092120EC

    assert r32(app, 0x09214448) == 0x09214488
    assert r16(app, 0x092144EA) == 0xE20A
    assert r32(app, 0x09214628) == 0x0C9E6430
    assert r16(app, 0x09214518) == 0xE917
    assert r16(app, 0x09214612) == 0x0500
    assert r16(app, 0x09214614) == 0x0400
    assert r16(app, 0x092145EE) == 0xE919
    assert r32(app, 0x09214644) == 0x09215B64
    assert r16(app, 0x09215D28) == 0x11C5
    assert r32(app, 0x09215D78) == 0x0C9E63E8
    assert r16(app, 0x09215CF6) == 0xE100

    assert r32(app, 0x09214450) == 0x000186A0
    assert r32(app, 0x09214458) == 0x000F4240
    assert r16(app, 0x092143D8) == 0x11C3


def build_hdlmfd_file_and_mtrinfo_contract(app: bytes) -> dict[str, Any]:
    file_dispatch, descriptors = _decode_file_dispatch_and_descriptors(app)
    _verify_mtrinfo_and_reset_paths(app)
    _verify_file_errors_and_tlog_isolation(app)

    return {
        "hdlmfd_file_dispatch_table": file_dispatch,
        "hdlmfd_file_descriptors": descriptors,
        "error_codes": FILE_ERROR_CODES,
        "stg_poweroff_retry_errno": -221,
        "stg_get_errno_trigger": -237,
        "tlog_write_error_isolation": {
            "write_ans_laplog_region": site_digest(
                app, 0x09214488, 0x09214610 - 0x09214488
            ),
            "ftask_err_ans_laplog_region": site_digest(app, 0x09215B64, 450),
            "max_retries": 10,
            "missing_usb_post_retry_factor": 23,
            "post_write_usb_full_factor": 25,
            "hmi_async_error_msg": "0x11c5",
            "cleared_state_va": "0x0c9e63e8",
            "ordinary_hdd_lap_timer_preserved": True,
        },
        "hdd_write_space_guards": {
            "full_threshold_bytes": 100_000,
            "full_error_handler": "0x09215978(24)",
            "low_warning_threshold_bytes": 1_000_000,
            "low_warning_msg": "0x11c3(6)",
        },
        "mtrinfo_persistence": {
            "physical_path": "/USER/MFD/MTR/MTRINFO.dat",
            "descriptor_index": 11,
            "drive_id": 4,
            "storage_medium": "HDD /USER partition (not NOR Flash PROM, not SRAM)",
            "file_size_bytes": MTRINFO_SIZE_BYTES,
            "ram_buffer_va": f"0x{MTRINFO_BUF_VA:08x}",
            "save_request_id": "0x119e",
            "save_hdlmfd_handler": site_digest(
                app, 0x09213E54, 0x09213ED2 - 0x09213E54
            ),
            "restore_request_id": "0x119f",
            "restore_hdlmfd_handler": site_digest(
                app, 0x09213EE4, 0x09213F5E - 0x09213EE4
            ),
            "layout": [
                {
                    "offset": "0x00..0x03",
                    "size_bytes": 4,
                    "field": "active_mfd_scene_index (mod 11)",
                },
                {
                    "offset": "0x04..0x73",
                    "size_bytes": 112,
                    "field": "4 x 28-byte User Settings custom meter layouts (0x0c821dfc)",
                },
                {
                    "offset": "0x74..0x77",
                    "size_bytes": 4,
                    "field": "nismo_mode (0x0a171c44)",
                },
                {
                    "offset": "0x78..0x7b",
                    "size_bytes": 4,
                    "field": "lap_log_sw (0x0a171c40, forced 0 on restore if nismo_mode != 1)",
                },
            ],
            "rollback_and_error_recovery": {
                "size_mismatch": "0x09218e2c returns 9, unlinks corrupt MTRINFO.dat via IOM_Stg_unlinkFunc (0x0844f358), and recreates an empty file via 0x09218570.",
                "read_failure": "0x091e8042 skips restore handler 0x091e703c (preserving Nismo=0, LapLogSw=0 defaults), while 0x091e3d7c logs METER_READ_ANS ERROR, activates UI buttons, and sets ready flag 0x0a170ce8=1.",
                "factory_reset": "0x11da (0x09218344) removes /USER/MFD and /MFD via IOM_StgFunc_rmdirFunc and clears in-RAM list buffers.",
                "v36_rollback_implication": "Disabling or rolling back Nismo mode and LapLogSw touches only HDD file /USER/MFD/MTR/MTRINFO.dat (no NOR Flash PROM writes).",
            },
        },
    }

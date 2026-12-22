"""OBJ_DriveInfo enum and HDLMFD status-word contract builders."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_nismo_laplog_contracts.common import (
    GPS_TIME_VALID_FLAG_VA,
    HDLMFD_STATUS_STRUCT_VA,
    HMI_STATUS_REDUCER_VA,
    LAPLOG_READINESS_MASK,
    OBJ_DRIVEINFO_MEDIA_TABLE_VA,
    OBJ_DRIVEINFO_OBST_TABLE_VA,
    OBJ_DRIVEINFO_RECOG_TABLE_VA,
    OBJ_DRIVEINFO_STRIDE,
    STATUS_ENCODER_VA,
    r16,
    r32,
    read_cstr,
    reduce_hmi_status,
    site_digest,
)

STATUS_BITS: list[dict[str, Any]] = [
    {
        "bits": "0..3",
        "mask": "0x0000000f",
        "source_field": "0x0ec46c84 + 0x1c (hdd_err_info)",
        "condition": "OBJ_DriveInfo ObstSts (0..14) on HDD drive; 0 = NOERR",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": 21,
    },
    {
        "bits": "4..7",
        "mask": "0x000000f0",
        "source_field": "0x0ec46c84 + 0x20 (cf_err_info)",
        "condition": "OBJ_DriveInfo ObstSts (0..14) on USB/external drive 3; 0 = NOERR",
        "in_0x05f0": True,
        "hmi_reduced_code": "0x28",
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "8",
        "mask": "0x00000100",
        "source_field": "0x0ec46c84 + 0x18 (cf_insert_st), + 0x24 (media_type)",
        "condition": "NOT (cf_insert_st == 2 [RECOGCOMP] AND media_type == 8 [USB])",
        "in_0x05f0": True,
        "hmi_reduced_code": "0x17",
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "9",
        "mask": "0x00000200",
        "source_field": "0x0ec46c84 + 0x00 (hdd_remainH), + 0x04 (hdd_remainL)",
        "condition": "HDD free space <= 100,000 bytes (0x000186a0)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": 24,
    },
    {
        "bits": "10",
        "mask": "0x00000400",
        "source_field": "0x0ec46c84 + 0x10 (cf_remainH), + 0x14 (cf_remainL)",
        "condition": "USB free space <= 100,000 bytes (0x000186a0)",
        "in_0x05f0": True,
        "hmi_reduced_code": "0x19",
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "11",
        "mask": "0x00000800",
        "source_field": "0x0ec46c84 + 0x38 (file_num_laplog_cf)",
        "condition": "file_num_laplog_cf > 254 (>= 255)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "12",
        "mask": "0x00001000",
        "source_field": "0x0ec46c84 + 0x28 (file_num_laplist_hdd)",
        "condition": "file_num_laplist_hdd > 254 (>= 255)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": 27,
    },
    {
        "bits": "13",
        "mask": "0x00002000",
        "source_field": "0x0ec46c84 + 0x30 (file_num_trvsect_hdd)",
        "condition": "file_num_trvsect_hdd > 9 (>= 10)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "14",
        "mask": "0x00004000",
        "source_field": "0x0ec46c84 + 0x2c (file_num_trvmark_hdd)",
        "condition": "file_num_trvmark_hdd > 9 (>= 10)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "15",
        "mask": "0x00008000",
        "source_field": "0x0ec44b3a (GPS local clock validity, 0x0ec44b0c + 0x2e)",
        "condition": "*(u8*)0x0ec44b3a != 1 (neither GPS fix bit 0x02 nor GPS clock bit 0x08 valid)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": 30,
    },
    {
        "bits": "16",
        "mask": "0x00010000",
        "source_field": "0x0ec46c84 + 0x00/+0x04 (hdd_remain)",
        "condition": "100,000 < HDD free space <= 1,000,000 bytes (0x000f4240)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "17",
        "mask": "0x00020000",
        "source_field": "0x0ec46c84 + 0x10/+0x14 (cf_remain)",
        "condition": "100,000 < USB free space <= 1,000,000 bytes (0x000f4240)",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "18",
        "mask": "0x00040000",
        "source_field": "0x0ec46c84 + 0x38 (file_num_laplog_cf)",
        "condition": "239 < file_num_laplog_cf <= 254",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "19",
        "mask": "0x00080000",
        "source_field": "0x0ec46c84 + 0x28 (file_num_laplist_hdd)",
        "condition": "239 < file_num_laplist_hdd <= 254",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "20",
        "mask": "0x00100000",
        "source_field": "0x0ec46c84 + 0x30 (file_num_trvsect_hdd)",
        "condition": "Statically unreachable: checks > 239 only in else-branch of > 9",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
    {
        "bits": "21",
        "mask": "0x00200000",
        "source_field": "0x0ec46c84 + 0x2c (file_num_trvmark_hdd)",
        "condition": "Statically unreachable: checks > 239 only in else-branch of > 9",
        "in_0x05f0": False,
        "hmi_reduced_code": None,
        "lap_start_ordinary_error": None,
    },
]


def build_obj_driveinfo_enums(app: bytes) -> dict[str, Any]:
    assert r32(app, 0x083A50E0) == OBJ_DRIVEINFO_RECOG_TABLE_VA
    assert r32(app, 0x083A50E8) == OBJ_DRIVEINFO_OBST_TABLE_VA
    assert r32(app, 0x083A50EC) == OBJ_DRIVEINFO_MEDIA_TABLE_VA
    assert r16(app, 0x083A501E) == 0xE10E
    assert r16(app, 0x083A504A) == 0xE10B
    assert r16(app, 0x083A4FFC) == 0x428D

    recog_sts = [
        {
            "bit_index": i,
            "value": 1 << i,
            "value_hex": f"0x{1 << i:02x}",
            "name": read_cstr(
                app, OBJ_DRIVEINFO_RECOG_TABLE_VA + i * OBJ_DRIVEINFO_STRIDE
            ),
        }
        for i in range(8)
    ]
    assert recog_sts[1]["value"] == 2
    assert recog_sts[1]["name"] == "RECOGCOMP"

    obst_sts = [
        {
            "value": i,
            "name": read_cstr(
                app, OBJ_DRIVEINFO_OBST_TABLE_VA + i * OBJ_DRIVEINFO_STRIDE
            ),
        }
        for i in range(15)
    ]
    assert obst_sts[0]["name"] == "NOERR"
    assert obst_sts[3]["name"] == "POWEROFF"
    assert obst_sts[9]["name"] == "READWRITEERR"
    assert obst_sts[14]["name"] == "NOTSUPORTDEVICE"

    media_type = [
        {
            "value": i,
            "name": read_cstr(
                app, OBJ_DRIVEINFO_MEDIA_TABLE_VA + i * OBJ_DRIVEINFO_STRIDE
            ),
        }
        for i in range(11)
    ]
    assert media_type[5]["name"] == "HDD"
    assert media_type[6]["name"] == "CF"
    assert media_type[7]["name"] == "CF ADAPTER"
    assert media_type[8]["name"] == "USB"
    assert media_type[9]["name"] == "IPOD"
    assert media_type[10]["name"] == "MTPOTHER"

    assert r32(app, 0x0920C6D0) == 0x083A467C
    assert r16(app, 0x0920C658) == 0xE503
    assert r32(app, 0x0920C6E0) == 0x083A4880
    assert r16(app, 0x0920C64E) == 0x8802
    assert r16(app, 0x0920C682) == 0x8808
    assert r32(app, 0x0920C6E8) == 0x09214050
    assert r32(app, 0x0920C6F0) == HDLMFD_STATUS_STRUCT_VA

    return {
        "debug_formatter": site_digest(app, 0x083A4F94, 318),
        "cf_drive_setter": site_digest(app, 0x0920C638, 192),
        "external_drive_index": 3,
        "required_recog_sts": {"value": 2, "name": "RECOGCOMP"},
        "required_media_type": {"value": 8, "name": "USB"},
        "recog_sts_bitmask": recog_sts,
        "obst_sts_enum": obst_sts,
        "media_type_enum": media_type,
        "usb_vs_cf_resolution": (
            "Internal HDLMFD identifiers (cf_insert_st, cf_remain, cf_err_info, "
            "file_num_laplog_cf) refer to external removable drive index 3 (IOM_Stg "
            "device 7), but both HDLMFD_OBJ_DriveInfoStsCFSet (0x0920c638) and "
            "CURRENT_STATUS_ENCODER (0x0920ee48) enforce RecogSts == 0x02 (RECOGCOMP) "
            "AND MediaType == 8 (USB), rejecting CF (6), CF ADAPTER (7), IPOD (9), and "
            "MTPOTHER (10)."
        ),
    }


def _verify_status_encoder_and_evt_switch(app: bytes) -> None:
    assert r32(app, 0x0920EFC0) == 0x09357CE0
    assert r32(app, 0x0920EFC4) == HDLMFD_STATUS_STRUCT_VA
    assert r32(app, 0x0920EFC8) == 0x000186A0
    assert r32(app, 0x0920EFCC) == 0x000F4240
    assert r32(app, 0x0920EFD0) == GPS_TIME_VALID_FLAG_VA
    assert r16(app, 0x0920EFBC) == 0x00FE
    assert r16(app, 0x0920EFBE) == 0x00EF
    assert r16(app, 0x0920EE80) == 0x8802
    assert r16(app, 0x0920EE86) == 0x8808
    assert r16(app, 0x0920EF50) == 0xE109
    assert r16(app, 0x0920EF78) == 0xE109
    assert r16(app, 0x0920EFA0) == 0x8801

    assert r16(app, 0x0920AB00) == 0x1404
    assert r16(app, 0x0920AB02) == 0x423A
    assert r32(app, 0x0920ABE0) == HDLMFD_STATUS_STRUCT_VA
    assert r16(app, 0x0920AB40) == 0x1217
    assert r16(app, 0x0920AB48) == 0x1218


def _verify_gps_reducer_and_lap_start(app: bytes) -> None:
    assert r32(app, 0x09202FDC) == 0x0EC44B0C
    assert r32(app, 0x09202FE0) == 0x0920C814
    assert r32(app, 0x09202FE8) == 0x0920CEFC
    assert r32(app, 0x09202FEC) == 0x09202D40
    assert r16(app, 0x09202F38) == 0xE102
    assert r16(app, 0x09202F40) == 0xC908
    assert r16(app, 0x09202F58) == 0x712E

    assert r32(app, 0x091E6E94) == STATUS_ENCODER_VA
    assert r16(app, 0x091E6E5A) == 0xE817
    assert r16(app, 0x091E6E6C) == 0xE819
    assert r16(app, 0x091E6E82) == 0xE828

    assert r32(app, 0x092127B4) == STATUS_ENCODER_VA
    assert r16(app, 0x092126B6) == 0xE115
    assert r16(app, 0x092126C8) == 0xE118
    assert r16(app, 0x092126DA) == 0xE11B
    assert r16(app, 0x092126E8) == 0xE11E
    assert r16(app, 0x092126F2) == 0xE128
    assert r16(app, 0x09212700) == 0xE124
    assert r16(app, 0x092127A8) == LAPLOG_READINESS_MASK


def build_status_word_contract(app: bytes) -> dict[str, Any]:
    _verify_status_encoder_and_evt_switch(app)
    _verify_gps_reducer_and_lap_start(app)

    debug_names = {
        "hdd_remainH": read_cstr(app, 0x09F049D4),
        "hdd_remainL": read_cstr(app, 0x09F049F4),
        "cf_remainH": read_cstr(app, 0x09F04A54),
        "cf_remainL": read_cstr(app, 0x09F04A74),
        "cf_insert_st": read_cstr(app, 0x09F04A94),
        "hdd_err_info": read_cstr(app, 0x09F04AB4),
        "cf_err_info": read_cstr(app, 0x09F04AD4),
        "media_type": read_cstr(app, 0x09F04AF4),
        "file_num_laplist_hdd": read_cstr(app, 0x09F04B14),
        "file_num_trvmark_hdd": read_cstr(app, 0x09F04B34),
        "file_num_trvsect_hdd": read_cstr(app, 0x09F04B54),
        "file_num_laplog_cf": read_cstr(app, 0x09F04B94),
    }

    for cf_err in (0, 1, 9, 14):
        for no_usb in (0, 1):
            for usb_full in (0, 1):
                word = (cf_err << 4) | (no_usb << 8) | (usb_full << 10)
                reduced = reduce_hmi_status(word)
                assert (reduced == 0) == ((word & LAPLOG_READINESS_MASK) == 0)

    return {
        "encoder": site_digest(app, STATUS_ENCODER_VA, 372),
        "hmi_reducer": site_digest(app, HMI_STATUS_REDUCER_VA, 90),
        "lap_start_handler": site_digest(app, 0x09212670, 512),
        "gps_validity_updater": site_digest(app, 0x09202F14, 194),
        "status_struct_va": f"0x{HDLMFD_STATUS_STRUCT_VA:08x}",
        "gps_time_valid_flag_va": f"0x{GPS_TIME_VALID_FLAG_VA:08x}",
        "laplog_readiness_mask": f"0x{LAPLOG_READINESS_MASK:04x}",
        "mask_equivalence": (
            "0x05f0 == (0x0100 | 0x0400 | 0x00f0). HMI_STATUS_REDUCER (0x091e6e38) "
            "tests the exact same 6 bits in precedence order: bit 8 -> 0x17 (NO USB), "
            "bit 10 -> 0x19 (USB FULL), bits 4..7 -> 0x28 (USB ObstSts fault), else 0."
        ),
        "status_bits": STATUS_BITS,
        "debug_field_names": debug_names,
    }

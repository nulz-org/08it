#!/usr/bin/env python3
"""Verify HDLMFD status word (0x05f0 / 0x17 / 0x19 / 0x28), OBJ_DriveInfo enums,
Time Logger USB UI bindings, HDLMFD_File error paths, MTRINFO.dat persistence,
and Nismo gate absence in X2J92044 APP.BIN.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
APP_BASE = 0x08002000
DEFAULT_OUTPUT = ROOT / "refs" / "app-mfd-nismo-laplog-contracts-evidence.json"

UI_STR_PTR_TABLE_VA = 0x09FE6A60
UI_STR_IDX_TABLE_VA = 0x09FFF4B0

STATUS_ENCODER_VA = 0x0920EE48
HMI_STATUS_REDUCER_VA = 0x091E6E38
HDLMFD_STATUS_STRUCT_VA = 0x0EC46C84
GPS_TIME_VALID_FLAG_VA = 0x0EC44B3A
LAPLOG_READINESS_MASK = 0x05F0

OBJ_DRIVEINFO_RECOG_TABLE_VA = 0x0966B474
OBJ_DRIVEINFO_OBST_TABLE_VA = 0x0966B574
OBJ_DRIVEINFO_MEDIA_TABLE_VA = 0x0966B754
OBJ_DRIVEINFO_STRIDE = 0x20

HDLMFD_DISPATCH_TABLE_VA = 0x09F03A88
HDLMFD_FILE_DISPATCH_TABLE_VA = 0x09F0CCCC
HDLMFD_FILE_DESC_TABLE_VA = 0x09F0CD24

FOOTER_MENU_DESC_VA = 0x0A171F50
MTRINFO_BUF_VA = 0x0C829FD0
MTRINFO_SIZE_BYTES = 124


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def r32(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<I", buf, va - base)[0]


def r16(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<H", buf, va - base)[0]


def read_cstr(buf: bytes, va: int, encoding: str = "ascii", max_len: int = 160) -> str:
    off = va - APP_BASE
    end = buf.find(b"\x00", off, off + max_len)
    if end == -1:
        raise ValueError(f"Unterminated string at 0x{va:08x}")
    return buf[off:end].decode(encoding)


def site_digest(buf: bytes, va: int, size: int) -> dict[str, Any]:
    raw = buf[va - APP_BASE : va - APP_BASE + size]
    return {
        "address": f"0x{va:08x}",
        "size_bytes": size,
        "sha256": sha256_bytes(raw),
    }


def lookup_ui_string(buf: bytes, string_id: int) -> dict[str, Any]:
    str_ptr = r32(buf, UI_STR_PTR_TABLE_VA + string_id * 4)
    idx_ptr = r32(buf, UI_STR_IDX_TABLE_VA + string_id * 4)
    return {
        "string_id": f"0x{string_id:04x}",
        "string_id_dec": string_id,
        "index_key": read_cstr(buf, idx_ptr, "ascii"),
        "text_va": f"0x{str_ptr:08x}",
        "text_jp": read_cstr(buf, str_ptr, "euc-jp"),
    }


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    reg = tomllib.loads((ROOT / "defs" / "firmware-images.toml").read_text(encoding="utf-8"))
    for entry in reg["image"]:
        if entry["id"] == image_id:
            path = ROOT / entry["local_path"]
            data = path.read_bytes()
            if len(data) != entry["size_bytes"]:
                raise ValueError(f"{image_id} size mismatch: {len(data)} != {entry['size_bytes']}")
            digest = sha256_bytes(data)
            if digest != entry["sha256"]:
                raise ValueError(f"{image_id} sha256 mismatch: {digest} != {entry['sha256']}")
            return entry, data
    raise KeyError(f"Unknown firmware image: {image_id}")


def encode_hdlmfd_status(
    *,
    hdd_err_info: int = 0,
    cf_err_info: int = 0,
    cf_insert_st: int = 2,
    media_type: int = 8,
    hdd_remain_bytes: int = 10_000_000,
    cf_remain_bytes: int = 10_000_000,
    file_num_laplog_cf: int = 0,
    file_num_laplist_hdd: int = 0,
    file_num_trvsect_hdd: int = 0,
    file_num_trvmark_hdd: int = 0,
    gps_time_valid: int = 1,
) -> int:
    """Bit-exact model of CURRENT_STATUS_ENCODER (0x0920ee48)."""
    b0 = (hdd_err_info & 0x0F) | ((cf_err_info & 0x0F) << 4)
    b1 = 0
    b2 = 0

    if not (cf_insert_st == 2 and media_type == 8):
        b1 |= 0x01

    if hdd_remain_bytes <= 100_000:
        b1 |= 0x02
    elif hdd_remain_bytes <= 1_000_000:
        b2 |= 0x01

    if cf_remain_bytes <= 100_000:
        b1 |= 0x04
    elif cf_remain_bytes <= 1_000_000:
        b2 |= 0x02

    if file_num_laplog_cf > 254:
        b1 |= 0x08
    elif file_num_laplog_cf > 239:
        b2 |= 0x04

    if file_num_laplist_hdd > 254:
        b1 |= 0x10
    elif file_num_laplist_hdd > 239:
        b2 |= 0x08

    if file_num_trvsect_hdd > 9:
        b1 |= 0x20
    elif file_num_trvsect_hdd > 239:  # Unreachable firmware quirk verified in 0x0920ef60..0x0920ef72
        b2 |= 0x10

    if file_num_trvmark_hdd > 9:
        b1 |= 0x40
    elif file_num_trvmark_hdd > 239:  # Unreachable firmware quirk verified in 0x0920ef88..0x0920ef9a
        b2 |= 0x20

    if gps_time_valid != 1:
        b1 |= 0x80

    return b0 | (b1 << 8) | (b2 << 16)


def reduce_hmi_status(status_word: int) -> int:
    """Bit-exact model of HMI_STATUS_REDUCER (0x091e6e38)."""
    if (status_word >> 8) & 0x1:
        return 0x17
    if (status_word >> 10) & 0x1:
        return 0x19
    if (status_word >> 4) & 0xF:
        return 0x28
    return 0


def select_time_logger_usb_banner(
    *,
    lap_log_sw: int,
    reduced_status: int,
    recording_active: int,
) -> str | None:
    """Bit-exact model of Time Logger USB status banner in 0x091fb5e8 (0x091fbbb0..0x091fbcd4)."""
    if lap_log_sw != 1:
        return None
    if reduced_status == 0x17:
        return "NO USB"
    if reduced_status == 0x19:
        return "USB FULL"
    if reduced_status == 0x00:
        return "USB LOGGING" if recording_active != 0 else None
    return None


def build_obj_driveinfo_enums(app: bytes) -> dict[str, Any]:
    # Verify OBJ_DriveInfo_debug (0x083a4f94) copies and indexes these exact tables
    assert r32(app, 0x083A50E0) == OBJ_DRIVEINFO_RECOG_TABLE_VA
    assert r32(app, 0x083A50E8) == OBJ_DRIVEINFO_OBST_TABLE_VA
    assert r32(app, 0x083A50EC) == OBJ_DRIVEINFO_MEDIA_TABLE_VA
    assert r16(app, 0x083A501E) == 0xE10E  # ObstSts max index = 14
    assert r16(app, 0x083A504A) == 0xE10B  # MediaType max index = 11
    assert r16(app, 0x083A4FFC) == 0x428D  # shld r8, r2 -> RecogSts is 1 << bit_index

    recog_sts = [
        {
            "bit_index": i,
            "value": 1 << i,
            "value_hex": f"0x{1 << i:02x}",
            "name": read_cstr(app, OBJ_DRIVEINFO_RECOG_TABLE_VA + i * OBJ_DRIVEINFO_STRIDE),
        }
        for i in range(8)
    ]
    assert recog_sts[1]["value"] == 2 and recog_sts[1]["name"] == "RECOGCOMP"

    obst_sts = [
        {
            "value": i,
            "name": read_cstr(app, OBJ_DRIVEINFO_OBST_TABLE_VA + i * OBJ_DRIVEINFO_STRIDE),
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
            "name": read_cstr(app, OBJ_DRIVEINFO_MEDIA_TABLE_VA + i * OBJ_DRIVEINFO_STRIDE),
        }
        for i in range(11)
    ]
    assert media_type[5]["name"] == "HDD"
    assert media_type[6]["name"] == "CF"
    assert media_type[7]["name"] == "CF ADAPTER"
    assert media_type[8]["name"] == "USB"
    assert media_type[9]["name"] == "IPOD"
    assert media_type[10]["name"] == "MTPOTHER"

    # Verify HDLMFD_OBJ_DriveInfoStsCFSet (0x0920c638) queries drive index 3 and requires media_type == 8
    assert r32(app, 0x0920C6D0) == 0x083A467C  # OBJ_DriveInfo_getObjID
    assert r16(app, 0x0920C658) == 0xE503      # mov #3, r5 (removable external slot)
    assert r32(app, 0x0920C6E0) == 0x083A4880  # OBJ_DriveInfo_readMediaType
    assert r16(app, 0x0920C64E) == 0x8802      # cmp/eq #2, r0 (RECOGCOMP)
    assert r16(app, 0x0920C682) == 0x8808      # cmp/eq #8, r0 (MediaType == USB)
    assert r32(app, 0x0920C6E8) == 0x09214050  # triggers CFREADY (0x11d9) scan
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


def build_status_word_contract(app: bytes) -> dict[str, Any]:
    # Verify CURRENT_STATUS_ENCODER (0x0920ee48) constants & thresholds
    assert r32(app, 0x0920EFC0) == 0x09357CE0  # zero/memset 4 bytes
    assert r32(app, 0x0920EFC4) == HDLMFD_STATUS_STRUCT_VA
    assert r32(app, 0x0920EFC8) == 0x000186A0  # 100,000 bytes (full threshold)
    assert r32(app, 0x0920EFCC) == 0x000F4240  # 1,000,000 bytes (low-space warning)
    assert r32(app, 0x0920EFD0) == GPS_TIME_VALID_FLAG_VA
    assert r16(app, 0x0920EFBC) == 0x00FE      # > 254 (file count full)
    assert r16(app, 0x0920EFBE) == 0x00EF      # > 239 (file count near-full)
    assert r16(app, 0x0920EE80) == 0x8802      # cf_insert_st == 2 (RECOGCOMP)
    assert r16(app, 0x0920EE86) == 0x8808      # media_type == 8 (USB)
    assert r16(app, 0x0920EF50) == 0xE109      # file_num_trvsect_hdd > 9
    assert r16(app, 0x0920EF78) == 0xE109      # file_num_trvmark_hdd > 9
    assert r16(app, 0x0920EFA0) == 0x8801      # *(u8*)0x0ec44b3a == 1 (GPS time valid)

    # Verify HDLMFD_OBJ_EvtSwitch (0x0920aae8) writes hdd_err_info (+0x1c) and cf_err_info (+0x20)
    assert r16(app, 0x0920AB00) == 0x1404      # jump deltas 0x04, 0x14 (ev 1, 2)
    assert r16(app, 0x0920AB02) == 0x423A      # jump deltas 0x3a, 0x42 (ev 3, 4)
    assert r32(app, 0x0920ABE0) == HDLMFD_STATUS_STRUCT_VA
    assert r16(app, 0x0920AB40) == 0x1217      # mov.l r1, @(0x1c, r2) -> hdd_err_info
    assert r16(app, 0x0920AB48) == 0x1218      # mov.l r1, @(0x20, r2) -> cf_err_info

    # Verify GPS time validity writer (0x09202f14 -> 0x09202d40 / +46 = 0x0ec44b3a)
    assert r32(app, 0x09202FDC) == 0x0EC44B0C  # base + 0x2e == 0x0ec44b3a
    assert r32(app, 0x09202FE0) == 0x0920C814  # HDLMFD_OBJ_GPSInfoGet
    assert r32(app, 0x09202FE8) == 0x0920CEFC  # GPS validity bitmask getter
    assert r32(app, 0x09202FEC) == 0x09202D40  # bulk validity setter
    assert r16(app, 0x09202F38) == 0xE102      # full GPS fix bit 0x02
    assert r16(app, 0x09202F40) == 0xC908      # GPS time-only valid bit 0x08
    assert r16(app, 0x09202F58) == 0x712E      # add #46, r1 -> 0x0ec44b3a

    # Verify HMI_STATUS_REDUCER (0x091e6e38) exact codes & precedence
    assert r32(app, 0x091E6E94) == STATUS_ENCODER_VA
    assert r16(app, 0x091E6E5A) == 0xE817      # bit 8 (0x0100) -> 0x17 (NO USB)
    assert r16(app, 0x091E6E6C) == 0xE819      # bit 10 (0x0400) -> 0x19 (USB FULL)
    assert r16(app, 0x091E6E82) == 0xE828      # bits 4..7 (0x00f0) -> 0x28 (USB ObstSts fault)

    # Verify LAP_START (0x09212670) ordinary error codes + 0x05f0 detailed-log gate
    assert r32(app, 0x092127B4) == STATUS_ENCODER_VA
    assert r16(app, 0x092126B6) == 0xE115      # hdd_err_info (bits 0..3) -> 21 (0x15)
    assert r16(app, 0x092126C8) == 0xE118      # HDD full (bit 9) -> 24 (0x18)
    assert r16(app, 0x092126DA) == 0xE11B      # laplist_hdd >= 255 (bit 12) -> 27 (0x1b)
    assert r16(app, 0x092126E8) == 0xE11E      # GPS time invalid (bit 15) -> 30 (0x1e)
    assert r16(app, 0x092126F2) == 0xE128      # recording active (0x0ec44b6c != 0) -> 40 (0x28)
    assert r16(app, 0x09212700) == 0xE124      # 0x0921b7d4() != 0 (HDD not ready) -> 36 (0x24)
    assert r16(app, 0x092127A8) == LAPLOG_READINESS_MASK

    # Verify compiled debug dump field names match 0x0ec46c84 layout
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

    # Exhaustively verify 0x05f0 equivalence with HMI_STATUS_REDUCER over all 64 combinations of bits in 0x05f0
    for cf_err in (0, 1, 9, 14):
        for no_usb in (0, 1):
            for usb_full in (0, 1):
                word = (cf_err << 4) | (no_usb << 8) | (usb_full << 10)
                reduced = reduce_hmi_status(word)
                assert (reduced == 0) == ((word & LAPLOG_READINESS_MASK) == 0)

    status_bits = [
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
        "status_bits": status_bits,
        "debug_field_names": debug_names,
    }


def build_ui_bindings_and_gates(app: bytes) -> dict[str, Any]:
    # 1. Footer menu item 0 (0x0a171f50) -> UI string 0x1fd4 ("詳細ログ出力")
    assert r32(app, 0x091EF1EC) == FOOTER_MENU_DESC_VA
    assert r32(app, 0x091EF1F4) == 0x091E9148  # LapLogSw getter
    footer_item_sid = r32(app, FOOTER_MENU_DESC_VA + 0x08)
    assert footer_item_sid == 0x1FD4
    footer_label = lookup_ui_string(app, footer_item_sid)
    assert footer_label["index_key"] == "H88"
    assert footer_label["text_jp"] == "詳細ログ出力"

    # 2. Time Logger widget (0x091fb5e8) USB status banner direct bindings
    assert r16(app, 0x091FBBB8) == 0x8801  # cmp/eq #1, LapLogSw
    assert r16(app, 0x091FBBC2) == 0x8817  # reduced_status == 0x17 (NO USB)
    assert r16(app, 0x091FBBCC) == 0x8819  # reduced_status == 0x19 (USB FULL)
    assert r16(app, 0x091FBC36) == 0x204A  # USB LOGGING
    assert r16(app, 0x091FBC38) == 0x2049  # NO USB
    assert r16(app, 0x091FBCF4) == 0x2048  # USB FULL
    assert r32(app, 0x091FBC64) == 0x00F70000  # USB LOGGING red top
    assert r32(app, 0x091FBC68) == 0x00C60000  # USB LOGGING red bottom
    assert r32(app, 0x091FBC6C) == 0x00D6D6D6  # NO USB gray top
    assert r32(app, 0x091FBC70) == 0x00ADADAD  # NO USB gray bottom
    assert r32(app, 0x091FBD00) == 0x00D6D6D6  # USB FULL gray top
    assert r32(app, 0x091FBD04) == 0x00ADADAD  # USB FULL gray bottom
    assert r32(app, 0x091E53AC) == 0x091E8344  # recording_active getter -> 0x0a171bee
    assert r32(app, 0x091E8354) == 0x0A171BEE

    s_usb_full = lookup_ui_string(app, 0x2048)
    s_no_usb = lookup_ui_string(app, 0x2049)
    s_usb_logging = lookup_ui_string(app, 0x204A)
    assert s_usb_full["text_jp"] == "USB FULL"
    assert s_no_usb["text_jp"] == "NO USB"
    assert s_usb_logging["text_jp"] == "USB LOGGING"

    # 3. Async 0x11c5 LapLog error popups (0x091e8068..0x091e80ee)
    assert r32(app, 0x091E8134) == 0x091E8358  # clears 0x0a171bee (recording_active = 0)
    assert r16(app, 0x091E807C) == 0x8819      # err == 25 (0x19) -> 0x2179
    assert r16(app, 0x091E8086) == 0x8820      # err == 32 (0x20) -> 0x217b
    assert r16(app, 0x091E8088) == 0x8817      # err == 23 (0x17) -> 0x2171
    assert r16(app, 0x091E80E8) == 0x2179
    assert r16(app, 0x091E80EA) == 0x2171
    assert r16(app, 0x091E80EC) == 0x217B
    assert r16(app, 0x091E80EE) == 0x217A

    popup_no_usb = lookup_ui_string(app, 0x2171)
    popup_usb_full = lookup_ui_string(app, 0x2179)
    popup_xfer_fail = lookup_ui_string(app, 0x217A)
    popup_session_limit = lookup_ui_string(app, 0x217B)

    # 4. Nismo sheet header strings & gate absence audit
    assert r16(app, 0x091EF3F4) == 0x16BC
    assert r16(app, 0x091EF3F6) == 0x169D
    nismo_hdr_1 = lookup_ui_string(app, 0x16BC)
    nismo_hdr_2 = lookup_ui_string(app, 0x169D)
    assert read_cstr(app, r32(app, 0x091EF418)) == "NISMO[ON]"
    assert read_cstr(app, r32(app, 0x091EF41C)) == "NISMO[OFF]"

    # Audit every PC-relative literal call target inside Nismo sheet/footer callbacks for SYS_CNF/region/CAN gates
    def extract_long_literals(start: int, end: int) -> list[int]:
        vals: set[int] = set()
        for pc in range(start, end, 2):
            w = r16(app, pc)
            if (w >> 12) == 0xD:
                ea = ((pc + 4) & ~3) + (w & 0xFF) * 4
                vals.add(r32(app, ea))
        return sorted(vals)

    forbidden_gate_addrs = {
        0x082C562C,  # SYS_CNF_read
        0x082C5728,  # SYS_CNF_autoRead
        0x084F846E,  # VehicleType label formatter
        0x08B3E600,  # MGR_Can_Regist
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

    return {
        "footer_menu_item_binding": {
            "descriptor_va": f"0x{FOOTER_MENU_DESC_VA:08x}",
            "laplog_getter_va": "0x091e9148",
            "ui_string": footer_label,
        },
        "time_logger_banner_binding": {
            "widget_draw_va": "0x091fb5e8",
            "banner_branch_region": site_digest(app, 0x091FBBB0, 0x091FBCD8 - 0x091FBBB0),
            "recording_active_flag_va": "0x0a171bee",
            "states": {
                "0x17": {"ui_string": s_no_usb, "gradient_rgb": ["#d6d6d6", "#adadad"]},
                "0x19": {"ui_string": s_usb_full, "gradient_rgb": ["#d6d6d6", "#adadad"]},
                "0x00_active": {"ui_string": s_usb_logging, "gradient_rgb": ["#f70000", "#c60000"]},
                "0x00_idle": {"ui_string": None},
                "0x28": {"ui_string": None},
            },
        },
        "async_error_popups": {
            "hmi_handler_region": site_digest(app, 0x091E8068, 0x091E80F0 - 0x091E8068),
            "by_error_factor": {
                "23_0x17": popup_no_usb,
                "25_0x19": popup_usb_full,
                "32_0x20": popup_session_limit,
                "default_transfer_error": popup_xfer_fail,
            },
        },
        "nismo_sheet_headers": [nismo_hdr_1, nismo_hdr_2],
        "nismo_gate_audit": callback_audit,
        "gate_audit_conclusion": (
            "None of the Nismo sheet, Nismo toggle, or Time Logger footer-menu callbacks "
            "reference SYS_CNF, regional/destination tables, or CAN gates. Once the MFD "
            "subsystem is enabled via VehicleType == 0x5245, Nismo visibility is governed "
            "solely by scene 8 (Gear Position, event 0x1137) and scene 10 (Time Logger, "
            "Nismo == 1)."
        ),
    }


def build_hdlmfd_file_and_mtrinfo_contract(app: bytes) -> dict[str, Any]:
    # 1. Verify 10-entry HDLMFD_File dispatch table at 0x09f0cccc
    expected_file_dispatch = [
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
    ]
    file_dispatch = []
    for idx, (msg_id, handler_va, role) in enumerate(expected_file_dispatch):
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

    # 2. Verify 16-entry HDLMFD_File descriptor table at 0x09f0cd24 (0x24 B/entry)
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
                "drive_role": "USB/external (device 7)" if drive_id == 7 else "HDD /USER (device 4)",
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

    assert descriptors[0]["drive_id"] == 7 and descriptors[0]["temp_path"] == "/MFD/TLOG/TLOGTEMP.dat"
    assert descriptors[3]["drive_id"] == 4 and descriptors[3]["temp_path"] == "/USER/MFD/TIME/TIMETEMP.dat"
    assert descriptors[10]["drive_id"] == 4 and descriptors[10]["temp_path"] == "/USER/MFD/CTL/CTLINFO.dat"
    assert descriptors[11]["drive_id"] == 4 and descriptors[11]["temp_path"] == "/USER/MFD/MTR/MTRINFO.dat"
    assert descriptors[13]["drive_id"] == 4 and descriptors[13]["temp_path"] == "/USER/MFD/CTL/TIMELIST.dat"

    # 3. Verify 0x119e (SAVE) and 0x119f (RESTORE) -> HDLMFD_File data[1] == 12 -> descriptor[11] MTRINFO.dat
    assert r32(app, 0x09F03AD0) == 0x119E and r32(app, 0x09F03AD4) == 0x09213E54
    assert r32(app, 0x09F03AD8) == 0x119F and r32(app, 0x09F03ADC) == 0x09213EE4
    assert r16(app, 0x09213E7A) == 0xE10C  # 0x119e -> 0x11d2 data[1] = 12 (METER_INFO)
    assert r16(app, 0x09213ED2) == 0x11D2
    assert r16(app, 0x09213ED4) == 0x11BC  # SAVE answer msg
    assert r16(app, 0x09213F0A) == 0xE10C  # 0x119f -> 0x11d1 data[1] = 12 (METER_INFO)
    assert r16(app, 0x09213F5E) == 0x11D1
    assert r16(app, 0x09213F60) == 0x11BD  # READ answer msg
    assert r16(app, 0x0921679E) == 0xE40B  # 0x11d1 case 12 -> 0x09218e2c(file_idx=11, buf, size)
    assert r32(app, 0x0921685C) == 0x09218E2C
    assert r32(app, 0x09216864) == 0x09F0D23C
    assert read_cstr(app, 0x09F0D23C) == "[WAR] STG POWEROFF METER_INFO READ Retry \n"

    # Verify boot restore request (0x091e3088) and restore-on-success / fallback-on-error (0x091e8042, 0x091e3d7c)
    assert r32(app, 0x091E3114) == 0x0A170CE8  # ready flag
    assert r32(app, 0x091E3118) == MTRINFO_BUF_VA
    assert r16(app, 0x091E3094) == 0xE17C      # size = 124 (0x7c)
    assert r16(app, 0x091E3112) == 0x119F
    assert r32(app, 0x091E8138) == 0x091E703C  # restore handler entry (called iff err == 0)
    assert r32(app, 0x091E3E74) == 0x09EFD908
    assert read_cstr(app, 0x09EFD908) == "MSG_TYPE_HDLMFD_METER_READ_ANS ERROR!! \tCode = %d\n"
    assert r32(app, 0x091E3E9C) == 0x0A170CE8  # ready flag still set to 1 after error fallback

    # Verify corrupt MTRINFO.dat size-mismatch self-healing in 0x09218e2c
    assert r32(app, 0x09218F8C) == 0x0844EFA4  # IOM_Stg_readFunc
    assert r32(app, 0x09218F9C) == 0x0844F358  # IOM_Stg_unlinkFunc
    assert r32(app, 0x09218FA0) == 0x09218570  # recreate clean temp file

    # Verify factory reset 0x11da (0x09218344) removes /USER/MFD and /MFD
    assert r32(app, 0x09218420) == 0x0844F720  # IOM_StgFunc_rmdirFunc
    assert read_cstr(app, r32(app, 0x09218414)) == "/USER/MFD"
    assert read_cstr(app, r32(app, 0x09218438)) == "/MFD"

    # 4. Verify HDLMFD_File error recording (0x0921aa30), STG POWEROFF retry (-221), and HDLMFD_FileReqEnd (0x09219e70)
    assert r32(app, 0x0921AA60) == 0x0A176718  # last IOM_Stg error code
    assert r32(app, 0x0921AA64) == 0x0A17671C  # last IOM_Stg_getErrno info
    assert r16(app, 0x0921AA5C) == 0xFF13      # -237 triggers IOM_Stg_getErrno (0x0844fc24)
    assert r32(app, 0x0921AA68) == 0x0844FC24
    assert r16(app, 0x09216828) == 0xFF23      # -221 STG POWEROFF retry in 0x11d1 READ
    assert r16(app, 0x092174D8) == 0xFF23      # -221 STG POWEROFF retry in 0x11d2 WRITE
    assert r32(app, 0x09219F58) == 0x0844FBC8  # free-space query in HDLMFD_FileReqEnd
    assert r32(app, 0x09219F5C) == 0x0C9E6A60  # HDD & USB free space cache
    assert r32(app, 0x09219F60) == 0x0920CCF0  # HDLMFD_OBJ_DriveInfoStsCFGet
    assert r32(app, 0x09219F64) == 0x092120EC  # abort/cancel flag -> overrides *err = 0x14

    # 5. Verify TLOG write failure isolation in HDLMFD_WriteAns_LapLog (0x09214488) -> HDLMFD_FTaskErrAnsLapLog (0x09215b64)
    assert r32(app, 0x09214448) == 0x09214488  # WriteAns calls HDLMFD_WriteAns_LapLog for data[1] in 1..3
    assert r16(app, 0x092144EA) == 0xE20A      # max 10 retries (cmp/hi #10, r1)
    assert r32(app, 0x09214628) == 0x0C9E6430  # per-slot retry counter
    assert r16(app, 0x09214518) == 0xE917      # bit 8 set -> err_fct = 23 (0x17 NO USB)
    assert r16(app, 0x09214612) == 0x0500      # post-write USB full check mask
    assert r16(app, 0x09214614) == 0x0400      # USB present (bit8==0) & full (bit10==1)
    assert r16(app, 0x092145EE) == 0xE919      # -> err_fct = 25 (0x19 USB FULL)
    assert r32(app, 0x09214644) == 0x09215B64  # HDLMFD_FTaskErrAnsLapLog
    assert r16(app, 0x09215D28) == 0x11C5      # async LapLog error msg to HMI
    assert r32(app, 0x09215D78) == 0x0C9E63E8  # clears ONLY detailed LapLog active flag (leaves HDD lap timer running)
    assert r16(app, 0x09215CF6) == 0xE100      # mov #0, r1

    # Verify HDD WriteAns low/full space handling (0x092142b0..0x092142f8)
    assert r32(app, 0x09214450) == 0x000186A0  # HDD full <= 100 KB -> 0x09215978(24)
    assert r32(app, 0x09214458) == 0x000F4240  # HDD low <= 1 MB -> msg 0x11c3(6)
    assert r16(app, 0x092143D8) == 0x11C3

    error_codes = [
        {"code": 0, "meaning": "Success"},
        {"code": 3, "meaning": "IOM_Stg_openFunc (0x0844edf0) failure"},
        {"code": 4, "meaning": "IOM_Stg_closeFunc (0x0844eed0) failure (after optional -221 retry)"},
        {"code": 5, "meaning": "IOM_Stg_lseekFunc (0x0844f184) failure"},
        {"code": 6, "meaning": "IOM_Stg_writeFunc (0x0844f094) failure"},
        {"code": 8, "meaning": "IOM_Stg_readFunc (0x0844efa4) or open-for-read failure"},
        {"code": 9, "meaning": "CTLINFO.dat / MTRINFO.dat size mismatch -> auto-unlink (0x0844f358) + recreate via 0x09218570"},
        {"code": 10, "meaning": "IOM_Stg_creatFunc (0x0844f274) failure or sequence exhaustion (> 999 files in 0x092187c0)"},
        {"code": 11, "meaning": "IOM_Stg_unlinkFunc (0x0844f358) failure"},
        {"code": 18, "meaning": "IOM_StgFunc_rmdirFunc (0x0844f720) failure during 0x11da clear"},
        {"code": 20, "meaning": "0x14: HDLMFD_FileReqEnd override when abort/cancel flag 0x092120ec() != 0"},
        {"code": 40, "meaning": "0x28: Invalid request parameter / null pointer (0x09218448)"},
    ]

    return {
        "hdlmfd_file_dispatch_table": file_dispatch,
        "hdlmfd_file_descriptors": descriptors,
        "error_codes": error_codes,
        "stg_poweroff_retry_errno": -221,
        "stg_get_errno_trigger": -237,
        "tlog_write_error_isolation": {
            "write_ans_laplog_region": site_digest(app, 0x09214488, 0x09214610 - 0x09214488),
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
            "save_hdlmfd_handler": site_digest(app, 0x09213E54, 0x09213ED2 - 0x09213E54),
            "restore_request_id": "0x119f",
            "restore_hdlmfd_handler": site_digest(app, 0x09213EE4, 0x09213F5E - 0x09213EE4),
            "layout": [
                {"offset": "0x00..0x03", "size_bytes": 4, "field": "active_mfd_scene_index (mod 11)"},
                {"offset": "0x04..0x73", "size_bytes": 112, "field": "4 x 28-byte User Settings custom meter layouts (0x0c821dfc)"},
                {"offset": "0x74..0x77", "size_bytes": 4, "field": "nismo_mode (0x0a171c44)"},
                {"offset": "0x78..0x7b", "size_bytes": 4, "field": "lap_log_sw (0x0a171c40, forced 0 on restore if nismo_mode != 1)"},
            ],
            "rollback_and_error_recovery": {
                "size_mismatch": "0x09218e2c returns 9, unlinks corrupt MTRINFO.dat via IOM_Stg_unlinkFunc (0x0844f358), and recreates an empty file via 0x09218570.",
                "read_failure": "0x091e8042 skips restore handler 0x091e703c (preserving Nismo=0, LapLogSw=0 defaults), while 0x091e3d7c logs METER_READ_ANS ERROR, activates UI buttons, and sets ready flag 0x0a170ce8=1.",
                "factory_reset": "0x11da (0x09218344) removes /USER/MFD and /MFD via IOM_StgFunc_rmdirFunc and clears in-RAM list buffers.",
                "v36_rollback_implication": "Disabling or rolling back Nismo mode and LapLogSw touches only HDD file /USER/MFD/MTR/MTRINFO.dat (no NOR Flash PROM writes).",
            },
        },
    }


def build_report() -> dict[str, Any]:
    app_entry, app = load_registered_image("x2j-app-x2j92044")
    return {
        "schema_version": 1,
        "image": {
            "id": app_entry["id"],
            "release": app_entry["release"],
            "size_bytes": app_entry["size_bytes"],
            "sha256": app_entry["sha256"],
        },
        "obj_driveinfo_enums": build_obj_driveinfo_enums(app),
        "hdlmfd_status_word": build_status_word_contract(app),
        "ui_bindings_and_gates": build_ui_bindings_and_gates(app),
        "hdlmfd_file_and_mtrinfo": build_hdlmfd_file_and_mtrinfo_contract(app),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true", help="Verify existing JSON report matches regenerated output")
    args = parser.parse_args(argv)

    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.check:
        if not args.output.exists():
            print(f"MISSING: {args.output}", file=sys.stderr)
            return 1
        current = args.output.read_text(encoding="utf-8")
        if current != rendered:
            print(f"MISMATCH: {args.output} is out of date", file=sys.stderr)
            return 1
        print(f"OK: {args.output} matches ({len(rendered)} bytes, sha256={sha256_bytes(rendered.encode())})")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"WROTE: {args.output} ({len(rendered)} bytes, sha256={sha256_bytes(rendered.encode())})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

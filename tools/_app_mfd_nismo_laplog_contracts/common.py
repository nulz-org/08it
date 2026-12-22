"""Shared constants, image helpers, and bit-exact models for Nismo/LapLog contracts."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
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
    reg = tomllib.loads(
        (ROOT / "defs" / "firmware-images.toml").read_text(encoding="utf-8")
    )
    for entry in reg["image"]:
        if entry["id"] == image_id:
            path = ROOT / entry["local_path"]
            data = path.read_bytes()
            if len(data) != entry["size_bytes"]:
                raise ValueError(
                    f"{image_id} size mismatch: {len(data)} != {entry['size_bytes']}"
                )
            digest = sha256_bytes(data)
            if digest != entry["sha256"]:
                raise ValueError(
                    f"{image_id} sha256 mismatch: {digest} != {entry['sha256']}"
                )
            return entry, data
    raise KeyError(f"Unknown firmware image: {image_id}")


def _encode_high_low_bits(
    value: int,
    *,
    hard_limit: int,
    warn_limit: int,
    below: bool,
) -> tuple[bool, bool]:
    if below:
        if value <= hard_limit:
            return True, False
        return False, value <= warn_limit
    if value > hard_limit:
        return True, False
    return False, value > warn_limit


def encode_hdlmfd_status(  # noqa: PLR0913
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
    b1 = 0x01 if not (cf_insert_st == 2 and media_type == 8) else 0
    b2 = 0

    threshold_checks = (
        (hdd_remain_bytes, 100_000, 1_000_000, True, 0x02, 0x01),
        (cf_remain_bytes, 100_000, 1_000_000, True, 0x04, 0x02),
        (file_num_laplog_cf, 254, 239, False, 0x08, 0x04),
        (file_num_laplist_hdd, 254, 239, False, 0x10, 0x08),
        # Unreachable firmware quirk on warn_limit > 239 verified in 0x0920ef60..ef9a.
        (file_num_trvsect_hdd, 9, 239, False, 0x20, 0x10),
        (file_num_trvmark_hdd, 9, 239, False, 0x40, 0x20),
    )
    for value, hard_limit, warn_limit, below, hard_bit, warn_bit in threshold_checks:
        hit_hard, hit_warn = _encode_high_low_bits(
            value, hard_limit=hard_limit, warn_limit=warn_limit, below=below
        )
        if hit_hard:
            b1 |= hard_bit
        elif hit_warn:
            b2 |= warn_bit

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

"""Shared constants, binary readers, and region hashing for V36 MFD entry contracts."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

SCHEMA_VERSION = 1
BASE_ADDRESS = 0x08002000
TARGET_EVENT_FUNCTION = 0x105C
TARGET_KEY_NO_FUNCTION = 0x3F
MFD_SHEET_GLOBAL_VA = 0x09990EF4
MFD_MODULE_RANGE = (0x091E2230, 0x091EF600)
MFD_CODE_RANGE = (0x091E0000, 0x09230000)

SIGNAL_NAMES = (
    "USBACQ",
    "CCU",
    "ILL_DET",
    "DISP_OPEN",
    "TEL_EXIST",
    "SDC",
    "BRK",
    "RV",
    "IGN",
    "MR",
    "R_LAMP",
    "FS_CONT",
    "RESIN1",
    "RESIN2",
    "RESIN3",
    "ACC",
    "EJECT",
    "CDMACC",
)

FEATURE_GATE_CASE_DESCRIPTIONS: dict[int, tuple[str, int | None]] = {
    0: ("Air conditioner != 0", 6),
    1: ("Drive information == 1", 10),
    2: ("Fuel information == 1", 11),
    3: ("Average fuel consumption == 1", 12),
    4: ("Helper 0x08c7570c()", None),
    5: ("Helper 0x08c75770() == 0", None),
    6: ("Maintenance information == 1", 14),
    7: ("half-shut warning information == 1", 16),
    8: ("Vehicle configuration == 1", 17),
    9: ("Display for clock == 1", 18),
    10: ("Anti-theft == 1", 19),
    11: ("Judgment for D-OP == 1", 22),
    12: ("case 2 == 0 and case 16 != 0", None),
    13: ("TPMS information in {1, 2, 3}", 13),
    14: ("CAN generation == 0", 2),
    15: ("TPMS information == 3", 13),
    16: ("HEV == 1", 20),
    17: ("Driving type(HEV) == 1", 21),
    18: ("Off-road information == 1", 15),
    19: ("TPMS information == 1", 13),
    20: ("CAN With or Without == 1", 25),
    21: ("case 2 != 0 or Opening animation (DataId 9) == 2", 9),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def u8(blob: bytes, va: int) -> int:
    return blob[va - BASE_ADDRESS]


def u16(blob: bytes, va: int) -> int:
    return struct.unpack_from("<H", blob, va - BASE_ADDRESS)[0]


def i16(blob: bytes, va: int) -> int:
    return struct.unpack_from("<h", blob, va - BASE_ADDRESS)[0]


def u32(blob: bytes, va: int) -> int:
    return struct.unpack_from("<I", blob, va - BASE_ADDRESS)[0]


def i32(blob: bytes, va: int) -> int:
    return struct.unpack_from("<i", blob, va - BASE_ADDRESS)[0]


def cstr(blob: bytes, va: int, encoding: str = "ascii") -> str:
    off = va - BASE_ADDRESS
    end = blob.index(b"\x00", off)
    return blob[off:end].decode(encoding, errors="replace")


def find_aligned_u32(blob: bytes, value: int) -> list[int]:
    pat = struct.pack("<I", value)
    out: list[int] = []
    pos = 0
    while True:
        idx = blob.find(pat, pos)
        if idx < 0:
            break
        if idx % 4 == 0:
            out.append(BASE_ADDRESS + idx)
        pos = idx + 1
    return out


def verify_regions(blob: bytes) -> list[dict[str, Any]]:
    specs = [
        ("hmi_sw_main_remap", 0x0914C684, 290),
        ("hmi_sw_centersw_check", 0x0914C8BC, 636),
        ("hmi_sw_strsw_check", 0x0914CB50, 234),
        ("hmi_sw_keymicom_check", 0x0914CEE0, 220),
        ("hmi_sw_info_rpt", 0x0914D034, 196),
        ("hmi_sw_console_mode", 0x0914D390, 404),
        ("hmi_sw_self_dev_mode", 0x0914D57C, 832),
        ("hmi_sw_func_mode", 0x0914DC04, 480),
        ("hmi_sw_unitid_cmd", 0x0914E7C4, 208),
        ("hmi_sw_console_cmd", 0x0914E900, 366),
        ("vmenu_gui_hide_sheet", 0x08F3DA8C, 428),
        ("hms_picture_action_getter", 0x08AD3860, 58),
        ("hup_flag_clear_get_set", 0x08D55FCC, 72),
        ("hdm_screen_judge_wrapper", 0x08C1675E, 86),
        ("hdm_screen_judge_matrix", 0x08C16620, 134),
        ("hdm_screen_judge_main", 0x08C14D70, 730),
        ("hdlmfd_root_init", 0x09200ECC, 64),
        ("hdlmfd_task_entry", 0x09200C1C, 58),
        ("hdlmfd_init_core", 0x09200F58, 132),
        ("hdlmfd_obj_mapinfo_set_evt", 0x09209CC8, 164),
        ("ems_mgr_init_by_root", 0x0928953C, 20),
        ("syscnf_feature_gate", 0x08C6C48C, 418),
        ("pdic_sgnl_poll_gpio", 0x08302110, 216),
        ("pdic_sgnl_debounce_5", 0x083021E8, 126),
        ("gmgr_sgnl_polarity_invert", 0x0831A970, 44),
        ("gmgr_sgnl_override_mask", 0x0831A9BC, 52),
        ("gmgr_sgnl_video_mux", 0x0831AA28, 728),
        ("gmgr_sgnl_can_decode", 0x0831B680, 500),
        ("camera_dataid27_status", 0x08D7A294, 356),
        ("camera_center_pnt_start", 0x09264C2C, 584),
        ("audio_dataid31_frame_pack", 0x08D7EBAC, 236),
        ("audio_dataid31_cache_init", 0x084805A0, 228),
        ("audio_dataid31_sndtn_check", 0x08814A24, 76),
        ("audio_dataid31_mode_select", 0x08830488, 200),
    ]
    out: list[dict[str, Any]] = []
    for rid, va, size in specs:
        raw = blob[va - BASE_ADDRESS : va - BASE_ADDRESS + size]
        out.append(
            {
                "id": rid,
                "address": f"0x{va:08x}",
                "file_offset": f"0x{va - BASE_ADDRESS:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(raw),
            }
        )
    return out

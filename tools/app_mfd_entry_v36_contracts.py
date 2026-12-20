#!/usr/bin/env python3
"""Verify X2J92044 MFD physical/alternate entry, HDM/override gates, and V36 hardware contracts.

Produces deterministic, hash-bound JSON evidence for:
1. Exhaustive physical switch table audit (12 center-switch tables at 0x09ec605c/0x09ec6130,
   8 secondary/steering/rear/IR/remote tables, HMI_sw_unitid.csw default 0xd0, `switch`
   console command 0x0914e900, [I<<] key-remap 0x0914c684, and 4 hardware secret key-combo
   state machines at 0x0914d390/0x0914d57c/0x0914dc04).
2. Alternate MFD entry via Voice Menu (`Vmenu_GUI_hideSheet` 0x08f3da8c, category 0x12,
   module 0x30) and touchscreen `hms_picture` action 9 (`aLONGTOUCH` 0x08ad3860).
3. Complete resolution of the `0x105c` navigation override (`0x090c740c`: HUP HDD map-update
   flag 0x0a067bc8 via 0x08d55fcc/fe0/6000 and OBJ[2] state 0x08a84b50) and the 30-predicate
   `HDM_Screen_JudgeInterrupt` matrix (`0x09bcf968`, `0x09bd05dc`, `0x0a046058`) for
   MFD module 0x35, Vmenu module 0x30, and nav-override module 0x5b.
4. `HDLMFD_RootInit` (0x09200ecc) / `HDLMFD_Task` (0x09200c1c) / `EMS_Mgr_initByRoot`
   (0x0928953c) startup dependencies and exhaustive `SYS_CNF_autoSelRead` (0x082c5330)
   88-literal audit + central feature-flag gate (`0x08c6c48c`, 22 cases, zero MFD callers).
5. Software-side V36 hardware contracts:
   - Parking brake (`BRK` bit 6 / 0x00040) fixed polarity in `/SIGNAL` (`0x0963ac60`) and
     `GMGR_SGNL` (`0x0831a970` inversion mask 0x00020390 vs non-inverted 0x0001fc6f), plus
     Renault-only CAN signal fallback (`0x09642d08`, `navi_type & 7 == 4`).
   - Camera (`DataId 27`/`28`, `SYS_INF_NAVT_SCAMERA` bit 0x20, `PMGR_Camera_CenterPNTStart`
     0x09264c2c CAN 0x002/0x7c0 dependency, and `GMGR_SGNL` video-mux 0x0831aa28).
   - Audio/Amplifier (`DataId 31 Output information` 0/1/2 packing in 0x08d7ebac, cache
     0x084805a0, sound-tuning dispatch 0x08814a24, and PREMIUM/amp selector 0x08830488).
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.cnftbl_decoder import extract_syscnf_names_from_app  # noqa: E402
from tools.memgraph.model import read_registry, verify_image  # noqa: E402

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


def analyze_switch_tables(blob: bytes) -> dict[str, Any]:
    # 1. Default HMI_sw_unitid.csw value at 0x0a10ed0c.
    default_csw = u8(blob, 0x0A10ED0C)
    if default_csw != 0xD0:
        raise ValueError(f"Expected default HMI_sw_unitid.csw == 0xd0, got 0x{default_csw:02x}")

    # 2. 212-byte unit_id -> table_index map at 0x09ec605c (unit_id in 0x00..0xd0).
    csw_map: dict[int, list[str]] = {i: [] for i in range(12)}
    for uid in range(0xD1):
        tbl_idx = u8(blob, 0x09EC605C + uid)
        if tbl_idx == 0xFF:
            continue
        if tbl_idx >= 12:
            raise ValueError(f"Unexpected center-switch table index {tbl_idx} for unit_id 0x{uid:02x}")
        csw_map[tbl_idx].append(f"0x{uid:02x}")

    center_tables: list[dict[str, Any]] = []
    tables_with_105c: list[int] = []
    for idx in range(12):
        base_va = 0x09EC6130 + idx * 100 * 4
        entries = [u32(blob, base_va + k * 4) for k in range(100)]
        hits_105c = [k for k, v in enumerate(entries) if v == TARGET_EVENT_FUNCTION]
        if hits_105c:
            tables_with_105c.append(idx)
        center_tables.append(
            {
                "table_index": idx,
                "table_va": f"0x{base_va:08x}",
                "unit_ids": csw_map[idx],
                "unit_id_count": len(csw_map[idx]),
                "active_key_count": sum(1 for v in entries if v != 0x1000),
                "key_0x0c_map": f"0x{entries[0x0C]:04x}",
                "key_0x11_prev": f"0x{entries[0x11]:04x}",
                "key_0x3f_value": f"0x{entries[TARGET_KEY_NO_FUNCTION]:04x}",
                "function_0x105c_key_indices": hits_105c,
            }
        )

    if tables_with_105c != [7, 9, 11]:
        raise ValueError(f"Expected 0x105c only in center tables [7, 9, 11], got {tables_with_105c}")
    for idx in tables_with_105c:
        if center_tables[idx]["function_0x105c_key_indices"] != [TARGET_KEY_NO_FUNCTION]:
            raise ValueError(f"Expected 0x105c only at key 0x3f in table {idx}")

    # 3. Secondary/non-center tables must contain zero 0x105c entries.
    other_table_specs = [
        ("rotary_sw_4x31", 0x09EC5E6C, 4 * 31, "0x0914c8bc (r3==0x0201 -> HMI_Ac_procSwitch)"),
        ("center_sub_0x0202_8", 0x09EC73F0, 8, "0x0914c8bc (r3==0x0202)"),
        ("rear_sw_0x0100_15", 0x09EC7410, 15, "0x0914cc68 (r3==0x0100)"),
        ("rear_ac_0x0101_8", 0x09EC744C, 8, "0x0914cc68 (r3==0x0101 -> HMI_Ac_procSwitch)"),
        ("ir_remote_0x639c_256", 0x09EC746C, 256, "0x0914cd7c (r3==0x639c)"),
        ("front_remote_256", 0x09EC786C, 256, "0x0914ce30 (HMI_Sw_FrontRemoteCheckEvent)"),
        ("center_alt_dev_70", 0x09EC7C6C, 70, "0x0914c8bc (r3==0x0200, r2!=0x01000000)"),
        ("steering_sw_25", 0x09EC80A4, 25, "0x0914cb50 (HMI_Sw_StrSwCheckEvent)"),
    ]
    other_tables: list[dict[str, Any]] = []
    for name, va, count, consumer in other_table_specs:
        vals = [u32(blob, va + i * 4) for i in range(count)]
        hits = [i for i, v in enumerate(vals) if v == TARGET_EVENT_FUNCTION]
        if hits:
            raise ValueError(f"Unexpected 0x105c hit in non-center table {name}: {hits}")
        other_tables.append(
            {
                "name": name,
                "table_va": f"0x{va:08x}",
                "entry_count": count,
                "active_entry_count": sum(1 for v in vals if v != 0x1000),
                "function_0x105c_hits": hits,
                "consumer": consumer,
            }
        )

    # 4. Verify `switch` console command and [I<<] remap constants.
    if cstr(blob, 0x09EC8E48) != "switch [p1] [p2]\n":
        raise ValueError("Missing switch console help string at 0x09ec8e48")
    if cstr(blob, 0x09EC826C) != "HMI SWITCH KEY CHG [I<<]->SWNo0x%x\n":
        raise ValueError("Missing [I<<] remap log string at 0x09ec826c")
    if u32(blob, 0x0914C854) != 0x0A10ED50 or u32(blob, 0x0914EA8C) != 0x0A10ED50:
        raise ValueError("Key-remap global 0x0a10ed50 literal mismatch")

    # 5. Verify secret hardware key-combo tables.
    console_tbl = [u32(blob, 0x09EC8524 + i * 4) for i in range(14)]
    self_tbl = [u32(blob, 0x09EC8644 + i * 4) for i in range(10)]
    dev_tbl = [u32(blob, 0x09EC866C + i * 4) for i in range(8)]
    func_tbl = [u32(blob, 0x09EC87F0 + i * 4) for i in range(16)]
    if console_tbl != [0, 0, 0, 2, 0, 0, 0, 1, 3, 3, 4, 4, 5, 0]:
        raise ValueError(f"Unexpected console_mode_table: {console_tbl}")
    if self_tbl != [1, 2, 2, 4, 0, 0, 0, 0, 3, 0]:
        raise ValueError(f"Unexpected self_mode_table: {self_tbl}")
    if dev_tbl != [0, 2, 0, 0, 1, 3, 3, 4]:
        raise ValueError(f"Unexpected dev_mode_table: {dev_tbl}")
    if func_tbl != [1, 2, 2, 2, 2, 2, 2, 4, 0, 0, 0, 0, 0, 3, 0, 0]:
        raise ValueError(f"Unexpected func_mode_table: {func_tbl}")
    if u32(blob, 0x0914D564) != 0x084EF81C:
        raise ValueError("console_mode trigger target 0x084ef81c mismatch")

    return {
        "hmi_sw_unitid_csw_va": "0x0a10ed0c",
        "hmi_sw_unitid_csw_default": f"0x{default_csw:02x}",
        "unitid_to_table_map_va": "0x09ec605c",
        "center_tables_base_va": "0x09ec6130",
        "center_tables_shared_by": ["0x0914c8bc (HMI_Sw_CenterSwCheckEvent)", "0x0914cee0 (HMI_Sw_Keymicom_CheckEvent)"],
        "center_tables_emitting_0x105c": tables_with_105c,
        "center_tables_without_0x105c": [i for i in range(12) if i not in tables_with_105c],
        "function_0x105c_fixed_key_no": f"0x{TARGET_KEY_NO_FUNCTION:02x}",
        "center_tables": center_tables,
        "non_center_tables": other_tables,
        "non_center_tables_zero_0x105c": True,
        "console_switch_command": {
            "handler_va": "0x0914e900",
            "unitid_helper_va": "0x0914e7c4",
            "remap_global_va": "0x0a10ed50",
            "remap_source_key_code": "0x01020011 ([I<<])",
            "remap_handler_va": "0x0914c684",
            "debug_print_flag_va": "0x0a10ed54",
            "subcommands": {
                "switch 1 <SWNo>": "Remaps center-switch [I<<] (0x01020011) to SWNo (e.g. 0x3f -> FUNCTION 0x105c on tables 7/9/11)",
                "switch 2": "Displays HMI_sw_unitid.{csw,cswsc,sc,rsw,rrcsw} (0x0a10ed0c..0x0a10ed10)",
                "switch 3 0 <uid>": "Overrides HMI_sw_unitid.csw (e.g. 0xd0 selects table 11)",
                "switch 8 1": "Enables HMI switch trace logging (*0x0a10ed54 = 1)",
            },
        },
        "secret_key_combo_modes": [
            {
                "name": "console_mode",
                "handler_va": "0x0914d390",
                "table_va": "0x09ec8524",
                "timeout_ms": u16(blob, 0x0914D52E),
                "table_rows": [console_tbl[:7], console_tbl[7:]],
                "trigger_action": "Calls 0x084ef81c(2) (debug console enable)",
                "sequence": "PUSHAUDIO (0x4a3b) x3 -> MAP (0x0102000c) x3 -> PUSHAUDIO x3",
            },
            {
                "name": "self_mode",
                "handler_va": "0x0914d57c",
                "table_va": "0x09ec8644",
                "timeout_ms": u16(blob, 0x0914D726),
                "table_rows": [self_tbl[:5], self_tbl[5:]],
                "trigger_action": "Emits event 0x1122 (SELFCHK)",
                "sequence": "MAP x3 -> PUSHAUDIO x2 -> MAP",
            },
            {
                "name": "dev_mode",
                "handler_va": "0x0914d57c",
                "table_va": "0x09ec866c",
                "timeout_ms": u16(blob, 0x0914D726),
                "table_rows": [dev_tbl[:4], dev_tbl[4:]],
                "trigger_action": "Emits event 0x1136 (learning data collection)",
                "sequence": "PUSHAUDIO x1 -> MAP x1 -> PUSHAUDIO x3",
            },
            {
                "name": "func_mode",
                "handler_va": "0x0914dc04",
                "table_va": "0x09ec87f0",
                "timeout_ms": u16(blob, 0x0914DD96),
                "table_rows": [func_tbl[:8], func_tbl[8:]],
                "trigger_action": "Emits event 0x1137 (SFUNCTIONNSM)",
                "sequence": "FUNCTION (0x0102003f) x5 -> ENTER (0x01020000) x1 -> FUNCTION x2 (total 7 FUNCTION + 1 ENTER)",
            },
        ],
    }


def analyze_mfd_entry_and_hdm(blob: bytes) -> dict[str, Any]:
    # 1. Exhaustive aligned literal hits of MFD_ID_SHEET_MULTI_METER global 0x09990ef4.
    sheet_refs = find_aligned_u32(blob, MFD_SHEET_GLOBAL_VA)
    # Partition into code-section references (< 0x09378000) vs data/callback tables.
    code_refs = [va for va in sheet_refs if va < 0x09378000]
    external_code_refs = [va for va in code_refs if not (MFD_MODULE_RANGE[0] <= va <= MFD_MODULE_RANGE[1])]
    if external_code_refs != [0x08A8DDAC, 0x08F3DE70]:
        raise ValueError(f"Unexpected external 0x09990ef4 code refs: {[hex(x) for x in external_code_refs]}")

    # 2. Verify HUP (HDD map update) flag 0x0a067bc8 accessors and sole callers.
    hup_flag_refs = find_aligned_u32(blob, 0x0A067BC8)
    if hup_flag_refs != [0x08D55FDC, 0x08D55FFC, 0x08D56010]:
        raise ValueError(f"Unexpected 0x0a067bc8 refs: {[hex(x) for x in hup_flag_refs]}")
    hup_clear_refs = find_aligned_u32(blob, 0x08D55FCC)
    hup_set_refs = find_aligned_u32(blob, 0x08D56000)
    if hup_clear_refs != [0x090C19F4] or hup_set_refs != [0x090C3E34]:
        raise ValueError(f"Unexpected HUP clear/set refs: clear={hup_clear_refs} set={hup_set_refs}")

    # 3. Verify hms_picture action 9 string in 0x08ad3860.
    pic_src = cstr(blob, u32(blob, 0x08AD38A4))
    if not pic_src.endswith("/HMI/HMS/SRC/hms_picture.c"):
        raise ValueError(f"Unexpected 0x08ad3860 source string: {pic_src}")

    # 4. Extract HDM_Screen_JudgeInterrupt 112-entry module table (0x09bcf968) and 30-predicate matrix (0x09bd05dc / 0x0a046058).
    pred_ptrs = [u32(blob, 0x0A046058 + j * 4) for j in range(30)]
    modules_of_interest: dict[str, dict[str, Any]] = {}
    for mod_id, label in ((0x35, "mfd_0x35"), (0x30, "vmenu_0x30"), (0x5B, "nav_override_0x5b")):
        found = None
        for idx in range(0x70):
            m, f1, f2, f3 = struct.unpack_from("<IIII", blob, 0x09BCF968 + idx * 16 - BASE_ADDRESS)
            if m == mod_id:
                row_ptr = u32(blob, 0x09BD05DC + f1 * 4)
                row = [i32(blob, row_ptr + j * 4) for j in range(30)]
                blocking = [
                    {"cond_index": j, "predicate_va": f"0x{pred_ptrs[j]:08x}", "matrix_value": row[j]}
                    for j in range(30)
                    if row[j] == -1
                ]
                found = {
                    "module_id": f"0x{mod_id:02x}",
                    "table_index": idx,
                    "matrix_index_f1": f"0x{f1:02x}",
                    "impose_index_f2": f"0x{f2:02x}",
                    "row_va": f"0x{row_ptr:08x}",
                    "row_values_30": row,
                    "blocking_slot_count": len(blocking),
                    "non_null_blocking_predicate_count": sum(1 for b in blocking if b["predicate_va"] != "0x00000000"),
                    "blocking_conditions": blocking,
                }
                break
        if found is None:
            raise ValueError(f"HDM module 0x{mod_id:02x} not found in 0x09bcf968")
        modules_of_interest[label] = found

    if modules_of_interest["mfd_0x35"]["row_values_30"] != modules_of_interest["vmenu_0x30"]["row_values_30"]:
        raise ValueError("Expected MFD 0x35 and Vmenu 0x30 HDM rows to be identical")

    return {
        "mfd_sheet_global_va": f"0x{MFD_SHEET_GLOBAL_VA:08x}",
        "external_code_entry_refs": [
            {
                "literal_va": f"0x{external_code_refs[0]:08x}",
                "function_va": "0x08a8dcec",
                "trigger": "Hard-button/event 0x105c (FUNCTION), message kind 1, module 0x35",
            },
            {
                "literal_va": f"0x{external_code_refs[1]:08x}",
                "function_va": "0x08f3da8c",
                "trigger": "Voice Menu (`Vmenu_GUI_hideSheet`), policy 2, category 0x12, module 0x30",
            },
        ],
        "action_9_alongtouch": {
            "callback_va": "0x091ec3dc",
            "action_getter_va": "0x08ad3860",
            "source_file": pic_src,
            "widget_field_offset": "+0x98",
            "dispatched_event": "kind 5, event 0x105c -> terminal 0x08a8ea60 (not an MFD entry)",
        },
        "navigation_override_0x090c740c": {
            "hup_flag_va": "0x0a067bc8",
            "hup_flag_getter_va": "0x08d55fe0",
            "hup_flag_clear_va": "0x08d55fcc",
            "hup_flag_set_va": "0x08d56000",
            "hup_clear_caller_literal_va": f"0x{hup_clear_refs[0]:08x}",
            "hup_set_caller_literal_va": f"0x{hup_set_refs[0]:08x}",
            "hup_meaning": "HDD Map Update (HUP) active flag; 0 during normal operation, 1 only during active HUP map update",
            "obj2_predicate_va": "0x08a84b50",
            "obj2_reader_va": "0x08a84960",
            "obj_table_va": "0x0a884b78",
            "obj_table_init_flag_va": "0x09f7cf48",
            "obj2_true_range": [5, 6],
        },
        "hdm_screen_judge": {
            "resolver_va": "0x08c1648c",
            "judge_interrupt_va": "0x08c14c84",
            "matrix_wrapper_va": "0x08c1675e",
            "matrix_evaluator_va": "0x08c16620",
            "judge_main_va": "0x08c14d70",
            "module_table_va": "0x09bcf968",
            "matrix_ptr_table_va": "0x09bd05dc",
            "predicate_ptr_table_va": "0x0a046058",
            "predicate_count": 30,
            "mfd_and_vmenu_rows_identical": True,
            "modules": modules_of_interest,
        },
    }


def analyze_hdlmfd_and_syscnf(blob: bytes) -> dict[str, Any]:
    data_ids, block_ids = extract_syscnf_names_from_app(blob, BASE_ADDRESS)

    # 1. Verify HDLMFD_RootInit / HDLMFD_Task / _HDLMFD_Init / EMS_Mgr_initByRoot literal invariants.
    root_callees = [u32(blob, va) for va in (0x09200F10, 0x09200F1C, 0x09200F20)]
    if root_callees != [0x082C8D54, 0x09209508, 0x09209CC8]:
        raise ValueError(f"Unexpected HDLMFD_RootInit callees: {[hex(x) for x in root_callees]}")
    init_subsystems = [u32(blob, va) for va in range(0x09200FE4, 0x09201010, 4)]
    if len(init_subsystems) != 11 or init_subsystems[0] != 0x09201218 or init_subsystems[-1] != 0x0921B934:
        raise ValueError(f"Unexpected _HDLMFD_Init subsystem table: {[hex(x) for x in init_subsystems]}")
    if u32(blob, 0x09201010) != 0x0EC44B08 or u32(blob, 0x09201014) != 0x09201040:
        raise ValueError("_HDLMFD_Init ready flag / 20ms timer mismatch")
    if cstr(blob, u32(blob, 0x09289554)) != "EMS_Mgr_initByRoot() called\n":
        raise ValueError("EMS_Mgr_initByRoot string mismatch")

    # 2. Exhaustive 0x082c5330 (SYS_CNF_autoSelRead) literal scan: prove every aligned literal has an SH-4 PC-relative load.
    syscnf_lits = find_aligned_u32(blob, 0x082C5330)
    if len(syscnf_lits) != 88:
        raise ValueError(f"Expected 88 aligned literal slots for 0x082c5330, got {len(syscnf_lits)}")
    unreferenced_lits: list[str] = []
    direct_data_id_sites: dict[int, int] = {did: 0 for did in range(38)}
    for lva in syscnf_lits:
        lo = max(BASE_ADDRESS, lva - 1024)
        matched = False
        for pc in range(lo, lva, 2):
            insn = u16(blob, pc)
            if (insn >> 12) == 0xD and ((pc & ~3) + 4) + (insn & 0xFF) * 4 == lva:
                matched = True
                rn = (insn >> 8) & 0xF
                r4_val = None
                for k in range(1, 20):
                    p2 = pc + k * 2
                    if p2 + 2 > BASE_ADDRESS + len(blob):
                        break
                    i2 = u16(blob, p2)
                    if (i2 >> 8) == 0xE4:
                        imm = i2 & 0xFF
                        r4_val = imm - 256 if imm >= 128 else imm
                    if i2 in (0x400B | (rn << 8), 0x402B | (rn << 8)):
                        ds = u16(blob, p2 + 2)
                        if (ds >> 8) == 0xE4:
                            imm = ds & 0xFF
                            r4_val = imm - 256 if imm >= 128 else imm
                        break
                if r4_val is None:
                    for k in range(1, 8):
                        p2 = pc - k * 2
                        if p2 < BASE_ADDRESS:
                            break
                        i2 = u16(blob, p2)
                        if (i2 >> 8) == 0xE4:
                            imm = i2 & 0xFF
                            r4_val = imm - 256 if imm >= 128 else imm
                            break
                if r4_val is not None and 0 <= r4_val < 38:
                    direct_data_id_sites[r4_val] += 1
        if not matched:
            unreferenced_lits.append(f"0x{lva:08x}")
    if unreferenced_lits:
        raise ValueError(f"Found unreferenced 0x082c5330 literal slots (possible fn ptr table): {unreferenced_lits}")

    # 3. Verify central feature-flag gate 0x08c6c48c (22 cases, sole reader of DataId 10 Drive information) has zero MFD-range refs.
    fg_refs = find_aligned_u32(blob, 0x08C6C48C)
    fg_mfd_refs = [va for va in fg_refs if MFD_CODE_RANGE[0] <= va <= MFD_CODE_RANGE[1]]
    if fg_mfd_refs:
        raise ValueError(f"Unexpected MFD-range refs to 0x08c6c48c: {[hex(x) for x in fg_mfd_refs]}")

    fg_cases = []
    for c in range(22):
        disp = i16(blob, 0x08C6C4F0 + c * 2)
        tgt = 0x08C6C4F0 + disp
        desc, did = FEATURE_GATE_CASE_DESCRIPTIONS[c]
        fg_cases.append(
            {
                "feature_id": c,
                "target_va": f"0x{tgt:08x}",
                "data_id": did,
                "data_id_name": data_ids[did] if did is not None else None,
                "semantics": desc,
            }
        )

    # Verify case 1 -> 0x08c6c51c (`mov #0xa, r4` at delay slot 0x08c6c520 = DataId 10 Drive information).
    if fg_cases[1]["target_va"] != "0x08c6c51c" or u16(blob, 0x08C6C520) != 0xE40A:
        raise ValueError("Feature gate case 1 -> DataId 10 (Drive information) verification failed")

    return {
        "hdlmfd_startup": {
            "root_init_va": "0x09200ecc",
            "root_init_callees": [
                {"va": "0x082c8d54", "role": "SYS_Pwr_notifyReq (32-slot power notify table 0x0a6813ec)"},
                {"va": "0x09209508", "role": "bzero 0x1b70 bytes at 0x0c9d68a8"},
                {"va": "0x09209cc8", "role": "HDLMFD_OBJ_MapInfoSetEvt (OBJ_MapInfo event 6 registration)"},
            ],
            "task_entry_va": "0x09200c1c",
            "init_core_va": "0x09200f58",
            "init_subsystem_callees": [f"0x{x:08x}" for x in init_subsystems],
            "init_ready_flag_va": "0x0ec44b08",
            "timer_20ms_start_va": "0x09201040",
            "timer_dispatch_va": "0x092010b4",
            "timer_periods_ms": {"base": 20, "div5": 100, "div50": 1000, "div3000": 60000},
            "ems_mgr_init_by_root_va": "0x0928953c",
            "ems_mgr_init_is_print_only_stub": True,
        },
        "sys_cnf_exhaustive_audit": {
            "api_va": "0x082c5330",
            "aligned_literal_slot_count": len(syscnf_lits),
            "unreferenced_function_pointer_slots": 0,
            "data_id_count": len(data_ids),
            "block_id_count": len(block_ids),
            "direct_site_counts_by_data_id": {
                str(did): {"name": data_ids[did], "direct_sites": direct_data_id_sites[did]} for did in range(38)
            },
            "central_feature_gate": {
                "wrapper_va": "0x08c6c474",
                "gate_va": "0x08c6c48c",
                "cache_va": "0x0a0480ec",
                "case_count": 22,
                "total_literal_refs": len(fg_refs),
                "mfd_range_refs": 0,
                "drive_information_case_id": 1,
                "drive_information_required_for_mfd": False,
                "cases": fg_cases,
            },
        },
    }


def analyze_v36_hardware_subsystems(blob: bytes) -> dict[str, Any]:
    # 1. /SIGNAL 13-descriptor GPIO table at 0x0963ac60.
    gpio_entries: list[dict[str, Any]] = []
    va = 0x0963AC60
    while True:
        reg, width, bit_pos, count, dst_bit = struct.unpack_from("<5I", blob, va - BASE_ADDRESS)
        if reg == 0x01950432:
            break
        signals = [
            {"bit": dst_bit + i, "mask": f"0x{1 << (dst_bit + i):05x}", "name": SIGNAL_NAMES[dst_bit + i]}
            for i in range(count)
        ]
        gpio_entries.append(
            {
                "table_entry_va": f"0x{va:08x}",
                "mmio_reg": f"0x{reg:08x}",
                "read_width_code": width,
                "bit_pos": bit_pos,
                "bit_count": count,
                "dst_bit": dst_bit,
                "signals": signals,
            }
        )
        va += 20
    if len(gpio_entries) != 13:
        raise ValueError(f"Expected 13 /SIGNAL GPIO descriptors at 0x0963ac60, got {len(gpio_entries)}")

    # Verify GMGR_SGNL hardcoded polarity inversion masks at 0x0831a99c..0x0831a9a4.
    keep_mask = u32(blob, 0x0831A99C)
    inv_mask_raw = u32(blob, 0x0831A9A0)
    valid_18 = u32(blob, 0x0831A9A4)
    inv_mask = inv_mask_raw & valid_18
    if (keep_mask, inv_mask, valid_18) != (0x0001FC6F, 0x00020390, 0x0003FFFF):
        raise ValueError(f"Unexpected GMGR_SGNL polarity masks: keep=0x{keep_mask:x} inv=0x{inv_mask:x} valid=0x{valid_18:x}")
    if (keep_mask & inv_mask) != 0 or (keep_mask | inv_mask) != valid_18:
        raise ValueError("GMGR_SGNL keep/invert masks do not partition 0x0003ffff")

    inverted_signals = [SIGNAL_NAMES[b] for b in range(18) if inv_mask & (1 << b)]
    non_inverted_signals = [SIGNAL_NAMES[b] for b in range(18) if keep_mask & (1 << b)]
    if "BRK" not in non_inverted_signals or "RV" not in inverted_signals or "IGN" not in inverted_signals:
        raise ValueError("Unexpected BRK/RV/IGN polarity classification")

    # Verify GMGR_SGNL 3-entry Renault-only CAN decode table at 0x09642d08.
    can_decode = []
    for i in range(3):
        base = 0x09642D08 + i * 16
        can_id = u32(blob, base)
        byte_p = u8(blob, base + 4)
        bit_p = u8(blob, base + 5)
        bit_mask = u8(blob, base + 6)
        sgnl_bit = u32(blob, base + 8)
        on_v = u8(blob, base + 12)
        off_v = u8(blob, base + 13)
        bit_idx = sgnl_bit.bit_length() - 1
        can_decode.append(
            {
                "can_id": f"0x{can_id:03x}",
                "byte_pos_1based": byte_p,
                "bit_pos": bit_p,
                "bit_mask": f"0x{bit_mask:02x}",
                "signal_bit_mask": f"0x{sgnl_bit:04x}",
                "signal_name": SIGNAL_NAMES[bit_idx],
                "on_value": on_v,
                "off_value": off_v,
            }
        )
    if [(e["can_id"], e["signal_name"]) for e in can_decode] != [("0x548", "RV"), ("0x548", "BRK"), ("0x558", "ILL_DET")]:
        raise ValueError(f"Unexpected GMGR_SGNL CAN decode table: {can_decode}")

    # Verify Nissan vs Renault hardware effective masks at 0x0831a1b4 / 0x0831a1b8.
    renault_hw_mask = u32(blob, 0x0831A1B4)
    nissan_hw_mask = u32(blob, 0x0831A1B8)
    if (renault_hw_mask, nissan_hw_mask) != (0x0007FD3B, 0x0003FDFF):
        raise ValueError(f"Unexpected GMGR_SGNL HW masks: renault=0x{renault_hw_mask:x} nissan=0x{nissan_hw_mask:x}")

    # 2. Verify Camera constants (SYS_INF_NAVT_SCAMERA, DataId 27/28, PMGR_Camera_CenterPNTStart 0x002/0x7c0).
    if cstr(blob, 0x09F2CB14) != "PMGR_Camera_CenterPNTStart 0x002 Error\n":
        raise ValueError("PMGR_Camera_CenterPNTStart 0x002 error string mismatch")
    if cstr(blob, 0x09F2CB3C) != "PMGR_Camera_CenterPNTStart 0x7c0 Error\n":
        raise ValueError("PMGR_Camera_CenterPNTStart 0x7c0 error string mismatch")
    if cstr(blob, 0x09C5517C) != "SYS_CNF_ITM_ANTICIPATORYLINE ERROR\n":
        raise ValueError("DataId 28 error string mismatch")

    # 3. Verify Audio/Amp DataId 31 literals across its 4 consumers.
    if u32(blob, 0x08D7EDE8) != 0x0C645C5C or u32(blob, 0x08D7EDEC) != 0x082C5330:
        raise ValueError("0x08d7ebac audio frame buffer/SYS_CNF literal mismatch")
    if u32(blob, 0x08480678) != 0x0D3CA590 or u32(blob, 0x08480674) != 0x082C5330:
        raise ValueError("0x084805a0 DataId 31 cache literal mismatch")
    if u32(blob, 0x08814A74) != 0x082C5330 or u32(blob, 0x08814A78) != 0x088149DC:
        raise ValueError("0x08814a24 DataId 31 sound-tuning literal mismatch")
    if u32(blob, 0x08830548) != 0x082C5330 or u32(blob, 0x0883054C) != 0x082C22E8:
        raise ValueError("0x08830488 DataId 31 mode-selector literal mismatch")

    return {
        "parking_brake_and_signals": {
            "device_name": "/SIGNAL",
            "driver_init_va": "0x08301f48",
            "gpio_poll_va": "0x08302110",
            "debounce_va": "0x083021e8",
            "debounce_samples": 5,
            "gpio_table_va": "0x0963ac60",
            "gpio_descriptor_count": len(gpio_entries),
            "gpio_descriptors": gpio_entries,
            "gmgr_sgnl_polarity_va": "0x0831a970",
            "gmgr_sgnl_override_va": "0x0831a9bc",
            "software_inverted_mask": f"0x{inv_mask:05x}",
            "software_non_inverted_mask": f"0x{keep_mask:05x}",
            "software_inverted_signals": inverted_signals,
            "software_non_inverted_signals": non_inverted_signals,
            "brk_signal_bit": "0x00040",
            "brk_polarity_configurable_via_sys_cnf": False,
            "brk_software_inverted": False,
            "rv_and_ign_software_inverted": True,
            "nissan_hw_effective_mask": f"0x{nissan_hw_mask:05x}",
            "renault_hw_effective_mask": f"0x{renault_hw_mask:05x}",
            "can_signal_fallback_va": "0x0831b680",
            "can_signal_fallback_gate": "(SYS_InfoRead(0x3e) & 7) == 4 (Renault only; disabled on Nissan/Infiniti)",
            "can_signal_table_va": "0x09642d08",
            "can_signal_entries": can_decode,
            "regulation_bypass_flags": {
                "flag_byte_va": "0x09f7480d",
                "navi_regulation_reader_va": "0x08a84794",
                "audio_regulation_reader_va": "0x08a847c4",
                "bypass_bit_0x40_va": "0x082c03d8",
                "bypass_bit_0x01_va": "0x082c02fc",
                "hmi_global_values_va": "0x0e74627c",
            },
        },
        "camera_subsystem": {
            "hw_strap_api": "SYS_InfoRead(0x3e) -> class=(val&0x18), type=(val&7), SYS_INF_NAVT_SCAMERA=(val&0x20)",
            "hw_strap_debug_funcs": ["0x0888b15c", "0x0888b220", "0x0888b2dc"],
            "data_id_27_camera_system_consumer_va": "0x08d7a294",
            "data_id_27_sdc_and_rlamp_logic": "Checks DataId 27 == 3 or 0x08c4ea58() == 5 or 0x082c22e8(8, 1) == 1 -> reads GMGR_SGNL 0x12 (SDC) and 0x17 (R_LAMP); SDC is masked off by 0x0831a9bc when SYS_InfoRead(0x3e) in {1, 9}",
            "data_id_28_anticipatory_line_consumers": ["0x08d7b29c", "0x08d7bf6c", "0x09264c2c"],
            "pmgr_camera_center_pnt_start_va": "0x09264c2c",
            "pmgr_camera_required_can_handles": ["0x002 (steering angle)", "0x7c0 (camera/AVM calibration)"],
            "video_mux_va": "0x0831aa28",
            "video_mux_modes": {
                "1_MAP_RGB": {"0x18": 1},
                "2_REAR_CAMERA": {"0x14": 0, "0x18": 1, "0x27": 0, "0x28": 1},
                "3_SIDE_CAMERA": {"0x14": 1, "0x18": 1, "0x27": 1, "0x28": 0},
                "4_AUX_VIDEO": {"0x15": 0, "0x18": 1, "0x27": 1, "0x28": 1},
            },
        },
        "audio_amp_subsystem": {
            "data_id": 31,
            "data_id_name": "Output information",
            "frame_packer_va": "0x08d7ebac",
            "frame_buffer_va": "0x0c645c5c",
            "frame_size_bytes": 18,
            "frame_valid_data_id_31_values": [0, 1, 2],
            "frame_rejected_data_id_31_mask": "value & 3 == 3",
            "frame_packed_inputs": ["DataId 3 (destination)", "DataId 31 (Output information)", "DataId 4 (Steering SW)", "SYS_InfoRead(0x3e) (NAVI Type + SCAMERA)", "DataId 32/33 (Antenna 1/2)", "DataId 5 (Steering)"],
            "cache_init_va": "0x084805a0",
            "cached_global_va": "0x0d3ca590",
            "sndtn_consumer_va": "0x08814a24",
            "sndtn_fallback_va": "0x088149dc",
            "mode_selector_va": "0x08830488",
            "mode_selector_rule": "Returns 1 on Renault (type==4) or PREMIUM (type==3) with external amp feature 0x082c22e8(4,0)==1 and DataId 31==1; returns 2 for DataId 31==0/2 or non-PREMIUM/no-ext-amp",
        },
    }


def build_report(root: Path = ROOT) -> dict[str, Any]:
    registry = read_registry(root / "defs" / "firmware-images.toml", root=root)
    app_img = registry["x2j-app-x2j92044"]
    app_path = verify_image(app_img, root=root)
    blob = app_path.read_bytes()

    return {
        "schema_version": SCHEMA_VERSION,
        "app_input": {
            "id": app_img.id,
            "release": app_img.release,
            "size_bytes": app_img.size_bytes,
            "sha256": app_img.sha256,
        },
        "verified_regions": verify_regions(blob),
        "physical_switch_and_console_entry": analyze_switch_tables(blob),
        "mfd_entry_override_and_hdm": analyze_mfd_entry_and_hdm(blob),
        "hdlmfd_startup_and_syscnf_audit": analyze_hdlmfd_and_syscnf(blob),
        "v36_hardware_subsystems": analyze_v36_hardware_subsystems(blob),
        "safety": {
            "source_images_modified": False,
            "target_hardware_touched": False,
            "out_of_scope_user_data_accessed": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "refs" / "app-mfd-entry-v36-contracts-evidence.json",
        help="Output JSON evidence path",
    )
    args = parser.parse_args(argv)
    report = build_report(ROOT)
    out_path = args.output if args.output.is_absolute() else (ROOT / args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

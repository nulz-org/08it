"""MFD entry paths, HDM interrupt matrix, HDLMFD startup, and SYS_CNF audit."""

from __future__ import annotations

import struct
from typing import Any

from tools._app_mfd_entry_v36_contracts.common import (
    BASE_ADDRESS,
    FEATURE_GATE_CASE_DESCRIPTIONS,
    MFD_CODE_RANGE,
    MFD_MODULE_RANGE,
    MFD_SHEET_GLOBAL_VA,
    cstr,
    find_aligned_u32,
    i16,
    i32,
    u16,
    u32,
)
from tools.cnftbl_decoder import extract_syscnf_names_from_app


def analyze_mfd_entry_and_hdm(blob: bytes) -> dict[str, Any]:
    sheet_refs = find_aligned_u32(blob, MFD_SHEET_GLOBAL_VA)
    code_refs = [va for va in sheet_refs if va < 0x09378000]
    external_code_refs = [
        va for va in code_refs if not (MFD_MODULE_RANGE[0] <= va <= MFD_MODULE_RANGE[1])
    ]
    if external_code_refs != [0x08A8DDAC, 0x08F3DE70]:
        raise ValueError(
            f"Unexpected external 0x09990ef4 code refs: {[hex(x) for x in external_code_refs]}"
        )

    hup_flag_refs = find_aligned_u32(blob, 0x0A067BC8)
    if hup_flag_refs != [0x08D55FDC, 0x08D55FFC, 0x08D56010]:
        raise ValueError(
            f"Unexpected 0x0a067bc8 refs: {[hex(x) for x in hup_flag_refs]}"
        )
    hup_clear_refs = find_aligned_u32(blob, 0x08D55FCC)
    hup_set_refs = find_aligned_u32(blob, 0x08D56000)
    if hup_clear_refs != [0x090C19F4] or hup_set_refs != [0x090C3E34]:
        raise ValueError(
            f"Unexpected HUP clear/set refs: clear={hup_clear_refs} set={hup_set_refs}"
        )

    pic_src = cstr(blob, u32(blob, 0x08AD38A4))
    if not pic_src.endswith("/HMI/HMS/SRC/hms_picture.c"):
        raise ValueError(f"Unexpected 0x08ad3860 source string: {pic_src}")

    pred_ptrs = [u32(blob, 0x0A046058 + j * 4) for j in range(30)]
    modules_of_interest: dict[str, dict[str, Any]] = {}
    for mod_id, label in (
        (0x35, "mfd_0x35"),
        (0x30, "vmenu_0x30"),
        (0x5B, "nav_override_0x5b"),
    ):
        found = None
        for idx in range(0x70):
            m, f1, f2, _f3 = struct.unpack_from(
                "<IIII", blob, 0x09BCF968 + idx * 16 - BASE_ADDRESS
            )
            if m == mod_id:
                row_ptr = u32(blob, 0x09BD05DC + f1 * 4)
                row = [i32(blob, row_ptr + j * 4) for j in range(30)]
                blocking = [
                    {
                        "cond_index": j,
                        "predicate_va": f"0x{pred_ptrs[j]:08x}",
                        "matrix_value": row[j],
                    }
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
                    "non_null_blocking_predicate_count": sum(
                        1 for b in blocking if b["predicate_va"] != "0x00000000"
                    ),
                    "blocking_conditions": blocking,
                }
                break
        if found is None:
            raise ValueError(f"HDM module 0x{mod_id:02x} not found in 0x09bcf968")
        modules_of_interest[label] = found

    if (
        modules_of_interest["mfd_0x35"]["row_values_30"]
        != modules_of_interest["vmenu_0x30"]["row_values_30"]
    ):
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


def _signed_imm8(instruction: int) -> int:
    imm = instruction & 0xFF
    return imm - 256 if imm >= 128 else imm


def _infer_r4_argument(blob: bytes, pc: int, rn: int) -> int | None:
    r4_val: int | None = None
    blob_end = BASE_ADDRESS + len(blob)
    for k in range(1, 20):
        p2 = pc + k * 2
        if p2 + 2 > blob_end:
            break
        i2 = u16(blob, p2)
        if (i2 >> 8) == 0xE4:
            r4_val = _signed_imm8(i2)
        if i2 in (0x400B | (rn << 8), 0x402B | (rn << 8)):
            ds = u16(blob, p2 + 2)
            if (ds >> 8) == 0xE4:
                r4_val = _signed_imm8(ds)
            break
    if r4_val is not None:
        return r4_val
    for k in range(1, 8):
        p2 = pc - k * 2
        if p2 < BASE_ADDRESS:
            break
        i2 = u16(blob, p2)
        if (i2 >> 8) == 0xE4:
            return _signed_imm8(i2)
    return None


def _scan_syscnf_literal_sites(blob: bytes) -> tuple[list[int], dict[int, int]]:
    syscnf_lits = find_aligned_u32(blob, 0x082C5330)
    if len(syscnf_lits) != 88:
        raise ValueError(
            f"Expected 88 aligned literal slots for 0x082c5330, got {len(syscnf_lits)}"
        )
    unreferenced_lits: list[str] = []
    direct_data_id_sites: dict[int, int] = dict.fromkeys(range(38), 0)
    for lva in syscnf_lits:
        lo = max(BASE_ADDRESS, lva - 1024)
        matched = False
        for pc in range(lo, lva, 2):
            insn = u16(blob, pc)
            if (insn >> 12) == 0xD and ((pc & ~3) + 4) + (insn & 0xFF) * 4 == lva:
                matched = True
                r4_val = _infer_r4_argument(blob, pc, (insn >> 8) & 0xF)
                if r4_val is not None and 0 <= r4_val < 38:
                    direct_data_id_sites[r4_val] += 1
        if not matched:
            unreferenced_lits.append(f"0x{lva:08x}")
    if unreferenced_lits:
        raise ValueError(
            f"Found unreferenced 0x082c5330 literal slots (possible fn ptr table): {unreferenced_lits}"
        )
    return syscnf_lits, direct_data_id_sites


def _verify_feature_gate(
    blob: bytes,
    data_ids: dict[int, str],
) -> tuple[list[int], list[dict[str, Any]]]:
    fg_refs = find_aligned_u32(blob, 0x08C6C48C)
    fg_mfd_refs = [va for va in fg_refs if MFD_CODE_RANGE[0] <= va <= MFD_CODE_RANGE[1]]
    if fg_mfd_refs:
        raise ValueError(
            f"Unexpected MFD-range refs to 0x08c6c48c: {[hex(x) for x in fg_mfd_refs]}"
        )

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

    if fg_cases[1]["target_va"] != "0x08c6c51c" or u16(blob, 0x08C6C520) != 0xE40A:
        raise ValueError(
            "Feature gate case 1 -> DataId 10 (Drive information) verification failed"
        )
    return fg_refs, fg_cases


def analyze_hdlmfd_and_syscnf(blob: bytes) -> dict[str, Any]:
    data_ids, block_ids = extract_syscnf_names_from_app(blob, BASE_ADDRESS)

    root_callees = [u32(blob, va) for va in (0x09200F10, 0x09200F1C, 0x09200F20)]
    if root_callees != [0x082C8D54, 0x09209508, 0x09209CC8]:
        raise ValueError(
            f"Unexpected HDLMFD_RootInit callees: {[hex(x) for x in root_callees]}"
        )
    init_subsystems = [u32(blob, va) for va in range(0x09200FE4, 0x09201010, 4)]
    if (
        len(init_subsystems) != 11
        or init_subsystems[0] != 0x09201218
        or init_subsystems[-1] != 0x0921B934
    ):
        raise ValueError(
            f"Unexpected _HDLMFD_Init subsystem table: {[hex(x) for x in init_subsystems]}"
        )
    if u32(blob, 0x09201010) != 0x0EC44B08 or u32(blob, 0x09201014) != 0x09201040:
        raise ValueError("_HDLMFD_Init ready flag / 20ms timer mismatch")
    if cstr(blob, u32(blob, 0x09289554)) != "EMS_Mgr_initByRoot() called\n":
        raise ValueError("EMS_Mgr_initByRoot string mismatch")

    syscnf_lits, direct_data_id_sites = _scan_syscnf_literal_sites(blob)
    fg_refs, fg_cases = _verify_feature_gate(blob, data_ids)

    return {
        "hdlmfd_startup": {
            "root_init_va": "0x09200ecc",
            "root_init_callees": [
                {
                    "va": "0x082c8d54",
                    "role": "SYS_Pwr_notifyReq (32-slot power notify table 0x0a6813ec)",
                },
                {"va": "0x09209508", "role": "bzero 0x1b70 bytes at 0x0c9d68a8"},
                {
                    "va": "0x09209cc8",
                    "role": "HDLMFD_OBJ_MapInfoSetEvt (OBJ_MapInfo event 6 registration)",
                },
            ],
            "task_entry_va": "0x09200c1c",
            "init_core_va": "0x09200f58",
            "init_subsystem_callees": [f"0x{x:08x}" for x in init_subsystems],
            "init_ready_flag_va": "0x0ec44b08",
            "timer_20ms_start_va": "0x09201040",
            "timer_dispatch_va": "0x092010b4",
            "timer_periods_ms": {
                "base": 20,
                "div5": 100,
                "div50": 1000,
                "div3000": 60000,
            },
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
                str(did): {
                    "name": data_ids[did],
                    "direct_sites": direct_data_id_sites[did],
                }
                for did in range(38)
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

"""Physical switch table, console command, and secret key-combo verification."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_entry_v36_contracts.common import (
    TARGET_EVENT_FUNCTION,
    TARGET_KEY_NO_FUNCTION,
    cstr,
    u8,
    u16,
    u32,
)

OTHER_TABLE_SPECS = (
    (
        "rotary_sw_4x31",
        0x09EC5E6C,
        4 * 31,
        "0x0914c8bc (r3==0x0201 -> HMI_Ac_procSwitch)",
    ),
    ("center_sub_0x0202_8", 0x09EC73F0, 8, "0x0914c8bc (r3==0x0202)"),
    ("rear_sw_0x0100_15", 0x09EC7410, 15, "0x0914cc68 (r3==0x0100)"),
    (
        "rear_ac_0x0101_8",
        0x09EC744C,
        8,
        "0x0914cc68 (r3==0x0101 -> HMI_Ac_procSwitch)",
    ),
    ("ir_remote_0x639c_256", 0x09EC746C, 256, "0x0914cd7c (r3==0x639c)"),
    (
        "front_remote_256",
        0x09EC786C,
        256,
        "0x0914ce30 (HMI_Sw_FrontRemoteCheckEvent)",
    ),
    (
        "center_alt_dev_70",
        0x09EC7C6C,
        70,
        "0x0914c8bc (r3==0x0200, r2!=0x01000000)",
    ),
    ("steering_sw_25", 0x09EC80A4, 25, "0x0914cb50 (HMI_Sw_StrSwCheckEvent)"),
)


def _decode_center_tables(blob: bytes) -> tuple[list[dict[str, Any]], list[int]]:
    csw_map: dict[int, list[str]] = {i: [] for i in range(12)}
    for uid in range(0xD1):
        tbl_idx = u8(blob, 0x09EC605C + uid)
        if tbl_idx == 0xFF:
            continue
        if tbl_idx >= 12:
            raise ValueError(
                f"Unexpected center-switch table index {tbl_idx} for unit_id 0x{uid:02x}"
            )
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
        raise ValueError(
            f"Expected 0x105c only in center tables [7, 9, 11], got {tables_with_105c}"
        )
    for idx in tables_with_105c:
        if center_tables[idx]["function_0x105c_key_indices"] != [
            TARGET_KEY_NO_FUNCTION
        ]:
            raise ValueError(f"Expected 0x105c only at key 0x3f in table {idx}")
    return center_tables, tables_with_105c


def _decode_non_center_tables(blob: bytes) -> list[dict[str, Any]]:
    other_tables: list[dict[str, Any]] = []
    for name, va, count, consumer in OTHER_TABLE_SPECS:
        vals = [u32(blob, va + i * 4) for i in range(count)]
        hits = [i for i, v in enumerate(vals) if v == TARGET_EVENT_FUNCTION]
        if hits:
            raise ValueError(
                f"Unexpected 0x105c hit in non-center table {name}: {hits}"
            )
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
    return other_tables


def _verify_console_and_combo_tables(blob: bytes) -> list[dict[str, Any]]:
    if cstr(blob, 0x09EC8E48) != "switch [p1] [p2]\n":
        raise ValueError("Missing switch console help string at 0x09ec8e48")
    if cstr(blob, 0x09EC826C) != "HMI SWITCH KEY CHG [I<<]->SWNo0x%x\n":
        raise ValueError("Missing [I<<] remap log string at 0x09ec826c")
    if u32(blob, 0x0914C854) != 0x0A10ED50 or u32(blob, 0x0914EA8C) != 0x0A10ED50:
        raise ValueError("Key-remap global 0x0a10ed50 literal mismatch")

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

    return [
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
    ]


def analyze_switch_tables(blob: bytes) -> dict[str, Any]:
    default_csw = u8(blob, 0x0A10ED0C)
    if default_csw != 0xD0:
        raise ValueError(
            f"Expected default HMI_sw_unitid.csw == 0xd0, got 0x{default_csw:02x}"
        )

    center_tables, tables_with_105c = _decode_center_tables(blob)
    other_tables = _decode_non_center_tables(blob)
    secret_modes = _verify_console_and_combo_tables(blob)

    return {
        "hmi_sw_unitid_csw_va": "0x0a10ed0c",
        "hmi_sw_unitid_csw_default": f"0x{default_csw:02x}",
        "unitid_to_table_map_va": "0x09ec605c",
        "center_tables_base_va": "0x09ec6130",
        "center_tables_shared_by": [
            "0x0914c8bc (HMI_Sw_CenterSwCheckEvent)",
            "0x0914cee0 (HMI_Sw_Keymicom_CheckEvent)",
        ],
        "center_tables_emitting_0x105c": tables_with_105c,
        "center_tables_without_0x105c": [
            i for i in range(12) if i not in tables_with_105c
        ],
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
        "secret_key_combo_modes": secret_modes,
    }

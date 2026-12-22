"""SYS_CNF table layout, auto-select read, and read-only console path verification."""

from __future__ import annotations

from typing import Any

from tools._app_config_selection.specs import (
    CONFIG_ITEM_COUNT,
    CONFIG_METADATA_BASE,
    SYS_CNF_AUTO_SELECT_READ,
    switch_case_target,
)
from tools.app_image import AddressMap, AppImageError, hex32
from tools.app_mfd_activation import (
    code_record,
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_pc_long_load,
)


def verify_table_layout(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expect_u16(data, mapping, 0x082C4FB8, 0xE125, "maximum configuration data ID")
    expect_u16(data, mapping, 0x082C4FBA, 0x3516, "configuration data ID check")
    expect_u16(data, mapping, 0x082C4FD0, 0xE20C, "metadata record size")
    expect_u32(data, mapping, 0x082C4FEC, CONFIG_METADATA_BASE, "metadata base")

    marker = expect_c_string(
        data,
        mapping,
        0x096251E0,
        "CMPL",
        "configuration completion marker",
    )
    expect_u32(data, mapping, 0x082C599C, 0x096251E0, "marker pointer")
    default_marker = expect_u32(
        data,
        mapping,
        0x082C59A0,
        0x0A680168,
        "DefaultTable marker pointer",
    )
    config_marker = expect_u32(
        data,
        mapping,
        0x082C59A4,
        0x0A680944,
        "ConfigTable marker pointer",
    )

    vehicle_record = CONFIG_METADATA_BASE + 12
    vehicle_size = expect_u32(
        data,
        mapping,
        vehicle_record,
        2,
        "Vehicle type item size",
    )
    default_address = expect_u32(
        data,
        mapping,
        vehicle_record + 4,
        0x0A68018A,
        "DefaultTable Vehicle type address",
    )
    config_address = expect_u32(
        data,
        mapping,
        vehicle_record + 8,
        0x0A680966,
        "ConfigTable Vehicle type address",
    )

    return {
        "metadata_base": hex32(CONFIG_METADATA_BASE),
        "item_count": CONFIG_ITEM_COUNT,
        "highest_data_id": 37,
        "record_size_bytes": 12,
        "validity_marker": marker,
        "tables": [
            {
                "id": 0,
                "name": "DefaultTable",
                "marker_address": hex32(default_marker),
                "busy_or_lock_global": "0x0a681128",
            },
            {
                "id": 1,
                "name": "ConfigTable",
                "marker_address": hex32(config_marker),
                "busy_or_lock_global": "0x0a68112c",
            },
        ],
        "vehicle_type_item": {
            "data_id": 1,
            "size_bytes": vehicle_size,
            "default_table_address": hex32(default_address),
            "config_table_address": hex32(config_address),
        },
    }


def verify_auto_select_read(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expect_u32(data, mapping, 0x082C53DC, 0x082C4FAC, "read argument validator")
    expect_u32(data, mapping, 0x082C53E0, 0x082C5928, "table validity checker")
    expect_u32(data, mapping, 0x082C53E4, 0x0A681128, "DefaultTable lock global")
    expect_u32(data, mapping, 0x082C53E8, 0x0A68112C, "ConfigTable lock global")
    expect_u32(data, mapping, 0x082C53EC, 0x082C503E, "specific-table reader")
    expect_u32(data, mapping, 0x082C53F0, 0x09338280, "zero-fill target")

    expect_u16(data, mapping, 0x082C5348, 0xE400, "validation table argument")
    expect_u16(data, mapping, 0x082C535E, 0xE400, "DefaultTable validity argument")
    expect_u16(data, mapping, 0x082C536E, 0x6403, "ConfigTable validity argument")
    expect_u16(data, mapping, 0x082C537C, 0x6403, "ConfigTable read argument")
    expect_u16(data, mapping, 0x082C538E, 0xE400, "fallback DefaultTable argument")
    expect_u16(data, mapping, 0x082C539E, 0xE400, "direct DefaultTable argument")

    return {
        "function": code_record(data, mapping, SYS_CNF_AUTO_SELECT_READ, 170),
        "selection_order": [
            "Validate the request against the shared SYS_CNF metadata.",
            "Require a valid and available DefaultTable.",
            "Prefer a valid and available ConfigTable.",
            "Fall back to DefaultTable if ConfigTable is unavailable or its read fails.",
        ],
        "zero_fill_behavior": (
            "The output is zero-filled when the required DefaultTable is unavailable; "
            "a failed DefaultTable read is also followed by zero-fill."
        ),
        "effective_vehicle_type_source": (
            "ConfigTable data ID 1 when valid and readable, otherwise "
            "DefaultTable data ID 1."
        ),
    }


def verify_read_only_console_paths(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    helps = [
        expect_c_string(
            data,
            mapping,
            0x096253CC,
            "      ActionCommand        = 'sys 2 1 Table DataId'\n",
            "SYS_CNF_read help",
        ),
        expect_c_string(
            data,
            mapping,
            0x09625548,
            "      ActionCommand        = 'sys 2 3 Table'\n",
            "SYS_CNF_allRead help",
        ),
        expect_c_string(
            data,
            mapping,
            0x096255F0,
            "      ActionCommand        = 'sys 2 4 DataId'\n",
            "SYS_CNF_autoSelRead help",
        ),
        expect_c_string(
            data,
            mapping,
            0x0962577C,
            "      ActionCommand        = 'sys 2 6'\n",
            "SYS_CNF_autoSelAllRead help",
        ),
    ]
    vehicle_help = expect_c_string(
        data,
        mapping,
        0x09625B98,
        "       1  = Vehicle type\n",
        "Vehicle type data ID help",
    )

    switch_base = 0x082C662C
    cases = [
        switch_case_target(data, mapping, switch_base, item) for item in (1, 3, 4, 6)
    ]
    expected_targets = {
        1: "0x082c66f2",
        3: "0x082c69b4",
        4: "0x082c69c8",
        6: "0x082c6c54",
    }
    for record in cases:
        if record["target"] != expected_targets[record["case"]]:
            raise AppImageError(
                f"configuration command case {record['case']} target mismatch"
            )

    auto_read_call = verify_pc_long_load(
        data,
        mapping,
        0x082C6B80,
        1,
        0x082C6C2C,
        SYS_CNF_AUTO_SELECT_READ,
        "scalar auto-select read target",
    )
    expect_u16(data, mapping, 0x082C6B70, 0x9150, "scalar read buffer offset load")
    scalar_buffer_offset = expect_u16(
        data,
        mapping,
        0x082C6C14,
        0x07B8,
        "scalar read buffer offset",
    )
    scalar_output = expect_c_string(
        data,
        mapping,
        0x09625228,
        "Read Item = %x\n",
        "scalar read output format",
    )

    return {
        "help_contracts": helps,
        "vehicle_type_help": vehicle_help,
        "handler_address": "0x082c65f8",
        "switch_cases": cases,
        "effective_vehicle_type_read": {
            "command": "sys 2 4 1",
            "case": 4,
            "case_target": "0x082c69c8",
            "call": auto_read_call,
            "data_id": 1,
            "buffer_stack_offset": scalar_buffer_offset,
            "output_format": scalar_output,
        },
        "baseline_command_candidates": [
            {
                "command": "sys 2 1 0 1",
                "purpose": "read DefaultTable Vehicle type",
            },
            {
                "command": "sys 2 1 1 1",
                "purpose": "read ConfigTable Vehicle type",
            },
            {
                "command": "sys 2 3 0",
                "purpose": "read all DefaultTable items",
            },
            {
                "command": "sys 2 3 1",
                "purpose": "read all ConfigTable items",
            },
            {
                "command": "sys 2 4 1",
                "purpose": "read the effective Vehicle type",
            },
            {
                "command": "sys 2 6",
                "purpose": "read all effective auto-selected items",
            },
        ],
        "execution_boundary": (
            "These are statically verified command candidates. No console "
            "session or hardware command was executed."
        ),
    }

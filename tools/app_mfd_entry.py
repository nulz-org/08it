#!/usr/bin/env python3
"""Verify the APP.BIN software entry path to the main MFD sheet."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from .app_mfd_activation import (
        expect_c_string,
        expect_u16,
        expect_u32,
        verify_pc_long_load,
        verify_pc_word_load,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from app_mfd_activation import (
        expect_c_string,
        expect_u16,
        expect_u32,
        verify_pc_long_load,
        verify_pc_word_load,
    )


SCHEMA_VERSION = 2

FUNCTION_EVENT = 0x105C
CONSOLE_EVENT_HELPER = 0x091E0FA8
MAIN_UI_DISPATCHER = 0x08A8D5A8
MAIN_MFD_SELECTOR = 0x08A8DCEC
MFD_SHEET_RESOLVER = 0x08C1648C
MFD_SHEET_GLOBAL = 0x09990EF4
MFD_SHEET_RESOURCE_ID = 0x01A02711
MFD_MODULE_ID = 0x35

GTR_NON_HEV_PREDICATE = 0x08A841F0
GTR_ELIGIBILITY_FLAG = 0x0A01CADC
INFO_FILTER = 0x08EE489C
INFO_KIND_DISPATCHER = 0x08EE3E10
INFO_KIND7_SHEET_GLOBAL = 0x099D5B58
INFO_KIND7_RESOURCE_ID = 0x01A011D3
RESOURCE_OPEN = 0x08AAAF8C


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class ResourceSpec:
    identifier: str
    string_address: int
    global_address: int
    resource_id: int


@dataclass(frozen=True)
class ConsoleEventSpec:
    parameter: int
    name: str
    case_address: int
    event_load_address: int
    event_literal_address: int
    event: int


REGIONS = (
    RegionSpec(
        "console_event_switch",
        0x091E127E,
        114,
        "d2bd5781fde5f441ed2d5a66318c0aefa15976c7a5ef4601a8cd609c447e19d5",
    ),
    RegionSpec(
        "console_event_message_builder",
        CONSOLE_EVENT_HELPER,
        108,
        "788fdd41f1b8435c814221f458b53b7c7b8c924e6f7861692d9796113e47a222",
    ),
    RegionSpec(
        "main_dispatcher_kind_switch",
        MAIN_UI_DISPATCHER,
        76,
        "73f81450877fb85058c2627f28e6b6dd7fb3b73473f96dd09deaf79470fba6eb",
    ),
    RegionSpec(
        "main_dispatcher_function_event_branch",
        0x08A8D760,
        50,
        "75daab1fe63a87843bfa53cbabb08aecb40f6c22ec03bf9a83544d88a44aa037",
    ),
    RegionSpec(
        "main_mfd_sheet_selector",
        MAIN_MFD_SELECTOR,
        208,
        "8e4c2e71c5bbed55c514e5213941e8ed00dac10b4d80056e9dc7e6d894822d97",
    ),
    RegionSpec(
        "navigation_override_selector",
        0x090C740C,
        84,
        "02a2fafbd37a6df112949eecd9080803609151f1b94ffd7399a07bfb550abc9a",
    ),
    RegionSpec(
        "hmi_function_event_sender",
        0x091EC3DC,
        436,
        "62f479474d6091cc80b8489cfb7b511cc3d89886a71bc0be62b6947cee5811ce",
    ),
    RegionSpec(
        "main_dispatcher_kind5_table",
        0x08A8E68E,
        662,
        "58912ce20ea0e3ddfcd6dbbd6fb74396e3557517bc6eacb9468def97fe6b7195",
    ),
    RegionSpec(
        "info_filter_call_sites",
        0x08EE45A0,
        216,
        "1be08f32f187c87fe7f0195469ffb2c05084a04f6c67086a457b153749208ac8",
    ),
    RegionSpec(
        "info_kind_dispatcher",
        INFO_KIND_DISPATCHER,
        452,
        "f766027f40fecf905b765621da43100ebfac6f76d60d76befdbb1adf19eca190",
    ),
    RegionSpec(
        "info_kind7_filter",
        0x08EE4946,
        26,
        "e25f4caedba396490b408ea16cbec7dda882988c518a32b3082d8349db400067",
    ),
    RegionSpec(
        "info_resource_callbacks",
        0x09F44FE0,
        96,
        "c887ef0fe00ca01dfefa61c9a07462e3d9b435bcbaafffed45dd92f733fdab90",
    ),
    RegionSpec(
        "gt_text_input_selector",
        0x08B01FBC,
        362,
        "e0df869d1beab8c9f5a65b5ecded261f74552638670b9273f9d9bfd496674d42",
    ),
    RegionSpec(
        "gt_route_selector",
        0x08B02184,
        388,
        "32735defe18dc44d9e6bba9d6a47540276098d3778d9ed6f4f6315028be4a214",
    ),
    RegionSpec(
        "gt_text_mapping_selector",
        0x08B02308,
        820,
        "9f806ef9b5757906c4c17189f00973c3b8386d3ca49b404e0e91c1cdb62b4a64",
    ),
    RegionSpec(
        "gt_mapping_tables",
        0x098F0848,
        396,
        "35efd4974270fb28ef4e275ce237373b8bc5db208e7f3e0eb98d1333ab76931f",
    ),
)


CONSOLE_EVENTS = (
    ConsoleEventSpec(0, "FUNCTION", 0x091E1294, 0x091E1296, 0x091E1406, 0x105C),
    ConsoleEventSpec(1, "STARTSTOP", 0x091E12A0, 0x091E12A2, 0x091E1408, 0x10A8),
    ConsoleEventSpec(2, "MARKER", 0x091E12AC, 0x091E12AE, 0x091E140A, 0x10A6),
    ConsoleEventSpec(3, "SELFCHK", 0x091E12B8, 0x091E12BA, 0x091E140C, 0x1122),
    ConsoleEventSpec(4, "FUNCTIONCHK", 0x091E12C4, 0x091E12C6, 0x091E140E, 0x1134),
    ConsoleEventSpec(5, "PRE1", 0x091E12D0, 0x091E12D2, 0x091E1410, 0x1007),
    ConsoleEventSpec(6, "SFUNCTIONNSM", 0x091E12DC, 0x091E12DE, 0x091E1412, 0x1137),
)


GT_TEXT_INPUT_RESOURCES = (
    ResourceSpec("SMNU_ID_BUTTON_INPUT", 0x099BEA4D, 0x099D4D1C, 0x01700FC3),
    ResourceSpec("SMNU_ID_BUTTON_DELETE", 0x099BEA62, 0x099D4D20, 0x01700FC4),
    ResourceSpec("SMNU_ID_BUTTON_CONVERT", 0x099BEA78, 0x099D4D24, 0x01700FC5),
    ResourceSpec(
        "SMNU_ID_BUTTON_KEYBOARD_TYPE",
        0x099BEA8F,
        0x099D4D28,
        0x01700FC6,
    ),
    ResourceSpec(
        "SMNU_ID_BUTTON_AND_SEARCH",
        0x099BEAAC,
        0x099D4D2C,
        0x01700FC7,
    ),
)


NON_GT_TEXT_INPUT_RESOURCES = (
    ResourceSpec("SMNU_ID_BUTTON_SEARCH", 0x099BEAC6, 0x099D4D30, 0x01700FC8),
    ResourceSpec(
        "SMNU_BUTTON_INPUT_GENRE_NAME",
        0x099BEADC,
        0x099D4D34,
        0x01700FC9,
    ),
    ResourceSpec("SMNU_ID_BUTTON_NUM_INPUT", 0x099BEAF9, 0x099D4D38, 0x01700FCA),
    ResourceSpec(
        "SMNU_ID_BUTTON_NUM_INPUT_COMMON_BTN",
        0x099BEB12,
        0x099D4D3C,
        0x01700FCB,
    ),
)


ROUTE_RESOURCES = (
    ResourceSpec(
        "RES_ID_BUTTON_FOOTER_ROUTE_REFERENCE_RESULT_IN",
        0x099BFE6D,
        0x099D4F5C,
        0x01800FA7,
    ),
    ResourceSpec(
        "RES_ID_BUTTON_FOOTER_ROUTE_REFERENCE_RESULT_OUT",
        0x099BFE9C,
        0x099D4F60,
        0x01800FA8,
    ),
    ResourceSpec(
        "RES_ID_BUTTON_TWO_OR_MORE_ROUTE_SELECTION_SCROLL_UP",
        0x099BFECC,
        0x099D4F64,
        0x01800FA9,
    ),
)


NAVI_ECO_TAIL_RESOURCES = (
    ResourceSpec("COM_ID_SHEET_ALWAYS_DISP", 0x099D250E, 0x099D5AF8, 0x01A011BB),
    ResourceSpec(
        "NAVI_ID_SHEET_SETTING_ECO_MENU",
        0x099D2527,
        0x099D5AFC,
        0x01A011BC,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_SETTING_ECOPEDAL_MENU",
        0x099D2546,
        0x099D5B00,
        0x01A011BD,
    ),
    ResourceSpec("NAVI_ID_SHEET_EMS_UTILITY", 0x099D256A, 0x099D5B04, 0x01A011BE),
    ResourceSpec(
        "NAVI_ID_SHEET_EMS_BASE_TEMPLATE",
        0x099D2584,
        0x099D5B08,
        0x01A011BF,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_INFO",
        0x099D25A4,
        0x099D5B0C,
        0x01A011C0,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_HISTORY_PLATE",
        0x099D25C0,
        0x099D5B10,
        0x01A011C1,
    ),
    ResourceSpec("NAVI_ID_SHEET_ECOSCORE", 0x099D25E5, 0x099D5B14, 0x01A011C2),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_HISTORY",
        0x099D25FC,
        0x099D5B18,
        0x01A011C3,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_HEADER_ECOSCORE_HISTORY",
        0x099D261B,
        0x099D5B1C,
        0x01A011C4,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_INFO_FULL",
        0x099D2641,
        0x099D5B20,
        0x01A011C5,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_HEADER_ECOSCORE_INFO_FULL",
        0x099D2662,
        0x099D5B24,
        0x01A011C6,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_INFO_FULL_PLATE",
        0x099D268A,
        0x099D5B28,
        0x01A011C7,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ECOSCORE_FULL",
        0x099D26B1,
        0x099D5B2C,
        0x01A011C8,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ARS_BASE_TEMPLATE",
        0x099D26CD,
        0x099D5B30,
        0x01A011C9,
    ),
    ResourceSpec("NAVI_ID_SHEET_ARS_HEADER", 0x099D26ED, 0x099D5B34, 0x01A011CA),
    ResourceSpec(
        "NAVI_ID_SHEET_ARS_DIRECTION",
        0x099D2706,
        0x099D5B38,
        0x01A011CB,
    ),
    ResourceSpec(
        "NAVI_ID_SHEET_ARS_SCALEBAR",
        0x099D2722,
        0x099D5B3C,
        0x01A011CC,
    ),
    ResourceSpec("NAVI_ID_SHEET_ARS_INFO", 0x099D273D, 0x099D5B40, 0x01A011CD),
)


NON_GT_MAPPING = (
    (-1, -1, 2, 3, 1, -1, -1, -1, 1, -1, -1),
    (0, 2, 3, -1, -1, -1, -1, -1, 2, 0, -1),
    (-1, -1, -1, -1, 3, 1, 0, -1, 3, 1, -1),
    (2, -1, -1, -1, -1, -1, 1, 0, -1, 2, -1),
)


GT_MAPPING = (
    (-1, -1, 2, 3, 1, -1, -1, -1, 1, -1, -1),
    (0, 2, 3, 4, -1, -1, -1, -1, 2, 0, -1),
    (-1, -1, -1, -1, 3, 1, 0, -1, 3, 1, -1),
    (2, -1, -1, -1, 4, -1, 1, 0, 4, 2, -1),
    (3, -1, -1, -1, -1, -1, -1, 1, -1, 3, -1),
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def signed_u16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def signed_u32(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


def sh_bra_target(instruction_address: int, opcode: int) -> int:
    if opcode & 0xF000 != 0xA000:
        raise AppImageError("opcode is not an SH-4 bra instruction")
    displacement = opcode & 0x0FFF
    if displacement & 0x0800:
        displacement -= 0x1000
    return instruction_address + 4 + displacement * 2


def verify_region(
    data: bytes,
    mapping: AddressMap,
    spec: RegionSpec,
) -> dict[str, Any]:
    offset = address_offset(mapping, spec.address, spec.size_bytes)
    region = data[offset : offset + spec.size_bytes]
    actual_sha256 = hashlib.sha256(region).hexdigest()
    if actual_sha256 != spec.sha256:
        raise AppImageError(
            f"{spec.identifier} hash mismatch at {hex32(spec.address)}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual_sha256,
    }


def expect_jsr(
    data: bytes,
    mapping: AddressMap,
    address: int,
    register: int,
    description: str,
) -> dict[str, str]:
    opcode = expect_u16(
        data,
        mapping,
        address,
        0x400B | register << 8,
        description,
    )
    return {
        "address": hex32(address),
        "opcode": f"0x{opcode:04x}",
        "target_register": f"r{register}",
    }


def verify_bra(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected_target: int,
    description: str,
) -> dict[str, str]:
    opcode = read_u16(data, address_offset(mapping, address, 2))
    target = sh_bra_target(address, opcode)
    if target != expected_target:
        raise AppImageError(
            f"{description} target mismatch at {hex32(address)}: "
            f"expected {hex32(expected_target)}, got {hex32(target)}"
        )
    return {
        "address": hex32(address),
        "opcode": f"0x{opcode:04x}",
        "target": hex32(target),
    }


def decode_signed_word_jump_table(
    data: bytes,
    mapping: AddressMap,
    table_address: int,
    count: int,
    branch_base: int,
) -> list[dict[str, Any]]:
    if count <= 0:
        raise AppImageError("jump-table count must be positive")
    records = []
    for index in range(count):
        entry_address = table_address + index * 2
        raw = read_u16(data, address_offset(mapping, entry_address, 2))
        displacement = signed_u16(raw)
        records.append(
            {
                "index": index,
                "entry_address": hex32(entry_address),
                "raw": f"0x{raw:04x}",
                "signed_displacement": displacement,
                "target": hex32(branch_base + displacement),
            }
        )
    return records


def decode_unsigned_byte_jump_table(
    data: bytes,
    mapping: AddressMap,
    table_address: int,
    count: int,
    branch_base: int,
) -> list[dict[str, Any]]:
    if count <= 0:
        raise AppImageError("jump-table count must be positive")
    offset = address_offset(mapping, table_address, count)
    records = []
    for index, displacement in enumerate(data[offset : offset + count]):
        records.append(
            {
                "index": index,
                "entry_address": hex32(table_address + index),
                "unsigned_displacement": displacement,
                "target": hex32(branch_base + displacement),
            }
        )
    return records


def decode_i32_matrix(
    data: bytes,
    mapping: AddressMap,
    address: int,
    rows: int,
    columns: int,
) -> tuple[tuple[int, ...], ...]:
    if rows <= 0 or columns <= 0:
        raise AppImageError("matrix dimensions must be positive")
    result = []
    for row in range(rows):
        values = []
        for column in range(columns):
            item_address = address + (row * columns + column) * 4
            raw = read_u32(data, address_offset(mapping, item_address, 4))
            values.append(signed_u32(raw))
        result.append(tuple(values))
    return tuple(result)


def decode_u32_list(
    data: bytes,
    mapping: AddressMap,
    address: int,
    count: int,
) -> tuple[int, ...]:
    return tuple(
        read_u32(data, address_offset(mapping, address + index * 4, 4))
        for index in range(count)
    )


def decode_callback_records(
    data: bytes,
    mapping: AddressMap,
    address: int,
    count: int,
) -> tuple[tuple[int, int, int], ...]:
    records = []
    for index in range(count):
        record_address = address + index * 12
        records.append(
            (
                read_u32(data, address_offset(mapping, record_address, 4)),
                read_u32(data, address_offset(mapping, record_address + 4, 4)),
                read_u32(data, address_offset(mapping, record_address + 8, 4)),
            )
        )
    return tuple(records)


def verify_resource(
    data: bytes,
    mapping: AddressMap,
    spec: ResourceSpec,
) -> dict[str, Any]:
    string = expect_c_string(
        data,
        mapping,
        spec.string_address,
        spec.identifier,
        f"{spec.identifier} string",
    )
    resource_id = expect_u32(
        data,
        mapping,
        spec.global_address,
        spec.resource_id,
        f"{spec.identifier} global",
    )
    return {
        "identifier": spec.identifier,
        "identifier_address": string["address"],
        "global_address": hex32(spec.global_address),
        "resource_id": hex32(resource_id),
    }


def verify_console_route(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    help_strings = [
        expect_c_string(
            data,
            mapping,
            0x09EFAC18,
            "Multi Function Display debug help!\n",
            "MFD console help title",
        ),
        expect_c_string(
            data,
            mapping,
            0x09EFAC88,
            " p1= 2  : send SW Event( prm2 )\n",
            "MFD software-event help",
        ),
        expect_c_string(
            data,
            mapping,
            0x09EFACAC,
            "          p2 = 0     ( FUNCTION )\n",
            "MFD FUNCTION help",
        ),
    ]

    jump_table = decode_unsigned_byte_jump_table(
        data,
        mapping,
        0x091E128C,
        len(CONSOLE_EVENTS),
        0x091E128A,
    )
    expected_targets = tuple(spec.case_address for spec in CONSOLE_EVENTS)
    actual_targets = tuple(int(record["target"], 16) for record in jump_table)
    if actual_targets != expected_targets:
        raise AppImageError("MFD console software-event jump table mismatch")

    events = []
    for spec in CONSOLE_EVENTS:
        helper = verify_pc_long_load(
            data,
            mapping,
            spec.case_address,
            1,
            0x091E1500,
            CONSOLE_EVENT_HELPER,
            f"mfd p2={spec.parameter} event helper",
        )
        event = verify_pc_word_load(
            data,
            mapping,
            spec.event_load_address,
            4,
            spec.event_literal_address,
            spec.event,
            f"mfd p2={spec.parameter} software event",
        )
        call = expect_jsr(
            data,
            mapping,
            spec.case_address + 4,
            1,
            f"mfd p2={spec.parameter} helper call",
        )
        events.append(
            {
                "parameter": spec.parameter,
                "name": spec.name,
                "event": f"0x{spec.event:04x}",
                "case_address": hex32(spec.case_address),
                "helper": helper,
                "event_load": event,
                "call": call,
            }
        )

    helper_loads = {
        "zero_fill": verify_pc_long_load(
            data,
            mapping,
            0x091E0FB6,
            1,
            0x091E0FFC,
            0x09357CE0,
            "console event message zero-fill",
        ),
        "hard_event_trace_function": verify_pc_long_load(
            data,
            mapping,
            0x091E0FC8,
            1,
            0x091E1000,
            0x0820AC14,
            "console HARD event trace function",
        ),
        "hard_event_trace_format_pointer": verify_pc_long_load(
            data,
            mapping,
            0x091E0FCA,
            4,
            0x091E1004,
            0x09EFABEC,
            "console HARD event trace format pointer",
        ),
        "sequence_provider": verify_pc_long_load(
            data,
            mapping,
            0x091E0FD0,
            1,
            0x091E1008,
            0x09370340,
            "console message sequence provider",
        ),
        "kind1_sender": verify_pc_long_load(
            data,
            mapping,
            0x091E0FDC,
            1,
            0x091E100C,
            0x08AEB9F8,
            "console kind-1 sender",
        ),
        "kind2_sender": verify_pc_long_load(
            data,
            mapping,
            0x091E0FE4,
            1,
            0x091E1010,
            0x08AEB8D4,
            "console kind-2 sender",
        ),
    }
    for address, opcode, description in (
        (0x091E0FBE, 0xE902, "message source value 2"),
        (0x091E0FC0, 0x1E91, "message source field +0x04"),
        (0x091E0FC2, 0xE100, "message zero value"),
        (0x091E0FC4, 0x1E12, "message field +0x08"),
        (0x091E0FC6, 0x1E83, "message event field +0x0c"),
        (0x091E0FD6, 0x1E06, "message sequence field +0x18"),
        (0x091E0FD8, 0xE101, "message kind 1 value"),
        (0x091E0FDA, 0x2E12, "message kind field +0x00"),
        (0x091E0FE2, 0x2E92, "message kind 2 field +0x00"),
        (0x091E0FEA, 0xE564, "kind-2 delay value 100"),
    ):
        expect_u16(data, mapping, address, opcode, description)

    function_record = events[0]
    trace_format = expect_c_string(
        data,
        mapping,
        0x09EFABEC,
        "[HARD] PostEvent HARD (hardbtnid = 0x%x)\n",
        "console HARD event trace format",
    )
    return {
        "command_candidate": "mfd 2 0",
        "help_strings": help_strings,
        "event_jump_table": jump_table,
        "events": events,
        "message_helper": {
            "entry": hex32(CONSOLE_EVENT_HELPER),
            "loads": helper_loads,
            "hard_event_trace_format": trace_format,
            "message_size_bytes": 44,
            "kind1_layout": {
                "+0x00_kind": 1,
                "+0x04_source": 2,
                "+0x08_value": 0,
                "+0x0c_event": "helper argument",
                "+0x18_sequence": "value returned by 0x09370340",
            },
            "followup_kind": 2,
            "followup_delay": 100,
        },
        "function_event": function_record,
        "conclusion": (
            "The compiled mfd p1=2, p2=0 branch names the operation FUNCTION, "
            "logs hard-button ID 0x105c, and passes that ID to a helper that "
            "constructs the kind-1 message shape consumed by the main UI dispatcher."
        ),
        "safety_boundary": "The command is reported as a static candidate and was not executed.",
    }


def verify_navigation_override(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    isa_name = expect_c_string(
        data,
        mapping,
        0x099D232F,
        "NAVI_ID_SHEET_ISA_DIRECTION",
        "ISA direction sheet name",
    )
    area_name = expect_c_string(
        data,
        mapping,
        0x099CE813,
        "SMNU_ID_SHEET_AREA_SELECT_LIST",
        "area-select sheet name",
    )
    isa_id = expect_u32(
        data,
        mapping,
        0x099D5AC0,
        0x01A011AD,
        "ISA direction sheet global",
    )
    area_id = expect_u32(
        data,
        mapping,
        0x099D53AC,
        0x01A00FE8,
        "area-select sheet global",
    )
    return {
        "entry": "0x090c740c",
        "state_query": verify_pc_long_load(
            data,
            mapping,
            0x090C7420,
            1,
            0x090C7450,
            0x08D55FE0,
            "navigation override state query",
        ),
        "default_override": {
            "name": isa_name["ascii"],
            "name_address": isa_name["address"],
            "global_address": "0x099d5ac0",
            "resource_id": hex32(isa_id),
            "load": verify_pc_long_load(
                data,
                mapping,
                0x090C742C,
                1,
                0x090C7454,
                0x099D5AC0,
                "ISA direction sheet global load",
            ),
        },
        "alternate_override": {
            "name": area_name["ascii"],
            "name_address": area_name["address"],
            "global_address": "0x099d53ac",
            "resource_id": hex32(area_id),
            "predicate": verify_pc_long_load(
                data,
                mapping,
                0x090C7430,
                1,
                0x090C7458,
                0x08A84B50,
                "area-select override predicate",
            ),
            "load": verify_pc_long_load(
                data,
                mapping,
                0x090C743A,
                1,
                0x090C745C,
                0x099D53AC,
                "area-select sheet global load",
            ),
        },
        "behavior": (
            "The selector returns zero when the state query writes a nonzero "
            "value. Otherwise it selects the ISA direction sheet, or the area-"
            "select sheet when predicate 0x08a84b50 returns 1."
        ),
        "interpretation_limit": (
            "The runtime meanings of the state query and predicate are not "
            "recovered, so their activation conditions remain unresolved."
        ),
    }


def verify_main_dispatcher(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    kind_table = decode_signed_word_jump_table(
        data,
        mapping,
        0x08A8D5E8,
        6,
        0x08A8D5E6,
    )
    expected_kind_targets = (
        0x08A8D5F4,
        0x08A8DD74,
        0x08A8E000,
        0x08A8DD58,
        0x08A8E68E,
        0x08A8E25A,
    )
    actual_kind_targets = tuple(int(record["target"], 16) for record in kind_table)
    if actual_kind_targets != expected_kind_targets:
        raise AppImageError("main UI dispatcher message-kind table mismatch")

    lower_pivot = verify_pc_word_load(
        data,
        mapping,
        0x08A8D5F4,
        1,
        0x08A8D70C,
        0x1059,
        "kind-1 lower event pivot",
    )
    event_pivot = verify_pc_word_load(
        data,
        mapping,
        0x08A8D760,
        1,
        0x08A8D812,
        0x109A,
        "FUNCTION event comparison pivot",
    )
    for address, opcode, description in (
        (0x08A8D76A, 0x71D4, "subtract 0x2c from event pivot"),
        (0x08A8D778, 0x71F0, "subtract 0x10 from event pivot"),
        (0x08A8D782, 0x71FE, "subtract 2 from event pivot"),
        (0x08A8D784, 0x3910, "compare event with derived 0x105c"),
    ):
        expect_u16(data, mapping, address, opcode, description)
    selector_branch = verify_bra(
        data,
        mapping,
        0x08A8D78A,
        MAIN_MFD_SELECTOR,
        "FUNCTION event selector branch",
    )

    mfd_name = expect_c_string(
        data,
        mapping,
        0x09990AFE,
        "MFD_ID_SHEET_MULTI_METER",
        "main MFD sheet name",
    )
    mfd_id = expect_u32(
        data,
        mapping,
        MFD_SHEET_GLOBAL,
        MFD_SHEET_RESOURCE_ID,
        "main MFD sheet global",
    )
    selector = {
        "entry": hex32(MAIN_MFD_SELECTOR),
        "navigation_override_query": verify_pc_long_load(
            data,
            mapping,
            0x08A8DCEC,
            1,
            0x08A8DDA8,
            0x090C740C,
            "navigation override query",
        ),
        "navigation_override_resolver": verify_pc_long_load(
            data,
            mapping,
            0x08A8DCF8,
            1,
            0x08A8DDA4,
            MFD_SHEET_RESOLVER,
            "navigation override sheet resolver",
        ),
        "navigation_override_module": 0x5B,
        "main_sheet_global_load": verify_pc_long_load(
            data,
            mapping,
            0x08A8DD0C,
            1,
            0x08A8DDAC,
            MFD_SHEET_GLOBAL,
            "main MFD sheet global load",
        ),
        "main_sheet": {
            "identifier": mfd_name["ascii"],
            "identifier_address": mfd_name["address"],
            "catalog_index": 0,
            "global_address": hex32(MFD_SHEET_GLOBAL),
            "resource_id": hex32(mfd_id),
        },
        "main_sheet_resolver": verify_pc_long_load(
            data,
            mapping,
            0x08A8DD10,
            1,
            0x08A8DDA4,
            MFD_SHEET_RESOLVER,
            "main MFD sheet resolver",
        ),
        "main_sheet_module": MFD_MODULE_ID,
        "success_followup": verify_pc_long_load(
            data,
            mapping,
            0x08A8DD28,
            1,
            0x08A8DDB0,
            0x08A8BEE4,
            "main MFD selector success followup",
        ),
        "success_followup_argument": 0x12,
    }
    for address, opcode, description in (
        (0x08A8DCFA, 0x410B, "navigation override resolver call"),
        (0x08A8DCFC, 0xE45B, "navigation override module 0x5b"),
        (0x08A8DD0E, 0x6912, "main sheet global dereference"),
        (0x08A8DD12, 0xE435, "main MFD module 0x35"),
        (0x08A8DD14, 0x410B, "main MFD resolver call"),
        (0x08A8DD16, 0x6593, "main MFD resource argument"),
        (0x08A8DD18, 0x8801, "main MFD resolver success comparison"),
        (0x08A8DD2A, 0x410B, "main MFD success followup call"),
        (0x08A8DD2C, 0xE412, "main MFD success followup argument"),
    ):
        expect_u16(data, mapping, address, opcode, description)

    return {
        "entry": hex32(MAIN_UI_DISPATCHER),
        "message_layout": {
            "+0x00_kind": "loaded into r13",
            "+0x08_value": "loaded into r12",
            "+0x0c_event": "loaded into r9",
        },
        "kind_jump_table": kind_table,
        "kind1_target": hex32(expected_kind_targets[0]),
        "function_event_path": {
            "event": f"0x{FUNCTION_EVENT:04x}",
            "lower_pivot": lower_pivot,
            "comparison_pivot": event_pivot,
            "derived_comparison": "0x109a - 0x2c - 0x10 - 2 = 0x105c",
            "selector_branch": selector_branch,
        },
        "selector": selector,
        "navigation_override": verify_navigation_override(data, mapping),
        "conclusion": (
            "A kind-1 message carrying event 0x105c enters the main MFD selector. "
            "The selector first attempts an unresolved navigation override. If "
            "that path is absent or rejected, it resolves module 0x35 with "
            "MFD_ID_SHEET_MULTI_METER."
        ),
    }


def verify_hmi_function_route(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    action_table = decode_unsigned_byte_jump_table(
        data,
        mapping,
        0x091EC430,
        9,
        0x091EC430,
    )
    expected_targets = (
        0x091EC43A,
        0x091EC45C,
        0x091EC472,
        0x091EC496,
        0x091EC50E,
        0x091EC50E,
        0x091EC50E,
        0x091EC50E,
        0x091EC4EA,
    )
    actual_targets = tuple(int(record["target"], 16) for record in action_table)
    if actual_targets != expected_targets:
        raise AppImageError("HMI action jump table mismatch")

    lifecycle_event = verify_pc_long_load(
        data,
        mapping,
        0x091EC400,
        1,
        0x091EC524,
        0x00800000,
        "HMI action lifecycle event",
    )
    action_decoder = verify_pc_long_load(
        data,
        mapping,
        0x091EC414,
        1,
        0x091EC52C,
        0x08AD3860,
        "HMI action decoder",
    )
    event_load = verify_pc_word_load(
        data,
        mapping,
        0x091EC4FE,
        5,
        0x091EC51E,
        FUNCTION_EVENT,
        "HMI action 9 FUNCTION event",
    )
    event_trace_function = verify_pc_long_load(
        data,
        mapping,
        0x091EC500,
        1,
        0x091EC584,
        0x0820AC14,
        "HMI action 9 HARD event trace function",
    )
    event_trace_format_pointer = verify_pc_long_load(
        data,
        mapping,
        0x091EC502,
        4,
        0x091EC588,
        0x09EFEFAC,
        "HMI action 9 HARD event trace format pointer",
    )
    event_trace_format = expect_c_string(
        data,
        mapping,
        0x09EFEFAC,
        "[HARD] PostEvent aLONGTOUCH (hardbtnid = 0x%x)\n",
        "HMI action 9 HARD event trace format",
    )
    notification_sender = verify_pc_long_load(
        data,
        mapping,
        0x091EC508,
        1,
        0x091EC58C,
        0x08AEB9F8,
        "HMI action 9 notification sender",
    )
    for address, opcode, description in (
        (0x091EC4F2, 0xE102, "HMI message source value 2"),
        (0x091EC4F4, 0x1E11, "HMI message source field +0x04"),
        (0x091EC4F6, 0xE100, "HMI message zero value"),
        (0x091EC4F8, 0x1E12, "HMI message field +0x08"),
        (0x091EC4FA, 0xE105, "HMI notification kind 5"),
        (0x091EC4FC, 0x2E12, "HMI message kind field +0x00"),
        (0x091EC506, 0x1E53, "HMI message event field +0x0c"),
    ):
        expect_u16(data, mapping, address, opcode, description)

    kind5_low = verify_pc_word_load(
        data,
        mapping,
        0x08A8E68E,
        1,
        0x08A8E6A8,
        0x1005,
        "kind-5 event-table lower bound",
    )
    kind5_max = verify_pc_word_load(
        data,
        mapping,
        0x08A8E690,
        2,
        0x08A8E6AA,
        0x0113,
        "kind-5 event-table maximum index",
    )
    kind5_table = decode_signed_word_jump_table(
        data,
        mapping,
        0x08A8E6FC,
        0x114,
        0x08A8E6A6,
    )
    function_index = FUNCTION_EVENT - 0x1005
    function_target = kind5_table[function_index]
    if int(function_target["target"], 16) != 0x08A8EA60:
        raise AppImageError("kind-5 FUNCTION event target mismatch")

    return {
        "entry": "0x091ec3dc",
        "lifecycle_event": lifecycle_event,
        "action_decoder": action_decoder,
        "action_jump_table": action_table,
        "function_action": 9,
        "function_case": {
            "address": "0x091ec4ea",
            "event_load": event_load,
            "hard_event_trace_function": event_trace_function,
            "hard_event_trace_format_pointer": event_trace_format_pointer,
            "hard_event_trace_format": event_trace_format,
            "notification_sender": notification_sender,
            "notification_layout": {
                "+0x00_kind": 5,
                "+0x04_source": 2,
                "+0x08_value": 0,
                "+0x0c_event": "0x105c",
            },
        },
        "kind5_dispatch": {
            "lower_bound": kind5_low,
            "maximum_index": kind5_max,
            "function_event_index": function_index,
            "function_event_entry": function_target,
            "function_event_target_role": "common terminal path",
        },
        "conclusion": (
            "Internal HMI action 9 logs aLONGTOUCH hard-button ID 0x105c and "
            "sends a kind-5 notification. That notification maps to the "
            "dispatcher's common terminal path, not to the kind-1 main MFD selector."
        ),
        "interpretation_limit": (
            "The physical control that produces action 9 remains unidentified. "
            "Address 0x09efefac is a diagnostic format string, not an event object."
        ),
    }


def verify_gt_consumers(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    gt_resources = [
        verify_resource(data, mapping, spec) for spec in GT_TEXT_INPUT_RESOURCES
    ]
    non_gt_resources = [
        verify_resource(data, mapping, spec)
        for spec in NON_GT_TEXT_INPUT_RESOURCES
    ]
    route_resources = [verify_resource(data, mapping, spec) for spec in ROUTE_RESOURCES]

    text_resource_loads = []
    for spec, instruction_address, literal_address in zip(
        NON_GT_TEXT_INPUT_RESOURCES,
        (0x08B01EDE, 0x08B01EE4, 0x08B01EEA, 0x08B01EF0),
        (0x08B02138, 0x08B0213C, 0x08B02140, 0x08B02144),
        strict=True,
    ):
        text_resource_loads.append(
            verify_pc_long_load(
                data,
                mapping,
                instruction_address,
                1,
                literal_address,
                spec.global_address,
                f"non-GT text-input resource {spec.identifier}",
            )
        )
    for spec, instruction_address, literal_address in zip(
        GT_TEXT_INPUT_RESOURCES,
        (0x08B01EF8, 0x08B01EFE, 0x08B01F04, 0x08B01F0A, 0x08B01F10),
        (0x08B02148, 0x08B0214C, 0x08B02150, 0x08B02154, 0x08B02158),
        strict=True,
    ):
        text_resource_loads.append(
            verify_pc_long_load(
                data,
                mapping,
                instruction_address,
                1,
                literal_address,
                spec.global_address,
                f"GT text-input resource {spec.identifier}",
            )
        )

    flag_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x08B01FC8,
            1,
            0x08B0217C,
            GTR_ELIGIBILITY_FLAG,
            "GT text-input selector flag",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B021BE,
            1,
            0x08B022F4,
            GTR_ELIGIBILITY_FLAG,
            "GT route selector flag",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B0250C,
            1,
            0x08B0261C,
            GTR_ELIGIBILITY_FLAG,
            "GT mapping-table selector flag",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B0257C,
            1,
            0x08B0261C,
            GTR_ELIGIBILITY_FLAG,
            "GT output-list selector flag",
        ),
    ]
    route_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x08B0219A,
            1,
            0x08B022E0,
            ROUTE_RESOURCES[0].global_address,
            "route-reference IN resource",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B021C8,
            1,
            0x08B022F8,
            ROUTE_RESOURCES[1].global_address,
            "route-reference OUT resource",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B02208,
            1,
            0x08B02304,
            ROUTE_RESOURCES[2].global_address,
            "route-selection scroll resource",
        ),
    ]
    mapping_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x08B0231E,
            5,
            0x08B02480,
            0x098F0848,
            "four-row text-input mapping",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x08B0232A,
            5,
            0x08B02488,
            0x098F08F8,
            "five-row GT text-input mapping",
        ),
    ]
    non_gt_mapping = decode_i32_matrix(data, mapping, 0x098F0848, 4, 11)
    gt_mapping = decode_i32_matrix(data, mapping, 0x098F08F8, 5, 11)
    if non_gt_mapping != NON_GT_MAPPING:
        raise AppImageError("four-row text-input mapping mismatch")
    if gt_mapping != GT_MAPPING:
        raise AppImageError("five-row GT text-input mapping mismatch")

    searched_regions = (
        (0x08B01EAC, 0x08B02128),
        (0x08B02184, 0x08B02308),
        (0x08B02308, 0x08B0263C),
    )
    forbidden = struct.pack("<I", MFD_SHEET_GLOBAL)
    for start, end in searched_regions:
        region = data[address_offset(mapping, start, end - start) : address_offset(mapping, end)]
        if forbidden in region:
            raise AppImageError("GT UI consumer unexpectedly references the main MFD sheet")

    return {
        "stored_flag": hex32(GTR_ELIGIBILITY_FLAG),
        "direct_consumers": flag_loads,
        "text_input_variant": {
            "resource_loads": text_resource_loads,
            "flag_false_resources": non_gt_resources,
            "flag_true_resources": gt_resources,
        },
        "route_selection_variant": {
            "resource_loads": route_loads,
            "resources": route_resources,
        },
        "mapping_variant": {
            "table_loads": mapping_loads,
            "flag_false_matrix": [list(row) for row in non_gt_mapping],
            "flag_true_matrix": [list(row) for row in gt_mapping],
            "flag_false_rows": 4,
            "flag_true_rows": 5,
            "columns": 11,
            "output_list_offsets": {
                "flag_false": "0x019c",
                "flag_true": "0x01ac",
            },
        },
        "direct_main_mfd_sheet_reference": False,
        "searched_ranges": [
            {"start": hex32(start), "end_exclusive": hex32(end)}
            for start, end in searched_regions
        ],
        "conclusion": (
            "All four stored GT-flag consumers select navigation text-input, "
            "keyboard, route-reference, scroll, or mapping variants. None of "
            "the reviewed consumer ranges directly references the main MFD sheet global."
        ),
    }


def verify_info_kind7(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    list17 = decode_u32_list(data, mapping, 0x09C863B0, 17)
    list13 = decode_u32_list(data, mapping, 0x09C863F4, 13)
    expected17 = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14, 14, 15)
    expected13 = (1, 2, 4, 5, 7, 9, 3, 6, 8, 10, 11, 12, 13)
    if list17 != expected17 or list13 != expected13:
        raise AppImageError("INFO menu record lists mismatch")

    filter_calls = [
        {
            "list_address": "0x09c863f4",
            "record_count": 13,
            "filter_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45C4,
                1,
                0x08EE4654,
                INFO_FILTER,
                "13-record INFO filter",
            ),
            "list_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45C6,
                4,
                0x08EE4658,
                0x09C863F4,
                "13-record INFO list",
            ),
        },
        {
            "list_address": "0x09c863b0",
            "record_count": 17,
            "filter_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45FA,
                1,
                0x08EE4654,
                INFO_FILTER,
                "17-record INFO filter",
            ),
            "list_load": verify_pc_long_load(
                data,
                mapping,
                0x08EE45FC,
                4,
                0x08EE466C,
                0x09C863B0,
                "17-record INFO list",
            ),
        },
    ]
    expect_u16(data, mapping, 0x08EE45C8, 0x410B, "13-record filter call")
    expect_u16(data, mapping, 0x08EE45CA, 0xE60D, "13-record count")
    expect_u16(data, mapping, 0x08EE45FE, 0x410B, "17-record filter call")
    expect_u16(data, mapping, 0x08EE4600, 0xE611, "17-record count")

    predicate = verify_pc_long_load(
        data,
        mapping,
        0x08EE4950,
        1,
        0x08EE4BE4,
        GTR_NON_HEV_PREDICATE,
        "INFO kind-7 GT predicate",
    )
    expect_u16(data, mapping, 0x08EE494A, 0x8807, "INFO list kind-7 comparison")
    expect_jsr(data, mapping, 0x08EE4952, 1, "INFO kind-7 predicate call")

    kind_table = decode_signed_word_jump_table(
        data,
        mapping,
        0x08EE3E3C,
        15,
        0x08EE3E3C,
    )
    expected_targets = (
        0x08EE3E5A,
        0x08EE3E60,
        0x08EE3E78,
        0x08EE3E7E,
        0x08EE3E84,
        0x08EE3E92,
        0x08EE3E98,
        0x08EE3E9E,
        0x08EE3EAA,
        0x08EE3F24,
        0x08EE3F2A,
        0x08EE3F3E,
        0x08EE3EA4,
        0x08EE3F4E,
        0x08EE3EB0,
    )
    actual_targets = tuple(int(record["target"], 16) for record in kind_table)
    if actual_targets != expected_targets:
        raise AppImageError("INFO kind dispatch table mismatch")
    kind7_load = verify_pc_long_load(
        data,
        mapping,
        0x08EE3E98,
        2,
        0x08EE3F8C,
        INFO_KIND7_SHEET_GLOBAL,
        "INFO kind-7 sheet global",
    )
    open_load = verify_pc_long_load(
        data,
        mapping,
        0x08EE3F30,
        1,
        0x08EE3F84,
        RESOURCE_OPEN,
        "INFO sheet open function",
    )
    kind7_id = expect_u32(
        data,
        mapping,
        INFO_KIND7_SHEET_GLOBAL,
        INFO_KIND7_RESOURCE_ID,
        "INFO kind-7 sheet resource ID",
    )

    eco_menu = verify_resource(
        data,
        mapping,
        ResourceSpec(
            "NAVI_ID_MENU_ECOSCORE_INFO_FULL",
            0x099C53D8,
            0x099D528C,
            0x01901053,
        ),
    )
    eco_tail = [verify_resource(data, mapping, spec) for spec in NAVI_ECO_TAIL_RESOURCES]
    unnamed_tail = []
    for index, global_address in enumerate(range(0x099D5B44, 0x099D5B60, 4), 557):
        expected_id = 0x01A011CE + (index - 557)
        actual_id = expect_u32(
            data,
            mapping,
            global_address,
            expected_id,
            f"unnamed navigation sheet index {index}",
        )
        unnamed_tail.append(
            {
                "catalog_index": index,
                "global_address": hex32(global_address),
                "resource_id": hex32(actual_id),
            }
        )

    expected_callbacks = (
        (0x099D5B58, 0x00000001, 0x0928ED74),
        (0x099D5B58, 0x00000004, 0x0928ED74),
        (0x099D5B58, 0x00010000, 0x0928EE78),
        (0x099D5B58, 0x00000008, 0x0928ED74),
        (0x099D528C, 0x00000004, 0x0928EFD0),
        (0x099D528C, 0x00000008, 0x0928EFD0),
        (0x099D528C, 0x00000080, 0x0928F078),
        (0x00000000, 0x00000000, 0x00000000),
    )
    callbacks = decode_callback_records(data, mapping, 0x09F44FE0, 8)
    if callbacks != expected_callbacks:
        raise AppImageError("INFO kind-7 callback table mismatch")
    callback_report = [
        {
            "address": hex32(0x09F44FE0 + index * 12),
            "object_global": hex32(record[0]),
            "event": hex32(record[1]),
            "handler": hex32(record[2]),
        }
        for index, record in enumerate(callbacks)
    ]

    menu_action = {
        "handler": "0x0928f078",
        "action_0x64_sheet": verify_pc_long_load(
            data,
            mapping,
            0x0928F096,
            2,
            0x0928F0E4,
            0x099D5B50,
            "EcoScore menu action 0x64 sheet",
        ),
        "resource_open": verify_pc_long_load(
            data,
            mapping,
            0x0928F09C,
            1,
            0x0928F0EC,
            RESOURCE_OPEN,
            "EcoScore menu action resource open",
        ),
    }
    markers = [
        expect_c_string(
            data,
            mapping,
            0x09C86B90,
            "/SI/08/X2J9/SOFT/APP0044/HMI/NAVI/INFO/SRC/"
            "mnu_navi_info_menu_callback.c",
            "INFO menu source path",
        ),
        expect_c_string(data, mapping, 0x093A6BB8, "EMS_mgr", "EMS task name"),
        expect_c_string(
            data,
            mapping,
            0x09F44660,
            "[EMS]  EcoScorePresentData : %3d \n",
            "EMS EcoScore diagnostic",
        ),
        expect_c_string(
            data,
            mapping,
            0x09F44974,
            "[EMS]  EcoScore : %3d \n",
            "EMS score diagnostic",
        ),
    ]

    return {
        "filter_entry": hex32(INFO_FILTER),
        "filter_calls": filter_calls,
        "record_lists": {
            "17_records": list(list17),
            "13_records": list(list13),
        },
        "kind7_filter": {
            "record_kind": 7,
            "predicate": predicate,
            "required_predicate_result": True,
        },
        "kind_dispatch": {
            "entry": hex32(INFO_KIND_DISPATCHER),
            "jump_table": kind_table,
            "kind7_case": "0x08ee3e98",
            "sheet_global_load": kind7_load,
            "resource_open": open_load,
        },
        "kind7_sheet": {
            "catalog_index": 562,
            "global_address": hex32(INFO_KIND7_SHEET_GLOBAL),
            "resource_id": hex32(kind7_id),
        },
        "eco_score_menu": eco_menu,
        "named_navigation_tail": eco_tail,
        "unnamed_navigation_tail": unnamed_tail,
        "callbacks": callback_report,
        "menu_action": menu_action,
        "markers": markers,
        "main_mfd_sheet_global": hex32(MFD_SHEET_GLOBAL),
        "is_main_mfd_sheet": INFO_KIND7_SHEET_GLOBAL == MFD_SHEET_GLOBAL,
        "conclusion": (
            "The GT-gated INFO record kind 7 opens hidden navigation sheet "
            "0x01a011d3. Its callback table is paired with the explicitly named "
            "NAVI_ID_MENU_ECOSCORE_INFO_FULL resource and handlers in the EMS "
            "code range. It is an EMS/EcoScore navigation path, not the main MFD sheet."
        ),
    }


def analyze_mfd_entry(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "verified_regions": [verify_region(data, mapping, spec) for spec in REGIONS],
        "console_function_event": verify_console_route(data, mapping),
        "main_dispatcher": verify_main_dispatcher(data, mapping),
        "internal_hmi_function_event": verify_hmi_function_route(data, mapping),
        "gt_flag_consumers": verify_gt_consumers(data, mapping),
        "info_kind7": verify_info_kind7(data, mapping),
        "findings": [
            (
                "The compiled console candidate mfd 2 0 logs hard-button ID "
                "0x105c and constructs a kind-1 message for the main UI dispatcher."
            ),
            (
                "Kind-1 event 0x105c enters a selector that first attempts an "
                "unresolved navigation override and otherwise resolves module "
                "0x35 with MFD_ID_SHEET_MULTI_METER."
            ),
            (
                "The four direct consumers of the stored non-HEV GT predicate "
                "select navigation text-input and route-selection variants; "
                "they are not the main MFD entry path."
            ),
            (
                "The GT-gated INFO kind-7 record is paired with EcoScore/EMS "
                "resources and callbacks, not MFD_ID_SHEET_MULTI_METER."
            ),
            (
                "Internal HMI action 9 logs the same 0x105c hard-button ID and "
                "sends a kind-5 notification that does not enter the kind-1 selector."
            ),
        ],
        "engineering_consequences": {
            "software_entry_candidate": "mfd 2 0",
            "required_startup_context": (
                "The separately verified VehicleType 0x5245 startup gates must "
                "create and initialize the MFD tasks before this UI path can be "
                "expected to resolve the MFD sheet."
            ),
            "runtime_validation_scope": (
                "The 0x105c route concerns entry into an already initialized MFD. "
                "It only needs runtime tracing if the confirmed VehicleType 0x5245 "
                "availability procedure succeeds but the MFD sheet does not open."
            ),
            "physical_control_status": (
                "The compiled internal action number is known, but no physical "
                "button identity is assigned by this evidence."
            ),
        },
        "interpretation_limits": [
            "This report proves static relationships only for the exact APP.BIN hash.",
            (
                "MFD_ID_SHEET_MULTI_METER is passed to a resolver with module "
                "0x35. A visible screen transition still requires runtime observation."
            ),
            (
                "The navigation override query and predicate are unresolved and "
                "may divert event 0x105c before the main MFD fallback."
            ),
            (
                "The INFO kind-7 EMS/EcoScore identity is established by resource "
                "and callback convergence; its final visible page remains unobserved."
            ),
            (
                "No console command was executed, no CAN frame was read or sent, "
                "and no configuration, firmware, storage, or hardware was changed."
            ),
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN size and SHA-256",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_mfd_entry(args.app, record, args.manifest_path)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

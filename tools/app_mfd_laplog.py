#!/usr/bin/env python3
"""Verify the MFD lap, travel, Nismo footer, and detailed log contracts."""

from __future__ import annotations

import argparse
import hashlib
import json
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
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 1

MESSAGE_SENDER_ADDRESS = 0x091E84D4
HMI_EVENT_HANDLER_ADDRESS = 0x091E68AC
ANSWER_DISPATCHER_ADDRESS = 0x091E38DC
HDLMFD_DISPATCH_TABLE_ADDRESS = 0x09F03A88
LAP_START_HANDLER_ADDRESS = 0x09212670
LAPLOG_INITIALIZER_ADDRESS = 0x0921078C
CURRENT_STATUS_ENCODER_ADDRESS = 0x0920EE48
HMI_STATUS_REDUCER_ADDRESS = 0x091E6E38
LAPLOG_SWITCH_GETTER_ADDRESS = 0x091E9148
NISMO_GETTER_ADDRESS = 0x091E915C

FOOTER_MENU_BUTTON_GLOBAL = 0x09990E4C
FOOTER_MENU_GLOBAL = 0x09990EF0
MULTI_METER_SHEET_GLOBAL = 0x09990EF4
FOOTER_MENU_SHEET_GLOBAL = 0x09990F24
NISMO_SHEET_GLOBAL = 0x09990F3C
NISMO_BUTTON_GLOBAL = 0x09990EDC

ACTIVITY_SETTER_ADDRESS = 0x08A993AC
AUTO_SLEEP_SETTER_ADDRESS = 0x08A9D01C


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class MessageSpec:
    request_id: int
    name: str
    handler: int
    answer_code: int
    diagnostic_address: int
    diagnostic: str


@dataclass(frozen=True)
class CatalogSpec:
    name: str
    identifier_start: int
    id_table: int
    id_prefix: int
    identifiers: tuple[str, ...]


REGIONS = (
    RegionSpec(
        "hmi_lap_and_travel_event_handler",
        HMI_EVENT_HANDLER_ADDRESS,
        786,
        "461107a06e237ba258b67ba39bc54d143385a5bb46da9e652137f665d9000552",
    ),
    RegionSpec(
        "hmi_to_hdlmfd_message_sender",
        MESSAGE_SENDER_ADDRESS,
        106,
        "632dbc087ba6ddfafa910001a11ad6b7b82f1a0be6ef9f4d6e3a554017515c36",
    ),
    RegionSpec(
        "hmi_answer_dispatcher",
        ANSWER_DISPATCHER_ADDRESS,
        2156,
        "c68cc77479086a141130b23de21efc28d795d30d7ea22ab63ae9868d47f047a6",
    ),
    RegionSpec(
        "lap_and_travel_task_dispatch_records",
        HDLMFD_DISPATCH_TABLE_ADDRESS,
        48,
        "a0c7543698dcd91d03555e3341aead962dc847ffa40a735d5feaca875a961fcc",
    ),
    RegionSpec(
        "lap_start_request_handler",
        LAP_START_HANDLER_ADDRESS,
        512,
        "4bfa5c216a61f4ba708079b36a92647a25632c7aa02006ab65296b3b2eae6f26",
    ),
    RegionSpec(
        "detailed_laplog_initializer",
        LAPLOG_INITIALIZER_ADDRESS,
        94,
        "e6bec7d9b312195c391ad62f6aaad408b970e3d8f72528c4d11c7d9cc0d5dbb2",
    ),
    RegionSpec(
        "current_status_encoder",
        CURRENT_STATUS_ENCODER_ADDRESS,
        372,
        "75bc71f8bfa89b23935a5ba926ef84d0976d0b348f3b696931f0c318df1e33c5",
    ),
    RegionSpec(
        "hmi_lap_start_status_reducer",
        HMI_STATUS_REDUCER_ADDRESS,
        90,
        "ea740aba79b09d0848c4c5ff8b48f17506c2a5cbdc964f8e1f1ac6e45eef666c",
    ),
    RegionSpec(
        "hmi_laplog_state_assembly",
        0x091E5328,
        32,
        "4c10632b8314b0d096e532bd207f55fad6e4ac16f76e9a813a54c996727dcee8",
    ),
    RegionSpec(
        "nismo_footer_runtime_handler",
        0x091E22C4,
        178,
        "b54f3d370bcdb6d8509d269bf35acabe1c0bfff245894fdfda38c006d725e303",
    ),
    RegionSpec(
        "footer_menu_sheet_initializer",
        0x091EF120,
        162,
        "118d16d7791298b7b32cf5867b33811a5c4b296db39279ca3b53bf6033574183",
    ),
    RegionSpec(
        "laplog_switch_toggle",
        0x091EF210,
        102,
        "6698f6102859057917d8db85d714fe943772a687a3cced5c06789ffa452ae47e",
    ),
    RegionSpec(
        "control_activity_setter",
        ACTIVITY_SETTER_ADDRESS,
        130,
        "6dd0ee3e5b07a85b9799c05b093a4dd880850c89aa7c54acd4a000e26040cc40",
    ),
    RegionSpec(
        "control_auto_sleep_setter",
        AUTO_SLEEP_SETTER_ADDRESS,
        80,
        "9c960f992abc3f09dd43278cf6e3725cbbb55cc0c8d793805192415dc6fe1771",
    ),
    RegionSpec(
        "control_property_copy_sequence",
        0x08A959D4,
        70,
        "a2d635f9ddcfec62e0c6e313b8b37a7509c3a3d9cb402a92e2e64aad2ae4d279",
    ),
    RegionSpec(
        "mfd_file_descriptor_records",
        0x09F0CD20,
        148,
        "ccf7b96d7a1dadc4ca13735e6eeae24ecc179356f1d48153be20b332e8ccedc1",
    ),
    RegionSpec(
        "laplog_text_serializer",
        0x09219F68,
        412,
        "ff1944072a0918de98642fcf33d30ef9aa19385d3bbddb2b182dc9af4a92c5ac",
    ),
)


MESSAGES = (
    MessageSpec(
        0x1195,
        "LAP_START",
        0x09212670,
        0x00530001,
        0x09EFD730,
        "MSG_TYPE_HDLMFD_LAP_START_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1196,
        "LAP_MARK",
        0x092128E0,
        0x00530002,
        0x09EFD764,
        "MSG_TYPE_HDLMFD_LAP_MARK_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1197,
        "LAP_STOP",
        0x09212C2C,
        0x00530003,
        0x09EFD798,
        "MSG_TYPE_HDLMFD_LAP_STOP_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1198,
        "TRAVEL_START",
        0x0921320C,
        0x00530004,
        0x09EFD7CC,
        "MSG_TYPE_HDLMFD_TRAVEL_START_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x1199,
        "TRAVEL_MARK",
        0x092133E4,
        0x00530005,
        0x09EFD804,
        "MSG_TYPE_HDLMFD_TRAVEL_MARK_ANS ERROR!! \tCode = %d\n",
    ),
    MessageSpec(
        0x119A,
        "TRAVEL_STOP",
        0x092137F8,
        0x00530006,
        0x09EFD838,
        "MSG_TYPE_HDLMFD_TRAVEL_STOP_ANS ERROR!! \tCode = %d\n",
    ),
)


BUTTON_IDENTIFIERS = (
    "MFD_ID_BUTTON_HEADER_BTN1",
    "MFD_ID_BUTTON_HEADER_BTN2",
    "MFD_ID_BUTTON_HEADER_BTN3",
    "MFD_ID_BUTTON_HEADER_BTN4",
    "MFD_ID_BUTTON_HEADER_BTN5",
    "MFD_ID_BUTTON_HEADER_BTN6",
    "MFD_ID_BUTTON_HEADER_BTN7",
    "MFD_ID_BUTTON_HEADER_BTN8",
    "MFD_ID_BUTTON_HEADER_BTN9",
    "MFD_ID_BUTTON_HEADER_BTN10",
    "MFD_ID_BUTTON_HEADER_BTN11",
    "MFD_ID_BUTTON_FOOTER_PREV_BTN",
    "MFD_ID_BUTTON_FOOTER_NEXT_BTN",
    "MFD_ID_BUTTON_FOOTER_MENU_BTN",
    "MFD_ID_BUTTON_METER_FORE0",
    "MFD_ID_BUTTON_METER_FORE1",
    "MFD_ID_BUTTON_METER_FORE2",
    "MFD_ID_BUTTON_METER_FORE3",
    "MFD_ID_BUTTON_METER_FORE4",
    "MFD_ID_BUTTON_METER_FORE5",
    "MFD_ID_BUTTON_METER_FORE6",
    "MFD_ID_BUTTON_SCROLL_UP_BTN",
    "MFD_ID_BUTTON_SCROLL_DOWN_BTN",
    "MFD_ID_BUTTON_MFD_SELFCHK_NEXTBUTTON",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON1",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON2",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON3",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON4",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON5",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON6",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON7",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON8",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON9",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON10",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON11",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON12",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON13",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON14",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON15",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON16",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON17",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON18",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON19",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON20",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON21",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON22",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON23",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON24",
    "MFD_ID_BUTTON_MFD_SELFCHK_BUTTON25",
    "MFD_ID_BUTTON_MFD_NISMO_BUTTON1",
)

MENU_IDENTIFIERS = (
    "MFD_ID_MENU_SELECT_MENU",
    "MFD_ID_MENU_STANDARD_5LINE",
    "MFD_ID_MENU_LOGMENU",
    "MFD_ID_MENU_LOGFILE",
    "MFD_ID_MENU_FOOTER_MENU",
)

SHEET_IDENTIFIERS = (
    "MFD_ID_SHEET_MULTI_METER",
    "MFD_ID_SHEET_MULTI_METER_HEADER",
    "MFD_ID_SHEET_MULTI_METER_FOOTER",
    "MFD_ID_SHEET_MULTI_METER_PALETTE",
    "MFD_ID_SHEET_MULTI_METER_DIALOG",
    "MFD_ID_SHEET_FULLSCREEN_CTRL",
    "MFD_ID_SHEET_HEADER_MULTIFUNCTION_TOP",
    "MFD_ID_SHEET_HEADER_MULTIFUNCTION",
    "MFD_ID_SHEET_MULTI_METER_MENU",
    "MFD_ID_SHEET_LOG_MENU",
    "MFD_ID_SHEET_LOG_FILE",
    "MFD_ID_SHEET_LOG_DETAIL",
    "MFD_ID_SHEET_MULTI_METER_FOOTER_MENU",
    "MFD_ID_SHEET_MFD_SELFCHK1",
    "MFD_ID_SHEET_HEADER_MFD_SELFCHK",
    "MFD_ID_SHEET_MFD_SELFCHK2",
    "MFD_ID_SHEET_MFD_SELFCHK3",
    "MFD_ID_SHEET_MFD_SELFCHK4",
    "MFD_ID_SHEET_MFD_NISMO_MODE",
)

CATALOGS = (
    CatalogSpec(
        "button",
        0x0998F1F9,
        0x09990E18,
        0x01702700,
        BUTTON_IDENTIFIERS,
    ),
    CatalogSpec(
        "menu",
        0x099901EC,
        0x09990EE0,
        0x01902700,
        MENU_IDENTIFIERS,
    ),
    CatalogSpec(
        "sheet",
        0x09990AFE,
        0x09990EF4,
        0x01A02700,
        SHEET_IDENTIFIERS,
    ),
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def expect_u16(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> int:
    actual = read_u16(data, address_offset(mapping, address, 2))
    if actual != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected 0x{expected:04x}, got 0x{actual:04x}"
        )
    return actual


def expect_u32(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> int:
    actual = read_u32(data, address_offset(mapping, address, 4))
    if actual != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected {hex32(expected)}, got {hex32(actual)}"
        )
    return actual


def expect_c_string(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: str,
    description: str,
) -> dict[str, Any]:
    encoded = expected.encode("ascii") + b"\x00"
    offset = address_offset(mapping, address, len(encoded))
    if data[offset : offset + len(encoded)] != encoded:
        raise AppImageError(f"{description} mismatch at {hex32(address)}")
    return {
        "ascii": expected,
        "address": hex32(address),
        "file_offset": hex_offset(offset),
    }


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


def verify_pc_long_load(
    data: bytes,
    mapping: AddressMap,
    instruction_address: int,
    register: int,
    expected_literal_address: int,
    expected_value: int,
    description: str,
) -> dict[str, Any]:
    opcode = read_u16(data, address_offset(mapping, instruction_address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != register:
        raise AppImageError(
            f"{description} is not the expected SH-4 mov.l at "
            f"{hex32(instruction_address)}"
        )
    literal_address = pc_relative_long_literal_address(instruction_address, opcode)
    if literal_address != expected_literal_address:
        raise AppImageError(f"{description} literal address mismatch")
    value = expect_u32(
        data,
        mapping,
        literal_address,
        expected_value,
        f"{description} literal value",
    )
    return {
        "instruction_address": hex32(instruction_address),
        "opcode": f"0x{opcode:04x}",
        "destination_register": f"r{register}",
        "literal_address": hex32(literal_address),
        "value": hex32(value),
    }


def verify_pc_word_load(
    data: bytes,
    mapping: AddressMap,
    instruction_address: int,
    register: int,
    expected_literal_address: int,
    expected_value: int,
    description: str,
) -> dict[str, Any]:
    opcode = read_u16(data, address_offset(mapping, instruction_address, 2))
    if opcode & 0xF000 != 0x9000 or (opcode >> 8) & 0xF != register:
        raise AppImageError(
            f"{description} is not the expected SH-4 mov.w at "
            f"{hex32(instruction_address)}"
        )
    literal_address = pc_relative_word_literal_address(instruction_address, opcode)
    if literal_address != expected_literal_address:
        raise AppImageError(f"{description} literal address mismatch")
    value = expect_u16(
        data,
        mapping,
        literal_address,
        expected_value,
        f"{description} literal value",
    )
    return {
        "instruction_address": hex32(instruction_address),
        "opcode": f"0x{opcode:04x}",
        "destination_register": f"r{register}",
        "literal_address": hex32(literal_address),
        "value": f"0x{value:04x}",
    }


def verify_catalog(
    data: bytes,
    mapping: AddressMap,
    spec: CatalogSpec,
) -> list[dict[str, Any]]:
    cursor = spec.identifier_start
    records = []
    for index, identifier in enumerate(spec.identifiers):
        string = expect_c_string(
            data,
            mapping,
            cursor,
            identifier,
            f"{spec.name} resource identifier {index}",
        )
        resource_id_address = spec.id_table + index * 4
        expected_resource_id = spec.id_prefix | (0x11 + index)
        resource_id = expect_u32(
            data,
            mapping,
            resource_id_address,
            expected_resource_id,
            f"{spec.name} resource ID {index}",
        )
        records.append(
            {
                "index": index,
                "identifier": identifier,
                "identifier_address": string["address"],
                "resource_id_address": hex32(resource_id_address),
                "resource_id": hex32(resource_id),
            }
        )
        cursor += len(identifier.encode("ascii")) + 1
    return records


def catalog_index(
    records: list[dict[str, Any]],
    identifier: str,
) -> dict[str, Any]:
    for record in records:
        if record["identifier"] == identifier:
            return record
    raise AppImageError(f"resource identifier not found: {identifier}")


def decode_dispatch_table(
    data: bytes,
    mapping: AddressMap,
    address: int,
    count: int,
) -> list[tuple[int, int]]:
    records = []
    for index in range(count):
        record_address = address + index * 8
        request_id = read_u32(data, address_offset(mapping, record_address, 4))
        handler = read_u32(data, address_offset(mapping, record_address + 4, 4))
        records.append((request_id, handler))
    return records


def verify_message_dispatch(
    data: bytes,
    mapping: AddressMap,
) -> list[dict[str, Any]]:
    actual = decode_dispatch_table(
        data,
        mapping,
        HDLMFD_DISPATCH_TABLE_ADDRESS,
        len(MESSAGES),
    )
    expected = [(spec.request_id, spec.handler) for spec in MESSAGES]
    if actual != expected:
        raise AppImageError(
            "lap and travel HDLMFD dispatch table does not match the expected set"
        )
    records = []
    for index, spec in enumerate(MESSAGES):
        diagnostic = expect_c_string(
            data,
            mapping,
            spec.diagnostic_address,
            spec.diagnostic,
            f"{spec.name} answer diagnostic",
        )
        records.append(
            {
                "request_id": f"0x{spec.request_id:04x}",
                "name": spec.name,
                "dispatch_record_address": hex32(
                    HDLMFD_DISPATCH_TABLE_ADDRESS + index * 8
                ),
                "handler": hex32(spec.handler),
                "answer_code": hex32(spec.answer_code),
                "answer_diagnostic": diagnostic,
            }
        )
    return records


def verify_sender_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expected_opcodes = {
        0x091E84E8: 0x6843,
        0x091E84EA: 0x6953,
        0x091E84EC: 0x6A63,
        0x091E84EE: 0x6B73,
        0x091E84F8: 0x688D,
        0x091E84FA: 0x699D,
        0x091E8504: 0x61E3,
        0x091E8506: 0x7108,
        0x091E8508: 0x2181,
        0x091E850A: 0x7102,
        0x091E850C: 0x2191,
        0x091E850E: 0x1EA3,
        0x091E8510: 0x1EB4,
        0x091E8512: 0x1EC5,
        0x091E8514: 0x1ED6,
        0x091E8516: 0xE048,
        0x091E8518: 0x02EE,
        0x091E851A: 0x1E27,
    }
    for address, opcode in expected_opcodes.items():
        expect_u16(data, mapping, address, opcode, "message sender opcode")
    queue = verify_pc_long_load(
        data,
        mapping,
        0x091E851C,
        1,
        0x091E8544,
        0x0CBFED44,
        "HMI to HDLMFD queue global",
    )
    send = verify_pc_long_load(
        data,
        mapping,
        0x091E851E,
        2,
        0x091E8548,
        0x08209D74,
        "HMI to HDLMFD queue sender",
    )
    return {
        "entry": hex32(MESSAGE_SENDER_ADDRESS),
        "size_bytes": 32,
        "fields": [
            {"offset": "0x08", "width": 2, "source": "r4", "name": "request_id"},
            {"offset": "0x0a", "width": 2, "source": "r5", "name": "operation"},
            {"offset": "0x0c", "width": 4, "source": "r6", "name": "data[0]"},
            {"offset": "0x10", "width": 4, "source": "r7", "name": "data[1]"},
            {
                "offset": "0x14",
                "width": 4,
                "source": "stack argument 0",
                "name": "data[2]",
            },
            {
                "offset": "0x18",
                "width": 4,
                "source": "stack argument 1",
                "name": "data[3]",
            },
            {
                "offset": "0x1c",
                "width": 4,
                "source": "stack argument 2",
                "name": "data[4]",
            },
        ],
        "queue": queue,
        "send_function": send,
    }


def verify_hmi_protocol(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    message_loads = (
        ("LAP_STOP", 0x091E69B8, 0x091E6A3E, 0x1197),
        ("TRAVEL_STOP", 0x091E6A10, 0x091E6A42, 0x119A),
        ("LAP_START enabled", 0x091E6B10, 0x091E6C2A, 0x1195),
        ("LAP_START normal", 0x091E6B26, 0x091E6C2A, 0x1195),
        ("TRAVEL_START", 0x091E6B66, 0x091E6C2C, 0x1198),
        ("LAP_MARK", 0x091E6BD0, 0x091E6C2E, 0x1196),
        ("TRAVEL_MARK", 0x091E6C02, 0x091E6C30, 0x1199),
    )
    loads = [
        {
            "context": context,
            "load": verify_pc_word_load(
                data,
                mapping,
                instruction,
                4,
                literal,
                value,
                f"{context} request ID",
            ),
        }
        for context, instruction, literal, value in message_loads
    ]

    expect_u16(data, mapping, 0x091E6AB8, 0x880A, "lap scene comparison")
    expect_u16(data, mapping, 0x091E6B3C, 0x880B, "travel scene comparison")
    expect_u16(data, mapping, 0x091E6BA6, 0x880A, "lap mark state comparison")
    expect_u16(data, mapping, 0x091E6BEA, 0x880B, "travel mark state comparison")

    laplog_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E6AF4,
        1,
        0x091E6C64,
        LAPLOG_SWITCH_GETTER_ADDRESS,
        "LAP_START LapLogSw getter",
    )
    status_base = verify_pc_long_load(
        data,
        mapping,
        0x091E6AFE,
        1,
        0x091E6C68,
        0x0C8227E0,
        "LAP_START status structure base",
    )
    expect_u16(
        data,
        mapping,
        0x091E6B00,
        0x511E,
        "LAP_START status load at base plus 0x38",
    )
    expect_u16(data, mapping, 0x091E6B12, 0x6503, "LAP_START operation value")
    expect_u16(data, mapping, 0x091E6B14, 0x66C3, "LAP_START data[0]")
    expect_u16(data, mapping, 0x091E6B18, 0x6703, "enabled LAP_START data[1]")
    expect_u16(data, mapping, 0x091E6B28, 0xE501, "normal LAP_START operation")
    expect_u16(data, mapping, 0x091E6B2A, 0x66C3, "normal LAP_START data[0]")
    expect_u16(data, mapping, 0x091E6B2C, 0xE700, "normal LAP_START data[1]")

    status_reducer = verify_pc_long_load(
        data,
        mapping,
        0x091E5328,
        1,
        0x091E53A4,
        HMI_STATUS_REDUCER_ADDRESS,
        "HMI lap-start status reducer",
    )
    state_base = verify_pc_long_load(
        data,
        mapping,
        0x091E532E,
        8,
        0x091E5384,
        0x0C8227A0,
        "HMI state base",
    )
    return {
        "request_loads": loads,
        "scene_values": {
            "10": {
                "direct_behavior": "emits LAP_START, LAP_MARK, and LAP_STOP requests",
                "page_name": "Time Logger",
                "page_name_evidence": "high-confidence inference",
            },
            "11": {
                "direct_behavior": "emits TRAVEL_START, TRAVEL_MARK, and TRAVEL_STOP requests",
                "page_name": "Drivers Notes",
                "page_name_evidence": "direct compiled diagnostic",
            },
        },
        "lap_start": {
            "operation": 1,
            "data_0": "32-bit event value loaded from the HMI event at offset 0x18",
            "data_1": {
                "value_when_enabled": 1,
                "condition": "LapLogSw equals 1 and the reduced HMI status equals 0",
                "value_otherwise": 0,
            },
            "data_2_to_4": [0, 0, 0],
            "laplog_getter": laplog_getter,
            "status_structure_base": status_base,
            "status_field_address": "0x0c822818",
        },
        "state_assembly": {
            "status_reducer": status_reducer,
            "state_base": state_base,
            "status_offset": "0x78",
            "laplog_switch_offset": "0x7c",
        },
        "interpretation_limit": (
            "The scene-10 name follows from its complete LAP request set, the "
            "adjacent directly named Drivers Notes scene, and compiled Time "
            "Logger strings. No single recovered symbol directly binds the "
            "numeric scene value 10 to that display name."
        ),
    }


def verify_lap_start_handler(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    status_encoder = verify_pc_long_load(
        data,
        mapping,
        0x092126A2,
        1,
        0x092127B4,
        CURRENT_STATUS_ENCODER_ADDRESS,
        "LAP_START current-status encoder",
    )
    standard_start = verify_pc_long_load(
        data,
        mapping,
        0x09212726,
        1,
        0x092127D0,
        0x09210474,
        "ordinary lap-start initializer",
    )
    laplog_state = verify_pc_long_load(
        data,
        mapping,
        0x0921272C,
        10,
        0x092127D4,
        0x0C9E63E8,
        "detailed LapLog state",
    )
    detail_initializer = verify_pc_long_load(
        data,
        mapping,
        0x0921275A,
        1,
        0x092127DC,
        LAPLOG_INITIALIZER_ADDRESS,
        "detailed LapLog initializer",
    )
    expect_u16(data, mapping, 0x0921274C, 0x912C, "LapLog readiness mask load")
    readiness_mask = expect_u16(
        data,
        mapping,
        0x092127A8,
        0x05F0,
        "LapLog readiness mask literal",
    )
    expect_u16(data, mapping, 0x0921274E, 0x2218, "LapLog readiness mask test")
    expect_u16(data, mapping, 0x09212752, 0x58B4, "LAP_START data[1] load")
    expect_u16(data, mapping, 0x09212756, 0x8801, "LAP_START data[1] comparison")
    expect_u16(data, mapping, 0x09212764, 0x2A81, "LapLog active-state write")

    buffer_base = verify_pc_long_load(
        data,
        mapping,
        0x092107A0,
        4,
        0x092107F4,
        0x0EC46DC0,
        "detailed LapLog buffer",
    )
    buffer_size = verify_pc_long_load(
        data,
        mapping,
        0x0921079C,
        5,
        0x092107EC,
        0x00021778,
        "detailed LapLog buffer size",
    )
    request_id = verify_pc_word_load(
        data,
        mapping,
        0x092107A8,
        4,
        0x092107EA,
        0x1195,
        "detailed LapLog initializer request ID",
    )
    file_setup = verify_pc_long_load(
        data,
        mapping,
        0x092107AE,
        1,
        0x092107FC,
        0x09211344,
        "detailed LapLog file setup",
    )
    record_setup = verify_pc_long_load(
        data,
        mapping,
        0x092107B4,
        1,
        0x09210800,
        0x09210F58,
        "detailed LapLog record setup",
    )
    return {
        "entry": hex32(LAP_START_HANDLER_ADDRESS),
        "status_encoder": status_encoder,
        "ordinary_lap_timer": {
            "initializer": standard_start,
            "runs_before_detailed_log_decision": True,
        },
        "detailed_log_gate": {
            "message_field": "data[1] at message offset 0x10",
            "required_value": 1,
            "current_status_mask": f"0x{readiness_mask:04x}",
            "required_mask_result": 0,
            "state": laplog_state,
            "state_value_written": 1,
            "initializer": detail_initializer,
        },
        "detailed_initializer": {
            "entry": hex32(LAPLOG_INITIALIZER_ADDRESS),
            "buffer": buffer_base,
            "buffer_size": buffer_size,
            "request_id": request_id,
            "file_setup": file_setup,
            "record_setup": record_setup,
        },
        "conclusion": (
            "LAP_START always initializes ordinary lap timing after its status "
            "checks. data[1] equals 1 requests the additional detailed LapLog "
            "path, which is accepted only when status mask 0x05f0 is clear."
        ),
    }


def verify_property_copy_contract(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    property_names = (
        "Layer",
        "Activity",
        "AutoSleepMode",
        "Visibility",
        "Transparency",
    )
    cursor = 0x0998C3A1
    property_strings = []
    for name in property_names:
        property_strings.append(
            expect_c_string(
                data,
                mapping,
                cursor,
                name,
                f"control property {name}",
            )
        )
        cursor += len(name) + 1

    pairs = (
        ("Layer", 0x08A959D4, 0x08A95CC0, 0x08ACCCC0, 0x08A959DA, 0x08A95CC4, 0x08A995B0),
        ("Activity", 0x08A959E2, 0x08A95CC8, 0x08ACEC38, 0x08A959E8, 0x08A95CCC, ACTIVITY_SETTER_ADDRESS),
        ("AutoSleepMode", 0x08A959F0, 0x08A95CD0, 0x08ACE71C, 0x08A959F6, 0x08A95CD4, AUTO_SLEEP_SETTER_ADDRESS),
        ("Visibility", 0x08A959FE, 0x08A95CD8, 0x08ACE7B8, 0x08A95A04, 0x08A95CDC, 0x08A9D080),
        ("Transparency", 0x08A95A0C, 0x08A95CE0, 0x08ACEA30, 0x08A95A12, 0x08A95CE4, 0x08A9C760),
    )
    records = []
    for name, getter_at, getter_literal, getter, setter_at, setter_literal, setter in pairs:
        records.append(
            {
                "property": name,
                "getter": verify_pc_long_load(
                    data,
                    mapping,
                    getter_at,
                    1,
                    getter_literal,
                    getter,
                    f"{name} property-copy getter",
                ),
                "setter": verify_pc_long_load(
                    data,
                    mapping,
                    setter_at,
                    1,
                    setter_literal,
                    setter,
                    f"{name} property-copy setter",
                ),
            }
        )
    return {
        "property_strings": property_strings,
        "copy_sequence": records,
        "identified_operations": {
            hex32(ACTIVITY_SETTER_ADDRESS): "Activity setter",
            hex32(AUTO_SLEEP_SETTER_ADDRESS): "AutoSleepMode setter",
        },
    }


def verify_resource_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    catalogs = {spec.name: verify_catalog(data, mapping, spec) for spec in CATALOGS}
    selected = {
        "footer_menu_button": catalog_index(
            catalogs["button"], "MFD_ID_BUTTON_FOOTER_MENU_BTN"
        ),
        "nismo_button": catalog_index(
            catalogs["button"], "MFD_ID_BUTTON_MFD_NISMO_BUTTON1"
        ),
        "footer_menu": catalog_index(
            catalogs["menu"], "MFD_ID_MENU_FOOTER_MENU"
        ),
        "multi_meter_sheet": catalog_index(
            catalogs["sheet"], "MFD_ID_SHEET_MULTI_METER"
        ),
        "footer_menu_sheet": catalog_index(
            catalogs["sheet"], "MFD_ID_SHEET_MULTI_METER_FOOTER_MENU"
        ),
        "nismo_sheet": catalog_index(
            catalogs["sheet"], "MFD_ID_SHEET_MFD_NISMO_MODE"
        ),
    }
    expected_globals = {
        FOOTER_MENU_BUTTON_GLOBAL: int(selected["footer_menu_button"]["resource_id"], 16),
        NISMO_BUTTON_GLOBAL: int(selected["nismo_button"]["resource_id"], 16),
        FOOTER_MENU_GLOBAL: int(selected["footer_menu"]["resource_id"], 16),
        MULTI_METER_SHEET_GLOBAL: int(selected["multi_meter_sheet"]["resource_id"], 16),
        FOOTER_MENU_SHEET_GLOBAL: int(selected["footer_menu_sheet"]["resource_id"], 16),
        NISMO_SHEET_GLOBAL: int(selected["nismo_sheet"]["resource_id"], 16),
    }
    globals_report = []
    for address, expected in expected_globals.items():
        expect_u32(data, mapping, address, expected, "selected MFD resource global")
        globals_report.append(
            {"address": hex32(address), "resource_id": hex32(expected)}
        )

    property_contract = verify_property_copy_contract(data, mapping)
    runtime = {
        "nismo_getter": verify_pc_long_load(
            data,
            mapping,
            0x091E22F8,
            1,
            0x091E237C,
            NISMO_GETTER_ADDRESS,
            "Nismo footer runtime getter",
        ),
        "required_current_sheet": verify_pc_long_load(
            data,
            mapping,
            0x091E2304,
            8,
            0x091E2380,
            MULTI_METER_SHEET_GLOBAL,
            "Nismo base Multi Meter sheet global",
        ),
        "activity_setter": verify_pc_long_load(
            data,
            mapping,
            0x091E2320,
            1,
            0x091E238C,
            ACTIVITY_SETTER_ADDRESS,
            "Nismo footer button Activity setter",
        ),
        "auto_sleep_setter_first": verify_pc_long_load(
            data,
            mapping,
            0x091E2332,
            1,
            0x091E2394,
            AUTO_SLEEP_SETTER_ADDRESS,
            "Nismo footer button AutoSleepMode setter",
        ),
        "auto_sleep_setter_second": verify_pc_long_load(
            data,
            mapping,
            0x091E233C,
            1,
            0x091E2394,
            AUTO_SLEEP_SETTER_ADDRESS,
            "Nismo footer button alternate AutoSleepMode setter",
        ),
    }
    expect_u16(data, mapping, 0x091E231A, 0x880A, "Nismo Time Logger scene")

    footer_initializer = {
        "footer_button_global": verify_pc_long_load(
            data,
            mapping,
            0x091EF132,
            1,
            0x091EF1C8,
            FOOTER_MENU_BUTTON_GLOBAL,
            "footer-menu button global",
        ),
        "activity_setter": verify_pc_long_load(
            data,
            mapping,
            0x091EF13E,
            1,
            0x091EF1D0,
            ACTIVITY_SETTER_ADDRESS,
            "footer-menu initial Activity setter",
        ),
        "footer_menu_global": verify_pc_long_load(
            data,
            mapping,
            0x091EF15A,
            1,
            0x091EF1E0,
            FOOTER_MENU_GLOBAL,
            "footer menu resource global",
        ),
        "laplog_switch_getter": verify_pc_long_load(
            data,
            mapping,
            0x091EF180,
            1,
            0x091EF1F4,
            LAPLOG_SWITCH_GETTER_ADDRESS,
            "footer-menu LapLogSw getter",
        ),
    }
    expect_u16(data, mapping, 0x091EF144, 0xE500, "footer button initially inactive")

    callback_records = []
    callback_specs = (
        (0x09EFC824, FOOTER_MENU_BUTTON_GLOBAL, 0x00000004, 0x091E22C4),
        (0x09EFC830, FOOTER_MENU_BUTTON_GLOBAL, 0x00000400, 0x091E22C4),
        (0x09EFC83C, FOOTER_MENU_BUTTON_GLOBAL, 0x00008000, 0x091E22C4),
        (0x09F01220, FOOTER_MENU_SHEET_GLOBAL, 0x00000004, 0x091EF11C),
        (0x09F0122C, FOOTER_MENU_SHEET_GLOBAL, 0x80000003, 0x091E8144),
        (0x09F01238, FOOTER_MENU_GLOBAL, 0x00000080, 0x091EF20C),
    )
    for address, object_global, event, handler in callback_specs:
        expect_u32(data, mapping, address, object_global, "MFD callback object")
        expect_u32(data, mapping, address + 4, event, "MFD callback event")
        expect_u32(data, mapping, address + 8, handler, "MFD callback handler")
        callback_records.append(
            {
                "address": hex32(address),
                "object_global": hex32(object_global),
                "event": hex32(event),
                "handler": hex32(handler),
            }
        )

    ui_strings = [
        expect_c_string(data, mapping, 0x098C2C20, "USB LOGGING", "USB logging label"),
        expect_c_string(data, mapping, 0x098C2C2C, "NO USB", "USB absent label"),
        expect_c_string(data, mapping, 0x098C2C34, "USB FULL", "USB full label"),
        expect_c_string(data, mapping, 0x098C2C40, "MARK", "lap mark label"),
        expect_c_string(data, mapping, 0x098C2CE4, "GEAR POSITION", "Gear Position label"),
        expect_c_string(data, mapping, 0x098C2CF4, "DRIVERS NOTES", "Drivers Notes label"),
        expect_c_string(data, mapping, 0x098C2D10, "TIME LOGGER", "Time Logger label"),
    ]
    return {
        "catalogs": catalogs,
        "selected_resources": selected,
        "selected_globals": globals_report,
        "callbacks": callback_records,
        "property_identification": property_contract,
        "footer_menu_initialization": footer_initializer,
        "nismo_runtime": {
            **runtime,
            "required_nismo_value": 1,
            "required_translated_scene": 10,
            "effect": (
                "sets Activity on MFD_ID_BUTTON_FOOTER_MENU_BTN and adjusts "
                "that button's AutoSleepMode according to the secondary scene state"
            ),
        },
        "visible_strings": ui_strings,
        "conclusion": (
            "Nismo mode enables the compiled footer-menu button on translated "
            "scene 10. The footer-menu sheet and menu are bound to the LapLogSw "
            "toggle, and the same UI resource set contains USB LOGGING status text."
        ),
        "interpretation_limit": (
            "The static chain strongly identifies the user-facing feature as "
            "USB logging for Time Logger. The resource package does not expose "
            "a recovered symbol that directly binds the USB LOGGING string to "
            "the LapLogSw setter, so that final label-to-action relationship "
            "remains an inference pending runtime observation."
        ),
    }


def verify_file_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    strings = {
        "lap_time_list": expect_c_string(
            data,
            mapping,
            0x09F0CFBC,
            "/USER/MFD/CTL/TIMELIST.dat",
            "lap time-list path",
        ),
        "time_prefix": expect_c_string(data, mapping, 0x09F0D104, "TIME", "time prefix"),
        "time_temp": expect_c_string(
            data,
            mapping,
            0x09F0D10C,
            "/USER/MFD/TIME/TIMETEMP.dat",
            "lap time temporary path",
        ),
        "time_root": expect_c_string(
            data, mapping, 0x09F0D138, "/USER/MFD/TIME", "lap time root"
        ),
        "tlog_prefix": expect_c_string(data, mapping, 0x09F0D148, "TLOG", "TLOG prefix"),
        "tlog_temp": expect_c_string(
            data,
            mapping,
            0x09F0D150,
            "/MFD/TLOG/TLOGTEMP.dat",
            "detailed LapLog temporary path",
        ),
        "tlog_root": expect_c_string(
            data, mapping, 0x09F0D178, "/MFD/TLOG", "detailed LapLog root"
        ),
        "csv_header": expect_c_string(
            data,
            mapping,
            0x09F0D5B8,
            "Date,Clock,Button,Sect,Section Time,Total Time \n",
            "detailed LapLog header",
        ),
        "start": expect_c_string(data, mapping, 0x09F0D60C, "START ,", "start row"),
        "stop": expect_c_string(data, mapping, 0x09F0D614, "STOP  ,", "stop row"),
        "marker": expect_c_string(data, mapping, 0x09F0D61C, "MARKER,", "marker row"),
        "end": expect_c_string(data, mapping, 0x09F0D624, "END   ,", "end row"),
        "cf_copy": expect_c_string(
            data,
            mapping,
            0x09F0E318,
            "  mode : 26       CF -> HDD COPY \n",
            "CF to HDD debug operation",
        ),
        "laplog_cf_counter": expect_c_string(
            data,
            mapping,
            0x09F04B94,
            " - file_num_laplog_cf   : %d\n",
            "LapLog CF counter diagnostic",
        ),
    }

    descriptor_pointers = {
        "tlog_records": [],
        "time_record": [],
        "time_list_record": [],
    }
    for record_address in (0x09F0CD20, 0x09F0CD44, 0x09F0CD68):
        fields = (
            (record_address + 0x0C, 0x09F0D178, "root"),
            (record_address + 0x10, 0x09F0D168, "temporary filename"),
            (record_address + 0x14, 0x09F0D150, "temporary path"),
            (record_address + 0x18, 0x09F0D148, "prefix"),
        )
        descriptor_pointers["tlog_records"].append(
            {
                name: hex32(
                    expect_u32(
                        data,
                        mapping,
                        address,
                        target,
                        f"TLOG descriptor {name}",
                    )
                )
                for address, target, name in fields
            }
        )
    for address, target, name in (
        (0x09F0CD98, 0x09F0D138, "root"),
        (0x09F0CD9C, 0x09F0D128, "temporary filename"),
        (0x09F0CDA0, 0x09F0D10C, "temporary path"),
        (0x09F0CDA4, 0x09F0D104, "prefix"),
    ):
        descriptor_pointers["time_record"].append(
            {
                "field": name,
                "pointer_address": hex32(address),
                "value": hex32(
                    expect_u32(data, mapping, address, target, f"TIME descriptor {name}")
                ),
            }
        )
    for address, target, name in (
        (0x09F0CF04, 0x09F0CFD8, "filename"),
        (0x09F0CF08, 0x09F0CFBC, "path"),
    ):
        descriptor_pointers["time_list_record"].append(
            {
                "field": name,
                "pointer_address": hex32(address),
                "value": hex32(
                    expect_u32(
                        data, mapping, address, target, f"time-list descriptor {name}"
                    )
                ),
            }
        )

    serializer_loads = [
        verify_pc_long_load(
            data,
            mapping,
            0x09219F88,
            5,
            0x0921A128,
            0x09F0D5B8,
            "LapLog serializer header",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x0921A01E,
            5,
            0x0921A134,
            0x09F0D60C,
            "LapLog serializer START row",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x0921A024,
            5,
            0x0921A138,
            0x09F0D614,
            "LapLog serializer STOP row",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x0921A02A,
            5,
            0x0921A13C,
            0x09F0D61C,
            "LapLog serializer MARKER row",
        ),
        verify_pc_long_load(
            data,
            mapping,
            0x0921A030,
            5,
            0x0921A140,
            0x09F0D624,
            "LapLog serializer END row",
        ),
    ]
    return {
        "strings": strings,
        "descriptor_pointers": descriptor_pointers,
        "serializer": {
            "entry": "0x09219f68",
            "record_size_bytes": 32,
            "loads": serializer_loads,
        },
        "storage_roles": {
            "/USER/MFD/TIME": "ordinary lap-time records",
            "/MFD/TLOG": "optional detailed LapLog records",
        },
        "medium_boundary": (
            "The visible UI says USB while internal diagnostics and counters use "
            "CF. Static analysis proves the paths and labels but not the physical "
            "mount implementation on the target unit."
        ),
    }


def analyze_mfd_laplog(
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
        "message_sender": verify_sender_contract(data, mapping),
        "message_dispatch": verify_message_dispatch(data, mapping),
        "hmi_protocol": verify_hmi_protocol(data, mapping),
        "lap_start_handler": verify_lap_start_handler(data, mapping),
        "nismo_footer_and_resources": verify_resource_contract(data, mapping),
        "file_contract": verify_file_contract(data, mapping),
        "findings": [
            (
                "Requests 0x1195 through 0x119a are LAP_START, LAP_MARK, "
                "LAP_STOP, TRAVEL_START, TRAVEL_MARK, and TRAVEL_STOP. Each "
                "request has an exact HDLMFD handler and matching answer code."
            ),
            (
                "Translated scene 10 emits the complete LAP request family. "
                "Scene 11 emits the TRAVEL family and is directly named as "
                "Drivers Notes, making scene 10 the inferred Time Logger page."
            ),
            (
                "LAP_START data[1] is a detailed-log request. A value of 1 "
                "enters the extra LapLog initializer when status mask 0x05f0 "
                "is clear; ordinary lap timing is initialized independently."
            ),
            (
                "The compiled MFD resource catalog identifies the Nismo runtime "
                "object as MFD_ID_BUTTON_FOOTER_MENU_BTN, not an unnamed object."
            ),
            (
                "Nismo mode activates the Time Logger footer-menu button. The "
                "footer menu is wired to LapLogSw and the UI contains USB "
                "LOGGING, NO USB, and USB FULL states."
            ),
            (
                "Ordinary lap-time files use /USER/MFD/TIME, while detailed "
                "LapLog files use /MFD/TLOG and a comma-separated text format."
            ),
        ],
        "engineering_consequences": {
            "nismo_scope": (
                "The recovered Nismo effect is a logging feature on the Time "
                "Logger page. No new gauge scale, CAN subscription, or numeric "
                "metric is introduced by this path."
            ),
            "activation_dependency": (
                "LapLogSw alone does not force detailed logging. The HMI sends "
                "the request bit only when its reduced status is zero, and the "
                "HDLMFD task applies a second readiness mask before enabling it."
            ),
            "verification_next": (
                "A software harness should exercise data[1] values 0 and 1, all "
                "0x05f0 readiness bits, file-open and full-media failures, and "
                "START, MARKER, STOP, and END serialization before hardware use."
            ),
        },
        "interpretation_limits": [
            "This report proves static relationships for one exact APP.BIN hash.",
            (
                "Scene 10 is identified as Time Logger by converging static "
                "evidence rather than a recovered direct scene-name symbol."
            ),
            (
                "The final USB LOGGING label-to-LapLogSw binding is a strong "
                "resource and control-flow inference pending runtime observation."
            ),
            (
                "The UI term USB and internal term CF are not assumed to name "
                "different physical media without target-system validation."
            ),
            (
                "No console command was executed, no CAN frame was read or sent, "
                "and no firmware, configuration, storage, or hardware was changed."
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
        report = analyze_mfd_laplog(args.app, record, args.manifest_path)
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

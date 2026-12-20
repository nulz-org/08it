#!/usr/bin/env python3
"""Verify the compiled MFD Nismo controls, state, and runtime consumers."""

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
        sh_conditional_branch_target,
        verify_input,
        write_report,
    )
    from .app_mfd_laplog import verify_property_copy_contract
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
        sh_conditional_branch_target,
        verify_input,
        write_report,
    )
    from app_mfd_laplog import verify_property_copy_contract


SCHEMA_VERSION = 1
CODE_SCAN_END_ADDRESS = 0x09800000

NISMO_FLAG_ADDRESS = 0x0A171C44
LAPLOG_SWITCH_ADDRESS = 0x0A171C40
STATE_READY_FLAG_ADDRESS = 0x0A170CE8
NISMO_GETTER_ADDRESS = 0x091E915C
NISMO_SETTER_ADDRESS = 0x091E9170
LAPLOG_GETTER_ADDRESS = 0x091E9148
LAPLOG_SETTER_ADDRESS = 0x091E9134
SAVE_REQUEST_ADDRESS = 0x091E6FD4
RESTORE_STATE_ADDRESS = 0x091E7040

NISMO_SHEET_IDENTIFIER_ADDRESS = 0x09990D0C
NISMO_SHEET_HANDLER_SLOT = 0x09990D28
NISMO_SHEET_HANDLER_ADDRESS = 0x091EF5D0
FOOTER_MENU_BUTTON_GLOBAL = 0x09990E4C
NISMO_BUTTON_GLOBAL = 0x09990EDC
FOOTER_MENU_GLOBAL = 0x09990EF0
MULTI_METER_SHEET_GLOBAL = 0x09990EF4
FOOTER_MENU_SHEET_GLOBAL = 0x09990F24
NISMO_SHEET_GLOBAL = 0x09990F3C


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class CallbackSpec:
    object_global: int
    event: int
    handler: int


REGIONS = (
    RegionSpec(
        "mfd_p1_2_special_event_dispatch",
        0x091E127C,
        116,
        "e1227a86dec4e26589f9c0d1447a2b14c1535e534a71e69c61396c2f4a6b5ee4",
    ),
    RegionSpec(
        "special_function_scene_gate",
        0x091E3864,
        68,
        "23b960b35744e72c1a622820e9d7e6edee277a1bcdb3b54f665c79b411da3c3b",
    ),
    RegionSpec(
        "nismo_runtime_object_handler",
        0x091E22C4,
        178,
        "b54f3d370bcdb6d8509d269bf35acabe1c0bfff245894fdfda38c006d725e303",
    ),
    RegionSpec(
        "nismo_ui_render",
        0x091EF374,
        128,
        "c0a840595c5d73a2923c869c3bea7356a096181ddd82b2331b44863bbd617af2",
    ),
    RegionSpec(
        "nismo_toggle_handler",
        0x091EF430,
        186,
        "6b053478d4847bfaa194a3ec6af3f388933ddedd3d3722a35cb869ebc458a0de",
    ),
    RegionSpec(
        "nismo_save_request",
        SAVE_REQUEST_ADDRESS,
        80,
        "82270e7cabab19c820eb641e70bfdb1768779cee9d383eb87bab98fb09a7e2dd",
    ),
    RegionSpec(
        "nismo_state_restore",
        RESTORE_STATE_ADDRESS,
        134,
        "6cf711478122ef09cd949024e42d1d3f0988052d6ea890e6a788bc117320f283",
    ),
    RegionSpec(
        "nismo_and_laplog_state_accessors",
        LAPLOG_SETTER_ADDRESS,
        80,
        "5b6c310f9b07692810173a04654b8df8365b7e3c88dcf1fe73864d3d601e5ea2",
    ),
    RegionSpec(
        "laplog_status_render",
        0x091EF11C,
        166,
        "61a968ecaf6239b0a03e253be8691d8e75710f6d4088b036fa833ccc9269bc38",
    ),
    RegionSpec(
        "laplog_toggle_handler",
        0x091EF20C,
        106,
        "38c14b379adc4fd9b4c5ad88507f43a14e5cd84762f44f564bd1d2be894e6282",
    ),
    RegionSpec(
        "laplog_answer_handler",
        0x091EF2D0,
        124,
        "2ca8d2be40d4e2fefeed2a1c50a7ecc7910e032316441fbfb66ea1cad915ccf1",
    ),
    RegionSpec(
        "nismo_answer_handler",
        0x091EF570,
        70,
        "212dd5d17214a479384e7ca9d0b304cc8e86a2049a28e89f11232c3785078d4b",
    ),
    RegionSpec(
        "nismo_sheet_handler",
        NISMO_SHEET_HANDLER_ADDRESS,
        152,
        "d0aff0c5ba0a636616dd0641d189b156b63cdb51e2402a770ecc6d8efe78ac34",
    ),
    RegionSpec(
        "nismo_callback_table",
        0x09F01330,
        72,
        "4ac35c7761f566726dea45bd065f7bd9bfcb65f004d7fd2848ea06eac8a93099",
    ),
    RegionSpec(
        "laplog_callback_table",
        0x09F01220,
        36,
        "9a83714888ee93ebbf52ee2e838a9cf16504dcf365cd13003fadf5e385fe01d8",
    ),
    RegionSpec(
        "nismo_runtime_callback_table",
        0x09EFC824,
        36,
        "c9d3c65329b3b1d2f9295872552bea8ff51c81dc75c8a76d341986bc29cbdc61",
    ),
    RegionSpec(
        "hmi_laplog_state_assembly",
        0x091E5328,
        32,
        "4c10632b8314b0d096e532bd207f55fad6e4ac16f76e9a813a54c996727dcee8",
    ),
    RegionSpec(
        "laplog_message_decision",
        0x091E6AF4,
        62,
        "9987447cb0a4d35c11d1dfe60c56897d5db6182b0860a67049f103b18dd1017f",
    ),
)


NISMO_CALLBACKS = (
    CallbackSpec(NISMO_SHEET_GLOBAL, 0x00000004, 0x091EF374),
    CallbackSpec(NISMO_SHEET_GLOBAL, 0x80000003, 0x091E8144),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00000001, 0x091EF430),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00000004, 0x091EF430),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00400000, 0x091EF430),
    CallbackSpec(NISMO_BUTTON_GLOBAL, 0x00800000, 0x091EF430),
)

LAPLOG_CALLBACKS = (
    CallbackSpec(FOOTER_MENU_SHEET_GLOBAL, 0x00000004, 0x091EF11C),
    CallbackSpec(FOOTER_MENU_SHEET_GLOBAL, 0x80000003, 0x091E8144),
    CallbackSpec(FOOTER_MENU_GLOBAL, 0x00000080, 0x091EF20C),
)

NISMO_RUNTIME_CALLBACKS = (
    CallbackSpec(FOOTER_MENU_BUTTON_GLOBAL, 0x00000004, 0x091E22C4),
    CallbackSpec(FOOTER_MENU_BUTTON_GLOBAL, 0x00000400, 0x091E22C4),
    CallbackSpec(FOOTER_MENU_BUTTON_GLOBAL, 0x00008000, 0x091E22C4),
)

RESOURCE_GLOBAL_VALUES = {
    FOOTER_MENU_BUTTON_GLOBAL: 0x0170271E,
    NISMO_BUTTON_GLOBAL: 0x01702742,
    FOOTER_MENU_GLOBAL: 0x01902715,
    MULTI_METER_SHEET_GLOBAL: 0x01A02711,
    FOOTER_MENU_SHEET_GLOBAL: 0x01A0271D,
    NISMO_SHEET_GLOBAL: 0x01A02723,
}

RESOURCE_GLOBAL_NAMES = {
    FOOTER_MENU_BUTTON_GLOBAL: "MFD_ID_BUTTON_FOOTER_MENU_BTN",
    NISMO_BUTTON_GLOBAL: "MFD_ID_BUTTON_MFD_NISMO_BUTTON1",
    FOOTER_MENU_GLOBAL: "MFD_ID_MENU_FOOTER_MENU",
    MULTI_METER_SHEET_GLOBAL: "MFD_ID_SHEET_MULTI_METER",
    FOOTER_MENU_SHEET_GLOBAL: "MFD_ID_SHEET_MULTI_METER_FOOTER_MENU",
    NISMO_SHEET_GLOBAL: "MFD_ID_SHEET_MFD_NISMO_MODE",
}

EXPECTED_PC_LOADS = {
    NISMO_GETTER_ADDRESS: (
        0x091E22F8,
        0x091E6FEA,
        0x091EF3A6,
        0x091EF472,
    ),
    NISMO_SETTER_ADDRESS: (
        0x091E7096,
        0x091EF47C,
    ),
    LAPLOG_GETTER_ADDRESS: (
        0x091E5334,
        0x091E6AF4,
        0x091E6FF6,
        0x091EF180,
        0x091EF230,
        0x091EF24A,
    ),
    LAPLOG_SETTER_ADDRESS: (
        0x091E70A2,
        0x091E70AC,
        0x091EF23A,
        0x091EF244,
        0x091EF488,
        0x091EF4BC,
    ),
    NISMO_FLAG_ADDRESS: (
        0x091E9160,
        0x091E9176,
    ),
    LAPLOG_SWITCH_ADDRESS: (
        0x091E9138,
        0x091E914C,
    ),
}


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


def expect_bytes(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: bytes,
    description: str,
) -> dict[str, Any]:
    offset = address_offset(mapping, address, len(expected))
    actual = data[offset : offset + len(expected)]
    if actual != expected:
        raise AppImageError(f"{description} mismatch at {hex32(address)}")
    return {
        "address": hex32(address),
        "file_offset": hex_offset(offset),
        "size_bytes": len(expected),
        "sha256": hashlib.sha256(actual).hexdigest(),
    }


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


def signed_u8(value: int) -> int:
    if not 0 <= value <= 0xFF:
        raise AppImageError("signed byte input is outside 0..255")
    return value - 0x100 if value & 0x80 else value


def relative_byte_targets(base_address: int, table: bytes) -> list[int]:
    return [base_address + signed_u8(value) for value in table]


def verify_callback_table(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: tuple[CallbackSpec, ...],
    description: str,
) -> list[dict[str, Any]]:
    records = []
    for index, spec in enumerate(expected):
        record_address = address + index * 12
        object_global = expect_u32(
            data,
            mapping,
            record_address,
            spec.object_global,
            f"{description} object global {index}",
        )
        event = expect_u32(
            data,
            mapping,
            record_address + 4,
            spec.event,
            f"{description} event {index}",
        )
        handler = expect_u32(
            data,
            mapping,
            record_address + 8,
            spec.handler,
            f"{description} handler {index}",
        )
        records.append(
            {
                "record_address": hex32(record_address),
                "object_global": hex32(object_global),
                "object_resource_id": hex32(
                    RESOURCE_GLOBAL_VALUES[object_global]
                ),
                "event": hex32(event),
                "handler": hex32(handler),
            }
        )
    return records


def scan_pc_long_loads(
    data: bytes,
    mapping: AddressMap,
    target_value: int,
    end_address: int = CODE_SCAN_END_ADDRESS,
) -> list[dict[str, Any]]:
    scan_end = min(end_address, mapping.base_address + len(data))
    records = []
    for instruction_address in range(mapping.base_address, scan_end - 1, 2):
        offset = instruction_address - mapping.base_address
        opcode = read_u16(data, offset)
        if opcode & 0xF000 != 0xD000:
            continue
        literal_address = pc_relative_long_literal_address(
            instruction_address,
            opcode,
        )
        literal_offset = literal_address - mapping.base_address
        if literal_offset < 0 or literal_offset + 4 > len(data):
            continue
        if read_u32(data, literal_offset) != target_value:
            continue
        records.append(
            {
                "instruction_address": hex32(instruction_address),
                "destination_register": f"r{(opcode >> 8) & 0xF}",
                "literal_address": hex32(literal_address),
            }
        )
    return records


def verify_reference_scan(
    data: bytes,
    mapping: AddressMap,
    target_value: int,
    expected_addresses: tuple[int, ...],
    description: str,
) -> dict[str, Any]:
    records = scan_pc_long_loads(data, mapping, target_value)
    actual_addresses = tuple(
        int(record["instruction_address"], 16) for record in records
    )
    if actual_addresses != expected_addresses:
        raise AppImageError(
            f"{description} PC-relative load set mismatch: "
            f"expected {[hex32(value) for value in expected_addresses]}, "
            f"got {[hex32(value) for value in actual_addresses]}"
        )
    return {
        "target": hex32(target_value),
        "scan_start": hex32(mapping.base_address),
        "scan_end_exclusive": hex32(
            min(CODE_SCAN_END_ADDRESS, mapping.base_address + len(data))
        ),
        "loads": records,
    }


def verify_resource_globals(data: bytes, mapping: AddressMap) -> list[dict[str, Any]]:
    records = []
    for address, expected in RESOURCE_GLOBAL_VALUES.items():
        value = expect_u32(
            data,
            mapping,
            address,
            expected,
            "resource global",
        )
        records.append(
            {
                "address": hex32(address),
                "name": RESOURCE_GLOBAL_NAMES[address],
                "resource_id": hex32(value),
            }
        )
    return records


def verify_special_function_path(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    help_string = expect_c_string(
        data,
        mapping,
        0x09EFAD84,
        "          p2 = 6     ( SFUNCTIONNSM )\n",
        "SFUNCTIONNSM debug help",
    )
    scene_error = expect_c_string(
        data,
        mapping,
        0x09EFD6FC,
        " SFUNCTIONNSM is active only Gear Position PAGE\n",
        "SFUNCTIONNSM scene diagnostic",
    )

    expect_u16(data, mapping, 0x091E127C, 0xE106, "p2 dispatch maximum")
    expect_u16(data, mapping, 0x091E127E, 0x3916, "p2 range comparison")
    expect_u16(data, mapping, 0x091E1286, 0x0123, "p2 byte-table branch")
    table = data[
        address_offset(mapping, 0x091E128C, 7) :
        address_offset(mapping, 0x091E128C, 7) + 7
    ]
    expected_table = bytes.fromhex("0a16222e3a4652")
    if table != expected_table:
        raise AppImageError("p2 event dispatch table mismatch")
    targets = relative_byte_targets(0x091E128A, table)
    expected_targets = [
        0x091E1294,
        0x091E12A0,
        0x091E12AC,
        0x091E12B8,
        0x091E12C4,
        0x091E12D0,
        0x091E12DC,
    ]
    if targets != expected_targets:
        raise AppImageError("p2 event dispatch targets mismatch")
    sender = verify_pc_long_load(
        data,
        mapping,
        0x091E12DC,
        1,
        0x091E1500,
        0x091E0FA8,
        "SFUNCTIONNSM event sender",
    )
    event_id = verify_pc_word_load(
        data,
        mapping,
        0x091E12DE,
        4,
        0x091E1412,
        0x1137,
        "SFUNCTIONNSM event ID",
    )
    expect_u16(data, mapping, 0x091E12E0, 0x410B, "event sender call")

    scene_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E3864,
        1,
        0x091E38B8,
        0x091E66B4,
        "SFUNCTIONNSM scene getter",
    )
    expect_u16(data, mapping, 0x091E386A, 0x8808, "gear scene comparison")
    branch_opcode = expect_u16(
        data,
        mapping,
        0x091E386C,
        0x8B0A,
        "gear scene mismatch branch",
    )
    mismatch_target = sh_conditional_branch_target(0x091E386C, branch_opcode)
    if mismatch_target != 0x091E3884:
        raise AppImageError("gear scene mismatch target mismatch")
    sheet_global = verify_pc_long_load(
        data,
        mapping,
        0x091E3874,
        1,
        0x091E38D0,
        NISMO_SHEET_GLOBAL,
        "Nismo sheet resource global",
    )
    opener = verify_pc_long_load(
        data,
        mapping,
        0x091E3876,
        2,
        0x091E38D4,
        0x08AAADA0,
        "Nismo resource opener",
    )
    diagnostic = verify_pc_long_load(
        data,
        mapping,
        0x091E3886,
        4,
        0x091E38D8,
        0x09EFD6FC,
        "gear-only diagnostic string",
    )
    return {
        "debug_help": help_string,
        "candidate_console_command": "mfd 2 6",
        "p1": 2,
        "p2": 6,
        "dispatch_table_address": "0x091e128c",
        "dispatch_targets": [hex32(value) for value in targets],
        "event_sender": sender,
        "event_id": event_id,
        "handler": {
            "scene_getter": scene_getter,
            "required_scene_value": 8,
            "required_scene_name": "Gear Position PAGE",
            "mismatch_target": hex32(mismatch_target),
            "sheet_global": sheet_global,
            "sheet_name": "MFD_ID_SHEET_MFD_NISMO_MODE",
            "resource_opener": opener,
            "diagnostic_load": diagnostic,
            "diagnostic_string": scene_error,
        },
        "interpretation": (
            "The debug command reaches the same internal software event as the "
            "SFUNCTIONNSM control. The handler opens the Nismo control only when "
            "the translated current scene equals 8."
        ),
    }


def verify_nismo_resources(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    identifiers = [
        expect_c_string(
            data,
            mapping,
            0x0998BAE5,
            "MFD_ID_BUTTON_MFD_NISMO_BUTTON_TEXT",
            "Nismo button text identifier",
        ),
        expect_c_string(
            data,
            mapping,
            0x0998F7EA,
            "MFD_ID_BUTTON_MFD_NISMO_BUTTON1",
            "Nismo button identifier",
        ),
        expect_c_string(
            data,
            mapping,
            NISMO_SHEET_IDENTIFIER_ADDRESS,
            "MFD_ID_SHEET_MFD_NISMO_MODE",
            "Nismo sheet identifier",
        ),
    ]
    sheet_handler = expect_u32(
        data,
        mapping,
        NISMO_SHEET_HANDLER_SLOT,
        NISMO_SHEET_HANDLER_ADDRESS,
        "Nismo sheet handler pointer",
    )
    return {
        "identifiers": identifiers,
        "resource_globals": verify_resource_globals(data, mapping),
        "sheet_binding": {
            "identifier_address": hex32(NISMO_SHEET_IDENTIFIER_ADDRESS),
            "handler_pointer_slot": hex32(NISMO_SHEET_HANDLER_SLOT),
            "handler": hex32(sheet_handler),
        },
        "nismo_callbacks": verify_callback_table(
            data,
            mapping,
            0x09F01330,
            NISMO_CALLBACKS,
            "Nismo callback table",
        ),
        "laplog_callbacks": verify_callback_table(
            data,
            mapping,
            0x09F01220,
            LAPLOG_CALLBACKS,
            "LapLog switch callback table",
        ),
        "runtime_object_callbacks": verify_callback_table(
            data,
            mapping,
            0x09EFC824,
            NISMO_RUNTIME_CALLBACKS,
            "Nismo runtime callback table",
        ),
    }


def verify_state_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    reference_scans = {}
    for target, expected in EXPECTED_PC_LOADS.items():
        reference_scans[hex32(target)] = verify_reference_scan(
            data,
            mapping,
            target,
            expected,
            f"reference set for {hex32(target)}",
        )

    initial_nismo = expect_u32(
        data,
        mapping,
        NISMO_FLAG_ADDRESS,
        0,
        "initial Nismo flag",
    )
    initial_laplog = expect_u32(
        data,
        mapping,
        LAPLOG_SWITCH_ADDRESS,
        0,
        "initial LapLog switch",
    )
    return {
        "nismo_mode": {
            "storage_address": hex32(NISMO_FLAG_ADDRESS),
            "initial_value": initial_nismo,
            "getter": hex32(NISMO_GETTER_ADDRESS),
            "setter": hex32(NISMO_SETTER_ADDRESS),
        },
        "laplog_switch": {
            "storage_address": hex32(LAPLOG_SWITCH_ADDRESS),
            "initial_value": initial_laplog,
            "getter": hex32(LAPLOG_GETTER_ADDRESS),
            "setter": hex32(LAPLOG_SETTER_ADDRESS),
        },
        "reference_scans": reference_scans,
        "scan_conclusion": (
            "Within the file-backed code range, all direct accesses to both "
            "state words pass through the four verified accessors."
        ),
    }


def verify_toggle_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    on_string = expect_c_string(
        data,
        mapping,
        0x09F0142C,
        "NISMO[ON]",
        "Nismo ON string",
    )
    off_string = expect_c_string(
        data,
        mapping,
        0x09F01438,
        "NISMO[OFF]",
        "Nismo OFF string",
    )
    answer_error = expect_c_string(
        data,
        mapping,
        0x09F01444,
        "MSG_TYPE_HDLMFD_NISMO_MODE_SAVE_ANS ERROR!! \tCode = %d\n",
        "Nismo save answer diagnostic",
    )
    event = verify_pc_long_load(
        data,
        mapping,
        0x091EF450,
        1,
        0x091EF4F0,
        0x00800000,
        "Nismo toggle event",
    )
    getter = verify_pc_long_load(
        data,
        mapping,
        0x091EF472,
        1,
        0x091EF4FC,
        NISMO_GETTER_ADDRESS,
        "Nismo toggle getter",
    )
    setter = verify_pc_long_load(
        data,
        mapping,
        0x091EF47C,
        1,
        0x091EF500,
        NISMO_SETTER_ADDRESS,
        "Nismo toggle setter",
    )
    expect_u16(data, mapping, 0x091EF47A, 0x2008, "Nismo old-state test")
    expect_u16(data, mapping, 0x091EF480, 0x0429, "Nismo inverse-state move")
    laplog_clear_first = verify_pc_long_load(
        data,
        mapping,
        0x091EF488,
        1,
        0x091EF504,
        LAPLOG_SETTER_ADDRESS,
        "LapLog clear after Nismo disable",
    )
    laplog_clear_second = verify_pc_long_load(
        data,
        mapping,
        0x091EF4BC,
        1,
        0x091EF504,
        LAPLOG_SETTER_ADDRESS,
        "LapLog clear in Nismo OFF path",
    )
    save = verify_pc_long_load(
        data,
        mapping,
        0x091EF4D6,
        1,
        0x091EF52C,
        SAVE_REQUEST_ADDRESS,
        "Nismo state save call",
    )
    return {
        "event": event,
        "state_getter": getter,
        "state_setter": setter,
        "new_state_expression": "old_state == 0",
        "visible_strings": [on_string, off_string],
        "nismo_off_clears_laplog": {
            "first_clear": laplog_clear_first,
            "off_display_path_clear": laplog_clear_second,
            "written_value": 0,
        },
        "save_call": save,
        "save_answer_diagnostic": answer_error,
    }


def verify_persistence(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    ready_load = verify_pc_long_load(
        data,
        mapping,
        0x091E6FDE,
        1,
        0x091E7028,
        STATE_READY_FLAG_ADDRESS,
        "Nismo save-ready flag",
    )
    nismo_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E6FEA,
        1,
        0x091E702C,
        NISMO_GETTER_ADDRESS,
        "Nismo save getter",
    )
    buffer_load = verify_pc_long_load(
        data,
        mapping,
        0x091E6FF0,
        9,
        0x091E7030,
        0x0C829FD0,
        "Nismo save buffer",
    )
    laplog_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E6FF6,
        1,
        0x091E7034,
        LAPLOG_GETTER_ADDRESS,
        "LapLog save getter",
    )
    sender = verify_pc_long_load(
        data,
        mapping,
        0x091E700A,
        1,
        0x091E7038,
        0x091E84D4,
        "Nismo save message sender",
    )
    request_id = verify_pc_word_load(
        data,
        mapping,
        0x091E700C,
        4,
        0x091E7024,
        0x119E,
        "Nismo save message ID",
    )
    expect_u16(data, mapping, 0x091E7000, 0xE17C, "save payload length")

    restore_buffer = verify_pc_long_load(
        data,
        mapping,
        0x091E7048,
        10,
        0x091E70C8,
        0x0C829FD4,
        "Nismo restore buffer",
    )
    restore_nismo = verify_pc_long_load(
        data,
        mapping,
        0x091E7096,
        1,
        0x091E70DC,
        NISMO_SETTER_ADDRESS,
        "Nismo restore setter",
    )
    restore_laplog = verify_pc_long_load(
        data,
        mapping,
        0x091E70A2,
        1,
        0x091E70E0,
        LAPLOG_SETTER_ADDRESS,
        "LapLog restore setter",
    )
    restore_ready = verify_pc_long_load(
        data,
        mapping,
        0x091E70B2,
        2,
        0x091E70E4,
        STATE_READY_FLAG_ADDRESS,
        "Nismo restore-ready flag",
    )
    return {
        "save": {
            "ready_flag": ready_load,
            "required_ready_value": 1,
            "nismo_getter": nismo_getter,
            "laplog_getter": laplog_getter,
            "buffer": buffer_load,
            "payload_fields": [
                {
                    "name": "nismo_mode",
                    "buffer_offset": "0x74",
                    "address": "0x0c82a044",
                },
                {
                    "name": "laplog_switch",
                    "buffer_offset": "0x78",
                    "address": "0x0c82a048",
                },
            ],
            "payload_length_bytes": 0x7C,
            "request_id": request_id,
            "sender": sender,
        },
        "restore": {
            "entry": hex32(RESTORE_STATE_ADDRESS),
            "buffer": restore_buffer,
            "nismo_setter": restore_nismo,
            "laplog_setter": restore_laplog,
            "invalid_nismo_value_forces_laplog_zero": True,
            "ready_flag": restore_ready,
            "ready_value_written": 1,
        },
    }


def verify_laplog_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    answer_error = expect_c_string(
        data,
        mapping,
        0x09F012F8,
        "MSG_TYPE_HDLMFD_LapLogSw_SAVE_ANS ERROR!! \tCode = %d\n",
        "LapLog switch save answer diagnostic",
    )
    status_getter = verify_pc_long_load(
        data,
        mapping,
        0x091EF180,
        1,
        0x091EF1F4,
        LAPLOG_GETTER_ADDRESS,
        "LapLog UI status getter",
    )
    toggle_getter = verify_pc_long_load(
        data,
        mapping,
        0x091EF230,
        1,
        0x091EF280,
        LAPLOG_GETTER_ADDRESS,
        "LapLog toggle getter",
    )
    toggle_setter = verify_pc_long_load(
        data,
        mapping,
        0x091EF23A,
        1,
        0x091EF284,
        LAPLOG_SETTER_ADDRESS,
        "LapLog toggle setter",
    )
    save = verify_pc_long_load(
        data,
        mapping,
        0x091EF262,
        1,
        0x091EF290,
        SAVE_REQUEST_ADDRESS,
        "LapLog switch save call",
    )
    state_buffer = verify_pc_long_load(
        data,
        mapping,
        0x091E532E,
        8,
        0x091E5384,
        0x0C8227A0,
        "LapLog HMI state buffer",
    )
    hmi_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E5334,
        1,
        0x091E53A8,
        LAPLOG_GETTER_ADDRESS,
        "LapLog HMI state getter",
    )
    message_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E6AF4,
        1,
        0x091E6C64,
        LAPLOG_GETTER_ADDRESS,
        "LapLog message decision getter",
    )
    message_id = verify_pc_word_load(
        data,
        mapping,
        0x091E6B10,
        4,
        0x091E6C2A,
        0x1195,
        "LapLog-dependent message ID",
    )
    return {
        "identity_evidence": answer_error,
        "ui": {
            "status_getter": status_getter,
            "toggle_getter": toggle_getter,
            "toggle_setter": toggle_setter,
            "new_state_expression": "old_state == 0",
            "save_call": save,
        },
        "runtime_consumers": [
            {
                "context": "MFD HMI state assembly",
                "buffer": state_buffer,
                "getter": hmi_getter,
                "stored_buffer_offset": "0x7c",
                "stored_address": "0x0c82281c",
            },
            {
                "context": "outbound MFD message decision",
                "getter": message_getter,
                "message_id": message_id,
                "observed_condition": (
                    "laplog_switch == 1 and the reviewed secondary status word "
                    "equals 0 sets LAP_START data[1] to 1"
                ),
            },
        ],
        "operational_contract": (
            "Message 0x1195 is LAP_START. data[1] equals 1 requests the optional "
            "detailed LapLog initializer; ordinary lap timing is initialized "
            "independently. The full dispatch and file contract is verified by "
            "app_mfd_laplog.py."
        ),
    }


def verify_runtime_effect(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    getter = verify_pc_long_load(
        data,
        mapping,
        0x091E22F8,
        1,
        0x091E237C,
        NISMO_GETTER_ADDRESS,
        "Nismo runtime getter",
    )
    current_object = verify_pc_long_load(
        data,
        mapping,
        0x091E2306,
        1,
        0x091E2384,
        0x08AAAA2C,
        "Nismo runtime current-object getter",
    )
    sheet_global = verify_pc_long_load(
        data,
        mapping,
        0x091E2304,
        8,
        0x091E2380,
        MULTI_METER_SHEET_GLOBAL,
        "Nismo runtime Multi Meter sheet global",
    )
    scene_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E2314,
        1,
        0x091E2388,
        0x091E66B4,
        "Nismo runtime scene getter",
    )
    expect_u16(data, mapping, 0x091E231A, 0x880A, "Nismo scene 10 comparison")
    secondary_getter = verify_pc_long_load(
        data,
        mapping,
        0x091E2326,
        1,
        0x091E2390,
        0x091E8228,
        "Nismo runtime secondary-state getter",
    )
    expect_u16(
        data,
        mapping,
        0x091E232C,
        0x880A,
        "Nismo secondary state 10 comparison",
    )
    first_update = verify_pc_long_load(
        data,
        mapping,
        0x091E2320,
        1,
        0x091E238C,
        0x08A993AC,
        "Nismo runtime first UI update",
    )
    second_update = verify_pc_long_load(
        data,
        mapping,
        0x091E2332,
        1,
        0x091E2394,
        0x08A9D01C,
        "Nismo runtime second UI update",
    )
    return {
        "callback_entry": "0x091e22c4",
        "registered_object_global": hex32(FOOTER_MENU_BUTTON_GLOBAL),
        "registered_object_name": "MFD_ID_BUTTON_FOOTER_MENU_BTN",
        "registered_object_resource_id": "0x0170271e",
        "handled_events": ["0x00000004", "0x00000400", "0x00008000"],
        "event_4_conditions": {
            "nismo_getter": getter,
            "required_nismo_value": 1,
            "current_object_getter": current_object,
            "required_object_global": sheet_global,
            "required_object_name": "MFD_ID_SHEET_MULTI_METER",
            "scene_getter": scene_getter,
            "required_scene_value": 10,
            "scene_name": "Time Logger",
            "scene_name_evidence": "high-confidence inference",
            "secondary_state_getter": secondary_getter,
            "reviewed_secondary_value": 10,
        },
        "ui_updates": [
            {"operation": "Activity setter", "load": first_update},
            {"operation": "AutoSleepMode setter", "load": second_update},
        ],
        "exhaustive_getter_consumers": [
            "0x091e22f8 runtime object handler",
            "0x091e6fea save request",
            "0x091ef3a6 Nismo text render",
            "0x091ef472 Nismo toggle handler",
        ],
        "conclusion": (
            "The only Nismo getter consumer outside rendering, toggling, and "
            "persistence enables the footer-menu button when translated scene "
            "10 is active and changes its AutoSleepMode according to the "
            "secondary scene state. Scene 10 is inferred to be Time Logger."
        ),
    }


def analyze_mfd_nismo(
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
        "special_function_path": verify_special_function_path(data, mapping),
        "resources": verify_nismo_resources(data, mapping),
        "state": verify_state_contract(data, mapping),
        "toggle": verify_toggle_contract(data, mapping),
        "persistence": verify_persistence(data, mapping),
        "laplog_switch": verify_laplog_contract(data, mapping),
        "ui_property_contract": verify_property_copy_contract(data, mapping),
        "runtime_effect": verify_runtime_effect(data, mapping),
        "findings": [
            (
                "The exact APP.BIN contains a bound Nismo sheet, button, text "
                "resource, callback table, and save-answer handler."
            ),
            (
                "The mfd p1=2, p2=6 debug path emits software event 0x1137; "
                "the receiver opens the Nismo control only on translated scene "
                "8, identified by its own diagnostic as the Gear Position page."
            ),
            (
                "Nismo mode and LapLogSw are separate zero-initialized state "
                "words saved together by message 0x119e. Disabling Nismo mode "
                "forces LapLogSw to zero."
            ),
            (
                "The only main Nismo-state consumer outside UI and persistence "
                "enables MFD_ID_BUTTON_FOOTER_MENU_BTN on translated scene 10, "
                "inferred to be Time Logger, and adjusts its AutoSleepMode."
            ),
            (
                "The LapLogSw state controls the detailed-log bit in LAP_START "
                "message 0x1195. Ordinary lap timing remains independent."
            ),
        ],
        "engineering_consequences": {
            "control_entry": (
                "After the MFD task is running and the Gear Position page is "
                "active, the compiled special-function path can open the Nismo "
                "control. mfd 2 6 is a static command candidate, not a validated "
                "hardware procedure."
            ),
            "confirmed_scope": (
                "The current evidence confirms a persistent mode, a dependent "
                "LapLog switch, and a Time Logger footer-menu control for "
                "detailed logging. It does not confirm new gauge scales, "
                "additional CAN inputs, or a different CAN subscription set."
            ),
            "next_trace": (
                "Exercise both LAP_START data[1] values, readiness-mask "
                "boundaries, media errors, and every detailed-log row type in "
                "a software harness before hardware use."
            ),
        },
        "interpretation_limits": [
            "This report proves static relationships for one exact APP.BIN hash.",
            (
                "Resource identifiers and callback reachability do not prove that "
                "the controls are visible in every vehicle configuration."
            ),
            (
                "Scene values 8 and 10 are translated runtime values. Only scene "
                "8 is directly named by a compiled diagnostic; scene 10 is "
                "identified as Time Logger by converging static evidence."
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
        report = analyze_mfd_nismo(args.app, record, args.manifest_path)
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

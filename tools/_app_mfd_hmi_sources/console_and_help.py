"""Primitives, help-table verification, and console handler checks for HMI sources."""

from __future__ import annotations

import hashlib
from typing import Any

from tools._app_mfd_hmi_sources.specs import (
    CONSOLE_HANDLER_ADDRESS,
    CONSOLE_NAME_ADDRESS,
    CONSOLE_RECORD_ADDRESS,
    PALETTE_HANDLER_ADDRESS,
    PALETTE_HELP,
    PALETTE_SETTER_ADDRESS,
    PALETTE_SETTER_POINTER_SLOT,
    SOURCE_HANDLER_BLOCK_ADDRESS,
    SOURCE_HELP,
    SOURCE_MODE_OFFSET,
    SOURCE_SETTER_ADDRESS,
    SOURCE_SETTER_POINTER_SLOT,
    SOURCE_SLOT_COUNT,
    SOURCE_SLOT_SIZE,
    SOURCE_TABLE_BASE,
    SOURCE_VALUE0_OFFSET,
    SOURCE_VALUE1_OFFSET,
    ContentSlot,
    PcLongLoadSpec,
    RegionSpec,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    pc_relative_long_literal_address,
    read_u16,
    read_u32,
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def signed_u16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def source_slot_address(internal_index: int, field_offset: int = 0) -> int:
    if not 0 <= internal_index < SOURCE_SLOT_COUNT:
        raise AppImageError("source-table index must be between 0 and 32")
    if field_offset not in (
        SOURCE_MODE_OFFSET,
        SOURCE_VALUE0_OFFSET,
        SOURCE_VALUE1_OFFSET,
    ):
        raise AppImageError("source-table field offset must be 0, 4, or 8")
    return SOURCE_TABLE_BASE + internal_index * SOURCE_SLOT_SIZE + field_offset


def input_mode_result(slot: ContentSlot, value0: int, value1: int) -> int | None:
    if slot.input_behavior == "scalar_u32":
        return value0 & 0xFFFFFFFF
    if slot.input_behavior == "packed_u16_pair":
        return ((value0 & 0xFFFF) << 16) | (value1 & 0xFFFF)
    if slot.input_behavior == "mode2_zero":
        return 0
    if slot.input_behavior in (
        "hardwired_dummy_history",
        "source_table_bypassed_global",
    ):
        return None
    raise AppImageError(f"unsupported input behavior {slot.input_behavior!r}")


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


def read_c_string_at_address(
    data: bytes,
    mapping: AddressMap,
    address: int,
    limit: int = 256,
) -> str:
    offset = address_offset(mapping, address, 1)
    maximum = min(offset + limit, len(data))
    terminator = data.find(b"\x00", offset, maximum)
    if terminator < 0:
        raise AppImageError(f"unterminated string at {hex32(address)}")
    try:
        return data[offset:terminator].decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError(f"non-ASCII string at {hex32(address)}") from error


def verify_string_pointer(
    data: bytes,
    mapping: AddressMap,
    pointer_slot: int,
    expected: str,
    description: str,
) -> dict[str, Any]:
    string_address = read_u32(data, address_offset(mapping, pointer_slot, 4))
    actual = read_c_string_at_address(data, mapping, string_address)
    if actual != expected:
        raise AppImageError(
            f"{description} mismatch through pointer {hex32(pointer_slot)}"
        )
    return {
        "pointer_slot": hex32(pointer_slot),
        "pointer_file_offset": hex_offset(address_offset(mapping, pointer_slot, 4)),
        "string_address": hex32(string_address),
        "string_file_offset": hex_offset(address_offset(mapping, string_address, 1)),
        "text": actual,
    }


def verify_pc_long_load(
    data: bytes,
    mapping: AddressMap,
    spec: PcLongLoadSpec,
) -> dict[str, Any]:
    opcode = read_u16(data, address_offset(mapping, spec.instruction_address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != spec.destination_register:
        raise AppImageError(
            f"{spec.description} is not the expected SH-4 mov.l at "
            f"{hex32(spec.instruction_address)}"
        )
    literal_address = pc_relative_long_literal_address(spec.instruction_address, opcode)
    if literal_address != spec.expected_literal_address:
        raise AppImageError(f"{spec.description} literal address mismatch")
    value = expect_u32(
        data,
        mapping,
        literal_address,
        spec.expected_value,
        f"{spec.description} literal value",
    )
    return {
        "instruction_address": hex32(spec.instruction_address),
        "opcode": f"0x{opcode:04x}",
        "destination_register": f"r{spec.destination_register}",
        "literal_address": hex32(literal_address),
        "value": hex32(value),
    }


def verify_region(
    data: bytes,
    mapping: AddressMap,
    spec: RegionSpec,
) -> dict[str, Any]:
    offset = address_offset(mapping, spec.address, spec.size_bytes)
    region = data[offset : offset + spec.size_bytes]
    digest = hashlib.sha256(region).hexdigest()
    if digest != spec.sha256:
        raise AppImageError(
            f"{spec.identifier} sha256 mismatch at {hex32(spec.address)}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": digest,
    }


def verify_source_help(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    entries = []
    for entry in SOURCE_HELP:
        expected = f"        [{entry.printed_id:2d}:{entry.name:<40}]\n"
        record = verify_string_pointer(
            data,
            mapping,
            entry.pointer_slot,
            expected,
            f"source help entry {entry.name}",
        )
        record.update({"printed_id": entry.printed_id, "name": entry.name})
        entries.append(record)

    modes = []
    for user_value, internal_value, pointer_slot, text in (
        (1, 0, 0x091E1570, "        [ 1:V-CAN                       ]\n"),
        (2, 1, 0x091E1574, "        [ 2:Dummy Data                  ]\n"),
        (3, 2, 0x091E1578, "        [ 3:Input Value                 ]\n"),
    ):
        record = verify_string_pointer(
            data,
            mapping,
            pointer_slot,
            text,
            f"source mode {user_value}",
        )
        record.update(
            {
                "user_value": user_value,
                "stored_value": internal_value,
            }
        )
        modes.append(record)

    return {
        "title": verify_string_pointer(
            data,
            mapping,
            0x091E1508,
            "Multi_Function_Display dummy data help!\n",
            "source help title",
        ),
        "content_argument": {
            "string": verify_string_pointer(
                data,
                mapping,
                0x091E150C,
                "arg2  : Contents ID.[0-%d]\n",
                "source content argument",
            ),
            "printed_maximum": 33,
            "maximum_instruction_address": hex32(0x091E1324),
            "maximum_opcode": (
                f"0x{expect_u16(data, mapping, 0x091E1324, 0xE521, 'source help maximum'):04x}"
            ),
            "zero_behavior": "print help",
        },
        "entries": entries,
        "modes": modes,
    }


def verify_palette_help(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    records = []
    for entry in PALETTE_HELP:
        expected = f"        [%2d:{entry.name:<44}]\n"
        string_record = verify_string_pointer(
            data,
            mapping,
            entry.pointer_slot,
            expected,
            f"palette help entry {entry.name}",
        )
        load = verify_pc_long_load(
            data,
            mapping,
            PcLongLoadSpec(
                entry.load_address,
                4,
                entry.pointer_slot,
                int(string_record["string_address"], 16),
                f"palette help load {entry.name}",
            ),
        )
        expect_u16(
            data,
            mapping,
            entry.load_address + 2,
            0x480B,
            f"palette help call {entry.name}",
        )
        immediate_address = entry.load_address + 4
        opcode = read_u16(data, address_offset(mapping, immediate_address, 2))
        expected_opcode = 0xE500 | entry.external_id
        if opcode != expected_opcode:
            raise AppImageError(
                f"palette help ID mismatch at {hex32(immediate_address)}"
            )
        records.append(
            {
                "external_id": entry.external_id,
                "internal_index_after_p1_6_subtraction": entry.external_id - 1,
                "name": entry.name,
                "string": string_record,
                "string_load": load,
                "id_instruction_address": hex32(immediate_address),
                "id_opcode": f"0x{opcode:04x}",
            }
        )
    return {
        "title": verify_string_pointer(
            data,
            mapping,
            0x091E1898,
            "Multi_Function_Display debug contents help!\n",
            "palette help title",
        ),
        "scene_argument": verify_string_pointer(
            data,
            mapping,
            0x091E189C,
            "arg2  : Scene NO.[0-11]\n",
            "palette scene argument",
        ),
        "palette_argument": verify_string_pointer(
            data,
            mapping,
            0x091E18A0,
            "arg3  : Palette NO.[1-7]\n",
            "palette number argument",
        ),
        "content_argument": {
            "string": verify_string_pointer(
                data,
                mapping,
                0x091E18C0,
                "arg4  : Contents ID.[1-26]\n",
                "palette content argument",
            ),
            "printed_range": [1, 26],
            "conflict": (
                "the same compiled help path emits circuit-mode external ID 33"
            ),
        },
        "entries": records,
    }


def verify_console_and_handler(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expect_u32(
        data,
        mapping,
        CONSOLE_RECORD_ADDRESS,
        CONSOLE_NAME_ADDRESS,
        "mfd command name pointer",
    )
    name = read_c_string_at_address(data, mapping, CONSOLE_NAME_ADDRESS)
    if name != "mfd":
        raise AppImageError("mfd command name mismatch")
    expect_u32(
        data,
        mapping,
        CONSOLE_RECORD_ADDRESS + 4,
        CONSOLE_HANDLER_ADDRESS,
        "mfd command handler pointer",
    )

    source_case_word = expect_u16(
        data,
        mapping,
        0x091E1060,
        0x02BC,
        "mfd p1=5 switch displacement",
    )
    palette_case_word = expect_u16(
        data,
        mapping,
        0x091E1062,
        0x052A,
        "mfd p1=6 switch displacement",
    )
    switch_base = 0x091E1056
    if switch_base + signed_u16(source_case_word) != SOURCE_HANDLER_BLOCK_ADDRESS:
        raise AppImageError("mfd p1=5 switch target mismatch")
    if switch_base + signed_u16(palette_case_word) != 0x091E1580:
        raise AppImageError("mfd p1=6 switch target mismatch")

    setter_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E13F6,
            1,
            SOURCE_SETTER_POINTER_SLOT,
            SOURCE_SETTER_ADDRESS,
            "single-slot source setter call",
        ),
    )
    expect_u16(data, mapping, 0x091E13F8, 0x6493, "source slot argument move")
    expect_u16(data, mapping, 0x091E13FA, 0x74FF, "source slot argument decrement")
    expect_u16(data, mapping, 0x091E13F2, 0x65A3, "source mode argument move")
    expect_u16(data, mapping, 0x091E13F4, 0x75FF, "source mode argument decrement")
    expect_u16(data, mapping, 0x091E13FC, 0x66B3, "source value0 argument move")
    expect_u16(data, mapping, 0x091E13FE, 0x410B, "source setter jsr")
    expect_u16(data, mapping, 0x091E1400, 0x67C3, "source value1 delay-slot move")

    palette_setter_load = verify_pc_long_load(
        data,
        mapping,
        PcLongLoadSpec(
            0x091E165A,
            1,
            PALETTE_SETTER_POINTER_SLOT,
            PALETTE_SETTER_ADDRESS,
            "palette setter call",
        ),
    )
    expect_u16(data, mapping, 0x091E1650, 0x75FF, "palette number decrement")
    expect_u16(data, mapping, 0x091E1652, 0x655F, "palette number sign extension")
    expect_u16(data, mapping, 0x091E1654, 0x66B3, "palette content argument move")
    expect_u16(data, mapping, 0x091E1656, 0x76FF, "palette content decrement")
    expect_u16(data, mapping, 0x091E1658, 0x666F, "palette content sign extension")
    expect_u16(data, mapping, 0x091E165C, 0x410B, "palette setter jsr")
    expect_u16(data, mapping, 0x091E165E, 0x649F, "palette scene argument move")

    return {
        "command_registry": {
            "record_address": hex32(CONSOLE_RECORD_ADDRESS),
            "record_file_offset": hex_offset(
                address_offset(mapping, CONSOLE_RECORD_ADDRESS, 8)
            ),
            "name": name,
            "name_address": hex32(CONSOLE_NAME_ADDRESS),
            "handler_address": hex32(CONSOLE_HANDLER_ADDRESS),
        },
        "source_case": {
            "p1": 5,
            "address": hex32(SOURCE_HANDLER_BLOCK_ADDRESS),
            "candidate_syntax": "mfd 5 <contents_id> <mode> <value0> <value1>",
            "single_slot_transform": {
                "internal_index": "contents_id - 1",
                "stored_mode": "mode - 1",
                "value0": "unchanged 32-bit argument",
                "value1": "unchanged 32-bit argument",
            },
            "all_slots_condition": "contents_id > 33",
            "all_slots_range": [0, 32],
            "setter_load": setter_load,
        },
        "palette_case": {
            "p1": 6,
            "address": hex32(PALETTE_HANDLER_ADDRESS),
            "candidate_syntax": "mfd 6 <scene_no> <palette_no> <contents_id>",
            "setter_load": palette_setter_load,
            "palette_argument_transform": "palette number - 1",
            "content_argument_transform": "external content ID - 1",
        },
    }

"""Low-level SH-4 binary verification primitives shared across APP analyzers."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    pc_relative_long_literal_address,
    pc_relative_word_literal_address,
    read_u16,
    read_u32,
)

if TYPE_CHECKING:
    from tools._app_mfd_activation.specs import MfdTaskSpec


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


def code_record(
    data: bytes,
    mapping: AddressMap,
    address: int,
    size_bytes: int,
) -> dict[str, Any]:
    offset = address_offset(mapping, address, size_bytes)
    code = data[offset : offset + size_bytes]
    return {
        "address": hex32(address),
        "file_offset": hex_offset(offset),
        "size_bytes": size_bytes,
        "sha256": hashlib.sha256(code).hexdigest(),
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


def verify_pc_long_load(  # noqa: PLR0913, PLR0917
    data: bytes,
    mapping: AddressMap,
    instruction_address: int,
    register: int,
    expected_literal_address: int,
    expected_value: int,
    description: str,
) -> dict[str, Any]:
    instruction_offset = address_offset(mapping, instruction_address, 2)
    opcode = read_u16(data, instruction_offset)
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
        "instruction_file_offset": hex_offset(instruction_offset),
        "opcode": f"0x{opcode:04x}",
        "destination_register": f"r{register}",
        "literal_address": hex32(literal_address),
        "literal_file_offset": hex_offset(address_offset(mapping, literal_address, 4)),
        "value": hex32(value),
    }


def verify_pc_word_load(  # noqa: PLR0913, PLR0917
    data: bytes,
    mapping: AddressMap,
    instruction_address: int,
    register: int,
    expected_literal_address: int,
    expected_value: int,
    description: str,
) -> dict[str, Any]:
    instruction_offset = address_offset(mapping, instruction_address, 2)
    opcode = read_u16(data, instruction_offset)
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
        "instruction_file_offset": hex_offset(instruction_offset),
        "opcode": f"0x{opcode:04x}",
        "destination_register": f"r{register}",
        "literal_address": hex32(literal_address),
        "literal_file_offset": hex_offset(address_offset(mapping, literal_address, 2)),
        "value": f"0x{value:04x}",
    }


def scan_pc_word_loads(
    data: bytes,
    mapping: AddressMap,
    start_address: int,
    end_address_exclusive: int,
    target_value: int,
) -> list[dict[str, Any]]:
    if start_address & 1 or end_address_exclusive & 1:
        raise AppImageError("SH-4 scan bounds must be two-byte aligned")
    if start_address >= end_address_exclusive:
        raise AppImageError("SH-4 scan range must not be empty")

    records = []
    for instruction_address in range(start_address, end_address_exclusive, 2):
        opcode = read_u16(
            data,
            address_offset(mapping, instruction_address, 2),
        )
        if opcode & 0xF000 != 0x9000:
            continue
        literal_address = pc_relative_word_literal_address(
            instruction_address,
            opcode,
        )
        try:
            literal_offset = address_offset(mapping, literal_address, 2)
        except AppImageError:
            continue
        value = read_u16(data, literal_offset)
        if value != target_value:
            continue
        records.append(
            {
                "instruction_address": hex32(instruction_address),
                "instruction_file_offset": hex_offset(
                    address_offset(mapping, instruction_address, 2)
                ),
                "opcode": f"0x{opcode:04x}",
                "destination_register": f"r{(opcode >> 8) & 0xF}",
                "literal_address": hex32(literal_address),
                "literal_file_offset": hex_offset(literal_offset),
                "value": f"0x{value:04x}",
            }
        )
    return records


def verify_mfd_task(
    data: bytes,
    mapping: AddressMap,
    spec: MfdTaskSpec,
) -> dict[str, Any]:
    entry_address = expect_u32(
        data,
        mapping,
        spec.entry_pointer_slot,
        spec.entry_address,
        f"{spec.identifier} entry pointer",
    )
    name_address = read_u32(data, address_offset(mapping, spec.name_pointer_slot, 4))
    stack_size = expect_u16(
        data,
        mapping,
        spec.stack_size_slot,
        spec.stack_size,
        f"{spec.identifier} stack-size argument",
    )
    result_address = expect_u32(
        data,
        mapping,
        spec.result_pointer_slot,
        spec.result_address,
        f"{spec.identifier} result pointer",
    )
    name = expect_c_string(
        data,
        mapping,
        name_address,
        spec.name,
        f"{spec.identifier} name",
    )
    return {
        "id": spec.identifier,
        "name": name,
        "entry_pointer_slot": hex32(spec.entry_pointer_slot),
        "entry": code_record(data, mapping, entry_address, spec.code_size_bytes),
        "caller_priority": spec.priority,
        "stack_size_argument": stack_size,
        "final_stack_argument": spec.final_argument,
        "result_storage_address": hex32(result_address),
    }


def signed_u16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def low_order_write_bytes(value: int, size_bytes: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFF:
        raise AppImageError("WriteData must fit in an unsigned 32-bit value")
    if size_bytes <= 0 or size_bytes > 4:
        raise AppImageError("configuration field size must be between 1 and 4 bytes")
    return struct.pack("<I", value)[:size_bytes]

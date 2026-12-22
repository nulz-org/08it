"""Low-level SH-4 verification primitives for MFD Nismo analysis."""

from __future__ import annotations

import hashlib
from typing import Any

from tools._app_mfd_nismo.specs import (
    CODE_SCAN_END_ADDRESS,
    RESOURCE_GLOBAL_NAMES,
    RESOURCE_GLOBAL_VALUES,
    CallbackSpec,
    PcLoadSpec,
    RegionSpec,
)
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
    spec: PcLoadSpec,
) -> dict[str, Any]:
    opcode = read_u16(data, address_offset(mapping, spec.instruction_address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != spec.register:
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
        "destination_register": f"r{spec.register}",
        "literal_address": hex32(literal_address),
        "value": hex32(value),
    }


def verify_pc_word_load(
    data: bytes,
    mapping: AddressMap,
    spec: PcLoadSpec,
) -> dict[str, Any]:
    opcode = read_u16(data, address_offset(mapping, spec.instruction_address, 2))
    if opcode & 0xF000 != 0x9000 or (opcode >> 8) & 0xF != spec.register:
        raise AppImageError(
            f"{spec.description} is not the expected SH-4 mov.w at "
            f"{hex32(spec.instruction_address)}"
        )
    literal_address = pc_relative_word_literal_address(spec.instruction_address, opcode)
    if literal_address != spec.expected_literal_address:
        raise AppImageError(f"{spec.description} literal address mismatch")
    value = expect_u16(
        data,
        mapping,
        literal_address,
        spec.expected_value,
        f"{spec.description} literal value",
    )
    return {
        "instruction_address": hex32(spec.instruction_address),
        "opcode": f"0x{opcode:04x}",
        "destination_register": f"r{spec.register}",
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
        raise AppImageError(f"{spec.identifier} hash mismatch at {hex32(spec.address)}")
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
                "object_resource_id": hex32(RESOURCE_GLOBAL_VALUES[object_global]),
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

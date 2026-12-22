"""Binary verification primitives and catalog decoders for MFD laplog contracts."""

from __future__ import annotations

import hashlib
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
    from tools._app_mfd_laplog.specs import CatalogSpec, PcLoadSpec, RegionSpec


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
        raise AppImageError(f"{spec.identifier} hash mismatch at {hex32(spec.address)}")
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

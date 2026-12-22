"""SH-4 decoding and table verification primitives for MFD entry analysis."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any

from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    read_u16,
    read_u32,
)
from tools.app_mfd_activation import expect_c_string, expect_u16, expect_u32

if TYPE_CHECKING:
    from tools._app_mfd_entry.specs import RegionSpec, ResourceSpec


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
        raise AppImageError(f"{spec.identifier} hash mismatch at {hex32(spec.address)}")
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

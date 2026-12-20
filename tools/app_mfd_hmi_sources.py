#!/usr/bin/env python3
"""Verify the MFD HMI source override and runtime content-index contract."""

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
        pc_relative_long_literal_address,
        read_u16,
        read_u32,
        sh_conditional_branch_target,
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
        read_u16,
        read_u32,
        sh_conditional_branch_target,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 2
CONSOLE_RECORD_ADDRESS = 0x09F50580
CONSOLE_NAME_ADDRESS = 0x09F506E8
CONSOLE_HANDLER_ADDRESS = 0x091E1028
SOURCE_HANDLER_BLOCK_ADDRESS = 0x091E1312
PALETTE_HELP_BLOCK_ADDRESS = 0x091E15DA
PALETTE_HANDLER_ADDRESS = 0x091E1580
SOURCE_SETTER_ADDRESS = 0x091E58D8
SOURCE_SETTER_POINTER_SLOT = 0x091E157C
PALETTE_SETTER_ADDRESS = 0x091E5904
PALETTE_SETTER_POINTER_SLOT = 0x091E1910
SOURCE_TABLE_BASE = 0x0A1709E0
SOURCE_SLOT_COUNT = 33
SOURCE_SLOT_SIZE = 12
SOURCE_MODE_OFFSET = 0
SOURCE_VALUE0_OFFSET = 4
SOURCE_VALUE1_OFFSET = 8
SOURCE_SETTER_LITERAL_SLOTS = (SOURCE_SETTER_POINTER_SLOT,)
SOURCE_TABLE_LITERAL_SLOTS = (
    0x091E464C,
    0x091E47E8,
    0x091E4A54,
    0x091E4C78,
    0x091E4EE4,
    0x091E5110,
    0x091E5364,
    0x091E5580,
    0x091E5700,
    0x091E5900,
)
RETRIEVAL_ADDRESS = 0x091E44B8
DISPATCH_TABLE_ADDRESS = 0x091E4518
DISPATCH_INDEX_MINIMUM = 2
DISPATCH_INDEX_MAXIMUM = 32
LAYOUT_TABLE_ADDRESS = 0x0A170880
RUNTIME_LAYOUT_TABLE_ADDRESS = 0x0C821DFC
LAYOUT_RECORD_COUNT = 11
LAYOUT_RECORD_SIZE = 32


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class HelpEntry:
    printed_id: int
    name: str
    pointer_slot: int


@dataclass(frozen=True)
class PaletteHelpEntry:
    external_id: int
    name: str
    pointer_slot: int
    load_address: int


@dataclass(frozen=True)
class ContentSlot:
    internal_index: int
    identifier: str
    dispatch_address: int
    input_behavior: str
    semantic_evidence: str
    getval_requests: tuple[int, ...] = ()
    renderer_value_class: str = ""

    @property
    def external_id(self) -> int:
        return self.internal_index + 1

    @property
    def safe_for_scalar_u32(self) -> bool:
        return self.renderer_value_class in ("scalar_int32", "packed_u32_value0")


REGIONS = (
    RegionSpec(
        "mfd_p1_5_source_handler",
        SOURCE_HANDLER_BLOCK_ADDRESS,
        244,
        "a665440a00376fc9be980cc131beb6d06e4250c2186488bafe093ffa2d13cf8f",
    ),
    RegionSpec(
        "palette_help_runtime_ids",
        PALETTE_HELP_BLOCK_ADDRESS,
        114,
        "54347d23ec7d93cee6d4edb5032da1419d1d062717234767f54285d5748c1a87",
    ),
    RegionSpec(
        "mfd_p1_6_palette_handler",
        PALETTE_HANDLER_ADDRESS,
        228,
        "8074ad71ec45a4a1c18e9276585517a8fae0d0e1b7f248dd1bffa99b3d1f8592",
    ),
    RegionSpec(
        "source_setter",
        SOURCE_SETTER_ADDRESS,
        40,
        "c0af1bee73c34d105fa79f7787d6b09c88607969fa427f8fd35a5e0b38479d23",
    ),
    RegionSpec(
        "palette_setter",
        PALETTE_SETTER_ADDRESS,
        334,
        "5f33a6d64252db3bbdde6b4dfc635142816a15d6c6bb3c548ddbb3f05dfa26c8",
    ),
    RegionSpec(
        "retrieval_dispatcher",
        RETRIEVAL_ADDRESS,
        96,
        "7dfedebf7203df4efc22c1c2788a2255347a46fcd0c7935986c4816613abe42d",
    ),
    RegionSpec(
        "retrieval_jump_table",
        DISPATCH_TABLE_ADDRESS,
        62,
        "dafeabc9f6849fdb23b3f178075926e810d5fe24aa382a306f99520ded13e577",
    ),
    RegionSpec(
        "input_value_scalar_path",
        0x091E503C,
        10,
        "dd1e3721d66b549d74552e81acdc9ebb9078026532ee35c3b7771830f8d35a41",
    ),
    RegionSpec(
        "input_value_packed_pair_path",
        0x091E4B22,
        32,
        "92dfff9f37cd1c7f02cbbd4e97c8f0cf6c4b8644bf0290b1ff21a0c7ce31a9d9",
    ),
    RegionSpec(
        "retrieval_result_path",
        0x091E56C2,
        40,
        "3e55f5e3dbbbd70a152019068b31fa6ed22a34ca4955a144b7a94bfe020a8800",
    ),
    RegionSpec(
        "retrieval_decision_region",
        0x091E4556,
        4500,
        "41ed63eb18780cbf983d4e618e5e2ae1ff525477b9a88c30070273e16e84a049",
    ),
    RegionSpec(
        "compiled_layout_table",
        LAYOUT_TABLE_ADDRESS,
        LAYOUT_RECORD_COUNT * LAYOUT_RECORD_SIZE,
        "390cd611c9bde643a4e9e13dd26ecc0cc7d2c700d481fa918bdfd8e7d7fc99ee",
    ),
    RegionSpec(
        "initial_source_table",
        SOURCE_TABLE_BASE,
        SOURCE_SLOT_COUNT * SOURCE_SLOT_SIZE,
        "58553b15fb3888e443e29fff5663675b8f70e37f0ea6c54076489d6ff04c1032",
    ),
)


SOURCE_HELP_NAMES = (
    "HMI_MFD_ID_EG_COOLANT_TEMP",
    "HMI_MFD_ID_EG_OIL_TEMP",
    "HMI_MFD_ID_EG_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_TEMP",
    "HMI_MFD_ID_BOOST_PRESSURE",
    "HMI_MFD_ID_VEHICLE_SPEED",
    "HMI_MFD_ID_AP_OSF_GAUGE",
    "HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO",
    "HMI_MFD_ID_FUEL_REMAINDER",
    "HMI_MFD_ID_FUEL_DISTANCE_TO_EMPTY",
    "HMI_MFD_ID_FUEL_CONSUMPTION",
    "HMI_MFD_ID_FUEL_EFFICIENCY",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL",
    "HMI_MFD_ID_VEHICLE_GRAVITY_BRAKE",
    "HMI_MFD_ID_VEHICLE_GRAVITY_LATERAL",
    "HMI_MFD_ID_GEAR_POSITION",
    "HMI_MFD_ID_STEERING_ANGLE",
    "HMI_MFD_ID_BRAKE_FLUID_PRESSURE",
    "HMI_MFD_ID_SMART_GRAPH",
    "HMI_MFD_ID_GPS_CLOCK",
)
SOURCE_HELP = tuple(
    HelpEntry(printed_id, name, 0x091E1510 + index * 4)
    for index, (printed_id, name) in enumerate(
        zip(range(3, 25), SOURCE_HELP_NAMES, strict=True)
    )
)


PALETTE_HELP_IDS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 17, 12, 14, 15, 21, 22, 33)
PALETTE_HELP_NAMES = (
    "HMI_MFD_ID_INVISIBLE",
    "HMI_MFD_ID_NONE",
    "HMI_MFD_ID_EG_COOLANT_TEMP",
    "HMI_MFD_ID_EG_OIL_TEMP",
    "HMI_MFD_ID_EG_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_TEMP",
    "HMI_MFD_ID_BOOST_PRESSURE",
    "HMI_MFD_ID_VEHICLE_SPEED",
    "HMI_MFD_ID_AP_OSF_GAUGE",
    "HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL",
    "HMI_MFD_ID_FUEL_REMAINDER",
    "HMI_MFD_ID_FUEL_CONSUMPTION",
    "HMI_MFD_ID_FUEL_EFFICIENCY",
    "HMI_MFD_ID_GEAR_POSITION",
    "HMI_MFD_ID_STEERING_ANGLE",
    "HMI_MFD_ID_CIRCUIT_MODE",
)
PALETTE_HELP = tuple(
    PaletteHelpEntry(
        external_id,
        name,
        0x091E18C4 + index * 4,
        0x091E15DA + index * 6,
    )
    for index, (external_id, name) in enumerate(
        zip(PALETTE_HELP_IDS, PALETTE_HELP_NAMES, strict=True)
    )
)


EXPECTED_DISPATCH_TARGETS = (
    0x091E4556,
    0x091E4CC6,
    0x091E4CEE,
    0x091E4DB6,
    0x091E4E10,
    0x091E4582,
    0x091E48B4,
    0x091E4E48,
    0x091E4FF8,
    0x091E4EBC,
    0x091E56A4,
    0x091E4E7E,
    0x091E4D1C,
    0x091E476E,
    0x091E45D4,
    0x091E45D4,
    0x091E46E2,
    0x091E45D4,
    0x091E49AC,
    0x091E4C0E,
    0x091E4E9E,
    0x091E505E,
    0x091E56A4,
    0x091E51C8,
    0x091E56A4,
    0x091E53B0,
    0x091E5472,
    0x091E5614,
    0x091E56A4,
    0x091E56A4,
    0x091E569E,
)


CONTENT_SLOTS = (
    ContentSlot(
        2,
        "engine_coolant_temperature",
        0x091E4556,
        "scalar_u32",
        "direct debug name and Getval path",
        (3,),
        "scalar_int32",
    ),
    ContentSlot(
        3,
        "engine_oil_temperature",
        0x091E4CC6,
        "scalar_u32",
        "direct debug name and Getval path",
        (4,),
        "scalar_int32",
    ),
    ContentSlot(
        4,
        "engine_oil_pressure",
        0x091E4CEE,
        "scalar_u32",
        "direct debug name and Getval path",
        (5,),
        "scalar_int32",
    ),
    ContentSlot(
        5,
        "transmission_oil_pressure",
        0x091E4DB6,
        "scalar_u32",
        "direct debug name and Getval path",
        (8,),
        "scalar_int32",
    ),
    ContentSlot(
        6,
        "transmission_oil_temperature",
        0x091E4E10,
        "scalar_u32",
        "direct debug name and Getval path",
        (7,),
        "scalar_int32",
    ),
    ContentSlot(
        7,
        "boost_pressure",
        0x091E4582,
        "scalar_u32",
        "direct debug name and Getval path",
        (6,),
        "scalar_int32",
    ),
    ContentSlot(
        8,
        "vehicle_speed",
        0x091E48B4,
        "packed_u16_pair",
        "direct debug name and Getval path",
        (12,),
        "packed_pair_v0_v1",
    ),
    ContentSlot(
        9,
        "accelerator_opening",
        0x091E4E48,
        "scalar_u32",
        "direct debug name and Getval path",
        (11,),
        "scalar_int32",
    ),
    ContentSlot(
        10,
        "torque_distribution",
        0x091E4FF8,
        "scalar_u32",
        "direct debug name and Getval path",
        (14,),
        "scalar_int32",
    ),
    ContentSlot(
        11,
        "fuel_remainder",
        0x091E4EBC,
        "scalar_u32",
        "direct debug name and composite Getval path",
        (25, 58, 57),
        "packed_u32_value0",
    ),
    ContentSlot(
        12,
        "fuel_distance_to_empty",
        0x091E56A4,
        "hardwired_dummy_history",
        "debug name; dispatch bypasses source table",
        (),
        "source_table_bypassed",
    ),
    ContentSlot(
        13,
        "fuel_consumption",
        0x091E4E7E,
        "scalar_u32",
        "direct debug name and Getval path",
        (20,),
        "scalar_int32",
    ),
    ContentSlot(
        14,
        "fuel_efficiency",
        0x091E4D1C,
        "mode2_zero",
        "direct debug name; mode 2 does not load either input value",
        (23,),
        "zero_in_input_mode",
    ),
    ContentSlot(
        15,
        "g_force_absolute",
        0x091E476E,
        "scalar_u32",
        "direct runtime palette name and G-force paths",
        (15, 16),
        "pointer_float32_array_unsafe_for_int",
    ),
    ContentSlot(
        16,
        "g_force_accel",
        0x091E45D4,
        "scalar_u32",
        "direct runtime palette name and shared G-force path",
        (15,),
        "pointer_float32_array_unsafe_for_int",
    ),
    ContentSlot(
        17,
        "g_force_brake",
        0x091E45D4,
        "scalar_u32",
        "ordered debug name and shared G-force path",
        (15,),
        "pointer_float32_array_unsafe_for_int",
    ),
    ContentSlot(
        18,
        "g_force_lateral",
        0x091E46E2,
        "scalar_u32",
        "ordered debug name and lateral G-force path",
        (16,),
        "pointer_float32_array_unsafe_for_int",
    ),
    ContentSlot(
        19,
        "extra_g_force_variant",
        0x091E45D4,
        "scalar_u32",
        "inferred missing enum entry; likely longitudinal G",
        (15,),
        "pointer_float32_array_unsafe_for_int",
    ),
    ContentSlot(
        20,
        "gear_position",
        0x091E49AC,
        "packed_u16_pair",
        "direct runtime palette ID and compiled layout",
        (),
        "packed_pair_v0_v1",
    ),
    ContentSlot(
        21,
        "steering_angle",
        0x091E4C0E,
        "scalar_u32",
        "direct runtime palette ID and Getval path",
        (17, 13),
        "packed_u32_value0",
    ),
    ContentSlot(
        22,
        "brake_fluid_pressure",
        0x091E4E9E,
        "scalar_u32",
        "Getval request 9 plus shifted stale help",
        (9,),
        "scalar_int32",
    ),
    ContentSlot(
        23,
        "smart_graph",
        0x091E505E,
        "mode2_zero",
        "compiled smart-graph path plus shifted stale help",
        (13,),
        "zero_in_input_mode",
    ),
    ContentSlot(
        24,
        "gps_clock_candidate",
        0x091E56A4,
        "hardwired_dummy_history",
        "shifted stale help inference; dispatch bypasses source table",
        (),
        "source_table_bypassed",
    ),
    ContentSlot(
        25,
        "runtime_content_26",
        0x091E51C8,
        "mode2_zero",
        "compiled dispatch; semantic name unresolved",
        (),
        "zero_in_input_mode",
    ),
    ContentSlot(
        26,
        "runtime_content_27",
        0x091E56A4,
        "hardwired_dummy_history",
        "compiled dispatch; semantic name unresolved",
        (),
        "source_table_bypassed",
    ),
    ContentSlot(
        27,
        "runtime_content_28",
        0x091E53B0,
        "mode2_zero",
        "compiled dispatch; semantic name unresolved",
        (),
        "zero_in_input_mode",
    ),
    ContentSlot(
        28,
        "runtime_content_29",
        0x091E5472,
        "mode2_zero",
        "compiled dispatch; semantic name unresolved",
        (),
        "zero_in_input_mode",
    ),
    ContentSlot(
        29,
        "runtime_content_30",
        0x091E5614,
        "mode2_zero",
        "compiled dispatch; semantic name unresolved",
        (),
        "zero_in_input_mode",
    ),
    ContentSlot(
        30,
        "runtime_content_31",
        0x091E56A4,
        "hardwired_dummy_history",
        "compiled dispatch; semantic name unresolved",
        (),
        "source_table_bypassed",
    ),
    ContentSlot(
        31,
        "runtime_content_32",
        0x091E56A4,
        "hardwired_dummy_history",
        "compiled dispatch; semantic name unresolved",
        (),
        "source_table_bypassed",
    ),
    ContentSlot(
        32,
        "circuit_mode",
        0x091E569E,
        "source_table_bypassed_global",
        "direct runtime palette name and global result load",
        (),
        "source_table_bypassed",
    ),
)


EXPECTED_LAYOUT_RECORDS = (
    (1, 7, 0, 0, 3, 0, 0, 4),
    (2, 0, 2, 3, 4, 10, 6, 5),
    (5, 16, 0, 0, 7, 0, 0, 9),
    (6, 17, 0, 0, 8, 0, 0, 22),
    (7, 18, 0, 0, 8, 0, 0, 21),
    (8, 20, 0, 0, 8, 0, 0, 20),
    (9, 23, 0, 0, 14, 0, 0, 23),
    (10, 25, 0, 0, 8, 0, 0, 27),
    (11, 28, 0, 0, 11, 0, 0, 29),
    (3, 1, 0, 0, 1, 0, 0, 1),
    (4, 0, 1, 1, 1, 1, 1, 1),
)


INPUT_BEHAVIOR_DESCRIPTIONS = {
    "scalar_u32": "result = value0 & 0xffffffff; value1 is not consumed",
    "packed_u16_pair": "result = ((value0 & 0xffff) << 16) | (value1 & 0xffff)",
    "mode2_zero": (
        "mode 2 returns the initialized zero result and does not consume "
        "value0 or value1"
    ),
    "hardwired_dummy_history": (
        "dispatch bypasses the source table and uses the compiled "
        "dummy/history path"
    ),
    "source_table_bypassed_global": (
        "dispatch bypasses the source table and returns a compiled global value"
    ),
}


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def signed_u16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def source_slot_address(internal_index: int, field_offset: int = 0) -> int:
    if not 0 <= internal_index < SOURCE_SLOT_COUNT:
        raise AppImageError("source-table index must be between 0 and 32")
    if field_offset not in (SOURCE_MODE_OFFSET, SOURCE_VALUE0_OFFSET, SOURCE_VALUE1_OFFSET):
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
    instruction_address: int,
    destination_register: int,
    expected_literal_address: int,
    expected_value: int,
    description: str,
) -> dict[str, Any]:
    opcode = read_u16(data, address_offset(mapping, instruction_address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != destination_register:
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
        "destination_register": f"r{destination_register}",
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
            entry.load_address,
            4,
            entry.pointer_slot,
            int(string_record["string_address"], 16),
            f"palette help load {entry.name}",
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
        0x091E13F6,
        1,
        SOURCE_SETTER_POINTER_SLOT,
        SOURCE_SETTER_ADDRESS,
        "single-slot source setter call",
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
        0x091E165A,
        1,
        PALETTE_SETTER_POINTER_SLOT,
        PALETTE_SETTER_ADDRESS,
        "palette setter call",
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


def verify_source_setter(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    table_load = verify_pc_long_load(
        data,
        mapping,
        0x091E58DC,
        3,
        0x091E5900,
        SOURCE_TABLE_BASE,
        "source table base load",
    )
    expect_u16(data, mapping, 0x091E58DE, 0xE20C, "source slot size")
    expect_u16(data, mapping, 0x091E58E0, 0x0427, "source index multiplication")
    expect_u16(data, mapping, 0x091E58E4, 0x0316, "source mode store")
    expect_u16(data, mapping, 0x091E58E8, 0x8802, "input mode comparison")
    expect_u16(data, mapping, 0x091E58F4, 0x0166, "source value0 store")
    expect_u16(data, mapping, 0x091E58F8, 0x0176, "source value1 store")
    return {
        "address": hex32(SOURCE_SETTER_ADDRESS),
        "table_base_load": table_load,
        "slot_count": SOURCE_SLOT_COUNT,
        "slot_size_bytes": SOURCE_SLOT_SIZE,
        "fields": [
            {"offset": SOURCE_MODE_OFFSET, "name": "mode", "size_bytes": 4},
            {"offset": SOURCE_VALUE0_OFFSET, "name": "value0", "size_bytes": 4},
            {"offset": SOURCE_VALUE1_OFFSET, "name": "value1", "size_bytes": 4},
        ],
        "write_contract": (
            "mode is always stored; value0 and value1 are stored only when "
            "the internal mode equals 2"
        ),
        "publication_order": [
            "mode",
            "value0 when internal mode equals 2",
            "value1 when internal mode equals 2",
        ],
        "synchronization": (
            "the setter contains no lock, queue operation, or critical-section call"
        ),
    }


def find_u32_occurrence_addresses(
    data: bytes,
    mapping: AddressMap,
    value: int,
) -> tuple[int, ...]:
    needle = struct.pack("<I", value)
    offsets = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            break
        offsets.append(offset)
        start = offset + 1
    return tuple(mapping.offset_to_address(offset, 4) for offset in offsets)


def verify_direct_reference_inventory(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    inventories = []
    for identifier, value, expected_slots in (
        (
            "source_setter_address",
            SOURCE_SETTER_ADDRESS,
            SOURCE_SETTER_LITERAL_SLOTS,
        ),
        (
            "source_table_base",
            SOURCE_TABLE_BASE,
            SOURCE_TABLE_LITERAL_SLOTS,
        ),
    ):
        actual_slots = find_u32_occurrence_addresses(data, mapping, value)
        if actual_slots != expected_slots:
            raise AppImageError(f"{identifier} direct literal inventory mismatch")
        inventories.append(
            {
                "id": identifier,
                "value": hex32(value),
                "literal_slots": [hex32(address) for address in actual_slots],
                "file_offsets": [
                    hex_offset(address_offset(mapping, address, 4))
                    for address in actual_slots
                ],
            }
        )
    return {
        "encoding": "exact little-endian 32-bit values across APP.BIN",
        "inventories": inventories,
        "limit": (
            "this inventory does not exclude an address assembled at runtime "
            "or reached through an unrecognized alias"
        ),
    }


def verify_tail_input_paths(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    mode2_zero_records = []
    for (
        internal_index,
        entry_address,
        destination_register,
        literal_address,
        mode_load_address,
        mode_load_opcode,
        compare_address,
        branch_address,
        branch_opcode,
        zero_target,
    ) in (
        (
            25,
            0x091E51C8,
            2,
            0x091E5364,
            0x091E51D0,
            0x002E,
            0x091E51D2,
            0x091E51D4,
            0x89F6,
            0x091E51C4,
        ),
        (
            27,
            0x091E53B0,
            2,
            0x091E5580,
            0x091E53B8,
            0x002E,
            0x091E53BA,
            0x091E53BC,
            0x89C4,
            0x091E5348,
        ),
        (
            28,
            0x091E5472,
            2,
            0x091E5580,
            0x091E547A,
            0x002E,
            0x091E547C,
            0x091E547E,
            0x89F6,
            0x091E546E,
        ),
    ):
        table_load = verify_pc_long_load(
            data,
            mapping,
            entry_address,
            destination_register,
            literal_address,
            SOURCE_TABLE_BASE,
            f"tail slot {internal_index} source table load",
        )
        expect_u16(
            data,
            mapping,
            mode_load_address,
            mode_load_opcode,
            f"tail slot {internal_index} mode load",
        )
        expect_u16(
            data,
            mapping,
            compare_address,
            0x8802,
            f"tail slot {internal_index} input-mode comparison",
        )
        actual_branch_opcode = expect_u16(
            data,
            mapping,
            branch_address,
            branch_opcode,
            f"tail slot {internal_index} zero-result branch",
        )
        if sh_conditional_branch_target(branch_address, actual_branch_opcode) != zero_target:
            raise AppImageError(
                f"tail slot {internal_index} zero-result target mismatch"
            )
        mode2_zero_records.append(
            {
                "internal_index": internal_index,
                "external_id": internal_index + 1,
                "entry_address": hex32(entry_address),
                "source_table_load": table_load,
                "mode_comparison_address": hex32(compare_address),
                "zero_result_target": hex32(zero_target),
            }
        )

    mode30_table_load = verify_pc_long_load(
        data,
        mapping,
        0x091E5614,
        1,
        0x091E5700,
        SOURCE_TABLE_BASE,
        "tail slot 29 source table load",
    )
    for address, opcode, description in (
        (0x091E561C, 0x021E, "mode load"),
        (0x091E561E, 0xE102, "mode limit"),
        (0x091E5620, 0x3217, "mode greater-than comparison"),
        (0x091E5622, 0x8D01, "invalid-mode branch"),
        (0x091E5624, 0x4215, "positive-mode comparison"),
        (0x091E5626, 0x894C, "zero-result branch"),
    ):
        expect_u16(data, mapping, address, opcode, f"tail slot 29 {description}")
    if sh_conditional_branch_target(0x091E5622, 0x8D01) != 0x091E5628:
        raise AppImageError("tail slot 29 invalid-mode target mismatch")
    if sh_conditional_branch_target(0x091E5626, 0x894C) != 0x091E56C2:
        raise AppImageError("tail slot 29 zero-result target mismatch")
    mode2_zero_records.append(
        {
            "internal_index": 29,
            "external_id": 30,
            "entry_address": hex32(0x091E5614),
            "source_table_load": mode30_table_load,
            "mode_comparison_address": hex32(0x091E5620),
            "zero_result_target": hex32(0x091E56C2),
        }
    )

    circuit_global_load = verify_pc_long_load(
        data,
        mapping,
        0x091E569E,
        1,
        0x091E571C,
        0x0A17087C,
        "circuit-mode global load",
    )
    expect_u16(data, mapping, 0x091E56A0, 0xA00F, "circuit-mode result branch")
    expect_u16(data, mapping, 0x091E56A2, 0x6B12, "circuit-mode global read")

    return {
        "mode2_zero_paths": mode2_zero_records,
        "source_table_bypass_indices": [24, 26, 30, 31, 32],
        "circuit_mode": {
            "internal_index": 32,
            "external_id": 33,
            "entry_address": hex32(0x091E569E),
            "global_address": hex32(0x0A17087C),
            "global_load": circuit_global_load,
        },
    }


def verify_palette_setter(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    compiled_table_load = verify_pc_long_load(
        data,
        mapping,
        0x091E5932,
        0,
        0x091E5A54,
        LAYOUT_TABLE_ADDRESS,
        "compiled palette table load",
    )
    runtime_table_load = verify_pc_long_load(
        data,
        mapping,
        0x091E593E,
        9,
        0x091E5A58,
        RUNTIME_LAYOUT_TABLE_ADDRESS,
        "runtime palette table load",
    )
    expect_u16(data, mapping, 0x091E5924, 0xED20, "palette record size")
    expect_u16(data, mapping, 0x091E5926, 0xEC06, "maximum palette index")
    expect_u16(data, mapping, 0x091E5928, 0xEB0B, "compiled scene count")
    return {
        "address": hex32(PALETTE_SETTER_ADDRESS),
        "compiled_table_load": compiled_table_load,
        "runtime_table_load": runtime_table_load,
        "compiled_record_count": LAYOUT_RECORD_COUNT,
        "compiled_record_size_bytes": LAYOUT_RECORD_SIZE,
        "record_fields": [
            {"word_index": 0, "name": "scene_number"},
            {
                "word_indices": [1, 7],
                "name": "seven_internal_content_indices",
            },
        ],
        "argument_contract": {
            "scene_number": "unchanged signed 16-bit argument",
            "palette_index": "one-based console value minus 1",
            "internal_content_index": "one-based external content ID minus 1",
        },
    }


def decode_dispatch_table(data: bytes, mapping: AddressMap) -> list[int]:
    targets = []
    for index in range(DISPATCH_INDEX_MINIMUM, DISPATCH_INDEX_MAXIMUM + 1):
        table_offset = (index - DISPATCH_INDEX_MINIMUM) * 2
        word = read_u16(
            data,
            address_offset(mapping, DISPATCH_TABLE_ADDRESS + table_offset, 2),
        )
        targets.append(DISPATCH_TABLE_ADDRESS + signed_u16(word))
    if tuple(targets) != EXPECTED_DISPATCH_TARGETS:
        raise AppImageError("HMI retrieval dispatch table mismatch")
    return targets


def decode_layout_table(data: bytes, mapping: AddressMap) -> list[tuple[int, ...]]:
    records = []
    for index in range(LAYOUT_RECORD_COUNT):
        address = LAYOUT_TABLE_ADDRESS + index * LAYOUT_RECORD_SIZE
        offset = address_offset(mapping, address, LAYOUT_RECORD_SIZE)
        records.append(struct.unpack_from("<8I", data, offset))
    if tuple(records) != EXPECTED_LAYOUT_RECORDS:
        raise AppImageError("compiled HMI layout table mismatch")
    return records


def verify_dispatch_and_tables(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    targets = decode_dispatch_table(data, mapping)
    layouts = decode_layout_table(data, mapping)
    source_offset = address_offset(
        mapping,
        SOURCE_TABLE_BASE,
        SOURCE_SLOT_COUNT * SOURCE_SLOT_SIZE,
    )
    source_bytes = data[
        source_offset : source_offset + SOURCE_SLOT_COUNT * SOURCE_SLOT_SIZE
    ]
    if any(source_bytes):
        raise AppImageError("initial HMI source table is not all zero")

    content_records = []
    for slot in CONTENT_SLOTS:
        actual_target = targets[slot.internal_index - DISPATCH_INDEX_MINIMUM]
        if actual_target != slot.dispatch_address:
            raise AppImageError(
                f"dispatch mismatch for internal HMI index {slot.internal_index}"
            )
        content_records.append(
            {
                "external_id": slot.external_id,
                "internal_index": slot.internal_index,
                "id": slot.identifier,
                "dispatch_address": hex32(slot.dispatch_address),
                "source_slot": {
                    "mode_address": hex32(source_slot_address(slot.internal_index)),
                    "value0_address": hex32(
                        source_slot_address(slot.internal_index, SOURCE_VALUE0_OFFSET)
                    ),
                    "value1_address": hex32(
                        source_slot_address(slot.internal_index, SOURCE_VALUE1_OFFSET)
                    ),
                },
                "input_behavior": slot.input_behavior,
                "input_behavior_description": INPUT_BEHAVIOR_DESCRIPTIONS[
                    slot.input_behavior
                ],
                "semantic_evidence": slot.semantic_evidence,
                "getval_requests": list(slot.getval_requests),
            }
        )

    dispatch_records = [
        {
            "internal_index": index,
            "external_id_if_one_based": index + 1,
            "target_address": hex32(target),
        }
        for index, target in zip(
            range(DISPATCH_INDEX_MINIMUM, DISPATCH_INDEX_MAXIMUM + 1),
            targets,
            strict=True,
        )
    ]
    layout_records = [
        {
            "layout_id": record[0],
            "internal_content_indices": list(record[1:]),
            "one_based_content_ids": [value + 1 for value in record[1:]],
        }
        for record in layouts
    ]
    input_consumers = [
        record
        for record in content_records
        if record["input_behavior"] in ("scalar_u32", "packed_u16_pair")
    ]

    return {
        "retrieval_address": hex32(RETRIEVAL_ADDRESS),
        "dispatch_table_address": hex32(DISPATCH_TABLE_ADDRESS),
        "dispatch": dispatch_records,
        "reviewed_content_slots": content_records,
        "verified_input_value_consumers": {
            "count": len(input_consumers),
            "external_ids": [record["external_id"] for record in input_consumers],
            "scalar_external_ids": [
                record["external_id"]
                for record in input_consumers
                if record["input_behavior"] == "scalar_u32"
            ],
            "packed_pair_external_ids": [
                record["external_id"]
                for record in input_consumers
                if record["input_behavior"] == "packed_u16_pair"
            ],
        },
        "compiled_layouts": layout_records,
        "initial_source_table": {
            "base_address": hex32(SOURCE_TABLE_BASE),
            "size_bytes": len(source_bytes),
            "initial_state": "all 33 records contain mode=0, value0=0, value1=0",
            "default_mode": "V-CAN",
        },
    }


def validate_specs() -> None:
    if len(EXPECTED_DISPATCH_TARGETS) != 31:
        raise AppImageError("dispatch target declaration must contain 31 entries")
    if len(SOURCE_HELP) != 22 or [item.printed_id for item in SOURCE_HELP] != list(
        range(3, 25)
    ):
        raise AppImageError("source help declaration must cover printed IDs 3 through 24")
    if len(PALETTE_HELP) != len(set(item.external_id for item in PALETTE_HELP)):
        raise AppImageError("palette help IDs must be unique")
    indices = [item.internal_index for item in CONTENT_SLOTS]
    if indices != list(range(2, 33)):
        raise AppImageError("reviewed HMI slots must cover internal indices 2 through 32")
    if any(
        item.dispatch_address
        != EXPECTED_DISPATCH_TARGETS[item.internal_index - DISPATCH_INDEX_MINIMUM]
        for item in CONTENT_SLOTS
    ):
        raise AppImageError("content slot declarations disagree with dispatch targets")
    if set(INPUT_BEHAVIOR_DESCRIPTIONS) != {
        item.input_behavior for item in CONTENT_SLOTS
    }:
        raise AppImageError("input behavior descriptions are incomplete")


def analyze_app(
    path: Path,
    manifest_record: dict[str, Any],
    logical_path: str,
) -> dict[str, Any]:
    validate_specs()
    data, actual_sha256 = verify_input(path, manifest_record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    regions = [verify_region(data, mapping, spec) for spec in REGIONS]
    console = verify_console_and_handler(data, mapping)
    source_help = verify_source_help(data, mapping)
    palette_help = verify_palette_help(data, mapping)
    source_setter = verify_source_setter(data, mapping)
    direct_reference_inventory = verify_direct_reference_inventory(data, mapping)
    tail_input_paths = verify_tail_input_paths(data, mapping)
    palette_setter = verify_palette_setter(data, mapping)
    runtime = verify_dispatch_and_tables(data, mapping)

    source_ids = {entry.name: entry.printed_id for entry in SOURCE_HELP}
    palette_ids = {entry.name: entry.external_id for entry in PALETTE_HELP}
    direct_help_conflicts = []
    for name in ("HMI_MFD_ID_GEAR_POSITION", "HMI_MFD_ID_STEERING_ANGLE"):
        if source_ids[name] == palette_ids[name]:
            raise AppImageError(f"expected source-help conflict is absent for {name}")
        direct_help_conflicts.append(
            {
                "name": name,
                "mfd_p1_5_printed_id": source_ids[name],
                "mfd_p1_6_runtime_id": palette_ids[name],
                "runtime_internal_index": palette_ids[name] - 1,
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
        },
        "verified_regions": regions,
        "console": console,
        "source_help": source_help,
        "runtime_palette_help": palette_help,
        "direct_help_conflicts": direct_help_conflicts,
        "source_override_table": source_setter,
        "direct_reference_inventory": direct_reference_inventory,
        "tail_input_paths": tail_input_paths,
        "palette_layout_contract": palette_setter,
        "runtime_retrieval": runtime,
        "findings": [
            (
                "The registered mfd console handler exposes p1=5 as a "
                "per-content source selector."
            ),
            (
                "User modes 1, 2, and 3 are stored as internal modes 0, 1, "
                "and 2: V-CAN, dummy data, and input value."
            ),
            (
                "The setter writes one of 33 twelve-byte RAM records at "
                "0x0a1709e0; input values are retained only for internal mode 2."
            ),
            (
                "The setter publishes mode before value0 and value1 and contains "
                "no internal synchronization operation."
            ),
            (
                "Most reviewed scalar gauges can return value0 directly, "
                "while vehicle speed and gear position pack the low halves of "
                "value0 and value1 into one 32-bit result."
            ),
            (
                "Distance-to-empty and the candidate GPS-clock slot bypass "
                "the source table; fuel efficiency and smart graph return zero "
                "in input-value mode."
            ),
            (
                "The p1=5 help is stale from at least gear position onward: "
                "p1=6 and the compiled layouts use gear ID 21 and steering ID "
                "22, not 20 and 21."
            ),
            (
                "The p1=6 help prints a content range of 1 through 26 but "
                "emits circuit-mode ID 33 on the same path."
            ),
            (
                "External IDs 26 through 33 expose no additional Input Value "
                "consumer: IDs 26, 28, 29, and 30 return zero in that mode; "
                "IDs 27, 31, and 32 bypass the table; ID 33 returns a global."
            ),
            (
                "The exact source-setter address occurs once as a direct 32-bit "
                "literal in the mfd handler. Every exact source-table-base literal "
                "is inside the retrieval function or setter."
            ),
            (
                "This mechanism can feed existing HMI content formats without "
                "adding a CAN subscription or a new visual gauge definition."
            ),
        ],
        "engineering_consequences": {
            "existing_visuals": (
                "Nineteen external IDs have a verified Input Value consumer: "
                "17 scalar slots and the packed vehicle-speed and gear slots."
            ),
            "arbitrary_can": (
                "The source override does not register or decode a new CAN identifier. "
                "A separate bridge, reused decoder/current-data path, or CAN-manager patch "
                "is still required."
            ),
            "new_gauge": (
                "Adding a new gauge type or layout remains a separate HMI/resource change; "
                "the verified path selects sources for compiled content slots only."
            ),
            "publication": (
                "A recurring producer must serialize updates with HMI retrieval or add "
                "a safe publication mechanism. The compiled setter can expose a new mode "
                "before its values and can expose mixed halves of a packed pair."
            ),
        },
        "interpretation_limits": [
            "No console transport or production reachability has been established.",
            (
                "The source table is writable runtime data initialized to zero; "
                "persistence across reboot has not been observed."
            ),
            (
                "The direct-literal inventory does not exclude computed addresses, "
                "aliases, or external writers."
            ),
            (
                "Input values are final HMI result encodings, not proven "
                "physical-unit inputs for every gauge."
            ),
            (
                "The extra internal G-force slot 19 is inferred to be "
                "longitudinal G from ordering and nearby diagnostics, not from "
                "a surviving enum-name string."
            ),
            (
                "GPS-clock placement at internal index 24 is an inference from "
                "the one-entry help shift and requires an independent consumer "
                "trace."
            ),
            "Static control flow does not prove successful runtime invocation or display behavior.",
        ],
        "safety": {
            "app_modified": False,
            "console_command_executed": False,
            "can_frame_transmitted": False,
            "configuration_modified": False,
            "storage_media_modified": False,
            "target_hardware_modified": False,
        },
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
        report = analyze_app(args.app, record, args.manifest_path)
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

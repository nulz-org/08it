#!/usr/bin/env python3
"""Verify the APP.BIN vehicle-type gate and MFD task activation path."""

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
        pc_relative_word_literal_address,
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
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        sh_conditional_branch_target,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 2
SECONDARY_ENTRY_ADDRESS = 0x08211638
VEHICLE_TYPE_VALUE = 0x5245

VEHICLE_TYPE_READER_CODE = bytes.fromhex(
    "e62f224ffc7ff36e0ad101e4e3650b4102e60820078de1610b91112e06d1"
    "07d40b410900e1611d60047ee36f264f0b00f66e"
)
NAVI_TYPE_READER_CODE = bytes.fromhex(
    "862fe62f224fec7ff36e0bd13ee40b41e3650820038fe15007e805a00928"
    "0a9806d107d40b4109008360147ee36f264ff66e0b00f668"
)
HEV_TYPE_READER_CODE = bytes.fromhex(
    "e62f224ffc7ff36e0ad114e4e3650b4101e60820078de061ffe1102e06d1"
    "07d40b410900e0611c60047ee36f264f0b00f66e"
)
DOP_TYPE_READER_CODE = bytes.fromhex(
    "e62f224ffc7ff36e0ad116e4e3650b4101e60820078de061ffe1102e06d1"
    "07d40b410900e0611c60047ee36f264f0b00f66e"
)
CONFIG_READ_SEQUENCE = bytes.fromhex(
    "89d10b41090089d10b41011e88d10b41022e88d10b41021e0b48031e"
)
GATE_AND_MFD_TASK_CODE = bytes.fromhex(
    "9691e2601030258b51da0b4a00e8e47f8f9756d1122f811f821f831f841f"
    "851f40e9961f4cdb52d433e50b4b00e651d10b4a02217e9750d1122f811f"
    "821f831f841f851f961f4dd493650b4b00e64cd102211c7f"
)
EMS_TASK_GATE_CODE = bytes.fromhex(
    "e251182129023791e2601030ffe11a6119222822148d1c7f1fd10b410900"
    "e47f2f9734d1122f811f821f831f841f851fa61f31d474e50b4900e630d1"
    "02211c7f"
)
MFD_ROOT_INIT_GATE_CODE = bytes.fromhex(
    "4291e2601030058b58d10b4109005ed10b410900"
)
EMS_ROOT_INIT_GATE_CODE = bytes.fromhex(
    "e251182129022f91e2601030ffe11a611922282204890b48090055d10b41"
    "0900"
)
CONFIG_HANDLER_PREFIX = bytes.fromhex(
    "862f962fa62fb62fc62fd62fe62f224fd593383ff36e536a6369d19062e1"
    "ff741634028f760e67a5090002c7"
)
CONFIG_WRITE_CASE_PREFIX = bytes.fromhex(
    "61d167d40b41090008e19362e3721632018b98a0090002c7"
)
CONFIG_WRITE_DEFAULT_CODE = bytes.fromhex(
    "1b91e3661c3615d20ce117091a002e0715d1a3640b4193650820068b0d90"
    "08d112d40b41ee058ea1090005d110d40b41090088a10900"
)


@dataclass(frozen=True)
class MfdTaskSpec:
    identifier: str
    name: str
    entry_pointer_slot: int
    entry_address: int
    name_pointer_slot: int
    stack_size_slot: int
    stack_size: int
    priority: int
    result_pointer_slot: int
    result_address: int
    final_argument: int
    code_size_bytes: int


MFD_TASK_SPECS = (
    MfdTaskSpec(
        identifier="mfd_runtime_task",
        name="HDLMFD_Task",
        entry_pointer_slot=0x08212C64,
        entry_address=0x09200C1C,
        name_pointer_slot=0x08212C68,
        stack_size_slot=0x08212C28,
        stack_size=0x2710,
        priority=0x33,
        result_pointer_slot=0x08212C6C,
        result_address=0x0CBFED44,
        final_argument=0x40,
        code_size_bytes=58,
    ),
    MfdTaskSpec(
        identifier="mfd_file_task",
        name="HDLMFD_File",
        entry_pointer_slot=0x08212C70,
        entry_address=0x09216510,
        name_pointer_slot=0x08212C74,
        stack_size_slot=0x08212C2A,
        stack_size=0x1F40,
        priority=0x40,
        result_pointer_slot=0x08212C78,
        result_address=0x0CBFEB08,
        final_argument=0x40,
        code_size_bytes=58,
    ),
)

EMS_TASK_SPEC = MfdTaskSpec(
    identifier="ems_manager_task",
    name="EMS_mgr",
    entry_pointer_slot=0x08212CA4,
    entry_address=0x0928904C,
    name_pointer_slot=0x08212CA8,
    stack_size_slot=0x08212C30,
    stack_size=0x2EE0,
    priority=0x74,
    result_pointer_slot=0x08212CAC,
    result_address=0x0CBFEB7C,
    final_argument=0x20,
    code_size_bytes=64,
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
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}"
        )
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
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}"
        )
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


def verify_pc_word_load(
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


def verify_startup_chain(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    secondary_header_value = read_u32(data, 0x104)
    if secondary_header_value != SECONDARY_ENTRY_ADDRESS:
        raise AppImageError("secondary APP header entry mismatch")

    final_call = verify_pc_long_load(
        data,
        mapping,
        0x092A5060,
        1,
        0x092A5158,
        0x08004AC0,
        "initialization task final call",
    )
    expect_u16(data, mapping, 0x092A5062, 0x410B, "initialization task jsr")
    expect_u16(data, mapping, 0x092A5064, 0x0009, "initialization task delay slot")

    callback_slot = verify_pc_long_load(
        data,
        mapping,
        0x08004B60,
        1,
        0x08004BE0,
        0x09F67788,
        "secondary callback slot load",
    )
    expect_u16(data, mapping, 0x08004B62, 0x6112, "secondary callback dereference")
    expect_u16(data, mapping, 0x08004B64, 0x2118, "secondary callback null test")
    expect_u16(data, mapping, 0x08004B66, 0x890B, "secondary callback null branch")
    expect_u16(data, mapping, 0x08004B68, 0x410B, "secondary callback jsr")
    expect_u16(data, mapping, 0x08004B6A, 0x0009, "secondary callback delay slot")
    runtime_entry = expect_u32(
        data,
        mapping,
        0x09F67788,
        SECONDARY_ENTRY_ADDRESS,
        "secondary callback value",
    )

    return {
        "initialization_task": code_record(data, mapping, 0x092A4EC0, 444),
        "initialization_task_final_call": final_call,
        "callback_dispatcher_entry_window": code_record(
            data, mapping, 0x08004AC0, 32
        ),
        "callback_slot_load": callback_slot,
        "callback_slot_address": "0x09f67788",
        "callback_slot_value": hex32(runtime_entry),
        "secondary_header_file_offset": "0x00000104",
        "secondary_header_value": hex32(secondary_header_value),
        "secondary_entry_window": code_record(
            data, mapping, SECONDARY_ENTRY_ADDRESS, 128
        ),
        "path_condition": (
            "The callback dispatcher selects this non-null callback on a conditional path."
        ),
    }


def verify_secondary_configuration_reads(
    data: bytes,
    mapping: AddressMap,
) -> dict[str, Any]:
    navi_type_code = expect_bytes(
        data,
        mapping,
        0x08211534,
        NAVI_TYPE_READER_CODE,
        "NaviType_Const reader code",
    )
    navi_type_read = verify_pc_long_load(
        data,
        mapping,
        0x0821153E,
        1,
        0x0821156C,
        0x082CDBBC,
        "NaviType_Const SYS_InfoRead",
    )
    expect_u16(data, mapping, 0x08211540, 0xE43E, "NaviType_Const data ID")
    expect_u16(data, mapping, 0x08211544, 0x65E3, "NaviType_Const output buffer")
    expect_u16(data, mapping, 0x0821154C, 0xE807, "NaviType_Const result mask")
    verify_pc_word_load(
        data,
        mapping,
        0x08211552,
        8,
        0x0821156A,
        0x00FF,
        "NaviType_Const failure default",
    )
    navi_type_error_pointer = expect_u32(
        data,
        mapping,
        0x08211574,
        0x093A6558,
        "NaviType_Const reader error pointer",
    )
    navi_type_error = expect_c_string(
        data,
        mapping,
        navi_type_error_pointer,
        "##### root_getNaviType_Const SYS_InfoRead ReadError #####\n",
        "NaviType_Const reader error string",
    )

    vehicle_type_code = expect_bytes(
        data,
        mapping,
        0x08211578,
        VEHICLE_TYPE_READER_CODE,
        "vehicle-type reader code",
    )
    vehicle_type_read = verify_pc_long_load(
        data,
        mapping,
        0x08211580,
        1,
        0x082115AC,
        0x082C5330,
        "vehicle-type auto-select read",
    )
    expect_u16(data, mapping, 0x08211582, 0xE401, "vehicle-type data ID")
    expect_u16(data, mapping, 0x08211584, 0x65E3, "vehicle-type output buffer")
    expect_u16(data, mapping, 0x08211586, 0x410B, "vehicle-type reader call")
    expect_u16(data, mapping, 0x08211588, 0xE602, "vehicle-type field size")
    expect_u16(data, mapping, 0x082115AA, 0xFFFF, "vehicle-type failure default")
    vehicle_type_error_pointer = expect_u32(
        data,
        mapping,
        0x082115B4,
        0x093A6594,
        "vehicle-type reader error pointer",
    )
    vehicle_type_error = expect_c_string(
        data,
        mapping,
        vehicle_type_error_pointer,
        "##### root_getVehicleType SYS_CNF_autoSelRead ReadError #####\n",
        "vehicle-type reader error string",
    )

    hev_type_code = expect_bytes(
        data,
        mapping,
        0x082115B8,
        HEV_TYPE_READER_CODE,
        "HEV-type reader code",
    )
    hev_type_read = verify_pc_long_load(
        data,
        mapping,
        0x082115C0,
        1,
        0x082115EC,
        0x082C5330,
        "HEV-type auto-select read",
    )
    expect_u16(data, mapping, 0x082115C2, 0xE414, "HEV-type data ID")
    expect_u16(data, mapping, 0x082115C8, 0xE601, "HEV-type field size")
    expect_u16(data, mapping, 0x082115D0, 0xE1FF, "HEV-type failure default")
    hev_type_error_pointer = expect_u32(
        data,
        mapping,
        0x082115F4,
        0x093A65D4,
        "HEV-type reader error pointer",
    )
    hev_type_error = expect_c_string(
        data,
        mapping,
        hev_type_error_pointer,
        "##### root_getHevType SYS_CNF_autoSelRead ReadError #####\n",
        "HEV-type reader error string",
    )

    dop_type_code = expect_bytes(
        data,
        mapping,
        0x082115F8,
        DOP_TYPE_READER_CODE,
        "D-OP-type reader code",
    )
    dop_type_read = verify_pc_long_load(
        data,
        mapping,
        0x08211600,
        1,
        0x0821162C,
        0x082C5330,
        "D-OP-type auto-select read",
    )
    expect_u16(data, mapping, 0x08211602, 0xE416, "D-OP-type data ID")
    expect_u16(data, mapping, 0x08211608, 0xE601, "D-OP-type field size")
    expect_u16(data, mapping, 0x08211610, 0xE1FF, "D-OP-type failure default")
    dop_type_error_pointer = expect_u32(
        data,
        mapping,
        0x08211634,
        0x093A6610,
        "D-OP-type reader error pointer",
    )
    dop_type_error = expect_c_string(
        data,
        mapping,
        dop_type_error_pointer,
        "##### root_getDopType SYS_CNF_autoSelRead ReadError #####\n",
        "D-OP-type reader error string",
    )

    config_reads = expect_bytes(
        data,
        mapping,
        0x08211698,
        CONFIG_READ_SEQUENCE,
        "secondary-entry configuration read sequence",
    )
    getter_specs = (
        (
            0x082118C0,
            0x08211534,
            "navi_type_const",
            "root_getNaviType_Const",
            "r14+4",
            "SYS_InfoRead",
            0x3E,
            4,
            "low three bits on success; 0xff on failure",
            navi_type_code,
            navi_type_read,
            navi_type_error,
        ),
        (
            0x082118C4,
            0x08211578,
            "vehicle_type",
            "root_getVehicleType",
            "r14",
            "SYS_CNF_autoSelRead",
            1,
            2,
            "zero-extended 16-bit value; 0xffff on failure",
            vehicle_type_code,
            vehicle_type_read,
            vehicle_type_error,
        ),
        (
            0x082118C8,
            0x082115B8,
            "hev_type",
            "root_getHevType",
            "r14+8",
            "SYS_CNF_autoSelRead",
            20,
            1,
            "zero-extended byte; 0xff on failure",
            hev_type_code,
            hev_type_read,
            hev_type_error,
        ),
        (
            0x082118CC,
            0x082115F8,
            "dop_type",
            "root_getDopType",
            "r14+12",
            "SYS_CNF_autoSelRead",
            22,
            1,
            "zero-extended byte; 0xff on failure",
            dop_type_code,
            dop_type_read,
            dop_type_error,
        ),
    )
    getters = []
    for (
        slot,
        target,
        identifier,
        embedded_name,
        destination,
        source_api,
        data_id,
        output_size,
        return_contract,
        function,
        call_target,
        identified_by,
    ) in getter_specs:
        expect_u32(data, mapping, slot, target, f"{identifier} getter pointer")
        getters.append(
            {
                "id": identifier,
                "embedded_name": embedded_name,
                "pointer_slot": hex32(slot),
                "getter_address": hex32(target),
                "stored_at": destination,
                "source_api": source_api,
                "data_id": data_id,
                "output_size_bytes": output_size,
                "return_contract": return_contract,
                "function": function,
                "call_target": call_target,
                "identified_by": identified_by,
            }
        )

    return {
        "auto_select_read_function": code_record(data, mapping, 0x082C5330, 170),
        "secondary_entry_sequence": config_reads,
        "secondary_entry_getters": getters,
        "semantic_boundary": (
            "The adjacent values are NaviType_Const, VehicleType, HevType, "
            "and DopType; they are not the first four SYS_CNF table items."
        ),
    }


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


def verify_activation_gate(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    mfd_task_code = expect_bytes(
        data,
        mapping,
        0x08212AF6,
        GATE_AND_MFD_TASK_CODE,
        "vehicle-type MFD gate and task creation code",
    )
    constant_load = verify_pc_word_load(
        data,
        mapping,
        0x08212AF6,
        1,
        0x08212C26,
        VEHICLE_TYPE_VALUE,
        "MFD vehicle-type gate",
    )
    expect_u16(data, mapping, 0x08212AF8, 0x60E2, "MFD vehicle-type load")
    expect_u16(data, mapping, 0x08212AFA, 0x3010, "MFD vehicle-type comparison")
    branch_opcode = expect_u16(
        data,
        mapping,
        0x08212AFC,
        0x8B25,
        "MFD non-match branch",
    )
    non_match_target = sh_conditional_branch_target(0x08212AFC, branch_opcode)
    if non_match_target != 0x08212B4A:
        raise AppImageError("MFD non-match branch target mismatch")

    task_creator = expect_u32(
        data,
        mapping,
        0x08212C4C,
        0x082099DC,
        "MFD task creator pointer",
    )
    expect_u32(
        data,
        mapping,
        0x08209AC4,
        0x0936DBC0,
        "underlying task creation target",
    )
    expect_u32(
        data,
        mapping,
        0x08209AC8,
        0x0936A360,
        "message queue creation target",
    )
    task_create_error = expect_u32(
        data,
        mapping,
        0x08209AE0,
        0x093A4078,
        "task creator error string pointer",
    )
    expect_c_string(
        data,
        mapping,
        task_create_error,
        "TaskCreate",
        "task creator error string",
    )

    ems_task_code = expect_bytes(
        data,
        mapping,
        0x08212BAE,
        EMS_TASK_GATE_CODE,
        "GT-R and HEV-type EMS task gate",
    )
    expect_u16(data, mapping, 0x08212BAE, 0x51E2, "EMS HEV-type load")
    expect_u16(data, mapping, 0x08212BB0, 0x2118, "EMS HEV-type zero test")
    ems_task_constant = verify_pc_word_load(
        data,
        mapping,
        0x08212BB4,
        1,
        0x08212C26,
        VEHICLE_TYPE_VALUE,
        "EMS task vehicle-type gate",
    )
    expect_u16(data, mapping, 0x08212BB6, 0x60E2, "EMS vehicle-type load")
    expect_u16(data, mapping, 0x08212BB8, 0x3010, "EMS vehicle-type comparison")
    ems_task_branch_opcode = expect_u16(
        data,
        mapping,
        0x08212BC2,
        0x8D14,
        "EMS task false-condition branch",
    )
    ems_task_skip_target = sh_conditional_branch_target(
        0x08212BC2,
        ems_task_branch_opcode,
    )
    if ems_task_skip_target != 0x08212BEE:
        raise AppImageError("EMS task skip target mismatch")

    mfd_root_init_code = expect_bytes(
        data,
        mapping,
        0x08212F54,
        MFD_ROOT_INIT_GATE_CODE,
        "MFD root-initialization gate",
    )
    mfd_root_constant = verify_pc_word_load(
        data,
        mapping,
        0x08212F54,
        1,
        0x08212FDC,
        VEHICLE_TYPE_VALUE,
        "MFD root-initialization vehicle-type gate",
    )
    mfd_root_branch_opcode = expect_u16(
        data,
        mapping,
        0x08212F5A,
        0x8B05,
        "MFD root-initialization non-match branch",
    )
    mfd_root_skip_target = sh_conditional_branch_target(
        0x08212F5A,
        mfd_root_branch_opcode,
    )
    if mfd_root_skip_target != 0x08212F68:
        raise AppImageError("MFD root-initialization skip target mismatch")
    mfd_root_init = verify_pc_long_load(
        data,
        mapping,
        0x08212F62,
        1,
        0x082130DC,
        0x09200ECC,
        "HDLMFD_RootInit call target",
    )
    mfd_root_error = expect_c_string(
        data,
        mapping,
        expect_u32(
            data,
            mapping,
            0x09200F18,
            0x09F03BE0,
            "HDLMFD_RootInit diagnostic pointer",
        ),
        "[ERR] SYS_Pwr_notifyReq(rc:%d) - HDLMFD_RootInit\n",
        "HDLMFD_RootInit diagnostic",
    )

    ems_root_init_code = expect_bytes(
        data,
        mapping,
        0x08212F74,
        EMS_ROOT_INIT_GATE_CODE,
        "GT-R and HEV-type EMS root-initialization gate",
    )
    expect_u16(data, mapping, 0x08212F74, 0x51E2, "EMS root HEV-type load")
    expect_u16(data, mapping, 0x08212F76, 0x2118, "EMS root HEV-type zero test")
    ems_root_constant = verify_pc_word_load(
        data,
        mapping,
        0x08212F7A,
        1,
        0x08212FDC,
        VEHICLE_TYPE_VALUE,
        "EMS root-initialization vehicle-type gate",
    )
    ems_root_branch_opcode = expect_u16(
        data,
        mapping,
        0x08212F88,
        0x8904,
        "EMS root-initialization false-condition branch",
    )
    ems_root_skip_target = sh_conditional_branch_target(
        0x08212F88,
        ems_root_branch_opcode,
    )
    if ems_root_skip_target != 0x08212F94:
        raise AppImageError("EMS root-initialization skip target mismatch")
    ems_root_init = verify_pc_long_load(
        data,
        mapping,
        0x08212F8E,
        1,
        0x082130E4,
        0x0928953C,
        "EMS_Mgr_initByRoot call target",
    )
    ems_root_diagnostic = expect_c_string(
        data,
        mapping,
        expect_u32(
            data,
            mapping,
            0x09289554,
            0x09F431BC,
            "EMS_Mgr_initByRoot diagnostic pointer",
        ),
        "EMS_Mgr_initByRoot() called\n",
        "EMS_Mgr_initByRoot diagnostic",
    )

    literal_inventory = scan_pc_word_loads(
        data,
        mapping,
        SECONDARY_ENTRY_ADDRESS,
        0x08212FDC,
        VEHICLE_TYPE_VALUE,
    )
    expected_loads = (
        "0x08212af6",
        "0x08212bb4",
        "0x08212f54",
        "0x08212f7a",
    )
    actual_loads = tuple(
        record["instruction_address"] for record in literal_inventory
    )
    if actual_loads != expected_loads:
        raise AppImageError(
            "secondary-entry 0x5245 literal-load inventory mismatch"
        )

    return {
        "compared_value": f"0x{VEHICLE_TYPE_VALUE:04x}",
        "vehicle_type_source": "zero-extended root_getVehicleType result stored at r14",
        "direct_startup_literal_inventory": {
            "range_start": hex32(SECONDARY_ENTRY_ADDRESS),
            "range_end_exclusive": "0x08212fdc",
            "count": len(literal_inventory),
            "loads": literal_inventory,
            "scope": (
                "All raw PC-relative 16-bit loads of 0x5245 in the reviewed "
                "secondary-entry range."
            ),
        },
        "task_creator": {
            "address": hex32(task_creator),
            "function": code_record(data, mapping, task_creator, 216),
            "observed_role": "task and message-queue creation wrapper",
            "underlying_task_target": "0x0936dbc0",
            "message_queue_target": "0x0936a360",
        },
        "mfd_task_gate": {
            "code": mfd_task_code,
            "constant_load": constant_load,
            "condition": "VehicleType == 0x5245",
            "non_match_branch_target": hex32(non_match_target),
            "non_match_effect": "skips both MFD task creation calls",
            "match_effect": "executes both MFD task creation calls",
            "tasks": [
                verify_mfd_task(data, mapping, spec) for spec in MFD_TASK_SPECS
            ],
        },
        "ems_task_gate": {
            "code": ems_task_code,
            "constant_load": ems_task_constant,
            "condition": "HevType == 0 and VehicleType == 0x5245",
            "false_condition_branch_target": hex32(ems_task_skip_target),
            "task": verify_mfd_task(data, mapping, EMS_TASK_SPEC),
            "role_boundary": (
                "The embedded task name is EMS_mgr; its complete subsystem "
                "semantics are not inferred from the name."
            ),
        },
        "root_initialization_gates": [
            {
                "id": "mfd_root_initialization",
                "code": mfd_root_init_code,
                "constant_load": mfd_root_constant,
                "condition": "VehicleType == 0x5245",
                "false_condition_branch_target": hex32(mfd_root_skip_target),
                "call_target": mfd_root_init,
                "target_function": code_record(data, mapping, 0x09200ECC, 64),
                "identified_by": mfd_root_error,
                "embedded_name": "HDLMFD_RootInit",
            },
            {
                "id": "ems_root_initialization",
                "code": ems_root_init_code,
                "constant_load": ems_root_constant,
                "condition": "HevType == 0 and VehicleType == 0x5245",
                "false_condition_branch_target": hex32(ems_root_skip_target),
                "call_target": ems_root_init,
                "target_function": code_record(data, mapping, 0x0928953C, 20),
                "identified_by": ems_root_diagnostic,
                "embedded_name": "EMS_Mgr_initByRoot",
            },
        ],
    }


def signed_u16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def low_order_write_bytes(value: int, size_bytes: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFF:
        raise AppImageError("WriteData must fit in an unsigned 32-bit value")
    if size_bytes <= 0 or size_bytes > 4:
        raise AppImageError("configuration field size must be between 1 and 4 bytes")
    return struct.pack("<I", value)[:size_bytes]


def verify_console_write_path(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    command_help = expect_c_string(
        data,
        mapping,
        0x096259E0,
        "      ActionCommand        = 'sys 2 9 Table DataId WriteData'\n",
        "normal configuration write help",
    )
    vehicle_type_help = expect_c_string(
        data,
        mapping,
        0x09625B98,
        "       1  = Vehicle type\n",
        "vehicle-type data ID help",
    )

    dispatch_table_load = verify_pc_long_load(
        data,
        mapping,
        0x082C010E,
        1,
        0x082C0164,
        0x096208DC,
        "sys subcommand dispatch table",
    )
    sys_config_record = 0x096208DC + 2 * 8
    expect_u32(
        data,
        mapping,
        sys_config_record,
        0x082C65F8,
        "sys group 2 handler",
    )
    expect_u32(
        data,
        mapping,
        sys_config_record + 4,
        0x0962090C,
        "sys group 2 description",
    )
    sys_description = expect_c_string(
        data,
        mapping,
        0x0962090C,
        "SYS Config table dbg.",
        "sys group 2 description",
    )

    handler_prefix = expect_bytes(
        data,
        mapping,
        0x082C65F8,
        CONFIG_HANDLER_PREFIX,
        "configuration command handler prefix",
    )
    stack_size = expect_u16(
        data,
        mapping,
        0x082C67B6,
        0x07BC,
        "configuration handler stack size",
    )
    argument_stack_offset = expect_u16(
        data,
        mapping,
        0x082C67B8,
        0x07B8,
        "WriteData stack offset",
    )
    expect_bytes(
        data,
        mapping,
        0x082C6EB0,
        CONFIG_WRITE_CASE_PREFIX,
        "configuration write case prefix",
    )

    switch_table_base = 0x082C662C
    case_9_entry_address = switch_table_base + (9 - 1) * 2
    case_9_displacement = read_u16(
        data,
        address_offset(mapping, case_9_entry_address, 2),
    )
    case_9_target = switch_table_base + signed_u16(case_9_displacement)
    if case_9_target != 0x082C6EB0:
        raise AppImageError("configuration command case 9 target mismatch")

    default_code = expect_bytes(
        data,
        mapping,
        0x082C6FF6,
        CONFIG_WRITE_DEFAULT_CODE,
        "normal configuration write path",
    )
    buffer_stack_offset = expect_u16(
        data,
        mapping,
        0x082C7030,
        argument_stack_offset,
        "normal write buffer stack offset",
    )
    metadata_base = expect_u32(
        data,
        mapping,
        0x082C7054,
        0x09624FB0,
        "configuration metadata base",
    )
    write_target = expect_u32(
        data,
        mapping,
        0x082C705C,
        0x082C5754,
        "normal configuration write target",
    )
    vehicle_type_record_address = metadata_base + 1 * 12
    vehicle_type_size = expect_u32(
        data,
        mapping,
        vehicle_type_record_address,
        2,
        "vehicle-type metadata size",
    )
    write_function = code_record(data, mapping, write_target, 168)
    expect_u32(
        data,
        mapping,
        0x082C5814,
        metadata_base,
        "SYS_CNF_write metadata base",
    )

    write_value = VEHICLE_TYPE_VALUE
    write_bytes = low_order_write_bytes(write_value, vehicle_type_size)
    return {
        "command_help": command_help,
        "vehicle_type_help": vehicle_type_help,
        "candidate_command": "sys 2 9 1 1 0x5245",
        "argument_mapping": {
            "sys_group": 2,
            "function": 9,
            "table": 1,
            "data_id": 1,
            "write_data": "0x00005245",
        },
        "sys_dispatch": {
            "table_load": dispatch_table_load,
            "group_2_record_address": hex32(sys_config_record),
            "handler_address": "0x082c65f8",
            "description": sys_description,
        },
        "configuration_handler": {
            "entry_window": handler_prefix,
            "stack_size_bytes": stack_size,
            "write_data_stack_offset": argument_stack_offset,
            "case_9_table_entry_address": hex32(case_9_entry_address),
            "case_9_signed_displacement": signed_u16(case_9_displacement),
            "case_9_target": hex32(case_9_target),
            "normal_write_path": default_code,
            "normal_write_buffer_stack_offset": buffer_stack_offset,
        },
        "write_call": {
            "target_address": hex32(write_target),
            "target_function": write_function,
            "table": 1,
            "data_id": 1,
            "buffer_source": "low bytes of the 32-bit WriteData argument",
            "size_bytes": vehicle_type_size,
            "payload_hex": write_bytes.hex(),
            "payload_numeric_value": f"0x{int.from_bytes(write_bytes, 'little'):04x}",
        },
    }


def analyze_mfd_activation(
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
        "mapping_base_address": hex32(mapping.base_address),
        "startup_chain": verify_startup_chain(data, mapping),
        "secondary_configuration_reads": verify_secondary_configuration_reads(
            data,
            mapping,
        ),
        "mfd_activation_gate": verify_activation_gate(data, mapping),
        "console_write_path": verify_console_write_path(data, mapping),
        "interpretation_limits": [
            "This report proves static control flow for one exact APP.BIN hash.",
            (
                "Static task creation paths do not prove successful runtime "
                "initialization or display output."
            ),
            (
                "The reviewed secondary entry contains four direct 0x5245 "
                "comparisons: MFD task creation, EMS task creation, MFD root "
                "initialization, and EMS root initialization."
            ),
            (
                "The direct startup inventory does not exclude independent "
                "vehicle-type reads or table-driven behavior elsewhere in APP.BIN."
            ),
            (
                "Console availability, persistence, reset behavior, and rollback "
                "remain unverified on hardware."
            ),
            (
                "No firmware image, storage medium, configuration table, or target "
                "hardware was modified."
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
        report = analyze_mfd_activation(args.app, record, args.manifest_path)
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

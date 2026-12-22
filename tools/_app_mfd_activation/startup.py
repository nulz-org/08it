"""Startup chain and secondary-entry configuration read verification."""

from __future__ import annotations

from typing import Any

from tools._app_mfd_activation.primitives import (
    code_record,
    expect_bytes,
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_pc_long_load,
    verify_pc_word_load,
)
from tools._app_mfd_activation.specs import (
    CONFIG_READ_SEQUENCE,
    DOP_TYPE_READER_CODE,
    HEV_TYPE_READER_CODE,
    NAVI_TYPE_READER_CODE,
    SECONDARY_ENTRY_ADDRESS,
    VEHICLE_TYPE_READER_CODE,
)
from tools.app_image import AddressMap, AppImageError, hex32, read_u32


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
        "callback_dispatcher_entry_window": code_record(data, mapping, 0x08004AC0, 32),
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

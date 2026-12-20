#!/usr/bin/env python3
"""Verify APP.BIN configuration-table selection and read-only console paths."""

from __future__ import annotations

import argparse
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
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from .app_mfd_activation import (
        code_record,
        expect_bytes,
        expect_c_string,
        expect_u16,
        expect_u32,
        signed_u16,
        verify_pc_long_load,
        verify_pc_word_load,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from app_mfd_activation import (
        code_record,
        expect_bytes,
        expect_c_string,
        expect_u16,
        expect_u32,
        signed_u16,
        verify_pc_long_load,
        verify_pc_word_load,
    )


SCHEMA_VERSION = 1
SELECTOR_FUNCTION = 0x08D7E99E
SYS_INFO_READ = 0x082CDBBC
SYS_CNF_AUTO_SELECT_READ = 0x082C5330
SYS_CNF_TABLE_LOAD = 0x082C5824
CONFIG_METADATA_BASE = 0x09624FB0
CONFIG_ITEM_COUNT = 38


@dataclass(frozen=True)
class CnfTableSpec:
    identifier: str
    logical_path: str
    relative_path_address: int
    pointer_slot: int
    header: bytes
    selector_condition: str


CNFTBL_SPECS = (
    CnfTableSpec(
        identifier="n2din",
        logical_path="X2J/CNFTBL/CONF08_N2DIN.BIN",
        relative_path_address=0x09C56124,
        pointer_slot=0x08D7EB58,
        header=b"CONF08_N2DIN11  ",
        selector_condition="(NaviType_Const & 0x07) == 0",
    ),
    CnfTableSpec(
        identifier="w2dinm",
        logical_path="X2J/CNFTBL/CONF08_W2DINM.BIN",
        relative_path_address=0x09C56140,
        pointer_slot=0x08D7EB5C,
        header=b"CONF08_W2DINM_6\x00",
        selector_condition=(
            "(NaviType_Const & 0x07) == 1 and "
            "(NaviType_Const & 0x18) == 0x10"
        ),
    ),
    CnfTableSpec(
        identifier="w2dind",
        logical_path="X2J/CNFTBL/CONF08_W2DIND.BIN",
        relative_path_address=0x09C5615C,
        pointer_slot=0x08D7EB60,
        header=b"CONF08_W2DIND14\x00",
        selector_condition=(
            "(NaviType_Const & 0x07) == 1 and "
            "(NaviType_Const & 0x18) != 0x10"
        ),
    ),
    CnfTableSpec(
        identifier="m3h",
        logical_path="X2J/CNFTBL/CONF08_M3H.BIN",
        relative_path_address=0x09C56178,
        pointer_slot=0x08D7EB64,
        header=b"CONF08_M3H_6\x00\x00\x00\x00",
        selector_condition="(NaviType_Const & 0x07) == 2",
    ),
    CnfTableSpec(
        identifier="premium",
        logical_path="X2J/CNFTBL/CONF08_PREMIUM.BIN",
        relative_path_address=0x09C56190,
        pointer_slot=0x08D7EB68,
        header=b"CONF08_PREIMUM_6",
        selector_condition="(NaviType_Const & 0x07) == 3",
    ),
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def signed_u8(value: int) -> int:
    if value < 0 or value > 0xFF:
        raise AppImageError("byte displacement must fit in eight bits")
    return value - 0x100 if value & 0x80 else value


def byte_switch_targets(table_address: int, entries: bytes) -> list[int]:
    return [table_address + signed_u8(entry) for entry in entries]


def select_cnftbl_identifier(navi_type_const: int) -> str | None:
    family = navi_type_const & 0x07
    if family == 0:
        return "n2din"
    if family == 1:
        return "w2dinm" if (navi_type_const & 0x18) == 0x10 else "w2dind"
    if family == 2:
        return "m3h"
    if family == 3:
        return "premium"
    return None


def verify_cnftbl_files(
    hdd1_root: Path,
    manifest_path: Path,
) -> list[dict[str, Any]]:
    records = []
    for spec in CNFTBL_SPECS:
        manifest_record = load_manifest_record(manifest_path, spec.logical_path)
        path = hdd1_root / spec.logical_path
        data, actual_sha256 = verify_input(path, manifest_record)
        if len(data) != 0x7D0:
            raise AppImageError(
                f"{spec.logical_path} must be exactly 0x7d0 bytes"
            )
        if data[:16] != spec.header:
            raise AppImageError(f"{spec.logical_path} header mismatch")
        records.append(
            {
                "id": spec.identifier,
                "path": spec.logical_path,
                "size_bytes": len(data),
                "sha256": actual_sha256,
                "header_hex": data[:16].hex(),
                "header_ascii": data[:16].rstrip(b"\x00 ").decode("ascii"),
                "selector_condition": spec.selector_condition,
            }
        )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise AppImageError(
            f"cannot reread manifest {manifest_path}: {error}"
        ) from error
    factory_logical_path = "X2J/CNFTBL/FAC_DEBUG.BIN"
    if any(
        record.get("path") == factory_logical_path
        for record in manifest["files"]
    ):
        raise AppImageError("FAC_DEBUG.BIN must be absent from the exact manifest")

    factory_debug = hdd1_root / factory_logical_path
    if factory_debug.exists():
        raise AppImageError(
            "FAC_DEBUG.BIN must be absent from the verified HDD1 extraction"
        )
    return records


def verify_selector_source(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    source_call = verify_pc_long_load(
        data,
        mapping,
        0x08D7E9B8,
        1,
        0x08D7EB48,
        SYS_INFO_READ,
        "CNFTBL NaviType_Const source",
    )
    expect_u16(data, mapping, 0x08D7E9BA, 0xE43E, "NaviType_Const data ID")
    expect_u16(data, mapping, 0x08D7E9BC, 0x410B, "NaviType_Const read call")
    expect_u16(data, mapping, 0x08D7E9BE, 0x65E3, "NaviType_Const output buffer")
    expect_u16(data, mapping, 0x08D7E9C4, 0x58E1, "NaviType_Const value load")

    root_source_call = verify_pc_long_load(
        data,
        mapping,
        0x0821153E,
        1,
        0x0821156C,
        SYS_INFO_READ,
        "root_getNaviType_Const source",
    )
    expect_u16(data, mapping, 0x08211540, 0xE43E, "root NaviType_Const data ID")
    root_error_pointer = expect_u32(
        data,
        mapping,
        0x08211574,
        0x093A6558,
        "root_getNaviType_Const error pointer",
    )
    root_error = expect_c_string(
        data,
        mapping,
        root_error_pointer,
        "##### root_getNaviType_Const SYS_InfoRead ReadError #####\n",
        "root_getNaviType_Const error string",
    )

    return {
        "data_id": "0x003e",
        "source_api": {
            "address": hex32(SYS_INFO_READ),
            "selector_call": source_call,
            "root_getter_call": root_source_call,
        },
        "identified_by": root_error,
        "selector_value_source": "32-bit value at SYS_InfoRead output offset 4",
        "root_getter_contract": (
            "root_getNaviType_Const returns only bits 0..2; the CNFTBL selector "
            "retains the full value so that bits 3..4 can choose the W2DIN variant."
        ),
        "semantic_boundary": (
            "The embedded name is NaviType_Const. It is not the SYS_CNF "
            "Vehicle-body shape item."
        ),
    }


def verify_cnftbl_selector(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expect_u16(data, mapping, 0x08D7E9C6, 0xE207, "selector family mask")
    expect_u16(data, mapping, 0x08D7E9C8, 0x2289, "selector family AND")
    expect_u16(data, mapping, 0x08D7E9CA, 0xE103, "selector maximum family")
    expect_u16(data, mapping, 0x08D7E9CC, 0x3216, "selector range comparison")
    expect_u16(data, mapping, 0x08D7E9CE, 0x8B01, "selector accepted branch")
    expect_u16(data, mapping, 0x08D7E9D0, 0xA0AC, "selector reject branch")
    expect_u16(data, mapping, 0x08D7E9D2, 0xE0FF, "selector reject result")
    expect_u16(data, mapping, 0x08D7E9D4, 0xC701, "selector table address")
    expect_u16(data, mapping, 0x08D7E9D6, 0x012C, "selector table byte load")
    expect_u16(data, mapping, 0x08D7E9D8, 0x0123, "selector computed branch")

    jump_table_address = 0x08D7E9DC
    jump_table = expect_bytes(
        data,
        mapping,
        jump_table_address,
        bytes.fromhex("0410323e"),
        "CNFTBL selector jump table",
    )
    targets = byte_switch_targets(jump_table_address, bytes.fromhex("0410323e"))
    expected_targets = [0x08D7E9E0, 0x08D7E9EC, 0x08D7EA0E, 0x08D7EA1A]
    if targets != expected_targets:
        raise AppImageError("CNFTBL selector jump targets mismatch")

    expect_u16(data, mapping, 0x08D7E9EC, 0x6083, "W2DIN subtype source")
    expect_u16(data, mapping, 0x08D7E9EE, 0xC918, "W2DIN subtype mask")
    expect_u16(data, mapping, 0x08D7E9F0, 0x8810, "W2DINM subtype comparison")

    format_string = expect_c_string(
        data,
        mapping,
        0x09C5610C,
        "%s%s%s%c",
        "CNFTBL path format",
    )
    device_prefix = expect_c_string(
        data,
        mapping,
        0x09C56118,
        "/dev1/",
        "CNFTBL device prefix",
    )
    platform_component = expect_c_string(
        data,
        mapping,
        0x09C56120,
        "X2J",
        "CNFTBL platform component",
    )

    path_records = []
    family_branch_targets = {
        "n2din": 0x08D7E9E0,
        "w2dinm": 0x08D7E9EC,
        "w2dind": 0x08D7E9EC,
        "m3h": 0x08D7EA0E,
        "premium": 0x08D7EA1A,
    }
    path_block_addresses = {
        "n2din": 0x08D7E9E0,
        "w2dinm": 0x08D7E9F6,
        "w2dind": 0x08D7EA02,
        "m3h": 0x08D7EA0E,
        "premium": 0x08D7EA1A,
    }
    for spec in CNFTBL_SPECS:
        pointer = expect_u32(
            data,
            mapping,
            spec.pointer_slot,
            spec.relative_path_address,
            f"{spec.identifier} path pointer",
        )
        relative_path = "/" + spec.logical_path.split("/", 1)[1]
        path_string = expect_c_string(
            data,
            mapping,
            pointer,
            relative_path,
            f"{spec.identifier} relative path",
        )
        path_records.append(
            {
                "id": spec.identifier,
                "condition": spec.selector_condition,
                "family_branch_target": hex32(
                    family_branch_targets[spec.identifier]
                ),
                "path_block_address": hex32(
                    path_block_addresses[spec.identifier]
                ),
                "relative_path": path_string,
                "assembled_path": f"/dev1/{spec.logical_path}",
            }
        )

    return {
        "function": code_record(data, mapping, SELECTOR_FUNCTION, 398),
        "source": verify_selector_source(data, mapping),
        "family_mask": "0x07",
        "accepted_family_values": [0, 1, 2, 3],
        "rejected_family_values": [4, 5, 6, 7],
        "jump_table": jump_table,
        "jump_targets": [hex32(target) for target in targets],
        "w2din_variant_mask": "0x18",
        "w2dinm_variant_value": "0x10",
        "path_assembly": {
            "format": format_string,
            "device_prefix": device_prefix,
            "platform_component": platform_component,
        },
        "variants": path_records,
    }


def verify_factory_override(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    side_global = verify_pc_long_load(
        data,
        mapping,
        0x08D7EA32,
        1,
        0x08D7EB70,
        0x0A06826C,
        "configuration-side global",
    )
    expect_u16(data, mapping, 0x08D7EA36, 0x8801, "configuration-side comparison")
    expect_u16(data, mapping, 0x08D7EA38, 0x8F23, "configuration-side branch")
    mode_global = verify_pc_long_load(
        data,
        mapping,
        0x08D7EA44,
        1,
        0x08D7EB7C,
        0x0A068270,
        "factory-mode global",
    )
    expect_u16(data, mapping, 0x08D7EA48, 0x8802, "factory-mode comparison")
    expect_u16(data, mapping, 0x08D7EA4A, 0x8F1A, "factory-mode branch")
    expect_u16(data, mapping, 0x08D7EA4E, 0xC907, "factory family mask")
    expect_u16(data, mapping, 0x08D7EA50, 0xE103, "factory maximum family")
    expect_u16(data, mapping, 0x08D7EA52, 0x3016, "factory family comparison")
    expect_u16(data, mapping, 0x08D7EA54, 0x890D, "factory invalid branch")

    factory_path_pointer = expect_u32(
        data,
        mapping,
        0x08D7EB80,
        0x09C561C8,
        "FAC_DEBUG path pointer",
    )
    factory_path = expect_c_string(
        data,
        mapping,
        factory_path_pointer,
        "/CNFTBL/FAC_DEBUG.BIN",
        "FAC_DEBUG relative path",
    )
    factory_banner = expect_c_string(
        data,
        mapping,
        0x09C561AC,
        "### FACTORY CONFIGURATION\n",
        "factory override banner",
    )
    type_error = expect_c_string(
        data,
        mapping,
        0x09C561E0,
        "STRUCT TYPE ERROR(2) \n",
        "factory selector type error",
    )
    open_banner = expect_c_string(
        data,
        mapping,
        0x09C561F8,
        "### OPEN FAC_DEBUG.BIN\n",
        "factory override open banner",
    )

    default_mode_global = verify_pc_long_load(
        data,
        mapping,
        0x08D7F250,
        2,
        0x08D7F444,
        0x0A068270,
        "default self-check mode global",
    )
    default_side_global = verify_pc_long_load(
        data,
        mapping,
        0x08D7F256,
        2,
        0x08D7F448,
        0x0A06826C,
        "default self-check side global",
    )
    factory_mode_write_global = verify_pc_long_load(
        data,
        mapping,
        0x08D7F26C,
        2,
        0x08D7F444,
        0x0A068270,
        "factory self-check mode global",
    )
    factory_side_write_global = verify_pc_long_load(
        data,
        mapping,
        0x08D7F272,
        2,
        0x08D7F448,
        0x0A06826C,
        "factory self-check side global",
    )
    expect_u16(data, mapping, 0x08D7F252, 0xE101, "default mode value")
    expect_u16(data, mapping, 0x08D7F258, 0xE100, "default side value")
    expect_u16(data, mapping, 0x08D7F26E, 0xE102, "factory mode value")
    expect_u16(data, mapping, 0x08D7F274, 0xE101, "factory side value")

    default_banner = expect_c_string(
        data,
        mapping,
        0x09C563C4,
        "\n### DEFAULT CONFIGURATION\n",
        "default self-check banner",
    )
    default_side_banner = expect_c_string(
        data,
        mapping,
        0x09C563E0,
        "### configuration side = SYS_CNF_SIDE_DEFAULT\n",
        "default side banner",
    )
    factory_self_check_banner = expect_c_string(
        data,
        mapping,
        0x09C56410,
        "\n### FACTORY CONFIGURATION\n",
        "factory self-check banner",
    )
    factory_side_banner = expect_c_string(
        data,
        mapping,
        0x09C5642C,
        "### configuration side = SYS_CNF_SIDE_CONFIG\n",
        "factory side banner",
    )
    default_help = expect_c_string(
        data,
        mapping,
        0x09C56478,
        "### self 0 4 1 : DEFAULT CONFIG:(read CONF08_xxx.BIN)\n",
        "default self-check help",
    )
    factory_help = expect_c_string(
        data,
        mapping,
        0x09C564B0,
        "### self 0 4 2 : FACTORY CONFIG:(read FAC_DEBUG.BIN)\n",
        "factory self-check help",
    )

    expect_u16(data, mapping, 0x08D7F23C, 0x8801, "default self-check argument")
    expect_u16(data, mapping, 0x08D7F23E, 0x8D03, "default self-check branch")
    expect_u16(data, mapping, 0x08D7F240, 0x8802, "factory self-check argument")
    expect_u16(data, mapping, 0x08D7F242, 0x890F, "factory self-check branch")
    expect_u16(data, mapping, 0x08D7F254, 0x2210, "default mode store")
    expect_u16(data, mapping, 0x08D7F25E, 0x2212, "default side store")
    expect_u16(data, mapping, 0x08D7F270, 0x2210, "factory mode store")
    expect_u16(data, mapping, 0x08D7F27A, 0x2212, "factory side store")

    return {
        "configuration_side_global": side_global,
        "factory_mode_global": mode_global,
        "condition": (
            "configuration side == 1, factory mode == 2, and "
            "(NaviType_Const & 0x07) <= 3"
        ),
        "replacement_path": factory_path,
        "assembled_path": "/dev1/X2J/CNFTBL/FAC_DEBUG.BIN",
        "diagnostics": [factory_banner, type_error, open_banner],
        "self_check_modes": [
            {
                "argument": 1,
                "mode_value": 1,
                "side_value": 0,
                "mode_global_load": default_mode_global,
                "side_global_load": default_side_global,
                "diagnostics": [default_banner, default_side_banner],
                "help": default_help,
            },
            {
                "argument": 2,
                "mode_value": 2,
                "side_value": 1,
                "mode_global_load": factory_mode_write_global,
                "side_global_load": factory_side_write_global,
                "diagnostics": [
                    factory_self_check_banner,
                    factory_side_banner,
                ],
                "help": factory_help,
            },
        ],
        "execution_boundary": (
            "The self-check modes change runtime configuration state and were "
            "not executed. They are not part of the read-only baseline procedure."
        ),
        "file_present_in_verified_hdd1": False,
        "file_declared_in_exact_manifest": False,
    }


def verify_loader_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    open_argument = verify_pc_word_load(
        data,
        mapping,
        0x08D7EA82,
        6,
        0x08D7EB3C,
        0x0309,
        "CNFTBL open argument",
    )
    file_size = verify_pc_word_load(
        data,
        mapping,
        0x08D7EA96,
        4,
        0x08D7EB3E,
        0x07D0,
        "CNFTBL file-size constant",
    )
    read_size = verify_pc_word_load(
        data,
        mapping,
        0x08D7EAA4,
        6,
        0x08D7EB3E,
        0x07D0,
        "CNFTBL read-size constant",
    )
    transformed_size = verify_pc_word_load(
        data,
        mapping,
        0x08D7EADA,
        4,
        0x08D7EB40,
        0x07B6,
        "CNFTBL transformed-buffer size",
    )

    validator = verify_pc_long_load(
        data,
        mapping,
        0x08D7EAC6,
        1,
        0x08D7EBA0,
        0x08D7EE04,
        "CNFTBL validator target",
    )
    transformer = verify_pc_long_load(
        data,
        mapping,
        0x08D7EAEE,
        1,
        0x08D7EBA4,
        0x08D7EE30,
        "CNFTBL transformer target",
    )
    table_loader = verify_pc_long_load(
        data,
        mapping,
        0x08D7EB0E,
        2,
        0x08D7EBA8,
        SYS_CNF_TABLE_LOAD,
        "SYS_CNF table loader target",
    )
    expect_u16(data, mapping, 0x08D7EB10, 0x6412, "configuration-side load")
    expect_u16(data, mapping, 0x08D7EB12, 0x420B, "SYS_CNF table loader call")
    expect_u16(data, mapping, 0x08D7EB14, 0x65A3, "transformed table argument")

    return {
        "open_argument": open_argument,
        "file_size_argument": file_size,
        "read_size_argument": read_size,
        "transformed_buffer_argument": transformed_size,
        "validator": validator,
        "transformer": transformer,
        "table_loader": table_loader,
        "table_loader_function": code_record(data, mapping, SYS_CNF_TABLE_LOAD, 188),
        "target_side_source": "runtime global 0x0a06826c",
        "raw_value_boundary": (
            "The selected file is validated and transformed before table loading. "
            "Raw file offsets are therefore not interpreted as SYS_CNF item values."
        ),
    }


def verify_table_layout(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expect_u16(data, mapping, 0x082C4FB8, 0xE125, "maximum configuration data ID")
    expect_u16(data, mapping, 0x082C4FBA, 0x3516, "configuration data ID check")
    expect_u16(data, mapping, 0x082C4FD0, 0xE20C, "metadata record size")
    expect_u32(data, mapping, 0x082C4FEC, CONFIG_METADATA_BASE, "metadata base")

    marker = expect_c_string(
        data,
        mapping,
        0x096251E0,
        "CMPL",
        "configuration completion marker",
    )
    expect_u32(data, mapping, 0x082C599C, 0x096251E0, "marker pointer")
    default_marker = expect_u32(
        data,
        mapping,
        0x082C59A0,
        0x0A680168,
        "DefaultTable marker pointer",
    )
    config_marker = expect_u32(
        data,
        mapping,
        0x082C59A4,
        0x0A680944,
        "ConfigTable marker pointer",
    )

    vehicle_record = CONFIG_METADATA_BASE + 12
    vehicle_size = expect_u32(
        data,
        mapping,
        vehicle_record,
        2,
        "Vehicle type item size",
    )
    default_address = expect_u32(
        data,
        mapping,
        vehicle_record + 4,
        0x0A68018A,
        "DefaultTable Vehicle type address",
    )
    config_address = expect_u32(
        data,
        mapping,
        vehicle_record + 8,
        0x0A680966,
        "ConfigTable Vehicle type address",
    )

    return {
        "metadata_base": hex32(CONFIG_METADATA_BASE),
        "item_count": CONFIG_ITEM_COUNT,
        "highest_data_id": 37,
        "record_size_bytes": 12,
        "validity_marker": marker,
        "tables": [
            {
                "id": 0,
                "name": "DefaultTable",
                "marker_address": hex32(default_marker),
                "busy_or_lock_global": "0x0a681128",
            },
            {
                "id": 1,
                "name": "ConfigTable",
                "marker_address": hex32(config_marker),
                "busy_or_lock_global": "0x0a68112c",
            },
        ],
        "vehicle_type_item": {
            "data_id": 1,
            "size_bytes": vehicle_size,
            "default_table_address": hex32(default_address),
            "config_table_address": hex32(config_address),
        },
    }


def verify_auto_select_read(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    expect_u32(data, mapping, 0x082C53DC, 0x082C4FAC, "read argument validator")
    expect_u32(data, mapping, 0x082C53E0, 0x082C5928, "table validity checker")
    expect_u32(data, mapping, 0x082C53E4, 0x0A681128, "DefaultTable lock global")
    expect_u32(data, mapping, 0x082C53E8, 0x0A68112C, "ConfigTable lock global")
    expect_u32(data, mapping, 0x082C53EC, 0x082C503E, "specific-table reader")
    expect_u32(data, mapping, 0x082C53F0, 0x09338280, "zero-fill target")

    expect_u16(data, mapping, 0x082C5348, 0xE400, "validation table argument")
    expect_u16(data, mapping, 0x082C535E, 0xE400, "DefaultTable validity argument")
    expect_u16(data, mapping, 0x082C536E, 0x6403, "ConfigTable validity argument")
    expect_u16(data, mapping, 0x082C537C, 0x6403, "ConfigTable read argument")
    expect_u16(data, mapping, 0x082C538E, 0xE400, "fallback DefaultTable argument")
    expect_u16(data, mapping, 0x082C539E, 0xE400, "direct DefaultTable argument")

    return {
        "function": code_record(data, mapping, SYS_CNF_AUTO_SELECT_READ, 170),
        "selection_order": [
            "Validate the request against the shared SYS_CNF metadata.",
            "Require a valid and available DefaultTable.",
            "Prefer a valid and available ConfigTable.",
            "Fall back to DefaultTable if ConfigTable is unavailable or its read fails.",
        ],
        "zero_fill_behavior": (
            "The output is zero-filled when the required DefaultTable is unavailable; "
            "a failed DefaultTable read is also followed by zero-fill."
        ),
        "effective_vehicle_type_source": (
            "ConfigTable data ID 1 when valid and readable, otherwise "
            "DefaultTable data ID 1."
        ),
    }


def switch_case_target(
    data: bytes,
    mapping: AddressMap,
    table_address: int,
    case_number: int,
) -> dict[str, Any]:
    if case_number <= 0:
        raise AppImageError("configuration switch cases start at one")
    entry_address = table_address + (case_number - 1) * 2
    displacement = read_u16(
        data,
        address_offset(mapping, entry_address, 2),
    )
    return {
        "case": case_number,
        "entry_address": hex32(entry_address),
        "signed_displacement": signed_u16(displacement),
        "target": hex32(table_address + signed_u16(displacement)),
    }


def verify_read_only_console_paths(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    helps = [
        expect_c_string(
            data,
            mapping,
            0x096253CC,
            "      ActionCommand        = 'sys 2 1 Table DataId'\n",
            "SYS_CNF_read help",
        ),
        expect_c_string(
            data,
            mapping,
            0x09625548,
            "      ActionCommand        = 'sys 2 3 Table'\n",
            "SYS_CNF_allRead help",
        ),
        expect_c_string(
            data,
            mapping,
            0x096255F0,
            "      ActionCommand        = 'sys 2 4 DataId'\n",
            "SYS_CNF_autoSelRead help",
        ),
        expect_c_string(
            data,
            mapping,
            0x0962577C,
            "      ActionCommand        = 'sys 2 6'\n",
            "SYS_CNF_autoSelAllRead help",
        ),
    ]
    vehicle_help = expect_c_string(
        data,
        mapping,
        0x09625B98,
        "       1  = Vehicle type\n",
        "Vehicle type data ID help",
    )

    switch_base = 0x082C662C
    cases = [
        switch_case_target(data, mapping, switch_base, item)
        for item in (1, 3, 4, 6)
    ]
    expected_targets = {
        1: "0x082c66f2",
        3: "0x082c69b4",
        4: "0x082c69c8",
        6: "0x082c6c54",
    }
    for record in cases:
        if record["target"] != expected_targets[record["case"]]:
            raise AppImageError(
                f"configuration command case {record['case']} target mismatch"
            )

    auto_read_call = verify_pc_long_load(
        data,
        mapping,
        0x082C6B80,
        1,
        0x082C6C2C,
        SYS_CNF_AUTO_SELECT_READ,
        "scalar auto-select read target",
    )
    expect_u16(data, mapping, 0x082C6B70, 0x9150, "scalar read buffer offset load")
    scalar_buffer_offset = expect_u16(
        data,
        mapping,
        0x082C6C14,
        0x07B8,
        "scalar read buffer offset",
    )
    scalar_output = expect_c_string(
        data,
        mapping,
        0x09625228,
        "Read Item = %x\n",
        "scalar read output format",
    )

    return {
        "help_contracts": helps,
        "vehicle_type_help": vehicle_help,
        "handler_address": "0x082c65f8",
        "switch_cases": cases,
        "effective_vehicle_type_read": {
            "command": "sys 2 4 1",
            "case": 4,
            "case_target": "0x082c69c8",
            "call": auto_read_call,
            "data_id": 1,
            "buffer_stack_offset": scalar_buffer_offset,
            "output_format": scalar_output,
        },
        "baseline_command_candidates": [
            {
                "command": "sys 2 1 0 1",
                "purpose": "read DefaultTable Vehicle type",
            },
            {
                "command": "sys 2 1 1 1",
                "purpose": "read ConfigTable Vehicle type",
            },
            {
                "command": "sys 2 3 0",
                "purpose": "read all DefaultTable items",
            },
            {
                "command": "sys 2 3 1",
                "purpose": "read all ConfigTable items",
            },
            {
                "command": "sys 2 4 1",
                "purpose": "read the effective Vehicle type",
            },
            {
                "command": "sys 2 6",
                "purpose": "read all effective auto-selected items",
            },
        ],
        "execution_boundary": (
            "These are statically verified command candidates. No console "
            "session or hardware command was executed."
        ),
    }


def analyze_configuration_selection(
    app_path: Path,
    hdd1_root: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    app_record = load_manifest_record(manifest_path, DEFAULT_MANIFEST_PATH)
    data, actual_sha256 = verify_input(app_path, app_record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    cnftbl_files = verify_cnftbl_files(hdd1_root, manifest_path)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": DEFAULT_MANIFEST_PATH,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "cnftbl_files": cnftbl_files,
        "cnftbl_selector": verify_cnftbl_selector(data, mapping),
        "factory_override": verify_factory_override(data, mapping),
        "loader_contract": verify_loader_contract(data, mapping),
        "table_layout": verify_table_layout(data, mapping),
        "auto_select_read": verify_auto_select_read(data, mapping),
        "read_only_console_paths": verify_read_only_console_paths(data, mapping),
        "interpretation_limits": [
            "This report proves static behavior only for the exact APP and CNFTBL hashes.",
            (
                "NaviType_Const selects a normal CONF08 file; it is distinct from "
                "the SYS_CNF Vehicle-body shape item."
            ),
            (
                "The normal CONF08 file feeds the DefaultTable path. The effective "
                "Vehicle type prefers a valid ConfigTable and falls back to DefaultTable."
            ),
            (
                "The selected file is transformed before table loading, so raw file "
                "offsets are not assigned item semantics in this report."
            ),
            (
                "Runtime table validity, current values, persistence, console access, "
                "and rollback remain unverified on hardware."
            ),
            "No configuration, storage medium, or target hardware was modified.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--hdd1-root",
        type=Path,
        required=True,
        help="disposable extracted HDD1 root containing X2J/CNFTBL",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing expected APP and CNFTBL hashes",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_configuration_selection(
            args.app,
            args.hdd1_root,
            args.manifest,
        )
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

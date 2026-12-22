"""CNFTBL file, selector, factory override, and loader verification."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

from tools._app_config_selection.specs import (
    CNFTBL_SPECS,
    SELECTOR_FUNCTION,
    SYS_CNF_TABLE_LOAD,
    SYS_INFO_READ,
    byte_switch_targets,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    load_manifest_record,
    verify_input,
)
from tools.app_mfd_activation import (
    code_record,
    expect_bytes,
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_pc_long_load,
    verify_pc_word_load,
)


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
            raise AppImageError(f"{spec.logical_path} must be exactly 0x7d0 bytes")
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
    if any(record.get("path") == factory_logical_path for record in manifest["files"]):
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
                "family_branch_target": hex32(family_branch_targets[spec.identifier]),
                "path_block_address": hex32(path_block_addresses[spec.identifier]),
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

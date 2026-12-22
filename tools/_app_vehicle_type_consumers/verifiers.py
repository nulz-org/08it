"""SH-4 PC-relative target scanner and VehicleType consumer verifiers."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable

from tools._app_vehicle_type_consumers.specs import (
    CODE_SCAN_END_ADDRESS,
    EXPECTED_AUTO_SELECT_INVENTORY_SHA256,
    EXPECTED_AUTO_SELECT_LOAD_COUNT,
    EXPECTED_AUTO_SELECT_STRUCTURAL_CALL_COUNT,
    EXPECTED_REFERENCE_ADDRESSES,
    FIXED_READS,
    GTR_ELIGIBILITY_FLAG,
    GTR_NON_HEV_PREDICATE,
    KNOWN_LITERAL_POOL_FALSE_POSITIVE,
    PRB_CONDITIONAL_READER,
    SENSOR_PULSE_FILTER_FLAG,
    SYS_CNF_AUTO_SELECT_READ,
    SYS_INFO_READ,
    VEHICLE_CAN_GENERATION_PREDICATE,
    VEHICLE_TYPE_SERIALIZER,
    RegionSpec,
    its_special_can_mode,
    serialize_vehicle_type,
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
from tools.app_mfd_activation import (
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_pc_long_load,
    verify_pc_word_load,
)


def scan_pc_long_targets(
    data: bytes,
    mapping: AddressMap,
    target_values: Iterable[int],
    end_address: int = CODE_SCAN_END_ADDRESS,
) -> dict[int, list[dict[str, int]]]:
    targets = set(target_values)
    records: dict[int, list[dict[str, int]]] = {target: [] for target in targets}
    scan_end = min(end_address, mapping.end_address_exclusive)
    for instruction_address in range(mapping.base_address, scan_end - 1, 2):
        opcode = read_u16(data, instruction_address - mapping.base_address)
        if opcode & 0xF000 != 0xD000:
            continue
        literal_address = pc_relative_long_literal_address(
            instruction_address,
            opcode,
        )
        literal_offset = literal_address - mapping.base_address
        if literal_offset < 0 or literal_offset + 4 > len(data):
            continue
        value = read_u32(data, literal_offset)
        if value not in targets:
            continue
        records[value].append(
            {
                "instruction_address": instruction_address,
                "register": (opcode >> 8) & 0xF,
                "literal_address": literal_address,
            }
        )
    return records


def following_same_register_jsrs(
    data: bytes,
    mapping: AddressMap,
    load_address: int,
    register: int,
    max_instructions: int = 16,
) -> list[int]:
    if max_instructions <= 0:
        raise AppImageError("JSR search length must be positive")
    calls = []
    for distance in range(1, max_instructions + 1):
        address = load_address + distance * 2
        if address + 2 > mapping.end_address_exclusive:
            break
        opcode = read_u16(data, mapping.address_to_offset(address, 2))
        if opcode & 0xF0FF == 0x400B and (opcode >> 8) & 0xF == register:
            calls.append(address)
    return calls


def load_inventory_digest(records: Iterable[dict[str, int]]) -> str:
    lines = (
        f"{hex32(record['instruction_address'])},"
        f"r{record['register']},"
        f"{hex32(record['literal_address'])}\n"
        for record in records
    )
    return hashlib.sha256("".join(lines).encode("ascii")).hexdigest()


def format_load_record(record: dict[str, int]) -> dict[str, str]:
    return {
        "instruction_address": hex32(record["instruction_address"]),
        "destination_register": f"r{record['register']}",
        "literal_address": hex32(record["literal_address"]),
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


def verify_region(
    data: bytes,
    mapping: AddressMap,
    spec: RegionSpec,
) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.size_bytes)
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


def verify_fixed_reads(data: bytes, mapping: AddressMap) -> list[dict[str, Any]]:
    records = []
    for spec in FIXED_READS:
        target_load = verify_pc_long_load(
            data,
            mapping,
            spec.target_load_address,
            spec.target_register,
            spec.target_literal_address,
            SYS_CNF_AUTO_SELECT_READ,
            f"{spec.identifier} auto-select target",
        )
        expect_u16(
            data,
            mapping,
            spec.data_id_load_address,
            0xE401,
            f"{spec.identifier} VehicleType data ID",
        )
        call = expect_jsr(
            data,
            mapping,
            spec.call_address,
            spec.target_register,
            f"{spec.identifier} auto-select call",
        )
        expect_u16(
            data,
            mapping,
            spec.width_load_address,
            0xE602,
            f"{spec.identifier} VehicleType width",
        )
        records.append(
            {
                "id": spec.identifier,
                "subsystem": spec.subsystem,
                "function_address": hex32(spec.function_address),
                "target_load": target_load,
                "data_id": 1,
                "width_bytes": 2,
                "data_id_load_address": hex32(spec.data_id_load_address),
                "call": call,
                "width_load_address": hex32(spec.width_load_address),
                "role": spec.role,
                "effect_for_0x5245": spec.effect_for_0x5245,
                "classification": spec.classification,
            }
        )
    return records


def verify_search_scope(
    data: bytes,
    mapping: AddressMap,
    records: list[dict[str, int]],
) -> dict[str, Any]:
    if len(records) != EXPECTED_AUTO_SELECT_LOAD_COUNT:
        raise AppImageError(
            "SYS_CNF_autoSelRead PC-relative load count mismatch: "
            f"expected {EXPECTED_AUTO_SELECT_LOAD_COUNT}, got {len(records)}"
        )
    digest = load_inventory_digest(records)
    if digest != EXPECTED_AUTO_SELECT_INVENTORY_SHA256:
        raise AppImageError("SYS_CNF_autoSelRead load inventory hash mismatch")

    rendered = []
    structural_count = 0
    unpaired = []
    for record in records:
        calls = following_same_register_jsrs(
            data,
            mapping,
            record["instruction_address"],
            record["register"],
        )
        if calls:
            structural_count += 1
        else:
            unpaired.append(record["instruction_address"])
        rendered_record: dict[str, Any] = format_load_record(record)
        rendered_record["first_lexical_same_register_jsr_within_16_instructions"] = (
            hex32(calls[0]) if calls else None
        )
        rendered.append(rendered_record)

    if structural_count != EXPECTED_AUTO_SELECT_STRUCTURAL_CALL_COUNT:
        raise AppImageError("auto-select structural call count mismatch")
    if unpaired != [KNOWN_LITERAL_POOL_FALSE_POSITIVE]:
        raise AppImageError("auto-select unpaired load set mismatch")

    false_pool_value = expect_u32(
        data,
        mapping,
        KNOWN_LITERAL_POOL_FALSE_POSITIVE,
        SYS_INFO_READ,
        "known literal-pool word",
    )
    false_pool_source = verify_pc_long_load(
        data,
        mapping,
        0x08A83EFE,
        1,
        KNOWN_LITERAL_POOL_FALSE_POSITIVE,
        SYS_INFO_READ,
        "SYS_InfoRead load using known literal-pool word",
    )

    return {
        "start_address": hex32(mapping.base_address),
        "end_address_exclusive": hex32(CODE_SCAN_END_ADDRESS),
        "target_api": hex32(SYS_CNF_AUTO_SELECT_READ),
        "method": (
            "Scan aligned 16-bit words for SH-4 PC-relative mov.l instructions "
            "whose resolved 32-bit literal equals the target API."
        ),
        "raw_pc_relative_load_count": len(records),
        "raw_load_inventory_sha256": digest,
        "loads_with_lexical_same_register_jsr_within_16_instructions": (
            structural_count
        ),
        "raw_load_inventory": rendered,
        "known_literal_pool_false_positive": {
            "address": hex32(KNOWN_LITERAL_POOL_FALSE_POSITIVE),
            "stored_value": hex32(false_pool_value),
            "actual_role": "SYS_InfoRead literal used by instruction 0x08a83efe",
            "source_load": false_pool_source,
        },
        "coverage_boundary": (
            "The scan covers direct PC-relative loads in the declared code "
            "range. It does not prove coverage of aliases, data-table dispatch, "
            "computed targets, or values copied from another register."
        ),
    }


def verify_reference_sets(
    records_by_target: dict[int, list[dict[str, int]]],
) -> dict[str, Any]:
    rendered: dict[str, Any] = {}
    names = {
        GTR_NON_HEV_PREDICATE: "gtr_non_hev_predicate_callers",
        GTR_ELIGIBILITY_FLAG: "gtr_eligibility_flag_references",
        SENSOR_PULSE_FILTER_FLAG: "sensor_pulse_filter_flag_references",
        VEHICLE_CAN_GENERATION_PREDICATE: "vehicle_can_generation_predicate_callers",
        VEHICLE_TYPE_SERIALIZER: "vehicle_type_serializer_callers",
        PRB_CONDITIONAL_READER: "prb_conditional_reader_callers",
    }
    for target, expected in EXPECTED_REFERENCE_ADDRESSES.items():
        records = records_by_target[target]
        actual = tuple(record["instruction_address"] for record in records)
        if actual != expected:
            raise AppImageError(
                f"reference set for {hex32(target)} mismatch: "
                f"expected {[hex32(value) for value in expected]}, "
                f"got {[hex32(value) for value in actual]}"
            )
        rendered[names[target]] = {
            "target": hex32(target),
            "references": [format_load_record(record) for record in records],
        }
    return rendered


def verify_marker_strings(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    return {
        "vehicle_type_help": expect_c_string(
            data,
            mapping,
            0x09625B98,
            "       1  = Vehicle type\n",
            "VehicleType help string",
        ),
        "root_getter_error": expect_c_string(
            data,
            mapping,
            0x093A6594,
            "##### root_getVehicleType SYS_CNF_autoSelRead ReadError #####\n",
            "root_getVehicleType error string",
        ),
        "sensor_filter_init": expect_c_string(
            data,
            mapping,
            0x0965C268,
            "[SENSOR]IOM_Sns_filterInit\n",
            "sensor filter initializer string",
        ),
        "audio_vehicle_type": expect_c_string(
            data,
            mapping,
            0x097CE4D4,
            "VehicleType[%x]\n",
            "audio VehicleType diagnostic",
        ),
        "audio_output_information": expect_c_string(
            data,
            mapping,
            0x097CE4E8,
            "amp_info[%d]\n",
            "audio output-information diagnostic",
        ),
        "prb_root": expect_c_string(
            data,
            mapping,
            0x09BF1B78,
            "PRB_Main_initRoot",
            "PRB root marker",
        ),
        "serializer_error": expect_c_string(
            data,
            mapping,
            0x09C5598C,
            "SYS_CNF_ITM_VEHICLETYPE ERROR\n",
            "VehicleType serializer error",
        ),
        "dsss_check": expect_c_string(
            data,
            mapping,
            0x09F1C5B0,
            "### ITS_DsssCarinfo_checkConfiguration:START ###\n",
            "Dsss configuration marker",
        ),
        "isa_check": expect_c_string(
            data,
            mapping,
            0x09F264D0,
            "### ITS_IsaCarinfo_checkConfig:START ###\n",
            "Isa configuration marker",
        ),
        "diagnostic_fields": [
            expect_c_string(data, mapping, address, text, text.rstrip())
            for address, text in (
                (0x09C05670, "CANGENERTION = %x\n"),
                (0x09C05684, "STEERING = %x\n"),
                (0x09C05694, "AIRCON = %x\n"),
                (0x09C056A4, "DESTINATION = %x\n"),
                (0x09C056B8, "AIRCONDIAGNOSIS = %x\n"),
                (0x09C056D0, "VEHICLETYPE = %x\n"),
            )
        ],
    }


def verify_behavior_contracts(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    navi_read = verify_pc_long_load(
        data,
        mapping,
        0x08361602,
        1,
        0x083616A0,
        SYS_INFO_READ,
        "sensor filter NaviType_Const read",
    )
    expect_u16(data, mapping, 0x08361604, 0xE43E, "NaviType_Const data ID")
    expect_jsr(data, mapping, 0x08361606, 1, "NaviType_Const read call")
    sensor_vehicle_comparison = verify_pc_word_load(
        data,
        mapping,
        0x0836165A,
        1,
        0x08361684,
        0x5245,
        "sensor filter GT-R VehicleType comparison",
    )
    expect_u16(data, mapping, 0x08361660, 0x71EC, "0x5231 derivation")
    expect_u16(data, mapping, 0x08361666, 0x7101, "0x5232 derivation")

    audio_comparisons = [
        verify_pc_word_load(
            data,
            mapping,
            0x088160AC,
            1,
            0x088161AA,
            0x5344,
            "first audio VehicleType exception",
        ),
        verify_pc_word_load(
            data,
            mapping,
            0x08816490,
            1,
            0x08816566,
            0x5344,
            "second audio VehicleType exception",
        ),
    ]
    expect_u16(data, mapping, 0x088160B8, 0x8802, "first amp_info comparison")
    expect_u16(data, mapping, 0x0881649C, 0x8802, "second amp_info comparison")

    gtr_comparison = verify_pc_word_load(
        data,
        mapping,
        0x08A8422A,
        1,
        0x08A84244,
        0x5245,
        "GT-R predicate VehicleType comparison",
    )
    expect_u16(data, mapping, 0x08A84202, 0xE414, "GT-R predicate HevType ID")
    expect_u16(data, mapping, 0x08A84212, 0x2118, "GT-R predicate HEV zero test")

    prb_target = verify_pc_long_load(
        data,
        mapping,
        0x08C3B260,
        10,
        0x08C3B2E0,
        SYS_CNF_AUTO_SELECT_READ,
        "PRB reused auto-select target",
    )
    expect_u16(data, mapping, 0x08C3B232, 0xE419, "PRB CAN-presence ID")
    expect_u16(data, mapping, 0x08C3B262, 0xE402, "PRB CAN-generation ID")
    expect_u16(data, mapping, 0x08C3B27A, 0x8801, "PRB generation-one test")
    expect_u16(data, mapping, 0x08C3B282, 0x6483, "PRB dynamic data ID copy")
    expect_jsr(data, mapping, 0x08C3B284, 10, "PRB conditional read")
    prb_comparison = verify_pc_word_load(
        data,
        mapping,
        0x08C3B290,
        1,
        0x08C3B2DE,
        0x1143,
        "PRB conditional VehicleType comparison",
    )

    vehicle_can_comparison = verify_pc_word_load(
        data,
        mapping,
        0x08C6C720,
        1,
        0x08C6C742,
        0x6142,
        "vehicle and CAN-generation model exception",
    )
    expect_jsr(data, mapping, 0x08C6C728, 1, "availability evaluator call")
    expect_u16(data, mapping, 0x08C6C72A, 0xE40E, "availability case ID")
    case_target = verify_pc_long_load(
        data,
        mapping,
        0x08C6C58E,
        1,
        0x08C6C668,
        0x08C6C474,
        "CAN-generation evaluator read thunk",
    )
    expect_u16(data, mapping, 0x08C6C590, 0xE402, "CAN-generation data ID")
    expect_jsr(data, mapping, 0x08C6C594, 1, "CAN-generation read call")
    expect_u16(data, mapping, 0x08C6C5A0, 0x2118, "CAN-generation zero test")

    expect_u16(data, mapping, 0x08D7C418, 0x4119, "serializer shift right eight")
    expect_u16(data, mapping, 0x08D7C41A, 0x2810, "serializer high-byte store")
    expect_u16(data, mapping, 0x08D7C422, 0x2210, "serializer low-byte store")

    dsss_comparison = verify_pc_word_load(
        data,
        mapping,
        0x0923E232,
        1,
        0x0923E294,
        0x1143,
        "Dsss VehicleType comparison",
    )
    expect_u16(data, mapping, 0x0923E23C, 0xE401, "Dsss special mode")
    expect_u16(data, mapping, 0x0923E246, 0xE400, "Dsss ordinary mode")
    isa_comparison = verify_pc_word_load(
        data,
        mapping,
        0x092534CA,
        1,
        0x09253512,
        0x1143,
        "Isa VehicleType comparison",
    )
    expect_u16(data, mapping, 0x092534D4, 0xE401, "Isa special mode")
    expect_u16(data, mapping, 0x092534DE, 0xE400, "Isa ordinary mode")

    return {
        "sensor_pulse_filter": {
            "navi_type_const_read": navi_read,
            "vehicle_comparison": sensor_vehicle_comparison,
            "success_path_truth_table": [
                {
                    "condition": "NaviType_Const family is outside 1..3",
                    "filter_enabled": False,
                },
                {
                    "condition": "family is 1 or 2 and DopType is 0",
                    "filter_enabled": False,
                },
                {
                    "condition": "family is 1 or 2 and DopType is nonzero",
                    "filter_enabled": True,
                },
                {
                    "condition": "family is 3 and HevType is 1",
                    "filter_enabled": False,
                },
                {
                    "condition": (
                        "family is 3, HevType is not 1, and VehicleType is "
                        "0x5245, 0x5231, or 0x5232"
                    ),
                    "filter_enabled": False,
                },
                {
                    "condition": (
                        "family is 3, HevType is not 1, and VehicleType is "
                        "any other value"
                    ),
                    "filter_enabled": True,
                },
            ],
            "consumers": [
                {
                    "address": "0x0836171c",
                    "effect": "applies the pulse filter only when the flag is 1",
                },
                {
                    "address": "0x08361840",
                    "effect": "arms the pulse-filter timer only when the flag is 1",
                },
            ],
        },
        "audio_availability": {
            "vehicle_type_exceptions": audio_comparisons,
            "required_output_information_value": 2,
            "affected_compiled_paths": ["SRS", "FADER"],
        },
        "gtr_non_hev_predicate": {
            "comparison": gtr_comparison,
            "formula": "HevType == 0 and VehicleType == 0x5245",
            "callers": ["0x08b01990", "0x08ee4950"],
            "stored_result": "0x0a01cadc",
            "stored_result_consumers": [
                "0x08b01fc8",
                "0x08b021be",
                "0x08b0250c",
                "0x08b0257c",
            ],
            "observed_roles": [
                "navigation text-input and route-selection variants",
                "eligibility filter for INFO record kind 7",
            ],
        },
        "prb_conditional_reader": {
            "target_load": prb_target,
            "vehicle_comparison": prb_comparison,
            "condition": (
                "The DataId 1 call occurs only after a successful DataId 2 "
                "read whose CAN-generation byte equals 1."
            ),
            "special_vehicle_type": "0x1143",
            "subsystem_boundary": (
                "The caller is inside PRB_Main_initRoot. The exact public "
                "meaning of the resulting internal mode is not recovered."
            ),
        },
        "vehicle_can_generation_predicate": {
            "vehicle_comparison": vehicle_can_comparison,
            "can_generation_case": case_target,
            "formula_on_successful_reads": (
                "VehicleType != 0x6142 and CAN generation == 0"
            ),
            "vehicle_read_failure_result": True,
            "can_generation_read_failure_result": False,
        },
        "vehicle_type_serializer": {
            "success_byte_order": "high byte, then low byte",
            "read_failure_bytes_hex": "0000",
            "value_0x5245_bytes_hex": serialize_vehicle_type(0x5245).hex(),
        },
        "its_vehicle_exceptions": {
            "dsss_comparison": dsss_comparison,
            "isa_comparison": isa_comparison,
            "special_vehicle_type": "0x1143",
            "special_mode": 1,
            "ordinary_mode": 0,
            "mode_for_0x5245": its_special_can_mode(0x5245),
        },
    }

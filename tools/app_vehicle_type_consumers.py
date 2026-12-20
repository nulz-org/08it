#!/usr/bin/env python3
"""Verify direct APP.BIN consumers of SYS_CNF VehicleType data ID 1."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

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
        verify_input,
        write_report,
    )
    from .app_mfd_activation import (
        expect_c_string,
        expect_u16,
        expect_u32,
        verify_pc_long_load,
        verify_pc_word_load,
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
        verify_input,
        write_report,
    )
    from app_mfd_activation import (
        expect_c_string,
        expect_u16,
        expect_u32,
        verify_pc_long_load,
        verify_pc_word_load,
    )


SCHEMA_VERSION = 1
CODE_SCAN_END_ADDRESS = 0x09800000
SYS_CNF_AUTO_SELECT_READ = 0x082C5330
SYS_INFO_READ = 0x082CDBBC
GTR_NON_HEV_PREDICATE = 0x08A841F0
GTR_ELIGIBILITY_FLAG = 0x0A01CADC
SENSOR_PULSE_FILTER_FLAG = 0x09F7CD0A
VEHICLE_CAN_GENERATION_PREDICATE = 0x08C6C704
VEHICLE_TYPE_SERIALIZER = 0x08D7C3DC
PRB_CONDITIONAL_READER = 0x08C3B214

EXPECTED_AUTO_SELECT_LOAD_COUNT = 115
EXPECTED_AUTO_SELECT_STRUCTURAL_CALL_COUNT = 114
EXPECTED_AUTO_SELECT_INVENTORY_SHA256 = (
    "be7574de027fa8a34c7e647fdc86f43c9d1b4f4386955e07740983aa8212bcde"
)
KNOWN_LITERAL_POOL_FALSE_POSITIVE = 0x08A83F54


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class FixedReadSpec:
    identifier: str
    subsystem: str
    function_address: int
    target_load_address: int
    target_register: int
    target_literal_address: int
    data_id_load_address: int
    call_address: int
    width_load_address: int
    role: str
    effect_for_0x5245: str
    classification: str


REGIONS = (
    RegionSpec(
        "root_get_vehicle_type",
        0x08211578,
        64,
        "4a1ff89dcc7cdbfeb4140709aa46b2a2ba2548abaa267bd9d350509cdbd2e4e4",
    ),
    RegionSpec(
        "sensor_pulse_filter_init",
        0x08361584,
        256,
        "2574c55a205e6bb167d5b075d133371c184f5e66cca50791b75d9c74538d4f6a",
    ),
    RegionSpec(
        "sensor_pulse_filter_apply",
        0x0836171C,
        158,
        "4334064925da6cd9c18b9c6d0a830a45c455adaf18c24c7cc4e78e7197cc4522",
    ),
    RegionSpec(
        "sensor_pulse_filter_timer",
        0x08361840,
        70,
        "b6b25506a1042eabe8a269cd3a36b128994e7777eaa84c300a61cfb8fe1558b8",
    ),
    RegionSpec(
        "audio_vehicle_type_read_and_first_exception",
        0x08815FF4,
        224,
        "e1078c5090ae2a2f324514f91a2d847c967368864bb68938740492870a50212c",
    ),
    RegionSpec(
        "audio_second_model_exception",
        0x0881646C,
        88,
        "7c162b77de6881835dbe395775999283f3464aa3837430fd67ea37f1464a1d1d",
    ),
    RegionSpec(
        "gtr_non_hev_predicate",
        GTR_NON_HEV_PREDICATE,
        84,
        "71836d49d8e925e78ffda4f4610ae314956c221ababb3acc5ede1deaab041866",
    ),
    RegionSpec(
        "gtr_predicate_initialization",
        0x08B01986,
        24,
        "2b3ab6b260d39488483ac761b3d4e1e75d35a0066ee672d97533a7bd96c14627",
    ),
    RegionSpec(
        "gtr_resource_selection",
        0x08B01FBC,
        362,
        "e0df869d1beab8c9f5a65b5ecded261f74552638670b9273f9d9bfd496674d42",
    ),
    RegionSpec(
        "gtr_kind7_filter",
        0x08EE4946,
        26,
        "e25f4caedba396490b408ea16cbec7dda882988c518a32b3082d8349db400067",
    ),
    RegionSpec(
        "prb_conditional_vehicle_type",
        PRB_CONDITIONAL_READER,
        188,
        "054cdc0ab5fdbbaecc57d8a3051917593e1fcf1f16c4a5e1e3a519861edf31d8",
    ),
    RegionSpec(
        "vehicle_can_generation_predicate",
        VEHICLE_CAN_GENERATION_PREDICATE,
        62,
        "8dd304d69268a315f55b730586bb3a5bdda8a1c7269cfd9da0238b58a8c4961b",
    ),
    RegionSpec(
        "can_generation_evaluator_case",
        0x08C6C58E,
        24,
        "cea0964eacd1d5ea212cb8f8c7de1da7f562aae8ba31e8080b86dcc00a5150c9",
    ),
    RegionSpec(
        "configuration_diagnostic_dump",
        0x08C7FD40,
        106,
        "f76f3cb6c6b97846903b777a4b04bacf61582e5915a4d3296470cfe93b551ee6",
    ),
    RegionSpec(
        "vehicle_type_serializer",
        VEHICLE_TYPE_SERIALIZER,
        88,
        "e8cec956253e9bd225e43c703ab545b29d696b4ee1a3c9c14900b50071fa4b9d",
    ),
    RegionSpec(
        "dsss_configuration_check",
        0x0923E10C,
        392,
        "ccd238f5427cd8ad76f4de4e9ec39e75dd1d4a9b04aca7524403cc7c164099dc",
    ),
    RegionSpec(
        "isa_configuration_check",
        0x092533AC,
        358,
        "ce6e35181ae213e193fc9441319978080ac1214ff1d4ceac1fd3d56429344c2d",
    ),
)


FIXED_READS = (
    FixedReadSpec(
        "root_get_vehicle_type",
        "APP secondary-entry configuration",
        0x08211578,
        0x08211580,
        1,
        0x082115AC,
        0x08211582,
        0x08211586,
        0x08211588,
        "Returns the effective VehicleType used by the secondary APP entry.",
        (
            "The four already verified startup comparisons enable HDLMFD task, "
            "file, and root initialization; HevType 0 also enables EMS_mgr."
        ),
        "primary_activation",
    ),
    FixedReadSpec(
        "sensor_pulse_filter_init",
        "IOM sensor pulse filter",
        0x08361584,
        0x083615C6,
        8,
        0x08361698,
        0x083615E0,
        0x083615E2,
        0x083615E4,
        (
            "Combines DopType, HevType, VehicleType, and NaviType_Const into "
            "the IOM sensor pulse-filter enable flag."
        ),
        (
            "For NaviType_Const family 3 and HevType other than 1, 0x5245 "
            "clears the filter flag, bypassing pulse filtering and its timer."
        ),
        "activation_side_effect",
    ),
    FixedReadSpec(
        "audio_availability_decoder",
        "audio availability",
        0x08815FF4,
        0x08816038,
        8,
        0x088161D4,
        0x08816026,
        0x0881603C,
        0x0881603E,
        (
            "Combines VehicleType and output-information data ID 31 while "
            "deriving compiled audio feature availability."
        ),
        (
            "0x5245 follows the ordinary path because the two reviewed model "
            "exceptions compare against 0x5344 with output information 2."
        ),
        "other_model_exception",
    ),
    FixedReadSpec(
        "gtr_non_hev_predicate",
        "navigation UI eligibility",
        GTR_NON_HEV_PREDICATE,
        0x08A84200,
        9,
        0x08A84248,
        0x08A8421A,
        0x08A8421E,
        0x08A84220,
        (
            "Returns true only when HevType is 0, VehicleType is 0x5245, and "
            "both configuration reads satisfy the compiled success checks."
        ),
        (
            "Sets the reusable GT-R eligibility result consumed by navigation "
            "text-input and route-selection variants and permits INFO records "
            "of kind 7."
        ),
        "gtr_feature_eligibility",
    ),
    FixedReadSpec(
        "vehicle_can_generation_predicate",
        "vehicle and CAN-generation compatibility",
        VEHICLE_CAN_GENERATION_PREDICATE,
        0x08C6C710,
        1,
        0x08C6C744,
        0x08C6C712,
        0x08C6C716,
        0x08C6C718,
        (
            "Rejects VehicleType 0x6142 and otherwise evaluates availability "
            "case 14, which is true only for CAN generation 0."
        ),
        (
            "0x5245 is not the rejected 0x6142 model and therefore leaves the "
            "result dependent on CAN generation."
        ),
        "other_model_can_generation_gate",
    ),
    FixedReadSpec(
        "configuration_diagnostic_dump",
        "configuration diagnostics",
        0x08C7FCF0,
        0x08C7FD44,
        10,
        0x08C7FF20,
        0x08C7FD9A,
        0x08C7FD9E,
        0x08C7FDA0,
        "Prints VehicleType with five other configuration values.",
        "0x5245 is displayed but does not control this path.",
        "diagnostic_only",
    ),
    FixedReadSpec(
        "vehicle_type_serializer",
        "HMI self-check and consult serialization",
        VEHICLE_TYPE_SERIALIZER,
        0x08D7C3F2,
        1,
        0x08D7C434,
        0x08D7C3F4,
        0x08D7C3F8,
        0x08D7C3FA,
        (
            "Writes a successful two-byte VehicleType as high byte followed "
            "by low byte; a read failure produces two zero bytes."
        ),
        "0x5245 serializes as bytes 0x52, 0x45.",
        "serialization_only",
    ),
    FixedReadSpec(
        "its_dsss_configuration_check",
        "ITS Dsss car-information configuration",
        0x0923E10C,
        0x0923E222,
        1,
        0x0923E2A8,
        0x0923E224,
        0x0923E228,
        0x0923E22A,
        (
            "Selects Dsss car-information CAN-generation mode 1 only for "
            "VehicleType 0x1143; all other successful values select mode 0."
        ),
        "0x5245 selects the ordinary mode 0 path, not the 0x1143 exception.",
        "its_other_model_exception",
    ),
    FixedReadSpec(
        "its_isa_configuration_check",
        "ITS Isa car-information configuration",
        0x092533AC,
        0x092534BA,
        1,
        0x09253524,
        0x092534BC,
        0x092534C0,
        0x092534C2,
        (
            "Selects Isa car-information CAN-generation mode 1 only for "
            "VehicleType 0x1143; all other successful values select mode 0."
        ),
        "0x5245 selects the ordinary mode 0 path, not the 0x1143 exception.",
        "its_other_model_exception",
    ),
)


REFERENCE_TARGETS = (
    SYS_CNF_AUTO_SELECT_READ,
    GTR_NON_HEV_PREDICATE,
    GTR_ELIGIBILITY_FLAG,
    SENSOR_PULSE_FILTER_FLAG,
    VEHICLE_CAN_GENERATION_PREDICATE,
    VEHICLE_TYPE_SERIALIZER,
    PRB_CONDITIONAL_READER,
)


EXPECTED_REFERENCE_ADDRESSES = {
    GTR_NON_HEV_PREDICATE: (0x08B01990, 0x08EE4950),
    GTR_ELIGIBILITY_FLAG: (
        0x08B01996,
        0x08B01FC8,
        0x08B021BE,
        0x08B0250C,
        0x08B0257C,
    ),
    SENSOR_PULSE_FILTER_FLAG: (
        0x083615BC,
        0x08361646,
        0x0836166C,
        0x08361738,
        0x08361844,
    ),
    VEHICLE_CAN_GENERATION_PREDICATE: (0x08C72D9C, 0x08C75156),
    VEHICLE_TYPE_SERIALIZER: (0x08D7A5C6, 0x08D7A73E, 0x08D7AA3A),
    PRB_CONDITIONAL_READER: (0x08C37050,),
}


def sensor_pulse_filter_enabled(
    navi_family: int,
    dop_type: int,
    hev_type: int,
    vehicle_type: int,
) -> bool:
    """Return the compiled filter flag for successfully read inputs."""
    if navi_family in (1, 2):
        return dop_type != 0
    if navi_family == 3:
        return hev_type != 1 and vehicle_type not in (0x5245, 0x5231, 0x5232)
    return False


def gtr_non_hev_predicate(
    hev_type: int,
    vehicle_type: int,
    *,
    hev_read_ok: bool = True,
    vehicle_read_ok: bool = True,
) -> bool:
    return (
        hev_read_ok
        and vehicle_read_ok
        and hev_type == 0
        and vehicle_type == 0x5245
    )


def vehicle_can_generation_predicate(
    vehicle_type: int,
    can_generation: int,
    *,
    vehicle_read_ok: bool = True,
    can_generation_read_ok: bool = True,
) -> bool:
    if not vehicle_read_ok:
        return True
    if vehicle_type == 0x6142:
        return False
    return can_generation_read_ok and can_generation == 0


def serialize_vehicle_type(vehicle_type: int, *, read_ok: bool = True) -> bytes:
    if not 0 <= vehicle_type <= 0xFFFF:
        raise AppImageError("VehicleType must fit in 16 bits")
    if not read_ok:
        return b"\x00\x00"
    return bytes((vehicle_type >> 8, vehicle_type & 0xFF))


def its_special_can_mode(
    vehicle_type: int,
    *,
    read_ok: bool = True,
) -> int | None:
    if not read_ok:
        return None
    return int(vehicle_type == 0x1143)


def scan_pc_long_targets(
    data: bytes,
    mapping: AddressMap,
    target_values: Iterable[int],
    end_address: int = CODE_SCAN_END_ADDRESS,
) -> dict[int, list[dict[str, int]]]:
    targets = set(target_values)
    records = {target: [] for target in targets}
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
        raise AppImageError(
            f"{spec.identifier} hash mismatch at {hex32(spec.address)}"
        )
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
        VEHICLE_CAN_GENERATION_PREDICATE: (
            "vehicle_can_generation_predicate_callers"
        ),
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


def generic_or_dynamic_paths() -> list[dict[str, Any]]:
    return [
        {
            "id": "configuration_console",
            "call_addresses": [
                "0x082c6a0a",
                "0x082c6a50",
                "0x082c6a98",
                "0x082c6ae6",
                "0x082c6b30",
                "0x082c6b82",
            ],
            "data_id_source": "parsed console arguments or iteration state",
            "classification": "generic_may_read_data_id_1",
        },
        {
            "id": "configuration_descriptor_wrappers",
            "function_addresses": ["0x0831f640", "0x0831f6c4"],
            "data_id_source": "descriptor field loaded through r9",
            "classification": "generic_may_read_data_id_1",
        },
        {
            "id": "generic_auto_select_thunk",
            "function_address": "0x08c6c474",
            "data_id_source": "unchanged caller argument",
            "classification": "generic_may_read_data_id_1",
        },
        {
            "id": "record_driven_configuration_reads",
            "call_addresses": ["0x08c7dec2", "0x08c7e50e"],
            "data_id_source": "record state loaded before the call",
            "classification": "dynamic_unresolved_for_data_id_1",
        },
        {
            "id": "non_vehicle_reused_target",
            "target_load_address": "0x08d80248",
            "verified_fixed_data_ids": [35, 3, 31, 4, 5, 32, 33],
            "classification": "reviewed_no_data_id_1_call",
        },
    ]


def analyze_vehicle_type_consumers(
    app_path: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    app_record = load_manifest_record(manifest_path, DEFAULT_MANIFEST_PATH)
    data, actual_sha256 = verify_input(app_path, app_record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    records_by_target = scan_pc_long_targets(data, mapping, REFERENCE_TARGETS)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": DEFAULT_MANIFEST_PATH,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "vehicle_type_item": {
            "source_api": {
                "name": "SYS_CNF_autoSelRead",
                "address": hex32(SYS_CNF_AUTO_SELECT_READ),
            },
            "data_id": 1,
            "width_bytes": 2,
            "compiled_name": "Vehicle type",
            "effective_source": (
                "valid ConfigTable value, otherwise required DefaultTable value"
            ),
        },
        "search_scope": verify_search_scope(
            data,
            mapping,
            records_by_target[SYS_CNF_AUTO_SELECT_READ],
        ),
        "fixed_vehicle_type_reads": verify_fixed_reads(data, mapping),
        "conditional_vehicle_type_reads": [
            {
                "id": "prb_can_generation_one_vehicle_exception",
                "function_address": hex32(PRB_CONDITIONAL_READER),
                "call_address": "0x08c3b284",
                "condition": "successful DataId 2 value equals 1",
                "derived_data_id": 1,
                "width_bytes": 2,
                "comparison": "VehicleType == 0x1143",
                "effect_for_0x5245": "does not select the 0x1143 exception",
                "classification": "conditional_compatibility_mode",
            }
        ],
        "reference_sets": verify_reference_sets(records_by_target),
        "behavior_contracts": verify_behavior_contracts(data, mapping),
        "marker_strings": verify_marker_strings(data, mapping),
        "generic_or_dynamic_paths": generic_or_dynamic_paths(),
        "activation_assessment": {
            "primary_effect": (
                "0x5245 remains the exact VehicleType value that enables MFD "
                "startup and the reusable non-HEV GT-R eligibility predicate."
            ),
            "independent_side_effect": (
                "For NaviType_Const family 3 with HevType other than 1, 0x5245 "
                "also disables the IOM sensor pulse-filter path and its timer."
            ),
            "non_gtr_exceptions_not_selected": ["0x5344", "0x6142", "0x1143"],
            "safety_conclusion": (
                "A VehicleType write cannot yet be treated as an isolated MFD "
                "toggle. Baseline NaviType_Const, DopType, HevType, CAN generation, "
                "and both VehicleType tables must be captured before any write."
            ),
        },
        "verified_regions": [
            verify_region(data, mapping, spec) for spec in REGIONS
        ],
        "interpretation_limits": [
            "This report proves static behavior only for the exact APP hash.",
            (
                "Nine fixed DataId 1 call sites and one conditionally derived "
                "DataId 1 call are classified. Generic callers remain explicit."
            ),
            (
                "The direct PC-relative scan is exhaustive only for its declared "
                "instruction form and address range."
            ),
            (
                "Names such as Dsss, Isa, PRB, and audio availability are compiled "
                "identifiers or nearby diagnostic context; runtime effects still "
                "require executable or hardware-equivalent validation."
            ),
            (
                "The four stored-result consumers are assigned to navigation "
                "text-input and route-selection variants. The INFO kind-7 target "
                "is assigned to an EMS/EcoScore resource family by the separate "
                "MFD entry analysis."
            ),
            "No configuration, storage medium, CAN bus, or target hardware was modified.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP hash",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_vehicle_type_consumers(args.app, args.manifest)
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

"""Verify direct APP.BIN consumers of SYS_CNF VehicleType data ID 1."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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
    REFERENCE_TARGETS,
    REGIONS,
    SCHEMA_VERSION,
    SENSOR_PULSE_FILTER_FLAG,
    SYS_CNF_AUTO_SELECT_READ,
    SYS_INFO_READ,
    VEHICLE_CAN_GENERATION_PREDICATE,
    VEHICLE_TYPE_SERIALIZER,
    FixedReadSpec,
    RegionSpec,
    generic_or_dynamic_paths,
    gtr_non_hev_predicate,
    its_special_can_mode,
    sensor_pulse_filter_enabled,
    serialize_vehicle_type,
    vehicle_can_generation_predicate,
)
from tools._app_vehicle_type_consumers.verifiers import (
    expect_jsr,
    following_same_register_jsrs,
    format_load_record,
    load_inventory_digest,
    scan_pc_long_targets,
    verify_behavior_contracts,
    verify_fixed_reads,
    verify_marker_strings,
    verify_reference_sets,
    verify_region,
    verify_search_scope,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    load_manifest_record,
    read_u32,
    verify_input,
    write_report,
)

__all__ = [
    "CODE_SCAN_END_ADDRESS",
    "EXPECTED_AUTO_SELECT_INVENTORY_SHA256",
    "EXPECTED_AUTO_SELECT_LOAD_COUNT",
    "EXPECTED_AUTO_SELECT_STRUCTURAL_CALL_COUNT",
    "EXPECTED_REFERENCE_ADDRESSES",
    "FIXED_READS",
    "GTR_ELIGIBILITY_FLAG",
    "GTR_NON_HEV_PREDICATE",
    "KNOWN_LITERAL_POOL_FALSE_POSITIVE",
    "PRB_CONDITIONAL_READER",
    "REFERENCE_TARGETS",
    "REGIONS",
    "SCHEMA_VERSION",
    "SENSOR_PULSE_FILTER_FLAG",
    "SYS_CNF_AUTO_SELECT_READ",
    "SYS_INFO_READ",
    "VEHICLE_CAN_GENERATION_PREDICATE",
    "VEHICLE_TYPE_SERIALIZER",
    "FixedReadSpec",
    "RegionSpec",
    "analyze_vehicle_type_consumers",
    "expect_jsr",
    "following_same_register_jsrs",
    "format_load_record",
    "generic_or_dynamic_paths",
    "gtr_non_hev_predicate",
    "its_special_can_mode",
    "load_inventory_digest",
    "main",
    "parse_args",
    "scan_pc_long_targets",
    "sensor_pulse_filter_enabled",
    "serialize_vehicle_type",
    "vehicle_can_generation_predicate",
    "verify_behavior_contracts",
    "verify_fixed_reads",
    "verify_marker_strings",
    "verify_reference_sets",
    "verify_region",
    "verify_search_scope",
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
        "verified_regions": [verify_region(data, mapping, spec) for spec in REGIONS],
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

"""Verify final HMI encodings for the APP-only MFD CAN frames."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_can_hmi import (
    CATALOG_POINTERS,
    DISTANCE_KM_PER_MILE,
    DUMMY_TABLES,
    GETVAL_VALID_MAXIMUM,
    PRESSURE_HELP,
    PRESSURE_KGF_DIVISOR_KPA,
    PRESSURE_MODE_NAMES,
    PRESSURE_PSI_DIVISOR_KPA,
    PRESSURE_STATUS_STRINGS,
    REGIONS,
    SCHEMA_VERSION,
    CatalogPointer,
    RegionSpec,
    address_offset,
    analyze_app,
    boost_pressure_result,
    display_speed_result,
    distance_tenths_result,
    engine_oil_pressure_result,
    field_contracts,
    fuel_gauge_result,
    fuel_remainder_result,
    gear_display_code,
    gear_mapping_records,
    gear_result_fields,
    pressure_convert,
    read_c_string_at_address,
    require_range,
    selected_frame_records,
    selected_hmi_records,
    temperature_result,
    torque_distribution_result,
    transmission_oil_pressure_result,
    verify_catalog,
    verify_dummy_tables,
    verify_getval_request_site,
    verify_hmi_vcan_requests,
    verify_pressure_contract,
    verify_region,
    verify_string,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CATALOG_POINTERS",
    "DISTANCE_KM_PER_MILE",
    "DUMMY_TABLES",
    "GETVAL_VALID_MAXIMUM",
    "PRESSURE_HELP",
    "PRESSURE_KGF_DIVISOR_KPA",
    "PRESSURE_MODE_NAMES",
    "PRESSURE_PSI_DIVISOR_KPA",
    "PRESSURE_STATUS_STRINGS",
    "REGIONS",
    "SCHEMA_VERSION",
    "CatalogPointer",
    "RegionSpec",
    "address_offset",
    "analyze_app",
    "boost_pressure_result",
    "display_speed_result",
    "distance_tenths_result",
    "engine_oil_pressure_result",
    "field_contracts",
    "fuel_gauge_result",
    "fuel_remainder_result",
    "gear_display_code",
    "gear_mapping_records",
    "gear_result_fields",
    "main",
    "parse_args",
    "pressure_convert",
    "read_c_string_at_address",
    "require_range",
    "selected_frame_records",
    "selected_hmi_records",
    "temperature_result",
    "torque_distribution_result",
    "transmission_oil_pressure_result",
    "verify_catalog",
    "verify_dummy_tables",
    "verify_getval_request_site",
    "verify_hmi_vcan_requests",
    "verify_pressure_contract",
    "verify_region",
    "verify_string",
]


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

"""Verify the APP MFD registration ABI and lower VCAN receive path."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_can_manager import (
    DEBUG_STRINGS,
    EVENTS,
    EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES,
    LOWER_DCB_MAPPING,
    MANAGER_COUNT_ADDRESS,
    MANAGER_FIRST_OPERATIONAL_HANDLE,
    MANAGER_LAST_OPERATIONAL_HANDLE,
    MANAGER_RECORD_COUNT,
    MANAGER_RECORD_LAYOUT,
    MANAGER_RECORD_SIZE,
    MANAGER_TABLE_ADDRESS,
    NOTICE_TYPES,
    PC_LONG_TARGET_CHECKS,
    REGIONS,
    REQUEST_LAYOUT,
    SCHEMA_VERSION,
    VCAN_DISTINCT_RX_ID_CAPACITY,
    VCAN_SERIALIZED_ID_BITS,
    VCAN_SUBSCRIBERS_PER_RX_ID,
    DebugStringSpec,
    PcLongTargetSpec,
    RegionSpec,
    address_offset,
    analyze_mfd_can_manager,
    classify_vcan_identifier,
    expect_u16,
    find_u32_literal_addresses,
    instruction_checks,
    lower_mapping_records,
    manager_handle_is_operational,
    manager_record_layout_records,
    mfd_registration_records,
    request_layout_records,
    serialize_vcan_dcb_command,
    verify_debug_string,
    verify_pc_long_target,
    verify_region,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "DEBUG_STRINGS",
    "EVENTS",
    "EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES",
    "LOWER_DCB_MAPPING",
    "MANAGER_COUNT_ADDRESS",
    "MANAGER_FIRST_OPERATIONAL_HANDLE",
    "MANAGER_LAST_OPERATIONAL_HANDLE",
    "MANAGER_RECORD_COUNT",
    "MANAGER_RECORD_LAYOUT",
    "MANAGER_RECORD_SIZE",
    "MANAGER_TABLE_ADDRESS",
    "NOTICE_TYPES",
    "PC_LONG_TARGET_CHECKS",
    "REGIONS",
    "REQUEST_LAYOUT",
    "SCHEMA_VERSION",
    "VCAN_DISTINCT_RX_ID_CAPACITY",
    "VCAN_SERIALIZED_ID_BITS",
    "VCAN_SUBSCRIBERS_PER_RX_ID",
    "DebugStringSpec",
    "PcLongTargetSpec",
    "RegionSpec",
    "address_offset",
    "analyze_mfd_can_manager",
    "classify_vcan_identifier",
    "expect_u16",
    "find_u32_literal_addresses",
    "instruction_checks",
    "lower_mapping_records",
    "main",
    "manager_handle_is_operational",
    "manager_record_layout_records",
    "mfd_registration_records",
    "parse_args",
    "request_layout_records",
    "serialize_vcan_dcb_command",
    "verify_debug_string",
    "verify_pc_long_target",
    "verify_region",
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
        report = analyze_mfd_can_manager(args.app, record, args.manifest_path)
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

"""Verify the APP.BIN software entry path to the main MFD sheet."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_entry import (
    CONSOLE_EVENT_HELPER,
    CONSOLE_EVENTS,
    FUNCTION_EVENT,
    GT_MAPPING,
    GT_TEXT_INPUT_RESOURCES,
    GTR_ELIGIBILITY_FLAG,
    GTR_NON_HEV_PREDICATE,
    INFO_FILTER,
    INFO_KIND7_RESOURCE_ID,
    INFO_KIND7_SHEET_GLOBAL,
    INFO_KIND_DISPATCHER,
    MAIN_MFD_SELECTOR,
    MAIN_UI_DISPATCHER,
    MFD_MODULE_ID,
    MFD_SHEET_GLOBAL,
    MFD_SHEET_RESOLVER,
    MFD_SHEET_RESOURCE_ID,
    NAVI_ECO_TAIL_RESOURCES,
    NON_GT_MAPPING,
    NON_GT_TEXT_INPUT_RESOURCES,
    REGIONS,
    RESOURCE_OPEN,
    ROUTE_RESOURCES,
    SCHEMA_VERSION,
    ConsoleEventSpec,
    RegionSpec,
    ResourceSpec,
    address_offset,
    analyze_mfd_entry,
    decode_callback_records,
    decode_i32_matrix,
    decode_signed_word_jump_table,
    decode_u32_list,
    decode_unsigned_byte_jump_table,
    expect_jsr,
    sh_bra_target,
    signed_u16,
    signed_u32,
    verify_bra,
    verify_console_route,
    verify_gt_consumers,
    verify_hmi_function_route,
    verify_info_kind7,
    verify_main_dispatcher,
    verify_navigation_override,
    verify_region,
    verify_resource,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CONSOLE_EVENTS",
    "CONSOLE_EVENT_HELPER",
    "FUNCTION_EVENT",
    "GTR_ELIGIBILITY_FLAG",
    "GTR_NON_HEV_PREDICATE",
    "GT_MAPPING",
    "GT_TEXT_INPUT_RESOURCES",
    "INFO_FILTER",
    "INFO_KIND7_RESOURCE_ID",
    "INFO_KIND7_SHEET_GLOBAL",
    "INFO_KIND_DISPATCHER",
    "MAIN_MFD_SELECTOR",
    "MAIN_UI_DISPATCHER",
    "MFD_MODULE_ID",
    "MFD_SHEET_GLOBAL",
    "MFD_SHEET_RESOLVER",
    "MFD_SHEET_RESOURCE_ID",
    "NAVI_ECO_TAIL_RESOURCES",
    "NON_GT_MAPPING",
    "NON_GT_TEXT_INPUT_RESOURCES",
    "REGIONS",
    "RESOURCE_OPEN",
    "ROUTE_RESOURCES",
    "SCHEMA_VERSION",
    "ConsoleEventSpec",
    "RegionSpec",
    "ResourceSpec",
    "address_offset",
    "analyze_mfd_entry",
    "decode_callback_records",
    "decode_i32_matrix",
    "decode_signed_word_jump_table",
    "decode_u32_list",
    "decode_unsigned_byte_jump_table",
    "expect_jsr",
    "main",
    "parse_args",
    "sh_bra_target",
    "signed_u16",
    "signed_u32",
    "verify_bra",
    "verify_console_route",
    "verify_gt_consumers",
    "verify_hmi_function_route",
    "verify_info_kind7",
    "verify_main_dispatcher",
    "verify_navigation_override",
    "verify_region",
    "verify_resource",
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
        report = analyze_mfd_entry(args.app, record, args.manifest_path)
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

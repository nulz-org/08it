"""Verify the compiled MFD Nismo controls, state, and runtime consumers."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_nismo import (
    CODE_SCAN_END_ADDRESS,
    EXPECTED_PC_LOADS,
    FOOTER_MENU_BUTTON_GLOBAL,
    FOOTER_MENU_GLOBAL,
    FOOTER_MENU_SHEET_GLOBAL,
    LAPLOG_CALLBACKS,
    LAPLOG_GETTER_ADDRESS,
    LAPLOG_SETTER_ADDRESS,
    LAPLOG_SWITCH_ADDRESS,
    MULTI_METER_SHEET_GLOBAL,
    NISMO_BUTTON_GLOBAL,
    NISMO_CALLBACKS,
    NISMO_FLAG_ADDRESS,
    NISMO_GETTER_ADDRESS,
    NISMO_RUNTIME_CALLBACKS,
    NISMO_SETTER_ADDRESS,
    NISMO_SHEET_GLOBAL,
    NISMO_SHEET_HANDLER_ADDRESS,
    NISMO_SHEET_HANDLER_SLOT,
    NISMO_SHEET_IDENTIFIER_ADDRESS,
    REGIONS,
    RESOURCE_GLOBAL_NAMES,
    RESOURCE_GLOBAL_VALUES,
    RESTORE_STATE_ADDRESS,
    SAVE_REQUEST_ADDRESS,
    SCHEMA_VERSION,
    STATE_READY_FLAG_ADDRESS,
    CallbackSpec,
    PcLoadSpec,
    RegionSpec,
    address_offset,
    analyze_mfd_nismo,
    expect_bytes,
    expect_c_string,
    expect_u16,
    expect_u32,
    relative_byte_targets,
    scan_pc_long_loads,
    signed_u8,
    verify_callback_table,
    verify_laplog_contract,
    verify_nismo_resources,
    verify_pc_long_load,
    verify_pc_word_load,
    verify_persistence,
    verify_reference_scan,
    verify_region,
    verify_resource_globals,
    verify_runtime_effect,
    verify_special_function_path,
    verify_state_contract,
    verify_toggle_contract,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CODE_SCAN_END_ADDRESS",
    "EXPECTED_PC_LOADS",
    "FOOTER_MENU_BUTTON_GLOBAL",
    "FOOTER_MENU_GLOBAL",
    "FOOTER_MENU_SHEET_GLOBAL",
    "LAPLOG_CALLBACKS",
    "LAPLOG_GETTER_ADDRESS",
    "LAPLOG_SETTER_ADDRESS",
    "LAPLOG_SWITCH_ADDRESS",
    "MULTI_METER_SHEET_GLOBAL",
    "NISMO_BUTTON_GLOBAL",
    "NISMO_CALLBACKS",
    "NISMO_FLAG_ADDRESS",
    "NISMO_GETTER_ADDRESS",
    "NISMO_RUNTIME_CALLBACKS",
    "NISMO_SETTER_ADDRESS",
    "NISMO_SHEET_GLOBAL",
    "NISMO_SHEET_HANDLER_ADDRESS",
    "NISMO_SHEET_HANDLER_SLOT",
    "NISMO_SHEET_IDENTIFIER_ADDRESS",
    "REGIONS",
    "RESOURCE_GLOBAL_NAMES",
    "RESOURCE_GLOBAL_VALUES",
    "RESTORE_STATE_ADDRESS",
    "SAVE_REQUEST_ADDRESS",
    "SCHEMA_VERSION",
    "STATE_READY_FLAG_ADDRESS",
    "CallbackSpec",
    "PcLoadSpec",
    "RegionSpec",
    "address_offset",
    "analyze_mfd_nismo",
    "expect_bytes",
    "expect_c_string",
    "expect_u16",
    "expect_u32",
    "main",
    "parse_args",
    "relative_byte_targets",
    "scan_pc_long_loads",
    "signed_u8",
    "verify_callback_table",
    "verify_laplog_contract",
    "verify_nismo_resources",
    "verify_pc_long_load",
    "verify_pc_word_load",
    "verify_persistence",
    "verify_reference_scan",
    "verify_region",
    "verify_resource_globals",
    "verify_runtime_effect",
    "verify_special_function_path",
    "verify_state_contract",
    "verify_toggle_contract",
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
        report = analyze_mfd_nismo(args.app, record, args.manifest_path)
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

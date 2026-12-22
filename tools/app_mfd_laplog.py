"""Verify the MFD lap, travel, Nismo footer, and detailed log contracts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_laplog import (
    ACTIVITY_SETTER_ADDRESS,
    ANSWER_DISPATCHER_ADDRESS,
    AUTO_SLEEP_SETTER_ADDRESS,
    BUTTON_IDENTIFIERS,
    CATALOGS,
    CURRENT_STATUS_ENCODER_ADDRESS,
    FOOTER_MENU_BUTTON_GLOBAL,
    FOOTER_MENU_GLOBAL,
    FOOTER_MENU_SHEET_GLOBAL,
    HDLMFD_DISPATCH_TABLE_ADDRESS,
    HMI_EVENT_HANDLER_ADDRESS,
    HMI_STATUS_REDUCER_ADDRESS,
    LAP_START_HANDLER_ADDRESS,
    LAPLOG_INITIALIZER_ADDRESS,
    LAPLOG_SWITCH_GETTER_ADDRESS,
    MENU_IDENTIFIERS,
    MESSAGE_SENDER_ADDRESS,
    MESSAGES,
    MULTI_METER_SHEET_GLOBAL,
    NISMO_BUTTON_GLOBAL,
    NISMO_GETTER_ADDRESS,
    NISMO_SHEET_GLOBAL,
    REGIONS,
    SCHEMA_VERSION,
    SHEET_IDENTIFIERS,
    CatalogSpec,
    MessageSpec,
    PcLoadSpec,
    RegionSpec,
    address_offset,
    analyze_mfd_laplog,
    catalog_index,
    decode_dispatch_table,
    expect_c_string,
    expect_u16,
    expect_u32,
    verify_catalog,
    verify_file_contract,
    verify_hmi_protocol,
    verify_lap_start_handler,
    verify_message_dispatch,
    verify_pc_long_load,
    verify_pc_word_load,
    verify_property_copy_contract,
    verify_region,
    verify_resource_contract,
    verify_sender_contract,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "ACTIVITY_SETTER_ADDRESS",
    "ANSWER_DISPATCHER_ADDRESS",
    "AUTO_SLEEP_SETTER_ADDRESS",
    "BUTTON_IDENTIFIERS",
    "CATALOGS",
    "CURRENT_STATUS_ENCODER_ADDRESS",
    "FOOTER_MENU_BUTTON_GLOBAL",
    "FOOTER_MENU_GLOBAL",
    "FOOTER_MENU_SHEET_GLOBAL",
    "HDLMFD_DISPATCH_TABLE_ADDRESS",
    "HMI_EVENT_HANDLER_ADDRESS",
    "HMI_STATUS_REDUCER_ADDRESS",
    "LAPLOG_INITIALIZER_ADDRESS",
    "LAPLOG_SWITCH_GETTER_ADDRESS",
    "LAP_START_HANDLER_ADDRESS",
    "MENU_IDENTIFIERS",
    "MESSAGES",
    "MESSAGE_SENDER_ADDRESS",
    "MULTI_METER_SHEET_GLOBAL",
    "NISMO_BUTTON_GLOBAL",
    "NISMO_GETTER_ADDRESS",
    "NISMO_SHEET_GLOBAL",
    "REGIONS",
    "SCHEMA_VERSION",
    "SHEET_IDENTIFIERS",
    "CatalogSpec",
    "MessageSpec",
    "PcLoadSpec",
    "RegionSpec",
    "address_offset",
    "analyze_mfd_laplog",
    "catalog_index",
    "decode_dispatch_table",
    "expect_c_string",
    "expect_u16",
    "expect_u32",
    "main",
    "parse_args",
    "verify_catalog",
    "verify_file_contract",
    "verify_hmi_protocol",
    "verify_lap_start_handler",
    "verify_message_dispatch",
    "verify_pc_long_load",
    "verify_pc_word_load",
    "verify_property_copy_contract",
    "verify_region",
    "verify_resource_contract",
    "verify_sender_contract",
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
        report = analyze_mfd_laplog(args.app, record, args.manifest_path)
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

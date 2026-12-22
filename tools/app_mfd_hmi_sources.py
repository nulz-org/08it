"""Verify the MFD HMI source override and runtime content-index contract."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_hmi_sources import (
    CONSOLE_HANDLER_ADDRESS,
    CONSOLE_NAME_ADDRESS,
    CONSOLE_RECORD_ADDRESS,
    CONTENT_SLOTS,
    DISPATCH_INDEX_MAXIMUM,
    DISPATCH_INDEX_MINIMUM,
    DISPATCH_TABLE_ADDRESS,
    EXPECTED_DISPATCH_TARGETS,
    EXPECTED_LAYOUT_RECORDS,
    INPUT_BEHAVIOR_DESCRIPTIONS,
    LAYOUT_RECORD_COUNT,
    LAYOUT_RECORD_SIZE,
    LAYOUT_TABLE_ADDRESS,
    PALETTE_HANDLER_ADDRESS,
    PALETTE_HELP,
    PALETTE_HELP_BLOCK_ADDRESS,
    PALETTE_HELP_IDS,
    PALETTE_HELP_NAMES,
    PALETTE_SETTER_ADDRESS,
    PALETTE_SETTER_POINTER_SLOT,
    REGIONS,
    RETRIEVAL_ADDRESS,
    RUNTIME_LAYOUT_TABLE_ADDRESS,
    SCHEMA_VERSION,
    SOURCE_HANDLER_BLOCK_ADDRESS,
    SOURCE_HELP,
    SOURCE_HELP_NAMES,
    SOURCE_MODE_OFFSET,
    SOURCE_SETTER_ADDRESS,
    SOURCE_SETTER_LITERAL_SLOTS,
    SOURCE_SETTER_POINTER_SLOT,
    SOURCE_SLOT_COUNT,
    SOURCE_SLOT_SIZE,
    SOURCE_TABLE_BASE,
    SOURCE_TABLE_LITERAL_SLOTS,
    SOURCE_VALUE0_OFFSET,
    SOURCE_VALUE1_OFFSET,
    ContentSlot,
    HelpEntry,
    PaletteHelpEntry,
    PcLongLoadSpec,
    RegionSpec,
    address_offset,
    analyze_app,
    decode_dispatch_table,
    decode_layout_table,
    expect_u16,
    expect_u32,
    find_u32_occurrence_addresses,
    input_mode_result,
    read_c_string_at_address,
    signed_u16,
    source_slot_address,
    validate_specs,
    verify_console_and_handler,
    verify_direct_reference_inventory,
    verify_dispatch_and_tables,
    verify_palette_help,
    verify_palette_setter,
    verify_pc_long_load,
    verify_region,
    verify_source_help,
    verify_source_setter,
    verify_string_pointer,
    verify_tail_input_paths,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CONSOLE_HANDLER_ADDRESS",
    "CONSOLE_NAME_ADDRESS",
    "CONSOLE_RECORD_ADDRESS",
    "CONTENT_SLOTS",
    "DISPATCH_INDEX_MAXIMUM",
    "DISPATCH_INDEX_MINIMUM",
    "DISPATCH_TABLE_ADDRESS",
    "EXPECTED_DISPATCH_TARGETS",
    "EXPECTED_LAYOUT_RECORDS",
    "INPUT_BEHAVIOR_DESCRIPTIONS",
    "LAYOUT_RECORD_COUNT",
    "LAYOUT_RECORD_SIZE",
    "LAYOUT_TABLE_ADDRESS",
    "PALETTE_HANDLER_ADDRESS",
    "PALETTE_HELP",
    "PALETTE_HELP_BLOCK_ADDRESS",
    "PALETTE_HELP_IDS",
    "PALETTE_HELP_NAMES",
    "PALETTE_SETTER_ADDRESS",
    "PALETTE_SETTER_POINTER_SLOT",
    "REGIONS",
    "RETRIEVAL_ADDRESS",
    "RUNTIME_LAYOUT_TABLE_ADDRESS",
    "SCHEMA_VERSION",
    "SOURCE_HANDLER_BLOCK_ADDRESS",
    "SOURCE_HELP",
    "SOURCE_HELP_NAMES",
    "SOURCE_MODE_OFFSET",
    "SOURCE_SETTER_ADDRESS",
    "SOURCE_SETTER_LITERAL_SLOTS",
    "SOURCE_SETTER_POINTER_SLOT",
    "SOURCE_SLOT_COUNT",
    "SOURCE_SLOT_SIZE",
    "SOURCE_TABLE_BASE",
    "SOURCE_TABLE_LITERAL_SLOTS",
    "SOURCE_VALUE0_OFFSET",
    "SOURCE_VALUE1_OFFSET",
    "ContentSlot",
    "HelpEntry",
    "PaletteHelpEntry",
    "PcLongLoadSpec",
    "RegionSpec",
    "address_offset",
    "analyze_app",
    "decode_dispatch_table",
    "decode_layout_table",
    "expect_u16",
    "expect_u32",
    "find_u32_occurrence_addresses",
    "input_mode_result",
    "main",
    "parse_args",
    "read_c_string_at_address",
    "signed_u16",
    "source_slot_address",
    "validate_specs",
    "verify_console_and_handler",
    "verify_direct_reference_inventory",
    "verify_dispatch_and_tables",
    "verify_palette_help",
    "verify_palette_setter",
    "verify_pc_long_load",
    "verify_region",
    "verify_source_help",
    "verify_source_setter",
    "verify_string_pointer",
    "verify_tail_input_paths",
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

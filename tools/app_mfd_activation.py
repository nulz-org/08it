"""Verify the APP.BIN vehicle-type gate and MFD task activation path."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_activation import (
    CONFIG_HANDLER_PREFIX,
    CONFIG_READ_SEQUENCE,
    CONFIG_WRITE_CASE_PREFIX,
    CONFIG_WRITE_DEFAULT_CODE,
    DOP_TYPE_READER_CODE,
    EMS_ROOT_INIT_GATE_CODE,
    EMS_TASK_GATE_CODE,
    EMS_TASK_SPEC,
    GATE_AND_MFD_TASK_CODE,
    HEV_TYPE_READER_CODE,
    MFD_ROOT_INIT_GATE_CODE,
    MFD_TASK_SPECS,
    NAVI_TYPE_READER_CODE,
    SCHEMA_VERSION,
    SECONDARY_ENTRY_ADDRESS,
    VEHICLE_TYPE_READER_CODE,
    VEHICLE_TYPE_VALUE,
    MfdTaskSpec,
    address_offset,
    analyze_mfd_activation,
    code_record,
    expect_bytes,
    expect_c_string,
    expect_u16,
    expect_u32,
    low_order_write_bytes,
    scan_pc_word_loads,
    signed_u16,
    verify_activation_gate,
    verify_console_write_path,
    verify_mfd_task,
    verify_pc_long_load,
    verify_pc_word_load,
    verify_secondary_configuration_reads,
    verify_startup_chain,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CONFIG_HANDLER_PREFIX",
    "CONFIG_READ_SEQUENCE",
    "CONFIG_WRITE_CASE_PREFIX",
    "CONFIG_WRITE_DEFAULT_CODE",
    "DOP_TYPE_READER_CODE",
    "EMS_ROOT_INIT_GATE_CODE",
    "EMS_TASK_GATE_CODE",
    "EMS_TASK_SPEC",
    "GATE_AND_MFD_TASK_CODE",
    "HEV_TYPE_READER_CODE",
    "MFD_ROOT_INIT_GATE_CODE",
    "MFD_TASK_SPECS",
    "NAVI_TYPE_READER_CODE",
    "SCHEMA_VERSION",
    "SECONDARY_ENTRY_ADDRESS",
    "VEHICLE_TYPE_READER_CODE",
    "VEHICLE_TYPE_VALUE",
    "MfdTaskSpec",
    "address_offset",
    "analyze_mfd_activation",
    "code_record",
    "expect_bytes",
    "expect_c_string",
    "expect_u16",
    "expect_u32",
    "low_order_write_bytes",
    "main",
    "parse_args",
    "scan_pc_word_loads",
    "signed_u16",
    "verify_activation_gate",
    "verify_console_write_path",
    "verify_mfd_task",
    "verify_pc_long_load",
    "verify_pc_word_load",
    "verify_secondary_configuration_reads",
    "verify_startup_chain",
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
        report = analyze_mfd_activation(args.app, record, args.manifest_path)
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

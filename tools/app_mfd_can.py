"""Verify the MFD CAN subscriptions, decoders, and current-data bindings."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_can import (
    CURRENT_DATA_BASE,
    CURRENT_STATUS_BASE,
    CURRENT_UPDATE_ADDRESS,
    CURRENT_UPDATE_SIZE,
    FRAME_COPY_ADDRESS,
    FRAME_COPY_SIZE,
    FRAMES,
    GETVAL_ADDRESS,
    GETVAL_SIZE,
    GETVAL_SWITCH_ADDRESS,
    GETVAL_SWITCH_SIZE,
    SCHEMA_VERSION,
    VCAN_INIT_ADDRESS,
    VCAN_INIT_SIZE,
    VCAN_REGISTER_ADDRESS,
    VCAN_REGISTER_SIZE,
    BitSegment,
    CurrentBinding,
    FrameSpec,
    SemanticString,
    SignalSpec,
    address_offset,
    analyze_mfd_can,
    bind,
    code_record,
    decode_signal,
    expect_c_string,
    expect_u16,
    expect_u32,
    extract_raw,
    float32,
    frame_record,
    maximum_referenced_byte,
    resolve_pc_long_load,
    resolve_pc_word_load,
    seg,
    signal_record,
    validate_specs,
    verify_registration,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CURRENT_DATA_BASE",
    "CURRENT_STATUS_BASE",
    "CURRENT_UPDATE_ADDRESS",
    "CURRENT_UPDATE_SIZE",
    "FRAMES",
    "FRAME_COPY_ADDRESS",
    "FRAME_COPY_SIZE",
    "GETVAL_ADDRESS",
    "GETVAL_SIZE",
    "GETVAL_SWITCH_ADDRESS",
    "GETVAL_SWITCH_SIZE",
    "SCHEMA_VERSION",
    "VCAN_INIT_ADDRESS",
    "VCAN_INIT_SIZE",
    "VCAN_REGISTER_ADDRESS",
    "VCAN_REGISTER_SIZE",
    "BitSegment",
    "CurrentBinding",
    "FrameSpec",
    "SemanticString",
    "SignalSpec",
    "address_offset",
    "analyze_mfd_can",
    "bind",
    "code_record",
    "decode_signal",
    "expect_c_string",
    "expect_u16",
    "expect_u32",
    "extract_raw",
    "float32",
    "frame_record",
    "main",
    "maximum_referenced_byte",
    "parse_args",
    "resolve_pc_long_load",
    "resolve_pc_word_load",
    "seg",
    "signal_record",
    "validate_specs",
    "verify_registration",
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
        report = analyze_mfd_can(args.app, record, args.manifest_path)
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

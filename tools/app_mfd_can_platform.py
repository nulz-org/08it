"""Cross-check the APP MFD CAN set against V36 and homologous evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_can_platform import (
    EXPECTED_V36_MAILBOXES,
    EXPECTED_Z34_OBSERVED_DLC,
    FIRMWARE_TYPE_DIRECTION,
    OFFICIAL_SIGNAL_ASSOCIATIONS,
    OFFICIAL_V36_SIGNAL_NAMES,
    SCHEMA_VERSION,
    V36_CAN_SPEC_SHA256,
    V36_ECM_SHA256,
    V36_ECM_SIZE,
    V36_MAILBOX_RECORD_SIZE,
    V36_MAILBOX_TABLE_OFFSET,
    V36_SIGNAL_MATRIX_SHA256,
    Z34_BINDING_COMPARISONS,
    Z34_BINDINGS_SHA256,
    Z34_FRAMES_SHA256,
    MailboxSpec,
    PlatformEvidencePaths,
    analyze_platform_evidence,
    app_signal_source_map,
    classify_frame,
    compare_z34_binding,
    decode_and_verify_mailboxes,
    decode_mailbox_record,
    frame_platform_record,
    input_record,
    mailbox_json,
    official_signal_json,
    parse_can_id,
    parse_csv,
    read_verified_file,
    select_official_signals,
    select_z34_bindings,
    select_z34_observations,
    semantic_associations_for_frame,
    sha256_bytes,
    z34_binding_comparison_json,
    z34_binding_source_map,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "EXPECTED_V36_MAILBOXES",
    "EXPECTED_Z34_OBSERVED_DLC",
    "FIRMWARE_TYPE_DIRECTION",
    "OFFICIAL_SIGNAL_ASSOCIATIONS",
    "OFFICIAL_V36_SIGNAL_NAMES",
    "SCHEMA_VERSION",
    "V36_CAN_SPEC_SHA256",
    "V36_ECM_SHA256",
    "V36_ECM_SIZE",
    "V36_MAILBOX_RECORD_SIZE",
    "V36_MAILBOX_TABLE_OFFSET",
    "V36_SIGNAL_MATRIX_SHA256",
    "Z34_BINDINGS_SHA256",
    "Z34_BINDING_COMPARISONS",
    "Z34_FRAMES_SHA256",
    "MailboxSpec",
    "PlatformEvidencePaths",
    "analyze_platform_evidence",
    "app_signal_source_map",
    "classify_frame",
    "compare_z34_binding",
    "decode_and_verify_mailboxes",
    "decode_mailbox_record",
    "frame_platform_record",
    "input_record",
    "mailbox_json",
    "main",
    "official_signal_json",
    "parse_args",
    "parse_can_id",
    "parse_csv",
    "read_verified_file",
    "select_official_signals",
    "select_z34_bindings",
    "select_z34_observations",
    "semantic_associations_for_frame",
    "sha256_bytes",
    "z34_binding_comparison_json",
    "z34_binding_source_map",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN record",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--v36-ecm-rom", type=Path, required=True)
    parser.add_argument("--v36-can-spec", type=Path, required=True)
    parser.add_argument("--v36-signal-matrix", type=Path, required=True)
    parser.add_argument("--z34-frames", type=Path, required=True)
    parser.add_argument("--z34-bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        app_manifest_record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_platform_evidence(
            args.app,
            app_manifest_record,
            args.manifest_path,
            PlatformEvidencePaths(
                v36_ecm_path=args.v36_ecm_rom,
                v36_can_spec_path=args.v36_can_spec,
                v36_signal_matrix_path=args.v36_signal_matrix,
                z34_frames_path=args.z34_frames,
                z34_bindings_path=args.z34_bindings,
            ),
        )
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

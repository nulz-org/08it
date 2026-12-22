"""Verify HDLMFD status word (0x05f0 / 0x17 / 0x19 / 0x28), OBJ_DriveInfo enums,
Time Logger USB UI bindings, HDLMFD_File error paths, MTRINFO.dat persistence,
and Nismo gate absence in X2J92044 APP.BIN.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_nismo_laplog_contracts import (
    APP_BASE,
    DEFAULT_OUTPUT,
    FOOTER_MENU_DESC_VA,
    GPS_TIME_VALID_FLAG_VA,
    HDLMFD_DISPATCH_TABLE_VA,
    HDLMFD_FILE_DESC_TABLE_VA,
    HDLMFD_FILE_DISPATCH_TABLE_VA,
    HDLMFD_STATUS_STRUCT_VA,
    HMI_STATUS_REDUCER_VA,
    LAPLOG_READINESS_MASK,
    MTRINFO_BUF_VA,
    MTRINFO_SIZE_BYTES,
    OBJ_DRIVEINFO_MEDIA_TABLE_VA,
    OBJ_DRIVEINFO_OBST_TABLE_VA,
    OBJ_DRIVEINFO_RECOG_TABLE_VA,
    OBJ_DRIVEINFO_STRIDE,
    ROOT,
    STATUS_ENCODER_VA,
    UI_STR_IDX_TABLE_VA,
    UI_STR_PTR_TABLE_VA,
    build_hdlmfd_file_and_mtrinfo_contract,
    build_obj_driveinfo_enums,
    build_status_word_contract,
    build_ui_bindings_and_gates,
    encode_hdlmfd_status,
    load_registered_image,
    lookup_ui_string,
    r16,
    r32,
    read_cstr,
    reduce_hmi_status,
    select_time_logger_usb_banner,
    sha256_bytes,
    site_digest,
)

__all__ = [
    "APP_BASE",
    "DEFAULT_OUTPUT",
    "FOOTER_MENU_DESC_VA",
    "GPS_TIME_VALID_FLAG_VA",
    "HDLMFD_DISPATCH_TABLE_VA",
    "HDLMFD_FILE_DESC_TABLE_VA",
    "HDLMFD_FILE_DISPATCH_TABLE_VA",
    "HDLMFD_STATUS_STRUCT_VA",
    "HMI_STATUS_REDUCER_VA",
    "LAPLOG_READINESS_MASK",
    "MTRINFO_BUF_VA",
    "MTRINFO_SIZE_BYTES",
    "OBJ_DRIVEINFO_MEDIA_TABLE_VA",
    "OBJ_DRIVEINFO_OBST_TABLE_VA",
    "OBJ_DRIVEINFO_RECOG_TABLE_VA",
    "OBJ_DRIVEINFO_STRIDE",
    "ROOT",
    "STATUS_ENCODER_VA",
    "UI_STR_IDX_TABLE_VA",
    "UI_STR_PTR_TABLE_VA",
    "build_hdlmfd_file_and_mtrinfo_contract",
    "build_obj_driveinfo_enums",
    "build_report",
    "build_status_word_contract",
    "build_ui_bindings_and_gates",
    "encode_hdlmfd_status",
    "load_registered_image",
    "lookup_ui_string",
    "main",
    "r16",
    "r32",
    "read_cstr",
    "reduce_hmi_status",
    "select_time_logger_usb_banner",
    "sha256_bytes",
    "site_digest",
]


def build_report() -> dict[str, Any]:
    app_entry, app = load_registered_image("x2j-app-x2j92044")
    return {
        "schema_version": 1,
        "image": {
            "id": app_entry["id"],
            "release": app_entry["release"],
            "size_bytes": app_entry["size_bytes"],
            "sha256": app_entry["sha256"],
        },
        "obj_driveinfo_enums": build_obj_driveinfo_enums(app),
        "hdlmfd_status_word": build_status_word_contract(app),
        "ui_bindings_and_gates": build_ui_bindings_and_gates(app),
        "hdlmfd_file_and_mtrinfo": build_hdlmfd_file_and_mtrinfo_contract(app),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify existing JSON report matches regenerated output",
    )
    args = parser.parse_args(argv)

    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.check:
        if not args.output.exists():
            print(f"MISSING: {args.output}", file=sys.stderr)
            return 1
        current = args.output.read_text(encoding="utf-8")
        if current != rendered:
            print(f"MISMATCH: {args.output} is out of date", file=sys.stderr)
            return 1
        print(
            f"OK: {args.output} matches ({len(rendered)} bytes, sha256={sha256_bytes(rendered.encode())})"
        )
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(
        f"WROTE: {args.output} ({len(rendered)} bytes, sha256={sha256_bytes(rendered.encode())})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

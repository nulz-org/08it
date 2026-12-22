"""Static verifier and binary codecs for X2J92044 MFD storage files and extensibility bounds.

Covers:
1. 124-byte /USER/MFD/MTR/MTRINFO.dat layout, restore rules (0x091e7040),
   save-time Circuit-mode clearing (0x091e5a98), and size-mismatch unlink (0x09218e2c).
2. /MFD/TLOG/TLOG*.dat binary format (8 B header + 1,048 B metadata + N * 68 B 50 Hz
   telemetry samples, 1,000-entry ring, 900-sample batch flush, 180,000-sample / 1-hour cap).
3. /USER/MFD/TIME/TIME*.dat 32-byte binary records, exact 0x09219f68 CSV serializer
   (including 4-byte newline padding), and TIMELIST/TRV1LIST/TRV2LIST.dat directory lists.
4. Hard-coded MFD extensibility bounds (33 content IDs, 11 scenes, 4 persisted custom scenes)
   and safe runtime configuration storage boundaries relative to 0x11da CLEAR_ALL.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_storage_and_extensibility.codecs import (
    GpsDateTime,
    MtrInfoRecord,
    TimeRecord,
    TlogHeader,
    TlogSample,
    build_file_list,
    build_mtrinfo,
    build_time_records,
    build_tlog,
    format_time_csv,
    parse_file_list,
    parse_mtrinfo,
    parse_time_records,
    parse_tlog,
)
from tools._app_mfd_storage_and_extensibility.constants import (
    APP_RUNTIME_BASE,
    DEFAULT_APP_PATH,
    DEFAULT_OUTPUT_PATH,
    EXPECTED_APP_SHA256,
    FILE_LIST_ENTRY_SIZE,
    FILE_LIST_MAX_TIME,
    FILE_LIST_MAX_TRV,
    FILE_LIST_RAM_STRIDE,
    GPS_ARCSEC_SCALE,
    MFD_TOTAL_CONTENT_COUNT,
    MFD_TOTAL_SCENE_COUNT,
    MTRINFO_CUSTOM_SCENE_COUNT,
    MTRINFO_PALETTES_PER_SCENE,
    MTRINFO_SIZE,
    PALETTE_NAMES,
    ROOT,
    SCHEMA_VERSION,
    TIME_BUTTON_LABELS,
    TIME_MAX_TICKS_10MS,
    TIME_RECORD_SIZE,
    TIME_VIEW_MAX_TAIL_RECORDS,
    TLOG_BATCH_SAMPLES,
    TLOG_DOUBLE_BUF_TOTAL,
    TLOG_FLUSH_THRESHOLD,
    TLOG_HEADER_SIZE,
    TLOG_MAX_SAMPLES,
    TLOG_METADATA_SIZE,
    TLOG_PREFIX_SIZE,
    TLOG_RING_CAPACITY,
    TLOG_SAMPLE_SIZE,
)
from tools._app_mfd_storage_and_extensibility.evidence import build_evidence

__all__ = [
    "APP_RUNTIME_BASE",
    "DEFAULT_APP_PATH",
    "DEFAULT_OUTPUT_PATH",
    "EXPECTED_APP_SHA256",
    "FILE_LIST_ENTRY_SIZE",
    "FILE_LIST_MAX_TIME",
    "FILE_LIST_MAX_TRV",
    "FILE_LIST_RAM_STRIDE",
    "GPS_ARCSEC_SCALE",
    "MFD_TOTAL_CONTENT_COUNT",
    "MFD_TOTAL_SCENE_COUNT",
    "MTRINFO_CUSTOM_SCENE_COUNT",
    "MTRINFO_PALETTES_PER_SCENE",
    "MTRINFO_SIZE",
    "PALETTE_NAMES",
    "ROOT",
    "SCHEMA_VERSION",
    "TIME_BUTTON_LABELS",
    "TIME_MAX_TICKS_10MS",
    "TIME_RECORD_SIZE",
    "TIME_VIEW_MAX_TAIL_RECORDS",
    "TLOG_BATCH_SAMPLES",
    "TLOG_DOUBLE_BUF_TOTAL",
    "TLOG_FLUSH_THRESHOLD",
    "TLOG_HEADER_SIZE",
    "TLOG_MAX_SAMPLES",
    "TLOG_METADATA_SIZE",
    "TLOG_PREFIX_SIZE",
    "TLOG_RING_CAPACITY",
    "TLOG_SAMPLE_SIZE",
    "GpsDateTime",
    "MtrInfoRecord",
    "TimeRecord",
    "TlogHeader",
    "TlogSample",
    "build_evidence",
    "build_file_list",
    "build_mtrinfo",
    "build_time_records",
    "build_tlog",
    "format_time_csv",
    "main",
    "parse_file_list",
    "parse_mtrinfo",
    "parse_time_records",
    "parse_tlog",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify X2J92044 MFD storage formats (MTRINFO.dat, TIME, TLOG) and extensibility bounds."
    )
    parser.add_argument("--app", type=Path, default=DEFAULT_APP_PATH)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--check", type=Path, default=None)
    args = parser.parse_args(argv)

    evidence = build_evidence(args.app)
    rendered = json.dumps(evidence, indent=2, ensure_ascii=False) + "\n"

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"Mismatch against {args.check}", file=sys.stderr)
            return 1

    if args.output is None and args.check is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

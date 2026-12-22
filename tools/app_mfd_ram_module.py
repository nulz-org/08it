"""Verify APP primitives and executable placement for a RAM-loaded MFD module."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_ram_module.report import analyze_app
from tools._app_mfd_ram_module.specs import (
    CODE_CAVE_ADDRESS,
    CODE_CAVE_END_EXCLUSIVE,
    CODE_CAVE_SIZE,
    CONTROL_BLOCK_ADDRESS,
    MASK32,
    MFD_INIT_READY_OFFSET,
    MFD_INIT_READY_VALUE,
    MINIMUM_USEFUL_NOP_RUN,
    NOP_PATTERN,
    ORIGINAL_POOL_BOUNDARY,
    POOL_BOUNDARY_FILE_OFFSETS,
    POOL_BOUNDARY_LITERAL_ADDRESS,
    RESERVED_POOL_BOUNDARY,
    REVIEWED_INSTRUCTIONS,
    REVIEWED_LITERALS,
    REVIEWED_REGIONS,
    REVIEWED_STRINGS,
    SCHEMA_VERSION,
    STAGE0_BLOB_LITERALS,
    STAGE0_BLOB_SHA256,
    STAGE0_GUARD_INSTRUCTIONS,
    STAGE0_HOOKS,
    STAGE0_SOURCE_LOGICAL_PATH,
    STAGE0_SOURCE_SHA256,
    STAGE0_SYMBOLS,
    STAGE0_USED_BYTES,
    STAGE1_BUFFER_ADDRESS,
    STAGE1_BUFFER_CAPACITY,
    STAGE1_ENTRY_ADDRESS,
    STAGE1_HEADER_SIZE,
    STAGE1_MAGIC_BYTES,
    STAGE1_MAGIC_WORD,
    STAGE1_MAX_FILE_SIZE,
    STAGE1_MIN_FILE_SIZE,
    STAGE1_PATH,
    TARGET_APP_SHA256,
    BlobLiteralSpec,
    CStringSpec,
    HookSpec,
    InstructionSpec,
    LiteralSpec,
    RegionSpec,
)
from tools._app_mfd_ram_module.verify import (
    build_stage1_container,
    compose_candidate,
    end_around_word_sum,
    find_aligned_pattern_runs,
    parse_stage1_container,
    verify_c_string,
    verify_hook,
    verify_instruction,
    verify_literal,
    verify_nop_inventory,
    verify_pool_boundary_occurrences,
    verify_region,
    verify_stage0_inputs,
    write_idempotent,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AppImageError,
    load_manifest_record,
    write_report,
)

__all__ = [
    "CODE_CAVE_ADDRESS",
    "CODE_CAVE_END_EXCLUSIVE",
    "CODE_CAVE_SIZE",
    "CONTROL_BLOCK_ADDRESS",
    "MASK32",
    "MFD_INIT_READY_OFFSET",
    "MFD_INIT_READY_VALUE",
    "MINIMUM_USEFUL_NOP_RUN",
    "NOP_PATTERN",
    "ORIGINAL_POOL_BOUNDARY",
    "POOL_BOUNDARY_FILE_OFFSETS",
    "POOL_BOUNDARY_LITERAL_ADDRESS",
    "RESERVED_POOL_BOUNDARY",
    "REVIEWED_INSTRUCTIONS",
    "REVIEWED_LITERALS",
    "REVIEWED_REGIONS",
    "REVIEWED_STRINGS",
    "SCHEMA_VERSION",
    "STAGE0_BLOB_LITERALS",
    "STAGE0_BLOB_SHA256",
    "STAGE0_GUARD_INSTRUCTIONS",
    "STAGE0_HOOKS",
    "STAGE0_SOURCE_LOGICAL_PATH",
    "STAGE0_SOURCE_SHA256",
    "STAGE0_SYMBOLS",
    "STAGE0_USED_BYTES",
    "STAGE1_BUFFER_ADDRESS",
    "STAGE1_BUFFER_CAPACITY",
    "STAGE1_ENTRY_ADDRESS",
    "STAGE1_HEADER_SIZE",
    "STAGE1_MAGIC_BYTES",
    "STAGE1_MAGIC_WORD",
    "STAGE1_MAX_FILE_SIZE",
    "STAGE1_MIN_FILE_SIZE",
    "STAGE1_PATH",
    "TARGET_APP_SHA256",
    "BlobLiteralSpec",
    "CStringSpec",
    "HookSpec",
    "InstructionSpec",
    "LiteralSpec",
    "RegionSpec",
    "analyze_app",
    "build_stage1_container",
    "compose_candidate",
    "end_around_word_sum",
    "find_aligned_pattern_runs",
    "main",
    "parse_args",
    "parse_stage1_container",
    "verify_c_string",
    "verify_hook",
    "verify_instruction",
    "verify_literal",
    "verify_nop_inventory",
    "verify_pool_boundary_occurrences",
    "verify_region",
    "verify_stage0_inputs",
    "write_idempotent",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN identity",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument(
        "--stage0-source",
        type=Path,
        required=True,
        help="reviewed stage-0 SH-4 source",
    )
    parser.add_argument(
        "--stage0-blob",
        type=Path,
        required=True,
        help="384-byte Ghidra assembly output",
    )
    parser.add_argument(
        "--patched-output",
        type=Path,
        help="optional ignored output; existing different files are preserved",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        manifest_record = load_manifest_record(args.manifest, args.manifest_path)
        report, candidate = analyze_app(
            args.app,
            manifest_record,
            args.stage0_source,
            args.stage0_blob,
            args.manifest_path,
        )
        if args.patched_output:
            write_idempotent(args.patched_output, candidate)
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

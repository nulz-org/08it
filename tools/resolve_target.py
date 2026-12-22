"""Deterministic multi-target SH-4 firmware symbol resolver and layout detector.

Resolves runtime function VAs, global/table VAs, static code caves, and
structural MFD layout parameters for any Nissan/Infiniti 08IT APP.BIN image
(runtime base 0x08002000) using compact X2J92044 masked-opcode signatures stored
in ``defs/targets/signatures.json`` (no reference binary required on disk).

CLI modes:
  --all-local         Resolve all 7 registered local APP images in work/ and
                      write defs/targets/<RELEASE>.toml.
  --input <APP.BIN>   Resolve an arbitrary 08IT APP.BIN image.
    --output <TOML>   Output TOML path (prints to stdout when omitted).
  --build-signatures  Rebuild defs/targets/signatures.json from X2J92044.
  --check             Validate all tracked defs/targets/*.toml offline (no
                      work/ binaries required).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._resolve_target.catalog import (  # noqa: E402
    CORE_FUNCTIONS,
    FIRMWARE_IMAGES_PATH,
    FUNCTION_RULES,
    GLOBAL_RULES,
    LOCAL_APP_IMAGES,
    MASK32,
    PARITY_PAIRS,
    RUNTIME_BASE,
    SCHEMA_VERSION,
    SFL1_PRIMITIVES,
    SIGNATURE_EXTRACT_OVERRIDES,
    SIGNATURES_PATH,
    TARGETS_DIR,
    X2J92044_LAYOUT_REF,
    X2J92044_SHA256,
)
from tools._resolve_target.io_validate import (  # noqa: E402
    check_all_tracked_targets,
    format_target_toml,
    validate_target_doc,
)
from tools._resolve_target.rules import resolve_app_image  # noqa: E402
from tools._resolve_target.signatures import (  # noqa: E402
    AppHeader,
    ResolverError,
    build_signatures_from_reference,
    collect_literal_pool_values,
    compute_trailing_checksum_valid,
    extract_sh4_signature,
    load_signatures,
    mask_sh4_opcode,
    parse_app_header,
    search_signature,
)

__all__ = [
    "CORE_FUNCTIONS",
    "FIRMWARE_IMAGES_PATH",
    "FUNCTION_RULES",
    "GLOBAL_RULES",
    "LOCAL_APP_IMAGES",
    "MASK32",
    "PARITY_PAIRS",
    "ROOT",
    "RUNTIME_BASE",
    "SCHEMA_VERSION",
    "SFL1_PRIMITIVES",
    "SIGNATURES_PATH",
    "SIGNATURE_EXTRACT_OVERRIDES",
    "TARGETS_DIR",
    "X2J92044_LAYOUT_REF",
    "X2J92044_SHA256",
    "AppHeader",
    "ResolverError",
    "build_signatures_from_reference",
    "check_all_tracked_targets",
    "collect_literal_pool_values",
    "compute_trailing_checksum_valid",
    "extract_sh4_signature",
    "format_target_toml",
    "load_signatures",
    "main",
    "mask_sh4_opcode",
    "parse_app_header",
    "resolve_app_image",
    "search_signature",
    "validate_target_doc",
]


def _run_build_signatures() -> None:
    ref_path = ROOT / LOCAL_APP_IMAGES[0][1]
    sigs = build_signatures_from_reference(ref_path)
    SIGNATURES_PATH.parent.mkdir(parents=True, exist_ok=True)
    SIGNATURES_PATH.write_text(json.dumps(sigs, indent=2) + "\n", encoding="utf-8")
    print(
        f"built {SIGNATURES_PATH.relative_to(ROOT)}: "
        f"{len(sigs['functions'])} functions, {len(sigs['globals'])} globals"
    )


def _run_all_local() -> int:
    sigs = load_signatures()
    TARGETS_DIR.mkdir(parents=True, exist_ok=True)
    for expected_rel, rel_path in LOCAL_APP_IMAGES:
        img_path = ROOT / rel_path
        if not img_path.is_file():
            print(f"ERROR: missing local image {rel_path}", file=sys.stderr)
            return 1
        doc = resolve_app_image(img_path.read_bytes(), sigs)
        if doc["image"]["release"] != expected_rel:
            print(
                f"ERROR: {rel_path} release {doc['image']['release']!r} != {expected_rel!r}",
                file=sys.stderr,
            )
            return 1
        out_path = TARGETS_DIR / f"{expected_rel}.toml"
        out_path.write_text(format_target_toml(doc), encoding="utf-8")
        st = doc["status"]
        lay = doc["layout"]
        print(
            f"{expected_rel:8s} ({doc['image']['family']}): "
            f"sfl1={st['sfl1_resolved']}/{st['sfl1_total']} "
            f"funcs={st['functions_resolved']}/{st['functions_total']} "
            f"globals={st['globals_resolved']}/{st['globals_total']} "
            f"unres={len(doc['unresolved'])} "
            f"layout=(slots={lay['input_value_slots']},scenes={lay['scene_count']},"
            f"mtrinfo={lay['mtrinfo_size_bytes']}B,gps=+0x{lay['hdlmfd_curr_gps_offset']:x})"
        )
    return 0


def _run_single_input(input_path: Path, output_path: Path | None) -> None:
    sigs = load_signatures()
    doc = resolve_app_image(input_path.read_bytes(), sigs)
    rendered = format_target_toml(doc)
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        print(f"wrote {output_path}")
    else:
        sys.stdout.write(rendered)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build-signatures",
        action="store_true",
        help="rebuild defs/targets/signatures.json from reference X2J92044 APP.BIN",
    )
    parser.add_argument(
        "--all-local",
        action="store_true",
        help="resolve all 7 local APP images under work/ into defs/targets/*.toml",
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="path to a single 08IT APP.BIN image to resolve",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="destination TOML path for --input (stdout if omitted)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate all tracked defs/targets/*.toml offline",
    )
    args = parser.parse_args(argv)

    if not any((args.build_signatures, args.all_local, args.input, args.check)):
        parser.error(
            "specify one of --all-local, --input, --build-signatures, or --check"
        )

    if args.build_signatures:
        _run_build_signatures()

    if args.all_local and _run_all_local() != 0:
        return 1

    if args.input is not None:
        _run_single_input(args.input, args.output)

    if args.check:
        ok, errors = check_all_tracked_targets()
        if not ok:
            for err in errors:
                print(f"FAIL: {err}", file=sys.stderr)
            return 1
        print(
            f"status=PASS checked={len(list(TARGETS_DIR.glob('*.toml')))} target_maps"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

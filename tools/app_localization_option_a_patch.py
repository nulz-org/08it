"""Reproducible Option A English localization patch builder, verifier, and
stage-0 composite verifier for owned X2J92044 APP.BIN.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_localization_option_a_patch.common import (
    APP_RUNTIME_BASE,
    DEFAULT_OUT,
    DEFAULT_X2E_APP,
    DEFAULT_X2J_APP,
    EXCLUDED_MISALIGNED_NULL_RANGE,
    MASK32,
    PRINTF_FMT_RE,
    ROOT,
    SCHEMA_VERSION,
    SHIFT_BREAKPOINT_SLOT,
    STAGE0_EVIDENCE_PATH,
    VERIFIED_NULL_INDEX_SLOTS,
    WORD_WRAP_RUNTIME_REGIONS,
    X2J_JP_FONT_VA,
    X2J_PROP_FONT_VA,
    audit_word_wrap_runtime_hazard,
    extract_printf_specifiers,
    line_width_px,
    load_verified_stage0_blob,
    sha256_bytes,
    wrap_text_word_boundary_cr,
)
from tools._app_localization_option_a_patch.patcher import (
    apply_option_a_patch,
    verify_disjointness_and_compose_stage0,
)
from tools._app_localization_option_a_patch.planner import plan_option_a_slots
from tools.app_localization_bot_contracts import (
    APP_BASE,
    OWNED_APP_ID,
    REGIONAL_UNIT_PRESERVE_SLOTS,
    X2ED_APP_ID,
    FdlFont,
    load_registered_image,
)
from tools.app_mfd_ram_module import (
    STAGE0_BLOB_SHA256,
    write_idempotent,
)

__all__ = [
    "APP_BASE",
    "APP_RUNTIME_BASE",
    "DEFAULT_OUT",
    "DEFAULT_X2E_APP",
    "DEFAULT_X2J_APP",
    "EXCLUDED_MISALIGNED_NULL_RANGE",
    "MASK32",
    "OWNED_APP_ID",
    "PRINTF_FMT_RE",
    "REGIONAL_UNIT_PRESERVE_SLOTS",
    "ROOT",
    "SCHEMA_VERSION",
    "SHIFT_BREAKPOINT_SLOT",
    "STAGE0_BLOB_SHA256",
    "STAGE0_EVIDENCE_PATH",
    "VERIFIED_NULL_INDEX_SLOTS",
    "WORD_WRAP_RUNTIME_REGIONS",
    "X2ED_APP_ID",
    "X2J_JP_FONT_VA",
    "X2J_PROP_FONT_VA",
    "apply_option_a_patch",
    "audit_word_wrap_runtime_hazard",
    "build_option_a_report",
    "extract_printf_specifiers",
    "line_width_px",
    "load_verified_stage0_blob",
    "main",
    "plan_option_a_slots",
    "sha256_bytes",
    "verify_disjointness_and_compose_stage0",
    "wrap_text_word_boundary_cr",
]


def build_option_a_report(
    root: Path = ROOT,
) -> tuple[dict[str, Any], bytes, bytes]:
    x2j_meta, x2j = load_registered_image(OWNED_APP_ID)
    x2e_meta, x2e = load_registered_image(X2ED_APP_ID)
    stage0_blob = load_verified_stage0_blob(
        root / "refs" / "app-mfd-ram-module-evidence.json"
    )

    font_jp = FdlFont(x2j, 0x080CD024)
    font_lat = FdlFont(x2j, 0x081E023D)

    word_wrap_hazard = audit_word_wrap_runtime_hazard(x2j)
    plan = plan_option_a_slots(x2j, x2e, font_jp, font_lat)
    slot_payloads = plan["slot_payloads"]

    option_a_blob, option_a_meta = apply_option_a_patch(
        x2j, slot_payloads, original_x2j_blob=x2j
    )
    composite_blob, composite_meta = verify_disjointness_and_compose_stage0(
        x2j, option_a_blob, option_a_meta, slot_payloads, stage0_blob
    )

    report = {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified pure-data Option A English localization patch and "
            "disjoint Option A + stage-0 + 4 KiB RAM reservation composite on "
            "X2J92044 APP.BIN; no target hardware execution proof; not approved "
            "for deployment"
        ),
        "inputs": {
            "target_x2j_app": {
                "id": x2j_meta["id"],
                "size_bytes": x2j_meta["size_bytes"],
                "sha256": x2j_meta["sha256"],
            },
            "source_x2ed_app": {
                "id": x2e_meta["id"],
                "size_bytes": x2e_meta["size_bytes"],
                "sha256": x2e_meta["sha256"],
            },
            "stage0_blob": {
                "source_evidence": "refs/app-mfd-ram-module-evidence.json",
                "size_bytes": len(stage0_blob),
                "sha256": STAGE0_BLOB_SHA256,
            },
        },
        "slot_alignment_and_safety": {
            "breakpoint_first_shift_plus1_slot": SHIFT_BREAKPOINT_SLOT,
            "summary": plan["summary"],
            "preserved_regional_units": plan["preserved_regional_units"],
            "excluded_misaligned_vr_window": plan["excluded_misaligned_vr_window"],
            "verified_null_index_slots": sorted(VERIFIED_NULL_INDEX_SLOTS),
        },
        "word_wrap_runtime_audit": word_wrap_hazard,
        "prewrap_cr_policy": plan["prewrap_summary"],
        "width_audit_at_24px": plan["width_audit_at_24px"],
        "standalone_option_a_patch": option_a_meta,
        "composite_option_a_plus_stage0_patch": composite_meta,
        "safety": {
            "deployable": False,
            "source_images_modified": False,
            "emitted_to_disk_by_default": False,
            "physical_media_modified": False,
        },
    }
    return report, option_a_blob, composite_blob


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        help="Write deterministic JSON evidence report to this path.",
    )
    parser.add_argument(
        "--check",
        type=Path,
        help="Verify that an existing JSON evidence report matches current output.",
    )
    parser.add_argument(
        "--emit-option-a",
        type=Path,
        help="Optional ignored output path for standalone Option A patched APP.BIN (idempotent).",
    )
    parser.add_argument(
        "--emit-composite",
        type=Path,
        help="Optional ignored output path for Option A + stage-0 composite APP.BIN (idempotent).",
    )
    args = parser.parse_args(argv)

    report, option_a_blob, composite_blob = build_option_a_report(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.emit_option_a:
        write_idempotent(args.emit_option_a, option_a_blob)
    if args.emit_composite:
        write_idempotent(args.emit_composite, composite_blob)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if expected != rendered:
            sys.stderr.write(f"Report mismatch against {args.check}\n")
            return 1
        print(
            f"OK: {args.check} matches exact Option A patch and stage-0 composite verification"
        )
        return 0

    if not args.output:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

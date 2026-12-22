"""Static verifier for Option A font/width/word-wrap contracts, Option B hardware
subsystem differences (X2J92044 vs X2ED2001/X2EC2001), BOT0001 dual-bank flash
architecture, /LOADING.DAT lifecycle, and PLD ECU staging semantics.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_localization_bot_contracts.common import (
    APP_BASE,
    DEFAULT_OUT,
    EUROPEAN_BOT_IDS,
    EXCLUDED_LATIN_ASCII,
    OWNED_APP_ID,
    PROPORTIONAL_LATIN_SIZE,
    REGIONAL_UNIT_PRESERVE_SLOTS,
    REGISTRY_PATH,
    ROOT,
    SCHEMA_VERSION,
    VERIFIED_X2J_REGIONS,
    X2EC_APP_ID,
    X2ED_APP_ID,
    X2ED_PROPORTIONAL_LATIN_VA,
    X2J_FDL_FONTS,
    FdlFont,
    classify_startup_loading_state,
    dcw_char_px,
    eac_sum_le,
    load_registered_image,
    measure_text_px,
    read_cstr_bytes,
    read_u16,
    read_u32,
    sha256_bytes,
    should_delete_loading_dat,
    validate_am_freq,
    validate_fm_freq,
)
from tools._app_localization_bot_contracts.hardware_and_bot import (
    audit_bot_flash_architecture,
    audit_loading_dat_and_ecu_staging,
    audit_option_b_hardware_diff,
    extract_normalized_source_files,
    extract_os_task_names,
)
from tools._app_localization_bot_contracts.option_a_audit import (
    audit_option_a_fonts_and_widths,
)

__all__ = [
    "APP_BASE",
    "DEFAULT_OUT",
    "EUROPEAN_BOT_IDS",
    "EXCLUDED_LATIN_ASCII",
    "OWNED_APP_ID",
    "PROPORTIONAL_LATIN_SIZE",
    "REGIONAL_UNIT_PRESERVE_SLOTS",
    "REGISTRY_PATH",
    "ROOT",
    "SCHEMA_VERSION",
    "VERIFIED_X2J_REGIONS",
    "X2EC_APP_ID",
    "X2ED_APP_ID",
    "X2ED_PROPORTIONAL_LATIN_VA",
    "X2J_FDL_FONTS",
    "FdlFont",
    "audit_bot_flash_architecture",
    "audit_loading_dat_and_ecu_staging",
    "audit_option_a_fonts_and_widths",
    "audit_option_b_hardware_diff",
    "build_report",
    "classify_startup_loading_state",
    "dcw_char_px",
    "eac_sum_le",
    "extract_normalized_source_files",
    "extract_os_task_names",
    "load_registered_image",
    "main",
    "measure_text_px",
    "read_cstr_bytes",
    "read_u16",
    "read_u32",
    "sha256_bytes",
    "should_delete_loading_dat",
    "validate_am_freq",
    "validate_fm_freq",
]


def build_report() -> dict[str, Any]:
    x2j_meta, x2j = load_registered_image(OWNED_APP_ID)
    x2e_meta, x2e = load_registered_image(X2ED_APP_ID)
    x2ec_meta, x2ec = load_registered_image(X2EC_APP_ID)

    verified_regions = []
    for name, va, size in VERIFIED_X2J_REGIONS:
        chunk = x2j[va - APP_BASE : va - APP_BASE + size]
        verified_regions.append(
            {
                "name": name,
                "va": f"0x{va:08x}",
                "file_offset": f"0x{va - APP_BASE:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(chunk),
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": {
            "x2j_app": {
                "id": OWNED_APP_ID,
                "size_bytes": len(x2j),
                "sha256": x2j_meta["sha256"],
            },
            "x2ed_app": {
                "id": X2ED_APP_ID,
                "size_bytes": len(x2e),
                "sha256": x2e_meta["sha256"],
            },
            "x2ec_app": {
                "id": X2EC_APP_ID,
                "size_bytes": len(x2ec),
                "sha256": x2ec_meta["sha256"],
            },
        },
        "option_a_font_and_wrap": audit_option_a_fonts_and_widths(x2j, x2e),
        "option_b_hardware_diff": audit_option_b_hardware_diff(x2j, x2e, x2ec),
        "bot_dual_bank_flash": audit_bot_flash_architecture(x2j),
        "loading_dat_and_ecu": audit_loading_dat_and_ecu_staging(x2j),
        "verified_x2j_regions": verified_regions,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--write", action="store_true", help="Write evidence JSON")
    parser.add_argument(
        "--check", action="store_true", help="Verify checked JSON matches"
    )
    args = parser.parse_args(argv)

    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(
            f"Wrote {args.out} ({len(rendered.encode('utf-8'))} B, sha256={sha256_bytes(rendered.encode('utf-8'))})"
        )
        return 0

    if args.check:
        if not args.out.exists():
            print(f"Missing evidence file: {args.out}", file=sys.stderr)
            return 1
        existing = args.out.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"Evidence mismatch in {args.out}", file=sys.stderr)
            return 1
        print(f"OK {args.out} (sha256={sha256_bytes(rendered.encode('utf-8'))})")
        return 0

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Read-only localization comparison between owned X2J92044 and exact European APPs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_localization_compare.common import (
    BASE_ADDRESS,
    EUROPEAN_APP_IDS,
    OPTION_A_NON_ASCII_EUC_JP_MAP,
    OWNED_ID,
    PNG_IEND,
    PNG_SIGNATURE,
    REGIONAL_MARKERS,
    ROOT,
    SCHEMA_VERSION,
    STRING_TABLE_SLOTS,
    STRING_TABLE_STRIDE,
    X2EC_EN_TABLE_VA,
    X2EC_IDX_TABLE_VA,
    X2EC_LANG_DESC_VA,
    X2EC_LANG_META_VA,
    X2ED_EN_TABLE_VA,
    X2ED_IDX_TABLE_VA,
    X2ED_LANG_DESC_VA,
    X2ED_LANG_META_VA,
    X2J_AUX_OVERRIDE_VA,
    X2J_BT_GAP_CONSUMER_VA,
    X2J_BT_GAP_LITERAL_REL,
    X2J_BT_SRAM_CONSUMER_VA,
    X2J_BT_SRAM_LITERAL_REL,
    X2J_CNFTBL_SELECTOR_VA,
    X2J_CNFTBL_TRANSFORMER_VA,
    X2J_CNFTBL_VALIDATOR_VA,
    X2J_CODEC_TABLE_VA,
    X2J_ENC_TO_CODEC_VA,
    X2J_EUC_JP_DECODER_VA,
    X2J_HDLMFD_ROOT_INIT_VA,
    X2J_HDLMFD_VCAN_INIT_VA,
    X2J_IDX_TABLE_VA,
    X2J_JP_TABLE_VA,
    X2J_LANG_DESC_VA,
    X2J_LANG_GET_ENC_VA,
    X2J_LANG_GET_STR_VA,
    X2J_LANG_META_VA,
    X2J_LANG_SELECT_VA,
    X2J_LATIN1_DECODER_VA,
    X2J_ONLY_JP_TEXT_RCL_SLOTS,
    X2J_ROOT_GET_VEHICLE_TYPE_VA,
    X2J_SRAM_DEBUG_CONSUMER_SIZE,
    X2J_SRAM_DEBUG_CONSUMER_VA,
    X2J_SRAM_DEBUG_LITERAL_REL,
    X2J_SRAM_SCHEMA_CONSUMER_SIZE,
    X2J_SRAM_SCHEMA_CONSUMER_VA,
    X2J_SRAM_SCHEMA_LITERAL_REL,
    X2J_SYS_CNF_AUTO_READ_VA,
    X2J_SYS_CNF_LOAD_VA,
    X2J_UTF8_DECODER_VA,
    aligned4,
    classify_extra_paths,
    extract_normalized_family_paths,
    extract_root_getters,
    extract_syscnf_metadata,
    inventory_tree,
    parse_language_descriptors,
    read_cstr,
    read_u32,
    sha256_bytes,
)
from tools._app_localization_compare.graphics import (
    _extract_embedded_png_hashes,
    _extract_rcl_slot_records,
    _parse_rcl_sections_internal,
    analyze_rcl_section_alignment,
    audit_x2j_only_graphics,
    extract_rcl_summary,
)
from tools._app_localization_compare.report import compare_localization
from tools._app_localization_compare.strings import (
    analyze_string_table_alignment,
    project_option_a_x2j_english_repack,
    verify_language_runtime_stack,
)

__all__ = [
    "BASE_ADDRESS",
    "EUROPEAN_APP_IDS",
    "OPTION_A_NON_ASCII_EUC_JP_MAP",
    "OWNED_ID",
    "PNG_IEND",
    "PNG_SIGNATURE",
    "REGIONAL_MARKERS",
    "ROOT",
    "SCHEMA_VERSION",
    "STRING_TABLE_SLOTS",
    "STRING_TABLE_STRIDE",
    "X2EC_EN_TABLE_VA",
    "X2EC_IDX_TABLE_VA",
    "X2EC_LANG_DESC_VA",
    "X2EC_LANG_META_VA",
    "X2ED_EN_TABLE_VA",
    "X2ED_IDX_TABLE_VA",
    "X2ED_LANG_DESC_VA",
    "X2ED_LANG_META_VA",
    "X2J_AUX_OVERRIDE_VA",
    "X2J_BT_GAP_CONSUMER_VA",
    "X2J_BT_GAP_LITERAL_REL",
    "X2J_BT_SRAM_CONSUMER_VA",
    "X2J_BT_SRAM_LITERAL_REL",
    "X2J_CNFTBL_SELECTOR_VA",
    "X2J_CNFTBL_TRANSFORMER_VA",
    "X2J_CNFTBL_VALIDATOR_VA",
    "X2J_CODEC_TABLE_VA",
    "X2J_ENC_TO_CODEC_VA",
    "X2J_EUC_JP_DECODER_VA",
    "X2J_HDLMFD_ROOT_INIT_VA",
    "X2J_HDLMFD_VCAN_INIT_VA",
    "X2J_IDX_TABLE_VA",
    "X2J_JP_TABLE_VA",
    "X2J_LANG_DESC_VA",
    "X2J_LANG_GET_ENC_VA",
    "X2J_LANG_GET_STR_VA",
    "X2J_LANG_META_VA",
    "X2J_LANG_SELECT_VA",
    "X2J_LATIN1_DECODER_VA",
    "X2J_ONLY_JP_TEXT_RCL_SLOTS",
    "X2J_ROOT_GET_VEHICLE_TYPE_VA",
    "X2J_SRAM_DEBUG_CONSUMER_SIZE",
    "X2J_SRAM_DEBUG_CONSUMER_VA",
    "X2J_SRAM_DEBUG_LITERAL_REL",
    "X2J_SRAM_SCHEMA_CONSUMER_SIZE",
    "X2J_SRAM_SCHEMA_CONSUMER_VA",
    "X2J_SRAM_SCHEMA_LITERAL_REL",
    "X2J_SYS_CNF_AUTO_READ_VA",
    "X2J_SYS_CNF_LOAD_VA",
    "X2J_UTF8_DECODER_VA",
    "_extract_embedded_png_hashes",
    "_extract_rcl_slot_records",
    "_parse_rcl_sections_internal",
    "aligned4",
    "analyze_rcl_section_alignment",
    "analyze_string_table_alignment",
    "audit_x2j_only_graphics",
    "classify_extra_paths",
    "compare_localization",
    "extract_normalized_family_paths",
    "extract_rcl_summary",
    "extract_root_getters",
    "extract_syscnf_metadata",
    "inventory_tree",
    "main",
    "parse_language_descriptors",
    "project_option_a_x2j_english_repack",
    "read_cstr",
    "read_u32",
    "sha256_bytes",
    "verify_language_runtime_stack",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare X2J92044 against exact European APPs for English localization."
    )
    parser.add_argument(
        "--output", type=Path, help="Write deterministic JSON report to this path."
    )
    parser.add_argument(
        "--check",
        type=Path,
        help="Verify that an existing JSON report matches the current calculation.",
    )
    args = parser.parse_args(argv)

    report = compare_localization(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if expected != rendered:
            sys.stderr.write(f"Report mismatch against {args.check}\n")
            return 1
        print(f"OK: {args.check} matches exact localization comparison")
        return 0

    if not args.output:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

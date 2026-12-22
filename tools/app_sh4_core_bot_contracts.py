"""Verify SH-4 cache, ISR/RTOS concurrency, heap, MFM1 budget, BOT0001 integrity, ZZATTRIB, and mode-2 contracts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_sh4_core_bot_contracts.bot_and_mode2 import (
    _verify_bot_integrity,
    _verify_zzattrib_and_mode2,
)
from tools._app_sh4_core_bot_contracts.runtime import (
    _compute_mfm1_budget,
    _verify_cache_coherence,
    _verify_concurrency_and_tasks,
    _verify_heap_and_header,
)
from tools._app_sh4_core_bot_contracts.specs import (
    APP_BASE_ADDRESS,
    APP_REGIONS,
    BOT_BASE_ADDRESS,
    BOT_REGIONS,
    CACHE_CCR_ADDRESS,
    CACHE_IC_TAG_ARRAY,
    CACHE_LIB_INIT_ADDRESS,
    CACHE_LIB_INIT_PTR_SLOT,
    CACHE_LIB_VTABLE_ADDRESS,
    CACHE_MMUCR_ADDRESS,
    CACHE_OC_TAG_ARRAY,
    CACHE_TEXT_UPDATE_ADDRESS,
    CANDIDATE_FAMILY_BUFFER,
    CANDIDATE_FAMILY_GETTER,
    DEFAULT_APP_PATH,
    DEFAULT_BOT_PATH,
    DEFAULT_MFM1_SOURCE,
    DEFAULT_OUTPUT_PATH,
    DEFAULT_STAGE1_SOURCE,
    EXPECTED_APP_SHA256,
    EXPECTED_APP_SIZE,
    EXPECTED_BOOT_TASK_COUNT,
    EXPECTED_BOT_SHA256,
    EXPECTED_BOT_SIZE,
    EXPECTED_INSTALLED_FAMILY_SELECTORS,
    EXPECTED_ZZATTRIB_REFS,
    FROZEN_MFM1_V5_LABELS,
    FROZEN_MFM1_V5_SOURCE_SHA256,
    IMAGE_BSS_END_POOL_START,
    IMAGE_DATA_END_BSS_START,
    IMAGE_ENTRY_POINT,
    IMAGE_TEXT_END_DATA_START,
    IMAGE_TEXT_START,
    INSTALLED_FAMILY_BUFFER,
    INSTALLED_FAMILY_GETTER,
    INT_STACK_SIZE,
    KEY_TASKS,
    OSM_TO_VXWORKS_PRIORITY_OFFSET,
    PLD_PATH_BUILDER_ADDRESS,
    PLD_PATH_JUMP_TABLE_ADDRESS,
    PLD_PATH_SELECTOR_COUNT,
    RESERVATION_SIZE,
    RESERVED_HEAP_SIZE,
    RESERVED_HEAP_START,
    ROOT_STACK_SIZE,
    SCHEMA_VERSION,
    SH4_OCBI_R0,
    SH4_OCBWB_R0,
    SH4_SYNCO,
    STOCK_HEAP_END,
    STOCK_HEAP_SIZE,
    STOCK_HEAP_START,
    SYS_MEM_TOP,
    TASK_NAME_POOL_END,
    TASK_NAME_POOL_START,
    ZZATTRIB_STRING_ADDRESS,
    ZZATTRIB_STRING_TEXT,
    KeyTaskSpec,
    RegionSpec,
    _count_asm_labels,
    _find_aligned_u32,
    _read_cstr,
    _sha256,
    _verify_region,
)
from tools.app_image import AddressMap, AppImageError, write_report

__all__ = [
    "APP_BASE_ADDRESS",
    "APP_REGIONS",
    "BOT_BASE_ADDRESS",
    "BOT_REGIONS",
    "CACHE_CCR_ADDRESS",
    "CACHE_IC_TAG_ARRAY",
    "CACHE_LIB_INIT_ADDRESS",
    "CACHE_LIB_INIT_PTR_SLOT",
    "CACHE_LIB_VTABLE_ADDRESS",
    "CACHE_MMUCR_ADDRESS",
    "CACHE_OC_TAG_ARRAY",
    "CACHE_TEXT_UPDATE_ADDRESS",
    "CANDIDATE_FAMILY_BUFFER",
    "CANDIDATE_FAMILY_GETTER",
    "DEFAULT_APP_PATH",
    "DEFAULT_BOT_PATH",
    "DEFAULT_MFM1_SOURCE",
    "DEFAULT_OUTPUT_PATH",
    "DEFAULT_STAGE1_SOURCE",
    "EXPECTED_APP_SHA256",
    "EXPECTED_APP_SIZE",
    "EXPECTED_BOOT_TASK_COUNT",
    "EXPECTED_BOT_SHA256",
    "EXPECTED_BOT_SIZE",
    "EXPECTED_INSTALLED_FAMILY_SELECTORS",
    "EXPECTED_ZZATTRIB_REFS",
    "FROZEN_MFM1_V5_LABELS",
    "FROZEN_MFM1_V5_SOURCE_SHA256",
    "IMAGE_BSS_END_POOL_START",
    "IMAGE_DATA_END_BSS_START",
    "IMAGE_ENTRY_POINT",
    "IMAGE_TEXT_END_DATA_START",
    "IMAGE_TEXT_START",
    "INSTALLED_FAMILY_BUFFER",
    "INSTALLED_FAMILY_GETTER",
    "INT_STACK_SIZE",
    "KEY_TASKS",
    "OSM_TO_VXWORKS_PRIORITY_OFFSET",
    "PLD_PATH_BUILDER_ADDRESS",
    "PLD_PATH_JUMP_TABLE_ADDRESS",
    "PLD_PATH_SELECTOR_COUNT",
    "RESERVATION_SIZE",
    "RESERVED_HEAP_SIZE",
    "RESERVED_HEAP_START",
    "ROOT_STACK_SIZE",
    "SCHEMA_VERSION",
    "SH4_OCBI_R0",
    "SH4_OCBWB_R0",
    "SH4_SYNCO",
    "STOCK_HEAP_END",
    "STOCK_HEAP_SIZE",
    "STOCK_HEAP_START",
    "SYS_MEM_TOP",
    "TASK_NAME_POOL_END",
    "TASK_NAME_POOL_START",
    "ZZATTRIB_STRING_ADDRESS",
    "ZZATTRIB_STRING_TEXT",
    "KeyTaskSpec",
    "RegionSpec",
    "_compute_mfm1_budget",
    "_count_asm_labels",
    "_find_aligned_u32",
    "_read_cstr",
    "_sha256",
    "_verify_bot_integrity",
    "_verify_cache_coherence",
    "_verify_concurrency_and_tasks",
    "_verify_heap_and_header",
    "_verify_region",
    "_verify_zzattrib_and_mode2",
    "analyze_contracts",
    "main",
]


def analyze_contracts(
    app_path: Path = DEFAULT_APP_PATH,
    bot_path: Path = DEFAULT_BOT_PATH,
    stage1_path: Path = DEFAULT_STAGE1_SOURCE,
    mfm1_path: Path = DEFAULT_MFM1_SOURCE,
) -> dict[str, Any]:
    app = app_path.read_bytes()
    app_sha = _sha256(app)
    if len(app) != EXPECTED_APP_SIZE or app_sha != EXPECTED_APP_SHA256:
        raise AppImageError(
            f"unexpected APP.BIN identity: size={len(app)} sha256={app_sha}"
        )
    app_map = AddressMap(APP_BASE_ADDRESS, len(app))

    bot = bot_path.read_bytes()
    bot_sha = _sha256(bot)
    if len(bot) != EXPECTED_BOT_SIZE or bot_sha != EXPECTED_BOT_SHA256:
        raise AppImageError(
            f"unexpected BOT0001 identity: size={len(bot)} sha256={bot_sha}"
        )
    bot_map = AddressMap(BOT_BASE_ADDRESS, len(bot))

    verified_app_regions = [_verify_region(app, app_map, spec) for spec in APP_REGIONS]
    verified_bot_regions = [_verify_region(bot, bot_map, spec) for spec in BOT_REGIONS]

    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": {
            "app": {
                "path": "X2J/APP/APP.BIN",
                "size_bytes": len(app),
                "sha256": app_sha,
            },
            "bot": {
                "path": "ZZPROG/X2E/BOT/BOT0001",
                "size_bytes": len(bot),
                "sha256": bot_sha,
            },
            "stage1_source_sha256": _sha256(stage1_path.read_bytes()),
            "mfm1_source_sha256": (
                _sha256(mfm1_path.read_bytes())
                if mfm1_path.is_file()
                else FROZEN_MFM1_V5_SOURCE_SHA256
            ),
        },
        "verified_app_regions": verified_app_regions,
        "verified_bot_regions": verified_bot_regions,
        "sh4_cache_coherence": _verify_cache_coherence(app, app_map),
        "rtos_concurrency_and_tasks": _verify_concurrency_and_tasks(app, app_map),
        "heap_and_image_header": _verify_heap_and_header(app, app_map),
        "mfm1_cycle_budget": _compute_mfm1_budget(stage1_path, mfm1_path),
        "bot0001_app_loader_integrity": _verify_bot_integrity(bot, bot_map),
        **_verify_zzattrib_and_mode2(app, app_map),
    }


def _check_expected_report(check_path: Path, report: dict[str, Any]) -> None:
    expected = json.loads(check_path.read_text(encoding="utf-8"))
    if expected != report:
        raise AppImageError(f"report mismatch against {check_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify SH-4 core, concurrency, heap, MFM1 budget, BOT0001 integrity, ZZATTRIB, and mode-2 contracts."
    )
    parser.add_argument("--app", type=Path, default=DEFAULT_APP_PATH)
    parser.add_argument("--bot", type=Path, default=DEFAULT_BOT_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument("--check", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        report = analyze_contracts(args.app, args.bot)
        if args.output is not None:
            write_report(args.output, report)
        if args.check is not None:
            _check_expected_report(args.check, report)
    except (AppImageError, OSError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

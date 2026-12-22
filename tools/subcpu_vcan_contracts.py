"""Verify static contracts of the 08IT V-CAN Sub-CPU firmware (VCAN_SUB.BIN)
and its SH-4 APP.BIN GDIC SCPU / HVAC host interface.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._subcpu_vcan_contracts.models import (
    _check_anchors,
    decode_afcan_bit_timing,
    decode_uarta0_baud,
    eac_sum_be,
    load_registered_image,
    model_afcan_c0midh_write,
    model_diag_timeout_fsm,
    model_rx_mb_allocator,
    sha256_bytes,
)
from tools._subcpu_vcan_contracts.report import build_report
from tools._subcpu_vcan_contracts.specs import (
    APP_ANCHORS,
    APP_BASE,
    DEFAULT_OUT,
    OWNED_APP_ID,
    PLATFORM_EVIDENCE_PATH,
    REGISTRY_PATH,
    ROOT,
    SUBCPU_ANCHORS,
    SUBCPU_BASE,
    SUBCPU_CODE_END,
    SUBCPU_IMAGE_ID,
    SUBCPU_SEG0_FILE_OFF,
    SUBCPU_SEG0_SIZE,
)

__all__ = [
    "APP_ANCHORS",
    "APP_BASE",
    "DEFAULT_OUT",
    "OWNED_APP_ID",
    "PLATFORM_EVIDENCE_PATH",
    "REGISTRY_PATH",
    "ROOT",
    "SUBCPU_ANCHORS",
    "SUBCPU_BASE",
    "SUBCPU_CODE_END",
    "SUBCPU_IMAGE_ID",
    "SUBCPU_SEG0_FILE_OFF",
    "SUBCPU_SEG0_SIZE",
    "_check_anchors",
    "build_report",
    "decode_afcan_bit_timing",
    "decode_uarta0_baud",
    "eac_sum_be",
    "load_registered_image",
    "main",
    "model_afcan_c0midh_write",
    "model_diag_timeout_fsm",
    "model_rx_mb_allocator",
    "sha256_bytes",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write JSON evidence report")
    parser.add_argument(
        "--check", type=Path, help="Verify report matches existing JSON"
    )
    parser.add_argument(
        "--record-anchors",
        action="store_true",
        help="Print computed anchor hashes without asserting",
    )
    args = parser.parse_args(argv)

    report = build_report(record_anchors=args.record_anchors)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.record_anchors:
        for group, items in report["evidence_anchors"].items():
            print(f"# {group}")
            for name, meta in items.items():
                print(
                    f'    "{name}": ({meta["va"]}, {meta["size_bytes"]}, "{meta["sha256"]}"),'
                )

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        existing = json.loads(args.check.read_text(encoding="utf-8"))
        if existing != report:
            print(
                f"ERROR: {args.check} does not match regenerated report",
                file=sys.stderr,
            )
            return 1

    if not args.output and not args.check and not args.record_anchors:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

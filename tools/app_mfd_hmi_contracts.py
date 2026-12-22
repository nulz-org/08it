"""Verify complete X2J92044 MFD HMI content, scale/unit, and CAN loss contracts.

Recovers and checks from byte-identified X2J92044 APP.BIN and COLOR0/CLUSTER1.RCL:
1. Complete 31-slot HMI content contract (internal 2..32, external 3..33).
2. Gauge scale, warning-zone, and pressure/temperature unit selection.
3. Gear position and speed renderer visual bindings.
4. Complete 12-frame CAN loss, SCPU status 0x33/0x34/0x35, IGN OFF, and RPM==0
   fallback contracts.

No source image is modified and no hardware or storage write is performed.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_hmi_contracts import (
    ACTIVE_RESOURCE_TABLE_VA,
    ACTIVE_SCALE_TABLE_VA,
    BASE_ADDRESS,
    CONTENT_SPECS,
    CURRENT_DATA_BASE_RAM,
    DEFAULT_SCENE_TABLE_VA,
    FRAME_LOSS_SPECS,
    GEAR_ICON_LABELS,
    GEAR_ICON_TABLE_VA,
    LIVE_DRAW_BRAF_BASE_VA,
    LIVE_DRAW_TABLE_VA,
    OVERRIDE_TABLE_VA,
    RETRIEVE_SWITCH_BASE_VA,
    ROOT,
    SCHEMA_VERSION,
    STATUS_TABLE_BASE_RAM,
    UI_STRING_COUNT,
    UI_STRING_TABLE_VA,
    UNIT_UPDATER_SIZE,
    UNIT_UPDATER_SWITCH_VA,
    UNIT_UPDATER_VA,
    UPDATE_PERIOD_TABLE_VA,
    VARIANT_RESOURCE_TABLE_VA,
    VARIANT_SCALE_TABLE_VA,
    VERIFIED_REGIONS,
    f32,
    f64,
    parse_override_table,
    read_cstr_bytes,
    resolve_ui_label,
    s16,
    s32,
    sha256_bytes,
    u8,
    u16,
    u32,
    verify_can_loss_and_status,
    verify_content_slots,
    verify_gear_and_speed_renderers,
    verify_scales_and_units,
)
from tools.memgraph.model import read_registry, verify_image

__all__ = [
    "ACTIVE_RESOURCE_TABLE_VA",
    "ACTIVE_SCALE_TABLE_VA",
    "BASE_ADDRESS",
    "CONTENT_SPECS",
    "CURRENT_DATA_BASE_RAM",
    "DEFAULT_SCENE_TABLE_VA",
    "FRAME_LOSS_SPECS",
    "GEAR_ICON_LABELS",
    "GEAR_ICON_TABLE_VA",
    "LIVE_DRAW_BRAF_BASE_VA",
    "LIVE_DRAW_TABLE_VA",
    "OVERRIDE_TABLE_VA",
    "RETRIEVE_SWITCH_BASE_VA",
    "ROOT",
    "SCHEMA_VERSION",
    "STATUS_TABLE_BASE_RAM",
    "UI_STRING_COUNT",
    "UI_STRING_TABLE_VA",
    "UNIT_UPDATER_SIZE",
    "UNIT_UPDATER_SWITCH_VA",
    "UNIT_UPDATER_VA",
    "UPDATE_PERIOD_TABLE_VA",
    "VARIANT_RESOURCE_TABLE_VA",
    "VARIANT_SCALE_TABLE_VA",
    "VERIFIED_REGIONS",
    "build_report",
    "f32",
    "f64",
    "main",
    "parse_override_table",
    "read_cstr_bytes",
    "resolve_ui_label",
    "s16",
    "s32",
    "sha256_bytes",
    "u8",
    "u16",
    "u32",
    "verify_can_loss_and_status",
    "verify_content_slots",
    "verify_gear_and_speed_renderers",
    "verify_scales_and_units",
]


def build_report(root: Path = ROOT) -> dict[str, Any]:
    images = read_registry(root / "defs/firmware-images.toml")
    x2j_img = images["x2j-app-x2j92044"]
    verify_image(x2j_img)
    app = (root / x2j_img.local_path).read_bytes()

    hdd1_manifest = json.loads(
        (root / "refs/mk4050gac-hdd1-manifest.json").read_text(encoding="utf-8")
    )
    rcl_path = root / "work/hdd1-root/X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL"

    verified_regions = [
        {
            "name": name,
            "address": f"0x{va:08x}",
            "size_bytes": size,
            "sha256": sha256_bytes(app[va - BASE_ADDRESS : va - BASE_ADDRESS + size]),
        }
        for name, va, size in VERIFIED_REGIONS
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_boundary": (
            "Static SH-4 byte analysis of X2J92044 APP.BIN and COLOR0/CLUSTER1.RCL. "
            "No source image modified, no CAN frame transmitted, no hardware accessed."
        ),
        "inputs": {
            "x2j_app": {
                "id": x2j_img.id,
                "release": x2j_img.release,
                "size_bytes": x2j_img.size_bytes,
                "sha256": x2j_img.sha256,
            },
            "x2j_color0_cluster1_rcl": {
                "path": "X2J/SKIN/IMAGE/COLOR0/CLUSTER1.RCL",
                "sha256": sha256_bytes(rcl_path.read_bytes()),
            },
        },
        "verified_regions": verified_regions,
        "content_slots": verify_content_slots(app),
        "scales_and_units": verify_scales_and_units(app),
        "gear_and_speed_renderers": verify_gear_and_speed_renderers(
            app, rcl_path, hdd1_manifest
        ),
        "can_loss_and_status": verify_can_loss_and_status(app),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, help="Write deterministic JSON report to path"
    )
    parser.add_argument(
        "--check", type=Path, help="Check generated report against existing JSON file"
    )
    args = parser.parse_args(argv)

    report = build_report(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(
                f"MISMATCH: generated report differs from {args.check}", file=sys.stderr
            )
            return 1
        print(f"OK: {args.check} matches ({sha256_bytes(rendered.encode('utf-8'))})")
    elif not args.output:
        sys.stdout.write(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

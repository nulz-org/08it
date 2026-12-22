"""Verify MGR_CAN occupancy/lifecycle, SYS_CNF PROM persistence, and VehicleType tails in X2J92044 APP.BIN."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_platform_contracts.common import (
    APP_BASE,
    DEFAULT_OUTPUT,
    MGR_CAN_COUNTER_VA,
    MGR_CAN_MAX_HANDLES,
    MGR_CAN_REGIST_DIAG_VA,
    MGR_CAN_REGIST_VA,
    MGR_CAN_TABLE_BASE_VA,
    OSM_PROM_ERASE_VA,
    OSM_PROM_FLASH_BASE_VA,
    OSM_PROM_MIRROR_TABLE_VA,
    OSM_PROM_RAM_BASE_VA,
    OSM_PROM_READ_ADDR_VA,
    OSM_PROM_TABLE_APP_VA,
    OSM_PROM_TABLE_BOT_OFF,
    OSM_PROM_WRITE_VA,
    ROOT,
    SCPU_MAX_RX_GROUPS,
    UI_STR_IDX_TABLE_VA,
    UI_STR_PTR_TABLE_VA,
    find_le32,
    load_registered_image,
    r16,
    r32,
    read_cstr,
    s8,
    s12,
    sha256_bytes,
    site_digest,
)
from tools._app_platform_contracts.mgr_can import build_mgr_can_occupancy
from tools._app_platform_contracts.prom_persistence import (
    build_sys_cnf_and_prom_persistence,
)
from tools._app_platform_contracts.vehicle_tails import (
    build_vehicle_type_tails,
    eval_vehicle_type_formatter,
    lookup_ui_string,
)

__all__ = [
    "APP_BASE",
    "DEFAULT_OUTPUT",
    "MGR_CAN_COUNTER_VA",
    "MGR_CAN_MAX_HANDLES",
    "MGR_CAN_REGIST_DIAG_VA",
    "MGR_CAN_REGIST_VA",
    "MGR_CAN_TABLE_BASE_VA",
    "OSM_PROM_ERASE_VA",
    "OSM_PROM_FLASH_BASE_VA",
    "OSM_PROM_MIRROR_TABLE_VA",
    "OSM_PROM_RAM_BASE_VA",
    "OSM_PROM_READ_ADDR_VA",
    "OSM_PROM_TABLE_APP_VA",
    "OSM_PROM_TABLE_BOT_OFF",
    "OSM_PROM_WRITE_VA",
    "ROOT",
    "SCPU_MAX_RX_GROUPS",
    "UI_STR_IDX_TABLE_VA",
    "UI_STR_PTR_TABLE_VA",
    "build_mgr_can_occupancy",
    "build_report",
    "build_sys_cnf_and_prom_persistence",
    "build_vehicle_type_tails",
    "eval_vehicle_type_formatter",
    "find_le32",
    "load_registered_image",
    "lookup_ui_string",
    "main",
    "r16",
    "r32",
    "read_cstr",
    "s8",
    "s12",
    "sha256_bytes",
    "site_digest",
]


def build_report() -> dict[str, Any]:
    app_entry, app = load_registered_image("x2j-app-x2j92044")
    bot_entry, bot = load_registered_image("x2e-bot-x2ed0001")
    return {
        "schema_version": 1,
        "inputs": {
            "x2j-app-x2j92044": {
                "size_bytes": app_entry["size_bytes"],
                "sha256": app_entry["sha256"],
                "base_va": f"0x{APP_BASE:08x}",
            },
            "x2e-bot-x2ed0001": {
                "size_bytes": bot_entry["size_bytes"],
                "sha256": bot_entry["sha256"],
            },
        },
        "mgr_can_occupancy": build_mgr_can_occupancy(app),
        "sys_cnf_and_prom_persistence": build_sys_cnf_and_prom_persistence(app, bot),
        "vehicle_type_tails": build_vehicle_type_tails(app),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    if args.check:
        if not args.output.exists():
            print(f"MISSING: {args.output}", file=sys.stderr)
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"DRIFT: {args.output}", file=sys.stderr)
            return 1
        print(
            f"PASS {args.output.relative_to(ROOT)} sha256={sha256_bytes(rendered.encode('utf-8'))}"
        )
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(
        f"WROTE {args.output.relative_to(ROOT)} ({len(rendered)} B) sha256={sha256_bytes(rendered.encode('utf-8'))}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

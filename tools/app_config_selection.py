"""Verify APP.BIN configuration-table selection and read-only console paths."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_config_selection.selector import (
    verify_cnftbl_files,
    verify_cnftbl_selector,
    verify_factory_override,
    verify_loader_contract,
    verify_selector_source,
)
from tools._app_config_selection.specs import (
    CNFTBL_SPECS,
    CONFIG_ITEM_COUNT,
    CONFIG_METADATA_BASE,
    SCHEMA_VERSION,
    SELECTOR_FUNCTION,
    SYS_CNF_AUTO_SELECT_READ,
    SYS_CNF_TABLE_LOAD,
    SYS_INFO_READ,
    CnfTableSpec,
    address_offset,
    byte_switch_targets,
    select_cnftbl_identifier,
    signed_u8,
    switch_case_target,
)
from tools._app_config_selection.tables import (
    verify_auto_select_read,
    verify_read_only_console_paths,
    verify_table_layout,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    load_manifest_record,
    read_u32,
    verify_input,
    write_report,
)

__all__ = [
    "CNFTBL_SPECS",
    "CONFIG_ITEM_COUNT",
    "CONFIG_METADATA_BASE",
    "SCHEMA_VERSION",
    "SELECTOR_FUNCTION",
    "SYS_CNF_AUTO_SELECT_READ",
    "SYS_CNF_TABLE_LOAD",
    "SYS_INFO_READ",
    "CnfTableSpec",
    "address_offset",
    "analyze_configuration_selection",
    "byte_switch_targets",
    "main",
    "parse_args",
    "select_cnftbl_identifier",
    "signed_u8",
    "switch_case_target",
    "verify_auto_select_read",
    "verify_cnftbl_files",
    "verify_cnftbl_selector",
    "verify_factory_override",
    "verify_loader_contract",
    "verify_read_only_console_paths",
    "verify_selector_source",
    "verify_table_layout",
]


def analyze_configuration_selection(
    app_path: Path,
    hdd1_root: Path,
    manifest_path: Path,
) -> dict[str, Any]:
    app_record = load_manifest_record(manifest_path, DEFAULT_MANIFEST_PATH)
    data, actual_sha256 = verify_input(app_path, app_record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    cnftbl_files = verify_cnftbl_files(hdd1_root, manifest_path)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": DEFAULT_MANIFEST_PATH,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "cnftbl_files": cnftbl_files,
        "cnftbl_selector": verify_cnftbl_selector(data, mapping),
        "factory_override": verify_factory_override(data, mapping),
        "loader_contract": verify_loader_contract(data, mapping),
        "table_layout": verify_table_layout(data, mapping),
        "auto_select_read": verify_auto_select_read(data, mapping),
        "read_only_console_paths": verify_read_only_console_paths(data, mapping),
        "interpretation_limits": [
            "This report proves static behavior only for the exact APP and CNFTBL hashes.",
            (
                "NaviType_Const selects a normal CONF08 file; it is distinct from "
                "the SYS_CNF Vehicle-body shape item."
            ),
            (
                "The normal CONF08 file feeds the DefaultTable path. The effective "
                "Vehicle type prefers a valid ConfigTable and falls back to DefaultTable."
            ),
            (
                "The selected file is transformed before table loading, so raw file "
                "offsets are not assigned item semantics in this report."
            ),
            (
                "Runtime table validity, current values, persistence, console access, "
                "and rollback remain unverified on hardware."
            ),
            "No configuration, storage medium, or target hardware was modified.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--hdd1-root",
        type=Path,
        required=True,
        help="disposable extracted HDD1 root containing X2J/CNFTBL",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing expected APP and CNFTBL hashes",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_configuration_selection(
            args.app,
            args.hdd1_root,
            args.manifest,
        )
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

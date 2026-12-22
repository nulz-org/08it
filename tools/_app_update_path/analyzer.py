"""Verify the native 08IT program-update and language-compatibility path."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    write_report,
)

from .constants import (
    APP_PACKAGE_PATH,
    APP_VERSION_OFFSET,
    SCHEMA_VERSION,
    VERSION_SIZE,
    ZZATTRIB_PATH,
)
from .models_package import (
    language_versions_compatible,
    trailing_checksum_observation,
)
from .primitives import (
    verify_file_identity,
    verify_language_stage_pointer,
    verify_region,
    verify_string,
    verify_task,
)
from .regions import REGIONS
from .tables_package import INSTALLED_FILES
from .tables_reboot import TASKS
from .tables_strings import STRING_SPECS
from .verify_bridges import verify_staged_update_contract
from .verify_dedicated_peripheral import verify_dedicated_peripheral_update_contract
from .verify_operator_load import verify_operator_program_load_contract
from .verify_package import (
    verify_app_release_contract,
    verify_loading_mode_contract,
    verify_package_metadata_contract,
    verify_program_disc_contract,
)
from .verify_pld_sequence import (
    verify_pld_component_sequence_contract,
    verify_pld_peripheral_contract,
)
from .verify_restart import verify_restart_contract
from .verify_transport import verify_transport_contract


def analyze_update_path(app_path: Path, manifest_path: Path) -> dict[str, Any]:
    if app_path.name != "APP.BIN" or app_path.parent.name != "APP":
        raise AppImageError("APP path must end with X2J/APP/APP.BIN")
    family_root = app_path.parent.parent
    if family_root.name != "X2J":
        raise AppImageError("APP path must belong to the X2J family directory")

    installed_data: dict[str, bytes] = {}
    installed_records: list[dict[str, Any]] = []
    for spec in INSTALLED_FILES:
        data, record = verify_file_identity(
            family_root / spec.relative_to_family,
            manifest_path,
            spec.logical_path,
        )
        installed_data[spec.logical_path] = data
        installed_records.append(record)

    app_data = installed_data[DEFAULT_MANIFEST_PATH]
    mapping = AddressMap(0x08002000, len(app_data))
    app_version = app_data[APP_VERSION_OFFSET : APP_VERSION_OFFSET + VERSION_SIZE]
    lang_version = installed_data["X2J/LANG/LANGVER.DAT"]
    try:
        app_version_text = app_version.decode("ascii")
        lang_version_text = lang_version.decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError("APP or LANG version is not ASCII") from error

    if app_version_text != "00000.**":
        raise AppImageError(
            f"unexpected APP language pattern at {hex_offset(APP_VERSION_OFFSET)}"
        )
    if lang_version_text != "00000.23":
        raise AppImageError("unexpected installed LANGVER.DAT value")

    app_backup_equal = (
        installed_data["X2J/APP/APP.BIN"] == installed_data["X2J/APP/APP.BAK"]
    )
    dsp_backup_equal = (
        installed_data["X2J/DSP/DSP.BIN"] == installed_data["X2J/DSP/DSP.BAK"]
    )
    if not app_backup_equal or not dsp_backup_equal:
        raise AppImageError(
            "installed active and backup code files are not byte-identical"
        )

    strings = [verify_string(app_data, mapping, spec) for spec in STRING_SPECS]
    strings_by_category: dict[str, list[dict[str, Any]]] = {}
    for record in strings:
        strings_by_category.setdefault(record["category"], []).append(record)

    tasks = [verify_task(app_data, mapping, spec) for spec in TASKS]
    regions = [verify_region(app_data, mapping, spec) for spec in REGIONS]
    package_metadata = verify_package_metadata_contract(app_data, mapping)
    app_release = verify_app_release_contract(
        app_data,
        mapping,
        strings_by_category["app_release"],
    )
    program_disc = verify_program_disc_contract(
        app_data,
        mapping,
        strings_by_category["program_disc"],
    )
    loading_mode = verify_loading_mode_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    staged_update = verify_staged_update_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    pld_component_sequence = verify_pld_component_sequence_contract(app_data, mapping)
    pld_peripheral = verify_pld_peripheral_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    dedicated_peripheral_update = verify_dedicated_peripheral_update_contract(
        app_data,
        mapping,
        strings_by_category,
    )
    operator_program_load = verify_operator_program_load_contract(
        app_data,
        mapping,
        strings_by_category["loading_recovery"],
    )
    restart = verify_restart_contract(app_data, mapping, strings_by_category)
    transport = verify_transport_contract(app_data, mapping, strings_by_category)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": installed_records[0],
        "mapping": {
            "byte_order": "little-endian",
            "base_address": hex32(mapping.base_address),
            "address_to_offset": "file_offset = address - base_address",
        },
        "installed_update_set": {
            "files": installed_records,
            "active_backup_relations": {
                "app_bin_equals_app_bak": app_backup_equal,
                "dsp_bin_equals_dsp_bak": dsp_backup_equal,
            },
        },
        "update_tasks": tasks,
        "package_probe": {
            "family": "X2J",
            "required_paths": [
                ZZATTRIB_PATH,
                APP_PACKAGE_PATH,
            ],
            "known_root": "/ZZPROG",
            "strings": strings_by_category["package_probe"],
            "diagnostic_media_strings": strings_by_category["diagnostic_media"],
            "boundary": (
                "DVD and legacy CF are named by the pldck comparison diagnostic. "
                "The DataVol map identifies them as slots 0 and 1, while native USB is slot 3. "
                "The diagnostic strings do not establish normal-loader acceptance."
            ),
        },
        "package_metadata_contract": package_metadata,
        "app_release_contract": app_release,
        "program_disc_contract": program_disc,
        "loading_mode_contract": loading_mode,
        "staged_update_contract": staged_update,
        "pld_component_sequence_contract": pld_component_sequence,
        "pld_peripheral_contract": pld_peripheral,
        "dedicated_peripheral_update_contract": dedicated_peripheral_update,
        "operator_program_load_contract": operator_program_load,
        "restart_contract": restart,
        "transport_contract": transport,
        "update_state_machine": {
            "language_stage_dispatch": verify_language_stage_pointer(app_data, mapping),
            "states": strings_by_category["state"],
            "staging_names": strings_by_category["staging_name"],
            "journal": strings_by_category["journal"],
            "loading_modes": strings_by_category["loading_mode"],
            "boundary": (
                "The staged-update contract recovers the exact successful APP, DSP, and XTP "
                "file sequence and the component-level journal schema. The PLD component "
                "contract recovers the exact main, FLASH, and NAVI sequences for modes 0 through "
                "5, including mandatory APP and skippable DSP/XTP source handling. The restart "
                "contract recovers the mode-1 completion-media owner and final APP transfer. The "
                "operator contract binds the stock DVD path to SYS_Load mode 1 and PLD mode 0. "
                "European BOT evidence recovers early APP selection and the common restart vector. "
                "The owned APP transfer to physical BOT offset 0x30 is exact, while target X2J "
                "BOT behavior at that offset remains unresolved."
            ),
        },
        "language_compatibility": {
            "app_pattern": {
                "file_offset": hex_offset(APP_VERSION_OFFSET),
                "value": app_version_text,
            },
            "installed_langver": {
                "path": "X2J/LANG/LANGVER.DAT",
                "value": lang_version_text,
            },
            "compatible": language_versions_compatible(app_version, lang_version),
            "algorithm": (
                "Compare exactly 8 positions. An asterisk in the installed APP pattern accepts "
                "any byte at that position; every other byte must match LANGVER.DAT exactly."
            ),
            "diagnostic_strings": strings_by_category["language"],
            "boundary": (
                "A matching LANGVER value passes this narrow check only. It does not establish "
                "regional APP, DSP, configuration, resource, or hardware compatibility."
            ),
        },
        "checksum_contract": {
            "algorithm": (
                "Accumulate little-endian 32-bit words with end-around carry over a descriptor-selected "
                "region excluding its final word. The final stored word is accepted when ordinary "
                "32-bit addition with that accumulated sum equals zero."
            ),
            "complete_file_observations": {
                "APP.BIN": trailing_checksum_observation(
                    installed_data["X2J/APP/APP.BIN"]
                ),
                "DSP.BIN": trailing_checksum_observation(
                    installed_data["X2J/DSP/DSP.BIN"]
                ),
            },
            "boundary": (
                "Both complete installed files satisfy this checksum contract. This is consistent with "
                "whole-file coverage but does not recover the component descriptors or their selected "
                "offsets and lengths."
            ),
        },
        "verified_regions": regions,
        "safety_boundary": [
            "No update package was executed.",
            "No optical or removable medium was written.",
            "No source image, physical disk, head unit, configuration, or vehicle was modified.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact X2J/APP/APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the installed update-set identities",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_update_path(args.app, args.manifest)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0

"""Owned-X2J comparison, top-level package report assembly, and CLI."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

from tools._firmware_package.app_identity import (
    app_family_token_inventory,
    verify_owned_x2j_additional_identity_semantics,
)
from tools._firmware_package.app_startup import parse_app
from tools._firmware_package.bot_cold_boot_usb import build_cold_boot_usb_loader
from tools._firmware_package.constants import SCHEMA_VERSION
from tools._firmware_package.handoff_builders import (
    build_boot_mode_establishment,
    build_candidate_family_startup_flash_commit,
)
from tools._firmware_package.iso import FirmwarePackageError, IsoAnalysis
from tools._firmware_package.iso_analysis import (
    analyze_iso,
    analyze_transport_zip,
    compare_iso_sets,
)
from tools._firmware_package.peripherals import parse_dsp
from tools._firmware_package.predicate_builder import (
    build_startup_predicate_establishment,
)
from tools._firmware_package.recovery_builders import (
    build_early_application_recovery,
    build_restart_handoff,
)
from tools.app_image import AppImageError, write_report
from tools.app_update_path import language_versions_compatible


@dataclass(frozen=True)
class PackageAnalysisInputs:
    nissan_loading_iso: Path
    update_zip: Path
    nested_iso: Path
    owned_root: Path
    manifest_path: Path
    staging_evidence_path: Path
    owned_bot_path: Path | None = None
    owned_nor_crc_map_path: Path | None = None


def load_manifest(path: Path) -> dict[str, dict[str, Any]]:
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read HDD1 manifest {path}: {error}"
        ) from error
    records = report.get("files")
    if not isinstance(records, list):
        raise FirmwarePackageError("HDD1 manifest is missing files")
    output = {
        record["path"]: record
        for record in records
        if isinstance(record, dict) and isinstance(record.get("path"), str)
    }
    if len(output) != len(records):
        raise FirmwarePackageError(
            "HDD1 manifest contains invalid or duplicate records"
        )
    return output


def verify_owned_file(
    root: Path, records: dict[str, dict[str, Any]], logical: str
) -> bytes:
    if logical not in records:
        raise FirmwarePackageError(f"owned manifest is missing {logical}")
    path = root / logical
    try:
        data = path.read_bytes()
    except OSError as error:
        raise FirmwarePackageError(f"cannot read owned file {path}: {error}") from error
    record = records[logical]
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != record["size_bytes"] or digest != record["sha256"]:
        raise FirmwarePackageError(f"owned file does not match manifest: {logical}")
    return data


def compare_with_owned(
    iso_sets: list[IsoAnalysis], owned_root: Path, manifest_path: Path
) -> dict[str, Any]:
    records = load_manifest(manifest_path)
    app_data = verify_owned_file(owned_root, records, "X2J/APP/APP.BIN")
    dsp_data = verify_owned_file(owned_root, records, "X2J/DSP/DSP.BIN")
    lang_data = verify_owned_file(owned_root, records, "X2J/LANG/LANGVER.DAT")
    owned_app = parse_app(app_data)
    try:
        owned_langver = lang_data.decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError("owned LANGVER.DAT is not ASCII") from error
    candidate_families = sorted(
        {family["family"] for iso in iso_sets for family in iso.report["families"]}
    )
    candidate_langvers = sorted(
        {
            family["language"]["version"]
            for iso in iso_sets
            for family in iso.report["families"]
        }
    )
    candidate_dsp_hashes = sorted(
        {
            family["dsp"]["sha256"]
            for iso in iso_sets
            for family in iso.report["families"]
        }
    )
    owned_dsp_hash = hashlib.sha256(dsp_data).hexdigest()
    owned_voice_root = owned_root / "X2J/LANG/VOICE"
    voice_directories = sorted(
        path.name for path in owned_voice_root.iterdir() if path.is_dir()
    )
    language_results = {
        value: language_versions_compatible(
            owned_app["language_pattern"].encode("ascii"), value.encode("ascii")
        )
        for value in candidate_langvers
    }
    x2e_counterparts = [
        {
            "image_id": iso.report["id"],
            "version": family["app"]["version"],
            "build_date": family["app"]["build_date"],
            "sha256": family["app"]["sha256"],
            "ui_language_markers": {
                marker: family["app"]["markers"][marker]["present"]
                for marker in ("Select Language", "English (km)", "English (mile)")
            },
            "x2j_family_rebase_projection": {
                key: family["app"]["x2j_family_rebase_projection"][key]
                for key in (
                    "source_family",
                    "target_family",
                    "input_sha256",
                    "source_token_inventory",
                    "family_token_replacement_count",
                    "identity_rebase_contract",
                    "excluded_token_count",
                    "excluded_token_categories",
                    "checksum_patch",
                    "output_sha256",
                    "verification",
                    "boundary",
                )
            },
        }
        for iso in iso_sets
        for family in iso.report["families"]
        if family["family"] == "X2E"
    ]
    owned_manifest_families = sorted(
        {
            logical.split("/", 1)[0]
            for logical in records
            if "/" in logical and re.fullmatch(r"[A-Z0-9]{3}", logical.split("/", 1)[0])
        }
    )
    owned_normalized_paths = {
        record["normalized_value"]
        for record in owned_app["family_bound_paths"]["unique_paths"]
    }
    owned_family_tokens = app_family_token_inventory(app_data, owned_app["family"])
    owned_identifier_records = [
        record
        for record in owned_family_tokens["records"]
        if record["category"] == "identifier"
    ]
    owned_additional_identity_semantics = (
        verify_owned_x2j_additional_identity_semantics(
            app_data,
            owned_identifier_records,
        )
    )
    transplant_candidates = []
    for iso in iso_sets:
        for family in iso.report["families"]:
            app = family["app"]
            paths = app["family_bound_paths"]
            candidate_normalized_paths = {
                record["normalized_value"] for record in paths["unique_paths"]
            }
            if app["family"] == owned_app["family"] or not paths["occurrence_count"]:
                raise FirmwarePackageError(
                    "unexpected non-foreign APP transplant candidate"
                )
            transplant_candidates.append(
                {
                    "image_id": iso.report["id"],
                    "family": app["family"],
                    "version": app["version"],
                    "sha256": app["sha256"],
                    "required_runtime_root": f"/{app['family']}",
                    "required_device_root": f"/dev1/{app['family']}",
                    "required_package_root": f"/ZZPROG/{app['family']}",
                    "family_present_on_owned_hdd": app["family"]
                    in owned_manifest_families,
                    "family_path_occurrence_count": paths["occurrence_count"],
                    "family_path_unique_count": paths["unique_path_count"],
                    "family_path_component_roots": paths["component_roots"],
                    "normalized_path_overlap": {
                        "shared_unique_count": len(
                            owned_normalized_paths & candidate_normalized_paths
                        ),
                        "candidate_only_unique_count": len(
                            candidate_normalized_paths - owned_normalized_paths
                        ),
                        "owned_only_unique_count": len(
                            owned_normalized_paths - candidate_normalized_paths
                        ),
                    },
                    "configuration_payload_file_count": family["configuration"][
                        "payload_file_count"
                    ],
                    "configuration_directory_empty": family["configuration"][
                        "package_directory_empty"
                    ],
                    "header_only_family_relabel_sufficient": False,
                }
            )
    return {
        "owned": {
            "app": {
                "path": "X2J/APP/APP.BIN",
                "size_bytes": len(app_data),
                "sha256": hashlib.sha256(app_data).hexdigest(),
                **owned_app,
            },
            "dsp": {
                "path": "X2J/DSP/DSP.BIN",
                "size_bytes": len(dsp_data),
                "sha256": owned_dsp_hash,
                **parse_dsp(dsp_data),
            },
            "language": {
                "version": owned_langver,
                "voice_directories": voice_directories,
            },
        },
        "candidate_families": candidate_families,
        "required_family": owned_app["family"],
        "required_family_present": owned_app["family"] in candidate_families,
        "candidate_language_versions": candidate_langvers,
        "candidate_language_versions_accepted_by_owned_app": language_results,
        "candidate_dsp_hashes": candidate_dsp_hashes,
        "candidate_dsp_is_byte_identical_to_owned": candidate_dsp_hashes
        == [owned_dsp_hash],
        "x2e_app_counterparts": x2e_counterparts,
        "european_app_transplant_boundary": {
            "owned_manifest_families": owned_manifest_families,
            "owned_runtime_family": owned_app["family"],
            "owned_family_bound_paths": {
                key: owned_app["family_bound_paths"][key]
                for key in (
                    "occurrence_count",
                    "unique_path_count",
                    "occurrence_category_counts",
                    "unique_category_counts",
                    "component_roots",
                    "normalized_unique_path_set_sha256",
                )
            },
            "owned_family_identity_inventory": {
                "identifier_count": len(owned_identifier_records),
                "identifier_records": owned_identifier_records,
                "additional_identifier_semantics": (
                    owned_additional_identity_semantics
                ),
                "comparison_to_x2e": (
                    "The owned X2J APP has twelve family-bearing identifiers, while each "
                    "exact X2E APP has seven. Three X2E runtime consumers have "
                    "byte-identical code counterparts in X2J. X2J additionally contains "
                    "an SRAM layout migration tag, an SRAM directory diagnostic label, "
                    "one MUM SYSTEM_AREA release copy, and two Bluetooth persistent-state "
                    "schema tags. None is an APP-family or hardware selector, but the SRAM "
                    "and Bluetooth persistence contracts remain relevant to migration."
                ),
            },
            "candidate_count": len(transplant_candidates),
            "candidates": transplant_candidates,
            "configuration_observation": (
                "Every exact European package branch has an empty CNFTBL directory while "
                "its APP contains family-bound CNFTBL paths. The discs therefore rely on "
                "configuration already installed under the matching European family root."
            ),
            "header_relabel_boundary": (
                "Changing only APP header family bytes at file offset 0x110 leaves every "
                "compiled /dev1/<family>, /ZZPROG/<family>, and /<family> path unchanged. "
                "A foreign APP is not a self-contained X2J replacement without verified "
                "path rebasing or a complete matching family filesystem tree."
            ),
        },
        "direct_install_boundary": (
            "The owned APP probes /ZZPROG/X2J. Neither candidate ISO contains X2J, so these "
            "exact discs do not provide the required package branch. Passing the language-version "
            "comparison or sharing DSP bytes does not make an X1E, X2E, or X3E APP compatible."
        ),
    }


def analyze_packages(inputs: PackageAnalysisInputs) -> dict[str, Any]:
    transport = analyze_transport_zip(inputs.update_zip, inputs.nested_iso)
    iso_sets = [
        analyze_iso("nissan-loading", inputs.nissan_loading_iso),
        analyze_iso("x2ec2001", inputs.nested_iso),
    ]
    owned_comparison = compare_with_owned(
        iso_sets, inputs.owned_root, inputs.manifest_path
    )
    owned_sha256 = owned_comparison["owned"]["app"]["sha256"]
    cold_boot_usb = build_cold_boot_usb_loader(
        iso_sets,
        owned_bot_path=inputs.owned_bot_path,
        nor_crc_map_path=inputs.owned_nor_crc_map_path,
    )
    if cold_boot_usb["owned_x2j_bot_verified"]:
        cold_boot_observation = (
            "All six European BOT images and the owned X2J90012 NOR Flash Bank 0 dump "
            "contain byte-identical cold-boot USB-to-HDD loader code: production "
            "boot_mode == 1 dispatches Normal mode!! -> usb_loading_orchestrator -> "
            "8-directory /x/<FAMILY>/... scan -> EAC-validated double write to "
            "APP.BIN and APP.BAK -> intentional halt loop when BOT/ and SKIN/ are absent."
        )
    else:
        cold_boot_observation = (
            "All six European BOT images contain byte-identical cold-boot USB-to-HDD "
            "loader code (owned X2J90012 Bank 0 not supplied): production "
            "boot_mode == 1 dispatches Normal mode!! -> usb_loading_orchestrator -> "
            "8-directory /x/<FAMILY>/... scan -> EAC-validated double write to "
            "APP.BIN and APP.BAK -> intentional halt loop when BOT/ and SKIN/ are absent."
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "transport": transport,
        "iso_sets": [item.report for item in iso_sets],
        "cross_iso_comparison": compare_iso_sets(iso_sets[0], iso_sets[1]),
        "owned_comparison": owned_comparison,
        "early_application_recovery": build_early_application_recovery(
            iso_sets,
            inputs.staging_evidence_path,
            owned_sha256,
        ),
        "restart_handoff": build_restart_handoff(
            iso_sets,
            inputs.staging_evidence_path,
            owned_sha256,
        ),
        "startup_predicate_establishment": build_startup_predicate_establishment(
            iso_sets,
            inputs.staging_evidence_path,
            owned_sha256,
        ),
        "boot_mode_establishment": build_boot_mode_establishment(
            iso_sets,
            inputs.staging_evidence_path,
            owned_sha256,
        ),
        "cold_boot_usb_loader": cold_boot_usb,
        "candidate_family_startup_flash_commit": (
            build_candidate_family_startup_flash_commit(
                iso_sets,
                owned_comparison,
                inputs.staging_evidence_path,
            )
        ),
        "observations": [
            (
                "Both images are runtime-readable ISO 9660 program discs without an "
                "El Torito boot record."
            ),
            (
                "Every acquired family uses an eight-byte all-zero ZZATTRIB.DAT and "
                "LANGVER.DAT 00000.54."
            ),
            "DSP, ECU, language, and splash payloads are byte-identical between the two images.",
            (
                "Every acquired family contains the same checksum-valid SUB_CPU and DVD_MEC "
                "common containers and the same two-record BTFW container. The remaining "
                "audio, display, and DTV peripheral source directories are empty."
            ),
            "The APP, BOT, and six SKIN/IMAGE cluster files per family distinguish the images.",
            (
                "Every BOT stores its three-byte directory family at loader comparison offset "
                "0x110dc."
            ),
            (
                "All six BOT images contain byte-identical reviewed APP selection and "
                "post-load normalization code."
            ),
            (
                "All six BOT images contain byte-identical reviewed restart vectors at offset "
                "0x30, BOOT-marker consumers, and internal reset primitives."
            ),
            (
                "The five reviewed APP persistence routines are byte-identical to their "
                "counterparts in all six BOT images at a single address delta. The predicate "
                "writer that no reachable APP code calls is called by the BOT component loader "
                "after the SKIN stage and after the BOT copy, and by the reviewed BOT reset path."
            ),
            (
                "Those three call sites are the complete reference set of the predicate writer in "
                "every acquired loader image: two aligned words hold its address, three pool loads "
                "resolve them into r1, each load is followed by an indirect call, and no direct "
                "branch reaches it. No acquired European loader sets the predicate outside USB "
                "component staging."
            ),
            (
                "The owned APP and all six BOT images link the same boot-mode module and system "
                "initializer at their own constant address deltas, decode the same external "
                "register once per start, and keep the result in program-local words. No loader "
                "image references an application boot-mode address, and the only loader reference "
                "to the boot-mode setter is a debug console command."
            ),
            cold_boot_observation,
            (
                "The owned APP mode-1 completion handler reboots on DVD media payload 0x10 and "
                "requests eject on payload 0x20; its separate direct auto-eject condition recognizes "
                "the synthetic SAFE recovery marker 0x3030 rather than a package field."
            ),
            (
                "All six European APP images contain direct MFD, Nismo, lap-log, and "
                "English UI markers."
            ),
            (
                "All six European APP images and the owned X2J APP contain byte-identical "
                "reviewed startup BOOT and SPLASH flash-commit code. Each European APP "
                "binds that code to its own family under /dev1."
            ),
            (
                "The exact X2E-to-X2J APP projections rebase seven header, build, and runtime "
                "identity tokens in addition to filesystem tokens. Three shared identity "
                "consumer functions are byte-identical to owned X2J code; X2J retains five "
                "additional family-bearing identifiers without X2E counterparts."
            ),
        ],
        "safety_boundary": [
            "The images and ZIP were read only.",
            "No optical or removable medium was written.",
            "No package was executed and no target hardware was changed.",
            "Binary identity and static markers do not establish cross-destination compatibility.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Inventory exact 08IT program-disc images and compare them with owned X2J."
        )
    )
    parser.add_argument("nissan_loading_iso", type=Path)
    parser.add_argument("update_zip", type=Path)
    parser.add_argument("nested_iso", type=Path)
    parser.add_argument("--owned-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--app-update-evidence", type=Path, required=True)
    parser.add_argument("--owned-bot", type=Path, help="owned X2J90012 Bank 0 dump")
    parser.add_argument(
        "--owned-nor-crc-map",
        type=Path,
        help="JSON per-sector CRC-32 map for owned X2J90012 NOR Flash",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_packages(
            PackageAnalysisInputs(
                nissan_loading_iso=args.nissan_loading_iso,
                update_zip=args.update_zip,
                nested_iso=args.nested_iso,
                owned_root=args.owned_root,
                manifest_path=args.manifest,
                staging_evidence_path=args.app_update_evidence,
                owned_bot_path=args.owned_bot,
                owned_nor_crc_map_path=args.owned_nor_crc_map,
            )
        )
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except (FirmwarePackageError, AppImageError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0

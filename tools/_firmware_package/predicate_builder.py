"""Startup-predicate establishment builder and shared APP/BOT region check."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

from tools._firmware_package.bot_constants import (
    APP_TO_BOT_SHARED_PERSISTENCE_DELTA,
    APP_TO_BOT_SHARED_PERSISTENCE_REGIONS,
)
from tools._firmware_package.iso import FirmwarePackageError, IsoAnalysis
from tools._firmware_package.recovery_builders import load_bound_app_evidence

if TYPE_CHECKING:
    from pathlib import Path


def verify_shared_app_bot_regions(
    pairs: tuple[tuple[str, str], ...],
    app_regions: dict[str, dict[str, Any]],
    bot_regions: dict[str, dict[str, Any]],
    expected_delta: int,
    label: str,
) -> list[dict[str, Any]]:
    region_pairs = []
    for app_id, bot_id in pairs:
        app_region = app_regions.get(app_id)
        bot_region = bot_regions.get(bot_id)
        if app_region is None or bot_region is None:
            raise FirmwarePackageError(
                f"shared {label} region {app_id} has no reviewed counterpart"
            )
        if (
            app_region["sha256"] != bot_region["sha256"]
            or app_region["size_bytes"] != bot_region["size_bytes"]
        ):
            raise FirmwarePackageError(
                f"shared {label} region {app_id} differs between APP and BOT"
            )
        delta = int(app_region["address"], 16) - int(bot_region["runtime_address"], 16)
        if delta != expected_delta:
            raise FirmwarePackageError(
                f"shared {label} region {app_id} uses address delta 0x{delta:08x}"
            )
        region_pairs.append(
            {
                "app_id": app_id,
                "app_address": app_region["address"],
                "bot_id": bot_id,
                "bot_address": bot_region["runtime_address"],
                "size_bytes": bot_region["size_bytes"],
                "sha256": bot_region["sha256"],
            }
        )
    return region_pairs


def _collect_predicate_bots(
    iso_sets: list[IsoAnalysis],
) -> tuple[
    list[dict[str, Any]],
    dict[str, Any],
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    bots = []
    reference: dict[str, Any] | None = None
    reference_loading: dict[str, Any] | None = None
    family_staging = []
    version_local_variants: dict[str, dict[str, Any]] = {}
    shared_keys = (
        "address_model",
        "reviewed_regions",
        "verified_literals",
        "verified_field_literals",
        "sram_system_block",
        "backup_region_table",
        "startup_predicate",
        "reset_path",
        "scope_boundary",
    )
    family_local_keys = ("family_token", "family_root", "stages")
    for iso in iso_sets:
        for family in iso.report["families"]:
            predicate = family["bot"].get("startup_predicate")
            if not isinstance(predicate, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks predicate evidence"
                )
            shared = {key: predicate[key] for key in shared_keys}
            loading = {
                key: value
                for key, value in predicate["usb_loading"].items()
                if key not in family_local_keys
            }
            if reference is None:
                reference = shared
                reference_loading = loading
            elif shared != reference or loading != reference_loading:
                raise FirmwarePackageError(
                    "European BOT startup predicate code is not identical"
                )
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                }
            )
            family_staging.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "family_token": predicate["usb_loading"]["family_token"],
                    "family_root": predicate["usb_loading"]["family_root"],
                    "stages": predicate["usb_loading"]["stages"],
                }
            )
            variant_key = json.dumps(
                predicate["version_local_addresses"], sort_keys=True
            )
            version_local_variants.setdefault(
                variant_key,
                {"addresses": predicate["version_local_addresses"], "bots": []},
            )["bots"].append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                }
            )

    if len(bots) != 6 or reference is None or reference_loading is None:
        raise FirmwarePackageError(
            f"expected six European BOT predicate inputs, found {len(bots)}"
        )
    return (
        bots,
        reference,
        reference_loading,
        family_staging,
        list(version_local_variants.values()),
    )


def _verify_predicate_sources_match(
    app_predicate: dict[str, Any],
    app_block: dict[str, Any],
    app_table: dict[str, Any],
    reference: dict[str, Any],
) -> None:
    app_sources = {source["id"]: source for source in app_predicate["sources"]}
    app_flag = app_sources.get("sram_system_block_flag")
    app_word = app_sources.get("backup_region_zero_word")
    if app_flag is None or app_word is None:
        raise FirmwarePackageError(
            "APP predicate evidence lacks its persistent sources"
        )
    bot_predicate = reference["startup_predicate"]
    bot_block = reference["sram_system_block"]
    bot_table = reference["backup_region_table"]
    checks = (
        (
            app_flag["field_offset"],
            bot_predicate["field_offset"],
            "APP and BOT predicate field offsets differ",
        ),
        (
            app_word["region_key"],
            bot_predicate["backup_region_key"],
            "APP and BOT predicate region keys differ",
        ),
        (
            app_word["region_address"],
            bot_table["window_base"],
            "APP and BOT backup region windows differ",
        ),
        (
            app_table["window_limit"],
            bot_table["window_limit"],
            "APP and BOT backup region limits differ",
        ),
        (
            app_table["record_bytes"],
            bot_table["record_bytes"],
            "APP and BOT backup region records differ",
        ),
        (
            app_block["signature"],
            bot_block["signature"],
            "APP and BOT SRAM system-block signatures differ",
        ),
        (
            app_block["requested_bytes"],
            bot_block["requested_bytes"],
            "APP and BOT SRAM system-block requests differ",
        ),
        (
            app_block["resource_id"],
            bot_block["resource_id"],
            "APP and BOT SRAM system-block resources differ",
        ),
    )
    for app_value, bot_value, message in checks:
        if app_value != bot_value:
            raise FirmwarePackageError(message)


def build_startup_predicate_establishment(
    iso_sets: list[IsoAnalysis],
    app_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    raw, app_report = load_bound_app_evidence(
        app_evidence_path, owned_app_sha256, "predicate"
    )
    try:
        app_stage = app_report["transport_contract"]["usb_named_boot_stage"]
        app_establishment = app_stage["entry_condition_establishment"]
        app_predicate = app_establishment["runtime_predicate"]
        app_block = app_predicate["sram_system_block"]
        app_table = app_predicate["backup_region_table"]
        app_regions = {
            region["id"]: region
            for region in app_report["verified_regions"]
            if isinstance(region, dict) and "id" in region
        }
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP predicate evidence is incomplete") from error
    if app_predicate.get("established_by_reachable_app_code") is not False:
        raise FirmwarePackageError(
            "APP predicate evidence reports a reachable APP writer"
        )

    bots, reference, reference_loading, family_staging, version_local_variants = (
        _collect_predicate_bots(iso_sets)
    )
    bot_regions = {region["id"]: region for region in reference["reviewed_regions"]}
    region_pairs = verify_shared_app_bot_regions(
        APP_TO_BOT_SHARED_PERSISTENCE_REGIONS,
        app_regions,
        bot_regions,
        APP_TO_BOT_SHARED_PERSISTENCE_DELTA,
        "persistence",
    )
    _verify_predicate_sources_match(app_predicate, app_block, app_table, reference)
    bot_predicate = reference["startup_predicate"]

    return {
        "owned_app": {
            "sha256": owned_app_sha256,
            "evidence_path": app_evidence_path.name,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "predicate_handler_address": app_predicate["handler_address"],
            "predicate_setter_address": app_predicate["setter_address"],
            "sole_consumer_address": app_predicate["sole_consumer_address"],
            "required_value": app_predicate["required_value"],
            "sources": app_predicate["sources"],
            "established_by_reachable_app_code": False,
            "restart_conclusion": app_establishment["restart_conclusion"],
        },
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "address_model": reference["address_model"],
        "reviewed_regions": reference["reviewed_regions"],
        "verified_literals": reference["verified_literals"],
        "verified_field_literals": reference["verified_field_literals"],
        "sram_system_block": reference["sram_system_block"],
        "backup_region_table": reference["backup_region_table"],
        "startup_predicate": bot_predicate,
        "usb_loading": reference_loading,
        "family_staging": family_staging,
        "version_local_variants": version_local_variants,
        "shared_object_code": {
            "region_pairs": region_pairs,
            "app_to_bot_address_delta": f"0x{APP_TO_BOT_SHARED_PERSISTENCE_DELTA:08x}",
            "identical_bytes": True,
            "constant_delta": True,
        },
        "writer_reachability": bot_predicate["writer_reachability"],
        "conclusion": (
            "The five reviewed persistence routines of the owned X2J APP are byte-identical "
            "to their counterparts in all six acquired European BOT images and keep a single "
            "address delta, so both programs link the same compiled object. The routine that "
            "has no reference inside the APP is called from BOT code: the USB component "
            "loader requests the set value after the SKIN stage and after the BOT copy, and "
            "the reviewed reset path requests the clear value. The predicate that selects the "
            "APP startup flash stage is therefore written by the loader rather than by the "
            "application."
        ),
        "reference_completeness": (
            "Each acquired loader image holds the writer address in exactly two aligned "
            "words, resolves them through exactly three 32-bit pool loads into r1, follows "
            "every load with an indirect call, and contains no direct branch within SH-4 "
            "displacement reach of the writer. The three reachable call sites are the two "
            "USB staging commits and the reset-path clear, so no acquired European loader "
            "sets the predicate outside USB component staging."
        ),
        "target_boundary": (
            "All predicate writers observed here belong to European X1E, X2E, and X3E loader "
            "images. No X2J BOT image has been acquired, so the same behavior on the owned "
            "unit is not established, and the persistent SRAM and backup-window contents of "
            "that unit remain unread."
        ),
    }

"""Boot-mode establishment and candidate-family startup flash-commit builders."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any

from tools._firmware_package.bot_constants import (
    APP_TO_BOT_SHARED_BOOT_MODE_DELTA,
    APP_TO_BOT_SHARED_BOOT_MODE_REGIONS,
    APP_TO_BOT_SHARED_SYSTEM_INIT_DELTA,
    APP_TO_BOT_SHARED_SYSTEM_INIT_REGIONS,
    BOT_BOOT_MODE_REMOVABLE_TEST_MODE,
)
from tools._firmware_package.iso import FirmwarePackageError, IsoAnalysis
from tools._firmware_package.predicate_builder import verify_shared_app_bot_regions
from tools._firmware_package.recovery_builders import load_bound_app_evidence

if TYPE_CHECKING:
    from pathlib import Path


def _collect_boot_mode_bots(
    iso_sets: list[IsoAnalysis],
) -> tuple[
    list[dict[str, Any]],
    dict[str, Any],
    dict[str, Any],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    shared_keys = (
        "address_model",
        "reviewed_regions",
        "verified_literals",
        "source_register",
        "selector_map",
        "loader_state",
        "system_initializer",
        "application_state_addresses",
        "references_application_boot_mode_state",
        "scope_boundary",
    )
    bots = []
    reference: dict[str, Any] | None = None
    reference_setter: dict[str, Any] | None = None
    family_sources = []
    version_local_variants: dict[str, dict[str, Any]] = {}
    for iso in iso_sets:
        for family in iso.report["families"]:
            boot_mode = family["bot"].get("boot_mode")
            if not isinstance(boot_mode, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks boot-mode evidence"
                )
            shared = {key: boot_mode[key] for key in shared_keys}
            setter = {
                key: value
                for key, value in boot_mode["loader_setter_reference"].items()
                if key != "command_table_slot"
            }
            if reference is None:
                reference = shared
                reference_setter = setter
            elif shared != reference or setter != reference_setter:
                raise FirmwarePackageError(
                    "European BOT boot-mode code is not identical"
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
            family_sources.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "removable_source": boot_mode["removable_source_selection"][
                        "removable_source"
                    ],
                    "device_source": boot_mode["removable_source_selection"][
                        "device_source"
                    ],
                }
            )
            variant_key = boot_mode["loader_setter_reference"]["command_table_slot"]
            version_local_variants.setdefault(
                variant_key,
                {"command_table_slot": variant_key, "bots": []},
            )["bots"].append({"image_id": iso.report["id"], "family": family["family"]})

    if len(bots) != 6 or reference is None or reference_setter is None:
        raise FirmwarePackageError(
            f"expected six European BOT boot-mode inputs, found {len(bots)}"
        )
    return (
        bots,
        reference,
        reference_setter,
        family_sources,
        list(version_local_variants.values()),
    )


def _verify_boot_mode_contract(
    app_boot_mode: dict[str, Any],
    reference: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    bot_register = reference["source_register"]
    register_checks = (
        (
            app_boot_mode["source_register_address"],
            bot_register["address"],
            "APP and BOT boot-mode registers differ",
        ),
        (
            app_boot_mode["source_register_width_bits"],
            bot_register["width_bits"],
            "APP and BOT boot-mode register widths differ",
        ),
        (
            app_boot_mode["selector_mask"],
            bot_register["selector_mask"],
            "APP and BOT boot-mode selector masks differ",
        ),
        (
            app_boot_mode["selector_for_required_mode"],
            bot_register["selector_for_mode_one"],
            "APP and BOT boot-mode selectors for mode 1 differ",
        ),
        (
            app_boot_mode["required_register_bits_set"],
            bot_register["required_register_bits_set"],
            "APP and BOT boot-mode register bits differ",
        ),
    )
    for app_value, bot_value, message in register_checks:
        if app_value != bot_value:
            raise FirmwarePackageError(message)

    bot_state = reference["loader_state"]
    if (
        app_boot_mode["decode_runs_once_per_start"] is not True
        or bot_state["decode_runs_once_per_start"] is not True
    ):
        raise FirmwarePackageError("boot-mode decoding is not reported as one-shot")
    application_addresses = {
        "state_address": app_boot_mode["state_address"],
        "one_shot_guard_address": app_boot_mode["one_shot_guard_address"],
        "selector_state_address": app_boot_mode["selector_state_address"],
        "code_state_address": app_boot_mode["code_state_address"],
    }
    loader_addresses = {key: bot_state[key] for key in application_addresses}
    if set(application_addresses.values()) & set(loader_addresses.values()):
        raise FirmwarePackageError("APP and BOT boot-mode state addresses overlap")
    observed_absent = {
        record["address"] for record in reference["application_state_addresses"]
    }
    if set(application_addresses.values()) != observed_absent:
        raise FirmwarePackageError(
            "BOT evidence does not cover every application boot-mode address"
        )
    return application_addresses, loader_addresses


def build_boot_mode_establishment(
    iso_sets: list[IsoAnalysis],
    app_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    raw, app_report = load_bound_app_evidence(
        app_evidence_path, owned_app_sha256, "boot-mode"
    )
    try:
        app_stage = app_report["transport_contract"]["usb_named_boot_stage"]
        app_establishment = app_stage["entry_condition_establishment"]
        app_boot_mode = app_establishment["boot_mode"]
        app_writers = {
            writer["id"]: writer
            for writer in app_establishment["unreferenced_state_writers"]
        }
        app_regions = {
            region["id"]: region
            for region in app_report["verified_regions"]
            if isinstance(region, dict) and "id" in region
        }
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP boot-mode evidence is incomplete") from error
    if app_boot_mode.get("established_by_reachable_app_code") is not False:
        raise FirmwarePackageError(
            "APP boot-mode evidence reports a reachable APP writer"
        )
    app_setter = app_writers.get("boot_mode_setter")
    if app_setter is None or app_setter.get("reachable_in_image") is not False:
        raise FirmwarePackageError(
            "APP boot-mode setter is not reported as unreferenced"
        )

    bots, reference, reference_setter, family_sources, version_local_variants = (
        _collect_boot_mode_bots(iso_sets)
    )
    application_addresses, loader_addresses = _verify_boot_mode_contract(
        app_boot_mode, reference
    )

    bot_regions = {region["id"]: region for region in reference["reviewed_regions"]}
    shared_modules = [
        {
            "id": label,
            "region_pairs": verify_shared_app_bot_regions(
                pairs, app_regions, bot_regions, delta, "boot-mode"
            ),
            "app_to_bot_address_delta": f"0x{delta:08x}",
            "identical_bytes": True,
            "constant_delta": True,
        }
        for label, pairs, delta in (
            (
                "boot_mode",
                APP_TO_BOT_SHARED_BOOT_MODE_REGIONS,
                APP_TO_BOT_SHARED_BOOT_MODE_DELTA,
            ),
            (
                "system_initializer",
                APP_TO_BOT_SHARED_SYSTEM_INIT_REGIONS,
                APP_TO_BOT_SHARED_SYSTEM_INIT_DELTA,
            ),
        )
    ]

    return {
        "owned_app": {
            "sha256": owned_app_sha256,
            "evidence_path": app_evidence_path.name,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "decoder_address": app_boot_mode["decoder_address"],
            "getter_address": app_boot_mode["getter_address"],
            "setter_address": app_setter["address"],
            "setter_reference_count": app_setter["literal_pool_reference_count"],
            "setter_reachable_in_image": False,
            "state_addresses": application_addresses,
            "required_mode": 1,
            "established_by_reachable_app_code": False,
            "restart_conclusion": app_establishment["restart_conclusion"],
        },
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "address_model": reference["address_model"],
        "reviewed_regions": reference["reviewed_regions"],
        "verified_literals": reference["verified_literals"],
        "source_register": reference["source_register"],
        "selector_map": reference["selector_map"],
        "program_local_state": {
            "application": application_addresses,
            "loader": loader_addresses,
            "shared_addresses": [],
        },
        "shared_object_code": shared_modules,
        "loader_setter_reference": reference_setter,
        "removable_source_selection": {
            "selector_address": "0x000307d8",
            "test_mode": BOT_BOOT_MODE_REMOVABLE_TEST_MODE,
            "rule": (
                "Loader mode 5 resolves the removable program-disc skin source, and every "
                "other mode resolves the installed /dev1 source."
            ),
        },
        "family_sources": family_sources,
        "version_local_variants": version_local_variants,
        "conclusion": (
            "The owned X2J APP and all six acquired European BOT images link the same "
            "compiled boot-mode module and the same system initializer, each at its own "
            "constant address delta. Both decode external register 0xb80f0022 once per start "
            "through the same inverted three-bit selector and the same eight-mode map, and "
            "each stores the result in its own program-local word. No acquired loader image "
            "references an application boot-mode address. The application setter has no "
            "reference at all, and the loader setter has exactly one: a debug console command "
            "that writes the loader-private word. Boot mode 1 in the application is therefore "
            "established only by the external register at application start, so a package "
            "pass, a restart, or loader activity cannot enter the startup flash stage on its "
            "own."
        ),
        "target_boundary": (
            "All boot-mode code observed here belongs to the owned X2J APP and to European "
            "X1E, X2E, and X3E loader images. No X2J BOT image has been acquired, the "
            "external register state of the owned unit has not been read, and the physical "
            "source of register bits 3 to 5 is not established."
        ),
    }


def _collect_acquired_startup_flash_apps(
    iso_sets: list[IsoAnalysis],
    owned_loader: dict[str, Any],
) -> list[dict[str, Any]]:
    acquired_apps = []
    for iso in iso_sets:
        for family_record in iso.report["families"]:
            app = family_record["app"]
            bot = family_record["bot"]
            loader = app.get("startup_flash_commit")
            if not isinstance(loader, dict):
                raise FirmwarePackageError(
                    f"APP {iso.report['id']} {family_record['family']} lacks "
                    "startup flash commit evidence"
                )
            if (
                app["family"] != bot["loading_mode_family_probe"]["value"]
                or app["family"] != family_record["family"]
            ):
                raise FirmwarePackageError(
                    "APP and BOT candidate families do not match"
                )
            if loader["code_identity"] != owned_loader["code_identity"]:
                raise FirmwarePackageError(
                    "European APP startup flash code is not identical to owned X2J"
                )
            expected_paths = [
                f"/dev1/{family_record['family']}/BOT/",
                f"/dev1/{family_record['family']}/SKIN/SPLASH/",
            ]
            if [record["path"] for record in loader["source_paths"]] != expected_paths:
                raise FirmwarePackageError(
                    "European APP startup flash paths do not match its family"
                )
            acquired_apps.append(
                {
                    "image_id": iso.report["id"],
                    "family": family_record["family"],
                    "path": app["path"],
                    "version": app["version"],
                    "sha256": app["sha256"],
                    "paired_bot_version": bot["version"],
                    "source_paths": loader["source_paths"],
                    "call_chain": loader["call_chain"],
                    "entry_conditions": loader["entry_conditions"],
                }
            )
    if len(acquired_apps) != 6:
        raise FirmwarePackageError(
            f"expected six European APP startup flash inputs, found {len(acquired_apps)}"
        )
    return acquired_apps


def build_candidate_family_startup_flash_commit(
    iso_sets: list[IsoAnalysis],
    owned_comparison: dict[str, Any],
    app_evidence_path: Path,
) -> dict[str, Any]:
    owned_app = owned_comparison["owned"]["app"]
    raw, app_report = load_bound_app_evidence(
        app_evidence_path, owned_app["sha256"], "startup flash"
    )
    owned_loader = owned_app.get("startup_flash_commit")
    if not isinstance(owned_loader, dict):
        raise FirmwarePackageError("owned APP lacks startup flash commit evidence")
    try:
        semantic_contract = app_report["transport_contract"]["usb_named_boot_stage"]
        flash_bridge = app_report["staged_update_contract"][
            "flash_source_to_destination_bridge"
        ]
        app_regions = {
            region["id"]: region for region in app_report["verified_regions"]
        }
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError(
            "APP startup flash semantic evidence is incomplete"
        ) from error

    expected_owned_paths = [record["path"] for record in owned_loader["source_paths"]]
    if semantic_contract.get("source_paths") != expected_owned_paths:
        raise FirmwarePackageError(
            "owned APP startup flash source-path evidence disagrees"
        )
    if (
        semantic_contract.get("early_dispatch_address")
        != owned_loader["call_chain"]["early_dispatch_address"]
        or semantic_contract.get("handler_address")
        != owned_loader["call_chain"]["handler_address"]
    ):
        raise FirmwarePackageError("owned APP startup flash entry addresses disagree")
    for region in owned_loader["code_identity"]["regions"]:
        if region["id"] == "boot_stage_splash_loader":
            continue
        app_region = app_regions.get(region["id"])
        if app_region is None or any(
            app_region.get(field) != region[field] for field in ("size_bytes", "sha256")
        ):
            raise FirmwarePackageError(
                f"owned APP startup flash region evidence disagrees: {region['id']}"
            )

    acquired_apps = _collect_acquired_startup_flash_apps(iso_sets, owned_loader)

    candidate_observation = flash_bridge["cross_family_same_pass_observation"]
    candidate_targets = candidate_observation["candidate_targets"]
    if candidate_targets != [
        "/{candidate_bot_family}/SKIN",
        "/{candidate_bot_family}/BOT/BOT.BIN",
    ]:
        raise FirmwarePackageError("candidate-family flash bridge paths are stale")

    return {
        "owned_reference": {
            "family": owned_app["family"],
            "version": owned_app["version"],
            "sha256": owned_app["sha256"],
            "app_evidence_path": app_evidence_path.name,
            "app_evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "source_paths": owned_loader["source_paths"],
            "call_chain": owned_loader["call_chain"],
        },
        "acquired_app_count": len(acquired_apps),
        "acquired_apps": acquired_apps,
        "identical_reviewed_code_across_owned_and_acquired_apps": True,
        "shared_code_identity": owned_loader["code_identity"],
        "semantic_reference": {
            "compiled_loader_name": semantic_contract["compiled_loader_name"],
            "entry_conditions": semantic_contract["entry_conditions"],
            "maximum_boot_payload_bytes": semantic_contract[
                "maximum_boot_payload_bytes"
            ],
            "destination": semantic_contract["destination"],
            "staging_cleanup": semantic_contract["staging_cleanup"],
            "classification": semantic_contract["classification"],
        },
        "candidate_family_path_alignment": {
            "storage_selector": 1,
            "mode_2_candidate_targets": candidate_targets,
            "startup_source_templates": [
                "/dev1/{running_app_family}/BOT/",
                "/dev1/{running_app_family}/SKIN/SPLASH/",
            ],
            "paired_app_and_bot_family_match_on_all_acquired_branches": True,
            "direct_observation": (
                "Mode 2 places BOT.BIN and the SKIN tree below storage selector 1 under "
                "the candidate BOT family. Every paired European APP compiles the same "
                "family into its /dev1 BOT and SKIN/SPLASH startup paths. Once that APP "
                "is running and the three entry conditions pass, the startup stage "
                "consumes the candidate-family BOT and SPLASH staging data."
            ),
        },
        "resolved_handoff": {
            "candidate_family_startup_consumer_identified": True,
            "candidate_splash_consumer_identified": True,
            "conditional_on_new_family_app_execution": True,
            "required_entry_conditions": owned_loader["entry_conditions"],
        },
        "remaining_boundary": (
            "The exact code and family-relative path alignment identify the missing "
            "candidate-family startup consumer. A restarted APP establishes execution "
            "mode 2 by itself, while boot mode 1 comes from external register bits and "
            "the runtime predicate comes from two persistent locations that no reachable "
            "code in the reviewed image writes. Automatic entry after an ordinary "
            "package restart is therefore not established, and European component and "
            "hardware compatibility remain open."
        ),
    }

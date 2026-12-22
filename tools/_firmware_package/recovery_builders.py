"""Early application recovery and restart-handoff evidence builders."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

from tools._firmware_package.iso import FirmwarePackageError, IsoAnalysis
from tools.app_update_path import SCHEMA_VERSION as APP_UPDATE_SCHEMA_VERSION
from tools.app_update_path import simulate_staged_file_transitions

if TYPE_CHECKING:
    from pathlib import Path


def load_bound_app_evidence(
    path: Path,
    expected_app_sha256: str,
    label: str,
) -> tuple[bytes, dict[str, Any]]:
    try:
        raw = path.read_bytes()
        report = json.loads(raw)
    except (OSError, json.JSONDecodeError) as error:
        raise FirmwarePackageError(
            f"cannot read APP {label} evidence {path}: {error}"
        ) from error
    if report.get("schema_version") != APP_UPDATE_SCHEMA_VERSION:
        raise FirmwarePackageError(f"unexpected APP {label} evidence schema")
    input_record = report.get("input")
    if (
        not isinstance(input_record, dict)
        or input_record.get("sha256") != expected_app_sha256
    ):
        raise FirmwarePackageError(f"APP {label} evidence does not bind the owned APP")
    return raw, report


def recover_staged_application(files: dict[str, str]) -> dict[str, Any]:
    unexpected = set(files) - {"active", "temporary", "backup"}
    if unexpected:
        raise FirmwarePackageError(
            f"unexpected staged application roles: {sorted(unexpected)}"
        )
    for role in ("active", "temporary", "backup"):
        value = files.get(role)
        if value is None:
            continue
        if value not in {"installed", "candidate"}:
            raise FirmwarePackageError(
                f"unexpected staged application version for {role}: {value}"
            )
        return {
            "selected_role": role,
            "selected_file": {
                "active": "APP.BIN",
                "temporary": "APP.TMP",
                "backup": "APP.BAK",
            }[role],
            "selected_version": value,
            "normalized_files": {
                "active": value,
                "backup": value,
            },
        }
    raise FirmwarePackageError("no staged application file is selectable")


def load_staging_evidence(
    path: Path,
    expected_app_sha256: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    raw, report = load_bound_app_evidence(path, expected_app_sha256, "staging")
    try:
        states = report["staged_update_contract"]["interruption_model"]["states"]
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError(
            "APP staging evidence is missing interruption states"
        ) from error
    expected_states = simulate_staged_file_transitions()
    if states != expected_states:
        raise FirmwarePackageError("APP staging evidence interruption states are stale")
    return (
        {
            "path": path.name,
            "size_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "schema_version": report["schema_version"],
            "source_app_sha256": expected_app_sha256,
        },
        states,
    )


def build_early_application_recovery(
    iso_sets: list[IsoAnalysis],
    staging_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    bots = []
    reference_regions: list[dict[str, Any]] | None = None
    for iso in iso_sets:
        for family in iso.report["families"]:
            recovery = family["bot"].get("early_application_recovery")
            if not isinstance(recovery, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks application recovery evidence"
                )
            regions = recovery["reviewed_regions"]
            if reference_regions is None:
                reference_regions = regions
            elif regions != reference_regions:
                raise FirmwarePackageError(
                    "European BOT recovery regions are not identical"
                )
            bots.append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                    "path": family["bot"]["path"],
                    "version": family["bot"]["version"],
                    "sha256": family["bot"]["sha256"],
                    "path_table_address": recovery["path_table"]["address"],
                }
            )
    if len(bots) != 6 or reference_regions is None:
        raise FirmwarePackageError(
            f"expected six European BOT recovery inputs, found {len(bots)}"
        )

    staging_evidence, staging_states = load_staging_evidence(
        staging_evidence_path,
        owned_app_sha256,
    )
    recovered_states = []
    for state in staging_states:
        recovery = recover_staged_application(state["files"])
        recovered_states.append(
            {
                "completed_steps": state["completed_steps"],
                "last_step": state["last_step"],
                "files_before_restart": state["files"],
                **recovery,
            }
        )
    candidate_steps = [
        state["completed_steps"]
        for state in recovered_states
        if state["selected_version"] == "candidate"
    ]
    if candidate_steps != list(range(5, 9)):
        raise FirmwarePackageError(
            f"unexpected recovered candidate states: {candidate_steps}"
        )
    if any(
        state["normalized_files"]
        != {
            "active": state["selected_version"],
            "backup": state["selected_version"],
        }
        for state in recovered_states
    ):
        raise FirmwarePackageError("early-loader normalization result is inconsistent")

    return {
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "reviewed_regions": reference_regions,
        "selection_priority": ["APP.BIN", "APP.TMP", "APP.BAK"],
        "staging_evidence": staging_evidence,
        "interruption_projection": {
            "states": recovered_states,
            "commit_point": {
                "completed_steps": 5,
                "operation_index": 4,
                "operation": "backup_to_active",
                "effect": (
                    "The candidate becomes APP.BIN and is selected before any remaining "
                    "temporary-file cleanup."
                ),
            },
            "before_commit": "the installed APP is selected and normalized",
            "at_or_after_commit": "the candidate APP is selected and normalized",
        },
        "target_boundary": (
            "All six acquired X1E, X2E, and X3E BOT images contain byte-identical reviewed "
            "recovery code. No X2J BOT flash image has been acquired, so the same behavior on "
            "the owned target remains unverified and is not ready for hardware reliance."
        ),
    }


def _collect_restart_bots(
    iso_sets: list[IsoAnalysis],
) -> tuple[
    list[dict[str, Any]],
    dict[str, Any],
    list[dict[str, Any]],
]:
    bots = []
    reference: dict[str, Any] | None = None
    version_local_variants: dict[str, dict[str, Any]] = {}
    for iso in iso_sets:
        for family in iso.report["families"]:
            handoff = family["bot"].get("restart_handoff")
            if not isinstance(handoff, dict):
                raise FirmwarePackageError(
                    f"BOT {iso.report['id']} {family['family']} lacks restart evidence"
                )
            shared = {
                "reviewed_regions": handoff["reviewed_regions"],
                "verified_literals": handoff["verified_literals"],
                "loading_mode_marker": handoff["loading_mode_marker"],
                "reset": handoff["reset"],
            }
            if reference is None:
                reference = shared
            elif shared != reference:
                raise FirmwarePackageError(
                    "European BOT restart handoff code is not identical"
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
            version_local = handoff["version_local_addresses"]
            variant_key = json.dumps(version_local, sort_keys=True)
            version_local_variants.setdefault(
                variant_key,
                {"addresses": version_local, "bots": []},
            )["bots"].append(
                {
                    "image_id": iso.report["id"],
                    "family": family["family"],
                }
            )
    if len(bots) != 6 or reference is None:
        raise FirmwarePackageError(
            f"expected six European BOT restart inputs, found {len(bots)}"
        )
    return bots, reference, list(version_local_variants.values())


def build_restart_handoff(
    iso_sets: list[IsoAnalysis],
    app_evidence_path: Path,
    owned_app_sha256: str,
) -> dict[str, Any]:
    raw, app_report = load_bound_app_evidence(
        app_evidence_path, owned_app_sha256, "restart"
    )
    try:
        app_restart = app_report["restart_contract"]
        app_marker = app_restart["system_reboot_request"]["persistent_marker"]
        app_vector = app_restart["app_to_bot_restart"]["low_level_reset"]
        app_completion = app_restart["program_load_completion"]
        app_mode_one = app_completion["mode_1_restart_owner"]
        app_drive_info = app_completion["drive_info_event_contract"]
        app_auto_eject = app_completion["loading_result_auto_eject"]
    except (KeyError, TypeError) as error:
        raise FirmwarePackageError("APP restart evidence is incomplete") from error

    bots, reference, version_local_variants = _collect_restart_bots(iso_sets)
    reference_marker = reference["loading_mode_marker"]
    reference_reset = reference["reset"]
    if app_marker.get("address") != reference_marker.get("address") or app_marker.get(
        "word_little_endian"
    ) != reference_marker.get("word_little_endian"):
        raise FirmwarePackageError("APP producer and BOT consumer markers differ")
    bot_vector = reference_reset.get("restart_vector")
    if not isinstance(bot_vector, dict):
        raise FirmwarePackageError("BOT restart evidence is missing vector 0x30")
    if (
        app_vector.get("call_target") != "0xa0000030"
        or app_vector.get("physical_address") != bot_vector.get("runtime_address")
        or app_vector.get("bot_file_offset") != bot_vector.get("file_offset")
    ):
        raise FirmwarePackageError(
            "APP terminal call does not match BOT restart vector"
        )

    return {
        "owned_app": {
            "sha256": owned_app_sha256,
            "evidence_path": app_evidence_path.name,
            "evidence_sha256": hashlib.sha256(raw).hexdigest(),
            "producer_address": app_restart["system_reboot_request"]["address"],
            "marker": app_marker,
            "system_power_handler_address": app_restart["system_power_reboot_handler"][
                "address"
            ],
            "terminal_call": app_vector,
            "operator_mode_1_completion": app_mode_one,
            "drive_info_event_contract": app_drive_info,
            "loading_result_auto_eject": app_auto_eject,
        },
        "acquired_bot_count": len(bots),
        "acquired_bots": bots,
        "identical_reviewed_regions_across_all_bots": True,
        "reviewed_regions": reference["reviewed_regions"],
        "verified_literals": reference["verified_literals"],
        "marker_consumer": reference_marker,
        "reset": reference_reset,
        "version_local_variants": version_local_variants,
        "shared_marker_exact": True,
        "direct_restart_vector_match": True,
        "target_boundary": (
            "The owned X2J APP producer and all six acquired European BOT consumers use the "
            "same BOOT marker address and word. The owned APP directly calls P2 address "
            "0xa0000030, which resolves to the byte-identical European BOT restart vector at "
            "file offset 0x30. SYS_Load state 14 owns the ordinary mode-1 restart on DVD "
            "media payload 0x10. The separate direct automatic-eject branch requires the "
            "synthetic SAFE recovery marker 0x3030; that marker is not read from the all-zero "
            "European ZZATTRIB files. No X2J BOT image or X2J package has been acquired, so "
            "target vector and notification behavior remain bounded by the available controls."
        ),
    }

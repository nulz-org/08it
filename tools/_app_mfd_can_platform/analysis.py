"""Platform cross-check report builder for APP MFD CAN evidence."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools._app_mfd_can_platform.decoders import (
    decode_and_verify_mailboxes,
    frame_platform_record,
    input_record,
    mailbox_json,
    official_signal_json,
    parse_csv,
    read_verified_file,
    select_official_signals,
    select_z34_bindings,
    select_z34_observations,
    sha256_bytes,
    z34_binding_comparison_json,
)
from tools._app_mfd_can_platform.specs import (
    OFFICIAL_V36_SIGNAL_NAMES,
    SCHEMA_VERSION,
    V36_CAN_SPEC_SHA256,
    V36_ECM_SHA256,
    V36_ECM_SIZE,
    V36_MAILBOX_RECORD_SIZE,
    V36_MAILBOX_TABLE_OFFSET,
    V36_SIGNAL_MATRIX_SHA256,
    Z34_BINDINGS_SHA256,
    Z34_FRAMES_SHA256,
    PlatformEvidencePaths,
)
from tools.app_image import AppImageError
from tools.app_mfd_can import FRAMES, analyze_mfd_can

if TYPE_CHECKING:
    from pathlib import Path


def analyze_platform_evidence(
    app_path: Path,
    app_manifest_record: dict[str, Any],
    app_logical_path: str,
    platform_paths: PlatformEvidencePaths,
) -> dict[str, Any]:
    app_report = analyze_mfd_can(app_path, app_manifest_record, app_logical_path)
    v36_ecm = read_verified_file(
        platform_paths.v36_ecm_path,
        V36_ECM_SHA256,
        "V36 ECM ROM",
        V36_ECM_SIZE,
    )
    v36_signal_matrix = read_verified_file(
        platform_paths.v36_signal_matrix_path,
        V36_SIGNAL_MATRIX_SHA256,
        "V36 official signal matrix",
    )
    v36_can_spec = read_verified_file(
        platform_paths.v36_can_spec_path,
        V36_CAN_SPEC_SHA256,
        "V36 exact CAN specification",
    )
    z34_frames = read_verified_file(
        platform_paths.z34_frames_path,
        Z34_FRAMES_SHA256,
        "Z34 frame evidence",
    )
    z34_bindings = read_verified_file(
        platform_paths.z34_bindings_path,
        Z34_BINDINGS_SHA256,
        "Z34 binding evidence",
    )

    mailboxes = decode_and_verify_mailboxes(v36_ecm)
    official_rows = select_official_signals(
        parse_csv(v36_signal_matrix, "V36 official signal matrix")
    )
    z34_observations = select_z34_observations(
        parse_csv(z34_frames, "Z34 frame evidence")
    )
    z34_binding_rows = select_z34_bindings(
        parse_csv(z34_bindings, "Z34 binding evidence")
    )
    frames = [
        frame_platform_record(frame, mailboxes, z34_observations, official_rows)
        for frame in FRAMES
    ]
    counts: dict[str, int] = {}
    for frame in frames:
        classification = frame["classification"]
        counts[classification] = counts.get(classification, 0) + 1
    expected_counts = {
        "exact_v36_ecm_transmit_configuration": 3,
        "exact_v36_ecm_receive_configuration": 3,
        "homologous_z34_observation": 4,
        "app_static_only": 2,
    }
    if counts != expected_counts:
        raise AppImageError(
            f"MFD platform coverage mismatch: expected {expected_counts}, got {counts}"
        )

    table_end = V36_MAILBOX_TABLE_OFFSET + len(mailboxes) * V36_MAILBOX_RECORD_SIZE
    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": {
            "app": app_report["input"],
            "v36_ecm_rom": input_record(
                "23710-JK08A/1JK08A-20260726-stock.bin", v36_ecm
            ),
            "v36_official_signal_matrix": input_record(
                "nissan-esm-2007-g35-sedan/can_signals.csv", v36_signal_matrix
            ),
            "v36_exact_can_specification": input_record(
                "defs/JK08A.can.md", v36_can_spec
            ),
            "homologous_z34_frames": input_record(
                "370z-can-logger/can_frames.csv", z34_frames
            ),
            "homologous_z34_bindings": input_record(
                "370z-can-logger/can_bindings.csv", z34_bindings
            ),
        },
        "evidence_model": {
            "app_static": (
                "Exact MFD registrations and decoders verified from APP.BIN."
            ),
            "exact_v36_ecm": (
                "Exact mailbox configuration from the owned V36 ECM ROM. TX proves "
                "configured source capability; RX proves configured input capability."
            ),
            "exact_v36_can_specification": (
                "Hash-locked reviewed serializer and cadence findings for the same "
                "exact V36 ECM ROM."
            ),
            "official_v36_matrix": (
                "Official 2007 G35 Sedan network signal names and ECU roles. The "
                "matrix does not expose CAN identifiers or payload geometry."
            ),
            "homologous_z34": (
                "Community-observed or community-defined evidence from a related Z34 "
                "network. It is not direct evidence for the owned V36 or an R35."
            ),
        },
        "v36_ecm_mailbox_table": {
            "offset": f"0x{V36_MAILBOX_TABLE_OFFSET:05x}",
            "size_bytes": table_end - V36_MAILBOX_TABLE_OFFSET,
            "sha256": sha256_bytes(v36_ecm[V36_MAILBOX_TABLE_OFFSET:table_end]),
            "records": [mailbox_json(record) for record in mailboxes],
        },
        "exact_v36_ecm_payload_cross_checks": [
            {
                "can_id": "0x180",
                "serializer": "0x000c577a",
                "app_signal_id": "engine_rpm",
                "v36_ecm_geometry": "bytes 0..1, big-endian",
                "v36_ecm_conversion": "raw / 8",
                "comparison": "same_geometry_and_conversion",
                "relative_cadence": "Tcan",
            },
            {
                "can_id": "0x180",
                "serializer": "0x000c577a",
                "app_signal_id": "raw_sensor",
                "v36_ecm_geometry": "byte 5 and byte 6 bits 7..6",
                "v36_ecm_source": "0xffff279c, limited to 1000",
                "comparison": "same_geometry",
                "semantic_status": (
                    "Accelerator-pedal meaning remains a homologous and "
                    "live-correlation claim."
                ),
                "relative_cadence": "Tcan",
            },
            {
                "can_id": "0x551",
                "serializer": "0x000c5372",
                "app_signal_id": "engine_coolant_temp_ecm",
                "v36_ecm_geometry": "byte 0",
                "v36_ecm_conversion": "positive code - 40 deg C",
                "comparison": "same_geometry_and_conversion",
                "relative_cadence": "10*Tcan",
            },
            {
                "can_id": "0x551",
                "serializer": "0x000c5372",
                "app_signal_id": "requested_speed",
                "v36_ecm_geometry": "byte 4",
                "v36_ecm_value": 0,
                "comparison": "field_forced_to_zero_in_exact_JK08A",
                "relative_cadence": "10*Tcan",
            },
            {
                "can_id": "0x551",
                "serializer": "0x000c5372",
                "app_signal_id": "ascd",
                "v36_ecm_geometry": "byte 5 bits 6..4",
                "v36_ecm_source": "0xffff40d0 & 7",
                "comparison": "same_geometry",
                "relative_cadence": "10*Tcan",
            },
            {
                "can_id": "0x580",
                "serializer": "0x000c5508",
                "app_signal_id": None,
                "comparison": "exact_transmit_ID_DLC_and_cadence_only",
                "relative_cadence": "10*Tcan",
            },
        ],
        "v36_ecm_cadence_boundary": {
            "formula": "Tcan = 204800 / Pphi seconds",
            "board_clock_candidate": "Pphi = 20 MHz",
            "derived_candidate": "Tcan = 10.24 ms",
            "evidence_limit": (
                "The formula is code-proven. The board clock and resulting absolute "
                "period remain candidates until verified from physical timestamps."
            ),
        },
        "official_v36_signals": [
            official_signal_json(official_rows[name])
            for name in OFFICIAL_V36_SIGNAL_NAMES
        ],
        "mfd_frames": frames,
        "coverage_counts": counts,
        "homologous_z34_binding_comparisons": z34_binding_comparison_json(
            z34_binding_rows
        ),
        "capture_priority": [
            {
                "can_ids": ["0x59a", "0x2d5"],
                "reason": (
                    "Present in the exact APP decoder set but absent from both the "
                    "exact V36 ECM mailbox table and the homologous Z34 observation."
                ),
            },
            {
                "can_ids": ["0x002", "0x292", "0x2de", "0x355"],
                "reason": (
                    "Observed on the homologous Z34 network but not represented in "
                    "the exact V36 ECM mailbox table."
                ),
            },
            {
                "can_ids": ["0x180", "0x280", "0x354", "0x551", "0x580", "0x5c5"],
                "reason": (
                    "Represented in the exact V36 ECM configuration; passive capture "
                    "is still required to prove target-vehicle traffic and payload."
                ),
            },
        ],
        "findings": [
            (
                "Three MFD frames are configured V36 ECM transmissions: 0x180, "
                "0x551, and 0x580."
            ),
            (
                "Three MFD frames are configured V36 ECM receives: 0x280, 0x354, "
                "and 0x5c5. This does not identify their source ECU or prove live traffic."
            ),
            (
                "Four additional MFD frames are observed only in the homologous Z34 "
                "evidence: 0x002, 0x292, 0x2de, and 0x355."
            ),
            (
                "Frames 0x59a and 0x2d5 currently remain APP-static-only and are the "
                "highest-priority identifiers for a passive target-vehicle capture."
            ),
            (
                "The official V36 signal matrix independently confirms relevant signal "
                "names and ECU roles but cannot bind any signal to a CAN identifier."
            ),
            (
                "The homologous Z34 bindings exactly match APP geometry and conversion "
                "for engine speed, vehicle speed, steering angle, and coolant temperature."
            ),
            (
                "Exact JK08A serializer analysis independently matches APP engine-speed "
                "and coolant geometry and conversion, and matches the ASCD geometry."
            ),
        ],
        "interpretation_limits": [
            (
                "An ECM RX mailbox is configured capability, not proof that the named "
                "frame is transmitted on the target vehicle."
            ),
            (
                "The official V36 matrix proves network-level signal roles but supplies "
                "no CAN ID, DLC, period, scale, or bit position."
            ),
            (
                "Homologous Z34 observations and bindings are useful cross-checks but "
                "cannot establish V36 or R35 compatibility."
            ),
            (
                "No CAN traffic was captured or transmitted, and no firmware, "
                "configuration, storage medium, or target hardware was modified."
            ),
        ],
    }

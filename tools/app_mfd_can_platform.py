#!/usr/bin/env python3
"""Cross-check the APP MFD CAN set against V36 and homologous evidence."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AppImageError,
        load_manifest_record,
        write_report,
    )
    from .app_mfd_can import FRAMES, analyze_mfd_can, maximum_referenced_byte
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AppImageError,
        load_manifest_record,
        write_report,
    )
    from app_mfd_can import FRAMES, analyze_mfd_can, maximum_referenced_byte


SCHEMA_VERSION = 1

V36_ECM_SHA256 = "ab60f18793fb121e4f55f626246117a6c69d9a900c0307ab1f4fc5f6ac718b23"
V36_ECM_SIZE = 1_048_576
V36_MAILBOX_TABLE_OFFSET = 0x975A
V36_MAILBOX_RECORD_SIZE = 4

V36_SIGNAL_MATRIX_SHA256 = (
    "4abe5fb6427af163fa5e431a356e8a408156667d53c6ef9b23e529db1eb9b063"
)
V36_CAN_SPEC_SHA256 = (
    "09c70b90dd3bbecb081a450638603beb46dcb669a00f16ff09c9123d510829f4"
)
Z34_FRAMES_SHA256 = (
    "a2e934b3b92f9e093139e253daaac4912052eeec8de5f1083d6e1341b80f229e"
)
Z34_BINDINGS_SHA256 = (
    "bc40e4c55bd137db653ab1296e63cb1b8c8f9fb792af3c66d75616f7ed23e71e"
)


@dataclass(frozen=True)
class MailboxSpec:
    physical_mailbox: int
    firmware_type: int
    dlc: int
    can_id: int | None


EXPECTED_V36_MAILBOXES = (
    MailboxSpec(1, 3, 5, 0x239),
    MailboxSpec(2, 1, 8, 0x2B0),
    MailboxSpec(3, 3, 3, 0x6E2),
    MailboxSpec(4, 3, 8, 0x551),
    MailboxSpec(5, 3, 8, 0x1F9),
    MailboxSpec(6, 3, 3, 0x580),
    MailboxSpec(7, 3, 7, 0x182),
    MailboxSpec(8, 3, 8, 0x180),
    MailboxSpec(9, 3, 7, 0x160),
    MailboxSpec(10, 1, 3, 0x560),
    MailboxSpec(11, 1, 6, 0x177),
    MailboxSpec(12, 1, 8, 0x174),
    MailboxSpec(13, 1, 7, 0x176),
    MailboxSpec(14, 1, 8, 0x284),
    MailboxSpec(15, 1, 8, 0x354),
    MailboxSpec(16, 1, 8, 0x245),
    MailboxSpec(17, 1, 5, 0x1A5),
    MailboxSpec(18, 1, 8, 0x5C5),
    MailboxSpec(19, 3, 4, 0x512),
    MailboxSpec(20, 1, 4, 0x342),
    MailboxSpec(21, 1, 8, 0x54C),
    MailboxSpec(22, 1, 8, 0x35D),
    MailboxSpec(23, 1, 8, 0x358),
    MailboxSpec(24, 1, 6, 0x215),
    MailboxSpec(25, 1, 6, 0x625),
    MailboxSpec(26, 5, 0, None),
    MailboxSpec(27, 1, 8, 0x280),
    MailboxSpec(28, 4, 0, None),
    MailboxSpec(29, 2, 0, None),
    MailboxSpec(30, 2, 0, None),
)

FIRMWARE_TYPE_DIRECTION = {
    1: "RX",
    2: "RX",
    3: "TX",
    4: "TX",
    5: "inactive",
}

OFFICIAL_V36_SIGNAL_NAMES = (
    "Accelerator pedal position signal",
    "Engine coolant temperature signal",
    "Engine speed signal",
    "Fuel consumption monitor signal",
    "Current gear position signal",
    "Shift position signal",
    "ABS operation signal",
    "Brake pressure control signal",
    "Distance to empty signal",
    "Fuel level low warning signal",
    "Fuel level sensor signal",
    "Side G sensor signal",
    "Steering angle sensor signal",
    "VDC operation signal",
    "Vehicle speed signal",
)

OFFICIAL_SIGNAL_ASSOCIATIONS = {
    (0x180, "engine_rpm"): ("Engine speed signal",),
    (0x180, "raw_sensor"): ("Accelerator pedal position signal",),
    (0x2DE, "distance_to_empty"): ("Distance to empty signal",),
    (0x280, "fuel_gauge_cluster"): ("Fuel level sensor signal",),
    (0x280, "vehicle_speed_cluster_copy"): ("Vehicle speed signal",),
    (0x292, "trans_acc_02"): ("Side G sensor signal",),
    (0x292, "pss_02"): ("Brake pressure control signal",),
    (0x551, "engine_coolant_temp_ecm"): (
        "Engine coolant temperature signal",
    ),
    (0x580, "fuel_consumption_fine"): ("Fuel consumption monitor signal",),
    (0x002, "steering_angle"): ("Steering angle sensor signal",),
    (0x2D5, "range_indication"): (
        "Current gear position signal",
        "Shift position signal",
    ),
    (0x2D5, "fuel_gauge_mfd"): ("Fuel level sensor signal",),
    (0x2D5, "engine_coolant_temp_cluster"): (
        "Engine coolant temperature signal",
    ),
    (0x354, "esp_state_lamp"): ("VDC operation signal",),
    (0x354, "abs_in_regulation"): ("ABS operation signal",),
    (0x5C5, "fuel_low_84"): ("Fuel level low warning signal",),
}

EXPECTED_Z34_OBSERVED_DLC = {
    0x002: 5,
    0x180: 8,
    0x280: 8,
    0x292: 8,
    0x2DE: 8,
    0x354: 8,
    0x355: 7,
    0x551: 8,
    0x580: 8,
    0x5C5: 8,
}

Z34_BINDING_COMPARISONS = (
    (0x180, "engine_rpm", "Engine speed", "same_geometry_and_conversion"),
    (
        0x180,
        "raw_sensor",
        "Throttle pedal position",
        "overlapping_byte_but_different_width_and_conversion",
    ),
    (
        0x280,
        "vehicle_speed_cluster_copy",
        "Vehicle speed",
        "same_geometry_and_conversion",
    ),
    (
        0x002,
        "steering_angle",
        "Steering angle",
        "same_geometry_conversion_and_signedness",
    ),
    (
        0x551,
        "engine_coolant_temp_ecm",
        "Engine coolant temperature",
        "same_geometry_and_conversion",
    ),
    (
        0x551,
        "requested_speed",
        "Cruise control set point",
        "same_geometry_and_conversion",
    ),
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_verified_file(
    path: Path,
    expected_sha256: str,
    description: str,
    expected_size: int | None = None,
) -> bytes:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise AppImageError(f"cannot read {description}: {error}") from error
    if expected_size is not None and len(data) != expected_size:
        raise AppImageError(
            f"{description} size mismatch: expected {expected_size}, got {len(data)}"
        )
    actual_sha256 = sha256_bytes(data)
    if actual_sha256 != expected_sha256:
        raise AppImageError(
            f"{description} SHA-256 mismatch: expected {expected_sha256}, "
            f"got {actual_sha256}"
        )
    return data


def input_record(logical_path: str, data: bytes) -> dict[str, Any]:
    return {
        "path": logical_path,
        "size_bytes": len(data),
        "sha256": sha256_bytes(data),
    }


def parse_csv(data: bytes, description: str) -> list[dict[str, str]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise AppImageError(f"{description} is not UTF-8") from error
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise AppImageError(f"{description} has no CSV header")
    return [dict(row) for row in reader]


def decode_mailbox_record(data: bytes, physical_mailbox: int) -> MailboxSpec:
    if physical_mailbox < 1:
        raise AppImageError("physical mailbox numbers start at 1")
    offset = V36_MAILBOX_TABLE_OFFSET + (
        physical_mailbox - 1
    ) * V36_MAILBOX_RECORD_SIZE
    end = offset + V36_MAILBOX_RECORD_SIZE
    if end > len(data):
        raise AppImageError(f"mailbox {physical_mailbox} record is out of range")
    firmware_type, dlc, id_high, id_low = data[offset:end]
    if firmware_type not in FIRMWARE_TYPE_DIRECTION:
        raise AppImageError(
            f"mailbox {physical_mailbox} has unknown firmware type {firmware_type}"
        )
    encoded_id = (id_high << 8) | id_low
    if encoded_id & 0x1F:
        raise AppImageError(
            f"mailbox {physical_mailbox} has nonzero reserved ID bits"
        )
    can_id = encoded_id >> 5 if encoded_id else None
    if can_id is not None and can_id > 0x7FF:
        raise AppImageError(f"mailbox {physical_mailbox} has invalid standard ID")
    return MailboxSpec(physical_mailbox, firmware_type, dlc, can_id)


def decode_and_verify_mailboxes(data: bytes) -> tuple[MailboxSpec, ...]:
    records = tuple(
        decode_mailbox_record(data, mailbox)
        for mailbox in range(1, len(EXPECTED_V36_MAILBOXES) + 1)
    )
    if records != EXPECTED_V36_MAILBOXES:
        for actual, expected in zip(records, EXPECTED_V36_MAILBOXES):
            if actual != expected:
                raise AppImageError(
                    f"V36 ECM mailbox {actual.physical_mailbox} mismatch: "
                    f"expected {expected}, got {actual}"
                )
        raise AppImageError("V36 ECM mailbox table mismatch")
    return records


def mailbox_json(spec: MailboxSpec) -> dict[str, Any]:
    direction = FIRMWARE_TYPE_DIRECTION[spec.firmware_type]
    runtime_configured = (
        spec.can_id is None
        and spec.dlc == 0
        and spec.firmware_type in (2, 4)
    )
    return {
        "physical_mailbox": spec.physical_mailbox,
        "record_offset": f"0x{V36_MAILBOX_TABLE_OFFSET + (spec.physical_mailbox - 1) * 4:05x}",
        "firmware_type": spec.firmware_type,
        "direction": direction,
        "dlc": spec.dlc,
        "can_id": None if spec.can_id is None else f"0x{spec.can_id:03x}",
        "configured_at_runtime": runtime_configured,
    }


def select_official_signals(rows: list[dict[str, str]]) -> dict[str, dict[str, str]]:
    required_columns = {
        "id",
        "dataset_id",
        "name",
        "vehicle_id",
        "bus",
        "transmitters",
        "receivers",
        "can_id",
        "binding_status",
        "source_fragment_id",
    }
    if not rows or not required_columns.issubset(rows[0]):
        raise AppImageError("V36 signal matrix columns mismatch")
    selected: dict[str, dict[str, str]] = {}
    wanted = set(OFFICIAL_V36_SIGNAL_NAMES)
    for row in rows:
        name = row["name"]
        if name not in wanted:
            continue
        if name in selected:
            raise AppImageError(f"duplicate V36 official signal row: {name}")
        if row["vehicle_id"] != "infiniti-g35-sedan-2007-usdm-vq35hr":
            raise AppImageError(f"unexpected vehicle for V36 official signal: {name}")
        if row["bus"] != "v36-primary-can":
            raise AppImageError(f"unexpected bus for V36 official signal: {name}")
        if row["can_id"]:
            raise AppImageError(f"official V36 matrix unexpectedly binds CAN ID: {name}")
        selected[name] = row
    missing = wanted - selected.keys()
    if missing:
        raise AppImageError(
            "missing V36 official signal rows: " + ", ".join(sorted(missing))
        )
    return selected


def official_signal_json(row: dict[str, str]) -> dict[str, Any]:
    return {
        "name": row["name"],
        "vehicle_id": row["vehicle_id"],
        "bus": row["bus"],
        "transmitters": [item for item in row["transmitters"].split(";") if item],
        "receivers": [item for item in row["receivers"].split(";") if item],
        "can_id": None,
        "binding_status": row["binding_status"],
        "source_fragment_id": row["source_fragment_id"],
    }


def parse_can_id(value: str, description: str) -> int:
    try:
        can_id = int(value, 0)
    except ValueError as error:
        raise AppImageError(f"invalid CAN ID in {description}: {value}") from error
    if can_id < 0 or can_id > 0x7FF:
        raise AppImageError(f"out-of-range standard CAN ID in {description}: {value}")
    return can_id


def select_z34_observations(
    rows: list[dict[str, str]],
) -> dict[int, dict[str, str]]:
    required_columns = {
        "can_id",
        "dlc",
        "verification_status",
        "applicability_status",
        "source_fragment_id",
    }
    if not rows or not required_columns.issubset(rows[0]):
        raise AppImageError("Z34 frame columns mismatch")
    mfd_ids = {frame.can_id for frame in FRAMES}
    selected: dict[int, dict[str, str]] = {}
    for row in rows:
        if row["verification_status"] != "community_observed":
            continue
        can_id = parse_can_id(row["can_id"], "Z34 frame table")
        if can_id not in mfd_ids:
            continue
        if can_id in selected:
            raise AppImageError(f"duplicate Z34 observation for 0x{can_id:03x}")
        if row["applicability_status"] != "homologous_community":
            raise AppImageError(f"unexpected Z34 applicability for 0x{can_id:03x}")
        selected[can_id] = row
    actual_dlc = {can_id: int(row["dlc"]) for can_id, row in selected.items()}
    if actual_dlc != EXPECTED_Z34_OBSERVED_DLC:
        raise AppImageError(
            f"Z34 observed MFD frame set mismatch: expected "
            f"{EXPECTED_Z34_OBSERVED_DLC}, got {actual_dlc}"
        )
    return selected


def select_z34_bindings(
    rows: list[dict[str, str]],
) -> dict[tuple[int, str], dict[str, str]]:
    required_columns = {
        "can_id",
        "signal_name",
        "byte_offset",
        "byte_length",
        "bit_offset",
        "bit_length",
        "byte_order",
        "signed",
        "factor",
        "addend",
        "unit",
        "formula",
        "verification_status",
        "applicability_status",
        "source_fragment_id",
    }
    if not rows or not required_columns.issubset(rows[0]):
        raise AppImageError("Z34 binding columns mismatch")
    wanted = {(can_id, name) for can_id, _, name, _ in Z34_BINDING_COMPARISONS}
    selected: dict[tuple[int, str], dict[str, str]] = {}
    for row in rows:
        can_id = parse_can_id(row["can_id"], "Z34 binding table")
        key = (can_id, row["signal_name"])
        if key not in wanted:
            continue
        if key in selected:
            raise AppImageError(
                f"duplicate Z34 binding for 0x{can_id:03x} {row['signal_name']}"
            )
        if row["applicability_status"] != "homologous_community":
            raise AppImageError(
                f"unexpected Z34 binding applicability for 0x{can_id:03x}"
            )
        selected[key] = row
    missing = wanted - selected.keys()
    if missing:
        formatted = ", ".join(f"0x{can_id:03x} {name}" for can_id, name in missing)
        raise AppImageError(f"missing Z34 comparison bindings: {formatted}")
    return selected


def app_signal_source_map(signal: Any) -> dict[int, int]:
    sources: dict[int, int] = {}
    for segment in signal.segments:
        for source_bit in range(8):
            if not segment.mask & (1 << source_bit):
                continue
            destination_bit = (
                segment.destination_lsb + source_bit - segment.source_lsb
            )
            if destination_bit in sources:
                raise AppImageError(
                    f"overlapping APP destination bit in {signal.identifier}"
                )
            sources[destination_bit] = segment.byte_index * 8 + source_bit
    return sources


def z34_binding_source_map(row: dict[str, str]) -> dict[int, int]:
    byte_offset = int(row["byte_offset"])
    byte_length = int(row["byte_length"])
    bit_offset = int(row["bit_offset"])
    bit_length = int(row["bit_length"])
    if bit_offset != 0 or bit_length != byte_length * 8:
        raise AppImageError(
            f"unsupported non-byte-aligned Z34 comparison binding: "
            f"{row['signal_name']}"
        )
    if row["byte_order"] not in ("big", "little"):
        raise AppImageError(f"invalid Z34 byte order: {row['byte_order']}")
    sources: dict[int, int] = {}
    for relative_byte in range(byte_length):
        destination_byte = (
            byte_length - 1 - relative_byte
            if row["byte_order"] == "big"
            else relative_byte
        )
        for bit in range(8):
            destination_bit = destination_byte * 8 + bit
            source_bit = (byte_offset + relative_byte) * 8 + bit
            sources[destination_bit] = source_bit
    return sources


def compare_z34_binding(signal: Any, row: dict[str, str]) -> str:
    app_sources = app_signal_source_map(signal)
    z34_sources = z34_binding_source_map(row)
    same_geometry = app_sources == z34_sources
    same_signedness = signal.signed == (row["signed"] == "true")
    same_conversion = math.isclose(
        float(signal.scale_text),
        float(row["factor"]),
        rel_tol=1e-9,
        abs_tol=1e-12,
    ) and math.isclose(
        float(signal.offset_text),
        float(row["addend"]),
        rel_tol=1e-9,
        abs_tol=1e-12,
    )
    if same_geometry and same_conversion and same_signedness:
        if signal.signed:
            return "same_geometry_conversion_and_signedness"
        return "same_geometry_and_conversion"
    if set(app_sources.values()) & set(z34_sources.values()):
        return "overlapping_byte_but_different_width_and_conversion"
    return "different_geometry_or_conversion"


def classify_frame(
    can_id: int,
    mailboxes: tuple[MailboxSpec, ...],
    z34_observations: dict[int, dict[str, str]],
) -> str:
    exact = [record for record in mailboxes if record.can_id == can_id]
    directions = {FIRMWARE_TYPE_DIRECTION[record.firmware_type] for record in exact}
    if directions == {"TX"}:
        return "exact_v36_ecm_transmit_configuration"
    if directions == {"RX"}:
        return "exact_v36_ecm_receive_configuration"
    if directions:
        raise AppImageError(f"ambiguous V36 ECM mailbox directions for 0x{can_id:03x}")
    if can_id in z34_observations:
        return "homologous_z34_observation"
    return "app_static_only"


def semantic_associations_for_frame(
    can_id: int,
    official_rows: dict[str, dict[str, str]],
) -> list[dict[str, Any]]:
    records = []
    for (associated_id, signal_id), official_names in OFFICIAL_SIGNAL_ASSOCIATIONS.items():
        if associated_id != can_id:
            continue
        records.append(
            {
                "mfd_signal_id": signal_id,
                "official_v36_signal_candidates": [
                    {
                        "name": name,
                        "transmitters": [
                            item
                            for item in official_rows[name]["transmitters"].split(";")
                            if item
                        ],
                        "receivers": [
                            item
                            for item in official_rows[name]["receivers"].split(";")
                            if item
                        ],
                        "source_fragment_id": official_rows[name]["source_fragment_id"],
                    }
                    for name in official_names
                ],
                "evidence_limit": (
                    "Name and vehicle-network role convergence only; the official "
                    "matrix does not provide CAN ID, DLC, or bit layout."
                ),
            }
        )
    return records


def frame_platform_record(
    frame: Any,
    mailboxes: tuple[MailboxSpec, ...],
    z34_observations: dict[int, dict[str, str]],
    official_rows: dict[str, dict[str, str]],
) -> dict[str, Any]:
    exact = [record for record in mailboxes if record.can_id == frame.can_id]
    z34 = z34_observations.get(frame.can_id)
    referenced_bytes = maximum_referenced_byte(frame) + 1
    return {
        "can_id": f"0x{frame.can_id:03x}",
        "app_diagnostic_name": frame.diagnostic_name,
        "app_subscription_type": f"0x{frame.registration_type:02x}",
        "app_accepted_minimum_bytes": frame.length_guard_minimum,
        "app_referenced_bytes": referenced_bytes,
        "classification": classify_frame(frame.can_id, mailboxes, z34_observations),
        "v36_ecm_mailboxes": [mailbox_json(record) for record in exact],
        "v36_ecm_dlc_covers_app_references": (
            all(record.dlc >= referenced_bytes for record in exact) if exact else None
        ),
        "homologous_z34_observation": (
            None
            if z34 is None
            else {
                "dlc": int(z34["dlc"]),
                "verification_status": z34["verification_status"],
                "applicability_status": z34["applicability_status"],
                "source_fragment_id": z34["source_fragment_id"],
            }
        ),
        "official_v36_semantic_candidates": semantic_associations_for_frame(
            frame.can_id, official_rows
        ),
    }


def z34_binding_comparison_json(
    selected: dict[tuple[int, str], dict[str, str]],
) -> list[dict[str, Any]]:
    records = []
    for can_id, app_signal, z34_name, comparison in Z34_BINDING_COMPARISONS:
        row = selected[(can_id, z34_name)]
        frame = next(item for item in FRAMES if item.can_id == can_id)
        signal = next(item for item in frame.signals if item.identifier == app_signal)
        derived_comparison = compare_z34_binding(signal, row)
        if derived_comparison != comparison:
            raise AppImageError(
                f"Z34 comparison mismatch for 0x{can_id:03x} {app_signal}: "
                f"expected {comparison}, got {derived_comparison}"
            )
        records.append(
            {
                "can_id": f"0x{can_id:03x}",
                "app_signal_id": app_signal,
                "z34_signal_name": z34_name,
                "comparison": derived_comparison,
                "z34_binding": {
                    "byte_offset": int(row["byte_offset"]),
                    "byte_length": int(row["byte_length"]),
                    "bit_offset": int(row["bit_offset"]),
                    "bit_length": int(row["bit_length"]),
                    "byte_order": row["byte_order"],
                    "signed": row["signed"] == "true",
                    "factor": row["factor"],
                    "addend": row["addend"],
                    "unit": row["unit"] or None,
                    "formula": row["formula"],
                    "verification_status": row["verification_status"],
                    "source_fragment_id": row["source_fragment_id"],
                },
                "evidence_limit": (
                    "The comparison is homologous Z34 evidence and does not prove "
                    "the payload on the owned V36 or R35."
                ),
            }
        )
    return records


def analyze_platform_evidence(
    app_path: Path,
    app_manifest_record: dict[str, Any],
    app_logical_path: str,
    v36_ecm_path: Path,
    v36_can_spec_path: Path,
    v36_signal_matrix_path: Path,
    z34_frames_path: Path,
    z34_bindings_path: Path,
) -> dict[str, Any]:
    app_report = analyze_mfd_can(app_path, app_manifest_record, app_logical_path)
    v36_ecm = read_verified_file(
        v36_ecm_path,
        V36_ECM_SHA256,
        "V36 ECM ROM",
        V36_ECM_SIZE,
    )
    v36_signal_matrix = read_verified_file(
        v36_signal_matrix_path,
        V36_SIGNAL_MATRIX_SHA256,
        "V36 official signal matrix",
    )
    v36_can_spec = read_verified_file(
        v36_can_spec_path,
        V36_CAN_SPEC_SHA256,
        "V36 exact CAN specification",
    )
    z34_frames = read_verified_file(
        z34_frames_path,
        Z34_FRAMES_SHA256,
        "Z34 frame evidence",
    )
    z34_bindings = read_verified_file(
        z34_bindings_path,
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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN record",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--v36-ecm-rom", type=Path, required=True)
    parser.add_argument("--v36-can-spec", type=Path, required=True)
    parser.add_argument("--v36-signal-matrix", type=Path, required=True)
    parser.add_argument("--z34-frames", type=Path, required=True)
    parser.add_argument("--z34-bindings", type=Path, required=True)
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        app_manifest_record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_platform_evidence(
            args.app,
            app_manifest_record,
            args.manifest_path,
            args.v36_ecm_rom,
            args.v36_can_spec,
            args.v36_signal_matrix,
            args.z34_frames,
            args.z34_bindings,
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

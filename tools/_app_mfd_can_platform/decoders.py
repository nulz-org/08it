"""Mailbox, signal-matrix, and Z34 binding decoders for CAN platform evidence."""

from __future__ import annotations

import csv
import hashlib
import io
import math
from typing import TYPE_CHECKING, Any

from tools._app_mfd_can_platform.specs import (
    EXPECTED_V36_MAILBOXES,
    EXPECTED_Z34_OBSERVED_DLC,
    FIRMWARE_TYPE_DIRECTION,
    OFFICIAL_SIGNAL_ASSOCIATIONS,
    OFFICIAL_V36_SIGNAL_NAMES,
    V36_MAILBOX_RECORD_SIZE,
    V36_MAILBOX_TABLE_OFFSET,
    Z34_BINDING_COMPARISONS,
    MailboxSpec,
)
from tools.app_image import AppImageError
from tools.app_mfd_can import FRAMES, FrameSpec, SignalSpec, maximum_referenced_byte

if TYPE_CHECKING:
    from pathlib import Path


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
    offset = V36_MAILBOX_TABLE_OFFSET + (physical_mailbox - 1) * V36_MAILBOX_RECORD_SIZE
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
        raise AppImageError(f"mailbox {physical_mailbox} has nonzero reserved ID bits")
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
        for actual, expected in zip(records, EXPECTED_V36_MAILBOXES, strict=True):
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
        spec.can_id is None and spec.dlc == 0 and spec.firmware_type in (2, 4)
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
            raise AppImageError(
                f"official V36 matrix unexpectedly binds CAN ID: {name}"
            )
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


def app_signal_source_map(signal: SignalSpec) -> dict[int, int]:
    sources: dict[int, int] = {}
    for segment in signal.segments:
        for source_bit in range(8):
            if not segment.mask & (1 << source_bit):
                continue
            destination_bit = segment.destination_lsb + source_bit - segment.source_lsb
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
            f"unsupported non-byte-aligned Z34 comparison binding: {row['signal_name']}"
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


def compare_z34_binding(signal: SignalSpec, row: dict[str, str]) -> str:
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
    for (
        associated_id,
        signal_id,
    ), official_names in OFFICIAL_SIGNAL_ASSOCIATIONS.items():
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
    frame: FrameSpec,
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

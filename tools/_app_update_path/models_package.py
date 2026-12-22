"""Pure models for version comparison, loading journal, staging, checksums, and PLD containers."""

from __future__ import annotations

from functools import cmp_to_key
import struct
from typing import TYPE_CHECKING, Any

from tools.app_image import (
    AppImageError,
    hex32,
    hex_offset,
    read_u32,
)

from .constants import (
    APP_RELEASE_CANDIDATE_NEWER,
    APP_RELEASE_EQUAL,
    APP_RELEASE_INSTALLED_NEWER,
    APP_RELEASE_TEXT_CAPACITY,
    APP_RELEASE_WILDCARD,
    BOOT_FAMILY_SIZE,
    MAGIC_LOADING_MODE,
    MASK32,
    NORMAL_LOADING_MODE,
    PLD_CONTAINER_MAXIMUM_SEGMENTS,
    PLD_CONTAINER_MINIMUM_SEGMENTS,
    PLD_CONTAINER_SEGMENT_COUNT_OFFSET,
    PLD_CONTAINER_SEGMENT_OFFSET_FIELD,
    PLD_CONTAINER_SEGMENT_RECORD_BYTES,
    PLD_CONTAINER_SEGMENT_SIZE_FIELD,
    PLD_CONTAINER_SEGMENT_TABLE_OFFSET,
    PLD_CONTAINER_TRAILING_CHECKSUM_BYTES,
    VERSION_SIZE,
)
from .tables_package import (
    LOADING_JOURNAL_STATUS_FIELDS,
    STAGED_OPERATIONS,
)
from .tables_pld_sequences import PLD_PATH_SELECTORS

if TYPE_CHECKING:
    from .specs import StagedOperationSpec


def language_versions_compatible(app_version: bytes, lang_version: bytes) -> bool:
    if len(app_version) != VERSION_SIZE or len(lang_version) != VERSION_SIZE:
        raise AppImageError("APP and LANG versions must both contain exactly 8 bytes")
    return all(
        app == ord("*") or app == lang
        for app, lang in zip(app_version, lang_version, strict=True)
    )


def compare_app_version_text(candidate: bytes, installed: bytes) -> int:
    if (
        len(candidate) > APP_RELEASE_TEXT_CAPACITY
        or len(installed) > APP_RELEASE_TEXT_CAPACITY
    ):
        raise AppImageError(
            f"APP version text must fit within {APP_RELEASE_TEXT_CAPACITY} bytes"
        )
    left = candidate.ljust(APP_RELEASE_TEXT_CAPACITY, b"\x00")
    right = installed.ljust(APP_RELEASE_TEXT_CAPACITY, b"\x00")
    for candidate_byte, installed_byte in zip(left, right, strict=True):
        if candidate_byte == 0 and installed_byte == 0:
            return 0
        if APP_RELEASE_WILDCARD in (candidate_byte, installed_byte):
            continue
        if candidate_byte < installed_byte:
            return -1
        if candidate_byte > installed_byte:
            return 1
    return 0


def app_release_decision(candidate: bytes, installed: bytes) -> int:
    comparison = compare_app_version_text(candidate, installed)
    if comparison > 0:
        return APP_RELEASE_CANDIDATE_NEWER
    if comparison < 0:
        return APP_RELEASE_INSTALLED_NEWER
    return APP_RELEASE_EQUAL


def sort_app_version_texts_newest_first(values: list[bytes]) -> list[bytes]:
    return sorted(
        values,
        key=cmp_to_key(lambda left, right: compare_app_version_text(right, left)),
    )


def boot_loading_mode(installed_family: bytes, candidate_family: bytes) -> int:
    if (
        len(installed_family) != BOOT_FAMILY_SIZE
        or len(candidate_family) != BOOT_FAMILY_SIZE
    ):
        raise AppImageError(
            "installed and candidate BOT families must both contain exactly 3 bytes"
        )
    return (
        NORMAL_LOADING_MODE
        if installed_family == candidate_family
        else MAGIC_LOADING_MODE
    )


def loading_journal_status_offset(component_id: int) -> int:
    for field in LOADING_JOURNAL_STATUS_FIELDS:
        if component_id in field.component_ids:
            return field.offset
    raise AppImageError(f"unsupported loading-journal component id: {component_id}")


def _apply_staged_operation(
    files: dict[str, str],
    spec: StagedOperationSpec,
) -> None:
    if spec.operation == "remove":
        if spec.source is None:
            raise AppImageError(f"remove operation {spec.identifier} has no source")
        files.pop(spec.source, None)
        return
    if spec.operation == "copy":
        if spec.destination is None or spec.source is None:
            raise AppImageError(f"copy operation {spec.identifier} is incomplete")
        if spec.source == "candidate":
            value = "candidate"
        else:
            try:
                value = files[spec.source]
            except KeyError as error:
                raise AppImageError(
                    f"copy source {spec.source} is absent at {spec.identifier}"
                ) from error
        files[spec.destination] = value
        return
    if spec.operation == "rename":
        if spec.destination is None or spec.source is None:
            raise AppImageError(f"rename operation {spec.identifier} is incomplete")
        try:
            value = files.pop(spec.source)
        except KeyError as error:
            raise AppImageError(
                f"rename source {spec.source} is absent at {spec.identifier}"
            ) from error
        files[spec.destination] = value
        return
    raise AppImageError(
        f"unsupported staged operation {spec.operation} at {spec.identifier}"
    )


def simulate_staged_file_transitions() -> list[dict[str, Any]]:
    files = {"active": "installed", "backup": "installed"}

    def snapshot(completed_steps: int, last_step: str | None) -> dict[str, Any]:
        return {
            "completed_steps": completed_steps,
            "last_step": last_step,
            "files": {
                role: files[role]
                for role in ("active", "backup", "temporary")
                if role in files
            },
            "active_present": "active" in files,
            "installed_version_present": "installed" in files.values(),
            "candidate_version_present": "candidate" in files.values(),
        }

    states = [snapshot(0, None)]
    for completed_steps, spec in enumerate(STAGED_OPERATIONS, start=1):
        _apply_staged_operation(files, spec)
        states.append(snapshot(completed_steps, spec.identifier))
    return states


def end_around_word_sum(data: bytes) -> int:
    if len(data) % 4 != 0:
        raise AppImageError("word-sum input length must be divisible by four")
    total = 0
    for (raw_word,) in struct.iter_unpack("<I", data):
        word = int(raw_word)
        next_total = (total + word) & MASK32
        carry = int(next_total < total)
        total = (next_total + carry) & MASK32
    return total


def trailing_checksum_observation(data: bytes) -> dict[str, Any]:
    if len(data) < 8 or len(data) % 4 != 0:
        raise AppImageError("checksum observation requires at least two 32-bit words")
    prefix_sum = end_around_word_sum(data[:-4])
    stored = read_u32(data, len(data) - 4)
    validation_value = (prefix_sum + stored) & MASK32
    return {
        "size_bytes": len(data),
        "stored_trailing_word": hex32(stored),
        "prefix_end_around_sum": hex32(prefix_sum),
        "validation_value": hex32(validation_value),
        "valid_as_complete_descriptor_region": validation_value == 0,
    }


def family_logical_path(family: str, segments: tuple[str, ...]) -> str:
    if len(family) != 3 or not family.isascii() or not family.isalnum():
        raise AppImageError(f"invalid PLD family: {family!r}")
    return "/" + "/".join((family, *segments))


def pld_logical_path(selector: int, family: str) -> str:
    try:
        spec = next(item for item in PLD_PATH_SELECTORS if item.selector == selector)
    except StopIteration as error:
        raise AppImageError(f"unknown PLD path selector: 0x{selector:02x}") from error
    return family_logical_path(family, spec.segments)


def pld_big_endian_end_around_sum(data: bytes) -> int:
    if len(data) % 4 != 0:
        raise AppImageError("PLD word-sum input length must be divisible by four")
    total = 0
    for (raw_word,) in struct.iter_unpack(">I", data):
        word = int(raw_word)
        next_total = (total + word) & MASK32
        carry = int(next_total < total)
        total = (next_total + carry) & MASK32
    return total


def pld_trailing_checksum_observation(data: bytes) -> dict[str, Any]:
    if len(data) < 8 or len(data) % 4 != 0:
        raise AppImageError(
            "PLD checksum observation requires at least two 32-bit words"
        )
    prefix_sum = pld_big_endian_end_around_sum(
        data[:-PLD_CONTAINER_TRAILING_CHECKSUM_BYTES]
    )
    stored = struct.unpack_from(">I", data, len(data) - 4)[0]
    validation_value = (prefix_sum + stored) & MASK32
    return {
        "size_bytes": len(data),
        "stored_trailing_word": hex32(stored),
        "prefix_end_around_sum": hex32(prefix_sum),
        "validation_value": hex32(validation_value),
        "valid": validation_value == 0,
    }


def pld_container_observation(data: bytes) -> dict[str, Any]:
    minimum_size = (
        PLD_CONTAINER_SEGMENT_TABLE_OFFSET
        + PLD_CONTAINER_SEGMENT_RECORD_BYTES
        + PLD_CONTAINER_TRAILING_CHECKSUM_BYTES
    )
    if len(data) < minimum_size:
        raise AppImageError(
            f"PLD container is shorter than minimum {minimum_size} bytes"
        )
    if len(data) % 4 != 0:
        raise AppImageError("PLD container length must be divisible by four")
    segment_count = read_u32(data, PLD_CONTAINER_SEGMENT_COUNT_OFFSET)
    if (
        not PLD_CONTAINER_MINIMUM_SEGMENTS
        <= segment_count
        <= PLD_CONTAINER_MAXIMUM_SEGMENTS
    ):
        raise AppImageError(f"PLD segment count outside 1..128: {segment_count}")
    table_end = (
        PLD_CONTAINER_SEGMENT_TABLE_OFFSET
        + segment_count * PLD_CONTAINER_SEGMENT_RECORD_BYTES
    )
    payload_end = len(data) - PLD_CONTAINER_TRAILING_CHECKSUM_BYTES
    if table_end > payload_end:
        raise AppImageError("PLD segment table extends into the trailing checksum")

    segments: list[dict[str, Any]] = []
    declared_payload_size_bytes = 0
    for index in range(segment_count):
        record_offset = (
            PLD_CONTAINER_SEGMENT_TABLE_OFFSET
            + index * PLD_CONTAINER_SEGMENT_RECORD_BYTES
        )
        source_offset = read_u32(
            data,
            record_offset + PLD_CONTAINER_SEGMENT_OFFSET_FIELD,
        )
        size_bytes = read_u32(
            data,
            record_offset + PLD_CONTAINER_SEGMENT_SIZE_FIELD,
        )
        declared_payload_size_bytes += size_bytes
        end_offset = source_offset + size_bytes
        metadata = data[record_offset + 8 : record_offset + 0x20]
        segments.append(
            {
                "index": index,
                "record_file_offset": hex_offset(record_offset),
                "source_offset": hex_offset(source_offset),
                "size_bytes": size_bytes,
                "end_offset": hex_offset(end_offset),
                "within_file_before_checksum": end_offset <= payload_end,
                "metadata_hex": metadata.hex(),
            }
        )

    version_raw = data[:8]
    version_text = version_raw.split(b"\x00", 1)[0]
    try:
        version = version_text.decode("ascii")
    except UnicodeDecodeError:
        version = None
    return {
        "version_field": {
            "file_offset": hex_offset(0),
            "size_bytes": 8,
            "raw_hex": version_raw.hex(),
            "ascii_before_nul": version,
        },
        "segment_count": segment_count,
        "segment_count_file_offset": hex_offset(PLD_CONTAINER_SEGMENT_COUNT_OFFSET),
        "segment_table_file_offset": hex_offset(PLD_CONTAINER_SEGMENT_TABLE_OFFSET),
        "segment_record_size_bytes": PLD_CONTAINER_SEGMENT_RECORD_BYTES,
        "segments": segments,
        "all_segments_within_file_before_checksum": all(
            segment["within_file_before_checksum"] for segment in segments
        ),
        "declared_payload_size_bytes": declared_payload_size_bytes,
        "checksum": pld_trailing_checksum_observation(data),
    }

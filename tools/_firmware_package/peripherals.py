"""DSP and peripheral PLD/BTFW container parsers."""

from __future__ import annotations

import hashlib
from typing import Any

from tools._firmware_package.iso import (
    FirmwarePackageError,
    IsoImage,
    find_single_file,
    read_ascii_at,
    read_u32_at,
)
from tools.app_image import AppImageError
from tools.app_update_path import (
    pld_container_observation,
    pld_trailing_checksum_observation,
    trailing_checksum_observation,
)


def parse_dsp(data: bytes) -> dict[str, Any]:
    version = read_ascii_at(data, 0, 16, "DSP version")
    checksum = trailing_checksum_observation(data)
    if not checksum["valid_as_complete_descriptor_region"]:
        raise FirmwarePackageError(f"DSP trailing checksum is invalid for {version}")
    return {"version": version, "trailing_checksum": checksum}


def decode_fixed_ascii(data: bytes, field: str) -> str:
    try:
        return data.rstrip(b" \x00").decode("ascii")
    except UnicodeDecodeError as error:
        raise FirmwarePackageError(f"{field} is not ASCII") from error


def unclaimed_payload_ranges(
    data: bytes,
    first_payload_offset: int,
    payload_end: int,
    intervals: list[tuple[int, int]],
) -> list[dict[str, Any]]:
    cursor = first_payload_offset
    gaps: list[dict[str, Any]] = []
    for start, end in intervals:
        if start < cursor:
            raise FirmwarePackageError(
                "peripheral payload segments overlap or are unsorted"
            )
        if start > cursor:
            gap = data[cursor:start]
            gaps.append(
                {
                    "file_offset": f"0x{cursor:08x}",
                    "size_bytes": len(gap),
                    "sha256": hashlib.sha256(gap).hexdigest(),
                    "all_zero": not any(gap),
                }
            )
        cursor = end
    if cursor > payload_end:
        raise FirmwarePackageError(
            "peripheral payload segment exceeds checksum boundary"
        )
    if cursor < payload_end:
        gap = data[cursor:payload_end]
        gaps.append(
            {
                "file_offset": f"0x{cursor:08x}",
                "size_bytes": len(gap),
                "sha256": hashlib.sha256(gap).hexdigest(),
                "all_zero": not any(gap),
            }
        )
    return gaps


def parse_common_peripheral_container(data: bytes) -> dict[str, Any]:
    try:
        observation = pld_container_observation(data)
    except AppImageError as error:
        raise FirmwarePackageError(f"invalid common PLD container: {error}") from error
    if not observation["all_segments_within_file_before_checksum"]:
        raise FirmwarePackageError("common PLD segment exceeds checksum boundary")
    if not observation["checksum"]["valid"]:
        raise FirmwarePackageError("common PLD trailing checksum is invalid")

    count = observation["segment_count"]
    table_end = 0x50 + count * observation["segment_record_size_bytes"]
    payload_end = len(data) - 4
    intervals: list[tuple[int, int]] = []
    segments = []
    for record in observation["segments"]:
        source_offset = int(record["source_offset"], 16)
        size_bytes = record["size_bytes"]
        end_offset = source_offset + size_bytes
        if source_offset < table_end:
            raise FirmwarePackageError("common PLD payload overlaps its segment table")
        metadata = bytes.fromhex(record["metadata_hex"])
        payload = data[source_offset:end_offset]
        intervals.append((source_offset, end_offset))
        segments.append(
            {
                **record,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "metadata_ascii_observation": {
                    "first_8_bytes": decode_fixed_ascii(
                        metadata[:8], "common PLD segment metadata prefix"
                    ),
                    "remaining_16_bytes": decode_fixed_ascii(
                        metadata[8:], "common PLD segment metadata suffix"
                    ),
                },
            }
        )
    gaps = unclaimed_payload_ranges(data, table_end, payload_end, intervals)
    return {
        **observation,
        "format": "pld_common_segment_container",
        "segments": segments,
        "segment_table_end_file_offset": f"0x{table_end:08x}",
        "payload_end_file_offset": f"0x{payload_end:08x}",
        "unclaimed_payload_ranges": gaps,
        "segments_exactly_cover_payload_area": not gaps,
        "evidence_boundary": (
            "The exact bytes conform to the recovered common PLD segment and "
            "big-endian checksum structure. This does not establish target-unit "
            "compatibility or authorize an upload."
        ),
    }


def _parse_btfw_record(
    data: bytes,
    index: int,
    record_offset: int,
    version: str,
    bounds: tuple[int, int, int],
) -> tuple[dict[str, Any], tuple[int, int]]:
    record_stride, table_end, payload_end = bounds
    source_offset = read_u32_at(
        data, record_offset, f"BTFW record {index} source offset"
    )
    size_bytes = read_u32_at(data, record_offset + 4, f"BTFW record {index} size")
    end_offset = source_offset + size_bytes
    if not size_bytes:
        raise FirmwarePackageError(f"BTFW record {index} has an empty payload")
    if source_offset < table_end or end_offset > payload_end:
        raise FirmwarePackageError(
            f"BTFW record {index} payload is outside the payload area"
        )
    name = decode_fixed_ascii(
        data[record_offset + 0x10 : record_offset + 0x18],
        f"BTFW record {index} name",
    )
    extension = decode_fixed_ascii(
        data[record_offset + 0x18 : record_offset + 0x1C],
        f"BTFW record {index} extension",
    )
    if name == "BTFW." and extension == "sub":
        role = "sub_firmware"
    elif name == f"{version}." and extension == "mot":
        role = "motor_firmware"
    else:
        raise FirmwarePackageError(
            f"BTFW record {index} has an unsupported name pair {name!r}/{extension!r}"
        )
    payload = data[source_offset:end_offset]
    record = {
        "index": index,
        "record_file_offset": f"0x{record_offset:08x}",
        "source_offset": f"0x{source_offset:08x}",
        "size_bytes": size_bytes,
        "end_offset": f"0x{end_offset:08x}",
        "sha256": hashlib.sha256(payload).hexdigest(),
        "date_field": decode_fixed_ascii(
            data[record_offset + 8 : record_offset + 0x10],
            f"BTFW record {index} date",
        ),
        "name": name,
        "extension": extension,
        "role": role,
        "u32_at_record_offset_0x1c": read_u32_at(
            data,
            record_offset + 0x1C,
            f"BTFW record {index} u32 at 0x1c",
        ),
        "opaque_tail_hex": data[
            record_offset + 0x20 : record_offset + record_stride
        ].hex(),
    }
    return record, (source_offset, end_offset)


def parse_btfw_container(data: bytes) -> dict[str, Any]:
    record_table_offset = 0x50
    minimum_size = record_table_offset + 2 * 0x50 + 4
    if len(data) < minimum_size or len(data) % 4:
        raise FirmwarePackageError("BTFW container has an invalid size")
    version_raw = data[:8]
    version = decode_fixed_ascii(version_raw, "BTFW version")
    if not version:
        raise FirmwarePackageError("BTFW version is empty")
    file_count = read_u32_at(data, 0x40, "BTFW file count")
    record_stride = read_u32_at(data, 0x44, "BTFW record stride")
    if file_count != 2:
        raise FirmwarePackageError(f"BTFW file count must be 2, got {file_count}")
    if record_stride != 0x50:
        raise FirmwarePackageError(
            f"BTFW record stride must be 0x50, got 0x{record_stride:x}"
        )

    payload_end = len(data) - 4
    table_end = record_table_offset + file_count * record_stride
    bounds = (record_stride, table_end, payload_end)
    records = []
    intervals: list[tuple[int, int]] = []
    for index in range(file_count):
        record_offset = record_table_offset + index * record_stride
        record, interval = _parse_btfw_record(
            data, index, record_offset, version, bounds
        )
        records.append(record)
        intervals.append(interval)

    checksum = pld_trailing_checksum_observation(data)
    if not checksum["valid"]:
        raise FirmwarePackageError("BTFW trailing checksum is invalid")
    role_counts = {
        role: sum(record["role"] == role for record in records)
        for role in ("sub_firmware", "motor_firmware")
    }
    if role_counts != {"sub_firmware": 1, "motor_firmware": 1}:
        raise FirmwarePackageError(
            "BTFW container must contain exactly one sub and one motor payload"
        )
    gaps = unclaimed_payload_ranges(data, table_end, payload_end, intervals)
    motor_record = next(
        record for record in records if record["role"] == "motor_firmware"
    )
    return {
        "format": "btfw_two_record_container",
        "version_field": {
            "file_offset": "0x00000000",
            "size_bytes": 8,
            "raw_hex": version_raw.hex(),
            "ascii_before_nul": version,
        },
        "file_count": file_count,
        "file_count_file_offset": "0x00000040",
        "record_stride_bytes": record_stride,
        "record_stride_file_offset": "0x00000044",
        "record_table_file_offset": f"0x{record_table_offset:08x}",
        "record_table_end_file_offset": f"0x{table_end:08x}",
        "records": records,
        "motor_record_index": motor_record["index"],
        "payload_end_file_offset": f"0x{payload_end:08x}",
        "unclaimed_payload_ranges": gaps,
        "checksum": checksum,
        "runtime_reader_contract": {
            "file_count_seek_offset": "0x00000040",
            "required_file_count": 2,
            "first_name_probe_offset": "0x00000060",
            "second_name_probe_offset": "0x000000b0",
            "first_record_offset": "0x00000050",
            "second_record_offset": "0x000000a0",
            "selected_record_fields": [
                "little-endian source offset",
                "little-endian size",
            ],
        },
        "evidence_boundary": (
            "The record geometry and selected motor-record fields are bound to the "
            "reviewed APP reader. Whole-file checksum conformance is a direct byte "
            "observation and does not by itself identify the runtime checksum consumer."
        ),
    }


def analyze_peripheral_payloads(
    iso: IsoImage,
    family: str,
    files_by_path: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    specs = (
        ("SUB_CPU", "SUB_CPU", parse_common_peripheral_container),
        ("DVD_MEC", "DVD_MEC", parse_common_peripheral_container),
        ("BTFW", "BTFW", parse_btfw_container),
    )
    payloads: list[dict[str, Any]] = []
    for component, directory, parser in specs:
        prefix = f"ZZPROG/{family}/ECU_UP/{directory}/"
        entry = find_single_file(iso.entries, prefix)
        data = iso.read_file(entry)
        payloads.append(
            {
                "component": component,
                "path": entry.path,
                "size_bytes": entry.size_bytes,
                "sha256": files_by_path[entry.path]["sha256"],
                "container": parser(data),
            }
        )

    ecu_prefix = f"ZZPROG/{family}/ECU_UP/"
    source_files = sorted(
        entry.path
        for entry in iso.entries
        if not entry.is_directory and entry.path.startswith(ecu_prefix)
    )
    expected_files = sorted(str(payload["path"]) for payload in payloads)
    if source_files != expected_files:
        raise FirmwarePackageError(
            f"unexpected {family} peripheral source files: {source_files}"
        )
    empty_directories = sorted(
        entry.path
        for entry in iso.entries
        if entry.is_directory
        and entry.path.startswith(ecu_prefix)
        and not any(
            not candidate.is_directory and candidate.path.startswith(f"{entry.path}/")
            for candidate in iso.entries
        )
    )
    return {
        "payload_file_count": len(payloads),
        "payloads": payloads,
        "empty_source_directories": empty_directories,
        "all_payload_checksums_valid": all(
            payload["container"]["checksum"]["valid"] for payload in payloads
        ),
        "scope_boundary": (
            "Only the three in-scope peripheral firmware files are read. Empty audio, "
            "display, and DTV directories are recorded without synthesizing payloads."
        ),
    }

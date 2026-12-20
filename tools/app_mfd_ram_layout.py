#!/usr/bin/env python3
"""Verify and compose the fixed APP MFD runtime-state reservation fixture."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 2
MASK32 = 0xFFFFFFFF
TARGET_APP_SHA256 = (
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)

ORIGINAL_POOL_BOUNDARY = 0x0ECCD510
RESERVATION_SIZE = 0x1000
RESERVED_END_EXCLUSIVE = ORIGINAL_POOL_BOUNDARY + RESERVATION_SIZE
BOUNDARY_FILE_OFFSETS = (0x24, 0x2D8)
BOUNDARY_LITERAL_ADDRESS = 0x09F65148

ROOT_MEMORY_SIZE = 0x1F40
INTERRUPT_STACK_SIZE = 0x1F40
MEMORY_END_CONSTANT = 0x14F7C000
NOMINAL_PARTITION_END = MEMORY_END_CONSTANT - ROOT_MEMORY_SIZE

MAX_DESCRIPTOR_COUNT = 17
MAX_DESCRIPTOR_BLOB_SIZE = 708
DESCRIPTOR_SLOT_SIZE = 712
MAILBOX_SIZE = 40
SHADOW_STATE_SIZE = 12
CAN_REGISTRATION_REQUEST_SIZE = 40
STAGE1_CONTAINER_MAX_FILE_SIZE = 1407


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    address: int
    width_bytes: int
    expected_value: int


@dataclass(frozen=True)
class StorageRegion:
    identifier: str
    offset: int
    size_bytes: int
    purpose: str


REVIEWED_REGIONS = (
    RegionSpec(
        "primary_initializer",
        0x092A4DC0,
        168,
        "acfd7a42b8454c86a1cc8562bd44fb333efb146f50284b1cab99b0cba3c39ee2",
    ),
    RegionSpec(
        "memory_end_constant_getter",
        0x08003740,
        24,
        "e7f2af416a61399b1d0f9a5d956415fca1026ea508ada80a2c0a66d1814a3af4",
    ),
    RegionSpec(
        "memory_end_cached_getter",
        0x08003760,
        36,
        "44c8b185341ed2a543fe31f4e46b85dbb2717d121619cb7e16cc57c348631632",
    ),
    RegionSpec(
        "kernel_initialization",
        0x0936A100,
        288,
        "ab213c92dfabfcebde544589d49d0eee9a9fd4188937785c998790399ab658ec",
    ),
    RegionSpec(
        "byte_fill",
        0x092E1AC0,
        132,
        "c20f3e1b21f410143e641e4ba0eeb4d81a8f1db1240ac0ce086504289d01fb7c",
    ),
    RegionSpec(
        "root_task",
        0x092A4EC0,
        444,
        "7f77263459de28ac07a62caa518b906e0a1c5c5f9846fc18c03fd06e42795b6b",
    ),
    RegionSpec(
        "memory_initialization_forwarder",
        0x093417A0,
        38,
        "bcd6ffede1e6aedd3bac72c0c2ae9e77c4028e6fea54af82b6a2913dbc895ed7",
    ),
    RegionSpec(
        "main_partition_initialization",
        0x09342020,
        110,
        "fcf85650f172c29536e0f8ffac4a4898f80a057e90d69e5dfe0e1a4798f5e8ab",
    ),
    RegionSpec(
        "osm_malloc",
        0x08209608,
        88,
        "3be4df6b2c2bec48517b4b67a01bed46023bdcbe54146db45765756615f71a49",
    ),
    RegionSpec(
        "system_partition_malloc",
        0x09342C80,
        22,
        "550038494f08d1d1086d3b4d954503730a5a80d94fc68be6f549ed851ae5f1ac",
    ),
)

REVIEWED_LITERALS = (
    LiteralSpec("root_memory_size", 0x092A4E68, 2, ROOT_MEMORY_SIZE),
    LiteralSpec("memory_end_getter", 0x092A4EA4, 4, 0x08003760),
    LiteralSpec("pool_boundary_pointer", 0x092A4EA8, 4, BOUNDARY_LITERAL_ADDRESS),
    LiteralSpec("kernel_initialization_target", 0x092A4EAC, 4, 0x0936A100),
    LiteralSpec("root_task_entry", 0x092A4EB0, 4, 0x092A4EC0),
    LiteralSpec(
        "pool_boundary_value",
        BOUNDARY_LITERAL_ADDRESS,
        4,
        ORIGINAL_POOL_BOUNDARY,
    ),
    LiteralSpec("memory_end_cache_storage", 0x08003758, 4, 0x09F6512C),
    LiteralSpec("memory_end_value", 0x0800375C, 4, MEMORY_END_CONSTANT),
    LiteralSpec("cached_memory_end_storage", 0x08003784, 4, 0x09F65130),
    LiteralSpec("memory_end_constant_target", 0x08003788, 4, 0x08003740),
    LiteralSpec("kernel_root_memory_size_storage", 0x0936A230, 4, 0x0ECCCEB4),
    LiteralSpec("kernel_interrupt_stack_end_storage", 0x0936A240, 4, 0x0ECCCECC),
    LiteralSpec("kernel_byte_fill_target", 0x0936A244, 4, 0x092E1AC0),
    LiteralSpec("kernel_interrupt_stack_start_storage", 0x0936A248, 4, 0x0ECCCED8),
    LiteralSpec("kernel_address_segment_getter", 0x0936A250, 4, 0x092E5820),
    LiteralSpec("kernel_pool_end_storage", 0x0936A260, 4, 0x0ECCCED4),
    LiteralSpec("kernel_root_tcb_storage", 0x0936A264, 4, 0x0ECCD004),
    LiteralSpec("kernel_root_task_name", 0x0936A268, 4, 0x09F62600),
    LiteralSpec("kernel_task_initializer", 0x0936A26C, 4, 0x0936DDA0),
    LiteralSpec("kernel_task_starter", 0x0936A274, 4, 0x0936E160),
    LiteralSpec("root_memory_initialization", 0x092A5084, 4, 0x093417A0),
    LiteralSpec("memory_library_initialization", 0x093417C8, 4, 0x09341720),
    LiteralSpec("partition_initialization", 0x093417CC, 4, 0x09342020),
    LiteralSpec("partition_builder", 0x0934209C, 4, 0x09342180),
    LiteralSpec("system_partition_from_root", 0x093420B0, 4, 0x0CB5CCD4),
    LiteralSpec("osm_partition_malloc_target", 0x08209664, 4, 0x09342C80),
    LiteralSpec("system_partition_from_malloc", 0x09342C9C, 4, 0x0CB5CCD4),
)


def storage_regions() -> tuple[StorageRegion, ...]:
    return (
        StorageRegion(
            "control",
            0x000,
            0x100,
            "loader, generation, registration, reload, and diagnostic control",
        ),
        StorageRegion(
            "descriptor_slot_0",
            0x100,
            DESCRIPTOR_SLOT_SIZE,
            "complete MFDP artifact plus one-byte oversize sentinel and alignment",
        ),
        StorageRegion(
            "descriptor_slot_1",
            0x3C8,
            DESCRIPTOR_SLOT_SIZE,
            "complete MFDP artifact plus one-byte oversize sentinel and alignment",
        ),
        StorageRegion(
            "frame_mailboxes",
            0x690,
            MAX_DESCRIPTOR_COUNT * MAILBOX_SIZE,
            "17 two-slot callback mailboxes with generation words",
        ),
        StorageRegion(
            "descriptor_shadow_state",
            0x938,
            MAX_DESCRIPTOR_COUNT * SHADOW_STATE_SIZE,
            "value, last-valid tick, and status word for 17 scalar routes",
        ),
        StorageRegion(
            "registration_handles",
            0xA04,
            MAX_DESCRIPTOR_COUNT * 4,
            "one 32-bit CAN manager handle per possible unique identifier",
        ),
        StorageRegion(
            "registration_request",
            0xA48,
            CAN_REGISTRATION_REQUEST_SIZE,
            "one exact 40-byte generation-1 registration request",
        ),
        StorageRegion(
            "callback_snapshot",
            0xA70,
            0x10,
            "one aligned frame snapshot used by the periodic worker",
        ),
        StorageRegion(
            "stage1_core_slot",
            0xA80,
            RESERVATION_SIZE - 0xA80,
            (
                "fixed 1408-byte stage-1 core slot; the stage-0 reader accepts at "
                "most 1407 bytes and reserves the last byte as an oversize sentinel"
            ),
        ),
    )


def validate_storage_layout(
    regions: tuple[StorageRegion, ...] | None = None,
) -> tuple[StorageRegion, ...]:
    checked = storage_regions() if regions is None else regions
    cursor = 0
    for region in checked:
        if region.offset != cursor:
            raise AppImageError(f"storage gap or overlap before {region.identifier}")
        if region.offset % 4 or region.size_bytes % 4:
            raise AppImageError(f"storage region {region.identifier} is not word aligned")
        cursor += region.size_bytes
    if cursor != RESERVATION_SIZE:
        raise AppImageError("storage layout does not fill the reservation")
    if DESCRIPTOR_SLOT_SIZE < MAX_DESCRIPTOR_BLOB_SIZE + 1:
        raise AppImageError("descriptor slot lacks the oversize sentinel")
    return checked


def derive_memory_contract(boundary: int) -> dict[str, int]:
    if boundary & 3:
        raise AppImageError("pool boundary is not word aligned")
    interrupt_stack_end = boundary + INTERRUPT_STACK_SIZE
    if interrupt_stack_end > NOMINAL_PARTITION_END:
        raise AppImageError("interrupt stack crosses the nominal partition end")
    return {
        "kernel_pool_start": boundary,
        "interrupt_stack_end": interrupt_stack_end,
        "nominal_partition_end": NOMINAL_PARTITION_END,
        "nominal_partition_size": NOMINAL_PARTITION_END - interrupt_stack_end,
    }


def end_around_word_sum(data: bytes) -> int:
    if len(data) % 4:
        raise AppImageError("checksum input size is not divisible by four")
    total = 0
    for (word,) in struct.iter_unpack("<I", data):
        previous = total
        total = (total + word) & MASK32
        if total < previous:
            total = (total + 1) & MASK32
    return total


def verify_region(data: bytes, mapping: AddressMap, spec: RegionSpec) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.size_bytes)
    contents = data[offset : offset + spec.size_bytes]
    actual = hashlib.sha256(contents).hexdigest()
    if actual != spec.sha256:
        raise AppImageError(f"{spec.identifier} region SHA-256 mismatch")
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual,
    }


def verify_literal(data: bytes, mapping: AddressMap, spec: LiteralSpec) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.width_bytes)
    if spec.width_bytes == 2:
        actual = read_u16(data, offset)
        rendered = f"0x{actual:04x}"
    elif spec.width_bytes == 4:
        actual = read_u32(data, offset)
        rendered = hex32(actual)
    else:
        raise AppImageError(f"unsupported literal width for {spec.identifier}")
    if actual != spec.expected_value:
        raise AppImageError(f"{spec.identifier} literal mismatch")
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "width_bytes": spec.width_bytes,
        "value": rendered,
        "bytes": data[offset : offset + spec.width_bytes].hex(),
    }


def verify_boundary_occurrences(data: bytes, mapping: AddressMap) -> list[dict[str, Any]]:
    expected_offsets = (
        *BOUNDARY_FILE_OFFSETS,
        mapping.address_to_offset(BOUNDARY_LITERAL_ADDRESS, 4),
    )
    needle = struct.pack("<I", ORIGINAL_POOL_BOUNDARY)
    observed = []
    cursor = 0
    while True:
        offset = data.find(needle, cursor)
        if offset < 0:
            break
        observed.append(offset)
        cursor = offset + 1
    if tuple(observed) != expected_offsets:
        raise AppImageError("pool boundary occurrence set mismatch")
    return [
        {
            "file_offset": hex_offset(offset),
            "mapped_address": hex32(mapping.offset_to_address(offset, 4)),
            "value": hex32(ORIGINAL_POOL_BOUNDARY),
            "bytes": data[offset : offset + 4].hex(),
        }
        for offset in observed
    ]


def _patch_record(
    identifier: str,
    address: int,
    offset: int,
    original: bytes,
    modified: bytes,
) -> dict[str, Any]:
    if len(original) != len(modified):
        raise AppImageError(f"{identifier} patch changes length")
    return {
        "id": identifier,
        "address": hex32(address),
        "file_offset": hex_offset(offset),
        "size_bytes": len(original),
        "expected_original_bytes": original.hex(),
        "modified_bytes": modified.hex(),
    }


def compose_reservation_fixture(
    data: bytes,
    mapping: AddressMap,
) -> tuple[bytes, dict[str, Any]]:
    output = bytearray(data)
    patches = []
    locations = (
        ("primary_header_pool_boundary", BOUNDARY_FILE_OFFSETS[0]),
        ("duplicate_header_pool_boundary", BOUNDARY_FILE_OFFSETS[1]),
        (
            "kernel_pool_boundary_literal",
            mapping.address_to_offset(BOUNDARY_LITERAL_ADDRESS, 4),
        ),
    )
    expected = struct.pack("<I", ORIGINAL_POOL_BOUNDARY)
    modified = struct.pack("<I", RESERVED_END_EXCLUSIVE)
    for identifier, offset in locations:
        original = bytes(output[offset : offset + 4])
        if original != expected:
            raise AppImageError(f"{identifier} patch precondition mismatch")
        address = mapping.offset_to_address(offset, 4)
        patches.append(_patch_record(identifier, address, offset, original, modified))
        output[offset : offset + 4] = modified

    checksum_offset = len(output) - 4
    original_checksum = bytes(output[checksum_offset:])
    prefix_sum = end_around_word_sum(bytes(output[:-4]))
    checksum = struct.pack("<I", (-prefix_sum) & MASK32)
    patches.append(
        _patch_record(
            "trailing_checksum",
            mapping.offset_to_address(checksum_offset, 4),
            checksum_offset,
            original_checksum,
            checksum,
        )
    )
    output[checksum_offset:] = checksum
    candidate = bytes(output)
    validation = (
        end_around_word_sum(candidate[:-4]) + read_u32(candidate, checksum_offset)
    ) & MASK32
    if validation:
        raise AppImageError("reservation fixture trailing checksum is invalid")

    changed = sum(original != candidate[index] for index, original in enumerate(data))
    return candidate, {
        "size_bytes": len(candidate),
        "sha256": hashlib.sha256(candidate).hexdigest(),
        "changed_byte_count": changed,
        "trailing_checksum": {
            "file_offset": hex_offset(checksum_offset),
            "stored_word": hex32(read_u32(candidate, checksum_offset)),
            "validation_value": hex32(validation),
        },
        "patches": patches,
    }


def write_idempotent(path: Path, contents: bytes) -> None:
    if path.exists():
        try:
            existing = path.read_bytes()
        except OSError as error:
            raise AppImageError(f"cannot read existing output {path}: {error}") from error
        if existing != contents:
            raise AppImageError(f"refusing to overwrite different output {path}")
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
    except OSError as error:
        raise AppImageError(f"cannot write reservation fixture {path}: {error}") from error


def analyze_app(
    app_path: Path,
    manifest_record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> tuple[dict[str, Any], bytes]:
    data, actual_sha256 = verify_input(app_path, manifest_record)
    if actual_sha256 != TARGET_APP_SHA256:
        raise AppImageError("APP.BIN is not the supported RAM-layout target")
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    regions = [verify_region(data, mapping, spec) for spec in REVIEWED_REGIONS]
    literals = [verify_literal(data, mapping, spec) for spec in REVIEWED_LITERALS]
    occurrences = verify_boundary_occurrences(data, mapping)
    root_task_name_offset = mapping.address_to_offset(0x09F62600, 10)
    if data[root_task_name_offset : root_task_name_offset + 10] != b"tRootTask\0":
        raise AppImageError("root task name mismatch")

    original_contract = derive_memory_contract(ORIGINAL_POOL_BOUNDARY)
    reserved_contract = derive_memory_contract(RESERVED_END_EXCLUSIVE)
    if (
        original_contract["nominal_partition_size"]
        - reserved_contract["nominal_partition_size"]
        != RESERVATION_SIZE
    ):
        raise AppImageError("reservation does not reduce the nominal partition by 4 KiB")
    if RESERVED_END_EXCLUSIVE > original_contract["interrupt_stack_end"]:
        raise AppImageError("reservation is not contained in the stock interrupt stack")

    layout = validate_storage_layout()
    original_checksum_offset = len(data) - 4
    original_validation = (
        end_around_word_sum(data[:-4]) + read_u32(data, original_checksum_offset)
    ) & MASK32
    if original_validation:
        raise AppImageError("source APP trailing checksum is invalid")
    candidate, candidate_record = compose_reservation_fixture(data, mapping)

    report = {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "fixed RAM ownership and capacity fixture; no functional loader or "
            "descriptor producer; not approved for target deployment"
        ),
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
            "trailing_checksum": {
                "file_offset": hex_offset(original_checksum_offset),
                "stored_word": hex32(read_u32(data, original_checksum_offset)),
                "validation_value": hex32(original_validation),
            },
        },
        "reviewed_regions": regions,
        "reviewed_literals": literals,
        "kernel_memory_contract": {
            "classification": (
                "The exact call shape, tRootTask name, stack preparation, root-memory "
                "handoff, and partition initialization match a six-argument kernel "
                "initialization contract. Names are semantic reconstruction from the "
                "verified control flow."
            ),
            "arguments": [
                {"position": 1, "role": "root task entry", "value": hex32(0x092A4EC0)},
                {
                    "position": 2,
                    "role": "root memory size",
                    "value": hex32(ROOT_MEMORY_SIZE),
                },
                {
                    "position": 3,
                    "role": "memory pool start",
                    "value": hex32(ORIGINAL_POOL_BOUNDARY),
                },
                {
                    "position": 4,
                    "role": "memory pool end",
                    "value": hex32(MEMORY_END_CONSTANT),
                },
                {
                    "position": 5,
                    "role": "interrupt stack size",
                    "value": hex32(INTERRUPT_STACK_SIZE),
                },
                {"position": 6, "role": "lockout level", "value": hex32(0x0D)},
            ],
            "stock": {key: hex32(value) for key, value in original_contract.items()},
            "with_reservation": {
                key: hex32(value) for key, value in reserved_contract.items()
            },
            "partition_size_reduction_bytes": RESERVATION_SIZE,
            "runtime_address_boundary": (
                "The kernel normalizes address-segment bits before the root handoff. "
                "The 0x1000 start delta and size reduction are invariant; the report's "
                "absolute partition values are the pre-normalization arithmetic."
            ),
            "handoff": {
                "root_task_first_call": hex32(0x093417A0),
                "main_partition_initializer": hex32(0x09342020),
                "system_partition_control": hex32(0x0CB5CCD4),
                "osm_malloc": hex32(0x08209608),
                "rule": (
                    "The root task forwards its first two incoming arguments unchanged "
                    "to the main partition builder. OSM_Malloc uses the same partition."
                ),
            },
        },
        "reservation": {
            "strategy": "advance the fixed kernel memory-pool start by 4096 bytes",
            "start": hex32(ORIGINAL_POOL_BOUNDARY),
            "end_exclusive": hex32(RESERVED_END_EXCLUSIVE),
            "size_bytes": RESERVATION_SIZE,
            "word_alignment_bytes": 4,
            "boundary_occurrences": occurrences,
            "stock_write_interval": {
                "start": hex32(original_contract["kernel_pool_start"]),
                "end_exclusive": hex32(original_contract["interrupt_stack_end"]),
                "size_bytes": INTERRUPT_STACK_SIZE,
                "relationship": (
                    "the complete reservation lies inside this stock-filled interval"
                ),
            },
            "ownership_result": (
                "Advancing all three boundary words moves the interrupt stack and main "
                "partition start together. The reserved interval is excluded from both."
            ),
            "runtime_limit": (
                "Static ownership and the exact 4096-byte partition reduction are "
                "established. Live worst-case partition headroom remains a target measurement."
            ),
        },
        "storage_layout": {
            "base_address": hex32(ORIGINAL_POOL_BOUNDARY),
            "end_address_exclusive": hex32(RESERVED_END_EXCLUSIVE),
            "size_bytes": RESERVATION_SIZE,
            "maximum_descriptor_blob_size": MAX_DESCRIPTOR_BLOB_SIZE,
            "descriptor_slot_size": DESCRIPTOR_SLOT_SIZE,
            "maximum_frame_and_descriptor_count": MAX_DESCRIPTOR_COUNT,
            "stage1_container_maximum_size": STAGE1_CONTAINER_MAX_FILE_SIZE,
            "regions": [
                {
                    "id": region.identifier,
                    "offset": hex32(region.offset),
                    "address": hex32(ORIGINAL_POOL_BOUNDARY + region.offset),
                    "end_address_exclusive": hex32(
                        ORIGINAL_POOL_BOUNDARY + region.offset + region.size_bytes
                    ),
                    "size_bytes": region.size_bytes,
                    "purpose": region.purpose,
                }
                for region in layout
            ],
            "parsed_table_policy": (
                "Validated canonical records remain in their aligned descriptor slot; "
                "the target worker does not require a second parsed-table copy."
            ),
        },
        "reservation_fixture": {
            **candidate_record,
            "artifact_policy": (
                "generated local work product; do not commit or write to physical media"
            ),
            "behavior": (
                "changes only the three pool-boundary words and APP checksum; reserves "
                "RAM but installs no reader, callback, decoder, or publisher"
            ),
        },
        "implementation_boundary": {
            "established": [
                "exact kernel memory-pool start, end getter, and two 8000-byte sizes",
                "stock write access across the complete proposed reservation",
                "root-task handoff to the system partition used by OSM_Malloc",
                "fixed nonoverlapping 4096-byte descriptor runtime layout",
                "fixed 1408-byte stage-1 core slot with an in-buffer oversize sentinel",
                "three exact boundary patches and complete fixture output identity",
            ],
            "unresolved": [
                "live worst-case system-partition headroom on the target configuration",
                "target execution proof for the separately assembled stage-0 and stage-1 path",
                "functional stage-1 callback, dynamic-module loader, decoder, and HMI publisher",
                "target stack, timing, and registration-capacity measurements",
                "duplicate-media boot and rollback validation",
            ],
            "deployable": False,
            "source_app_modified": False,
            "physical_media_modified": False,
        },
        "interpretation_limits": [
            (
                "The two duplicated image-header boundary words are kept consistent, "
                "but their external loader implementation is not present in APP.BIN."
            ),
            (
                "The stock byte fill proves mapped writable RAM, not unused runtime "
                "partition headroom."
            ),
            (
                "The reservation fixture intentionally changes memory allocation and "
                "is not a behavior-preserving patch."
            ),
            "No source image, physical medium, target hardware, or CAN bus was modified.",
        ],
    }
    return report, candidate


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN identity",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument(
        "--patched-output",
        type=Path,
        help="optional ignored output; existing different files are preserved",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        manifest_record = load_manifest_record(args.manifest, args.manifest_path)
        report, candidate = analyze_app(
            args.app,
            manifest_record,
            args.manifest_path,
        )
        if args.patched_output:
            write_idempotent(args.patched_output, candidate)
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

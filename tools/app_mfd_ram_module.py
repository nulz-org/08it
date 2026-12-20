#!/usr/bin/env python3
"""Verify APP primitives and executable placement for a RAM-loaded MFD module."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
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
        pc_relative_long_literal_address,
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
        pc_relative_long_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )


SCHEMA_VERSION = 3
MASK32 = 0xFFFFFFFF
TARGET_APP_SHA256 = (
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)

NOP_PATTERN = bytes.fromhex("0900")
MINIMUM_USEFUL_NOP_RUN = 128
CODE_CAVE_ADDRESS = 0x082D9680
CODE_CAVE_END_EXCLUSIVE = 0x082D9800
CODE_CAVE_SIZE = CODE_CAVE_END_EXCLUSIVE - CODE_CAVE_ADDRESS

STAGE0_SOURCE_LOGICAL_PATH = "patches/app-mfd-ram-module-stage0.s"
STAGE0_SOURCE_SHA256 = (
    "0324c98f38df6bcb1e3d5ec06019d2f90cf9dfbd83fd03ba202c5716681c9de3"
)
STAGE0_BLOB_SHA256 = (
    "49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c"
)
STAGE0_USED_BYTES = 382

CONTROL_BLOCK_ADDRESS = 0x0ECCD510
STAGE1_BUFFER_ADDRESS = 0x0ECCDF90
STAGE1_BUFFER_CAPACITY = 0x580
STAGE1_ENTRY_ADDRESS = STAGE1_BUFFER_ADDRESS + 0x0C
STAGE1_HEADER_SIZE = 0x0C
STAGE1_MAX_FILE_SIZE = STAGE1_BUFFER_CAPACITY - 1
STAGE1_MIN_FILE_SIZE = STAGE1_HEADER_SIZE + 2
STAGE1_MAGIC_BYTES = b"MFD1"
STAGE1_MAGIC_WORD = int.from_bytes(STAGE1_MAGIC_BYTES, "little")
STAGE1_PATH = "/x/MFD1"
MFD_INIT_READY_OFFSET = 0x08
MFD_INIT_READY_VALUE = 1

ORIGINAL_POOL_BOUNDARY = 0x0ECCD510
RESERVED_POOL_BOUNDARY = ORIGINAL_POOL_BOUNDARY + 0x1000
POOL_BOUNDARY_FILE_OFFSETS = (0x24, 0x2D8)
POOL_BOUNDARY_LITERAL_ADDRESS = 0x09F65148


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
    expected_value: int


@dataclass(frozen=True)
class InstructionSpec:
    identifier: str
    address: int
    expected_opcode: int
    meaning: str


@dataclass(frozen=True)
class CStringSpec:
    identifier: str
    address: int
    expected: str


@dataclass(frozen=True)
class HookSpec:
    identifier: str
    instruction_addresses: tuple[int, ...]
    literal_address: int
    original_target: int
    wrapper_address: int


@dataclass(frozen=True)
class BlobLiteralSpec:
    identifier: str
    address: int
    width_bytes: int
    expected_value: int


REVIEWED_REGIONS = (
    RegionSpec(
        "graphics_cache_call_precedent",
        0x0803B14C,
        194,
        "be297f9483d06e26008179126a44a85138d3ab4ddfe5ea1ffa10cf39cb426037",
    ),
    RegionSpec(
        "cache_flush_dispatch_wrapper",
        0x0933A300,
        32,
        "e66600124c459488284213bfe841373b640a3dd1352d438f2508d6e3d862e859",
    ),
    RegionSpec(
        "cache_invalidate_dispatch_wrapper",
        0x0933A340,
        32,
        "c5114104062b519431ff3b428bdf8fa162e66a91572d05f0a446eba5ce9202c2",
    ),
    RegionSpec(
        "cache_dispatch_initialization",
        0x092E1FC0,
        534,
        "3d6d19c315790f6c974fd933e13b17ec32d539b349e906d64d80dd11458adec5",
    ),
    RegionSpec(
        "combined_cache_sync",
        0x092E2E40,
        64,
        "f2e18ce36b4bbfa2745a8ddc8cad801c7146730e17fac7967aff3ea5ca9d4efb",
    ),
    RegionSpec(
        "dynamic_word_write_and_sync",
        0x092E58C0,
        236,
        "45cc236be6c67439e18289f88557e95031955a6a4c6de47374a5f1e5e2c1209b",
    ),
    RegionSpec(
        "millisecond_task_delay",
        0x08209D50,
        26,
        "3a1a9a506c7a437ed5b4bcabfac7272105321ca06092d5864dd205fb9e75707b",
    ),
    RegionSpec(
        "osm_malloc",
        0x08209608,
        88,
        "3be4df6b2c2bec48517b4b67a01bed46023bdcbe54146db45765756615f71a49",
    ),
    RegionSpec(
        "osm_free",
        0x082096BC,
        58,
        "3e602d504188c0f943684c46039eeccfd6a97a295280cc1faa1071dc62bdfe22",
    ),
    RegionSpec(
        "usb_media_eligibility",
        0x08F42CBC,
        112,
        "68dbed824822ba4b0dc062b2b1d9ecb5d7fcdfec4ac02da2821b9aa2e6266189",
    ),
    RegionSpec(
        "app_file_open_wrapper",
        0x0933F560,
        20,
        "fcadde8dbb631d341ccc9b06f6a6e9454c7709df812dcf93ec93c9d0465d3ea5",
    ),
    RegionSpec(
        "app_file_close_wrapper",
        0x0933F940,
        64,
        "15ead1dad9dd8dfba25df4d9d059652d3fe2e8ebfbf85c22b85811d1975dd807",
    ),
    RegionSpec(
        "app_file_read_wrapper",
        0x0933FA40,
        80,
        "2ab65cf6ae4255e7d31a752113171981cf9294d8036fb26041938290f31a7096",
    ),
    RegionSpec(
        "stock_incremental_crc32",
        0x0905D4E0,
        86,
        "73b6c8355e154604637bea7b6846ae6b1952ff7cf2fec4217b96ba15b0b10232",
    ),
)


REVIEWED_LITERALS = (
    LiteralSpec("cache_dispatch_table_from_initializer", 0x092E21CC, 0x0A1CD2DC),
    LiteralSpec("cache_flush_implementation", 0x092E21D8, 0x092E2560),
    LiteralSpec("cache_invalidate_implementation", 0x092E21DC, 0x092E2AC0),
    LiteralSpec("combined_cache_sync_implementation", 0x092E21E4, 0x092E2E40),
    LiteralSpec("cache_dispatch_table_from_sync", 0x092E2E80, 0x0A1CD2DC),
    LiteralSpec("cache_dispatch_table_from_writer", 0x092E59C8, 0x0A1CD2DC),
    LiteralSpec("graphics_cache_flush_wrapper", 0x0803B220, 0x0933A300),
    LiteralSpec("graphics_cache_flush_error", 0x0803B224, 0x0937DCE8),
    LiteralSpec("graphics_cache_invalidate_wrapper", 0x0803B228, 0x0933A340),
    LiteralSpec("graphics_cache_invalidate_error", 0x0803B22C, 0x0937DD08),
    LiteralSpec("cache_flush_wrapper_dispatch", 0x0933A32C, 0x0A1CD2DC),
    LiteralSpec("cache_invalidate_wrapper_dispatch", 0x0933A36C, 0x0A1CD2DC),
    LiteralSpec("delay_milliseconds_to_ticks", 0x08209D6C, 0x092F3880),
    LiteralSpec("delay_task_primitive", 0x08209D70, 0x0936F580),
    LiteralSpec("osm_malloc_partition_target", 0x08209664, 0x09342C80),
    LiteralSpec("osm_free_partition_target", 0x08209704, 0x09342CA0),
)


REVIEWED_INSTRUCTIONS = (
    InstructionSpec(
        "cache_sync_load_flush_slot",
        0x092E2E4E,
        0x5214,
        "load dispatch-table slot +0x10",
    ),
    InstructionSpec(
        "cache_sync_flush_selector",
        0x092E2E5A,
        0xE401,
        "set first argument to 1",
    ),
    InstructionSpec(
        "cache_sync_flush_address",
        0x092E2E5C,
        0x6583,
        "forward address as second argument",
    ),
    InstructionSpec(
        "cache_sync_flush_call",
        0x092E2E5E,
        0x420B,
        "call dispatch-table slot +0x10",
    ),
    InstructionSpec(
        "cache_sync_load_invalidate_slot",
        0x092E2E68,
        0x51A5,
        "load dispatch-table slot +0x14",
    ),
    InstructionSpec(
        "cache_sync_invalidate_selector",
        0x092E2E6A,
        0xE400,
        "set first argument to 0",
    ),
    InstructionSpec(
        "cache_sync_invalidate_address",
        0x092E2E6C,
        0x6583,
        "forward address as second argument",
    ),
    InstructionSpec(
        "cache_sync_invalidate_call",
        0x092E2E6E,
        0x410B,
        "call dispatch-table slot +0x14",
    ),
    InstructionSpec(
        "dynamic_writer_store",
        0x092E595C,
        0x28C2,
        "store the caller's word at the computed RAM address",
    ),
    InstructionSpec(
        "dynamic_writer_load_flush_slot",
        0x092E595E,
        0x5214,
        "load dispatch-table slot +0x10 after the store",
    ),
    InstructionSpec(
        "dynamic_writer_flush_selector",
        0x092E5966,
        0xE401,
        "set first argument to 1",
    ),
    InstructionSpec(
        "dynamic_writer_flush_address",
        0x092E5968,
        0x6583,
        "pass the computed RAM address",
    ),
    InstructionSpec(
        "dynamic_writer_flush_call",
        0x092E596A,
        0x420B,
        "call dispatch-table slot +0x10 for four bytes",
    ),
    InstructionSpec(
        "dynamic_writer_load_combined_slot",
        0x092E598A,
        0x51C7,
        "load dispatch-table slot +0x1c",
    ),
    InstructionSpec(
        "dynamic_writer_combined_address",
        0x092E5990,
        0x6483,
        "pass the computed RAM address",
    ),
    InstructionSpec(
        "dynamic_writer_combined_call",
        0x092E5992,
        0x410B,
        "call combined cache synchronization for four bytes",
    ),
    InstructionSpec(
        "delay_conversion_base",
        0x08209D5A,
        0xE50A,
        "pass decimal 10 to the millisecond-to-tick conversion",
    ),
    InstructionSpec(
        "delay_task_call",
        0x08209D5E,
        0x410B,
        "call the task-delay primitive with the converted value",
    ),
    InstructionSpec(
        "malloc_partition_call",
        0x0820961A,
        0x410B,
        "call system-partition allocation with the requested size",
    ),
    InstructionSpec(
        "free_partition_call",
        0x082096E2,
        0x410B,
        "call system-partition free with the supplied pointer",
    ),
)


REVIEWED_STRINGS = (
    CStringSpec(
        "cache_flush_error_text",
        0x0937DCE8,
        "xglFlush : cache flush error",
    ),
    CStringSpec(
        "cache_invalidate_error_text",
        0x0937DD08,
        "xglFlush : cache invalidate error",
    ),
)


STAGE0_HOOKS = (
    HookSpec(
        "descriptor_initialization",
        (0x09200F88,),
        0x09200FF0,
        0x09208148,
        0x082D97AC,
    ),
    HookSpec(
        "usb_warning_publication",
        (0x089D9A00, 0x089D9A4E),
        0x089D9ACC,
        0x089D9E34,
        0x082D9680,
    ),
    HookSpec(
        "descriptor_worker",
        (0x0920117C,),
        0x09201198,
        0x09201DA0,
        0x082D96A8,
    ),
)


STAGE0_SYMBOLS = (
    ("usb_warning_wrapper", 0x082D9680),
    ("usb_warning_return", 0x082D969A),
    ("usb_warning_stock", 0x082D96A4),
    ("descriptor_worker_wrapper", 0x082D96A8),
    ("worker_return", 0x082D96CC),
    ("descriptor_worker_stock", 0x082D96D4),
    ("stage1_usb_ready", 0x082D96D8),
    ("read_loop", 0x082D9712),
    ("read_complete", 0x082D9734),
    ("call_stage1_usb", 0x082D9788),
    ("close_and_fail", 0x082D9796),
    ("loader_return", 0x082D979E),
    ("descriptor_init_wrapper", 0x082D97AC),
    ("control_block", 0x082D97C4),
    ("stage1_buffer", 0x082D97C8),
    ("stage1_entry_address", 0x082D97CC),
    ("module_magic", 0x082D97D0),
    ("module_path", 0x082D97D4),
    ("file_open", 0x082D97D8),
    ("file_read", 0x082D97DC),
    ("file_close", 0x082D97E0),
    ("usb_eligibility", 0x082D97E4),
    ("crc32", 0x082D97E8),
    ("cache_sync", 0x082D97EC),
    ("descriptor_init_stock", 0x082D97F0),
    ("stage1_capacity", 0x082D97F4),
    ("module_path_text", 0x082D97F6),
)


STAGE0_BLOB_LITERALS = (
    BlobLiteralSpec("usb_warning_stock", 0x082D96A4, 4, 0x089D9E34),
    BlobLiteralSpec("descriptor_worker_stock", 0x082D96D4, 4, 0x09201DA0),
    BlobLiteralSpec("control_block", 0x082D97C4, 4, CONTROL_BLOCK_ADDRESS),
    BlobLiteralSpec("stage1_buffer", 0x082D97C8, 4, STAGE1_BUFFER_ADDRESS),
    BlobLiteralSpec("stage1_entry", 0x082D97CC, 4, STAGE1_ENTRY_ADDRESS),
    BlobLiteralSpec("stage1_magic", 0x082D97D0, 4, STAGE1_MAGIC_WORD),
    BlobLiteralSpec("stage1_path", 0x082D97D4, 4, 0x082D97F6),
    BlobLiteralSpec("file_open", 0x082D97D8, 4, 0x0933F560),
    BlobLiteralSpec("file_read", 0x082D97DC, 4, 0x0933FA40),
    BlobLiteralSpec("file_close", 0x082D97E0, 4, 0x0933F940),
    BlobLiteralSpec("usb_eligibility", 0x082D97E4, 4, 0x08F42CBC),
    BlobLiteralSpec("crc32", 0x082D97E8, 4, 0x0905D4E0),
    BlobLiteralSpec("cache_sync", 0x082D97EC, 4, 0x092E2E40),
    BlobLiteralSpec("descriptor_init_stock", 0x082D97F0, 4, 0x09208148),
    BlobLiteralSpec("stage1_capacity", 0x082D97F4, 2, STAGE1_BUFFER_CAPACITY),
)


STAGE0_GUARD_INSTRUCTIONS = (
    InstructionSpec(
        "usb_ready_flag_load",
        0x082D96F6,
        0x50B2,
        "load control +0x08 only when no exact stage-1 entry is published",
    ),
    InstructionSpec(
        "usb_ready_flag_test",
        0x082D96F8,
        0x8801,
        "require the MFD initialization-ready value 1",
    ),
    InstructionSpec(
        "usb_ready_flag_reject",
        0x082D96FA,
        0x8B50,
        "return without file input when MFD initialization is incomplete",
    ),
    InstructionSpec(
        "stage1_usb_call",
        0x082D978C,
        0x410B,
        "call the validated stage-1 entry before publishing it to the worker",
    ),
    InstructionSpec(
        "stage1_entry_publish",
        0x082D9790,
        0x1B83,
        "publish control +0x0c only after the first stage-1 call returns",
    ),
    InstructionSpec(
        "init_ready_clear",
        0x082D97B0,
        0x1102,
        "clear control +0x08 before changing the control block",
    ),
    InstructionSpec(
        "init_abi_clear",
        0x082D97B2,
        0x1101,
        "clear control +0x04 for a fresh stage-1 ABI",
    ),
    InstructionSpec(
        "init_entry_clear",
        0x082D97B4,
        0x1103,
        "clear the published stage-1 entry",
    ),
    InstructionSpec(
        "init_ready_value",
        0x082D97BA,
        0xE001,
        "prepare the MFD initialization-ready value 1",
    ),
    InstructionSpec(
        "init_ready_publish",
        0x082D97BC,
        0x1102,
        "publish control +0x08 after marker and entry initialization",
    ),
)


def find_aligned_pattern_runs(
    data: bytes,
    pattern: bytes,
    minimum_size: int,
    alignment: int = 2,
) -> list[tuple[int, int]]:
    """Return maximal aligned half-open runs of a repeated byte pattern."""

    if not pattern:
        raise AppImageError("run pattern must not be empty")
    if alignment <= 0:
        raise AppImageError("run alignment must be positive")
    if len(pattern) % alignment:
        raise AppImageError("run pattern size must be aligned")
    if minimum_size <= 0 or minimum_size % len(pattern):
        raise AppImageError("minimum run size must be a positive pattern multiple")

    runs: list[tuple[int, int]] = []
    cursor = 0
    while cursor + len(pattern) <= len(data):
        if cursor % alignment or data[cursor : cursor + len(pattern)] != pattern:
            cursor += alignment - (cursor % alignment) if cursor % alignment else alignment
            continue
        start = cursor
        while (
            cursor + len(pattern) <= len(data)
            and data[cursor : cursor + len(pattern)] == pattern
        ):
            cursor += len(pattern)
        if cursor - start >= minimum_size:
            runs.append((start, cursor))
    return runs


def verify_region(
    data: bytes,
    mapping: AddressMap,
    spec: RegionSpec,
) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.size_bytes)
    contents = data[offset : offset + spec.size_bytes]
    actual_sha256 = hashlib.sha256(contents).hexdigest()
    if actual_sha256 != spec.sha256:
        raise AppImageError(f"{spec.identifier} region SHA-256 mismatch")
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual_sha256,
    }


def verify_literal(
    data: bytes,
    mapping: AddressMap,
    spec: LiteralSpec,
) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, 4)
    actual = read_u32(data, offset)
    if actual != spec.expected_value:
        raise AppImageError(f"{spec.identifier} literal mismatch")
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "value": hex32(actual),
        "bytes": data[offset : offset + 4].hex(),
    }


def verify_instruction(
    data: bytes,
    mapping: AddressMap,
    spec: InstructionSpec,
) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, 2)
    actual = read_u16(data, offset)
    if actual != spec.expected_opcode:
        raise AppImageError(f"{spec.identifier} opcode mismatch")
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "opcode": f"0x{actual:04x}",
        "bytes": data[offset : offset + 2].hex(),
        "meaning": spec.meaning,
    }


def verify_c_string(
    data: bytes,
    mapping: AddressMap,
    spec: CStringSpec,
) -> dict[str, Any]:
    expected = spec.expected.encode("ascii") + b"\0"
    offset = mapping.address_to_offset(spec.address, len(expected))
    if data[offset : offset + len(expected)] != expected:
        raise AppImageError(f"{spec.identifier} string mismatch")
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "value": spec.expected,
    }


def verify_nop_inventory(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    runs = find_aligned_pattern_runs(data, NOP_PATTERN, MINIMUM_USEFUL_NOP_RUN)
    expected = (
        mapping.address_to_offset(CODE_CAVE_ADDRESS),
        mapping.address_to_offset(CODE_CAVE_END_EXCLUSIVE - 1) + 1,
    )
    if runs != [expected]:
        raise AppImageError("aligned long-NOP inventory mismatch")
    return {
        "pattern": NOP_PATTERN.hex(),
        "alignment_bytes": 2,
        "minimum_run_size_bytes": MINIMUM_USEFUL_NOP_RUN,
        "runs": [
            {
                "address": hex32(mapping.offset_to_address(start)),
                "end_address_exclusive": hex32(mapping.offset_to_address(end - 1) + 1),
                "file_offset": hex_offset(start),
                "size_bytes": end - start,
                "sha256": hashlib.sha256(data[start:end]).hexdigest(),
            }
            for start, end in runs
        ],
        "conclusion": (
            "The audited 384-byte wrapper cave is the only aligned run of at least "
            "128 bytes containing repeated SH-4 NOP instructions in the exact APP."
        ),
        "limit": (
            "This inventory does not promote zero-filled or 0xff-filled intervals to "
            "code caves. Raw bytes and the current Ghidra ownership model are "
            "insufficient where valid nearby code is not modeled."
        ),
    }


def end_around_word_sum(data: bytes) -> int:
    """Return the APP little-endian end-around-carry uint32 sum."""

    if len(data) % 4:
        raise AppImageError("word-sum input length must be divisible by four")
    total = 0
    for (word,) in struct.iter_unpack("<I", data):
        next_total = (total + word) & MASK32
        total = (next_total + int(next_total < total)) & MASK32
    return total


def build_stage1_container(payload: bytes) -> bytes:
    """Build the compact stage-1 container accepted by the sizing fixture."""

    if len(payload) < 2:
        raise AppImageError("stage-1 payload must contain at least one SH-4 instruction")
    total_size = STAGE1_HEADER_SIZE + len(payload)
    if total_size > STAGE1_MAX_FILE_SIZE:
        raise AppImageError("stage-1 container exceeds the bounded file size")
    return b"".join(
        (
            STAGE1_MAGIC_BYTES,
            struct.pack("<I", total_size),
            struct.pack("<I", zlib.crc32(payload) & MASK32),
            payload,
        )
    )


def parse_stage1_container(container: bytes) -> bytes:
    """Validate a stage-1 container and return its executable payload."""

    if not STAGE1_MIN_FILE_SIZE <= len(container) <= STAGE1_MAX_FILE_SIZE:
        raise AppImageError("stage-1 container size is outside the loader bounds")
    if container[:4] != STAGE1_MAGIC_BYTES:
        raise AppImageError("stage-1 magic mismatch")
    declared_size = struct.unpack_from("<I", container, 4)[0]
    if declared_size != len(container):
        raise AppImageError("stage-1 declared size mismatch")
    expected_crc32 = struct.unpack_from("<I", container, 8)[0]
    payload = container[STAGE1_HEADER_SIZE:]
    actual_crc32 = zlib.crc32(payload) & MASK32
    if actual_crc32 != expected_crc32:
        raise AppImageError("stage-1 payload CRC-32 mismatch")
    return payload


def verify_stage0_inputs(source: Path, blob: Path) -> tuple[bytes, dict[str, Any]]:
    try:
        source_bytes = source.read_bytes()
        blob_bytes = blob.read_bytes()
    except OSError as error:
        raise AppImageError(f"cannot read stage-0 input: {error}") from error

    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    if source_sha256 != STAGE0_SOURCE_SHA256:
        raise AppImageError("stage-0 source SHA-256 mismatch")
    if len(blob_bytes) != CODE_CAVE_SIZE:
        raise AppImageError("stage-0 blob size mismatch")
    blob_sha256 = hashlib.sha256(blob_bytes).hexdigest()
    if blob_sha256 != STAGE0_BLOB_SHA256:
        raise AppImageError("stage-0 blob SHA-256 mismatch")

    literals = []
    for spec in STAGE0_BLOB_LITERALS:
        offset = spec.address - CODE_CAVE_ADDRESS
        if spec.width_bytes == 2:
            actual = read_u16(blob_bytes, offset)
        elif spec.width_bytes == 4:
            actual = read_u32(blob_bytes, offset)
        else:
            raise AppImageError("unsupported stage-0 literal width")
        if actual != spec.expected_value:
            raise AppImageError(f"{spec.identifier} stage-0 literal mismatch")
        literals.append(
            {
                "id": spec.identifier,
                "address": hex32(spec.address),
                "offset": hex_offset(offset),
                "width_bytes": spec.width_bytes,
                "value": hex32(actual),
                "bytes": blob_bytes[offset : offset + spec.width_bytes].hex(),
            }
        )

    guard_instructions = []
    for spec in STAGE0_GUARD_INSTRUCTIONS:
        offset = spec.address - CODE_CAVE_ADDRESS
        actual = read_u16(blob_bytes, offset)
        if actual != spec.expected_opcode:
            raise AppImageError(f"{spec.identifier} stage-0 opcode mismatch")
        guard_instructions.append(
            {
                "id": spec.identifier,
                "address": hex32(spec.address),
                "offset": hex_offset(offset),
                "opcode": f"0x{actual:04x}",
                "meaning": spec.meaning,
            }
        )

    path_offset = 0x082D97F6 - CODE_CAVE_ADDRESS
    path_bytes = STAGE1_PATH.encode("ascii") + b"\0"
    if blob_bytes[path_offset : path_offset + len(path_bytes)] != path_bytes:
        raise AppImageError("stage-0 module path mismatch")
    if blob_bytes[STAGE0_USED_BYTES:] != NOP_PATTERN * (
        (CODE_CAVE_SIZE - STAGE0_USED_BYTES) // len(NOP_PATTERN)
    ):
        raise AppImageError("stage-0 trailing NOP fill mismatch")

    return blob_bytes, {
        "source_path": STAGE0_SOURCE_LOGICAL_PATH,
        "source_sha256": source_sha256,
        "blob_size_bytes": len(blob_bytes),
        "blob_sha256": blob_sha256,
        "used_bytes": STAGE0_USED_BYTES,
        "remaining_nop_bytes": CODE_CAVE_SIZE - STAGE0_USED_BYTES,
        "assembler": {
            "tool": "Ghidra 12.1.2 AssemblyBuffer",
            "language": "SuperH4:LE:32:default",
            "round_trip_decode": True,
            "instruction_count": 158,
            "data_bytes": 66,
            "fill_pattern": NOP_PATTERN.hex(),
        },
        "symbols": [
            {"name": name, "address": hex32(address)}
            for name, address in STAGE0_SYMBOLS
        ],
        "literals": literals,
        "startup_order_guard": {
            "ready_offset": hex_offset(MFD_INIT_READY_OFFSET),
            "ready_value": MFD_INIT_READY_VALUE,
            "usb_before_init": "reject without opening the stage-1 file",
            "publication_order": (
                "clear ready, ABI, and entry; write the MFD1 marker; "
                "publish ready last; tail-call stock HDLMFD_VcanInit; call a "
                "validated stage 1 before publishing its worker entry"
            ),
            "instructions": guard_instructions,
        },
        "path": STAGE1_PATH,
    }


def verify_hook(
    data: bytes,
    mapping: AddressMap,
    spec: HookSpec,
) -> dict[str, Any]:
    call_sites = []
    for instruction_address in spec.instruction_addresses:
        instruction_offset = mapping.address_to_offset(instruction_address, 2)
        opcode = read_u16(data, instruction_offset)
        if opcode & 0xFF00 != 0xD100:
            raise AppImageError(f"{spec.identifier} is not a mov.l into r1")
        literal_address = pc_relative_long_literal_address(instruction_address, opcode)
        if literal_address != spec.literal_address:
            raise AppImageError(f"{spec.identifier} hook literal address mismatch")
        call_sites.append(
            {
                "instruction_address": hex32(instruction_address),
                "opcode": f"0x{opcode:04x}",
            }
        )

    literal_offset = mapping.address_to_offset(spec.literal_address, 4)
    original = read_u32(data, literal_offset)
    if original != spec.original_target:
        raise AppImageError(f"{spec.identifier} original target mismatch")
    return {
        "id": spec.identifier,
        "call_sites": call_sites,
        "literal_address": hex32(spec.literal_address),
        "literal_file_offset": hex_offset(literal_offset),
        "original_target": hex32(original),
        "wrapper_address": hex32(spec.wrapper_address),
        "expected_original_bytes": data[literal_offset : literal_offset + 4].hex(),
        "modified_bytes": struct.pack("<I", spec.wrapper_address).hex(),
    }


def verify_pool_boundary_occurrences(
    data: bytes,
    mapping: AddressMap,
) -> list[dict[str, Any]]:
    expected_offsets = (
        *POOL_BOUNDARY_FILE_OFFSETS,
        mapping.address_to_offset(POOL_BOUNDARY_LITERAL_ADDRESS, 4),
    )
    needle = struct.pack("<I", ORIGINAL_POOL_BOUNDARY)
    offsets = []
    cursor = 0
    while True:
        offset = data.find(needle, cursor)
        if offset < 0:
            break
        offsets.append(offset)
        cursor = offset + 1
    if tuple(offsets) != expected_offsets:
        raise AppImageError("stage-0 pool-boundary occurrence set mismatch")
    return [
        {
            "file_offset": hex_offset(offset),
            "address": hex32(mapping.offset_to_address(offset, 4)),
            "expected_original_bytes": data[offset : offset + 4].hex(),
            "modified_bytes": struct.pack("<I", RESERVED_POOL_BOUNDARY).hex(),
        }
        for offset in offsets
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


def compose_candidate(
    data: bytes,
    mapping: AddressMap,
    stage0_blob: bytes,
) -> tuple[bytes, dict[str, Any]]:
    output = bytearray(data)
    patches = []

    cave_offset = mapping.address_to_offset(CODE_CAVE_ADDRESS, CODE_CAVE_SIZE)
    original = bytes(output[cave_offset : cave_offset + CODE_CAVE_SIZE])
    patches.append(
        _patch_record(
            "stage0_code_cave",
            CODE_CAVE_ADDRESS,
            cave_offset,
            original,
            stage0_blob,
        )
    )
    output[cave_offset : cave_offset + CODE_CAVE_SIZE] = stage0_blob

    for hook in STAGE0_HOOKS:
        offset = mapping.address_to_offset(hook.literal_address, 4)
        original = bytes(output[offset : offset + 4])
        expected = struct.pack("<I", hook.original_target)
        if original != expected:
            raise AppImageError(f"{hook.identifier} patch precondition mismatch")
        modified = struct.pack("<I", hook.wrapper_address)
        patches.append(
            _patch_record(
                f"{hook.identifier}_literal",
                hook.literal_address,
                offset,
                original,
                modified,
            )
        )
        output[offset : offset + 4] = modified

    for offset in (
        *POOL_BOUNDARY_FILE_OFFSETS,
        mapping.address_to_offset(POOL_BOUNDARY_LITERAL_ADDRESS, 4),
    ):
        original = bytes(output[offset : offset + 4])
        expected = struct.pack("<I", ORIGINAL_POOL_BOUNDARY)
        if original != expected:
            raise AppImageError("pool-boundary patch precondition mismatch")
        modified = struct.pack("<I", RESERVED_POOL_BOUNDARY)
        address = mapping.offset_to_address(offset, 4)
        patches.append(
            _patch_record(
                "pool_boundary",
                address,
                offset,
                original,
                modified,
            )
        )
        output[offset : offset + 4] = modified

    checksum_offset = len(output) - 4
    original_checksum = bytes(output[checksum_offset:])
    prefix_sum = end_around_word_sum(bytes(output[:-4]))
    modified_checksum = struct.pack("<I", (-prefix_sum) & MASK32)
    patches.append(
        _patch_record(
            "trailing_checksum",
            mapping.offset_to_address(checksum_offset, 4),
            checksum_offset,
            original_checksum,
            modified_checksum,
        )
    )
    output[checksum_offset:] = modified_checksum
    candidate = bytes(output)
    validation_value = (
        end_around_word_sum(candidate[:-4]) + read_u32(candidate, checksum_offset)
    ) & MASK32
    if validation_value:
        raise AppImageError("stage-0 candidate trailing checksum is invalid")

    changed = sum(left != right for left, right in zip(data, candidate))
    return candidate, {
        "size_bytes": len(candidate),
        "sha256": hashlib.sha256(candidate).hexdigest(),
        "changed_byte_count": changed,
        "trailing_checksum": {
            "file_offset": hex_offset(checksum_offset),
            "stored_word": hex32(read_u32(candidate, checksum_offset)),
            "validation_value": hex32(validation_value),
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
        raise AppImageError(f"cannot write candidate output {path}: {error}") from error


def analyze_app(
    app_path: Path,
    manifest_record: dict[str, Any],
    stage0_source: Path,
    stage0_blob_path: Path,
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> tuple[dict[str, Any], bytes]:
    data, actual_sha256 = verify_input(app_path, manifest_record)
    if actual_sha256 != TARGET_APP_SHA256:
        raise AppImageError("APP.BIN is not the supported RAM-module target")
    mapping = AddressMap(read_u32(data, 0x10), len(data))

    regions = [verify_region(data, mapping, spec) for spec in REVIEWED_REGIONS]
    literals = [verify_literal(data, mapping, spec) for spec in REVIEWED_LITERALS]
    instructions = [
        verify_instruction(data, mapping, spec) for spec in REVIEWED_INSTRUCTIONS
    ]
    strings = [verify_c_string(data, mapping, spec) for spec in REVIEWED_STRINGS]
    nop_inventory = verify_nop_inventory(data, mapping)
    stage0_blob, stage0_record = verify_stage0_inputs(
        stage0_source,
        stage0_blob_path,
    )
    hooks = [verify_hook(data, mapping, spec) for spec in STAGE0_HOOKS]
    pool_boundaries = verify_pool_boundary_occurrences(data, mapping)

    checksum_offset = len(data) - 4
    original_validation = (
        end_around_word_sum(data[:-4]) + read_u32(data, checksum_offset)
    ) & MASK32
    if original_validation:
        raise AppImageError("source APP trailing checksum is invalid")
    candidate, candidate_record = compose_candidate(data, mapping, stage0_blob)

    report = {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "assembled fixed-RAM stage-0 fixture with complete Ghidra p-code "
            "coverage; stage 1 is verified separately; no target execution proof; "
            "not approved for deployment"
        ),
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
            "trailing_checksum": {
                "file_offset": hex_offset(checksum_offset),
                "stored_word": hex32(read_u32(data, checksum_offset)),
                "validation_value": hex32(original_validation),
            },
        },
        "reviewed_regions": regions,
        "reviewed_literals": literals,
        "reviewed_instructions": instructions,
        "reviewed_strings": strings,
        "executable_placement": nop_inventory,
        "stage0_fixture": {
            **stage0_record,
            "hook_literals": hooks,
            "pool_boundary": {
                "original": hex32(ORIGINAL_POOL_BOUNDARY),
                "modified": hex32(RESERVED_POOL_BOUNDARY),
                "reservation_size_bytes": 0x1000,
                "occurrences": pool_boundaries,
            },
            "contracts": {
                "descriptor_initialization": (
                    "clear the MFD-ready flag, ABI, and stage-1 entry, write the "
                    "MFD1 marker, publish MFD-ready last, and tail-call the original "
                    "HDLMFD_VcanInit"
                ),
                "usb_warning_publication": (
                    "call the stock warning writer for every selector, run stage-0 "
                    "only after selector 3 and completed MFD initialization, and "
                    "preserve the stock result; call validated stage 1 before "
                    "publishing its worker entry"
                ),
                "descriptor_worker": (
                    "call the stock native MFD update first, require the MFD1 marker "
                    "and exact fixed entry, call stage 1 with event 0, and preserve "
                    "the stock result"
                ),
            },
            "failure_policy": (
                "USB ready before MFD initialization and open, negative read, "
                "oversize, close, header, CRC-32, USB recheck, and cache-sync "
                "failures leave the published entry clear. Every successful open "
                "is followed by close."
            ),
        },
        "stage1_container": {
            "path": STAGE1_PATH,
            "fixed_buffer": hex32(STAGE1_BUFFER_ADDRESS),
            "fixed_entry": hex32(STAGE1_ENTRY_ADDRESS),
            "buffer_capacity_bytes": STAGE1_BUFFER_CAPACITY,
            "maximum_file_size_bytes": STAGE1_MAX_FILE_SIZE,
            "minimum_file_size_bytes": STAGE1_MIN_FILE_SIZE,
            "oversize_rule": (
                "The loader owns 1408 bytes but rejects a read that occupies byte "
                "1408, leaving one in-buffer oversize sentinel."
            ),
            "header": [
                {
                    "offset": hex32(0x00),
                    "size_bytes": 4,
                    "field": "magic",
                    "value": STAGE1_MAGIC_BYTES.decode("ascii"),
                },
                {
                    "offset": hex32(0x04),
                    "size_bytes": 4,
                    "field": "total_size",
                    "encoding": "little-endian uint32",
                },
                {
                    "offset": hex32(0x08),
                    "size_bytes": 4,
                    "field": "payload_crc32",
                    "encoding": "stock CRC-32 over [0x0c,total_size)",
                },
            ],
            "payload_offset": hex32(STAGE1_HEADER_SIZE),
            "payload_entry": (
                "The first payload instruction is the only exported stage-1 entry."
            ),
            "entry_abi": {
                "r4": "event: 0 for the 20 ms worker, 1 for USB ready",
                "r5": f"fixed control block at {hex32(CONTROL_BLOCK_ADDRESS)}",
                "return": "ignored by stage 0",
            },
            "position_independent": True,
            "reload_policy": (
                "Stage 1 is persistent for one boot. A later USB-ready event calls "
                "the existing entry instead of overwriting its fixed buffer."
            ),
        },
        "stock_primitives": {
            "allocation": {
                "malloc": hex32(0x08209608),
                "malloc_abi": "void *OSM_Malloc(uint32_t size_bytes)",
                "free": hex32(0x082096BC),
                "free_abi": "void OSM_Free(void *allocation)",
                "partition_malloc": hex32(0x09342C80),
                "partition_free": hex32(0x09342CA0),
                "ownership": (
                    "Stage 0 does not allocate. Persistent stage 1 may use these calls "
                    "for double-buffered dynamic modules and must free every rejected "
                    "or quiesced allocation."
                ),
            },
            "file_input": {
                "eligibility": hex32(0x08F42CBC),
                "open": hex32(0x0933F560),
                "read": hex32(0x0933FA40),
                "close": hex32(0x0933F940),
                "crc32": hex32(0x0905D4E0),
                "path": STAGE1_PATH,
            },
            "cache_maintenance": {
                "dispatch_table": hex32(0x0A1CD2DC),
                "flush_slot_offset": hex32(0x10),
                "invalidate_slot_offset": hex32(0x14),
                "combined_sync_slot_offset": hex32(0x1C),
                "combined_sync": hex32(0x092E2E40),
                "abi": "int32_t cache_sync(void *address, uint32_t length)",
                "call_order": [
                    "dispatch +0x10 with selector 1, address, and length",
                    "on success, dispatch +0x14 with selector 0, address, and length",
                ],
                "stock_names": (
                    "A graphics caller labels the two public dispatch wrappers as "
                    "cache flush and cache invalidate operations."
                ),
                "write_precedent": (
                    "The stock dynamic writer stores a word at a computed RAM address, "
                    "flushes four bytes, and invokes the combined +0x1c operation."
                ),
                "runtime_boundary": (
                    "The sequence establishes the cache-maintenance primitive needed "
                    "after loading code. It does not prove that the selected allocation "
                    "is executable on target hardware."
                ),
            },
            "bounded_wait": {
                "function": hex32(0x08209D50),
                "abi": "void OSM_TaskDelayMilliseconds(uint32_t milliseconds)",
                "derivation": (
                    "The wrapper forwards its input into a conversion with decimal 10 "
                    "and passes the converted value to the task-delay primitive."
                ),
            },
        },
        "selected_architecture": {
            "persistent_stage_0": (
                "The 384-byte APP cave contains three stock-preserving wrappers, a "
                "MFD-initialization ordering guard, bounded fixed-buffer reader, "
                "MFD1 size and CRC validation, USB recheck, cache synchronization, "
                "and stage-1 dispatch."
            ),
            "persistent_stage_1": (
                "Load at most 1407 bytes from /x/MFD1 into the fixed tail of the 4 KiB "
                "reservation. Keep it resident for the boot so registrations and "
                "callback addresses never point into replaceable memory."
            ),
            "dynamic_module": (
                "Stage 1 owns OSM_Malloc buffers, validates a larger development "
                "module in USB Manager context, and publishes a pending generation."
            ),
            "reload_owner": (
                "The 20 ms worker performs active-module transitions between calls. "
                "Persistent stage-1 callback code blocks new dispatch and accounts "
                "for in-flight callbacks before freeing an old allocation."
            ),
            "registration_limit": (
                "The first implementation keeps one fixed registered CAN identifier set; "
                "changed identifiers remain a restart or separately verified lifecycle."
            ),
        },
        "implementation_boundary": {
            "established": [
                "the only long aligned SH-4 NOP run in the exact APP",
                "a 382-byte Ghidra-assembled and round-trip-decoded stage-0 fixture",
                "three exact stock-preserving hook replacements",
                "USB file input gated by a ready flag published last by MFD init",
                "first stage-1 call completed before worker-entry publication",
                "a bounded 14..1407-byte MFD1 container with payload CRC-32",
                "a complete candidate APP hash, boundary reservation, and checksum",
                "exact OSM_Malloc and OSM_Free entry points and partition targets",
                "exact cache dispatch initialization and combined synchronization ABI",
                "stock write-then-flush-and-invalidate precedent for a computed RAM address",
                "exact millisecond task-delay wrapper",
                "native USB eligibility, open, read, close, and CRC-32 primitives",
                "complete Ghidra p-code instruction and conditional-outcome coverage",
            ],
            "unresolved": [
                "target proof that the fixed reserved RAM executes SH-4 instructions",
                "target proof of dynamic-module publication and callback quiescence",
                "independent target execution of the separately checked MFDP module",
                "target stack, timing, heap-headroom, and repeated-reload measurements",
                "duplicate-media boot and rollback validation",
            ],
            "deployable": False,
            "source_app_modified": False,
            "physical_media_modified": False,
        },
        "candidate_output": {
            **candidate_record,
            "artifact_policy": (
                "generated local work product; do not commit or write to physical media"
            ),
            "behavior": (
                "installs stage 0 and reserves RAM; the separately generated stage-1 "
                "payload is not embedded and target execution proof is absent"
            ),
        },
        "interpretation_limits": [
            (
                "The cache operation names are supported by stock diagnostic strings and "
                "call relationships; the exact recovered symbols are unavailable."
            ),
            (
                "Assembly and a write-and-cache-maintenance precedent are necessary but "
                "not sufficient evidence for executing the selected fixed RAM interval."
            ),
            (
                "The descriptor-init wrapper clears the ready flag before changing the "
                "control block and publishes it only after marker, ABI, and entry "
                "initialization. USB-before-MFD-init is rejected without file input, "
                "and the first validated stage-1 call precedes worker-entry publication."
            ),
            (
                "The Ghidra database is used for navigation only. Every durable primitive "
                "and instruction claim in this report is checked against APP bytes."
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
        "--stage0-source",
        type=Path,
        required=True,
        help="reviewed stage-0 SH-4 source",
    )
    parser.add_argument(
        "--stage0-blob",
        type=Path,
        required=True,
        help="384-byte Ghidra assembly output",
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
            args.stage0_source,
            args.stage0_blob,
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

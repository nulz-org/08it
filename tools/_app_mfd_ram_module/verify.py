"""Verification primitives, stage-1 container codec, and candidate composition."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING
import zlib

from tools._app_mfd_ram_module.specs import (
    CODE_CAVE_ADDRESS,
    CODE_CAVE_END_EXCLUSIVE,
    CODE_CAVE_SIZE,
    MASK32,
    MFD_INIT_READY_OFFSET,
    MFD_INIT_READY_VALUE,
    MINIMUM_USEFUL_NOP_RUN,
    NOP_PATTERN,
    ORIGINAL_POOL_BOUNDARY,
    POOL_BOUNDARY_FILE_OFFSETS,
    POOL_BOUNDARY_LITERAL_ADDRESS,
    RESERVED_POOL_BOUNDARY,
    STAGE0_BLOB_LITERALS,
    STAGE0_BLOB_SHA256,
    STAGE0_GUARD_INSTRUCTIONS,
    STAGE0_HOOKS,
    STAGE0_SOURCE_LOGICAL_PATH,
    STAGE0_SOURCE_SHA256,
    STAGE0_SYMBOLS,
    STAGE0_USED_BYTES,
    STAGE1_HEADER_SIZE,
    STAGE1_MAGIC_BYTES,
    STAGE1_MAX_FILE_SIZE,
    STAGE1_MIN_FILE_SIZE,
    STAGE1_PATH,
    CStringSpec,
    HookSpec,
    InstructionSpec,
    LiteralSpec,
    RegionSpec,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    pc_relative_long_literal_address,
    read_u16,
    read_u32,
)

if TYPE_CHECKING:
    from pathlib import Path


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
            cursor += (
                alignment - (cursor % alignment) if cursor % alignment else alignment
            )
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
) -> dict[str, object]:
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
) -> dict[str, object]:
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
) -> dict[str, object]:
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
) -> dict[str, object]:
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


def verify_nop_inventory(data: bytes, mapping: AddressMap) -> dict[str, object]:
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
    for (raw_word,) in struct.iter_unpack("<I", data):
        word = int(raw_word)
        next_total = (total + word) & MASK32
        total = (next_total + int(next_total < total)) & MASK32
    return total


def build_stage1_container(payload: bytes) -> bytes:
    """Build the compact stage-1 container accepted by the sizing fixture."""

    if len(payload) < 2:
        raise AppImageError(
            "stage-1 payload must contain at least one SH-4 instruction"
        )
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


def _verify_stage0_blob_literals(blob_bytes: bytes) -> list[dict[str, object]]:
    literals: list[dict[str, object]] = []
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
    return literals


def _verify_stage0_guard_instructions(blob_bytes: bytes) -> list[dict[str, object]]:
    guard_instructions: list[dict[str, object]] = []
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
    return guard_instructions


def verify_stage0_inputs(source: Path, blob: Path) -> tuple[bytes, dict[str, object]]:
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

    literals = _verify_stage0_blob_literals(blob_bytes)
    guard_instructions = _verify_stage0_guard_instructions(blob_bytes)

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
) -> dict[str, object]:
    call_sites: list[dict[str, str]] = []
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
) -> list[dict[str, object]]:
    expected_offsets = (
        *POOL_BOUNDARY_FILE_OFFSETS,
        mapping.address_to_offset(POOL_BOUNDARY_LITERAL_ADDRESS, 4),
    )
    needle = struct.pack("<I", ORIGINAL_POOL_BOUNDARY)
    offsets: list[int] = []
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
) -> dict[str, object]:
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
) -> tuple[bytes, dict[str, object]]:
    output = bytearray(data)
    patches: list[dict[str, object]] = []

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

    changed = sum(left != right for left, right in zip(data, candidate, strict=True))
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
            raise AppImageError(
                f"cannot read existing output {path}: {error}"
            ) from error
        if existing != contents:
            raise AppImageError(f"refusing to overwrite different output {path}")
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(contents)
    except OSError as error:
        raise AppImageError(f"cannot write candidate output {path}: {error}") from error

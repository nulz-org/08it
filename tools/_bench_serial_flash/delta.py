"""Delta planner, offline verifier, and target image validation helpers."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from tools._bench_serial_flash.protocol import (
    EXPECTED_APP_SIZE,
    MAX_WRITE_CHUNK,
    CopyOp,
    DeltaOp,
    SerialFlashError,
    WriteOp,
    crc32_u32,
    sha256_bytes,
)
from tools.app_update_path import trailing_checksum_observation

if TYPE_CHECKING:
    from collections.abc import Sequence
    from pathlib import Path


def _append_span(
    spans: list[tuple[int, int]], start: int, end: int, coalesce_gap: int
) -> None:
    if spans and start - spans[-1][1] <= coalesce_gap:
        spans[-1] = (spans[-1][0], end)
    else:
        spans.append((start, end))


def _collect_diff_spans(
    base_bytes: bytes, target_bytes: bytes, coalesce_gap: int
) -> list[tuple[int, int]]:
    common = min(len(base_bytes), len(target_bytes))
    raw_spans: list[tuple[int, int]] = []
    block = 4096
    mv_base = memoryview(base_bytes)
    mv_target = memoryview(target_bytes)

    pos = 0
    while pos < common:
        end = min(common, pos + block)
        if mv_base[pos:end] != mv_target[pos:end]:
            idx = pos
            while idx < end:
                if base_bytes[idx] == target_bytes[idx]:
                    idx += 1
                    continue
                start = idx
                while idx < end and base_bytes[idx] != target_bytes[idx]:
                    idx += 1
                _append_span(raw_spans, start, idx, coalesce_gap)
        pos = end

    if len(target_bytes) > common:
        _append_span(raw_spans, common, len(target_bytes), coalesce_gap)
    return raw_spans


def build_delta_ops(
    base_bytes: bytes,
    target_bytes: bytes,
    *,
    coalesce_gap: int = 512,
    max_write_chunk: int = MAX_WRITE_CHUNK,
) -> list[DeltaOp]:
    """Compute a deterministic CopyOp / WriteOp sequence transforming base -> target.

    Equal regions become CopyOp(src_offset, length) executed at full HDD speed on
    the head unit; differing spans (coalesced across tiny gaps <= coalesce_gap to
    minimize serial round-trips) become chunked WriteOp(data) frames.
    """
    if max_write_chunk <= 0 or max_write_chunk > MAX_WRITE_CHUNK:
        raise ValueError(f"max_write_chunk out of range: {max_write_chunk}")
    if coalesce_gap < 0:
        raise ValueError(f"coalesce_gap must be >= 0: {coalesce_gap}")

    raw_spans = _collect_diff_spans(base_bytes, target_bytes, coalesce_gap)
    ops: list[DeltaOp] = []
    cursor = 0
    for start, end in raw_spans:
        if start > cursor:
            ops.append(CopyOp(src_offset=cursor, length=start - cursor))
        off = start
        while off < end:
            step = min(max_write_chunk, end - off)
            ops.append(WriteOp(data=target_bytes[off : off + step]))
            off += step
        cursor = end
    if cursor < len(target_bytes):
        ops.append(CopyOp(src_offset=cursor, length=len(target_bytes) - cursor))
    return ops


def build_full_write_ops(
    target_bytes: bytes,
    *,
    max_write_chunk: int = MAX_WRITE_CHUNK,
) -> list[WriteOp]:
    if max_write_chunk <= 0 or max_write_chunk > MAX_WRITE_CHUNK:
        raise ValueError(f"max_write_chunk out of range: {max_write_chunk}")
    return [
        WriteOp(data=target_bytes[off : off + max_write_chunk])
        for off in range(0, len(target_bytes), max_write_chunk)
    ]


def apply_delta_ops(base_bytes: bytes | None, ops: Sequence[DeltaOp]) -> bytes:
    """Reference host execution of CopyOp / WriteOp for pre-flight verification."""
    out = bytearray()
    for op in ops:
        if isinstance(op, CopyOp):
            if base_bytes is None:
                raise SerialFlashError("CopyOp requires base_bytes")
            if op.src_offset < 0 or op.src_offset + op.length > len(base_bytes):
                raise SerialFlashError(f"CopyOp out of bounds: {op}")
            out.extend(base_bytes[op.src_offset : op.src_offset + op.length])
        else:
            out.extend(op.data)
    return bytes(out)


def summarize_ops(ops: Sequence[DeltaOp]) -> dict[str, int]:
    copy_ops = sum(1 for o in ops if isinstance(o, CopyOp))
    copy_bytes = sum(o.length for o in ops if isinstance(o, CopyOp))
    write_ops = sum(1 for o in ops if isinstance(o, WriteOp))
    write_bytes = sum(len(o.data) for o in ops if isinstance(o, WriteOp))
    return {
        "total_ops": len(ops),
        "copy_ops": copy_ops,
        "copy_bytes": copy_bytes,
        "write_ops": write_ops,
        "write_bytes": write_bytes,
        "output_bytes": copy_bytes + write_bytes,
    }


def validate_target_app_image(
    data: bytes,
    *,
    allow_any_size: bool = False,
) -> dict[str, Any]:
    if not allow_any_size and len(data) != EXPECTED_APP_SIZE:
        raise SerialFlashError(
            f"Target image size {len(data)} != expected {EXPECTED_APP_SIZE} "
            f"(pass --allow-any-size to override)"
        )
    if len(data) < 8 or len(data) % 4 != 0:
        raise SerialFlashError(
            f"Target image length {len(data)} must be >= 8 and divisible by 4"
        )
    chk = trailing_checksum_observation(data)
    if not chk["valid_as_complete_descriptor_region"]:
        raise SerialFlashError(f"Target image trailing checksum is INVALID: {chk}")
    return {
        "size_bytes": len(data),
        "crc32": crc32_u32(data),
        "sha256": sha256_bytes(data),
        "trailing_checksum": chk,
    }


def select_matching_base(
    live_size: int,
    live_crc: int,
    candidates: Sequence[Path],
) -> tuple[Path, bytes] | None:
    seen: set[Path] = set()
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        if resolved.stat().st_size != live_size:
            continue
        data = resolved.read_bytes()
        if crc32_u32(data) == live_crc:
            return resolved, data
    return None


def make_valid_eac_image(body: bytes) -> bytes:
    """Append the 4-byte trailing end-around-carry word so validation_value == 0."""
    if len(body) < 4 or len(body) % 4 != 0:
        raise ValueError("body length must be >= 4 and divisible by 4")
    total = 0
    for (w,) in struct.iter_unpack("<I", body):
        nxt = (total + w) & 0xFFFFFFFF
        carry = 1 if nxt < total else 0
        total = (nxt + carry) & 0xFFFFFFFF
    trailer = (-total) & 0xFFFFFFFF
    out = body + struct.pack("<I", trailer)
    chk = trailing_checksum_observation(out)
    assert chk["valid_as_complete_descriptor_region"], chk
    return out

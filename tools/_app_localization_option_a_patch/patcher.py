"""Option A string-pool patching and stage-0 composite verification."""

from __future__ import annotations

import struct
from typing import Any

from tools._app_localization_option_a_patch.common import MASK32, sha256_bytes
from tools.app_image import AddressMap
from tools.app_localization_bot_contracts import APP_BASE, read_cstr_bytes, read_u32
from tools.app_localization_compare import (
    STRING_TABLE_SLOTS,
    STRING_TABLE_STRIDE,
    X2J_JP_TABLE_VA,
    aligned4,
)
from tools.app_mfd_ram_module import (
    CODE_CAVE_ADDRESS,
    CODE_CAVE_SIZE,
    POOL_BOUNDARY_FILE_OFFSETS,
    POOL_BOUNDARY_LITERAL_ADDRESS,
    RESERVED_POOL_BOUNDARY,
    STAGE0_BLOB_SHA256,
    STAGE0_HOOKS,
    compose_candidate,
)
from tools.app_update_path import end_around_word_sum, trailing_checksum_observation


def _verify_option_a_readback(
    patched: bytes,
    base_blob: bytes,
    slot_payloads: dict[int, bytes],
    bounds: tuple[int, int, int, int, int],
) -> None:
    pool_start_off, pool_end_off, tbl_off, tbl_end_off, checksum_off = bounds
    pool_start_va = APP_BASE + pool_start_off
    pool_end_va = APP_BASE + pool_end_off

    for lo, hi in (
        (0, pool_start_off),
        (pool_end_off, tbl_off),
        (tbl_end_off, checksum_off),
    ):
        if patched[lo:hi] != base_blob[lo:hi]:
            raise ValueError(
                f"Unexpected mutation outside Option A spans in [{lo:#x}, {hi:#x})"
            )

    for slot in range(STRING_TABLE_SLOTS):
        ptr = read_u32(patched, X2J_JP_TABLE_VA + slot * 4)
        if slot in slot_payloads:
            if not (pool_start_va <= ptr < pool_end_va):
                raise ValueError(f"Slot {slot} pointer 0x{ptr:08x} outside JP pool")
            if read_cstr_bytes(patched, ptr) != slot_payloads[slot]:
                raise ValueError(f"Round-trip readback mismatch at slot {slot}")
        elif ptr != 0:
            raise ValueError(f"Unexpected non-null pointer at inactive slot {slot}")


def apply_option_a_patch(
    base_blob: bytes,
    slot_payloads: dict[int, bytes],
    *,
    original_x2j_blob: bytes,
    byte_packed: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Apply pure-data Option A localization to base_blob (which may be stock
    X2J92044 or already stage0-patched) and recompute the trailing checksum."""
    x2j_jp_ptrs = sorted(
        {
            read_u32(original_x2j_blob, X2J_JP_TABLE_VA + i * 4)
            for i in range(STRING_TABLE_SLOTS)
            if read_u32(original_x2j_blob, X2J_JP_TABLE_VA + i * 4) != 0
        }
    )
    pool_start_va = x2j_jp_ptrs[0]
    pool_end_va = (
        original_x2j_blob.find(b"\x00", x2j_jp_ptrs[-1] - APP_BASE) + 1 + APP_BASE
    )
    pool_start_off = pool_start_va - APP_BASE
    pool_end_off = pool_end_va - APP_BASE
    pool_capacity = pool_end_off - pool_start_off

    tbl_off = X2J_JP_TABLE_VA - APP_BASE
    tbl_end_off = tbl_off + STRING_TABLE_STRIDE
    checksum_off = len(base_blob) - 4

    buf = bytearray(base_blob)
    buf[pool_start_off:pool_end_off] = b"\x00" * pool_capacity

    va_by_bytes: dict[bytes, int] = {}
    cursor = pool_start_off
    for slot in sorted(slot_payloads):
        raw = slot_payloads[slot]
        if raw not in va_by_bytes:
            need = (len(raw) + 1) if byte_packed else aligned4(len(raw) + 1)
            if cursor + need > pool_end_off:
                raise ValueError(f"Option A string pool overflow at slot {slot}")
            buf[cursor : cursor + len(raw)] = raw
            buf[cursor + len(raw)] = 0
            va_by_bytes[raw] = APP_BASE + cursor
            cursor += need

    used_bytes = cursor - pool_start_off
    headroom_bytes = pool_end_off - cursor

    pointers_updated = 0
    for slot, raw in slot_payloads.items():
        new_va = va_by_bytes[raw]
        old_va = struct.unpack_from("<I", base_blob, tbl_off + slot * 4)[0]
        if new_va != old_va:
            pointers_updated += 1
        struct.pack_into("<I", buf, tbl_off + slot * 4, new_va)

    prefix_sum = end_around_word_sum(bytes(buf[:-4]))
    new_checksum = (-prefix_sum) & MASK32
    struct.pack_into("<I", buf, checksum_off, new_checksum)
    patched = bytes(buf)

    ck = trailing_checksum_observation(patched)
    if not ck["valid_as_complete_descriptor_region"]:
        raise ValueError("Option A patched APP failed trailing checksum validation")

    _verify_option_a_readback(
        patched,
        base_blob,
        slot_payloads,
        (pool_start_off, pool_end_off, tbl_off, tbl_end_off, checksum_off),
    )

    changed_bytes = sum(a != b for a, b in zip(base_blob, patched, strict=True))
    spans = [
        {
            "id": "option_a_jp_string_pool",
            "address": f"0x{pool_start_va:08x}",
            "end_address_exclusive": f"0x{pool_end_va:08x}",
            "file_offset": f"0x{pool_start_off:08x}",
            "size_bytes": pool_capacity,
            "used_bytes": used_bytes,
            "headroom_bytes": headroom_bytes,
        },
        {
            "id": "option_a_jp_pointer_table",
            "address": f"0x{X2J_JP_TABLE_VA:08x}",
            "end_address_exclusive": f"0x{X2J_JP_TABLE_VA + STRING_TABLE_STRIDE:08x}",
            "file_offset": f"0x{tbl_off:08x}",
            "size_bytes": STRING_TABLE_STRIDE,
            "entries_updated": pointers_updated,
        },
        {
            "id": "trailing_checksum",
            "address": f"0x{APP_BASE + checksum_off:08x}",
            "end_address_exclusive": f"0x{APP_BASE + len(patched):08x}",
            "file_offset": f"0x{checksum_off:08x}",
            "size_bytes": 4,
            "stored_word": ck["stored_trailing_word"],
        },
    ]

    meta = {
        "size_bytes": len(patched),
        "input_sha256": sha256_bytes(base_blob),
        "output_sha256": sha256_bytes(patched),
        "changed_byte_count": changed_bytes,
        "unique_repacked_strings": len(va_by_bytes),
        "pool_capacity_bytes": pool_capacity,
        "pool_used_bytes": used_bytes,
        "pool_headroom_bytes": headroom_bytes,
        "pointer_table_entries_updated": pointers_updated,
        "trailing_checksum": {
            "file_offset": f"0x{checksum_off:08x}",
            "stored_word": ck["stored_trailing_word"],
            "valid": ck["valid_as_complete_descriptor_region"],
        },
        "spans": spans,
        "zero_code_bytes_modified": True,
        "zero_bytes_changed_outside_declared_spans": True,
    }
    return patched, meta


def _check_span_disjointness(
    opt_a_non_ck: list[tuple[str, int, int]],
    stage0_non_ck: list[tuple[str, int, int]],
) -> dict[str, Any] | None:
    min_gap_bytes: int | None = None
    closest_pair: dict[str, Any] | None = None
    for a_id, a_lo, a_hi in opt_a_non_ck:
        for s_id, s_lo, s_hi in stage0_non_ck:
            if a_lo < s_hi and s_lo < a_hi:
                raise ValueError(
                    f"Byte-range overlap between {a_id} [{a_lo:#x},{a_hi:#x}) "
                    f"and {s_id} [{s_lo:#x},{s_hi:#x})"
                )
            gap = (s_lo - a_hi) if s_lo >= a_hi else (a_lo - s_hi)
            if min_gap_bytes is None or gap < min_gap_bytes:
                min_gap_bytes = gap
                closest_pair = {
                    "option_a_span": a_id,
                    "stage0_span": s_id,
                    "gap_bytes": gap,
                }
    return closest_pair


def _verify_composite_invariants(
    composite: bytes,
    x2j: bytes,
    all_spans: list[tuple[str, int, int]],
    stage0_blob: bytes,
) -> dict[str, Any]:
    cursor = 0
    for _sid, lo, hi in all_spans:
        if lo < cursor:
            raise ValueError(f"Overlapping span in composite union at 0x{lo:08x}")
        if composite[cursor:lo] != x2j[cursor:lo]:
            raise ValueError(
                f"Unexpected composite mutation outside declared spans in [{cursor:#x}, {lo:#x})"
            )
        cursor = hi

    cave_off = CODE_CAVE_ADDRESS - APP_BASE
    if composite[cave_off : cave_off + CODE_CAVE_SIZE] != stage0_blob:
        raise ValueError("Composite stage0 cave mismatch")
    for hook in STAGE0_HOOKS:
        if read_u32(composite, hook.literal_address) != hook.wrapper_address:
            raise ValueError(f"Composite hook literal mismatch for {hook.identifier}")
    for pb_off in (
        *POOL_BOUNDARY_FILE_OFFSETS,
        POOL_BOUNDARY_LITERAL_ADDRESS - APP_BASE,
    ):
        if struct.unpack_from("<I", composite, pb_off)[0] != RESERVED_POOL_BOUNDARY:
            raise ValueError(
                f"Composite pool boundary mismatch at file offset 0x{pb_off:08x}"
            )

    ck = trailing_checksum_observation(composite)
    if not ck["valid_as_complete_descriptor_region"]:
        raise ValueError("Composite image trailing checksum invalid")
    return ck


def verify_disjointness_and_compose_stage0(
    x2j: bytes,
    option_a_blob: bytes,
    option_a_meta: dict[str, Any],
    slot_payloads: dict[int, bytes],
    stage0_blob: bytes,
) -> tuple[bytes, dict[str, Any]]:
    """Compose Option A + stage-0 + 4 KiB RAM reservation, prove strict
    non-checksum byte-range disjointness, and prove order commutativity."""
    mapping = AddressMap(read_u32(x2j, 0x08002010), len(x2j))

    composite_a, _ = compose_candidate(option_a_blob, mapping, stage0_blob)
    stage0_only_blob, stage0_only_meta = compose_candidate(x2j, mapping, stage0_blob)
    composite_b, _ = apply_option_a_patch(
        stage0_only_blob, slot_payloads, original_x2j_blob=x2j
    )
    if composite_a != composite_b:
        raise ValueError("Option A and stage-0 composition is not commutative!")

    opt_a_non_ck = [
        (
            str(s["id"]),
            int(s["file_offset"], 16),
            int(s["file_offset"], 16) + int(s["size_bytes"]),
        )
        for s in option_a_meta["spans"]
        if s["id"] != "trailing_checksum"
    ]
    stage0_patches = stage0_only_meta["patches"]
    assert isinstance(stage0_patches, list)
    stage0_non_ck = [
        (
            str(p["id"]),
            int(p["file_offset"], 16),
            int(p["file_offset"], 16) + int(p["size_bytes"]),
        )
        for p in stage0_patches
        if p["id"] != "trailing_checksum"
    ]
    closest_pair = _check_span_disjointness(opt_a_non_ck, stage0_non_ck)

    all_spans = sorted(
        [
            *opt_a_non_ck,
            *stage0_non_ck,
            ("trailing_checksum", len(x2j) - 4, len(x2j)),
        ],
        key=lambda item: item[1],
    )
    ck = _verify_composite_invariants(composite_a, x2j, all_spans, stage0_blob)

    changed_vs_stock = sum(a != b for a, b in zip(x2j, composite_a, strict=True))
    return composite_a, {
        "input_stock_sha256": sha256_bytes(x2j),
        "stage0_only_sha256": stage0_only_meta["sha256"],
        "stage0_blob_sha256": STAGE0_BLOB_SHA256,
        "composite_sha256": sha256_bytes(composite_a),
        "size_bytes": len(composite_a),
        "changed_byte_count_vs_stock": changed_vs_stock,
        "commutative_order_verified": True,
        "non_checksum_spans_strictly_disjoint": True,
        "option_a_non_checksum_span_count": len(opt_a_non_ck),
        "stage0_non_checksum_span_count": len(stage0_non_ck),
        "minimum_separation": closest_pair,
        "trailing_checksum": {
            "file_offset": f"0x{len(composite_a) - 4:08x}",
            "stored_word": ck["stored_trailing_word"],
            "valid": ck["valid_as_complete_descriptor_region"],
        },
        "all_spans_ordered": [
            {
                "id": sid,
                "address": f"0x{APP_BASE + lo:08x}",
                "file_offset": f"0x{lo:08x}",
                "size_bytes": hi - lo,
            }
            for sid, lo, hi in all_spans
        ],
        "zero_bytes_changed_outside_declared_spans": True,
    }

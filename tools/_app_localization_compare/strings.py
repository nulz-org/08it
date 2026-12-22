"""UI string-table alignment, language runtime stack, and Option A projection."""

from __future__ import annotations

import struct
from typing import Any

from tools._app_localization_compare.common import (
    BASE_ADDRESS,
    OPTION_A_NON_ASCII_EUC_JP_MAP,
    STRING_TABLE_SLOTS,
    X2ED_EN_TABLE_VA,
    X2ED_IDX_TABLE_VA,
    X2J_AUX_OVERRIDE_VA,
    X2J_CODEC_TABLE_VA,
    X2J_ENC_TO_CODEC_VA,
    X2J_EUC_JP_DECODER_VA,
    X2J_IDX_TABLE_VA,
    X2J_JP_TABLE_VA,
    X2J_LANG_GET_ENC_VA,
    X2J_LANG_GET_STR_VA,
    X2J_LANG_SELECT_VA,
    X2J_LATIN1_DECODER_VA,
    X2J_UTF8_DECODER_VA,
    aligned4,
    read_cstr,
    read_u32,
    sha256_bytes,
)
from tools.app_update_path import end_around_word_sum, trailing_checksum_observation

_MFD_SAMPLE_SLOTS = frozenset(
    (
        8092,
        8098,
        8099,
        8100,
        8101,
        8102,
        8103,
        8104,
        8105,
        8108,
        8111,
        8123,
        8125,
        8148,
    )
)


def _find_shift_breakpoint(
    j_idx: list[str | None], ed_idx: list[str | None], slots: int
) -> tuple[int, int]:
    last_shift0 = -1
    first_shift1: int | None = None
    for i in range(slots - 1):
        ji = j_idx[i]
        ei0 = ed_idx[i]
        ei1 = ed_idx[i + 1]
        if ji is not None and ei0 is not None and ji == ei0:
            last_shift0 = i
        if (
            first_shift1 is None
            and ji is not None
            and ei1 is not None
            and ji == ei1
            and ji != ei0
        ):
            first_shift1 = i
    return last_shift0, (slots if first_shift1 is None else first_shift1)


def _scan_external_pool_refs(
    x2j_blob: bytes,
    j_ptrs_set: set[int],
    tbl_lo_off: int,
    tbl_hi_off: int,
    base: int,
) -> tuple[int, list[dict[str, Any]]]:
    hits: list[dict[str, Any]] = []
    mov_l_pool_loads = 0
    for off in range(0, len(x2j_blob) - 3, 4):
        if tbl_lo_off <= off < tbl_hi_off:
            continue
        val = struct.unpack_from("<I", x2j_blob, off)[0]
        if val not in j_ptrs_set:
            continue
        target_va = base + off
        mov_l_sites: list[str] = []
        mov_w_sites: list[str] = []
        for scan in range(max(0, off - 1028), off, 2):
            opc = struct.unpack_from("<H", x2j_blob, scan)[0]
            pc = base + scan
            if (opc >> 12) == 0xD and ((pc & ~3) + 4 + (opc & 0xFF) * 4) == target_va:
                mov_l_sites.append(f"0x{pc:08x}")
            elif (opc >> 12) == 0x9 and (pc + 4 + (opc & 0xFF) * 2) in (
                target_va,
                target_va + 2,
            ):
                mov_w_sites.append(f"0x{pc:08x}")
        mov_l_pool_loads += len(mov_l_sites)
        hits.append(
            {
                "location_va": f"0x{target_va:08x}",
                "value_va": f"0x{val:08x}",
                "sh4_mov_l_loaders": mov_l_sites,
                "sh4_mov_w_loaders": mov_w_sites,
            }
        )
    return mov_l_pool_loads, hits


def _audit_mfd_window(
    j_jp: list[str | None],
    j_idx: list[str | None],
    ed_en: list[str | None],
    ed_idx: list[str | None],
    first_shift1: int,
) -> dict[str, Any]:
    slots = len(j_jp)
    mfd_total = 0
    mfd_matched = 0
    mfd_samples: list[dict[str, Any]] = []
    for j_sl in range(8080, min(8165, slots - 1)):
        if j_jp[j_sl] is None:
            continue
        mfd_total += 1
        ei = j_sl if j_sl < first_shift1 else j_sl + 1
        en_text = ed_en[ei] if ei < slots and j_idx[j_sl] == ed_idx[ei] else None
        if en_text is not None:
            mfd_matched += 1
        if j_sl in _MFD_SAMPLE_SLOTS:
            mfd_samples.append(
                {
                    "x2j_slot": j_sl,
                    "x2ed_slot": ei,
                    "index_code": j_idx[j_sl],
                    "x2j_euc_jp": j_jp[j_sl],
                    "x2ed_english": en_text,
                }
            )
    return {
        "x2j_non_null_slots": mfd_total,
        "matched_x2ed_english_slots": mfd_matched,
        "samples": mfd_samples,
    }


def _tally_string_alignment(
    j_jp: list[str | None],
    j_idx: list[str | None],
    ed_en: list[str | None],
    ed_idx: list[str | None],
    first_shift1: int,
) -> dict[str, Any]:
    slots = len(j_jp)
    jp_nonnull_count = 0
    index_code_matched = 0
    null_index_aligned = 0
    index_mismatched = 0
    en_available_index_matched = 0
    en_available_null_index = 0
    fits_in_place = 0
    overflows_in_place = 0
    non_ascii_en: list[dict[str, Any]] = []
    uniq_en: set[str] = set()
    uniq_jp_kept: set[str] = set()
    matched_jp_raw_bytes = 0
    matched_en_raw_bytes = 0

    for i in range(slots):
        jp_text = j_jp[i]
        if jp_text is None:
            continue
        jp_nonnull_count += 1
        ei = i if i < first_shift1 else i + 1
        if ei >= slots or j_idx[i] != ed_idx[ei]:
            index_mismatched += 1
            uniq_jp_kept.add(jp_text)
            continue
        if j_idx[i] is not None:
            index_code_matched += 1
        else:
            null_index_aligned += 1
        en_text = ed_en[ei]
        if en_text is None:
            uniq_jp_kept.add(jp_text)
            continue
        if j_idx[i] is not None:
            en_available_index_matched += 1
        else:
            en_available_null_index += 1
        uniq_en.add(en_text)
        jb = jp_text.encode("euc_jp")
        eb = en_text.encode("utf-8")
        matched_jp_raw_bytes += len(jb) + 1
        matched_en_raw_bytes += len(eb) + 1
        if len(eb) <= len(jb):
            fits_in_place += 1
        else:
            overflows_in_place += 1
        if any(ord(ch) >= 0x80 for ch in en_text):
            non_ascii_en.append(
                {"x2j_slot": i, "index_code": j_idx[i], "english": en_text}
            )

    return {
        "jp_nonnull_count": jp_nonnull_count,
        "index_code_matched": index_code_matched,
        "null_index_aligned": null_index_aligned,
        "index_mismatched": index_mismatched,
        "en_available_index_matched": en_available_index_matched,
        "en_available_null_index": en_available_null_index,
        "fits_in_place": fits_in_place,
        "overflows_in_place": overflows_in_place,
        "non_ascii_en": non_ascii_en,
        "uniq_en": uniq_en,
        "uniq_jp_kept": uniq_jp_kept,
        "matched_jp_raw_bytes": matched_jp_raw_bytes,
        "matched_en_raw_bytes": matched_en_raw_bytes,
    }


def analyze_string_table_alignment(  # noqa: PLR0913
    x2j_blob: bytes,
    x2ed_blob: bytes,
    *,
    j_jp_va: int = X2J_JP_TABLE_VA,
    j_idx_va: int = X2J_IDX_TABLE_VA,
    ed_en_va: int = X2ED_EN_TABLE_VA,
    ed_idx_va: int = X2ED_IDX_TABLE_VA,
    slots: int = STRING_TABLE_SLOTS,
    base: int = BASE_ADDRESS,
) -> dict[str, Any]:
    j_idx = [
        read_cstr(
            x2j_blob, read_u32(x2j_blob, j_idx_va + i * 4, base), "ascii", base=base
        )
        for i in range(slots)
    ]
    ed_idx = [
        read_cstr(
            x2ed_blob, read_u32(x2ed_blob, ed_idx_va + i * 4, base), "ascii", base=base
        )
        for i in range(slots)
    ]
    j_jp = [
        read_cstr(
            x2j_blob, read_u32(x2j_blob, j_jp_va + i * 4, base), "euc_jp", base=base
        )
        for i in range(slots)
    ]
    ed_en = [
        read_cstr(
            x2ed_blob, read_u32(x2ed_blob, ed_en_va + i * 4, base), "utf-8", base=base
        )
        for i in range(slots)
    ]

    last_shift0, first_shift1 = _find_shift_breakpoint(j_idx, ed_idx, slots)
    en_nonnull_count = sum(1 for s in ed_en if s is not None)
    tally = _tally_string_alignment(j_jp, j_idx, ed_en, ed_idx, first_shift1)
    jp_nonnull_count = tally["jp_nonnull_count"]
    en_available = (
        tally["en_available_index_matched"] + tally["en_available_null_index"]
    )

    j_ptrs = sorted(
        {
            read_u32(x2j_blob, j_jp_va + i * 4, base)
            for i in range(slots)
            if read_u32(x2j_blob, j_jp_va + i * 4, base) != 0
        }
    )
    pool_start_va = j_ptrs[0]
    pool_end_va = x2j_blob.find(b"\x00", j_ptrs[-1] - base) + 1 + base
    pool_span_bytes = pool_end_va - pool_start_va

    idx_ptrs = sorted(
        {
            read_u32(x2j_blob, j_idx_va + i * 4, base)
            for i in range(slots)
            if read_u32(x2j_blob, j_idx_va + i * 4, base) != 0
        }
    )
    idx_pool_span_bytes = (
        x2j_blob.find(b"\x00", idx_ptrs[-1] - base) + 1 + base
    ) - idx_ptrs[0]

    tbl_lo_off = j_jp_va - base
    mov_l_pool_loads, aligned_u32_hits_outside_table = _scan_external_pool_refs(
        x2j_blob, set(j_ptrs), tbl_lo_off, tbl_lo_off + slots * 4, base
    )

    uniq_en = tally["uniq_en"]
    uniq_jp_kept = tally["uniq_jp_kept"]
    assert isinstance(uniq_en, set)
    assert isinstance(uniq_jp_kept, set)
    repacked_en_aligned = sum(aligned4(len(s.encode("utf-8")) + 1) for s in uniq_en)
    repacked_jp_kept_aligned = sum(
        aligned4(len(s.encode("euc_jp")) + 1) for s in uniq_jp_kept
    )
    combined_aligned = repacked_en_aligned + repacked_jp_kept_aligned

    return {
        "slot_count_per_language": slots,
        "breakpoint_last_shift_0_slot": last_shift0,
        "breakpoint_first_shift_plus1_slot": first_shift1,
        "inserted_x2ed_slot": first_shift1 - 1,
        "inserted_x2ed_text": (
            ed_en[first_shift1 - 1] if first_shift1 - 1 < slots else None
        ),
        "x2j_non_null_slots": jp_nonnull_count,
        "x2ed_english_non_null_slots": en_nonnull_count,
        "x2j_slots_matched_by_non_null_index_code": tally["index_code_matched"],
        "x2j_slots_matched_with_null_index_at_aligned_slot": tally[
            "null_index_aligned"
        ],
        "x2j_slots_mismatched_index_code": tally["index_mismatched"],
        "x2j_slots_with_x2ed_english_by_index_code": tally[
            "en_available_index_matched"
        ],
        "x2j_slots_with_x2ed_english_null_index_aligned": tally[
            "en_available_null_index"
        ],
        "x2j_slots_with_x2ed_english": en_available,
        "x2j_english_coverage_percent": (
            round(100.0 * en_available / jp_nonnull_count, 2)
            if jp_nonnull_count
            else 0.0
        ),
        "in_place_length_fit_count": tally["fits_in_place"],
        "in_place_length_overflow_count": tally["overflows_in_place"],
        "matched_jp_raw_bytes": tally["matched_jp_raw_bytes"],
        "matched_en_raw_bytes": tally["matched_en_raw_bytes"],
        "non_ascii_english_count": len(tally["non_ascii_en"]),
        "non_ascii_english_entries": tally["non_ascii_en"],
        "x2j_jp_pool": {
            "start_va": f"0x{pool_start_va:08x}",
            "end_va": f"0x{pool_end_va:08x}",
            "span_bytes": pool_span_bytes,
            "unique_string_count": len(j_ptrs),
            "repacked_unique_en_count": len(uniq_en),
            "repacked_en_aligned4_bytes": repacked_en_aligned,
            "repacked_kept_jp_count": len(uniq_jp_kept),
            "repacked_kept_jp_aligned4_bytes": repacked_jp_kept_aligned,
            "combined_repacked_aligned4_bytes": combined_aligned,
            "headroom_bytes": pool_span_bytes - combined_aligned,
            "fits_without_relocation": combined_aligned <= pool_span_bytes,
            "index_pool_spare_bytes": idx_pool_span_bytes,
            "sh4_mov_l_pool_loads_outside_table": mov_l_pool_loads,
            "aligned_u32_exact_pointer_hits_outside_table": aligned_u32_hits_outside_table,
        },
        "mfd_window_8080_8164": _audit_mfd_window(
            j_jp, j_idx, ed_en, ed_idx, first_shift1
        ),
    }


def verify_language_runtime_stack(
    x2j_blob: bytes, x2ed_blob: bytes, base: int = BASE_ADDRESS
) -> dict[str, Any]:
    checks = [
        ("HMI_LANG_selectLanguage", X2J_LANG_SELECT_VA, 156),
        ("HMI_LANG_getStringEncoding", X2J_LANG_GET_ENC_VA, 174),
        ("HMI_LANG_getStringById", X2J_LANG_GET_STR_VA, 114),
        ("HMI_encodingToCodecId", X2J_ENC_TO_CODEC_VA, 186),
        ("EUC_JP_decoder", X2J_EUC_JP_DECODER_VA, 264),
        ("Latin1_decoder", X2J_LATIN1_DECODER_VA, 24),
        ("UTF8_decoder", X2J_UTF8_DECODER_VA, 200),
    ]
    functions: list[dict[str, Any]] = []
    for name, va, size in checks:
        chunk = x2j_blob[va - base : va - base + size]
        pos_exact = x2ed_blob.find(chunk)
        pos_24 = x2ed_blob.find(chunk[:24])
        functions.append(
            {
                "name": name,
                "x2j_va": f"0x{va:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(chunk),
                "x2ed_exact_va": (
                    f"0x{base + pos_exact:08x}" if pos_exact != -1 else None
                ),
                "x2ed_prefix24_va": f"0x{base + pos_24:08x}" if pos_24 != -1 else None,
            }
        )

    codec_entries: list[dict[str, Any]] = []
    for i in range(40):
        cid, dec_fn, enc_fn = struct.unpack_from(
            "<III", x2j_blob, X2J_CODEC_TABLE_VA - base + i * 12
        )
        if cid == 0:
            break
        codec_entries.append(
            {
                "index": i,
                "codec_id": f"0x{cid:08x}",
                "decoder_va": f"0x{dec_fn:08x}",
                "encoder_va": f"0x{enc_fn:08x}",
            }
        )

    aux_overrides: list[dict[str, Any]] = []
    for i in range(4):
        sid, sptr, enc_id = struct.unpack_from(
            "<III", x2j_blob, X2J_AUX_OVERRIDE_VA - base + i * 12
        )
        off = sptr - base
        end = x2j_blob.find(b"\x00", off, off + 64)
        raw = x2j_blob[off:end]
        aux_overrides.append(
            {
                "str_id": sid,
                "str_va": f"0x{sptr:08x}",
                "encoding_id": enc_id,
                "raw_hex": raw.hex(),
                "latin1_text": raw.decode("latin-1"),
            }
        )

    return {
        "functions": functions,
        "encoding_codec_constants": {
            "enc_2_euc_jp": f"0x{read_u32(x2j_blob, 0x08AE8C44, base):08x}",
            "enc_4_latin1": f"0x{read_u32(x2j_blob, 0x08AE8C78, base):08x}",
            "enc_0x1a_utf8": f"0x{read_u32(x2j_blob, 0x08AE8C7C, base):08x}",
        },
        "codec_table_va": f"0x{X2J_CODEC_TABLE_VA:08x}",
        "codec_table_entry_count": len(codec_entries),
        "compiled_decoders_in_x2j": {
            "euc_jp_0x80ff0002": next(
                c["decoder_va"] for c in codec_entries if c["codec_id"] == "0x80ff0002"
            ),
            "latin1_0x80ff0003": next(
                c["decoder_va"] for c in codec_entries if c["codec_id"] == "0x80ff0003"
            ),
            "utf8_0x00040010": next(
                c["decoder_va"] for c in codec_entries if c["codec_id"] == "0x00040010"
            ),
        },
        "x2j_latin1_override_table_va": f"0x{X2J_AUX_OVERRIDE_VA:08x}",
        "x2j_latin1_overrides": aux_overrides,
    }


def _collect_repack_payloads(
    x2j_blob: bytes,
    x2ed_blob: bytes,
    indices: tuple[list[str | None], list[str | None]],
    params: tuple[int, int, int, int, int],
    overrides: dict[int, bytes],
) -> tuple[dict[int, bytes], int, int, int]:
    j_idx, ed_idx = indices
    j_jp_va, ed_en_va, slots, first_shift1, base = params
    slot_payloads: dict[int, bytes] = {}
    translated_slots = 0
    kept_jp_slots = 0
    override_applied = 0

    for i in range(slots):
        p = read_u32(x2j_blob, j_jp_va + i * 4, base)
        if p == 0:
            continue
        orig_off = p - base
        orig_raw = x2j_blob[orig_off : x2j_blob.find(b"\x00", orig_off)]
        ei = i if i < first_shift1 else i + 1
        en_raw: bytes | None = None
        if ei < slots and j_idx[i] == ed_idx[ei]:
            ep = read_u32(x2ed_blob, ed_en_va + ei * 4, base)
            if ep != 0:
                e_off = ep - base
                en_raw = x2ed_blob[e_off : x2ed_blob.find(b"\x00", e_off)]

        if en_raw is not None:
            if any(b >= 0x80 for b in en_raw):
                if i not in overrides:
                    raise ValueError(
                        f"Unmapped non-ASCII English string at X2J slot {i}: {en_raw!r}"
                    )
                payload = overrides[i]
                override_applied += 1
            else:
                payload = en_raw
            payload.decode("euc_jp", errors="strict")
            slot_payloads[i] = payload
            translated_slots += 1
        else:
            slot_payloads[i] = orig_raw
            kept_jp_slots += 1
    return slot_payloads, translated_slots, kept_jp_slots, override_applied


def _verify_projected_repack(
    x2j_blob: bytes,
    projected: bytes,
    slot_payloads: dict[int, bytes],
    overrides: dict[int, bytes],
    layout: tuple[int, int, int, int, int],
) -> dict[str, Any]:
    pool_start_off, pool_end_off, tbl_off, slots, base = layout
    j_jp_va = tbl_off + base
    ck = trailing_checksum_observation(projected)
    if not ck["valid_as_complete_descriptor_region"]:
        raise ValueError("Projected Option A APP failed trailing checksum validation")
    tbl_end_off = tbl_off + slots * 4
    for lo, hi in (
        (0, pool_start_off),
        (pool_end_off, tbl_off),
        (tbl_end_off, len(x2j_blob) - 4),
    ):
        if projected[lo:hi] != x2j_blob[lo:hi]:
            raise ValueError(
                f"Unexpected mutation outside allowed windows in [{lo:#x}, {hi:#x})"
            )
    for i, expected_raw in slot_payloads.items():
        p = read_u32(projected, j_jp_va + i * 4, base)
        off = p - base
        actual = projected[off : projected.find(b"\x00", off)]
        if actual != expected_raw:
            raise ValueError(f"Round-trip readback mismatch at slot {i}")
        if i in overrides or not any(b >= 0x80 for b in actual):
            actual.decode("euc_jp", errors="strict")
    return ck


def project_option_a_x2j_english_repack(  # noqa: PLR0913
    x2j_blob: bytes,
    x2ed_blob: bytes,
    *,
    j_jp_va: int = X2J_JP_TABLE_VA,
    j_idx_va: int = X2J_IDX_TABLE_VA,
    ed_en_va: int = X2ED_EN_TABLE_VA,
    ed_idx_va: int = X2ED_IDX_TABLE_VA,
    slots: int = STRING_TABLE_SLOTS,
    non_ascii_map: dict[int, bytes] | None = None,
    base: int = BASE_ADDRESS,
) -> dict[str, Any]:
    """Build a verified non-emitting in-memory Option A repack of X2J92044."""
    overrides = (
        OPTION_A_NON_ASCII_EUC_JP_MAP if non_ascii_map is None else non_ascii_map
    )
    j_idx = [
        read_cstr(
            x2j_blob, read_u32(x2j_blob, j_idx_va + i * 4, base), "ascii", base=base
        )
        for i in range(slots)
    ]
    ed_idx = [
        read_cstr(
            x2ed_blob, read_u32(x2ed_blob, ed_idx_va + i * 4, base), "ascii", base=base
        )
        for i in range(slots)
    ]
    _, first_shift1 = _find_shift_breakpoint(j_idx, ed_idx, slots)

    j_ptrs = sorted(
        {
            read_u32(x2j_blob, j_jp_va + i * 4, base)
            for i in range(slots)
            if read_u32(x2j_blob, j_jp_va + i * 4, base) != 0
        }
    )
    pool_start_off = j_ptrs[0] - base
    pool_end_off = x2j_blob.find(b"\x00", j_ptrs[-1] - base) + 1
    pool_capacity = pool_end_off - pool_start_off

    slot_payloads, translated_slots, kept_jp_slots, override_applied = (
        _collect_repack_payloads(
            x2j_blob,
            x2ed_blob,
            (j_idx, ed_idx),
            (j_jp_va, ed_en_va, slots, first_shift1, base),
            overrides,
        )
    )

    buf = bytearray(x2j_blob)
    buf[pool_start_off:pool_end_off] = b"\x00" * pool_capacity

    va_by_bytes: dict[bytes, int] = {}
    cursor = pool_start_off
    for i in sorted(slot_payloads):
        raw = slot_payloads[i]
        if raw not in va_by_bytes:
            need = aligned4(len(raw) + 1)
            if cursor + need > pool_end_off:
                raise ValueError(f"Option A string pool overflow at slot {i}")
            buf[cursor : cursor + len(raw)] = raw
            buf[cursor + len(raw)] = 0
            va_by_bytes[raw] = base + cursor
            cursor += need

    used_bytes = cursor - pool_start_off
    headroom_bytes = pool_end_off - cursor

    tbl_off = j_jp_va - base
    pointers_updated = 0
    for i, raw in slot_payloads.items():
        new_va = va_by_bytes[raw]
        old_va = struct.unpack_from("<I", x2j_blob, tbl_off + i * 4)[0]
        if new_va != old_va:
            pointers_updated += 1
        struct.pack_into("<I", buf, tbl_off + i * 4, new_va)

    prefix_sum = end_around_word_sum(bytes(buf[:-4]))
    new_checksum = (-prefix_sum) & 0xFFFFFFFF
    struct.pack_into("<I", buf, len(buf) - 4, new_checksum)
    projected = bytes(buf)

    ck = _verify_projected_repack(
        x2j_blob,
        projected,
        slot_payloads,
        overrides,
        (pool_start_off, pool_end_off, tbl_off, slots, base),
    )

    return {
        "emitted_to_disk": False,
        "encoding_id_preserved": 2,
        "latin1_override_table_preserved": True,
        "input_sha256": sha256_bytes(x2j_blob),
        "projected_sha256": sha256_bytes(projected),
        "projected_checksum_word": ck["stored_trailing_word"],
        "checksum_valid": ck["valid_as_complete_descriptor_region"],
        "translated_english_slots": translated_slots,
        "non_ascii_mapped_slots": override_applied,
        "kept_jp_only_slots": kept_jp_slots,
        "total_active_slots_verified": len(slot_payloads),
        "unique_repacked_strings": len(va_by_bytes),
        "pool_capacity_bytes": pool_capacity,
        "pool_used_bytes": used_bytes,
        "pool_headroom_bytes": headroom_bytes,
        "pointer_table_entries_updated": pointers_updated,
        "zero_bytes_changed_outside_pool_table_checksum": True,
    }

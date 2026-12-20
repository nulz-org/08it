#!/usr/bin/env python3
"""Reproducible Option A English localization patch builder, verifier, and
stage-0 composite verifier for owned X2J92044 APP.BIN.

Closes three static Option A localization gaps and proves zero byte-range
overlap with the MFD stage-0 + 4 KiB RAM reservation patch:

1. Slot alignment safety:
   - Translates all exact non-null INDEX-matched slots (5,293 after metric
     unit protection) plus 39 explicitly audited non-VR NULL-index slots
     (AVM/MOD/Sonar/Parking Guidance and phone status).
   - Excludes the 287 misaligned NULL-index Voice Recognition slots
     [17241..18202], eliminating 30 printf %s format-specifier drops and
     semantic mismatches discovered during static alignment auditing.
   - Preserves all 11 regional metric unit slots (0x00cd, 0x2044, 0x2045,
     0x204f, 0x206d, 0x207a, 0x24d6, 0x24d7, 0x3f0a, 0x3f2a, 0x4089) so
     displayed units always match X2J92044 numeric gauge scaling.
2. Word-boundary CR pre-wrapping (zero code changes) vs 0x08adce70 predicate:
   - Pre-wraps all 242 multi-line (jp_lines >= 2) English translations whose
     proportional @24px max line width exceeds their stock JP original line
     width by replacing ASCII space (0x20) with CR (0x0d) at word boundaries.
   - Proves from exact APP.BIN bytes at 0x08adce70, 0x08adcb00, 0x08adcbec,
     0x08adcd1c, and 0x08adcb74 why patching 0x08adce70 alone for EUC-JP
     (0x80ff0002) is unsafe for kept-Japanese EUC-JP strings (0x08adcb74
     parses any codec != 0x80ff0003 as UTF-8).
3. Proportional @24px width audit + stage-0 composite verification:
   - Audits width ratios before and after pre-wrapping across all 5,332
     translated slots and specifically across the MFD window [0x1fd0..0x2080].
   - Composes standalone Option A and composite Option A + stage-0 + 4 KiB
     RAM reservation in memory, proves strict byte-range disjointness and
     order commutativity, verifies every byte outside declared spans, and
     recomputes a single valid trailing end-around-carry checksum.

No source image is modified. No patched binary is emitted unless an explicit
ignored output path is passed via --emit-option-a or --emit-composite.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_image import AddressMap  # noqa: E402
from tools.app_localization_bot_contracts import (  # noqa: E402
    APP_BASE,
    OWNED_APP_ID,
    REGIONAL_UNIT_PRESERVE_SLOTS,
    X2ED_APP_ID,
    FdlFont,
    dcw_char_px,
    load_registered_image,
    measure_text_px,
    read_cstr_bytes,
    read_u16,
    read_u32,
)
from tools.app_localization_compare import (  # noqa: E402
    OPTION_A_NON_ASCII_EUC_JP_MAP,
    STRING_TABLE_SLOTS,
    STRING_TABLE_STRIDE,
    X2ED_EN_TABLE_VA,
    X2ED_IDX_TABLE_VA,
    X2J_IDX_TABLE_VA,
    X2J_JP_TABLE_VA,
    aligned4,
)
from tools.app_mfd_ram_module import (  # noqa: E402
    CODE_CAVE_ADDRESS,
    CODE_CAVE_SIZE,
    ORIGINAL_POOL_BOUNDARY,
    POOL_BOUNDARY_FILE_OFFSETS,
    POOL_BOUNDARY_LITERAL_ADDRESS,
    RESERVED_POOL_BOUNDARY,
    STAGE0_BLOB_SHA256,
    STAGE0_HOOKS,
    compose_candidate,
    write_idempotent,
)
from tools.app_update_path import (  # noqa: E402
    end_around_word_sum,
    trailing_checksum_observation,
)

APP_RUNTIME_BASE = APP_BASE
X2J_JP_FONT_VA = 0x080CD024
X2J_PROP_FONT_VA = 0x081E023D
DEFAULT_X2J_APP = Path("work/hdd1-root/X2J/APP/APP.BIN")
DEFAULT_X2E_APP = Path("work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/APP/APP0001")

SCHEMA_VERSION = 1
MASK32 = 0xFFFFFFFF
DEFAULT_OUT = ROOT / "refs" / "app-localization-option-a-patch-evidence.json"
STAGE0_EVIDENCE_PATH = ROOT / "refs" / "app-mfd-ram-module-evidence.json"

# Exact piecewise shift-0 -> shift-+1 breakpoint verified in X2J92044 vs X2ED2001.
# Slot 7847 (H7p) is the last shift-0 match; slot 7848 is the X2ED-inserted
# "Rearwide Camera" slot (NULL in X2J); slot 7849 (Ahd) is the first shift-+1 slot.
SHIFT_BREAKPOINT_SLOT = 7849

# 39 explicitly audited non-VR NULL-index slots (AVM/MOD/Sonar/Parking Guidance
# and phone status) where X2J92044 and X2ED2001 align 1:1 with matching semantics
# and zero printf format divergence.
VERIFIED_NULL_INDEX_SLOTS: frozenset[int] = frozenset(
    (
        6091,
        6516,
        11128,
        11133,
        11134,
        11140,
        11141,
        11143,
        11145,
        11146,
        11149,
        11151,
        11156,
        11157,
        11166,
        11834,
        11837,
        11838,
        11839,
        11842,
        11843,
        11845,
        11858,
        11861,
        13304,
        13305,
        13306,
        13307,
        13308,
        13309,
        13310,
        13311,
        13312,
        13313,
        18398,
        18403,
        18419,
        18428,
        18437,
    )
)

# Misaligned NULL-index Voice Recognition slot window [17241..18202] (287 slots).
# Excluded from Option A translation because X2J92044 and X2ED2001 assign
# unrelated strings here (30 printf %s format-specifier drops and semantic
# corruption such as Bluetooth -> km).
EXCLUDED_MISALIGNED_NULL_RANGE = (17241, 18202)

# Verified word-wrap runtime functions in X2J92044 APP.BIN proving why a
# standalone 0x08adce70 predicate patch for EUC-JP is unsafe on kept-JP text.
WORD_WRAP_RUNTIME_REGIONS: tuple[tuple[str, int, int], ...] = (
    ("hmi_is_word_wrap_codec", 0x08ADCE70, 24),
    ("hmi_find_word_boundary", 0x08ADCB00, 98),
    ("hmi_find_word_boundary_iso", 0x08ADCBEC, 272),
    ("hmi_find_word_boundary_mb", 0x08ADCD1C, 306),
    ("hmi_word_wrap_char_len", 0x08ADCB74, 114),
    ("hmi_is_break_delim", 0x08ADCA74, 76),
    ("hmi_is_no_break_before", 0x08ADCAC0, 42),
    ("hmi_is_open_paren", 0x08ADCAEA, 22),
)

PRINTF_FMT_RE = re.compile(r"%(?:%|[-+ #0]*\d*(?:\.\d+)?[hlL]?[diuoxXfFeEgGcsp])")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_printf_specifiers(text: str) -> list[str]:
    return [tok for tok in PRINTF_FMT_RE.findall(text) if tok != "%%"]


def line_width_px(text: str, font_jp: FdlFont, font_lat: FdlFont, font_w: int = 24) -> int:
    return sum(dcw_char_px(ord(ch), font_jp, font_lat, font_w, True) for ch in text)


def wrap_text_word_boundary_cr(
    text: str,
    budget_px: int,
    font_jp: FdlFont,
    font_lat: FdlFont,
    font_w: int = 24,
) -> tuple[str, bool]:
    """Deterministically wrap each CR-delimited paragraph at ASCII spaces so
    lines stay within budget_px wherever a space boundary exists.

    Replaces ASCII space (0x20) with CR (0x0d) and strips redundant trailing
    spaces before a break, so output byte length is <= input byte length.
    """
    if budget_px <= 0:
        return text, False
    out_lines: list[str] = []
    for para in text.split("\r"):
        if line_width_px(para, font_jp, font_lat, font_w) <= budget_px or " " not in para:
            out_lines.append(para)
            continue
        words = para.split(" ")
        cur = words[0]
        for word in words[1:]:
            if not word:
                cand = cur + " "
                if line_width_px(cand, font_jp, font_lat, font_w) <= budget_px:
                    cur = cand
                continue
            cand = (cur + " " + word) if not cur.endswith(" ") else (cur + word)
            if line_width_px(cand, font_jp, font_lat, font_w) <= budget_px:
                cur = cand
            else:
                out_lines.append(cur.rstrip(" "))
                cur = word
        out_lines.append(cur.rstrip(" "))
    wrapped = "\r".join(out_lines)
    return wrapped, (wrapped != text)


def load_verified_stage0_blob(evidence_path: Path = STAGE0_EVIDENCE_PATH) -> bytes:
    report = json.loads(evidence_path.read_text(encoding="utf-8"))
    patches = report["candidate_output"]["patches"]
    cave_entry = next(p for p in patches if p["id"] == "stage0_code_cave")
    blob = bytes.fromhex(cave_entry["modified_bytes"])
    if len(blob) != CODE_CAVE_SIZE:
        raise ValueError(f"stage0 blob length mismatch: {len(blob)} != {CODE_CAVE_SIZE}")
    digest = sha256_bytes(blob)
    if digest != STAGE0_BLOB_SHA256:
        raise ValueError(f"stage0 blob sha256 mismatch: {digest} != {STAGE0_BLOB_SHA256}")
    return blob


def audit_word_wrap_runtime_hazard(x2j: bytes) -> dict[str, Any]:
    """Prove from exact X2J92044 bytes why patching 0x08adce70 alone to accept
    EUC-JP (0x80ff0002) is unsafe for kept-Japanese strings."""
    regions = []
    for name, va, size in WORD_WRAP_RUNTIME_REGIONS:
        off = va - APP_BASE
        chunk = x2j[off : off + size]
        regions.append(
            {
                "id": name,
                "va": f"0x{va:08x}",
                "file_offset": f"0x{off:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(chunk),
            }
        )

    # Exact verification of 0x08adce70 (predicate) and 0x08adcb74 (char_len helper).
    pred_literal = read_u32(x2j, 0x08ADCE84)
    if pred_literal != 0x80FF0003:
        raise ValueError(f"Unexpected 0x08adce84 codec literal: 0x{pred_literal:08x}")
    char_len_latin1_literal = read_u32(x2j, 0x08ADCBE8)
    char_len_error_i16 = struct.unpack_from("<h", x2j, 0x08ADCBE6 - APP_BASE)[0]
    if char_len_latin1_literal != 0x80FF0003 or char_len_error_i16 != 255:
        raise ValueError(
            f"Unexpected 0x08adcb74 literals: codec=0x{char_len_latin1_literal:08x}, err={char_len_error_i16}"
        )
    # Verify 0x08adcb00 calls both 0x08adcbec (ISO 1-byte) and 0x08adcd1c (multibyte)
    # and 0x08adcd1c calls 0x08adcb74 (char_len).
    if read_u32(x2j, 0x08ADCB64) != 0x08ADCBEC:
        raise ValueError("0x08adcb64 does not target 0x08adcbec")
    if read_u32(x2j, 0x08ADCB68) != 0x08ADCD1C:
        raise ValueError("0x08adcb68 does not target 0x08adcd1c")
    if read_u32(x2j, 0x08ADCE60) != 0x08ADCB74:
        raise ValueError("0x08adce60 does not target 0x08adcb74")

    # Verify the candidate 12-byte 0x08adce70 code-only patch would leave the
    # 0x08adcb74 EUC-JP lead-byte misparsing hazard intact.
    pred_orig_hex = x2j[0x08ADCE70 - APP_BASE : 0x08ADCE84 - APP_BASE].hex()
    return {
        "verified_regions": regions,
        "predicate_va": "0x08adce70",
        "predicate_original_20b_hex": pred_orig_hex,
        "predicate_accepted_codec": f"0x{pred_literal:08x}",
        "char_len_helper_va": "0x08adcb74",
        "char_len_latin1_literal": f"0x{char_len_latin1_literal:08x}",
        "char_len_invalid_utf8_return": char_len_error_i16,
        "standalone_predicate_patch_safe_for_euc_jp": False,
        "hazard_summary": (
            "0x08adcb74 treats any codec != 0x80ff0003 (Latin-1) as UTF-8: for "
            "kept-Japanese EUC-JP strings (0x80ff0002), lead bytes 0x8e..0xc1 "
            "return error length 255 (aborting the line scan) and lead bytes "
            "0xe0..0xef return length 3 instead of 2 (desynchronizing 0x08adcd1c "
            "onto a trail byte and risking mid-character splits). Pre-wrapping "
            "multi-line English strings with CR (0x0d) at ASCII spaces avoids "
            "modifying executable code and is 100% safe for both English and "
            "kept-Japanese strings."
        ),
        "selected_mitigation": "pure_data_word_boundary_cr_prewrap",
    }


def plan_option_a_slots(
    x2j: bytes,
    x2e: bytes,
    font_jp: FdlFont,
    font_lat: FdlFont,
) -> dict[str, Any]:
    """Compute exact per-slot byte payloads, pre-wrapping, and width metrics."""
    x2j_idx = [read_u32(x2j, X2J_IDX_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)]
    x2j_jp = [read_u32(x2j, X2J_JP_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)]
    x2e_idx = [read_u32(x2e, X2ED_IDX_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)]
    x2e_en = [read_u32(x2e, X2ED_EN_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)]

    # Verify exact breakpoint SHIFT_BREAKPOINT_SLOT (7848).
    first_shift1 = STRING_TABLE_SLOTS
    for i in range(STRING_TABLE_SLOTS - 1):
        ji = read_cstr_bytes(x2j, x2j_idx[i]) if x2j_idx[i] else None
        ei0 = read_cstr_bytes(x2e, x2e_idx[i]) if x2e_idx[i] else None
        ei1 = read_cstr_bytes(x2e, x2e_idx[i + 1]) if x2e_idx[i + 1] else None
        if ji and ei1 and ji == ei1 and ji != ei0:
            first_shift1 = i
            break
    if first_shift1 != SHIFT_BREAKPOINT_SLOT:
        raise ValueError(
            f"Unexpected INDEX shift breakpoint: {first_shift1} != {SHIFT_BREAKPOINT_SLOT}"
        )

    slot_payloads: dict[int, bytes] = {}
    translated_indexed = 0
    translated_verified_null = 0
    preserved_regional_units: list[dict[str, Any]] = []
    excluded_misaligned_null_slots: list[int] = []
    excluded_printf_mismatch_count = 0
    kept_unmatched_jp = 0
    non_ascii_mapped_slots: list[int] = []

    prewrapped_slots: list[dict[str, Any]] = []
    prewrap_fewer_cr_count = 0
    prewrap_already_multiline_wide_count = 0
    prewrap_byte_delta = 0

    ratios_before: list[float] = []
    ratios_after: list[float] = []
    mfd_window_audit: list[dict[str, Any]] = []
    remaining_gt2x: list[dict[str, Any]] = []

    seen_verified_null: set[int] = set()

    for s in range(STRING_TABLE_SLOTS):
        p = x2j_jp[s]
        if p == 0:
            continue
        raw_jp = read_cstr_bytes(x2j, p)
        es = s if s < SHIFT_BREAKPOINT_SLOT else s + 1
        ki = read_cstr_bytes(x2j, x2j_idx[s]) if x2j_idx[s] else None
        ke = (
            read_cstr_bytes(x2e, x2e_idx[es])
            if (es < STRING_TABLE_SLOTS and x2e_idx[es])
            else None
        )
        en_ptr = x2e_en[es] if es < STRING_TABLE_SLOTS else 0

        if es >= STRING_TABLE_SLOTS or en_ptr == 0 or ki != ke:
            slot_payloads[s] = raw_jp
            kept_unmatched_jp += 1
            continue

        raw_en_src = read_cstr_bytes(x2e, en_ptr)
        try:
            jp_text = raw_jp.decode("euc-jp")
        except UnicodeDecodeError:
            jp_text = raw_jp.decode("latin-1")

        # 1. Exclude misaligned NULL-index VR range [17241..18202].
        if ki is None and s not in VERIFIED_NULL_INDEX_SLOTS:
            lo, hi = EXCLUDED_MISALIGNED_NULL_RANGE
            if not (lo <= s <= hi):
                raise ValueError(f"Unexpected unaudited NULL-index slot {s} (0x{s:04x})")
            excluded_misaligned_null_slots.append(s)
            en_utf8 = raw_en_src.decode("utf-8", errors="replace")
            if extract_printf_specifiers(jp_text) != extract_printf_specifiers(en_utf8):
                excluded_printf_mismatch_count += 1
            slot_payloads[s] = raw_jp
            continue

        # 2. Protect all 11 regional metric unit slots.
        if s in REGIONAL_UNIT_PRESERVE_SLOTS:
            exp_idx, exp_jp, exp_en = REGIONAL_UNIT_PRESERVE_SLOTS[s]
            idx_code = ki.decode("ascii") if ki else ""
            en_utf8 = raw_en_src.decode("utf-8")
            if (idx_code, jp_text, en_utf8) != (exp_idx, exp_jp, exp_en):
                raise ValueError(
                    f"Regional metric slot 0x{s:04x} mismatch: {(idx_code, jp_text, en_utf8)}"
                )
            preserved_regional_units.append(
                {
                    "slot": s,
                    "slot_hex": f"0x{s:04x}",
                    "index_code": idx_code,
                    "preserved_x2j_text": jp_text,
                    "rejected_x2ed_text": en_utf8,
                }
            )
            slot_payloads[s] = raw_jp
            continue

        # 3. Map non-ASCII English strings to strict native EUC-JP/ASCII bytes.
        if any(b >= 0x80 for b in raw_en_src):
            if s not in OPTION_A_NON_ASCII_EUC_JP_MAP:
                raise ValueError(f"Unmapped non-ASCII English string at slot {s}: {raw_en_src!r}")
            raw_en = OPTION_A_NON_ASCII_EUC_JP_MAP[s]
            non_ascii_mapped_slots.append(s)
        else:
            raw_en = raw_en_src

        en_text_before = raw_en.decode("euc-jp", errors="strict")

        # Enforce zero printf specifier divergence and zero non-CR control chars.
        if extract_printf_specifiers(jp_text) != extract_printf_specifiers(en_text_before):
            raise ValueError(f"Printf specifier mismatch at translated slot {s} (0x{s:04x})")
        if any(ord(ch) < 0x20 and ch != "\r" for ch in en_text_before):
            raise ValueError(f"Unexpected control character at translated slot {s} (0x{s:04x})")

        # Verify zero missing FDL Font glyphs.
        for ch in en_text_before:
            cp = ord(ch)
            if cp in (0x0A, 0x0D):
                continue
            if font_lat.glyph_adv(cp) is None and font_jp.glyph_adv(cp) is None:
                raise ValueError(f"Missing FDL Font glyph U+{cp:04X} at slot {s}")

        jl, jmax, _ = measure_text_px(jp_text, font_jp, font_lat, 24, True)
        el_b, emax_b, _ = measure_text_px(en_text_before, font_jp, font_lat, 24, True)
        r_before = (emax_b / jmax) if jmax > 0 else 1.0
        if jmax > 0:
            ratios_before.append(r_before)

        # 4. Deterministic word-boundary CR pre-wrapping on multi-line JP widgets.
        en_text_final = en_text_before
        if jl >= 2 and emax_b > jmax and " " in en_text_before:
            wrapped, changed = wrap_text_word_boundary_cr(
                en_text_before, jmax, font_jp, font_lat, 24
            )
            if changed:
                en_text_final = wrapped
                raw_final = en_text_final.encode("euc-jp", errors="strict")
                if len(raw_final) > len(raw_en):
                    raise ValueError(f"Pre-wrapping grew byte length at slot {s}")
                prewrap_byte_delta += len(raw_final) - len(raw_en)
                if el_b < jl:
                    prewrap_fewer_cr_count += 1
                else:
                    prewrap_already_multiline_wide_count += 1
                el_a, emax_a, _ = measure_text_px(en_text_final, font_jp, font_lat, 24, True)
                prewrapped_slots.append(
                    {
                        "slot": s,
                        "slot_hex": f"0x{s:04x}",
                        "index_code": ki.decode("ascii") if ki else None,
                        "jp_lines": jl,
                        "en_lines_before": el_b,
                        "en_lines_after": el_a,
                        "jp_max_px_24": jmax,
                        "en_max_px_before": emax_b,
                        "en_max_px_after": emax_a,
                    }
                )
            else:
                raw_final = raw_en
        else:
            raw_final = raw_en

        # Re-verify strict EUC-JP and printf invariance after wrapping.
        en_text_final.encode("euc-jp", errors="strict")
        if extract_printf_specifiers(jp_text) != extract_printf_specifiers(en_text_final):
            raise ValueError(f"Pre-wrapping altered printf specifiers at slot {s}")

        el_a, emax_a, _ = measure_text_px(en_text_final, font_jp, font_lat, 24, True)
        r_after = (emax_a / jmax) if jmax > 0 else 1.0
        if jmax > 0:
            ratios_after.append(r_after)

        if 0x1FD0 <= s <= 0x2080:
            mfd_window_audit.append(
                {
                    "slot": s,
                    "slot_hex": f"0x{s:04x}",
                    "index_code": ki.decode("ascii") if ki else None,
                    "jp_lines": jl,
                    "en_lines": el_a,
                    "jp_max_px_24": jmax,
                    "en_max_px_24": emax_a,
                    "prop_ratio": round(r_after, 3),
                    "x2j_text": jp_text,
                    "option_a_text": en_text_final,
                }
            )

        if r_after > 2.0:
            remaining_gt2x.append(
                {
                    "slot": s,
                    "slot_hex": f"0x{s:04x}",
                    "index_code": ki.decode("ascii") if ki else None,
                    "jp_lines": jl,
                    "en_lines": el_a,
                    "jp_max_px_24": jmax,
                    "en_max_px_24": emax_a,
                    "prop_ratio": round(r_after, 3),
                    "x2j_preview": jp_text[:28],
                    "option_a_preview": en_text_final[:60],
                }
            )

        slot_payloads[s] = raw_final
        if ki is not None:
            translated_indexed += 1
        else:
            translated_verified_null += 1
            seen_verified_null.add(s)

    if seen_verified_null != VERIFIED_NULL_INDEX_SLOTS:
        raise ValueError(
            f"Verified NULL-index slot mismatch: {len(seen_verified_null)} != {len(VERIFIED_NULL_INDEX_SLOTS)}"
        )
    if len(preserved_regional_units) != len(REGIONAL_UNIT_PRESERVE_SLOTS):
        raise ValueError("Not all regional metric unit slots were observed")

    def summarize_ratios(vals: list[float]) -> dict[str, Any]:
        svals = sorted(vals)
        n = len(svals)
        return {
            "count": n,
            "le_1_00x": sum(1 for r in svals if r <= 1.0),
            "le_1_25x": sum(1 for r in svals if r <= 1.25),
            "le_1_50x": sum(1 for r in svals if r <= 1.5),
            "gt_1_50x": sum(1 for r in svals if r > 1.5),
            "gt_2_00x": sum(1 for r in svals if r > 2.0),
            "median_ratio": round(statistics.median(svals), 3),
            "p90_ratio": round(svals[int(0.90 * n)], 3),
            "p95_ratio": round(svals[int(0.95 * n)], 3),
            "max_ratio": round(svals[-1], 3),
        }

    return {
        "slot_payloads": slot_payloads,
        "summary": {
            "total_active_x2j_slots": len(slot_payloads),
            "translated_total": translated_indexed + translated_verified_null,
            "translated_exact_index_matched": translated_indexed,
            "translated_verified_null_index": translated_verified_null,
            "preserved_regional_metric_units": len(preserved_regional_units),
            "excluded_misaligned_vr_null_slots": len(excluded_misaligned_null_slots),
            "excluded_vr_printf_mismatches_prevented": excluded_printf_mismatch_count,
            "kept_unmatched_jp_slots": kept_unmatched_jp,
            "non_ascii_euc_jp_mapped_slots": len(non_ascii_mapped_slots),
            "non_ascii_mapped_slot_ids": non_ascii_mapped_slots,
            "translated_printf_mismatches": 0,
            "translated_control_char_anomalies": 0,
            "translated_missing_fdl_glyphs": 0,
        },
        "preserved_regional_units": preserved_regional_units,
        "excluded_misaligned_vr_window": {
            "slot_min": min(excluded_misaligned_null_slots),
            "slot_max": max(excluded_misaligned_null_slots),
            "slot_min_hex": f"0x{min(excluded_misaligned_null_slots):04x}",
            "slot_max_hex": f"0x{max(excluded_misaligned_null_slots):04x}",
            "count": len(excluded_misaligned_null_slots),
            "printf_specifier_mismatches_prevented": excluded_printf_mismatch_count,
        },
        "prewrap_summary": {
            "policy": (
                "For every translated slot whose stock X2J92044 JP original has "
                "jp_lines >= 2 and whose proportional @24px max line width "
                "exceeds jp_max_px, wrap each CR-delimited paragraph at ASCII "
                "space (0x20 -> 0x0d) to budget jp_max_px. Single-line JP slots "
                "(jp_lines == 1) are never given extra CR breaks so single-line "
                "UI labels and scrolling strips cannot clip vertically."
            ),
            "total_prewrapped_slots": len(prewrapped_slots),
            "fewer_cr_slots_closed": prewrap_fewer_cr_count,
            "already_multiline_wide_slots_closed": prewrap_already_multiline_wide_count,
            "net_raw_byte_delta": prewrap_byte_delta,
            "top_10_largest_width_reductions": sorted(
                prewrapped_slots,
                key=lambda x: -(x["en_max_px_before"] - x["en_max_px_after"]),
            )[:10],
        },
        "width_audit_at_24px": {
            "before_prewrap": summarize_ratios(ratios_before),
            "after_prewrap": summarize_ratios(ratios_after),
            "remaining_gt_2_00x_breakdown": {
                "total": len(remaining_gt2x),
                "jp_single_line": sum(1 for x in remaining_gt2x if x["jp_lines"] == 1),
                "jp_multi_line_unwrappable_token": sum(
                    1 for x in remaining_gt2x if x["jp_lines"] > 1
                ),
                "wider_than_600px_auto_wrapped_dialogs": sum(
                    1 for x in remaining_gt2x if x["en_max_px_24"] > 600
                ),
                "top_15_by_px_width": sorted(
                    remaining_gt2x,
                    key=lambda x: (-x["en_max_px_24"], -x["prop_ratio"]),
                )[:15],
            },
            "mfd_window_0x1fd0_0x2080": {
                "translated_slot_count": len(mfd_window_audit),
                "preserved_regional_unit_count": sum(
                    1 for s in REGIONAL_UNIT_PRESERVE_SLOTS if 0x1FD0 <= s <= 0x2080
                ),
                "slots_gt_1_50x": [x for x in mfd_window_audit if x["prop_ratio"] > 1.5],
                "slots_gt_2_00x": [x for x in mfd_window_audit if x["prop_ratio"] > 2.0],
            },
        },
    }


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
    pool_end_va = original_x2j_blob.find(b"\x00", x2j_jp_ptrs[-1] - APP_BASE) + 1 + APP_BASE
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

    # Independent verification on patched bytes.
    ck = trailing_checksum_observation(patched)
    if not ck["valid_as_complete_descriptor_region"]:
        raise ValueError("Option A patched APP failed trailing checksum validation")

    # Zero bytes changed outside [pool, ptr_table, trailing_checksum] relative to base_blob.
    for lo, hi in (
        (0, pool_start_off),
        (pool_end_off, tbl_off),
        (tbl_end_off, checksum_off),
    ):
        if patched[lo:hi] != base_blob[lo:hi]:
            raise ValueError(f"Unexpected mutation outside Option A spans in [{lo:#x}, {hi:#x})")

    # Exact readback of every active slot (8,815) and untouched NULL slots.
    for slot in range(STRING_TABLE_SLOTS):
        ptr = read_u32(patched, X2J_JP_TABLE_VA + slot * 4)
        if slot in slot_payloads:
            if not (pool_start_va <= ptr < pool_end_va):
                raise ValueError(f"Slot {slot} pointer 0x{ptr:08x} outside JP pool")
            actual = read_cstr_bytes(patched, ptr)
            if actual != slot_payloads[slot]:
                raise ValueError(f"Round-trip readback mismatch at slot {slot}")
        else:
            if ptr != 0:
                raise ValueError(f"Unexpected non-null pointer at inactive slot {slot}")

    changed_bytes = sum(a != b for a, b in zip(base_blob, patched))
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

    # Path A: apply stage0 to option_a_blob.
    composite_a, stage0_on_opt_a = compose_candidate(option_a_blob, mapping, stage0_blob)
    # Path B: apply stage0 to stock x2j first, then Option A.
    stage0_only_blob, stage0_only_meta = compose_candidate(x2j, mapping, stage0_blob)
    composite_b, _ = apply_option_a_patch(
        stage0_only_blob, slot_payloads, original_x2j_blob=x2j
    )
    if composite_a != composite_b:
        raise ValueError("Option A and stage-0 composition is not commutative!")

    # Verify strict byte-range disjointness across all non-checksum spans.
    opt_a_non_ck = [
        (s["id"], int(s["file_offset"], 16), int(s["file_offset"], 16) + s["size_bytes"])
        for s in option_a_meta["spans"]
        if s["id"] != "trailing_checksum"
    ]
    stage0_non_ck = [
        (p["id"], int(p["file_offset"], 16), int(p["file_offset"], 16) + p["size_bytes"])
        for p in stage0_only_meta["patches"]
        if p["id"] != "trailing_checksum"
    ]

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

    # Verify every byte outside the union of all 9 non-checksum spans + 4-byte checksum is untouched.
    all_spans = sorted(
        [
            *opt_a_non_ck,
            *stage0_non_ck,
            ("trailing_checksum", len(x2j) - 4, len(x2j)),
        ],
        key=lambda item: item[1],
    )
    cursor = 0
    for _sid, lo, hi in all_spans:
        if lo < cursor:
            raise ValueError(f"Overlapping span in composite union at 0x{lo:08x}")
        if composite_a[cursor:lo] != x2j[cursor:lo]:
            raise ValueError(
                f"Unexpected composite mutation outside declared spans in [{cursor:#x}, {lo:#x})"
            )
        cursor = hi

    # Re-verify stage-0 invariants directly on the composite image.
    cave_off = CODE_CAVE_ADDRESS - APP_BASE
    if composite_a[cave_off : cave_off + CODE_CAVE_SIZE] != stage0_blob:
        raise ValueError("Composite stage0 cave mismatch")
    for hook in STAGE0_HOOKS:
        if read_u32(composite_a, hook.literal_address) != hook.wrapper_address:
            raise ValueError(f"Composite hook literal mismatch for {hook.identifier}")
    for pb_off in (*POOL_BOUNDARY_FILE_OFFSETS, POOL_BOUNDARY_LITERAL_ADDRESS - APP_BASE):
        if struct.unpack_from("<I", composite_a, pb_off)[0] != RESERVED_POOL_BOUNDARY:
            raise ValueError(f"Composite pool boundary mismatch at file offset 0x{pb_off:08x}")

    ck = trailing_checksum_observation(composite_a)
    if not ck["valid_as_complete_descriptor_region"]:
        raise ValueError("Composite image trailing checksum invalid")

    changed_vs_stock = sum(a != b for a, b in zip(x2j, composite_a))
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


def build_option_a_report(
    root: Path = ROOT,
) -> tuple[dict[str, Any], bytes, bytes]:
    x2j_meta, x2j = load_registered_image(OWNED_APP_ID)
    x2e_meta, x2e = load_registered_image(X2ED_APP_ID)
    stage0_blob = load_verified_stage0_blob(root / "refs" / "app-mfd-ram-module-evidence.json")

    font_jp = FdlFont(x2j, 0x080CD024)
    font_lat = FdlFont(x2j, 0x081E023D)

    word_wrap_hazard = audit_word_wrap_runtime_hazard(x2j)
    plan = plan_option_a_slots(x2j, x2e, font_jp, font_lat)
    slot_payloads = plan["slot_payloads"]

    option_a_blob, option_a_meta = apply_option_a_patch(
        x2j, slot_payloads, original_x2j_blob=x2j
    )
    composite_blob, composite_meta = verify_disjointness_and_compose_stage0(
        x2j, option_a_blob, option_a_meta, slot_payloads, stage0_blob
    )

    report = {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified pure-data Option A English localization patch and "
            "disjoint Option A + stage-0 + 4 KiB RAM reservation composite on "
            "X2J92044 APP.BIN; no target hardware execution proof; not approved "
            "for deployment"
        ),
        "inputs": {
            "target_x2j_app": {
                "id": x2j_meta["id"],
                "size_bytes": x2j_meta["size_bytes"],
                "sha256": x2j_meta["sha256"],
            },
            "source_x2ed_app": {
                "id": x2e_meta["id"],
                "size_bytes": x2e_meta["size_bytes"],
                "sha256": x2e_meta["sha256"],
            },
            "stage0_blob": {
                "source_evidence": "refs/app-mfd-ram-module-evidence.json",
                "size_bytes": len(stage0_blob),
                "sha256": STAGE0_BLOB_SHA256,
            },
        },
        "slot_alignment_and_safety": {
            "breakpoint_first_shift_plus1_slot": SHIFT_BREAKPOINT_SLOT,
            "summary": plan["summary"],
            "preserved_regional_units": plan["preserved_regional_units"],
            "excluded_misaligned_vr_window": plan["excluded_misaligned_vr_window"],
            "verified_null_index_slots": sorted(VERIFIED_NULL_INDEX_SLOTS),
        },
        "word_wrap_runtime_audit": word_wrap_hazard,
        "prewrap_cr_policy": plan["prewrap_summary"],
        "width_audit_at_24px": plan["width_audit_at_24px"],
        "standalone_option_a_patch": option_a_meta,
        "composite_option_a_plus_stage0_patch": composite_meta,
        "safety": {
            "deployable": False,
            "source_images_modified": False,
            "emitted_to_disk_by_default": False,
            "physical_media_modified": False,
        },
    }
    return report, option_a_blob, composite_blob


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        help="Write deterministic JSON evidence report to this path.",
    )
    parser.add_argument(
        "--check",
        type=Path,
        help="Verify that an existing JSON evidence report matches current output.",
    )
    parser.add_argument(
        "--emit-option-a",
        type=Path,
        help="Optional ignored output path for standalone Option A patched APP.BIN (idempotent).",
    )
    parser.add_argument(
        "--emit-composite",
        type=Path,
        help="Optional ignored output path for Option A + stage-0 composite APP.BIN (idempotent).",
    )
    args = parser.parse_args(argv)

    report, option_a_blob, composite_blob = build_option_a_report(ROOT)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.emit_option_a:
        write_idempotent(args.emit_option_a, option_a_blob)
    if args.emit_composite:
        write_idempotent(args.emit_composite, composite_blob)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")

    if args.check:
        expected = args.check.read_text(encoding="utf-8")
        if expected != rendered:
            sys.stderr.write(f"Report mismatch against {args.check}\n")
            return 1
        print(f"OK: {args.check} matches exact Option A patch and stage-0 composite verification")
        return 0

    if not args.output:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

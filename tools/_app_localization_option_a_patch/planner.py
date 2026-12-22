"""Per-slot Option A localization planning, CR pre-wrapping, and width auditing."""

from __future__ import annotations

from dataclasses import dataclass, field
import statistics
from typing import Any

from tools._app_localization_option_a_patch.common import (
    EXCLUDED_MISALIGNED_NULL_RANGE,
    SHIFT_BREAKPOINT_SLOT,
    VERIFIED_NULL_INDEX_SLOTS,
    extract_printf_specifiers,
    wrap_text_word_boundary_cr,
)
from tools.app_localization_bot_contracts import (
    REGIONAL_UNIT_PRESERVE_SLOTS,
    FdlFont,
    measure_text_px,
    read_cstr_bytes,
    read_u32,
)
from tools.app_localization_compare import (
    OPTION_A_NON_ASCII_EUC_JP_MAP,
    STRING_TABLE_SLOTS,
    X2ED_EN_TABLE_VA,
    X2ED_IDX_TABLE_VA,
    X2J_IDX_TABLE_VA,
    X2J_JP_TABLE_VA,
)


@dataclass
class _SlotPlanner:
    font_jp: FdlFont
    font_lat: FdlFont
    slot_payloads: dict[int, bytes] = field(default_factory=dict)
    translated_indexed: int = 0
    translated_verified_null: int = 0
    preserved_regional_units: list[dict[str, Any]] = field(default_factory=list)
    excluded_misaligned_null_slots: list[int] = field(default_factory=list)
    excluded_printf_mismatch_count: int = 0
    kept_unmatched_jp: int = 0
    non_ascii_mapped_slots: list[int] = field(default_factory=list)
    prewrapped_slots: list[dict[str, Any]] = field(default_factory=list)
    prewrap_fewer_cr_count: int = 0
    prewrap_already_multiline_wide_count: int = 0
    prewrap_byte_delta: int = 0
    ratios_before: list[float] = field(default_factory=list)
    ratios_after: list[float] = field(default_factory=list)
    mfd_window_audit: list[dict[str, Any]] = field(default_factory=list)
    remaining_gt2x: list[dict[str, Any]] = field(default_factory=list)
    seen_verified_null: set[int] = field(default_factory=set)

    def _validate_text(self, slot: int, jp_text: str, en_text: str) -> None:
        if extract_printf_specifiers(jp_text) != extract_printf_specifiers(en_text):
            raise ValueError(
                f"Printf specifier mismatch at translated slot {slot} (0x{slot:04x})"
            )
        if any(ord(ch) < 0x20 and ch != "\r" for ch in en_text):
            raise ValueError(
                f"Unexpected control character at translated slot {slot} (0x{slot:04x})"
            )
        for ch in en_text:
            cp = ord(ch)
            if cp in (0x0A, 0x0D):
                continue
            if (
                self.font_lat.glyph_adv(cp) is None
                and self.font_jp.glyph_adv(cp) is None
            ):
                raise ValueError(f"Missing FDL Font glyph U+{cp:04X} at slot {slot}")

    def _maybe_prewrap(
        self,
        slot: int,
        ki: bytes | None,
        raw_en: bytes,
        en_text_before: str,
        metrics: tuple[int, int, int, int],
    ) -> tuple[bytes, str]:
        jl, jmax, el_b, emax_b = metrics
        if not (jl >= 2 and emax_b > jmax and " " in en_text_before):
            return raw_en, en_text_before
        wrapped, changed = wrap_text_word_boundary_cr(
            en_text_before, jmax, self.font_jp, self.font_lat, 24
        )
        if not changed:
            return raw_en, en_text_before
        raw_final = wrapped.encode("euc-jp", errors="strict")
        if len(raw_final) > len(raw_en):
            raise ValueError(f"Pre-wrapping grew byte length at slot {slot}")
        self.prewrap_byte_delta += len(raw_final) - len(raw_en)
        if el_b < jl:
            self.prewrap_fewer_cr_count += 1
        else:
            self.prewrap_already_multiline_wide_count += 1
        el_a, emax_a, _ = measure_text_px(
            wrapped, self.font_jp, self.font_lat, 24, proportional=True
        )
        self.prewrapped_slots.append(
            {
                "slot": slot,
                "slot_hex": f"0x{slot:04x}",
                "index_code": ki.decode("ascii") if ki is not None else None,
                "jp_lines": jl,
                "en_lines_before": el_b,
                "en_lines_after": el_a,
                "jp_max_px_24": jmax,
                "en_max_px_before": emax_b,
                "en_max_px_after": emax_a,
            }
        )
        return raw_final, wrapped

    def _record_post_wrap(
        self,
        slot: int,
        ki: bytes | None,
        texts: tuple[str, str],
        jp_metrics: tuple[int, int],
    ) -> None:
        jp_text, en_text_final = texts
        jl, jmax = jp_metrics
        en_text_final.encode("euc-jp", errors="strict")
        if extract_printf_specifiers(jp_text) != extract_printf_specifiers(
            en_text_final
        ):
            raise ValueError(f"Pre-wrapping altered printf specifiers at slot {slot}")

        el_a, emax_a, _ = measure_text_px(
            en_text_final, self.font_jp, self.font_lat, 24, proportional=True
        )
        r_after = (emax_a / jmax) if jmax > 0 else 1.0
        if jmax > 0:
            self.ratios_after.append(r_after)

        idx_str = ki.decode("ascii") if ki is not None else None
        if 0x1FD0 <= slot <= 0x2080:
            self.mfd_window_audit.append(
                {
                    "slot": slot,
                    "slot_hex": f"0x{slot:04x}",
                    "index_code": idx_str,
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
            self.remaining_gt2x.append(
                {
                    "slot": slot,
                    "slot_hex": f"0x{slot:04x}",
                    "index_code": idx_str,
                    "jp_lines": jl,
                    "en_lines": el_a,
                    "jp_max_px_24": jmax,
                    "en_max_px_24": emax_a,
                    "prop_ratio": round(r_after, 3),
                    "x2j_preview": jp_text[:28],
                    "option_a_preview": en_text_final[:60],
                }
            )

    def process_matched_slot(
        self,
        slot: int,
        ki: bytes | None,
        raw_jp: bytes,
        raw_en_src: bytes,
    ) -> None:
        jp_text = _decode_jp_text(raw_jp)
        if ki is None and slot not in VERIFIED_NULL_INDEX_SLOTS:
            lo, hi = EXCLUDED_MISALIGNED_NULL_RANGE
            if not (lo <= slot <= hi):
                raise ValueError(
                    f"Unexpected unaudited NULL-index slot {slot} (0x{slot:04x})"
                )
            self.excluded_misaligned_null_slots.append(slot)
            en_utf8 = raw_en_src.decode("utf-8", errors="replace")
            if extract_printf_specifiers(jp_text) != extract_printf_specifiers(en_utf8):
                self.excluded_printf_mismatch_count += 1
            self.slot_payloads[slot] = raw_jp
            return

        if slot in REGIONAL_UNIT_PRESERVE_SLOTS:
            exp_idx, exp_jp, exp_en = REGIONAL_UNIT_PRESERVE_SLOTS[slot]
            idx_code = ki.decode("ascii") if ki is not None else ""
            en_utf8 = raw_en_src.decode("utf-8")
            if (idx_code, jp_text, en_utf8) != (exp_idx, exp_jp, exp_en):
                raise ValueError(
                    f"Regional metric slot 0x{slot:04x} mismatch: {(idx_code, jp_text, en_utf8)}"
                )
            self.preserved_regional_units.append(
                {
                    "slot": slot,
                    "slot_hex": f"0x{slot:04x}",
                    "index_code": idx_code,
                    "preserved_x2j_text": jp_text,
                    "rejected_x2ed_text": en_utf8,
                }
            )
            self.slot_payloads[slot] = raw_jp
            return

        if any(b >= 0x80 for b in raw_en_src):
            if slot not in OPTION_A_NON_ASCII_EUC_JP_MAP:
                raise ValueError(
                    f"Unmapped non-ASCII English string at slot {slot}: {raw_en_src!r}"
                )
            raw_en = OPTION_A_NON_ASCII_EUC_JP_MAP[slot]
            self.non_ascii_mapped_slots.append(slot)
        else:
            raw_en = raw_en_src

        en_text_before = raw_en.decode("euc-jp", errors="strict")
        self._validate_text(slot, jp_text, en_text_before)

        jl, jmax, _ = measure_text_px(
            jp_text, self.font_jp, self.font_lat, 24, proportional=True
        )
        el_b, emax_b, _ = measure_text_px(
            en_text_before, self.font_jp, self.font_lat, 24, proportional=True
        )
        if jmax > 0:
            self.ratios_before.append(emax_b / jmax)

        raw_final, en_text_final = self._maybe_prewrap(
            slot, ki, raw_en, en_text_before, (jl, jmax, el_b, emax_b)
        )
        self._record_post_wrap(slot, ki, (jp_text, en_text_final), (jl, jmax))

        self.slot_payloads[slot] = raw_final
        if ki is not None:
            self.translated_indexed += 1
        else:
            self.translated_verified_null += 1
            self.seen_verified_null.add(slot)


def _verify_shift_breakpoint(
    x2j: bytes,
    x2e: bytes,
    x2j_idx: list[int],
    x2e_idx: list[int],
) -> None:
    first_shift1 = STRING_TABLE_SLOTS
    for i in range(STRING_TABLE_SLOTS - 1):
        ji = read_cstr_bytes(x2j, x2j_idx[i]) if x2j_idx[i] else None
        ei0 = read_cstr_bytes(x2e, x2e_idx[i]) if x2e_idx[i] else None
        ei1 = read_cstr_bytes(x2e, x2e_idx[i + 1]) if x2e_idx[i + 1] else None
        if ji is not None and ei1 is not None and ji == ei1 and ji != ei0:
            first_shift1 = i
            break
    if first_shift1 != SHIFT_BREAKPOINT_SLOT:
        raise ValueError(
            f"Unexpected INDEX shift breakpoint: {first_shift1} != {SHIFT_BREAKPOINT_SLOT}"
        )


def _decode_jp_text(raw_jp: bytes) -> str:
    try:
        return raw_jp.decode("euc-jp")
    except UnicodeDecodeError:
        return raw_jp.decode("latin-1")


def _summarize_ratios(vals: list[float]) -> dict[str, Any]:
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


def plan_option_a_slots(
    x2j: bytes,
    x2e: bytes,
    font_jp: FdlFont,
    font_lat: FdlFont,
) -> dict[str, Any]:
    """Compute exact per-slot byte payloads, pre-wrapping, and width metrics."""
    x2j_idx = [
        read_u32(x2j, X2J_IDX_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)
    ]
    x2j_jp = [read_u32(x2j, X2J_JP_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)]
    x2e_idx = [
        read_u32(x2e, X2ED_IDX_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)
    ]
    x2e_en = [
        read_u32(x2e, X2ED_EN_TABLE_VA + i * 4) for i in range(STRING_TABLE_SLOTS)
    ]
    _verify_shift_breakpoint(x2j, x2e, x2j_idx, x2e_idx)

    planner = _SlotPlanner(font_jp=font_jp, font_lat=font_lat)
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
            planner.slot_payloads[s] = raw_jp
            planner.kept_unmatched_jp += 1
            continue
        planner.process_matched_slot(s, ki, raw_jp, read_cstr_bytes(x2e, en_ptr))

    if planner.seen_verified_null != VERIFIED_NULL_INDEX_SLOTS:
        raise ValueError(
            f"Verified NULL-index slot mismatch: {len(planner.seen_verified_null)} != {len(VERIFIED_NULL_INDEX_SLOTS)}"
        )
    if len(planner.preserved_regional_units) != len(REGIONAL_UNIT_PRESERVE_SLOTS):
        raise ValueError("Not all regional metric unit slots were observed")

    return {
        "slot_payloads": planner.slot_payloads,
        "summary": {
            "total_active_x2j_slots": len(planner.slot_payloads),
            "translated_total": planner.translated_indexed
            + planner.translated_verified_null,
            "translated_exact_index_matched": planner.translated_indexed,
            "translated_verified_null_index": planner.translated_verified_null,
            "preserved_regional_metric_units": len(planner.preserved_regional_units),
            "excluded_misaligned_vr_null_slots": len(
                planner.excluded_misaligned_null_slots
            ),
            "excluded_vr_printf_mismatches_prevented": planner.excluded_printf_mismatch_count,
            "kept_unmatched_jp_slots": planner.kept_unmatched_jp,
            "non_ascii_euc_jp_mapped_slots": len(planner.non_ascii_mapped_slots),
            "non_ascii_mapped_slot_ids": planner.non_ascii_mapped_slots,
            "translated_printf_mismatches": 0,
            "translated_control_char_anomalies": 0,
            "translated_missing_fdl_glyphs": 0,
        },
        "preserved_regional_units": planner.preserved_regional_units,
        "excluded_misaligned_vr_window": {
            "slot_min": min(planner.excluded_misaligned_null_slots),
            "slot_max": max(planner.excluded_misaligned_null_slots),
            "slot_min_hex": f"0x{min(planner.excluded_misaligned_null_slots):04x}",
            "slot_max_hex": f"0x{max(planner.excluded_misaligned_null_slots):04x}",
            "count": len(planner.excluded_misaligned_null_slots),
            "printf_specifier_mismatches_prevented": planner.excluded_printf_mismatch_count,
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
            "total_prewrapped_slots": len(planner.prewrapped_slots),
            "fewer_cr_slots_closed": planner.prewrap_fewer_cr_count,
            "already_multiline_wide_slots_closed": planner.prewrap_already_multiline_wide_count,
            "net_raw_byte_delta": planner.prewrap_byte_delta,
            "top_10_largest_width_reductions": sorted(
                planner.prewrapped_slots,
                key=lambda x: -(x["en_max_px_before"] - x["en_max_px_after"]),
            )[:10],
        },
        "width_audit_at_24px": {
            "before_prewrap": _summarize_ratios(planner.ratios_before),
            "after_prewrap": _summarize_ratios(planner.ratios_after),
            "remaining_gt_2_00x_breakdown": {
                "total": len(planner.remaining_gt2x),
                "jp_single_line": sum(
                    1 for x in planner.remaining_gt2x if x["jp_lines"] == 1
                ),
                "jp_multi_line_unwrappable_token": sum(
                    1 for x in planner.remaining_gt2x if x["jp_lines"] > 1
                ),
                "wider_than_600px_auto_wrapped_dialogs": sum(
                    1 for x in planner.remaining_gt2x if x["en_max_px_24"] > 600
                ),
                "top_15_by_px_width": sorted(
                    planner.remaining_gt2x,
                    key=lambda x: (-x["en_max_px_24"], -x["prop_ratio"]),
                )[:15],
            },
            "mfd_window_0x1fd0_0x2080": {
                "translated_slot_count": len(planner.mfd_window_audit),
                "preserved_regional_unit_count": sum(
                    1 for s in REGIONAL_UNIT_PRESERVE_SLOTS if 0x1FD0 <= s <= 0x2080
                ),
                "slots_gt_1_50x": [
                    x for x in planner.mfd_window_audit if x["prop_ratio"] > 1.5
                ],
                "slots_gt_2_00x": [
                    x for x in planner.mfd_window_audit if x["prop_ratio"] > 2.0
                ],
            },
        },
    }

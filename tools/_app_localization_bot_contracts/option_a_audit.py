"""Option A font, word-wrap, and string-width auditing."""

from __future__ import annotations

from dataclasses import dataclass, field
import statistics
import struct
from typing import Any

from tools import app_localization_compare as alc
from tools._app_localization_bot_contracts.common import (
    APP_BASE,
    EXCLUDED_LATIN_ASCII,
    PROPORTIONAL_LATIN_SIZE,
    REGIONAL_UNIT_PRESERVE_SLOTS,
    X2ED_PROPORTIONAL_LATIN_VA,
    X2J_FDL_FONTS,
    FdlFont,
    measure_text_px,
    read_cstr_bytes,
    read_u16,
    read_u32,
    sha256_bytes,
)

_MFD_EXTRA_SLOTS = frozenset(
    (
        0x169D,
        0x16BC,
        0x2171,
        0x2179,
        0x217A,
        0x217B,
        0x21BA,
        0x21C3,
        0x32FE,
        0x3EC3,
    )
)


@dataclass
class _WidthAuditState:
    font_jp: FdlFont
    font_lat: FdlFont
    missing_glyphs: dict[str, int] = field(default_factory=dict)
    ratios_prop: list[float] = field(default_factory=list)
    ratios_fixed: list[float] = field(default_factory=list)
    cr_inc: int = 0
    cr_eq: int = 0
    cr_dec: int = 0
    audited_total: int = 0
    mfd_audit: list[dict[str, Any]] = field(default_factory=list)
    overflow_candidates: list[dict[str, Any]] = field(default_factory=list)
    regional_unit_verified: list[dict[str, Any]] = field(default_factory=list)

    def _check_missing_glyphs(self, en_s: str) -> None:
        for ch in en_s:
            cp = ord(ch)
            if cp in (0x0A, 0x0D):
                continue
            if (
                self.font_lat.glyph_adv(cp) is None
                and self.font_jp.glyph_adv(cp) is None
            ):
                key = f"U+{cp:04X}"
                self.missing_glyphs[key] = self.missing_glyphs.get(key, 0) + 1

    def record_slot(
        self,
        slot: int,
        ki: bytes | None,
        raw_jp: bytes,
        raw_en_src: bytes,
    ) -> None:
        raw_en_opt_a = alc.OPTION_A_NON_ASCII_EUC_JP_MAP.get(slot, raw_en_src)
        en_s = raw_en_opt_a.decode("euc-jp")
        try:
            jp_s = raw_jp.decode("euc-jp")
        except UnicodeDecodeError:
            jp_s = raw_jp.decode("latin-1")

        self.audited_total += 1
        self._check_missing_glyphs(en_s)

        jl_p, jmax_p, _ = measure_text_px(
            jp_s, self.font_jp, self.font_lat, 24, proportional=True
        )
        el_p, emax_p, _ = measure_text_px(
            en_s, self.font_jp, self.font_lat, 24, proportional=True
        )
        _, jmax_f, _ = measure_text_px(
            jp_s, self.font_jp, self.font_lat, 24, proportional=False
        )
        _, emax_f, _ = measure_text_px(
            en_s, self.font_jp, self.font_lat, 24, proportional=False
        )

        rp = round(emax_p / jmax_p, 3) if jmax_p > 0 else 1.0
        if jmax_p > 0:
            self.ratios_prop.append(emax_p / jmax_p)
        if jmax_f > 0:
            self.ratios_fixed.append(emax_f / jmax_f)

        if el_p > jl_p:
            self.cr_inc += 1
        elif el_p < jl_p:
            self.cr_dec += 1
        else:
            self.cr_eq += 1

        idx_code = ki.decode("ascii") if ki is not None else ""
        if slot in REGIONAL_UNIT_PRESERVE_SLOTS:
            exp_idx, exp_jp, exp_en = REGIONAL_UNIT_PRESERVE_SLOTS[slot]
            en_utf8 = raw_en_src.decode("utf-8")
            assert (idx_code, jp_s, en_utf8) == (exp_idx, exp_jp, exp_en), (
                f"Regional unit slot 0x{slot:04x} mismatch: {(idx_code, jp_s, en_utf8)}"
            )
            self.regional_unit_verified.append(
                {
                    "slot_hex": f"0x{slot:04x}",
                    "index_code": idx_code,
                    "x2j_jp_unit": jp_s,
                    "x2ed_en_unit": en_utf8,
                }
            )

        if 0x1FD0 <= slot <= 0x2080 or slot in _MFD_EXTRA_SLOTS:
            self.mfd_audit.append(
                {
                    "slot_hex": f"0x{slot:04x}",
                    "index_code": idx_code,
                    "jp_lines": jl_p,
                    "en_lines": el_p,
                    "jp_max_px_24": jmax_p,
                    "en_max_px_24": emax_p,
                    "prop_ratio": rp,
                    "x2j_text": jp_s,
                    "option_a_en": en_s,
                    "preserve_regional_unit": slot in REGIONAL_UNIT_PRESERVE_SLOTS,
                }
            )

        if emax_p > 120 and jmax_p > 0:
            self.overflow_candidates.append(
                {
                    "slot_hex": f"0x{slot:04x}",
                    "index_code": idx_code,
                    "jp_lines": jl_p,
                    "en_lines": el_p,
                    "jp_max_px_24": jmax_p,
                    "en_max_px_24": emax_p,
                    "prop_ratio": rp,
                    "x2j_preview": jp_s[:32],
                    "option_a_preview": en_s[:48],
                }
            )


def _verify_fdl_fonts_and_wrap(
    x2j: bytes, x2e: bytes
) -> tuple[list[dict[str, Any]], bytes, int, int]:
    font_entries = []
    for name, va, span in X2J_FDL_FONTS:
        ff = FdlFont(x2j, va)
        raw = x2j[va - APP_BASE : va - APP_BASE + span]
        font_entries.append(
            {
                "name": name,
                "va": f"0x{va:08x}",
                "file_offset": f"0x{va - APP_BASE:08x}",
                "span_bytes": span,
                "format_version": f"0x{ff.fmt:04x}",
                "glyph_count": ff.glyph_count,
                "offset_table_rel": ff.off_tbl_base,
                "glyph_data_rel": ff.glyph_data_base,
                "sha256": sha256_bytes(raw),
            }
        )

    x2j_lat_bytes = x2j[
        0x081E023D - APP_BASE : 0x081E023D - APP_BASE + PROPORTIONAL_LATIN_SIZE
    ]
    x2e_lat_bytes = x2e[
        X2ED_PROPORTIONAL_LATIN_VA - APP_BASE : X2ED_PROPORTIONAL_LATIN_VA
        - APP_BASE
        + PROPORTIONAL_LATIN_SIZE
    ]
    assert x2j_lat_bytes == x2e_lat_bytes, (
        "Proportional Latin FDL font mismatch X2J vs X2ED"
    )

    assert read_u32(x2j, 0x080CBCB0) == 0x0939B9D4
    assert read_u32(x2j, 0x080CBCB4) == 0x80000002
    assert read_u32(x2j, 0x080CBCB8) == 0x0939BC04
    assert read_u32(x2j, 0x080CBCBC) == 0x0939BDBC
    assert read_u16(x2j, 0x080CCC34) == 0xFEE0
    assert read_u16(x2j, 0x081EEA74) == 0x03E7
    assert read_u16(x2j, 0x081EEA76) == 0x03E8

    oj = 0x08ADE16C - APP_BASE
    oe = 0x0885F5F4 - APP_BASE
    wrap_non_addr_diffs = 0
    wrap_addr_diffs = 0
    for off in range(0, 3364, 4):
        wj = struct.unpack_from("<I", x2j, oj + off)[0]
        we = struct.unpack_from("<I", x2e, oe + off)[0]
        if wj != we:
            if 0x08000000 <= wj < 0x10000000 and 0x08000000 <= we < 0x10000000:
                wrap_addr_diffs += 1
            else:
                wrap_non_addr_diffs += 1
    assert wrap_non_addr_diffs == 0, (
        f"Unexpected non-address diff in 0x08ade16c: {wrap_non_addr_diffs}"
    )
    assert read_u32(x2j, 0x08ADE16C + 0xAB8) == 0x08ADCE70
    assert read_u32(x2e, 0x0885F5F4 + 0xAB8) == 0x0885E2F0
    assert read_u32(x2j, 0x08ADCE84) == 0x80FF0003
    assert read_u32(x2e, 0x0885E2F0 + 0x18) == 0x80FF0003
    assert read_u32(x2e, 0x0885E2F0 + 0x1C) == 0x00040010
    return font_entries, x2j_lat_bytes, wrap_non_addr_diffs, wrap_addr_diffs


def audit_option_a_fonts_and_widths(x2j: bytes, x2e: bytes) -> dict[str, Any]:
    font_entries, x2j_lat_bytes, wrap_non_addr_diffs, wrap_addr_diffs = (
        _verify_fdl_fonts_and_wrap(x2j, x2e)
    )

    font_jp = FdlFont(x2j, 0x080CD024)
    font_lat = FdlFont(x2j, 0x081E023D)
    lat_ascii_present = sum(
        1 for cp in range(0x20, 0x7F) if font_lat.glyph_adv(cp) is not None
    )
    assert lat_ascii_present == 78

    x2j_idx = [
        read_u32(x2j, alc.X2J_IDX_TABLE_VA + i * 4)
        for i in range(alc.STRING_TABLE_SLOTS)
    ]
    x2j_jp = [
        read_u32(x2j, alc.X2J_JP_TABLE_VA + i * 4)
        for i in range(alc.STRING_TABLE_SLOTS)
    ]
    x2e_idx = [
        read_u32(x2e, alc.X2ED_IDX_TABLE_VA + i * 4)
        for i in range(alc.STRING_TABLE_SLOTS)
    ]
    x2e_en = [
        read_u32(x2e, alc.X2ED_EN_TABLE_VA + i * 4)
        for i in range(alc.STRING_TABLE_SLOTS)
    ]

    state = _WidthAuditState(font_jp=font_jp, font_lat=font_lat)
    for s in range(alc.STRING_TABLE_SLOTS):
        if not x2j_jp[s]:
            continue
        es = s if s <= 7847 else s + 1
        if es >= alc.STRING_TABLE_SLOTS or not x2e_en[es]:
            continue
        ki = read_cstr_bytes(x2j, x2j_idx[s]) if x2j_idx[s] else None
        ke = read_cstr_bytes(x2e, x2e_idx[es]) if x2e_idx[es] else None
        if ki != ke:
            continue
        state.record_slot(
            s,
            ki,
            read_cstr_bytes(x2j, x2j_jp[s]),
            read_cstr_bytes(x2e, x2e_en[es]),
        )

    assert state.audited_total == 5630, (
        f"Expected 5630 Option A strings, got {state.audited_total}"
    )
    assert not state.missing_glyphs, f"Missing glyphs found: {state.missing_glyphs}"
    assert len(state.regional_unit_verified) == len(REGIONAL_UNIT_PRESERVE_SLOTS)

    ratios_prop_sorted = sorted(state.ratios_prop)
    ratios_fixed_sorted = sorted(state.ratios_fixed)
    top_overflows = sorted(
        state.overflow_candidates, key=lambda x: (-x["prop_ratio"], -x["en_max_px_24"])
    )[:15]

    sample_advances = {
        ch: {
            "proportional_latin_0x081e023d": font_lat.glyph_adv(ord(ch)),
            "jp_gothic_0x080cd024": font_jp.glyph_adv(ord(ch)),
        }
        for ch in [
            " ",
            ".",
            "0",
            "I",
            "A",
            "M",
            "W",
            "a",
            "i",
            "m",
            "w",
            "℃",
            "漢",
            "あ",
        ]
    }

    return {
        "embedded_fdl_fonts_x2j": font_entries,
        "proportional_latin_byte_identical_with_x2ed": {
            "x2j_va": "0x081e023d",
            "x2ed_va": f"0x{X2ED_PROPORTIONAL_LATIN_VA:08x}",
            "size_bytes": PROPORTIONAL_LATIN_SIZE,
            "sha256": sha256_bytes(x2j_lat_bytes),
            "printable_ascii_glyphs_present": lat_ascii_present,
            "excluded_ascii_fallback_to_jp_gothic": sorted(
                chr(b) for b in EXCLUDED_LATIN_ASCII
            ),
        },
        "dcw_width_formula": {
            "units_per_em": 1000,
            "rounding_bias": 999,
            "formula": "font_w if adv_x == 0 else (adv_x * font_w + 999) // 1000",
            "fixed_mode_ascii_alpha_transform": "font_type == 0 maps ASCII A-Z/a-z to U+FF21..U+FF5A (+0xfee0) at font_w >> 1",
            "sample_glyph_advances": sample_advances,
        },
        "word_wrap_contract": {
            "wrap_core_x2j_va": "0x08ade16c",
            "wrap_core_x2ed_va": "0x0885f5f4",
            "wrap_core_size_bytes": 3364,
            "wrap_core_non_address_diffs": wrap_non_addr_diffs,
            "wrap_core_address_literal_diffs": wrap_addr_diffs,
            "word_boundary_helper_x2j_va": "0x08adcb00",
            "predicate_x2j_va": "0x08adce70",
            "predicate_x2j_accepted_codecs": ["0x80ff0003 (Latin-1)"],
            "predicate_x2ed_va": "0x0885e2f0",
            "predicate_x2ed_accepted_codecs": [
                "0x80ff0003 (Latin-1)",
                "0x00040010 (UTF-8)",
            ],
            "option_a_euc_jp_codec": "0x80ff0002",
            "option_a_word_wrap_active_under_euc_jp": False,
            "option_a_char_wrap_active_under_euc_jp": True,
            "mitigation_options": [
                "Pre-insert explicit CR (0x0d) breaks at ASCII word boundaries in the 256 multi-line strings (zero code changes).",
                "Or patch the 18-byte predicate 0x08adce70 to also accept 0x80ff0002 (EUC-JP).",
            ],
        },
        "string_width_audit_at_24px": {
            "audited_option_a_strings": state.audited_total,
            "missing_glyph_count": len(state.missing_glyphs),
            "proportional_mode": {
                "le_1_00x": sum(1 for r in state.ratios_prop if r <= 1.0),
                "le_1_25x": sum(1 for r in state.ratios_prop if r <= 1.25),
                "le_1_50x": sum(1 for r in state.ratios_prop if r <= 1.5),
                "gt_1_50x": sum(1 for r in state.ratios_prop if r > 1.5),
                "gt_2_00x": sum(1 for r in state.ratios_prop if r > 2.0),
                "median_ratio": round(statistics.median(state.ratios_prop), 3),
                "p90_ratio": round(
                    ratios_prop_sorted[int(0.9 * len(ratios_prop_sorted))], 3
                ),
                "p95_ratio": round(
                    ratios_prop_sorted[int(0.95 * len(ratios_prop_sorted))], 3
                ),
                "max_ratio": round(max(state.ratios_prop), 3),
            },
            "fixed_width_mode": {
                "le_1_00x": sum(1 for r in state.ratios_fixed if r <= 1.0),
                "le_1_25x": sum(1 for r in state.ratios_fixed if r <= 1.25),
                "le_1_50x": sum(1 for r in state.ratios_fixed if r <= 1.5),
                "gt_1_50x": sum(1 for r in state.ratios_fixed if r > 1.5),
                "gt_2_00x": sum(1 for r in state.ratios_fixed if r > 2.0),
                "median_ratio": round(statistics.median(state.ratios_fixed), 3),
                "p90_ratio": round(
                    ratios_fixed_sorted[int(0.9 * len(ratios_fixed_sorted))], 3
                ),
                "max_ratio": round(max(state.ratios_fixed), 3),
            },
            "explicit_line_break_changes": {
                "en_more_lines_than_jp": state.cr_inc,
                "equal_lines": state.cr_eq,
                "en_fewer_lines_than_jp": state.cr_dec,
            },
        },
        "regional_unit_slots_to_preserve": state.regional_unit_verified,
        "mfd_related_slots_audited": len(state.mfd_audit),
        "mfd_related_slots": state.mfd_audit,
        "top_15_proportional_overflow_candidates": top_overflows,
    }

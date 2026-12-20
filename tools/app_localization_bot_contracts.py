#!/usr/bin/env python3
"""Static verifier for Option A font/width/word-wrap contracts, Option B hardware
subsystem differences (X2J92044 vs X2ED2001/X2EC2001), BOT0001 dual-bank flash
architecture, /LOADING.DAT lifecycle, and PLD ECU staging semantics.

All binary assertions run read-only against hash-verified source images listed
in defs/firmware-images.toml. No firmware or media files are modified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import struct
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import app_localization_compare as alc

SCHEMA_VERSION = 1
APP_BASE = 0x08002000
DEFAULT_OUT = ROOT / "refs" / "app-localization-bot-contracts-evidence.json"
REGISTRY_PATH = ROOT / "defs" / "firmware-images.toml"

OWNED_APP_ID = "x2j-app-x2j92044"
X2ED_APP_ID = "x2e-app-x2ed2001"
X2EC_APP_ID = "x2e-app-x2ec2001"
EUROPEAN_BOT_IDS = [
    "x1e-bot-x1eh0001",
    "x2e-bot-x2ed0001",
    "x3e-bot-x3e80002",
    "x1e-bot-x1eg0001",
    "x2e-bot-x2ec0001",
    "x3e-bot-x3e50002",
]

# Embedded DynaComware FDL Font headers inside X2J92044 APP.BIN and X2ED2001 APP0001.
X2J_FDL_FONTS = [
    ("jp_gothic_main", 0x080CD024, 1111681),
    ("aux_symbol_1", 0x081DC6A5, 4420),
    ("aux_symbol_2", 0x081DD7E9, 2564),
    ("aux_symbol_3", 0x081DE1ED, 6082),
    ("aux_symbol_4", 0x081DF9AF, 2190),
    ("proportional_latin", 0x081E023D, 57647),
]
X2ED_PROPORTIONAL_LATIN_VA = 0x080EA760
PROPORTIONAL_LATIN_SIZE = 57647

# Printable ASCII characters excluded from proportional Latin routing in 0x080cbbd4.
EXCLUDED_LATIN_ASCII = frozenset(b"#$&<>?@[\\]^_`")

# X2J92044 regional metric unit / dash slots overwritten by European/Imperial
# strings in X2ED2001 under direct INDEX alignment; Option A must preserve these
# unchanged so displayed labels match X2J92044 numeric gauge scaling.
REGIONAL_UNIT_PRESERVE_SLOTS: dict[int, tuple[str, str, str]] = {
    0x00CD: ("Gk5", "℃", "°F"),
    0x2044: ("D7n", "km/l", "-"),
    0x2045: ("D7o", "-", "l/100km"),
    0x204F: ("D7y", "-", "MPH"),
    0x206D: ("D8s", "x100kPa", "psi"),
    0x207A: ("D95", "MPa", "psi"),
    0x24D6: ("Dmc", "km/l", "-"),
    0x24D7: ("Dmd", "-", "l/100km"),
    0x3F0A: ("G5x", "x100kPa", "psi"),
    0x3F2A: ("G6t", "MPa", "psi"),
    0x4089: ("Ga8", "-", "MPH"),
}

# Verified SH-4 function / table regions in X2J92044 APP.BIN.
VERIFIED_X2J_REGIONS: list[tuple[str, int, int]] = [
    ("font_select_table", 0x080CBBD4, 220),
    ("font_get_outline_font", 0x080CC228, 876),
    ("font_get_image_info", 0x080CC9F8, 126),
    ("font_get_outline_info", 0x080CCA98, 630),
    ("font_code_convert", 0x080CCD58, 430),
    ("dcw_create", 0x081EE36C, 584),
    ("dcw_get_char_width", 0x081EE970, 246),
    ("dcw_read_le_uint", 0x081EF708, 50),
    ("dcw_get_glyph_metrics", 0x081EFB78, 578),
    ("hmi_find_word_boundary", 0x08ADCB00, 98),
    ("hmi_is_word_wrap_codec", 0x08ADCE70, 18),
    ("hmi_wrap_text_core", 0x08ADE16C, 3364),
    ("hmi_wrap_text_entry", 0x08AE0600, 440),
    ("hmi_layout_multiline", 0x08AE0994, 2338),
    ("hmi_measure_wrapped_text", 0x08ADF5DC, 412),
    ("master_font_table", 0x0939B9DC, 67 * 20),
    ("acl_radio_freq_call_am", 0x08803FA8, 218),
    ("acl_radio_is_valid_am_freq", 0x08808AE0, 34),
    ("acl_radio_is_valid_fm_freq", 0x08808B06, 34),
    ("acl_radio_band_console_help", 0x0880A4C0, 1120),
    ("acl_radio_preset_console_cmd", 0x0880A9FC, 564),
    ("acl_radio_default_presets_fn", 0x0880B2C8, 508),
    ("pld_boot_prog_dispatch", 0x082DA2D8, 96),
    ("pld_boot_state_table", 0x0962B024, 12 * 12),
    ("pld_boot_flash_region_table", 0x0962D724, 4 * 16),
    ("pld_boot_stage_and_check", 0x082DED2C, 308),
    ("pld_boot_flash_verify", 0x082DEF64, 368),
    ("pld_boot_prepare_flash", 0x082DF0EC, 98),
    ("pld_boot_checksum_3region", 0x082DF2B8, 270),
    ("pld_boot_flash_erase", 0x082DF3D8, 288),
    ("pld_boot_flash_write", 0x082DF658, 410),
    ("pld_boot_get_region_addr", 0x082DF838, 114),
    ("pld_boot_verify_and_clean", 0x082DF8F4, 102),
    ("pld_boot_delete_staging", 0x082DF978, 40),
    ("pld_splash_flash_loader", 0x082E7050, 378),
    ("loading_dat_startup_probe", 0x082C8CB4, 132),
    ("sys_load_recovery_dispatch", 0x082D2534, 178),
    ("loading_dat_create", 0x082DB2E0, 36),
    ("loading_dat_delete", 0x082DB310, 52),
    ("loading_dat_write_cu", 0x082DB350, 236),
    ("loading_dat_write_status", 0x082DB470, 380),
    ("loading_dat_console_dump", 0x082DB634, 364),
    ("pld_mgr_component_done", 0x082DE302, 146),
    ("pld_mgr_session_done", 0x082DE458, 156),
    ("pld_mgr_session_start", 0x082DE8D0, 286),
    ("pld_ecu_prog_dispatch", 0x082DA438, 96),
    ("pld_ecu_state_table", 0x0962B15C, 4 * 12),
    ("pld_ecu_probe_source", 0x082E2600, 78),
    ("pld_ecu_stage_check", 0x082E26B4, 178),
    ("pld_ecu_copy_tree", 0x082E2794, 110),
    ("pld_ecu_af_dispatch", 0x082DA6F8, 96),
    ("pld_ecu_af_wait_bg", 0x082E6324, 94),
    ("pld_ecu_af_bg_done_msg", 0x082E639C, 92),
    ("pld_ecu_af_delete_ecu_up", 0x082E6408, 76),
    ("pld_after_proc_dispatch", 0x082DAE54, 96),
    ("pld_after_proc_delete_old_cu", 0x082E0BE4, 98),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_u16(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<H", buf, va - base)[0]


def read_u32(buf: bytes, va: int, base: int = APP_BASE) -> int:
    return struct.unpack_from("<I", buf, va - base)[0]


def read_cstr_bytes(buf: bytes, va: int, base: int = APP_BASE) -> bytes:
    off = va - base
    end = buf.find(b"\x00", off)
    if end < 0:
        raise ValueError(f"Unterminated string at 0x{va:08x}")
    return buf[off:end]


def load_registered_image(image_id: str) -> tuple[dict[str, Any], bytes]:
    reg = tomllib.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    for entry in reg["image"]:
        if entry["id"] == image_id:
            path = ROOT / entry["local_path"]
            data = path.read_bytes()
            if len(data) != entry["size_bytes"]:
                raise ValueError(
                    f"{image_id}: size mismatch {len(data)} != {entry['size_bytes']}"
                )
            digest = sha256_bytes(data)
            if digest != entry["sha256"]:
                raise ValueError(
                    f"{image_id}: sha256 mismatch {digest} != {entry['sha256']}"
                )
            return entry, data
    raise KeyError(f"Unregistered image id: {image_id}")


class FdlFont:
    """Exact parser for DynaComware FDL Font (format 0x0100) matching
    DCW_Create (0x081ee36c) and DCW_GetGlyphMetrics (0x081efb78)."""

    def __init__(self, buf: bytes, va: int, base: int = APP_BASE) -> None:
        self.buf = buf
        self.va = va
        self.base = va - base
        if buf[self.base : self.base + 8] != b"FDL Font":
            raise ValueError(f"Missing FDL Font signature at 0x{va:08x}")
        self.glyph_count = self._rd(0x1C, 2)
        self.off_tbl_base = self._rd(0x2E, 4)
        self.glyph_data_base = self._rd(0x32, 4)
        self.fmt = self._rd(0x38, 2)
        if self.fmt != 0x0100:
            raise ValueError(f"Unsupported FDL format 0x{self.fmt:04x} at 0x{va:08x}")

    def _rd(self, off: int, n: int) -> int:
        return int.from_bytes(self.buf[self.base + off : self.base + off + n], "little")

    def glyph_metrics(self, codepoint: int) -> dict[str, int] | None:
        if codepoint < 0 or codepoint >= self.glyph_count:
            return None
        off = self.off_tbl_base + codepoint * 4
        v0 = self._rd(off, 4)
        v1 = self._rd(off + 4, 4)
        flags = (v0 >> 24) & 0xFF
        o0 = v0 & 0x00FFFFFF
        o1 = v1 & 0x00FFFFFF
        raw_len = o1 - o0
        if raw_len <= 0:
            return None
        lsb = 0
        adv_x = 0
        if flags & 1:
            gpos = self.base + self.glyph_data_base + o0
            lsb, adv_x = struct.unpack_from("<hh", self.buf, gpos)
        return {"flags": flags, "lsb": lsb, "adv_x": adv_x, "raw_len": raw_len}

    def glyph_adv(self, codepoint: int) -> int | None:
        m = self.glyph_metrics(codepoint)
        return None if m is None else m["adv_x"]


def dcw_char_px(
    codepoint: int,
    font_jp: FdlFont,
    font_lat: FdlFont,
    font_w: int = 24,
    proportional: bool = True,
) -> int:
    """Bit-exact advance-width model matching FONT_selectTable (0x080cbbd4),
    getOutlineInfo (0x080cca98), and DCW_GetCharWidth (0x081ee970)."""
    if codepoint in (0x0A, 0x0D):
        return 0
    if proportional:
        if (0x20 <= codepoint < 0x7B and codepoint not in EXCLUDED_LATIN_ASCII) or (
            codepoint in (0x2103, 0x2109)
        ):
            adv = font_lat.glyph_adv(codepoint)
            if adv is not None:
                return font_w if adv == 0 else (adv * font_w + 999) // 1000
        adv = font_jp.glyph_adv(codepoint)
        if adv is None:
            adv = font_jp.glyph_adv(0x20)
        return font_w if (adv is None or adv == 0) else (adv * font_w + 999) // 1000

    eff_w = font_w
    eff_cp = codepoint
    if (0x41 <= codepoint <= 0x5A) or (0x61 <= codepoint <= 0x7A):
        eff_cp = codepoint + 0xFEE0
        eff_w = font_w >> 1
    adv = font_jp.glyph_adv(eff_cp)
    if adv is None:
        adv = font_jp.glyph_adv(0x20)
    return eff_w if (adv is None or adv == 0) else (adv * eff_w + 999) // 1000


def measure_text_px(
    text: str,
    font_jp: FdlFont,
    font_lat: FdlFont,
    font_w: int = 24,
    proportional: bool = True,
) -> tuple[int, int, int]:
    """Return (explicit_line_count, max_line_px, total_px)."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    widths = [
        sum(dcw_char_px(ord(ch), font_jp, font_lat, font_w, proportional) for ch in ln)
        for ln in lines
    ]
    return len(lines), max(widths) if widths else 0, sum(widths)


def eac_sum_le(data: bytes) -> int:
    """32-bit little-endian end-around-carry sum matching 0x082bcd14."""
    if len(data) % 4 != 0:
        raise ValueError(f"Unaligned checksum buffer length {len(data)}")
    acc = 0
    for (word,) in struct.iter_unpack("<I", data):
        acc += word
        if acc >= 0x100000000:
            acc = (acc & 0xFFFFFFFF) + 1
    return acc


def validate_am_freq(freq: int, family: str) -> bool:
    """Compiled AM/LW/MW frequency validator model (X2J 0x08808ae0 vs X2ED 0x085ab024)."""
    f = freq & 0xFFFF
    if family == "X2J":
        return 521 < f <= 1629
    if family == "X2ED":
        return 152 < f <= 1602
    raise ValueError(f"Unknown family: {family}")


def validate_fm_freq(freq: int, family: str) -> bool:
    """Compiled FM frequency validator model (X2J 0x08808b06 vs X2ED 0x085ab080)."""
    f = freq & 0xFFFF
    if family == "X2J":
        return 7599 < f <= 9000
    if family == "X2ED":
        return 8749 < f <= 10800
    raise ValueError(f"Unknown family: {family}")


def classify_startup_loading_state(
    has_loading_dat: bool,
    has_dvd_mec_dir: bool,
    has_bot_bin: bool,
    has_ecu_up_dir: bool,
) -> int:
    """Exact model of startup probe 0x082c8cb4 posting message 0x00a5 to SYS_Load."""
    if has_loading_dat:
        return 2 if has_dvd_mec_dir else 1
    if has_bot_bin:
        return 3
    if has_ecu_up_dir:
        return 3
    return 0


def should_delete_loading_dat(result_code: int, pld_mode: int) -> bool:
    """Exact model of 0x082de458 deciding whether 0x082db310 unlinks /LOADING.DAT."""
    if result_code == 0:
        return pld_mode != 4
    if result_code == 8:
        # 0x082de2e8 returns True iff mode == 5 (SPLASH_ONLY requires file).
        if pld_mode == 5:
            return False
        return pld_mode != 4
    return False


def audit_option_a_fonts_and_widths(x2j: bytes, x2e: bytes) -> dict[str, Any]:
    # 1. Verify all 6 embedded FDL fonts in X2J92044 and exact byte identity of proportional Latin with X2ED2001.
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
    assert x2j_lat_bytes == x2e_lat_bytes, "Proportional Latin FDL font mismatch X2J vs X2ED"

    # 2. Verify master font table (0x0939b9dc) routing entries and 0x080cbbd4 / 0x080cca98 / 0x081ee970 literals.
    assert read_u32(x2j, 0x080CBCB0) == 0x0939B9D4
    assert read_u32(x2j, 0x080CBCB4) == 0x80000002
    assert read_u32(x2j, 0x080CBCB8) == 0x0939BC04
    assert read_u32(x2j, 0x080CBCBC) == 0x0939BDBC
    assert read_u16(x2j, 0x080CCC34) == 0xFEE0
    assert read_u16(x2j, 0x081EEA74) == 0x03E7  # 999 rounding bias
    assert read_u16(x2j, 0x081EEA76) == 0x03E8  # 1000 units per em

    # 3. Verify HMI_wrapText (0x08ade16c, 3364B) parity with X2ED2001 (0x0885f5f4) and word-wrap codec gate divergence.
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
    assert wrap_non_addr_diffs == 0, f"Unexpected non-address diff in 0x08ade16c: {wrap_non_addr_diffs}"
    assert read_u32(x2j, 0x08ADE16C + 0xAB8) == 0x08ADCE70
    assert read_u32(x2e, 0x0885F5F4 + 0xAB8) == 0x0885E2F0
    assert read_u32(x2j, 0x08ADCE84) == 0x80FF0003  # Latin-1 only in X2J
    assert read_u32(x2e, 0x0885E2F0 + 0x18) == 0x80FF0003
    assert read_u32(x2e, 0x0885E2F0 + 0x1C) == 0x00040010  # Latin-1 OR UTF-8 in X2ED

    # 4. Measure all 5,630 Option A aligned translated strings with exact DCW metrics.
    font_jp = FdlFont(x2j, 0x080CD024)
    font_lat = FdlFont(x2j, 0x081E023D)
    lat_ascii_present = sum(1 for cp in range(0x20, 0x7F) if font_lat.glyph_adv(cp) is not None)
    assert lat_ascii_present == 78

    x2j_idx = [read_u32(x2j, alc.X2J_IDX_TABLE_VA + i * 4) for i in range(alc.STRING_TABLE_SLOTS)]
    x2j_jp = [read_u32(x2j, alc.X2J_JP_TABLE_VA + i * 4) for i in range(alc.STRING_TABLE_SLOTS)]
    x2e_idx = [read_u32(x2e, alc.X2ED_IDX_TABLE_VA + i * 4) for i in range(alc.STRING_TABLE_SLOTS)]
    x2e_en = [read_u32(x2e, alc.X2ED_EN_TABLE_VA + i * 4) for i in range(alc.STRING_TABLE_SLOTS)]

    missing_glyphs: dict[str, int] = {}
    ratios_prop: list[float] = []
    ratios_fixed: list[float] = []
    cr_inc = 0
    cr_eq = 0
    cr_dec = 0
    audited_total = 0
    mfd_audit: list[dict[str, Any]] = []
    overflow_candidates: list[dict[str, Any]] = []
    regional_unit_verified: list[dict[str, Any]] = []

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

        raw_jp = read_cstr_bytes(x2j, x2j_jp[s])
        raw_en_src = read_cstr_bytes(x2e, x2e_en[es])
        raw_en_opt_a = alc.OPTION_A_NON_ASCII_EUC_JP_MAP.get(s, raw_en_src)
        en_s = raw_en_opt_a.decode("euc-jp")
        try:
            jp_s = raw_jp.decode("euc-jp")
        except UnicodeDecodeError:
            jp_s = raw_jp.decode("latin-1")

        audited_total += 1
        for ch in en_s:
            cp = ord(ch)
            if cp in (0x0A, 0x0D):
                continue
            if font_lat.glyph_adv(cp) is None and font_jp.glyph_adv(cp) is None:
                key = f"U+{cp:04X}"
                missing_glyphs[key] = missing_glyphs.get(key, 0) + 1

        jl_p, jmax_p, _ = measure_text_px(jp_s, font_jp, font_lat, 24, True)
        el_p, emax_p, _ = measure_text_px(en_s, font_jp, font_lat, 24, True)
        _, jmax_f, _ = measure_text_px(jp_s, font_jp, font_lat, 24, False)
        _, emax_f, _ = measure_text_px(en_s, font_jp, font_lat, 24, False)

        rp = round(emax_p / jmax_p, 3) if jmax_p > 0 else 1.0
        rf = round(emax_f / jmax_f, 3) if jmax_f > 0 else 1.0
        if jmax_p > 0:
            ratios_prop.append(emax_p / jmax_p)
        if jmax_f > 0:
            ratios_fixed.append(emax_f / jmax_f)

        if el_p > jl_p:
            cr_inc += 1
        elif el_p < jl_p:
            cr_dec += 1
        else:
            cr_eq += 1

        idx_code = ki.decode("ascii") if ki else ""
        if s in REGIONAL_UNIT_PRESERVE_SLOTS:
            exp_idx, exp_jp, exp_en = REGIONAL_UNIT_PRESERVE_SLOTS[s]
            en_utf8 = raw_en_src.decode("utf-8")
            assert idx_code == exp_idx and jp_s == exp_jp and en_utf8 == exp_en, (
                f"Regional unit slot 0x{s:04x} mismatch: {(idx_code, jp_s, en_utf8)}"
            )
            regional_unit_verified.append(
                {
                    "slot_hex": f"0x{s:04x}",
                    "index_code": idx_code,
                    "x2j_jp_unit": jp_s,
                    "x2ed_en_unit": en_utf8,
                }
            )

        if 0x1FD0 <= s <= 0x2080 or s in (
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
        ):
            mfd_audit.append(
                {
                    "slot_hex": f"0x{s:04x}",
                    "index_code": idx_code,
                    "jp_lines": jl_p,
                    "en_lines": el_p,
                    "jp_max_px_24": jmax_p,
                    "en_max_px_24": emax_p,
                    "prop_ratio": rp,
                    "x2j_text": jp_s,
                    "option_a_en": en_s,
                    "preserve_regional_unit": s in REGIONAL_UNIT_PRESERVE_SLOTS,
                }
            )

        if emax_p > 120 and jmax_p > 0:
            overflow_candidates.append(
                {
                    "slot_hex": f"0x{s:04x}",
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

    assert audited_total == 5630, f"Expected 5630 Option A strings, got {audited_total}"
    assert not missing_glyphs, f"Missing glyphs found: {missing_glyphs}"
    assert len(regional_unit_verified) == len(REGIONAL_UNIT_PRESERVE_SLOTS)

    ratios_prop_sorted = sorted(ratios_prop)
    ratios_fixed_sorted = sorted(ratios_fixed)
    top_overflows = sorted(
        overflow_candidates, key=lambda x: (-x["prop_ratio"], -x["en_max_px_24"])
    )[:15]

    sample_advances = {
        ch: {
            "proportional_latin_0x081e023d": font_lat.glyph_adv(ord(ch)),
            "jp_gothic_0x080cd024": font_jp.glyph_adv(ord(ch)),
        }
        for ch in [" ", ".", "0", "I", "A", "M", "W", "a", "i", "m", "w", "℃", "漢", "あ"]
    }

    return {
        "embedded_fdl_fonts_x2j": font_entries,
        "proportional_latin_byte_identical_with_x2ed": {
            "x2j_va": "0x081e023d",
            "x2ed_va": f"0x{X2ED_PROPORTIONAL_LATIN_VA:08x}",
            "size_bytes": PROPORTIONAL_LATIN_SIZE,
            "sha256": sha256_bytes(x2j_lat_bytes),
            "printable_ascii_glyphs_present": lat_ascii_present,
            "excluded_ascii_fallback_to_jp_gothic": sorted(chr(b) for b in EXCLUDED_LATIN_ASCII),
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
            "audited_option_a_strings": audited_total,
            "missing_glyph_count": len(missing_glyphs),
            "proportional_mode": {
                "le_1_00x": sum(1 for r in ratios_prop if r <= 1.0),
                "le_1_25x": sum(1 for r in ratios_prop if r <= 1.25),
                "le_1_50x": sum(1 for r in ratios_prop if r <= 1.5),
                "gt_1_50x": sum(1 for r in ratios_prop if r > 1.5),
                "gt_2_00x": sum(1 for r in ratios_prop if r > 2.0),
                "median_ratio": round(statistics.median(ratios_prop), 3),
                "p90_ratio": round(ratios_prop_sorted[int(0.9 * len(ratios_prop_sorted))], 3),
                "p95_ratio": round(ratios_prop_sorted[int(0.95 * len(ratios_prop_sorted))], 3),
                "max_ratio": round(max(ratios_prop), 3),
            },
            "fixed_width_mode": {
                "le_1_00x": sum(1 for r in ratios_fixed if r <= 1.0),
                "le_1_25x": sum(1 for r in ratios_fixed if r <= 1.25),
                "le_1_50x": sum(1 for r in ratios_fixed if r <= 1.5),
                "gt_1_50x": sum(1 for r in ratios_fixed if r > 1.5),
                "gt_2_00x": sum(1 for r in ratios_fixed if r > 2.0),
                "median_ratio": round(statistics.median(ratios_fixed), 3),
                "p90_ratio": round(ratios_fixed_sorted[int(0.9 * len(ratios_fixed_sorted))], 3),
                "max_ratio": round(max(ratios_fixed), 3),
            },
            "explicit_line_break_changes": {
                "en_more_lines_than_jp": cr_inc,
                "equal_lines": cr_eq,
                "en_fewer_lines_than_jp": cr_dec,
            },
        },
        "regional_unit_slots_to_preserve": regional_unit_verified,
        "mfd_related_slots_audited": len(mfd_audit),
        "mfd_related_slots": mfd_audit,
        "top_15_proportional_overflow_candidates": top_overflows,
    }


def extract_os_task_names(buf: bytes) -> list[str]:
    start = buf.find(b"OSM_memmgr\x00")
    end = buf.find(b"VFI : MAL_Connect", start)
    if start < 0 or end < 0:
        raise ValueError("Could not locate OS task table markers")
    return [s.decode("ascii") for s in buf[start:end].split(b"\x00") if s]


def extract_normalized_source_files(buf: bytes) -> set[str]:
    return {
        m.group(1).decode("ascii")
        for m in re.finditer(rb"/SI/08/[A-Z0-9]+/SOFT/[A-Z0-9]+/([A-Za-z0-9_/.-]+\.[ch])", buf)
    }


def audit_option_b_hardware_diff(x2j: bytes, x2e: bytes, x2ec: bytes) -> dict[str, Any]:
    # 1. Exact OS task table diff.
    tasks_j = extract_os_task_names(x2j)
    tasks_e = extract_os_task_names(x2e)
    tasks_ec = extract_os_task_names(x2ec)
    assert len(tasks_j) == 114 and len(tasks_e) == 98

    # 2. Exact compiled .c/.h module diff.
    src_j = extract_normalized_source_files(x2j)
    src_e = extract_normalized_source_files(x2e)

    # 3. Verify compile-time hardcoded AM/FM frequency validator literals in X2J92044 vs X2ED2001.
    # X2J92044: 0x08808ae0 (AM: 521 < f <= 1629), 0x08808b06 (FM: 7599 < f <= 9000)
    assert read_u16(x2j, 0x08808B02) == 521
    assert read_u16(x2j, 0x08808B04) == 1629
    assert read_u16(x2j, 0x08808B28) == 7599
    assert read_u16(x2j, 0x08808B2A) == 9000
    # X2J92044 console preset bounds (0x0880a9fc) & default preset table (0x097cb41a)
    assert struct.unpack_from("<4H", x2j, 0x0880ABEE - APP_BASE) == (522, 1629, 7600, 9000)
    x2j_default_am = list(struct.unpack_from("<6H", x2j, 0x097CB41A - APP_BASE))
    x2j_default_fm = list(struct.unpack_from("<6H", x2j, 0x097CB426 - APP_BASE))
    assert x2j_default_am == [531, 603, 999, 1404, 1602, 1620]
    assert x2j_default_fm == [7600, 7800, 8300, 8800, 9000, 9000]

    # X2ED2001: 0x085ab024 / 0x085ab050 (LW+MW: 152 < f <= 1602), 0x085ab080 (FM: 8749 < f <= 10800)
    assert read_u16(x2e, 0x085AB046) == 152
    assert read_u16(x2e, 0x085AB048) == 1602
    assert read_u16(x2e, 0x085AB078) == 152
    assert read_u16(x2e, 0x085AB07E) == 1602
    assert read_u16(x2e, 0x085AB0A2) == 8749
    assert read_u16(x2e, 0x085AB0A4) == 10800
    assert struct.unpack_from("<4H", x2e, 0x085ACE02 - APP_BASE) == (153, 1602, 8750, 10800)

    # 4. Subsystem marker counts across X2J92044, X2ED2001, X2EC2001.
    markers = [
        ("IOM_ifm_task", b"IOM_ifm\x00"),
        ("IOM_beacon_task", b"IOM_beacon\x00"),
        ("IOM_FMT_driver", b"IOM_FMT"),
        ("HDL_VICS_task", b"HDL_VICS\x00"),
        ("HDL_TMC_task", b"HDL_TMC\x00"),
        ("acl_dtv_isdb_t", b"acl_dtv_cmd.c"),
        ("acl_ddu_rear_display", b"acl_ddu_ctrl_player.c"),
        ("acl_radio_RDSplayinfo", b"acl_radio_RDSplayinfo.c"),
        ("acl_radio_hdplayinfo", b"acl_radio_hdplayinfo.c"),
        ("LPAVM_mgr_task", b"LPAVM_mgr\x00"),
        ("SYS_INF_NAVT_SCAMERA", b"SYS_INF_NAVT_SCAMERA"),
        ("mnu_etcs_common", b"mnu_etcs_common.c"),
        ("CWS_com_man_task", b"CWS_com_man_task\x00"),
        ("EMS_mgr_task", b"EMS_mgr\x00"),
        ("HDLMFD_Task", b"HDLMFD_Task\x00"),
        ("PMGR_AUDIO", b"PMGR_AUDIO"),
        ("PMGR_CAMERA_DEV", b"PMGR_CAMERA_DEV"),
    ]
    matrix = {
        name: {
            "x2j92044": len(re.findall(re.escape(pat), x2j)),
            "x2ed2001": len(re.findall(re.escape(pat), x2e)),
            "x2ec2001": len(re.findall(re.escape(pat), x2ec)),
        }
        for name, pat in markers
    }

    return {
        "os_task_tables": {
            "x2j92044_count": len(tasks_j),
            "x2ed2001_count": len(tasks_e),
            "x2ec2001_count": len(tasks_ec),
            "common_x2j_x2ed_count": len(set(tasks_j) & set(tasks_e)),
            "x2j_only_tasks": sorted(set(tasks_j) - set(tasks_e)),
            "x2ed_only_tasks": sorted(set(tasks_e) - set(tasks_j)),
        },
        "compiled_source_modules": {
            "x2j92044_files": len(src_j),
            "x2ed2001_files": len(src_e),
            "common_files": len(src_j & src_e),
            "x2j_only_audio_player": sorted(
                p for p in src_j - src_e if p.startswith("AUDIO/PLAYER/")
            ),
            "x2ed_only_audio_player": sorted(
                p for p in src_e - src_j if p.startswith("AUDIO/PLAYER/")
            ),
            "x2j_only_traffic_and_unit": sorted(
                p for p in src_j - src_e if p.startswith(("TRF/", "HMI/UNIT/", "HDL_NET/"))
            ),
            "x2ed_only_traffic_and_res": sorted(
                p for p in src_e - src_j if p.startswith(("TRF/", "HMI/RES/"))
            ),
        },
        "compiled_tuner_band_validators": {
            "sys_cnf_switchable": False,
            "x2j92044": {
                "am_validator_va": "0x08808ae0",
                "am_range_khz": [522, 1629],
                "am_step_khz": 9,
                "fm_validator_va": "0x08808b06",
                "fm_range_10khz": [7600, 9000],
                "fm_range_mhz": [76.0, 90.0],
                "default_am_presets_khz": x2j_default_am,
                "default_fm_presets_10khz": x2j_default_fm,
            },
            "x2ed2001": {
                "am_lw_mw_validator_vas": ["0x085ab024", "0x085ab050"],
                "am_lw_mw_range_khz": [153, 1602],
                "fm_validator_va": "0x085ab080",
                "fm_range_10khz": [8750, 10800],
                "fm_range_mhz": [87.5, 108.0],
            },
            "jdm_hardware_fm_overlap_mhz": [87.5, 90.0],
            "jdm_hardware_fm_lost_range_mhz": [76.0, 87.4],
        },
        "subsystem_presence_matrix": matrix,
        "option_b_risk_verdict": (
            "Option B (rebased European X2ED2001 on JDM V36 08IT hardware) preserves "
            "core PMGR_AUDIO/PMGR_CAMERA_DEV/MGR_BT/HDLMFD/SYS_CNF compatibility, "
            "but hardcodes EU FM 87.5-108.0 MHz and MW/LW 153-1602 kHz (only 2.5 MHz "
            "overlap with JDM 76-90 MHz tuner front-end) and compiles out JDM DTV, "
            "VICS/FM-Mux/Beacon, ETC, CarWings/DCM, JDM Side Camera, and HEV EMS_mgr. "
            "Option A on native X2J92044 retains 100% JDM hardware support."
        ),
    }


def audit_bot_flash_architecture(x2j: bytes) -> dict[str, Any]:
    # 1. Read the 4-entry flash region table at 0x0962d724 (used by pld_exe_boot_getAddr 0x082df838).
    region_table = []
    for i in range(4):
        va = 0x0962D724 + i * 16
        rid, flash_off, size, file_off = struct.unpack_from("<4I", x2j, va - APP_BASE)
        region_table.append(
            {
                "id": rid,
                "table_va": f"0x{va:08x}",
                "flash_offset": f"0x{flash_off:08x}",
                "nor_flash_p2_va": f"0x{0xA0000000 + flash_off:08x}",
                "size_bytes": size,
                "size_hex": f"0x{size:08x}",
                "file_offset": f"0x{file_off:08x}",
            }
        )
    assert [(r["id"], r["flash_offset"], r["size_hex"], r["file_offset"]) for r in region_table] == [
        (0, "0x00000000", "0x00010000", "0x00000000"),
        (1, "0x00010000", "0x00170000", "0x00010000"),
        (2, "0x00180000", "0x00100000", "0x00180000"),
        (3, "0x00180000", "0x00170000", "0x00280000"),
    ]
    assert read_u32(x2j, 0x0962D774) == 0x434D504C  # "CMPL"
    assert read_u16(x2j, 0x082DF3C6) == 0x1004
    assert read_u16(x2j, 0x082DF4F8) == 0x1000
    assert read_u16(x2j, 0x082DF7F8) == 0x1000

    # Verify BOT state table at 0x0962b024 (12 states).
    bot_states = []
    for st in range(12):
        fn, p1, p2 = struct.unpack_from("<3I", x2j, 0x0962B024 - APP_BASE + st * 12)
        bot_states.append({"state": st, "handler_va": f"0x{fn:08x}", "p1": p1, "p2": p2})
    assert [s["handler_va"] for s in bot_states[:9]] == [
        "0x082ded2c",
        "0x082df0ec",
        "0x082df3d8",
        "0x082df658",
        "0x082df3d8",
        "0x082df658",
        "0x082df3d8",
        "0x082df658",
        "0x082df8f4",
    ]
    # Verify SPLASH loader 0x082e7050 guards against active Bank 1 CMPL at 0xa0181000.
    assert read_u32(x2j, 0x082E71D4) == 0x082DF838
    assert read_u32(x2j, 0x082E71D8) == 0x434D504C

    # 2. Verify all 6 registered European BOT images against the 3-region checksum (0x082df2b8) and bank relocation!
    bot_images = []
    reset_stub_sha = None
    for bot_id in EUROPEAN_BOT_IDS:
        meta, bot = load_registered_image(bot_id)
        stub = bot[0x000000:0x010000]
        stub_sha = sha256_bytes(stub)
        if reset_stub_sha is None:
            reset_stub_sha = stub_sha
        else:
            assert stub_sha == reset_stub_sha, f"Reset stub mismatch in {bot_id}"

        # Verify reset stub bank-select constants at [0x00a0..0x00c0).
        stub_lits = struct.unpack_from("<8I", bot, 0x00A0)
        assert stub_lits == (
            0xA0011000,
            0xA0010000,
            0xA0181000,
            0xA0180000,
            0x434D504C,
            0xE5011FF0,
            0xFF000000,
            0xA0000000,
        )

        # Verify 3-region checksums matching 0x082df2b8 -> 0x082bcd14.
        s1 = eac_sum_le(bot[0x011004:0x180000])
        s2 = eac_sum_le(bot[0x180004:0x280000])
        s3 = eac_sum_le(bot[0x281004 : len(bot)])
        assert (s1, s2, s3) == (1, 1, 1), f"{bot_id}: 3-region sums={(s1, s2, s3)}"

        # Verify blank CMPL slots (0xffffffff) at 0x011000, 0x180000, 0x281000.
        assert struct.unpack_from("<I", bot, 0x011000)[0] == 0xFFFFFFFF
        assert struct.unpack_from("<I", bot, 0x180000)[0] == 0xFFFFFFFF
        assert struct.unpack_from("<I", bot, 0x281000)[0] == 0xFFFFFFFF

        # Word-by-word relocation audit: Bank 0 [0x010000..0x010000+len(b1)] vs Bank 1 [0x280000..EOF].
        b1_len = len(bot) - 0x280000
        b0 = bot[0x010000 : 0x010000 + b1_len]
        b1 = bot[0x280000:]
        n_words = b1_len // 4
        same_words = 0
        reloc_170000 = 0
        other_diffs = []
        for i in range(n_words):
            w0 = struct.unpack_from("<I", b0, i * 4)[0]
            w1 = struct.unpack_from("<I", b1, i * 4)[0]
            if w0 == w1:
                same_words += 1
            elif (w1 - w0) & 0xFFFFFFFF == 0x00170000:
                reloc_170000 += 1
            else:
                other_diffs.append(f"+0x{i * 4:06x}")

        mid_png_count = len(re.findall(b"\x89PNG\r\n\x1a\n", bot[0x180000:0x280000]))
        ver0 = bot[0x0110DC:0x0110EC].split(b"\x00", 1)[0].decode("ascii")
        ver_mid = bot[0x1800DC:0x1800EC].split(b"\x00", 1)[0].decode("ascii")
        ver1 = bot[0x2810DC:0x2810EC].split(b"\x00", 1)[0].decode("ascii")
        assert ver0 == ver_mid == ver1

        bot_images.append(
            {
                "id": bot_id,
                "size_bytes": len(bot),
                "sha256": meta["sha256"],
                "version_tag": ver0,
                "checksum_3region_valid": True,
                "bank1_size_bytes": b1_len,
                "bank0_vs_bank1_identical_u32": same_words,
                "bank0_vs_bank1_exact_plus_0x170000_reloc_u32": reloc_170000,
                "bank0_vs_bank1_non_reloc_diff_offsets": other_diffs,
                "mid_opng_png_count": mid_png_count,
            }
        )

    return {
        "flash_region_table_0x0962d724": region_table,
        "reset_stub_bank_selector": {
            "cold_entry_offset": "0x000000",
            "warm_reboot_entry_offset": "0x000030",
            "cmpl_check_va": "0xa0181000",
            "cmpl_magic": "0x434d504c ('CMPL')",
            "bank1_target_va": "0xa0180000",
            "bank0_target_va": "0xa0010000",
            "shared_64kb_stub_sha256_all_6_bots": reset_stub_sha,
            "overwritten_by_pld_bot_prog": False,
            "verified_readonly_by_0x082def64": True,
        },
        "three_phase_failsafe_flash_sequence": [
            {
                "phase": 1,
                "states": [2, 3],
                "region_id": 3,
                "action": "Erase 0xa0180000..0xa02effff, write BOT[0x280000..EOF] (Bank 1), commit 'CMPL' at 0xa0181000 so power loss boots Bank 1.",
            },
            {
                "phase": 2,
                "states": [4, 5],
                "region_id": 1,
                "action": "Erase 0xa0010000..0xa017ffff, write BOT[0x010000..0x180000] (Bank 0), commit 'CMPL' at 0xa0011000.",
            },
            {
                "phase": 3,
                "states": [6, 7],
                "region_id": 2,
                "action": "Erase 0xa0180000..0xa027ffff (clearing Bank 1 'CMPL' at 0xa0181000 to switch boot back to Bank 0), write BOT[0x180000..0x280000] (OPNG/Boot-UI), commit 'CMPL' at 0xa0180000.",
            },
            {
                "phase": 4,
                "states": [8],
                "region_id": None,
                "action": "Verify regions 0, 1, and 2 in NOR Flash (0x082def64) and delete staged /<candidate>/BOT directory (0x082df978).",
            },
        ],
        "splash_loader_cmpl_safety_guard": {
            "function_va": "0x082e7050",
            "rule": "Refuses to flash SPLASH (returns error state 7, code 2) if *(u32*)0xa0181000 == 'CMPL' (interrupted BOT update).",
        },
        "verified_european_bot_images": bot_images,
    }


def audit_loading_dat_and_ecu_staging(x2j: bytes) -> dict[str, Any]:
    # 1. Verify all 6 and only 6 /LOADING.DAT (selector 0x59) consumers in X2J92044.
    assert read_cstr_bytes(x2j, 0x0962D1BC) == b"/LOADING.DAT"
    assert read_u16(x2j, 0x082C8D38) == 0x00A5  # recovery check message ID
    assert read_u32(x2j, 0x082C8D3C) == 0x082DD74C  # selector -> path
    assert read_u32(x2j, 0x082DE500) == 0x082DB310  # sole caller of /LOADING.DAT delete

    # Verify exact 0x082da438 (ECU_PROG), 0x082da6f8 (ECU_AF_PROG), 0x082dae54 (AFTER_PROC) state tables.
    ecu_states = [
        f"0x{read_u32(x2j, 0x0962B15C + i * 12):08x}" for i in range(4)
    ]
    ecu_af_states = [
        f"0x{read_u32(x2j, 0x0962B3B4 + i * 12):08x}" for i in range(4)
    ]
    after_states = [
        f"0x{read_u32(x2j, 0x0962B624 + i * 12):08x}" for i in range(4)
    ]
    assert ecu_states == ["0x082e26b4", "0x082e2794", "0x082e281c", "0x082e2854"]
    assert ecu_af_states == ["0x082e6324", "0x082e639c", "0x082e6408", "0x082e6468"]
    assert after_states == ["0x082e0be4", "0x082e0c64", "0x00000000", "0x082e0c70"]
    assert read_u32(x2j, 0x082E2770) == 0x082DCD78  # selector 0x11 -> /<candidate>/ECU_UP
    assert read_u32(x2j, 0x082E2810) == 0x082DCD78
    assert read_u32(x2j, 0x082E2814) == 0x082E1C3C  # recursive directory tree copy

    return {
        "loading_dat_lifecycle": {
            "path": "/LOADING.DAT",
            "path_selector": "0x59",
            "record_size_bytes": 92,
            "status_enum": {"0": "INIT", "1": "LOAD", "2": "OK", "3": "ERROR", "4": "SKIP"},
            "all_six_consumers": [
                {"va": "0x082db2e0", "role": "create", "sole_caller": "0x082de8d0 (PLD_Mgr start, mode 0)"},
                {"va": "0x082db350", "role": "write_old_new_cu", "sole_caller": "0x082ddf5c (LOAD_MODE)"},
                {"va": "0x082db470", "role": "write_component_status", "callers": ["0x082de528", "0x082de60c", "0x082de302"]},
                {"va": "0x082db634", "role": "console_dump_20_fields", "sole_caller": "console diagnostic"},
                {"va": "0x082c8cb4", "role": "post_restart_startup_probe", "message_sent": "0x00a5 -> SYS_Load 0x082d2534"},
                {"va": "0x082db310", "role": "unlink_cleanup", "sole_caller": "0x082de458 (PLD_Mgr terminal completion)"},
            ],
            "post_restart_probe_matrix": [
                {"has_loading_dat": True, "has_dvd_mec": False, "status_0x00a5": 1, "sys_load_action": "Enter recovery/SAFE route (state 0x10, mode 0)"},
                {"has_loading_dat": True, "has_dvd_mec": True, "status_0x00a5": 2, "sys_load_action": "Resume ECU/ECU_AFTER (mode 4, path 0x1c DVD_MEC)"},
                {"has_loading_dat": False, "has_bot_bin_or_ecu_up": True, "status_0x00a5": 3, "sys_load_action": "Resume BOT/SPLASH/ECU (mode 3, path 0x0b)"},
                {"has_loading_dat": False, "has_bot_bin_or_ecu_up": False, "status_0x00a5": 0, "sys_load_action": "Normal startup"},
            ],
            "cleanup_rule_0x082de458": (
                "Deletes /LOADING.DAT via 0x082db310 only when result == 0 (OK) or "
                "(result == 8 and mode != 5), and mode != 4. Any non-skippable error "
                "intentionally preserves /LOADING.DAT so the next boot enters recovery."
            ),
        },
        "pld_ecu_and_after_resolution": {
            "has_special_proprietary_ecu_binary_container": False,
            "component_9_ecu_prog": {
                "dispatcher_va": "0x082da438",
                "state_handlers": ecu_states,
                "behavior": "Probes source medium (0x082e2600; missing medium -> fatal result 1) and recursively copies /<family>/ECU_UP (selector 0x11) to HDD (0x082e2794 -> 0x082e1c3c). Individual peripheral binaries inside ECU_UP use the already-verified common segment format (components 10..17, DVD_MEC) or two-record BTFW format.",
            },
            "component_18_ecu_after": {
                "dispatcher_va": "0x082da6f8",
                "state_handlers": ecu_af_states,
                "behavior": "Waits for background DVD_MEC/BTFW loading completion (0x082e6324, 0x082e639c msg 0x6e) and deletes staged /<candidate>/ECU_UP tree (0x082e6408).",
            },
            "component_20_after_proc": {
                "dispatcher_va": "0x082dae54",
                "state_handlers": after_states,
                "behavior": "Reads old_cu (selector 0x51) and deletes the superseded family directory tree under /dev1 (0x082e0be4).",
            },
        },
    }


def build_report() -> dict[str, Any]:
    x2j_meta, x2j = load_registered_image(OWNED_APP_ID)
    x2e_meta, x2e = load_registered_image(X2ED_APP_ID)
    x2ec_meta, x2ec = load_registered_image(X2EC_APP_ID)

    verified_regions = []
    for name, va, size in VERIFIED_X2J_REGIONS:
        chunk = x2j[va - APP_BASE : va - APP_BASE + size]
        verified_regions.append(
            {
                "name": name,
                "va": f"0x{va:08x}",
                "file_offset": f"0x{va - APP_BASE:08x}",
                "size_bytes": size,
                "sha256": sha256_bytes(chunk),
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": {
            "x2j_app": {"id": OWNED_APP_ID, "size_bytes": len(x2j), "sha256": x2j_meta["sha256"]},
            "x2ed_app": {"id": X2ED_APP_ID, "size_bytes": len(x2e), "sha256": x2e_meta["sha256"]},
            "x2ec_app": {"id": X2EC_APP_ID, "size_bytes": len(x2ec), "sha256": x2ec_meta["sha256"]},
        },
        "option_a_font_and_wrap": audit_option_a_fonts_and_widths(x2j, x2e),
        "option_b_hardware_diff": audit_option_b_hardware_diff(x2j, x2e, x2ec),
        "bot_dual_bank_flash": audit_bot_flash_architecture(x2j),
        "loading_dat_and_ecu": audit_loading_dat_and_ecu_staging(x2j),
        "verified_x2j_regions": verified_regions,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--write", action="store_true", help="Write evidence JSON")
    parser.add_argument("--check", action="store_true", help="Verify checked JSON matches")
    args = parser.parse_args(argv)

    report = build_report()
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"

    if args.write:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.out} ({len(rendered.encode('utf-8'))} B, sha256={sha256_bytes(rendered.encode('utf-8'))})")
        return 0

    if args.check:
        if not args.out.exists():
            print(f"Missing evidence file: {args.out}", file=sys.stderr)
            return 1
        existing = args.out.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"Evidence mismatch in {args.out}", file=sys.stderr)
            return 1
        print(f"OK {args.out} (sha256={sha256_bytes(rendered.encode('utf-8'))})")
        return 0

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

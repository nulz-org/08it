"""Tests for Option A font/width/word-wrap contracts, Option B hardware diff,
BOT0001 dual-bank flash layout, /LOADING.DAT lifecycle, and PLD ECU staging."""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import app_localization_bot_contracts as mod


def test_am_and_fm_frequency_validator_models() -> None:
    # X2J92044: AM 522..1629 kHz, FM 76.00..90.00 MHz
    assert not mod.validate_am_freq(521, "X2J")
    assert mod.validate_am_freq(522, "X2J")
    assert mod.validate_am_freq(1629, "X2J")
    assert not mod.validate_am_freq(1630, "X2J")

    assert not mod.validate_fm_freq(7599, "X2J")
    assert mod.validate_fm_freq(7600, "X2J")
    assert mod.validate_fm_freq(9000, "X2J")
    assert not mod.validate_fm_freq(9001, "X2J")
    assert not mod.validate_fm_freq(10800, "X2J")

    # X2ED2001: LW+MW 153..1602 kHz, FM 87.50..108.00 MHz
    assert not mod.validate_am_freq(152, "X2ED")
    assert mod.validate_am_freq(153, "X2ED")
    assert mod.validate_am_freq(1602, "X2ED")
    assert not mod.validate_am_freq(1603, "X2ED")
    assert not mod.validate_am_freq(1629, "X2ED")

    assert not mod.validate_fm_freq(7600, "X2ED")
    assert not mod.validate_fm_freq(8749, "X2ED")
    assert mod.validate_fm_freq(8750, "X2ED")
    assert mod.validate_fm_freq(9000, "X2ED")
    assert mod.validate_fm_freq(10800, "X2ED")
    assert not mod.validate_fm_freq(10801, "X2ED")


def test_loading_dat_startup_probe_and_cleanup_models() -> None:
    assert mod.classify_startup_loading_state(False, False, False, False) == 0
    assert mod.classify_startup_loading_state(True, False, False, False) == 1
    assert mod.classify_startup_loading_state(True, True, False, False) == 2
    assert mod.classify_startup_loading_state(False, False, True, False) == 3
    assert mod.classify_startup_loading_state(False, False, False, True) == 3
    # /LOADING.DAT takes priority over BOT.BIN/ECU_UP
    assert mod.classify_startup_loading_state(True, False, True, True) == 1

    # Cleanup rules in 0x082de458
    assert mod.should_delete_loading_dat(0, 0)
    assert mod.should_delete_loading_dat(0, 2)
    assert not mod.should_delete_loading_dat(0, 4)  # mode 4 keeps /LOADING.DAT
    assert mod.should_delete_loading_dat(8, 0)
    assert not mod.should_delete_loading_dat(8, 5)  # SPLASH_ONLY error on missing file
    assert not mod.should_delete_loading_dat(8, 4)
    assert not mod.should_delete_loading_dat(1, 0)  # real error preserves /LOADING.DAT
    assert not mod.should_delete_loading_dat(6, 2)


def test_eac_sum_le_end_around_carry_invariant() -> None:
    payload = struct.pack("<3I", 0x12345678, 0x9ABCDEF0, 0xFEDCBA98)
    s = mod.eac_sum_le(payload)
    # Complement so adding trailing word yields 0x00000001 (wrap-around carry).
    comp = (~s + 1) & 0xFFFFFFFF
    assert mod.eac_sum_le(payload + struct.pack("<I", comp)) == 1


def test_dcw_font_parser_and_width_model_on_owned_app() -> None:
    try:
        _, x2j = mod.load_registered_image(mod.OWNED_APP_ID)
    except FileNotFoundError:
        pytest.skip("local X2J APP.BIN not present")
    font_jp = mod.FdlFont(x2j, 0x080CD024)
    font_lat = mod.FdlFont(x2j, 0x081E023D)

    # Fullwidth kanji (adv_x == 0) renders at full font_w (24 px).
    assert font_jp.glyph_adv(ord("漢")) == 0
    assert mod.dcw_char_px(ord("漢"), font_jp, font_lat, 24, True) == 24

    # Proportional Latin 'I' (334) vs 'W' (862) at 24px: ceil(334*24/1000)=9, ceil(862*24/1000)=21.
    assert font_lat.glyph_adv(ord("I")) == 334
    assert font_lat.glyph_adv(ord("W")) == 862
    assert mod.dcw_char_px(ord("I"), font_jp, font_lat, 24, True) == 9
    assert mod.dcw_char_px(ord("W"), font_jp, font_lat, 24, True) == 21

    # Fixed-width mode halves font_w for ASCII A-Z/a-z via U+FF21..U+FF5A (+0xfee0).
    assert mod.dcw_char_px(ord("I"), font_jp, font_lat, 24, False) == 12
    assert mod.dcw_char_px(ord("W"), font_jp, font_lat, 24, False) == 12

    lines, max_px, total_px = mod.measure_text_px("NO USB\rUSB LOGGING", font_jp, font_lat, 24, True)
    assert lines == 2
    assert max_px == 148
    assert total_px == 82 + 148


def test_checked_evidence_report_is_up_to_date_and_consistent() -> None:
    assert mod.DEFAULT_OUT.exists()
    checked = json.loads(mod.DEFAULT_OUT.read_text(encoding="utf-8"))

    opt_a = checked["option_a_font_and_wrap"]
    assert opt_a["string_width_audit_at_24px"]["audited_option_a_strings"] == 5630
    assert opt_a["string_width_audit_at_24px"]["missing_glyph_count"] == 0
    assert opt_a["word_wrap_contract"]["wrap_core_non_address_diffs"] == 0
    assert opt_a["word_wrap_contract"]["option_a_word_wrap_active_under_euc_jp"] is False
    assert len(opt_a["regional_unit_slots_to_preserve"]) == 11

    opt_b = checked["option_b_hardware_diff"]
    assert opt_b["compiled_tuner_band_validators"]["sys_cnf_switchable"] is False
    assert opt_b["compiled_tuner_band_validators"]["x2j92044"]["fm_range_10khz"] == [7600, 9000]
    assert opt_b["compiled_tuner_band_validators"]["x2ed2001"]["fm_range_10khz"] == [8750, 10800]

    bot = checked["bot_dual_bank_flash"]
    assert len(bot["verified_european_bot_images"]) == 6
    assert all(b["checksum_3region_valid"] for b in bot["verified_european_bot_images"])
    assert bot["reset_stub_bank_selector"]["overwritten_by_pld_bot_prog"] is False

    ld = checked["loading_dat_and_ecu"]
    assert len(ld["loading_dat_lifecycle"]["all_six_consumers"]) == 6
    assert ld["pld_ecu_and_after_resolution"]["has_special_proprietary_ecu_binary_container"] is False


def test_checked_evidence_report_matches_live_regeneration() -> None:
    checked = json.loads(mod.DEFAULT_OUT.read_text(encoding="utf-8"))
    try:
        regenerated = mod.build_report()
    except FileNotFoundError:
        pytest.skip("local firmware images not present in work/")
    assert checked == regenerated

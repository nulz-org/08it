"""Tests for full English Option A Compact + JDM/VR localization."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path

from tools.app_localization_bot_contracts import (
    REGIONAL_UNIT_PRESERVE_SLOTS,
    read_cstr_bytes,
    read_u32,
)
from tools.app_localization_compare import STRING_TABLE_SLOTS, X2J_JP_TABLE_VA
from tools.app_localization_full_en import (
    DEFAULT_CSV_PATH,
    DEFAULT_OUTPUT_PATH,
    build_full_en_option_a_slot_payloads,
    build_full_en_report,
    contains_japanese_script,
    escape_csv_text,
    load_jdm_en_translations,
    unescape_csv_text,
)
from tools.app_localization_option_a_patch import (
    DEFAULT_X2E_APP,
    DEFAULT_X2J_APP,
    extract_printf_specifiers,
)


def test_csv_escape_roundtrip() -> None:
    samples = [
        "Simple ASCII label",
        "Line 1\rLine 2",
        "Backslash \\ and \r break",
        "Path C:\\TEST\\FILE",
    ]
    for sample in samples:
        assert unescape_csv_text(escape_csv_text(sample)) == sample


def test_dictionary_invariants_offline() -> None:
    entries = load_jdm_en_translations(DEFAULT_CSV_PATH)
    assert len(entries) == 2788

    for raw_jp, entry in entries.items():
        jp_text = entry["jp_text"]
        en_text = entry["en_text"]
        assert raw_jp.decode("euc_jp", errors="strict") == jp_text
        assert contains_japanese_script(jp_text)
        assert not contains_japanese_script(en_text)
        assert "\n" not in en_text
        assert extract_printf_specifiers(jp_text) == extract_printf_specifiers(en_text)
        assert jp_text.count("*") == en_text.count("*")


def test_checked_full_en_evidence_contracts() -> None:
    evidence = json.loads(DEFAULT_OUTPUT_PATH.read_text(encoding="utf-8"))
    overlay = evidence["full_en_overlay"]
    assert overlay["total_active_slots"] == 8815
    assert overlay["overlay_unique_strings"] == 2788
    assert overlay["overlay_translated_slots"] == 3191
    assert overlay["preserved_regional_unit_slots"] == len(REGIONAL_UNIT_PRESERVE_SLOTS)
    assert overlay["remaining_japanese_script_slots"] == 0
    assert overlay["overlay_raw_byte_delta"] < 0
    assert overlay["pool_budget"]["slack_before_embedded_code_bytes"] > 10_000
    assert evidence["standalone_byte_packed_patch"]["zero_code_bytes_modified"] is True
    assert (
        evidence["standalone_byte_packed_patch"]["trailing_checksum"]["valid"] is True
    )
    assert evidence["standalone_aligned4_patch"]["zero_code_bytes_modified"] is True
    assert evidence["standalone_aligned4_patch"]["trailing_checksum"]["valid"] is True


def _is_readable_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


@pytest.mark.slow
@pytest.mark.skipif(
    not (_is_readable_file(DEFAULT_X2J_APP) and _is_readable_file(DEFAULT_X2E_APP)),
    reason="local APP images absent",
)
def test_live_full_en_build_matches_checked_evidence() -> None:
    expected = json.loads(DEFAULT_OUTPUT_PATH.read_text(encoding="utf-8"))
    live_report, bp_blob = build_full_en_report(csv_path=DEFAULT_CSV_PATH)
    assert live_report == expected

    # Spot-check live readback from the byte-packed APP.BIN: zero Japanese script slots
    # and all 11 protected regional metric unit slots preserved verbatim.
    x2j = DEFAULT_X2J_APP.read_bytes()
    for slot in range(STRING_TABLE_SLOTS):
        ptr = read_u32(bp_blob, X2J_JP_TABLE_VA + slot * 4)
        if ptr == 0:
            continue
        raw = read_cstr_bytes(bp_blob, ptr)
        if slot in REGIONAL_UNIT_PRESERVE_SLOTS:
            orig_ptr = read_u32(x2j, X2J_JP_TABLE_VA + slot * 4)
            assert raw == read_cstr_bytes(x2j, orig_ptr)
            continue
        txt = raw.decode("euc_jp", errors="replace")
        assert not contains_japanese_script(txt), (
            f"Japanese script left at slot 0x{slot:04x}: {txt!r}"
        )

    # Verify specific high-visibility JDM slots and live bench UI layout overrides.
    full_payloads, _ = build_full_en_option_a_slot_payloads(
        x2j, DEFAULT_X2E_APP.read_bytes()
    )
    assert full_payloads[0x000C] == b"Warning"
    assert full_payloads[0x2174] == b"Do not remove USB memory"
    assert full_payloads[0x219B] == b"Turn Circuit Mode OFF?"
    assert full_payloads[0x21BA] == b"Eco Score"
    assert full_payloads[0x0005] == b"Don't drink and drive."
    assert full_payloads[0x01E5] == b"Display Off"
    assert full_payloads[0x025D] == b"Incoming Vol."
    assert full_payloads[0x2CC0] == b"abc"
    assert full_payloads[0x2CC1] == b"ABC"
    assert full_payloads[0x36B0] == b"Del"
    assert full_payloads[0x3592] == b" "
    assert full_payloads[0x35BE] == b" "
    assert full_payloads[0x35C0] == b" "
    assert full_payloads[0x3AC3] == b"Route Options"

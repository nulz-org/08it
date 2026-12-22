from __future__ import annotations

import json
from typing import Any

import pytest

from tools.app_localization_option_a_patch import (
    DEFAULT_OUT,
    EXCLUDED_MISALIGNED_NULL_RANGE,
    SHIFT_BREAKPOINT_SLOT,
    VERIFIED_NULL_INDEX_SLOTS,
    build_option_a_report,
    extract_printf_specifiers,
)


def _load_report() -> dict[str, Any]:
    data = json.loads(DEFAULT_OUT.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_printf_specifier_extractor_ignores_escaped_percent() -> None:
    assert extract_printf_specifiers("100%% OK %s (%02d)") == ["%s", "%02d"]
    assert extract_printf_specifiers("Plain ASCII text") == []
    assert extract_printf_specifiers("%s %s %s") == ["%s", "%s", "%s"]


def test_checked_option_a_alignment_and_safety_contracts() -> None:
    report = _load_report()
    assert report["schema_version"] == 1
    assert report["safety"]["deployable"] is False
    assert report["safety"]["source_images_modified"] is False
    assert report["safety"]["emitted_to_disk_by_default"] is False
    assert report["safety"]["physical_media_modified"] is False

    align = report["slot_alignment_and_safety"]
    assert align["breakpoint_first_shift_plus1_slot"] == SHIFT_BREAKPOINT_SLOT
    summary = align["summary"]
    assert summary["total_active_x2j_slots"] == 8815
    assert (
        summary["translated_exact_index_matched"]
        + summary["translated_verified_null_index"]
        == summary["translated_total"]
    )
    assert (
        summary["translated_total"]
        + summary["preserved_regional_metric_units"]
        + summary["excluded_misaligned_vr_null_slots"]
        + summary["kept_unmatched_jp_slots"]
        == summary["total_active_x2j_slots"]
    )
    assert summary["preserved_regional_metric_units"] == 11
    assert summary["translated_verified_null_index"] == len(VERIFIED_NULL_INDEX_SLOTS)
    assert summary["excluded_misaligned_vr_null_slots"] == 287
    assert summary["excluded_vr_printf_mismatches_prevented"] == 30
    assert summary["translated_printf_mismatches"] == 0
    assert summary["translated_control_char_anomalies"] == 0
    assert summary["translated_missing_fdl_glyphs"] == 0

    vr_win = align["excluded_misaligned_vr_window"]
    assert (vr_win["slot_min"], vr_win["slot_max"]) == EXCLUDED_MISALIGNED_NULL_RANGE
    assert len(align["preserved_regional_units"]) == 11


def test_checked_word_wrap_hazard_and_prewrap_policy() -> None:
    report = _load_report()
    ww = report["word_wrap_runtime_audit"]
    assert ww["predicate_va"] == "0x08adce70"
    assert ww["predicate_accepted_codec"] == "0x80ff0003"
    assert ww["char_len_helper_va"] == "0x08adcb74"
    assert ww["char_len_latin1_literal"] == "0x80ff0003"
    assert ww["char_len_invalid_utf8_return"] == 255
    assert ww["standalone_predicate_patch_safe_for_euc_jp"] is False
    assert ww["selected_mitigation"] == "pure_data_word_boundary_cr_prewrap"

    pw = report["prewrap_cr_policy"]
    assert pw["total_prewrapped_slots"] == (
        pw["fewer_cr_slots_closed"] + pw["already_multiline_wide_slots_closed"]
    )
    assert pw["net_raw_byte_delta"] <= 0

    width = report["width_audit_at_24px"]
    assert width["after_prewrap"]["gt_2_00x"] < width["before_prewrap"]["gt_2_00x"]
    assert width["after_prewrap"]["p95_ratio"] < 2.0
    assert width["remaining_gt_2_00x_breakdown"]["jp_multi_line_unwrappable_token"] == 0
    assert width["mfd_window_0x1fd0_0x2080"]["preserved_regional_unit_count"] == 5
    assert len(width["mfd_window_0x1fd0_0x2080"]["slots_gt_2_00x"]) == 1


def test_checked_standalone_and_stage0_composite_disjointness() -> None:
    report = _load_report()
    standalone = report["standalone_option_a_patch"]
    assert standalone["zero_code_bytes_modified"] is True
    assert standalone["zero_bytes_changed_outside_declared_spans"] is True
    assert standalone["trailing_checksum"]["valid"] is True
    assert standalone["pool_headroom_bytes"] > 0
    assert (
        standalone["pool_used_bytes"] + standalone["pool_headroom_bytes"]
        == standalone["pool_capacity_bytes"]
    )

    comp = report["composite_option_a_plus_stage0_patch"]
    assert comp["commutative_order_verified"] is True
    assert comp["non_checksum_spans_strictly_disjoint"] is True
    assert comp["zero_bytes_changed_outside_declared_spans"] is True
    assert comp["trailing_checksum"]["valid"] is True
    assert comp["option_a_non_checksum_span_count"] == 2
    assert comp["stage0_non_checksum_span_count"] == 7
    assert comp["minimum_separation"]["gap_bytes"] > 500000
    assert comp["composite_sha256"] != standalone["output_sha256"]
    assert comp["composite_sha256"] != comp["stage0_only_sha256"]


@pytest.mark.slow
def test_live_option_a_and_stage0_composite_match_checked_evidence() -> None:
    expected = _load_report()
    try:
        live_report, option_a_blob, composite_blob = build_option_a_report()
    except FileNotFoundError:
        pytest.skip("local firmware images not present in work/")
    assert live_report == expected
    assert len(option_a_blob) == expected["standalone_option_a_patch"]["size_bytes"]
    assert (
        len(composite_blob)
        == expected["composite_option_a_plus_stage0_patch"]["size_bytes"]
    )

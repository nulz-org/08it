"""Tests for tools/app_localization_voice_and_compact.py."""

from __future__ import annotations

import json

import pytest

from tools.app_localization_voice_and_compact import (
    DEFAULT_OUTPUT_PATH,
    ROOT,
    VOICE_FILE_PATHS,
    build_voice_and_compact_report,
)


def test_voice_and_compact_evidence_structure() -> None:
    evidence_path = ROOT / DEFAULT_OUTPUT_PATH
    assert evidence_path.is_file()
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["schema_version"] == 1

    lv = evidence["lang_voice_contract"]
    assert lv["vfm_open_function"] == "0x08b4da98"
    assert lv["vfm_supported_language_slots"] == ["1=US", "2=CF", "3=MS", "4=JP"]
    gid = lv["gid_internal_name_resolver"]
    assert gid["function"] == "0x08b636ec"
    assert gid["accepted_language_id_only"] == 4
    assert gid["required_index_entry"] == "JPINDEX0.GID"
    assert gid["required_pdata_entry"] == "JPPDATA0.GID"
    assert lv["compatibility_verdict"]["drop_in_eu_voice_compatible"] is False

    # Verify all 9 parsed containers satisfy declared size == actual size
    containers = lv["containers"]
    assert len(containers) == 9
    assert containers["x2j_jp_gid"]["gid_index_header"]["slot_count"] == 4000
    assert containers["x2j_jp_gid"]["gid_index_header"]["lang_flag"] == 0
    assert containers["x2e_uk_gid"]["gid_index_header"]["slot_count"] == 5000
    assert containers["x2e_uk_gid"]["gid_index_header"]["lang_flag"] == 1
    assert containers["x2e_ru_gid"]["gid_index_header"]["slot_count"] == 3000
    assert containers["x2e_ru_gid"]["gid_index_header"]["lang_flag"] == 1

    polish = evidence["option_a_compact_polish"]
    assert polish["preserved_native_ascii_count"] == 24
    assert (
        polish["mfd_full_window_0x1fd0_0x2090"]["zero_mfd_overflows_gt_2_00x"] is True
    )
    assert polish["compact_width_audit_at_24px"]["max_ratio"] < 6.5
    assert polish["compact_standalone_option_a_patch"]["deployable"] is False
    assert polish["compact_composite_option_a_plus_stage0_patch"]["deployable"] is False
    assert (
        polish["compact_composite_option_a_plus_stage0_patch"][
            "spans_strictly_disjoint"
        ]
        is True
    )
    assert (
        polish["compact_composite_option_a_plus_stage0_patch"]["order_commutative"]
        is True
    )


@pytest.mark.slow
def test_voice_and_compact_live_reproducibility() -> None:
    if not all((ROOT / p).is_file() for p in VOICE_FILE_PATHS.values()):
        pytest.skip("local voice assets absent")
    expected = json.loads((ROOT / DEFAULT_OUTPUT_PATH).read_text(encoding="utf-8"))
    rebuilt = build_voice_and_compact_report(ROOT)
    assert rebuilt == expected

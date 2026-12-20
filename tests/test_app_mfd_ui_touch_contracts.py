from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.app_mfd_ui_touch_contracts import DEFAULT_OUTPUT_PATH, build_evidence

ROOT = Path(__file__).resolve().parents[1]


def test_tracked_mfd_ui_touch_contracts_invariants() -> None:
    tracked = json.loads((ROOT / DEFAULT_OUTPUT_PATH).read_text(encoding="utf-8"))

    assert tracked["display_geometry"]["width_px"] == 800
    assert tracked["display_geometry"]["height_px"] == 480
    assert tracked["mfd_sheets"]["count"] == 19
    assert tracked["custom_paint_table"]["entry_count"] == 17
    assert tracked["declarative_canvas_caller_count"] == 32
    assert len(tracked["verified_ui_and_gdi_primitives"]) == 19

    refs = tracked["code_patch_extensibility_blueprint"]["table_literal_references"]
    assert refs["scene_table_11x8"]["aligned_literal_ref_count"] == 2
    assert refs["input_value_33x3"]["aligned_literal_ref_count"] == 10
    assert refs["poll_divider_33x2"]["aligned_literal_ref_count"] == 1
    assert refs["custom_palette_ram_4x7"]["aligned_literal_ref_count"] == 9


def test_tracked_mfd_ui_touch_contracts_evidence_matches() -> None:
    if not (ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN").is_file():
        pytest.skip("local X2J APP.BIN not present")
    tracked = json.loads((ROOT / DEFAULT_OUTPUT_PATH).read_text(encoding="utf-8"))
    rebuilt = build_evidence(ROOT)
    assert rebuilt == tracked

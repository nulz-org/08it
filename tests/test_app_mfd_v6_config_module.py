"""QEMU SH-4 verification tests for MFDM-v6 unified custom MFD runtime."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.app_mfd_v6_config_module import (
    DEFAULT_CUSTOM_TOML,
    DEFAULT_STAGE1_MFD1,
    DEFAULT_V6_CODE_BIN,
    verify_v6_module_qemu,
)

ROOT = Path(__file__).resolve().parents[1]

HOT_RELOAD_TOML = """
[mfd]
schema_version = 2

[signal.maf_total]
can_id = 0x6F1
start_byte = 0
bit_length = 16
type = "U16"
byte_order = "big"
scale = 0.01
offset = 0.0
valid_min = 0.0
valid_max = 650.0

[slot.boost]
signal = "maf_total"
title = "AIRFLOW"
picker_desc = "AIRFLOW: Total MAF g/s"
unit = "g/s"
layout_subtype = 0
ticks = ["0", "100", "200", "300", "400"]
scale_min = 0.0
scale_max = 400.0
digital_format = "int"
"""


def test_v6_config_module_end_to_end_qemu() -> None:
    import shutil

    code_path = ROOT / DEFAULT_V6_CODE_BIN
    mfd1_path = ROOT / DEFAULT_STAGE1_MFD1
    if not code_path.is_file() or not mfd1_path.is_file():
        pytest.skip("Assembled MFDM-v6 or MFD1 blob not present")
    if shutil.which("qemu-system-sh4") is None:
        pytest.skip("qemu-system-sh4 not installed")

    res = verify_v6_module_qemu(
        code_path=code_path,
        toml_path=ROOT / DEFAULT_CUSTOM_TOML,
        mfd1_path=mfd1_path,
        hot_reload_toml_text=HOT_RELOAD_TOML,
    )
    assert res["registered_can_ids"] == 16
    assert res["slot_results"][3] == 88
    assert res["slot_results"][4] == 92
    assert res["slot_results"][5] == 100
    assert res["slot_results"][6] == 140
    assert res["slot_results"][7] == 25
    assert res["slot_results"][8] == 24
    assert res["slot_results"][9] == 4353        # V36 Speed 43.53 km/h (0x280)
    assert res["slot_results"][11] == 25
    assert res["slot_results"][21] == 0x00800000 # V36 Gear M2 (0x174 + 0x421)
    assert res["slot_results"][23] == 50
    # Stage 2 + Phase A extended custom dials (target_ext_id = content_id + 1 = 35..50)
    assert res["slot_results"][35] == 150   # AFR B2 15.0 (dec1)
    assert res["slot_results"][36] == 150   # MAF 150 g/s
    assert res["slot_results"][37] == 50    # Throttle 50 %
    assert res["slot_results"][38] == 40    # STFT B1 +4.0 % (dec1)
    assert res["slot_results"][39] == -20   # STFT B2 -2.0 % (dec1)
    assert res["slot_results"][40] == 20    # LTFT B1 +2.0 %
    assert res["slot_results"][41] == -20   # LTFT B2 -2.0 %
    assert res["slot_results"][42] == 2     # Knock count 2
    assert res["slot_results"][43] == 200   # CVTC IN B1 20.0 deg (dec1)
    assert res["slot_results"][44] == 120   # Inj PW B1 12.0 ms (dec1)
    assert res["slot_results"][45] == 142   # Battery 14.2 V (dec1, moved out of Fuel Eco)
    assert res["slot_results"][46] == 145   # Computed AFR AVG 14.5
    assert res["slot_results"][47] == -10   # Computed AFR DIFF -1.0
    assert res["slot_results"][48] == 10    # Computed STFT AVG +1.0 %
    assert res["slot_results"][49] == 0     # Computed LTFT AVG 0.0 %
    assert res["slot_results"][50] == 125   # Computed INJ PW AVG 12.5 ms
    assert res["hot_reloaded"] is True

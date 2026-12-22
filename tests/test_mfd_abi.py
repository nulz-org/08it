"""Tests for defs/mfd-abi.toml single-source invariants and cave proofs."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.mfd_abi import ABI_PATH, AbiError, load_abi, validate_abi

ROOT = Path(__file__).resolve().parents[1]
STOCK_APP = ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN"


def test_mfd_abi_validates_cleanly() -> None:
    summary = validate_abi(ABI_PATH)
    assert summary["abi_version"] == 0x00020000
    assert summary["cave_count"] >= 4
    assert summary["plugin_count"] == 5
    assert summary["total_cave_bytes"] >= 580_000


def test_vmenu_cave_is_100_percent_zeros_in_stock_app() -> None:
    if not STOCK_APP.is_file():
        pytest.skip("stock APP.BIN not present")
    abi = load_abi(ABI_PATH)
    base = int(abi["app_image"]["base_va"])
    vmenu = abi["caves"]["vmenu_tts_tail"]
    start = int(vmenu["start_va"])
    end = int(vmenu["end_va"])
    with STOCK_APP.open("rb") as f:
        f.seek(start - base)
        blob = f.read(end - start)
    assert len(blob) == end - start
    assert blob == b"\x00" * len(blob)


def test_mfd_abi_rejects_overlapping_slots(tmp_path: Path) -> None:
    bad = tmp_path / "bad-abi.toml"
    text = ABI_PATH.read_text(encoding="utf-8").replace(
        "start_va = 0x0A0AEC00",
        "start_va = 0x0A0A0000",
        1,
    )
    bad.write_text(text, encoding="utf-8")
    with pytest.raises(AbiError, match="overlap"):
        validate_abi(bad)

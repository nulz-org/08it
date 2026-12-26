"""QEMU SH-4 executable tests for MFD_MON plugin lifecycle, tick, and PIC hygiene."""

from __future__ import annotations

import hashlib
import re
import struct
from typing import TYPE_CHECKING

import pytest

from tests._mfd_monitor_harness import (
    CONFIG_TOML,
    EXT_INPUT_VALUE_VA,
    FOOTER_W_VA,
    HEAP_BUF_VA,
    HOOK_ADDRS,
    OFF_BEEP_MODE,
    OFF_BEEP_REQ,
    OFF_INSTALLED,
    OFF_OFFPAGE_CID,
    OFF_OFFPAGE_CNT,
    OFF_OFFPAGE_VAL,
    OFF_PEAK_HI,
    OFF_PEAK_MODE,
    OFF_PEAK_VALID,
    OFF_TABLES,
    OFF_WARN_ACTIVE,
    OFF_WARNINGS,
    PAL_BASE_VA,
    ROOT,
    STK_HOOK_VAS,
    STUB_FOOTER_STOCK,
    UI_STR_BASE_VA,
    VIEW_META_VA,
    MfdMonHarness,
    _read_cstr,
    _s32,
    _u8,
    _u32,
    _w32,
    create_monitor_harness,
)
from tools.app_mfd_monitor import (
    EXPECTED_MFD_MON_SHA256,
    MFD_MON_ABI_VERSION,
    MFD_MON_MAGIC,
    MFD_MON_STATE_VA,
)
from tools.mfd_config import resolve_toml_tables

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(scope="module")
def harness() -> Iterator[MfdMonHarness]:
    yield from create_monitor_harness()


def _verify_cold_install_and_table_editor(harness: MfdMonHarness) -> None:
    q = harness.qemu
    h = harness.hdr
    assert h["magic"] == MFD_MON_MAGIC
    assert h["abi_ver"] == MFD_MON_ABI_VERSION
    assert h["state_va"] == MFD_MON_STATE_VA
    assert hashlib.sha256(harness.blob).hexdigest() == EXPECTED_MFD_MON_SHA256

    assert harness.call(h["install_va"], {4: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_INSTALLED) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_WARNINGS) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_MODE) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_MODE) == 1

    expected_tables = resolve_toml_tables(CONFIG_TOML)
    for ti in range(4):
        got = tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES + ti * 6, 6))
        assert got == expected_tables[ti], (
            f"Table {ti + 1} default mismatch: {got} vs {expected_tables[ti]}"
        )

    for i, cid in enumerate(range(60, 64)):
        vm = q.read_memory(VIEW_META_VA + cid * 32, 32)
        assert vm[0] == cid
        assert vm[2] == 0x10
        assert struct.unpack_from("<H", vm, 4)[0] == 0x5F23 + i
        assert struct.unpack_from("<H", vm, 0x18)[0] == 0x5F1F + i
    for sid in range(0x5F1F, 0x5F37):
        ptr = _u32(q, UI_STR_BASE_VA + sid * 4)
        assert ptr != 0, f"SID {sid:#x} unbound!"
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2A * 4)) == "Warning Beep: OFF"
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2B * 4)) == "Peak Hold: Session"

    assert harness.call(h["ctrl_va"], {4: 9, 5: 0}) == 6
    assert (
        _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2F * 4))
        == "Edit Table Rows  (6 / 6)"
    )
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 20}) == 0xFFFFFFFF
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 3}) == 0
    assert harness.call(h["ctrl_va"], {4: 7, 5: 0, 6: 3}) == 0
    assert harness.call(h["ctrl_va"], {4: 9, 5: 0}) == 5
    assert (
        _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2F * 4))
        == "Edit Table Rows  (5 / 6)"
    )
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (
        2,
        45,
        7,
        41,
        44,
        0,
    )
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 20}) == 1
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (
        2,
        45,
        7,
        41,
        44,
        20,
    )


def _verify_persistence_and_boot_load(
    harness: MfdMonHarness, saved_files: dict[str, bytes]
) -> None:
    q = harness.qemu
    h = harness.hdr
    harness.reset()
    _w32(q, 0x0A170CE8, 0)
    assert harness.call(h["ctrl_va"], {4: 13, 5: 1}) == 0
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 0

    assert harness.call(h["install_va"], {4: 0}) == 0
    mm_hook = _u32(q, HOOK_ADDRS[3])
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert not any(name == "open" for (name, _) in harness.calls)

    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 0
    assert harness.call(h["ctrl_va"], {4: 13, 5: 1}) == 2
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 1
    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 3

    harness.mkdirs.clear()
    harness.fail_next_write = True
    assert harness.call(h["ctrl_va"], {4: 11}) == 0
    assert "/dev4/USER/MFD" in harness.mkdirs and "/dev4/USER/MFD/MTR" in harness.mkdirs
    assert _u32(q, MFD_MON_STATE_VA + 0x0C) == 0
    assert harness.call(h["ctrl_va"], {4: 11}) == 0
    assert _u32(q, MFD_MON_STATE_VA + 0x0C) == 1

    harness.reset()
    harness.files.update(saved_files)
    _w32(q, 0x0A170CE8, 0)
    assert harness.call(h["install_va"], {4: 0}) == 0
    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 1
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 1
    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 3
    assert harness.call(h["ctrl_va"], {4: 3}) == 1
    assert harness.call(h["ctrl_va"], {4: 5}) == 2
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (
        2,
        45,
        7,
        41,
        44,
        20,
    )


def test_install_restore_toml_parity_and_ctrl_cmd(harness: MfdMonHarness) -> None:
    harness.reset()
    q = harness.qemu
    h = harness.hdr
    _verify_cold_install_and_table_editor(harness)

    assert harness.call(h["ctrl_va"], {4: 4, 5: 1}) == 1
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2A * 4)) == "Warning Beep: Once"
    assert harness.call(h["ctrl_va"], {4: 6, 5: 2}) == 2
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2B * 4)) == "Peak Hold: 5s Decay"
    assert harness.call(h["ctrl_va"], {4: 11}) == 0
    assert (
        "/dev4/USER/MFD/MTR/MFDMON.A" in harness.files
        or "/dev4/USER/MFD/MTR/MFDMON.B" in harness.files
    )

    assert harness.call(h["restore_va"], {4: 1}) == 0
    assert harness.call(h["install_va"], {4: 1}) == 0
    assert harness.call(h["ctrl_va"], {4: 3}) == 1
    assert harness.call(h["ctrl_va"], {4: 5}) == 2
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (
        2,
        45,
        7,
        41,
        44,
        20,
    )

    mm_hook = _u32(q, HOOK_ADDRS[3])
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert _u32(q, FOOTER_W_VA + 0xEC) != STUB_FOOTER_STOCK

    assert harness.call(h["restore_va"], {4: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_INSTALLED) == 0
    assert _u32(q, FOOTER_W_VA + 0xEC) == STUB_FOOTER_STOCK
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAS, strict=True):
        assert _u32(q, addr) == stk
    for sid in range(0x5F1F, 0x5F64):
        assert _u32(q, UI_STR_BASE_VA + sid * 4) == 0

    _verify_persistence_and_boot_load(harness, dict(harness.files))


def _verify_tick_sensor_decode_and_hysteresis(harness: MfdMonHarness) -> None:
    q = harness.qemu
    h = harness.hdr
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 44}) == 0
    _w32(q, PAL_BASE_VA + 0 * 4, 60)
    _w32(q, PAL_BASE_VA + 3 * 4, 3)

    harness.set_sensor(2, 92, valid=True)
    harness.set_sensor(3, 98, valid=True)
    harness.set_sensor(44, 138, valid=True)
    harness.set_sensor(45, 147, valid=True)

    assert harness.call(h["tick_va"], {4: 1, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 92
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 2) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0
    for tbl_i in range(4):
        assert _u32(q, EXT_INPUT_VALUE_VA + (26 + tbl_i) * 12) == 2
    assert _u32(q, EXT_INPUT_VALUE_VA + 30 * 12) == 0, (
        "Out-of-bounds EXT_INPUT_VALUE[30] MUST stay zero!"
    )

    gear_word = ((0x40 | 4) << 22) | 0x1234
    harness.set_sensor(8, 0, valid=True, val1=8450)
    harness.set_sensor(15, 0x0C601234, valid=True)
    harness.set_sensor(50, 3, valid=True)
    harness.set_sensor(
        20,
        0xAAAA0000 | ((gear_word >> 16) & 0xFFFF),
        valid=True,
        val1=0xBBBB0000 | (gear_word & 0xFFFF),
    )
    assert harness.call(h["tick_va"], {4: 99, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + 0x280 + 8 * 4) == 85
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 8 * 4) == 85
    assert _u8(q, MFD_MON_STATE_VA + 0x380 + 15) == 0
    assert _s32(q, MFD_MON_STATE_VA + 0x280 + 50 * 4) == 3
    assert _s32(q, MFD_MON_STATE_VA + 0x280 + 20 * 4) == gear_word
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 50) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 20) == 0
    for cid in (8, 15, 50, 20):
        harness.set_sensor(cid, 0, valid=False)

    harness.set_sensor(2, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 2, 5: 0}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 2) == 1
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 114
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0

    assert harness.call(h["ctrl_va"], {4: 4, 5: 1}) == 1
    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 3, 5: 0}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 44) == 2
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 1

    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    assert harness.call(h["tick_va"], {4: 4, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0


def _verify_tick_offpage_sustain_and_carousel(harness: MfdMonHarness) -> None:
    q = harness.qemu
    h = harness.hdr
    for t in range(247):
        assert harness.call(h["tick_va"], {4: 5 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    assert harness.call(h["tick_va"], {4: 252, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 44
    assert _s32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_VAL) == 114

    harness.set_sensor(44, 138, valid=True)
    for t in range(5):
        assert harness.call(h["tick_va"], {4: 253 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 260, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0
    for t in range(24):
        assert harness.call(h["tick_va"], {4: 261 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 44

    harness.set_sensor(44, 138, valid=True)
    for t in range(26):
        assert harness.call(h["tick_va"], {4: 285 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    for t in range(74):
        assert harness.call(h["tick_va"], {4: 311 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 385, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0

    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 41}) == 0
    harness.set_sensor(41, 5, valid=True)
    assert harness.call(h["tick_va"], {4: 366, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 41
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 1

    for t in range(249):
        assert harness.call(h["tick_va"], {4: 367 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 2
    first_cid = _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID)
    assert first_cid in (41, 44)
    for t in range(150):
        assert harness.call(h["tick_va"], {4: 620 + t, 5: 0}) == 0
    second_cid = _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID)
    assert second_cid in (41, 44) and second_cid != first_cid


def _verify_tick_beep_and_peak_decay(harness: MfdMonHarness) -> None:
    q = harness.qemu
    h = harness.hdr
    assert harness.call(h["ctrl_va"], {4: 4, 5: 2}) == 2
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    _w32(q, MFD_MON_STATE_VA + 0x818, 0)
    beep_ticks: list[int] = []
    for t in range(65):
        assert harness.call(h["tick_va"], {4: 700 + t, 5: 0}) == 0
        if _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) != 0:
            beep_ticks.append(t)
            _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    assert beep_ticks == [0, 20, 40, 60], (
        f"Expected steady 20-tick Repeat metronome, got {beep_ticks}"
    )

    harness.set_sensor(2, 90, valid=True)
    harness.set_sensor(41, 0, valid=True)
    harness.set_sensor(44, 138, valid=True)
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    for t in range(30):
        assert harness.call(h["tick_va"], {4: 800 + t, 5: 0}) == 0
        assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0

    assert harness.call(h["ctrl_va"], {4: 4, 5: 1}) == 1
    harness.set_sensor(2, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 840, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 1
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    harness.set_sensor(41, 5, valid=True)
    assert harness.call(h["tick_va"], {4: 841, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0

    harness.set_sensor(41, 0, valid=False)
    harness.set_sensor(44, 0, valid=False)
    assert harness.call(h["tick_va"], {4: 780, 5: 0}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 44) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0

    assert harness.call(h["ctrl_va"], {4: 6, 5: 2}) == 2
    _w32(q, HEAP_BUF_VA + 0x5384, 0)
    harness.set_sensor(2, 95, valid=True)
    for t in range(249):
        assert harness.call(h["tick_va"], {4: 50 + t, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 114
    assert harness.call(h["tick_va"], {4: 300, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 95
    assert _u32(q, HEAP_BUF_VA + 0x5384) == 1
    _w32(q, HEAP_BUF_VA + 0x5384, 0)
    for t in range(250):
        assert harness.call(h["tick_va"], {4: 301 + t, 5: 0}) == 0
    assert _u32(q, HEAP_BUF_VA + 0x5384) == 0

    assert harness.call(h["ctrl_va"], {4: 10, 5: 2}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 2) == 0


def test_tick_peak_hold_warnings_hysteresis_and_offpage_scan(
    harness: MfdMonHarness,
) -> None:
    harness.reset()
    assert harness.call(harness.hdr["install_va"], {4: 0}) == 0
    _verify_tick_sensor_decode_and_hysteresis(harness)
    _verify_tick_offpage_sustain_and_carousel(harness)
    _verify_tick_beep_and_peak_decay(harness)


def test_mfdm_pic_no_unrelocated_internal_jsr() -> None:
    """MFDM is PIC (.org 0x0) relocated at runtime; forbid direct jsr @rN on raw internal labels."""
    asm_path = ROOT / "patches" / "app-mfd-v6-config-module.s"
    lines = asm_path.read_text(encoding="utf-8").splitlines()
    labels = {
        m.group(1)
        for ln in lines
        if (m := re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*):", ln))
    }
    pool_internal: dict[str, str] = {}
    for i, ln in enumerate(lines):
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*):\s*$", ln)
        if m and i + 1 < len(lines):
            m2 = re.match(
                r"^\s*\.long\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?://.*)?$", lines[i + 1]
            )
            if m2 and m2.group(1) in labels:
                pool_internal[m.group(1)] = m2.group(1)

    offenders: list[str] = []
    for sym, target in pool_internal.items():
        for j, ln in enumerate(lines):
            if re.search(rf"\bmov\.l\s+{sym}\s*,\s*r(\d+)", ln):
                window = "\n".join(lines[j : min(len(lines), j + 5)])
                if (
                    "jsr " in window
                    and "v6_pic_call" not in window
                    and "add " not in window
                    and "sub " not in window
                ):
                    offenders.append(f"line {j + 1}: {sym} -> {target}")
    assert not offenders, f"Unrelocated PIC internal calls in MFDM: {offenders}"

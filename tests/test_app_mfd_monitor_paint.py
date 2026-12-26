"""QEMU SH-4 executable tests for MFD_MON paint overlays, footer, and param config."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from tests._mfd_monitor_harness import (
    FOOTER_W_VA,
    HOOK_ADDRS,
    OFF_OFFPAGE_CID,
    OFF_OFFPAGE_CNT,
    OFF_PEAK_VALID,
    OFF_PEAK_VIEW,
    OFF_RESET_FLASH,
    PAL_BASE_VA,
    SCR_OBJ_VA,
    SLOT_VIEW_VA,
    STUB_FOOTER_STOCK,
    UI_STR_BASE_VA,
    MfdMonHarness,
    _s32,
    _u8,
    _u32,
    _w32,
    create_monitor_harness,
)
from tools.app_mfd_monitor import (
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
)

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(scope="module")
def harness() -> Iterator[MfdMonHarness]:
    yield from create_monitor_harness()


def _verify_tabular_and_gear_paint(harness: MfdMonHarness, l2_hook: int) -> None:
    h = harness.hdr
    w_tbl = 0x0C821010
    harness.widget_cids[w_tbl] = 60
    harness.widget_sizes[w_tbl] = (522, 366)
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_tbl, 5: 0x0C703000, 6: 10, 7: 50})
    assert not any(col == 0x003E0A0D for (_, _, _, _, col) in harness.draw_rects)
    assert any(
        txt == "114" and col == 0x00FF3838
        for (txt, _, _, _, _, col) in harness.draw_texts
    )
    assert any(
        txt == "98" and col == 0x00EEF0F4
        for (txt, _, _, _, _, col) in harness.draw_texts
    )
    assert any(txt == "14.7" for (txt, _, _, _, _, _) in harness.draw_texts)
    assert any(txt == "---" for (txt, _, _, _, _, _) in harness.draw_texts)

    w_t3 = 0x0C821018
    harness.widget_cids[w_t3] = 62
    harness.widget_sizes[w_t3] = (260, 182)
    gear_cases = [
        (7 << 22, True, "P"),
        (8 << 22, True, "R"),
        (9 << 22, True, "N"),
        (0x40 << 22, True, "D"),
        (((0x40 | 3) << 22) | 0x1234, True, "D3"),
        (4 << 22, True, "M4"),
        (0, True, "-"),
        (10 << 22, True, "-"),
        (0, False, "---"),
    ]
    for idx_g, (raw_word, is_valid, expected_txt) in enumerate(gear_cases):
        harness.set_sensor(
            20,
            (raw_word >> 16) & 0xFFFF,
            valid=is_valid,
            val1=raw_word & 0xFFFF,
        )
        assert harness.call(h["tick_va"], {4: 500 + idx_g, 5: 0}) == 0
        harness.draw_texts.clear()
        harness.call(l2_hook, {4: w_t3, 5: 0x0C703000, 6: 534, 7: 234})
        texts = [txt for (txt, _, _, _, _, _) in harness.draw_texts]
        assert expected_txt in texts, (
            f"gear word 0x{raw_word:08x} expected {expected_txt!r}, got {texts}"
        )
    harness.set_sensor(20, 0, valid=False)


def _verify_gear_and_bar_overlays(harness: MfdMonHarness, l2_hook: int) -> None:
    q = harness.qemu
    h = harness.hdr

    w_gear = 0x0C821040
    harness.widget_cids[w_gear] = 20
    harness.widget_sizes[w_gear] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 3, bytes([0]))
    harness.set_sensor(20, (3 << 22) >> 16, valid=True)
    assert harness.call(h["tick_va"], {4: 4, 5: 0}) == 0
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_gear, 5: 0x0C703000, 6: 10, 7: 50})
    assert len(harness.draw_rects) == 0 and len(harness.draw_texts) == 0

    w_bar = 0x0C821050
    harness.widget_cids[w_bar] = 45
    harness.widget_sizes[w_bar] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 4, bytes([3]))
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_bar, 5: 0x0C703000, 6: 0, 7: 0})
    assert any(
        x0 == 79 and x1 == 92 and col == 0x00E8AE3A
        for (x0, _, x1, _, col) in harness.draw_rects
    )
    assert any(
        x0 == 79 and x1 == 92 and col == 0x00FF3838
        for (x0, _, x1, _, col) in harness.draw_rects
    )
    assert len(harness.draw_texts) == 0, "Bar overlay MUST NOT draw red title!"


def _verify_dial_numeric_and_bar_overlays(harness: MfdMonHarness, l2_hook: int) -> None:
    q = harness.qemu
    h = harness.hdr

    w_num = 0x0C821020
    harness.widget_cids[w_num] = 3
    harness.widget_sizes[w_num] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 1, bytes([2]))
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert len(harness.draw_rects) == 0 and len(harness.draw_texts) == 0

    w_dial = 0x0C821030
    harness.widget_cids[w_dial] = 2
    harness.widget_sizes[w_dial] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 2, bytes([1]))
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 534, 7: 50})
    assert any(col == 0x00FF3838 for (_, _, _, _, col) in harness.draw_rects)
    assert not any(col == 0x00030405 for (_, _, _, _, col) in harness.draw_rects), (
        "MUST NOT paint black cutout box!"
    )
    assert len(harness.draw_texts) == 0, "MUST NOT repaint center digits on dials!"

    harness.set_sensor(45, 108, valid=True)
    assert harness.call(h["tick_va"], {4: 2, 5: 0}) == 0
    harness.set_sensor(45, 148, valid=True)
    assert harness.call(h["tick_va"], {4: 3, 5: 0}) == 0
    harness.widget_cids[w_dial] = 45
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert any(col == 0x00FF3838 for (_, _, _, _, col) in harness.draw_rects)
    assert any(col == 0x00E8AE3A for (_, _, _, _, col) in harness.draw_rects)
    assert len(harness.draw_rects) == 14

    harness.widget_sizes[w_dial] = (522, 366)
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert len(harness.draw_rects) == 14

    harness.set_sensor(45, 140, valid=True)
    assert harness.call(h["ctrl_va"], {4: 10, 5: 45}) == 0
    assert harness.call(h["tick_va"], {4: 4, 5: 0}) == 0
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert harness.draw_rects[0][:4] == (259, 300, 262, 303), harness.draw_rects[0]
    assert harness.draw_rects[-1][:4] == (259, 318, 262, 321), harness.draw_rects[-1]

    harness.set_sensor(45, 108, valid=True)
    assert harness.call(h["tick_va"], {4: 5, 5: 0}) == 0
    harness.set_sensor(45, 148, valid=True)
    assert harness.call(h["tick_va"], {4: 6, 5: 0}) == 0
    harness.widget_sizes[w_dial] = (260, 182)
    harness.widget_cids[w_dial] = 2
    _verify_gear_and_bar_overlays(harness, l2_hook)


def _verify_footer_and_uaf_cache(harness: MfdMonHarness, mm_hook: int) -> int:
    q = harness.qemu
    h = harness.hdr
    open_hook = _u32(q, HOOK_ADDRS[4])
    assert MFD_MON_VA <= open_hook < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE
    _w32(q, FOOTER_W_VA + 0xEC, STUB_FOOTER_STOCK)
    harness.calls.clear()
    assert harness.call(open_hook, {4: SCR_OBJ_VA, 5: 4, 6: 0, 7: 0}) == 0
    assert any(name == "stk_hook_4" for (name, _) in harness.calls)
    ftr_hook = _u32(q, FOOTER_W_VA + 0xEC)
    assert ftr_hook != STUB_FOOTER_STOCK

    _w32(q, PAL_BASE_VA, 3)
    for t in range(250):
        assert harness.call(h["tick_va"], {4: 10 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 2
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 1
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(
        txt == "WATER TEMP  114 C" and col == 0x00FF3838
        for (txt, _, _, _, _, col) in harness.draw_texts
    )
    assert len(harness.draw_rects) == 19
    assert any(col == 0x003C0609 for (_, _, _, _, col) in harness.draw_rects)

    harness.set_sensor(41, 4, valid=True)
    assert harness.call(h["tick_va"], {4: 265, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 2
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(
        txt.startswith("[1/2] ") and col == 0x00FF3838
        for (txt, _, _, _, _, col) in harness.draw_texts
    )

    _w32(q, FOOTER_W_VA + 0xEC, STUB_FOOTER_STOCK)
    dirty_rev = _u32(q, MFD_MON_STATE_VA + 0x28)
    _w32(q, MFD_MON_STATE_VA + 0x2C, dirty_rev)
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert _u32(q, FOOTER_W_VA + 0xEC) == ftr_hook
    assert any(
        name == "inval" and args == (FOOTER_W_VA,) for (name, args) in harness.calls
    )

    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert not any(name == "find_w" for (name, _) in harness.calls)
    harness.scr_obj_va = SCR_OBJ_VA + 0x100
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert any(name == "find_w" for (name, _) in harness.calls)
    harness.scr_obj_va = SCR_OBJ_VA
    return ftr_hook


def _verify_peak_min_reset_and_disable(
    harness: MfdMonHarness,
    l2_hook: int,
    ftr_hook: int,
    w_tbl: int,
    w_num: int,
) -> None:
    q = harness.qemu
    h = harness.hdr

    assert harness.call(h["ctrl_va"], {4: 14, 5: 0}) == 2
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(
        txt == "PEAK MIN" and col == 0x00E8AE3A
        for (txt, _, _, _, _, col) in harness.draw_texts
    )
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_tbl, 5: 0x0C703000, 6: 10, 7: 50})
    assert any(txt == "85" for (txt, _, _, _, _, _) in harness.draw_texts)
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 85, 0x10)) in harness.calls
    assert _s32(q, w_num + 0x98) == 98 and _u32(q, w_num + 0x4C) == 0x10

    harness.set_sensor(8, 0, valid=True, val1=14200)
    assert harness.call(h["tick_va"], {4: 269, 5: 0}) == 0
    harness.widget_cids[w_num] = 8
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 14200, 0x10)) in harness.calls
    harness.widget_cids[w_num] = 44
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 135, 0x11)) in harness.calls
    assert _s32(q, w_num + 0x98) == 98 and _u32(q, w_num + 0x4C) == 0x10
    harness.widget_cids[w_num] = 3

    assert harness.call(h["ctrl_va"], {4: 15, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_VIEW) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_RESET_FLASH) == 75
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 3) == 0
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(
        txt == "PEAKS RESET" and col == 0x00E8AE3A
        for (txt, _, _, _, _, col) in harness.draw_texts
    )

    assert harness.call(h["ctrl_va"], {4: 17, 5: 0}) == 0
    assert harness.call(h["ctrl_va"], {4: 6, 5: 0}) == 0
    assert harness.call(h["ctrl_va"], {4: 14, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_VIEW) == 0
    assert harness.call(h["ctrl_va"], {4: 15, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_RESET_FLASH) == 0
    assert harness.call(h["ctrl_va"], {4: 6, 5: 1}) == 1


def _verify_peak_replay_and_regressions(
    harness: MfdMonHarness, l2_hook: int, ftr_hook: int
) -> None:
    q = harness.qemu
    h = harness.hdr
    w_tbl = 0x0C821010
    w_num = 0x0C821020
    w_dial = 0x0C821030

    harness.set_sensor(3, 128, valid=True)
    assert harness.call(h["tick_va"], {4: 266, 5: 0}) == 0
    harness.set_sensor(3, 85, valid=True)
    assert harness.call(h["tick_va"], {4: 267, 5: 0}) == 0
    harness.set_sensor(3, 98, valid=True)
    assert harness.call(h["tick_va"], {4: 268, 5: 0}) == 0

    _w32(q, w_num + 0x98, 98)
    _w32(q, w_num + 0x4C, 0x10)

    harness.calls.clear()
    assert harness.call(h["ctrl_va"], {4: 14, 5: 0}) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_VIEW) == 1
    assert any(name == "inval" and args == (w_num,) for (name, args) in harness.calls)
    assert any(
        name == "inval" and args == (FOOTER_W_VA,) for (name, args) in harness.calls
    )
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(
        txt == "PEAK MAX" and col == 0x00E8AE3A
        for (txt, _, _, _, _, col) in harness.draw_texts
    )
    assert len(harness.draw_rects) == 19
    assert any(col == 0x003C2D09 for (_, _, _, _, col) in harness.draw_rects)
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_tbl, 5: 0x0C703000, 6: 10, 7: 50})
    assert any(
        txt == "128" and col == 0x00FF3838
        for (txt, _, _, _, _, col) in harness.draw_texts
    )
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 128, 0x10)) in harness.calls
    assert _s32(q, w_num + 0x98) == 98 and _u32(q, w_num + 0x4C) == 0x10

    _verify_peak_min_reset_and_disable(harness, l2_hook, ftr_hook, w_tbl, w_num)
    _verify_dial_edge_regressions(harness, l2_hook, w_dial)


def _verify_dial_edge_regressions(
    harness: MfdMonHarness, l2_hook: int, w_dial: int
) -> None:
    q = harness.qemu
    h = harness.hdr

    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 269, 5: 0}) == 0
    harness.widget_cids[w_dial] = 44
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert any(col == 0x00FF3838 for (_, _, _, _, col) in harness.draw_rects)
    assert not any(col == 0x00E8AE3A for (_, _, _, _, col) in harness.draw_rects)
    harness.set_sensor(44, 0, valid=False)
    harness.widget_cids[w_dial] = 2

    _w32(q, w_dial + 0x98, 0)
    _w32(q, w_dial + 0x4C, 0x11)
    harness.widget_cids[w_dial] = 44
    harness.calls.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert ("stk_hook_2", (w_dial, 135, 0x11)) in harness.calls
    assert _s32(q, w_dial + 0x98) == 0 and _u32(q, w_dial + 0x4C) == 0x11
    harness.seed_view_meta(
        41,
        fmt=1,
        caps=0x03,
        flags=0x02,
        title_sid=0x500B,
        unit_sid=0,
        min_v=0,
        max_v=20,
        warn_low=0,
        warn_high=1,
        picker_sid=0x500B,
    )
    _w32(q, w_dial + 0x98, 5)
    _w32(q, w_dial + 0x4C, 0x11)
    harness.widget_cids[w_dial] = 41
    harness.calls.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert ("stk_hook_2", (w_dial, 0, 0x11)) in harness.calls
    assert _s32(q, w_dial + 0x98) == 5 and _u32(q, w_dial + 0x4C) == 0x11
    _w32(q, w_dial + 0x4C, 0x10)
    harness.widget_cids[w_dial] = 2

    harness.seed_view_meta(
        9,
        fmt=1,
        caps=0x03,
        flags=0x00,
        title_sid=0x500C,
        unit_sid=0x500D,
        min_v=0,
        max_v=100,
        warn_low=0,
        warn_high=0,
        picker_sid=0x500C,
    )
    harness.seed_view_meta(
        22,
        fmt=1,
        caps=0x03,
        flags=0x00,
        title_sid=0x500C,
        unit_sid=0x500D,
        min_v=0,
        max_v=80,
        warn_low=0,
        warn_high=0,
        picker_sid=0x500C,
    )
    harness.set_sensor(9, 50, valid=True)
    harness.set_sensor(22, 40, valid=True)
    assert harness.call(h["tick_va"], {4: 270, 5: 0}) == 0
    q.write_memory(SLOT_VIEW_VA + 2, bytes([0]))
    harness.widget_cids[w_dial] = 9
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert len(harness.draw_rects) == 7
    assert not any(x0 == 79 and x1 == 92 for (x0, _, x1, _, _) in harness.draw_rects)
    harness.widget_cids[w_dial] = 22
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert len(harness.draw_rects) == 7
    q.write_memory(SLOT_VIEW_VA + 2, bytes([1]))
    harness.widget_cids[w_dial] = 2


def _read_param_detail(harness: MfdMonHarness, idx: int) -> list[str]:
    q = harness.qemu
    n = harness.call(harness.hdr["ctrl_va"], {4: 18, 5: idx})
    out = []
    for k in range(n):
        p = _u32(q, UI_STR_BASE_VA + (0x5F5C + k) * 4)
        assert p != 0
        out.append(q.read_memory(p, 64).split(b"\x00", 1)[0].decode("ascii"))
    return out


def _verify_param_cfg_and_detail(harness: MfdMonHarness, ftr_hook: int) -> None:
    q = harness.qemu
    h = harness.hdr

    cnt = harness.call(h["ctrl_va"], {4: 16, 5: 0})
    assert cnt >= 6
    rows_txt = []
    for i in range(cnt):
        ptr = _u32(q, UI_STR_BASE_VA + (0x5F38 + i) * 4)
        assert ptr != 0
        raw = q.read_memory(ptr, 64).split(b"\x00", 1)[0].decode("ascii")
        assert len(raw) < 64
        rows_txt.append(raw)
    assert any("WATER TEMP: 50..130  W>110" in s for s in rows_txt), rows_txt
    assert any("BATTERY: 10.0..16.0  W<11.8 >15.2" in s for s in rows_txt), rows_txt
    assert any("GEAR: Enum R,N,1..6" in s for s in rows_txt), rows_txt
    assert any("Enum M1..M5" in s for s in rows_txt), rows_txt

    mfdc_va = 0x0C680000
    hdr = bytearray(0x40)
    hdr[0:4] = b"MFDC"
    struct.pack_into("<HH", hdr, 0x14, 1, 1)
    struct.pack_into("<II", hdr, 0x1C, 0x40, 0x44)
    can_ids_bin = struct.pack("<HH", 0x6F3, 0)
    desc_bin = struct.pack(
        "<HBBBBBBBBHiiiiiiI",
        0,
        2,
        0,
        8,
        0x00,
        4,
        0,
        0,
        0,
        300,
        1,
        -40,
        0,
        250,
        0,
        200,
        0,
    )
    assert len(desc_bin) == 40
    q.write_memory(mfdc_va, bytes(hdr) + can_ids_bin + desc_bin)
    _w32(q, 0x0ECCD630, mfdc_va)

    idx_oil = next(i for i, s in enumerate(rows_txt) if s.startswith("OIL TEMP:"))
    det_oil = _read_param_detail(harness, idx_oil)
    assert det_oil == [
        "OIL TEMP  (cid 3, int)",
        "CAN: 0x6F3  B2.0 8b uLE",
        "Conv: (raw*1>>0)-40",
        "Valid: 0..250  Clamp: 0..200",
        "Timeout: 3000 ms (clear)",
        "Range: 60..140 C",
        "Warn: High>=125",
    ], det_oil

    idx_water = next(i for i, s in enumerate(rows_txt) if s.startswith("WATER TEMP:"))
    det_water = _read_param_detail(harness, idx_water)
    assert det_water[0] == "WATER TEMP  (cid 2, int)"
    assert det_water[1] == "CAN: Stock 08IT built-in decoder"
    assert det_water[2] == "Range: 50..130 C"
    assert det_water[3] == "Warn: High>=110"

    idx_gear = next(i for i, s in enumerate(rows_txt) if s.startswith("GEAR: Enum"))
    det_gear = _read_param_detail(harness, idx_gear)
    assert "Range: Enum R,N,1..6" in det_gear
    assert "Warn: None" in det_gear
    _w32(q, 0x0ECCD630, 0)

    harness.set_sensor(2, 0, valid=False)
    harness.set_sensor(41, 0, valid=False)
    assert harness.call(h["tick_va"], {4: 270, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    harness.calls.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(name == "stk_footer" for (name, _) in harness.calls)


def test_paint_tabular_overlays_and_minimal_footer(harness: MfdMonHarness) -> None:
    harness.reset()
    q = harness.qemu
    h = harness.hdr
    assert harness.call(h["install_va"], {4: 0}) == 0

    harness.set_sensor(2, 114, valid=True)
    harness.set_sensor(3, 98, valid=True)
    harness.set_sensor(45, 147, valid=True)
    harness.set_sensor(44, 0, valid=False)
    assert harness.call(h["tick_va"], {4: 1, 5: 0}) == 0

    l2_hook = _u32(q, HOOK_ADDRS[2])
    mm_hook = _u32(q, HOOK_ADDRS[3])

    _verify_tabular_and_gear_paint(harness, l2_hook)
    _verify_dial_numeric_and_bar_overlays(harness, l2_hook)
    ftr_hook = _verify_footer_and_uaf_cache(harness, mm_hook)
    _verify_peak_replay_and_regressions(harness, l2_hook, ftr_hook)
    _verify_param_cfg_and_detail(harness, ftr_hook)

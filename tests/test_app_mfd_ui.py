"""QEMU SH-4 executable tests for MFD_UI plugin (install, banks, picker, focus, settings)."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
import zlib

import pytest

from tests._mfd_ui_harness import (
    HEAP_BUF_VA,
    HEAP_LAYOUT_KIND_VA,
    HOOK_ADDRS,
    OFF_ACTIVE_BANK,
    OFF_B0_SEEDED,
    OFF_BANK_COUNT,
    OFF_BANK_COUNT_STR,
    OFF_BANK_REQ,
    OFF_BANK_STORE,
    OFF_BFOC_ACTIVE,
    OFF_BFOC_IDX,
    OFF_BFOC_PREV_W,
    OFF_BNK_BOOT_DONE,
    OFF_BNK_SEQ,
    OFF_EAT_BACK_REL,
    OFF_EAT_REL_KEY,
    OFF_FOOTER_REFR,
    OFF_INSTALLED,
    OFF_INVAL_HDR_PEND,
    OFF_MFD_MAIN_ON,
    OFF_SUB_OPEN,
    OFF_TOUCH_CAPTURED,
    OTHERS_HELP_VA,
    PAL_BASE_VA,
    PB_STATE_VA,
    SAVED_OTHER_UID_VA,
    SCR_OBJ_VA,
    STK_HOOK_VAS,
    STK_OTHERS_HELP_VA,
    STK_SYSEV_VA,
    SYSEV_ADDRS,
    UI_STR_BASE_VA,
    MfdUiHarness,
    build_bank_slot,
    build_mfdbnk_v1_legacy,
    build_mfdbnk_v2,
    create_ui_harness,
    read_cstr,
    read_u16,
    read_u32,
    write_u16,
    write_u32,
)
from tools.app_mfd_ui import MFD_UI_STATE_VA, MFD_UI_VA

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(scope="module")
def ui_qemu() -> Iterator[MfdUiHarness]:
    yield from create_ui_harness()


def test_mfd_ui_install_warm_reload_and_restore(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu

    assert h.call(h.hdr["install_va"], 0) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 0

    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAS, strict=True):
        val = read_u32(q, addr)
        assert MFD_UI_VA <= val < MFD_UI_VA + len(h.blob), (
            f"Hook {addr:#x} not installed ({val:#x})"
        )
        assert val != stk
    for addr in SYSEV_ADDRS:
        val = read_u32(q, addr)
        assert MFD_UI_VA <= val < MFD_UI_VA + len(h.blob)
    assert read_u32(q, OTHERS_HELP_VA) == STK_OTHERS_HELP_VA

    assert read_u32(q, PB_STATE_VA + 0x24) != 0
    assert read_u32(q, PB_STATE_VA + 0x28) != 0
    assert read_u32(q, UI_STR_BASE_VA + 0x5F01 * 4) != 0
    assert read_u32(q, UI_STR_BASE_VA + 0x5F1E * 4) != 0
    assert read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 3"

    write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1)
    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 2)
    write_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE, 1)
    write_u32(q, PB_STATE_VA + 0x30, 1)
    q.write_memory(MFD_UI_STATE_VA + OFF_BANK_STORE + 640 + 396, bytes([2] + [0] * 10))

    assert h.call(h.hdr["restore_va"], 1) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 0
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAS, strict=True):
        assert read_u32(q, addr) == stk

    assert h.call(h.hdr["install_va"], 1) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 2
    assert read_u32(q, PB_STATE_VA + 0x30) == 1
    assert q.read_memory(MFD_UI_STATE_VA + OFF_BANK_STORE + 640 + 396, 1) == b"\x02"
    assert read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 2"

    assert h.call(h.hdr["restore_va"], 0) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 0
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAS, strict=True):
        assert read_u32(q, addr) == stk
    for addr in SYSEV_ADDRS:
        assert read_u32(q, addr) == STK_SYSEV_VA
    assert read_u32(q, PB_STATE_VA + 0x24) == 0
    assert read_u32(q, PB_STATE_VA + 0x28) == 0
    assert read_u32(q, UI_STR_BASE_VA + 0x5F01 * 4) == 0
    assert read_u32(q, UI_STR_BASE_VA + 0x5F1E * 4) == 0


def test_mfd_ui_banks_ab_persistence_and_shrink(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)

    b1_ok = build_bank_slot(
        pal_cids={0: 25, 1: 99},
        layout_kind=bytes([0] + [1] * 10),
        tail_meta=bytes([1, 3]),
    )
    b2_ok = build_bank_slot(pal_cids={0: 17}, layout_kind=bytes([1] + [0] * 10))
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(build_mfdbnk_v2(1, b1_ok, b2_ok))
    h.files["/dev4/USER/MFD/MTR/MFDBNK.B"] = bytearray(
        build_mfdbnk_v2(2, b1_ok, b2_ok, corrupt_crc=True)
    )

    h.call(read_u32(q, 0x09EFD1D8), 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_SEQ) == 1
    assert read_u32(q, PB_STATE_VA + 0x30) == 1
    assert read_u32(q, PAL_BASE_VA + 0) == 25
    assert read_u32(q, PAL_BASE_VA + 4) == 1
    assert q.read_memory(HEAP_LAYOUT_KIND_VA, 2) == b"\x00\x01"

    h.calls.clear()
    h.call(h.hdr["ctrl_va"], 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_SEQ) == 2
    assert "/dev4/USER/MFD/MTR" in h.mkdirs
    saved_a = bytes(h.files["/dev4/USER/MFD/MTR/MFDBNK.A"])
    assert len(saved_a) == 1296
    magic, ver, crc, seq = struct.unpack_from("<4I", saved_a, 0)
    assert (magic, ver, seq) == (0x4244464D, 2, 2)
    assert crc == (zlib.crc32(saved_a[12:]) & 0xFFFFFFFF)

    h.calls.clear()
    assert h.call(h.hdr["ctrl_va"], 2, 1, 0) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 0
    assert read_u32(q, PB_STATE_VA + 0x30) == 0
    assert read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 1"
    h.calls.clear()
    h.call(h.hdr["ctrl_va"], 4, 0, 0)
    assert any(c[0] == "ext_save_mfdlay" for c in h.calls)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_B0_SEEDED) == 1

    h.reset()
    h.call(h.hdr["install_va"], 0)
    h.files["/dev4/USER/MFD/MTR/MFDBNK.dat"] = bytearray(
        build_mfdbnk_v1_legacy(b1_ok, b2_ok, active_bank=2)
    )
    h.call(read_u32(q, 0x09EFD1D8), 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 2
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert read_u32(q, PAL_BASE_VA + 0) == 17


def test_mfd_ui_3step_picker_and_reset_accel(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE, 1)

    write_u32(q, PAL_BASE_VA + 0, 25)
    h.cur_scene = 1
    h.cur_slot = 1
    h.clobber_r4_in_gsl = True
    h.mlog_accel_mode = 1

    ext_open_va = read_u32(q, PB_STATE_VA + 0x28)
    menu_ptr = 0x0C823100
    sheet_p1_ptr = 0x0C823150
    write_u32(q, PB_STATE_VA + 0x0C, menu_ptr)
    write_u32(q, PB_STATE_VA + 0x14, sheet_p1_ptr)
    h.calls.clear()
    h.call(ext_open_va, HEAP_BUF_VA, PB_STATE_VA, 0, 0)

    assert [uid for uid, _ in h.pkr_ctx_items] == [
        0x0110,
        0x0111,
        0x0102,
        0x0103,
        0x0104,
    ]
    assert read_u32(q, PB_STATE_VA + 0x04) == 3
    assert ("redraw", (sheet_p1_ptr, 3)) in h.calls

    pkr_list_va = read_u32(q, 0x09EFD9F4)
    write_u32(q, PB_STATE_VA + 0x04, 3)
    h.rows = [{"idx": 0, "mitem": 0, "uid": 0x0102, "chk": 0, "txt": 0}]
    h.selected_row = 0
    h.calls.clear()
    h.call(pkr_list_va, menu_ptr, 0, 0, 0)
    assert ("ext_pkr_action", (0x0102, 0)) in h.calls
    assert read_u32(q, PB_STATE_VA + 0x04) == 3

    h.rows = [{"idx": 0, "mitem": 0, "uid": 0x0111, "chk": 0, "txt": 0}]
    h.calls.clear()
    h.call(pkr_list_va, menu_ptr, 0, 0, 0)
    assert ("mlog_ctrl", (3, 0, 0)) in h.calls
    assert read_u32(q, PB_STATE_VA + 0x04) == 0
    assert ("goto", (0x01A02711, 1)) in h.calls

    write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1)
    write_u32(q, PB_STATE_VA + 0x04, 3)
    h.rows = [{"idx": 0, "mitem": 0, "uid": 0x0104, "chk": 0, "txt": 0}]
    h.calls.clear()
    h.call(pkr_list_va, menu_ptr, 0, 0, 0)
    assert not any(c[0] == "set_scene" for c in h.calls)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_FOOTER_REFR) == 1
    h.call(read_u32(q, 0x09EFD214), 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_FOOTER_REFR) == 0
    assert any(c[0] == "set_scene" for c in h.calls)


def _send_sw(
    h: MfdUiHarness,
    sw_va: int,
    key_code: int,
    state: int,
    ev_id: int = 0x4A38,
) -> None:
    ev_va = 0x0C7F2100
    pkt = bytearray(24)
    struct.pack_into("<H", pkt, 0x0A, ev_id)
    struct.pack_into("<II", pkt, 0x0C, key_code, state)
    h.qemu.write_memory(ev_va, bytes(pkt))
    h.call(sw_va, ev_va, 0, 0, 0)


def test_mfd_ui_bank_focus_c6_and_diagonals(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE, 1)
    write_u32(q, MFD_UI_STATE_VA + 0x08, 1)
    h.goto_fires_lifecycle = True

    sw_va = read_u32(q, 0x0914C664)

    h.focused_widget = 0x0C821010
    h.calls.clear()
    _send_sw(h, sw_va, 0x01020200, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_PREV_W) == 0x0C821010

    h.calls.clear()
    _send_sw(h, sw_va, 0x01020200, 2)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 1
    assert not any(c[0] == "stk_hook_9" for c in h.calls)

    h.calls.clear()
    _send_sw(h, sw_va, 0x01020201, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX) == 1
    assert not any(c[0] == "stk_hook_9" for c in h.calls)

    write_u32(q, HEAP_BUF_VA + 0x5384, 0)
    h.calls.clear()
    _send_sw(h, sw_va, 0x01020000, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_EAT_REL_KEY) == 0x01020000
    assert read_u32(q, HEAP_BUF_VA + 0x5384) == 1

    h.calls.clear()
    _send_sw(h, sw_va, 0x01020000, 2)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_EAT_REL_KEY) == 0
    assert not any(c[0] == "stk_hook_9" for c in h.calls)

    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 3)
    write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE, 1)
    write_u32(q, MFD_UI_STATE_VA + 0x3C, 0)
    assert h.call(h.hdr["ctrl_va"], 5, 0, 0) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert read_u32(q, MFD_UI_STATE_VA + 0x3C) == 1

    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 1)
    h.focused_widget = 0x0C821010
    h.calls.clear()
    _send_sw(h, sw_va, 0x01020200, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert any(c[0] == "stk_hook_9" for c in h.calls)


def _verify_settings_back_and_close(
    h: MfdUiHarness,
    menu_ptr: int,
    ev_buf: int,
) -> None:
    q = h.qemu
    close_va = read_u32(q, 0x098F12A0)
    sel_va = read_u32(q, 0x098F12AC)
    back_key_va = read_u32(q, 0x098F1330)
    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0, 0))
    h.calls.clear()
    h.call(back_key_va, menu_ptr, ev_buf, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_EAT_BACK_REL) == 1
    assert [r["uid"] for r in h.rows] == [0x00F1, 0x00F0]
    assert not any(c[0] == "stk_hook_17" for c in h.calls)

    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0, 1))
    h.calls.clear()
    h.call(back_key_va, menu_ptr, ev_buf, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_EAT_BACK_REL) == 1
    assert not any(c[0] == "stk_hook_17" for c in h.calls)

    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0, 2))
    h.calls.clear()
    h.call(back_key_va, menu_ptr, ev_buf, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_EAT_BACK_REL) == 0
    assert not any(c[0] == "stk_hook_17" for c in h.calls)

    h.selected_row = 0
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 1
    write_u16(q, SAVED_OTHER_UID_VA, 0x00F5)
    row_count_before = len(h.rows)
    h.calls.clear()
    h.call(close_va, menu_ptr, 8, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 0
    assert read_u16(q, SAVED_OTHER_UID_VA) == 0
    assert len(h.rows) == row_count_before
    assert any(c[0] == "stk_hook_11" for c in h.calls)


def _verify_settings_submenu_actions(
    h: MfdUiHarness, menu_ptr: int, ev_buf: int
) -> None:
    q = h.qemu
    sel_va = read_u32(q, 0x098F12AC)
    sysev_va = read_u32(q, SYSEV_ADDRS[0])

    h.calls.clear()
    h.call(sysev_va, menu_ptr, 0, 0, 0)
    assert not any(c[0] == "stk_sysev" for c in h.calls)

    exit1003_va = read_u32(q, 0x098F12E8)
    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0x1004, 0))
    h.calls.clear()
    h.call(exit1003_va, menu_ptr, ev_buf, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 1
    assert not any(c[0] == "beep" for c in h.calls)

    h.selected_row = 5
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mlog_ctrl", (6, 0, 0)) in h.calls
    assert h.last_refresh_scroll == -1

    h.selected_row = 4
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 3"
    assert h.last_refresh_scroll == -1
    saved_b = bytes(h.files["/dev4/USER/MFD/MTR/MFDBNK.B"])
    assert struct.unpack_from("<I", saved_b, 12)[0] == 5
    assert struct.unpack_from("<I", saved_b, 16)[0] == 56


def test_mfd_ui_settings_other_c7_c8_c9_c10(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    menu_ptr = 0x0C828000
    ev_buf = 0x0C7F2000

    open_va = read_u32(q, 0x098F1294)
    sel_va = read_u32(q, 0x098F12AC)

    b1_persisted = build_bank_slot(
        pal_cids={0: 56}, layout_kind=bytes([0] + [1] * 10), tail_meta=bytes([0, 2])
    )
    b2_persisted = build_bank_slot(pal_cids={0: 57}, layout_kind=bytes([1] * 11))
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(
        build_mfdbnk_v2(4, b1_persisted, b2_persisted)
    )

    h.call(open_va, menu_ptr, 4, 0, 0)
    assert [r["uid"] for r in h.rows] == [0x00F1, 0x00F0]
    assert h.last_refresh_scroll == -1

    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 2
    assert read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 2"
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_STORE + 640) == 56
    assert [r["uid"] for r in h.rows] == [
        0x00F2,
        0x00F3,
        0x00F4,
        0x00F5,
        0x00F7,
        0x00F6,
    ]
    assert h.last_focus_w == 0x0C826000
    assert h.last_hint_sid == 0x5F15

    _verify_settings_submenu_actions(h, menu_ptr, ev_buf)
    _verify_settings_back_and_close(h, menu_ptr, ev_buf)


def _verify_compact_header_paint_guards(
    h: MfdUiHarness,
    hdr_va: int,
    hdr_widget: int,
    gc: int,
    origin: tuple[int, int],
) -> None:
    q = h.qemu
    ox, oy = origin
    for bank_cnt, wid, scr in (
        (1, 0x01602B15, 0x01A02711),
        (3, 0x01602B16, 0x01A02711),
        (3, 0x01602B15, 0x01A02718),
    ):
        write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, bank_cnt)
        write_u32(q, hdr_widget, wid)
        write_u32(q, SCR_OBJ_VA, scr)
        h.calls.clear()
        h.drawn_texts.clear()
        h.call(hdr_va, hdr_widget, gc, ox, oy)
        assert ("stk_hook_0", (hdr_widget, gc, ox, oy)) in h.calls
        assert not any(c[0] == "xgl_dimg" for c in h.calls)
        assert h.drawn_texts == []


def test_mfd_ui_compact_header_paint_states(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)

    hdr_va = read_u32(q, 0x09A815BC)
    hdr_widget = 0x0C823200
    gc = 0x0C823300
    write_u32(q, hdr_widget, 0x01602B15)
    ox, oy = 10, 7

    for bank_idx, expected_label in ((0, "1"), (1, "2"), (2, "3"), (5, "1")):
        write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, bank_idx)
        write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE, 0)
        h.calls.clear()
        h.drawn_texts.clear()
        h.call(hdr_va, hdr_widget, gc, ox, oy)
        assert ("stk_hook_0", (hdr_widget, gc, ox, oy)) in h.calls
        imgs = [c[1] for c in h.calls if c[0] == "xgl_dimg"]
        assert imgs == [(568 + ox, 4 + oy, 0x0080001A)]
        assert not any(c[0] == "xgl_rect" for c in h.calls)
        assert ("xgl_scol", (gc, 0x0012100C)) in h.calls
        assert ("xgl_sfsz", (gc, 24, 24)) in h.calls
        assert h.drawn_texts == [(568 + ox, 4 + oy, 43, 43, expected_label)]

    # Focused on active bank: amber circle + 3px red ring (restores XGL_FILL=0) + dark text
    write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1)
    write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE, 1)
    write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX, 1)
    h.xgl_fill_enabled = 0
    h.calls.clear()
    h.drawn_texts.clear()
    h.call(hdr_va, hdr_widget, gc, ox, oy)
    assert [c[1] for c in h.calls if c[0] == "xgl_dimg"] == [
        (568 + ox, 4 + oy, 0x0080001A)
    ]
    rects = [c[1] for c in h.calls if c[0] == "xgl_rect"]
    assert rects
    assert all(568 + ox <= r[0] and r[2] <= 568 + 43 + ox for r in rects)
    assert ("xgl_en", (0x2000,)) in h.calls
    assert ("xgl_dis", (0x2000,)) in h.calls
    assert h.drawn_texts == [(568 + ox, 4 + oy, 43, 43, "2")]

    # Focused on non-active bank: dark carbon red-ring sprite (0x0080001D), no rect ring, white text
    write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX, 2)
    h.calls.clear()
    h.drawn_texts.clear()
    h.call(hdr_va, hdr_widget, gc, ox, oy)
    assert [c[1] for c in h.calls if c[0] == "xgl_dimg"] == [
        (568 + ox, 4 + oy, 0x0080001D)
    ]
    assert not any(c[0] == "xgl_rect" for c in h.calls)
    assert ("xgl_scol", (gc, 0x00DEDEE7)) in h.calls
    assert h.drawn_texts == [(568 + ox, 4 + oy, 43, 43, "3")]

    _verify_compact_header_paint_guards(h, hdr_va, hdr_widget, gc, (ox, oy))


def test_mfd_ui_compact_header_touch_cycle_and_boundaries(
    ui_qemu: MfdUiHarness,
) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_MFD_MAIN_ON, 1)
    touch_va = read_u32(q, 0x08338C30)

    # Out-of-bounds touches pass through (Tab G x=565, stock icon x=614, old clock zone x=700, y=419)
    for tx, ty in ((565, 440), (614, 440), (700, 440), (590, 419)):
        write_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ, 0)
        h.calls.clear()
        h.call(touch_va, 0, tx, ty, 0)
        assert any(c[0] == "stk_hook_8" for c in h.calls)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ) == 0
        assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 0

    # bank_count == 3: exact edges (566, 420) and (613, 479) cycle 0 -> 1 -> 2 -> 0
    for cur_bank, tx, ty, expected_req in (
        (0, 566, 420, 2),
        (1, 590, 445, 3),
        (2, 613, 479, 1),
    ):
        write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, cur_bank)
        write_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ, 0)
        h.calls.clear()
        h.call(touch_va, 0, tx, ty, 0)
        assert not any(c[0] == "stk_hook_8" for c in h.calls)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ) == expected_req
        assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 1

        # Paired REPEAT and RELEASE are swallowed cleanly
        h.calls.clear()
        h.call(touch_va, 1, tx, ty, 0)
        assert not any(c[0] == "stk_hook_8" for c in h.calls)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 1
        h.call(touch_va, 2, tx, ty, 0)
        assert not any(c[0] == "stk_hook_8" for c in h.calls)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 0

    # bank_count == 2: cycles 0 <-> 1
    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 2)
    for cur_bank, expected_req in ((0, 2), (1, 1)):
        write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, cur_bank)
        write_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ, 0)
        h.call(touch_va, 0, 589, 440, 0)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ) == expected_req

    # bank_count == 1: touch passes through untouched
    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 1)
    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ, 0)
    h.calls.clear()
    h.call(touch_va, 0, 589, 440, 0)
    assert any(c[0] == "stk_hook_8" for c in h.calls)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ) == 0


def test_mfd_ui_compact_header_touch_during_bank_focus(
    ui_qemu: MfdUiHarness,
) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_MFD_MAIN_ON, 1)
    touch_va = read_u32(q, 0x08338C30)

    # Previewing a different valid bank confirms it (even when != (active + 1) % count);
    # focused on active bank (or out-of-range focus index) falls back to cycling active_bank.
    for cur_bank, bfoc_idx, expected_req in (
        (0, 2, 3),
        (1, 0, 1),
        (2, 1, 2),
        (0, 0, 2),
        (0, 3, 2),
    ):
        write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, cur_bank)
        write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE, 1)
        write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX, bfoc_idx)
        write_u32(q, MFD_UI_STATE_VA + OFF_INVAL_HDR_PEND, 0)
        write_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ, 0)
        h.calls.clear()
        h.call(touch_va, 0, 589, 440, 0)
        assert not any(c[0] == "stk_hook_8" for c in h.calls)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
        assert read_u32(q, MFD_UI_STATE_VA + OFF_INVAL_HDR_PEND) == 1
        assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 1
        assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ) == expected_req
        h.call(touch_va, 2, 589, 440, 0)
        assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 0

    # Tapping outside the header button during Bank Focus clears focus and passes through
    write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE, 1)
    write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX, 2)
    write_u32(q, MFD_UI_STATE_VA + OFF_INVAL_HDR_PEND, 0)
    write_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ, 0)
    h.calls.clear()
    h.call(touch_va, 0, 500, 300, 0)
    assert any(c[0] == "stk_hook_8" for c in h.calls)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_INVAL_HDR_PEND) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_TOUCH_CAPTURED) == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BANK_REQ) == 0

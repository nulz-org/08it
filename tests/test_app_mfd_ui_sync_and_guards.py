"""QEMU SH-4 tests for MFD_UI cold-boot sync, MFD_MON integration, and map-plane guard."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from tests._mfd_ui_harness import (
    DEV4_READY_VA,
    HEAP_BUF_VA,
    HEAP_HDD_LOADED_VA,
    HMS_CUR_SCR_VA,
    HMS_EFF_STATE_VA,
    HMS_IN_SWITCH_VA,
    MFD_ACTIVE_FLAG_VA,
    MMON_MAGIC,
    MMON_VA,
    OFF_ACTIVE_BANK,
    OFF_BNK_BOOT_DONE,
    OFF_MAP_PLANES_HIDDEN,
    PAL_BASE_VA,
    PB_STATE_VA,
    STK_HOOK_VAS,
    STUB_MMON_CTRL,
    MfdUiHarness,
    build_bank_slot,
    build_mfdbnk_v2,
    create_ui_harness,
    read_u32,
    write_u32,
)
from tools.app_mfd_ui import MFD_UI_ABI_VERSION, MFD_UI_STATE_VA

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(scope="module")
def ui_qemu() -> Iterator[MfdUiHarness]:
    yield from create_ui_harness()


def _verify_cold_boot_normal_and_clean(h: MfdUiHarness) -> None:
    q = h.qemu
    h.reset()
    q.write_memory(
        MMON_VA,
        struct.pack(
            "<8I", MMON_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MMON_CTRL, 0, 0
        ),
    )
    write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "hdd"
    h.mmon_boot_load_rc = 1
    b1 = build_bank_slot({0: 42}, tail_meta=bytes([1, 3]))
    b2 = build_bank_slot({0: 43})
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(build_mfdbnk_v2(10, b1, b2))
    mtr = bytearray(0x7C)
    struct.pack_into("<I", mtr, 0x00, 3)
    struct.pack_into("<I", mtr, 0x04, 21)
    struct.pack_into("<II", mtr, 0x74, 1, 1)
    q.write_memory(0x0C829FD0, bytes(mtr))

    assert h.call(h.hdr["install_va"], 0) == 0
    mopen_va = read_u32(q, 0x09EFD1D8)
    mra_va = read_u32(q, 0x09EFD544)
    rmi_va = read_u32(q, 0x091E8138)

    h.calls.clear()
    h.call(mopen_va, 0x0C822000, 4, 0, 0)
    assert read_u32(q, 0x0A171784) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert read_u32(q, PAL_BASE_VA) == 42
    assert ("mmon_ctrl", (13, 1, 0)) in h.calls
    assert any(c[0] == "stk_hook_18" for c in h.calls)
    assert not any(c[0] == "goto" for c in h.calls)

    h.calls.clear()
    h.call(rmi_va, 0, 0, 0, 0)
    assert h.nismo_mode == 1 and h.lap_log_sw == 1
    assert read_u32(q, DEV4_READY_VA) == 1
    assert read_u32(q, PAL_BASE_VA) == 42

    h.mmon_boot_load_rc = 3
    h.calls.clear()
    h.call(mra_va, 0x0C822000, 0, 0, 0)
    assert not any(c[0] == "goto" for c in h.calls)
    assert ("start_timer", (0x00010028, 50)) in h.calls
    assert ("hint_banner", (1,)) in h.calls
    assert read_u32(q, 0x0A170CEC) == 0
    assert read_u32(q, 0x0A170CF0) == h.now_tick
    assert len([c for c in h.calls if c[0] == "en_widget"]) == 3


def _verify_cold_boot_clean_and_lagged(h: MfdUiHarness) -> None:
    q = h.qemu
    h.reset()
    write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "confirmed_def"
    assert h.call(h.hdr["install_va"], 0) == 0
    mopen_va = read_u32(q, 0x09EFD1D8)
    sopen_va = read_u32(q, 0x09EFD214)
    mmsg_va = read_u32(q, 0x09EFD424)
    mra_va = read_u32(q, 0x09EFD544)

    h.call(mopen_va, 0x0C822000, 4, 0, 0)
    assert read_u32(q, PAL_BASE_VA) == 4
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 0

    h.calls.clear()
    h.call(sopen_va, 0x0C822000, 4, 0, 0)
    h.call(mmsg_va, 0x0C822000, 0, 0, 0)
    assert not any(c[0] in ("open_r", "open_w", "ext_boot_load") for c in h.calls)

    ext_save_cb_va = read_u32(q, PB_STATE_VA + 0x24)
    h.calls.clear()
    h.call(ext_save_cb_va, 0, 0, 0, 0)
    assert not any(c[0] == "ext_save_mfdlay" for c in h.calls)

    h.calls.clear()
    h.call(mra_va, 0x0C822000, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert not any(c[0] == "goto" for c in h.calls)
    assert ("start_timer", (0x00010028, 50)) in h.calls
    assert ("hint_banner", (1,)) in h.calls

    h.reset()
    write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "provisional"
    assert h.call(h.hdr["install_va"], 0) == 0
    h.call(read_u32(q, 0x09EFD1D8), 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 0

    h.ext_boot_load_mode = "hdd"
    h.calls.clear()
    h.call(read_u32(q, 0x09EFD424), 0x0C822000, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 0
    h.calls.clear()
    h.call(read_u32(q, 0x09EFD544), 0x0C822000, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert read_u32(q, PAL_BASE_VA) == 7
    assert ("goto", (0x01A02711, 1)) in h.calls
    assert not any(c[0] == "hint_banner" for c in h.calls)


def _verify_cold_boot_hotload_settings_and_mmon(h: MfdUiHarness) -> None:
    q = h.qemu
    h.reset()
    write_u32(q, DEV4_READY_VA, 1)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    write_u32(q, 0x0A171788, 3)
    h.ext_boot_load_mode = "hdd"
    b1 = build_bank_slot({0: 42}, tail_meta=bytes([1, 3]))
    b2 = build_bank_slot({0: 43})
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(build_mfdbnk_v2(12, b1, b2))
    assert h.call(h.hdr["install_va"], 0) == 0
    h.calls.clear()
    h.call(read_u32(q, 0x09EFD424), 0x0C822000, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert read_u32(q, PAL_BASE_VA) == 42
    assert ("goto", (0x01A02711, 3)) in h.calls

    h.reset()
    write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "confirmed_def"
    assert h.call(h.hdr["install_va"], 0) == 0
    open_va = read_u32(q, 0x098F1294)
    sel_va = read_u32(q, 0x098F12AC)
    rmi_va = read_u32(q, 0x091E8138)
    menu_ptr = 0x0C828000
    h.call(open_va, menu_ptr, 4, 0, 0)
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert ("mlog_ctrl", (10, 3, 0)) in h.calls
    h.lap_log_sw = 0
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mlog_ctrl", (10, 2, 1)) in h.calls
    assert (h.mlog_cfg_flags & 0x60) == 0x60
    q.write_memory(0x0C829FD0, bytes(0x7C))
    h.nismo_mode = 0
    h.lap_log_sw = 0
    h.call(rmi_va, 0, 0, 0, 0)
    assert h.nismo_mode == 1 and h.lap_log_sw == 1
    h.selected_row = [r["uid"] for r in h.rows].index(0x00F7)
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert "/dev4/USER/MFD/MTR/MFDBNK.B" in h.files


def _verify_cold_boot_mmon_only(h: MfdUiHarness) -> None:
    q = h.qemu
    h.reset()
    q.write_memory(
        MMON_VA,
        struct.pack(
            "<8I", MMON_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MMON_CTRL, 0, 0
        ),
    )
    write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "confirmed_def"
    h.mmon_boot_load_rc = 1
    assert h.call(h.hdr["install_va"], 0) == 0
    h.call(read_u32(q, 0x09EFD1D8), 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert q.read_memory(HEAP_HDD_LOADED_VA, 1)[0] == 1


def test_unified_sync_cold_boot_zero_flash(ui_qemu: MfdUiHarness) -> None:
    """Verify unified HMI_menu sync cold boot: zero flash on normal & clean boot, exact single reload if /dev4 lagged."""
    _verify_cold_boot_normal_and_clean(ui_qemu)
    _verify_cold_boot_clean_and_lagged(ui_qemu)
    _verify_cold_boot_hotload_settings_and_mmon(ui_qemu)
    _verify_cold_boot_mmon_only(ui_qemu)


def _verify_mmon_picker_stage4(h: MfdUiHarness) -> None:
    q = h.qemu
    open_ctx_va = read_u32(q, PB_STATE_VA + 0x28)
    pkr_sel_va = read_u32(q, 0x09EFD9F4)
    pkr_back_va = read_u32(q, 0x09EFDA18)
    write_u32(q, PB_STATE_VA + 0x0C, 0x0C827000)
    write_u32(q, PB_STATE_VA + 0x14, 0x0C827100)

    h.cur_scene = 1
    h.cur_slot = 1
    write_u32(q, PAL_BASE_VA, 60)
    h.pkr_ctx_items.clear()
    h.call(open_ctx_va, HEAP_BUF_VA, PB_STATE_VA, 0, 0)
    ctx_ids = [item[0] for item in h.pkr_ctx_items]
    assert 0x0112 in ctx_ids and 0x0113 not in ctx_ids

    h.rows = [{"uid": 0x0112, "chk": 0, "sid": 0x5F27}]
    h.selected_row = 0
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert read_u32(q, PB_STATE_VA + 0x04) == 4
    assert [r["uid"] for r in h.rows] == [0x202, 0x203, 0x22C]
    assert [r["chk"] for r in h.rows] == [1, 1, 0]

    h.selected_row = 2
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert ("mmon_ctrl", (8, 0, 44)) in h.calls
    assert h.rows[2]["chk"] == 1
    assert h.last_refresh_scroll == -1

    h.mmon_tbl0 = [2, 3, 4, 5, 6, 7]
    h.selected_row = 2
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert any(c[0] == "beep" for c in h.calls)

    h.calls.clear()
    h.call(pkr_back_va, 0x0C827000, 0, 0, 0)
    assert ("mmon_ctrl", (11, 0, 0)) in h.calls
    assert read_u32(q, PB_STATE_VA + 0x04) == 3

    _verify_mmon_picker_reset_and_stage1(h, open_ctx_va, pkr_sel_va)


def _verify_mmon_picker_reset_and_stage1(
    h: MfdUiHarness, open_ctx_va: int, pkr_sel_va: int
) -> None:
    q = h.qemu
    write_u32(q, PAL_BASE_VA, 2)
    h.pkr_ctx_items.clear()
    h.call(open_ctx_va, HEAP_BUF_VA, PB_STATE_VA, 0, 0)
    ctx_ids2 = [item[0] for item in h.pkr_ctx_items]
    assert 0x0113 in ctx_ids2 and 0x0112 not in ctx_ids2
    h.rows = [{"uid": 0x0113, "chk": 0, "sid": 0x5F28}]
    h.selected_row = 0
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert ("mmon_ctrl", (10, 2, 0)) in h.calls
    assert read_u32(q, PB_STATE_VA + 0x04) == 0

    write_u32(q, PB_STATE_VA + 0x04, 1)
    h.rows = [{"uid": 60, "chk": 0, "sid": 0x5F1F}]
    h.selected_row = 0
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert read_u32(q, PAL_BASE_VA) == 60
    assert read_u32(q, PB_STATE_VA + 0x04) == 0


def _verify_mmon_settings_and_param_submenus(h: MfdUiHarness) -> None:
    q = h.qemu
    open_va = read_u32(q, 0x098F1294)
    sel_va = read_u32(q, 0x098F12AC)
    foc_va = read_u32(q, 0x098F12B8)
    menu_ptr = 0x0C828000
    h.rows.clear()
    h.call(open_va, menu_ptr, 4, 0, 0)
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mmon_ctrl", (12, 0, 0)) in h.calls
    assert [r["uid"] for r in h.rows] == [
        0x00F2,
        0x00F3,
        0x00F4,
        0x00F5,
        0x00F7,
        0x00F8,
        0x00F9,
        0x00FA,
        0x00FB,
        0x00F6,
    ]
    assert h.rows[5]["chk"] == 1

    write_u32(q, 0x0A0373F4, 0xCAFEBABE)
    write_u32(q, 0x0A171C44, 0)
    h.lap_log_sw = 0
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, 0x0A0373F4) == 0xCAFEBABE
    assert read_u32(q, 0x0A171C44) == 1
    assert h.lap_log_sw == 1
    assert any(c[0] == "save_cfg" for c in h.calls)
    assert h.rows[0]["chk"] == 1

    h.selected_row = 5
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert h.mmon_warnings == 0 and h.rows[5]["chk"] == 0
    h.selected_row = 6
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert h.mmon_beep == 1
    h.selected_row = 7
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert h.mmon_peak == 2
    for row_idx, exp_hint in ((5, 0x5F2C), (6, 0x5F2D), (7, 0x5F2E), (8, 0x5F32)):
        h.selected_row = row_idx
        h.focused_widget = 0x0C826000 + row_idx * 0x10
        h.call(foc_va, menu_ptr, 0, 0, 0)
        assert h.last_hint_sid == exp_hint

    _verify_mmon_param_drilldown(h, menu_ptr)


def _verify_mmon_param_drilldown(h: MfdUiHarness, menu_ptr: int) -> None:
    q = h.qemu
    sel_va = read_u32(q, 0x098F12AC)
    foc_va = read_u32(q, 0x098F12B8)
    back_touch_va = read_u32(q, 0x098F1300)
    back_key_va = read_u32(q, 0x098F1330)
    h.selected_row = 8
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mmon_ctrl", (16, 0, 0)) in h.calls
    assert read_u32(q, MFD_UI_STATE_VA + 0x40) == 2
    assert [r["uid"] for r in h.rows] == [0x0100, 0x0101, 0x0102]
    assert [c[1][1] - 0x0C824000 for c in h.calls if c[0] == "set_txt"] == [
        0x5F38,
        0x5F39,
        0x5F3A,
    ]
    assert h.last_hint_sid == 0x5F34
    h.focused_widget = 0x0C826000
    h.call(foc_va, menu_ptr, 0, 0, 0)
    assert h.last_hint_sid == 0x5F34

    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mmon_ctrl", (18, 0, 0)) in h.calls
    assert read_u32(q, MFD_UI_STATE_VA + 0x40) == 3
    assert [r["uid"] for r in h.rows] == [
        0x0140,
        0x0141,
        0x0142,
        0x0143,
        0x0144,
        0x0145,
    ]
    assert [c[1][1] - 0x0C824000 for c in h.calls if c[0] == "set_txt"] == [
        0x5F5C,
        0x5F5D,
        0x5F5E,
        0x5F5F,
        0x5F60,
        0x5F61,
    ]
    assert h.last_hint_sid == 0x5F36
    h.focused_widget = 0x0C826000
    h.call(foc_va, menu_ptr, 0, 0, 0)
    assert h.last_hint_sid == 0x5F36
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + 0x40) == 3

    evt_va = 0x0C701900
    for expected_state in (2, 1):
        q.write_memory(evt_va, struct.pack("<5I", 0, 0, 0, 0, 0))
        h.call(back_key_va, menu_ptr, evt_va, 0, 0)
        assert read_u32(q, MFD_UI_STATE_VA + 0x40) == expected_state
        q.write_memory(evt_va, struct.pack("<5I", 0, 0, 0, 0, 2))
        h.call(back_key_va, menu_ptr, evt_va, 0, 0)
        assert read_u32(q, MFD_UI_STATE_VA + 0x40) == expected_state
    h.call(back_touch_va, menu_ptr, 0, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + 0x40) == 0


def _verify_mmon_peak_replay_keys(h: MfdUiHarness) -> None:
    q = h.qemu
    sw_va = read_u32(q, 0x0914C664)
    ev_close_va = read_u32(q, 0x09EFD1F0)
    write_u32(q, MFD_UI_STATE_VA + 0x08, 1)
    raw_va = 0x0C701940

    h.calls.clear()
    for state in (1, 1, 2):
        q.write_memory(
            raw_va,
            struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033)
            + struct.pack("<I", state),
        )
        assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert not any(c[0] == "mmon_ctrl" for c in h.calls)

    h.calls.clear()
    for state, exp_present in ((0, False), (2, True)):
        q.write_memory(
            raw_va,
            struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033)
            + struct.pack("<I", state),
        )
        assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
        assert (("mmon_ctrl", (14, 0, 0)) in h.calls) is exp_present

    write_u32(q, MFD_UI_STATE_VA + 0x28, 1)
    h.calls.clear()
    q.write_memory(
        raw_va,
        struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", 0),
    )
    assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert read_u32(q, MFD_UI_STATE_VA + 0x28) == 0
    q.write_memory(
        raw_va,
        struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", 2),
    )
    assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert ("mmon_ctrl", (14, 0, 0)) in h.calls

    h.calls.clear()
    for state in (0, 1, 1, 1, 2):
        q.write_memory(
            raw_va,
            struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x0102003F)
            + struct.pack("<I", state),
        )
        assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert h.calls.count(("mmon_ctrl", (15, 0, 0))) == 1
    assert ("mmon_ctrl", (14, 0, 0)) not in h.calls

    h.next_screen_id = 0x01A01025
    h.calls.clear()
    h.call(ev_close_va, 0x0C822000, 8, 0, 0)
    assert ("mmon_ctrl", (17, 0, 0)) in h.calls


def test_mfd_mon_picker_stage4_and_settings_9rows(ui_qemu: MfdUiHarness) -> None:
    """Verify MFD_MON integration in Picker (Stage 3/4/1) and Settings -> Other -> GT-R MFD (10 rows)."""
    h = ui_qemu
    h.reset()
    q = h.qemu

    q.write_memory(
        MMON_VA,
        struct.pack(
            "<8I", MMON_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MMON_CTRL, 0, 0
        ),
    )
    for cid, psid in ((2, 0x5102), (3, 0x5103), (44, 0x5144)):
        vm = struct.pack(
            "<BBBBHHiiiiHHHH", cid, 1, 3, 0, psid, 0, 0, 100, 0, 0, psid, 0, 0, 0
        )
        q.write_memory(HEAP_BUF_VA + 0x4640 + cid * 32, vm)

    assert h.call(h.hdr["install_va"], 0) == 0
    _verify_mmon_picker_stage4(h)
    _verify_mmon_settings_and_param_submenus(h)
    _verify_mmon_peak_replay_keys(h)


def _verify_map_plane_late_mdp_and_reload(
    h: MfdUiHarness, main_open_va: int, main_ev_close_va: int, post_swap_va: int
) -> None:
    q = h.qemu
    write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
    h.plane_visible = {4: 1, 5: 0}
    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert ("xgl_disp_layer", (4, 0)) in h.calls
    assert ("xgl_disp_layer", (5, 0)) not in h.calls
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.plane_visible[4] = 1
    h.calls.clear()
    h.call(post_swap_va)
    assert ("xgl_disp_layer", (4, 0)) in h.calls
    assert h.plane_visible[4] == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.next_screen_id = None
    h.calls.clear()
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x5

    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1
    assert h.plane_visible == {4: 0, 5: 0}

    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    write_u32(q, HMS_CUR_SCR_VA, 0x01A00FCE)
    h.calls.clear()
    h.call(post_swap_va)
    assert ("xgl_disp_layer", (4, 1)) in h.calls
    assert ("xgl_disp_layer", (5, 1)) not in h.calls
    assert h.plane_visible == {4: 1, 5: 0}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0

    write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert h.plane_visible[4] == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.calls.clear()
    h.call(h.hdr["restore_va"], 1)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible[4] == 0
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.call(h.hdr["install_va"], 1)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.calls.clear()
    h.call(h.hdr["restore_va"], 0)
    assert ("xgl_disp_layer", (4, 1)) in h.calls
    assert h.plane_visible[4] == 1
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0
    assert read_u32(q, 0x09EFD1F0) == STK_HOOK_VAS[21]
    assert read_u32(q, 0x08AE4B48) == STK_HOOK_VAS[22]


def _verify_map_plane_post_swap_gates(h: MfdUiHarness, post_swap_va: int) -> None:
    q = h.qemu
    write_u32(q, HMS_IN_SWITCH_VA, 1)
    write_u32(q, HMS_CUR_SCR_VA, 0x01A01025)
    h.calls.clear()
    h.call(post_swap_va)
    assert any(c[0] == "stk_hook_22" for c in h.calls)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x7

    write_u32(q, HMS_IN_SWITCH_VA, 0)
    write_u32(q, HMS_EFF_STATE_VA, 4)
    h.calls.clear()
    h.call(post_swap_va)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x7

    write_u32(q, HMS_EFF_STATE_VA, 0xFFFFFFFF)
    write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
    h.calls.clear()
    h.call(post_swap_va)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)

    write_u32(q, HMS_CUR_SCR_VA, 0x01A01025)
    h.calls.clear()
    h.call(post_swap_va)
    assert ("xgl_disp_layer", (4, 1)) in h.calls
    assert ("xgl_disp_layer", (5, 1)) in h.calls
    assert h.plane_visible == {4: 1, 5: 1}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0


def test_mfd_ui_map_plane_visibility_guard(ui_qemu: MfdUiHarness) -> None:
    """Verify DU map plane guard (Plane 4 main map & Plane 5 split map) across open, exit, VSync, and reload."""
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.plane_visible = {4: 1, 5: 1}
    h.call(h.hdr["install_va"], 0)

    main_open_va = read_u32(q, 0x09EFD1D8)
    main_ev_close_va = read_u32(q, 0x09EFD1F0)
    post_swap_va = read_u32(q, 0x08AE4B48)
    assert main_ev_close_va != STK_HOOK_VAS[21]
    assert post_swap_va != STK_HOOK_VAS[22]

    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert read_u32(q, MFD_ACTIVE_FLAG_VA) == 1
    assert h.plane_visible == {4: 0, 5: 0}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x3
    names = [c[0] for c in h.calls]
    assert names.index("set_mfd_active") < names.index("xgl_disp_layer")
    if "open_r" in names:
        assert names.index("set_mfd_active") < names.index("open_r")
    assert ("xgl_disp_layer", (4, 0)) in h.calls
    assert ("xgl_disp_layer", (5, 0)) in h.calls
    assert ("stk_hook_18", (0x0C822000, 4, 0, 0)) in h.calls

    h.next_screen_id = 0x01A02711
    h.calls.clear()
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    assert ("stk_hook_21", (0x0C822000, 8, 0, 0)) in h.calls
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x3

    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x3

    h.next_screen_id = 0x01A01025
    h.calls.clear()
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x7

    _verify_map_plane_post_swap_gates(h, post_swap_va)
    _verify_map_plane_late_mdp_and_reload(
        h, main_open_va, main_ev_close_va, post_swap_va
    )

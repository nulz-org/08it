"""QEMU SH-4 executable tests for MFD_UI plugin (ABI v2.0).

Covers:
  - Cold/warm install(0/1) & restore(0/1) (C3: Bank 2 1+2 preservation on USB hot-reload)
  - 3-Bank Page Multiplier + Number of Banks (1/2/3) + atomic A/B MFDBNK.A/B + legacy fallback
  - 3-Step Picker (r4 preservation, pb_ext_api direct action, Reset Accel Times RPC, deferred Reset Page)
  - Bank Focus Mode (C6: eat_rel_key survives _st_goto -> main_close/sheet_open, diagonals, bank_count==1)
  - Settings -> Other -> GT-R MFD (C7 CLOSE vs OPEN, C8 physical BACK press/release, C9 scroll=-1,
    C10 typed LOG_CMD_REQUEST_SYNC, 12 sysev gate, HELP 0x098F1318 unhooked, Number of Banks cycle)
"""

from __future__ import annotations

import shutil
import struct
from typing import Any
import zlib

import pytest

from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_BIN,
    MFD_UI_ABI_VERSION,
    MFD_UI_MAGIC,
    MFD_UI_STATE_SIZE,
    MFD_UI_STATE_VA,
    MFD_UI_VA,
    load_mfd_ui_blob,
    parse_mfd_ui_header,
)
from tools.mfd_abi import ABI
from tools.qemu_sh4_execution import (
    QemuProcess,
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    require_registers_preserved,
    seed_registers,
)

V6_RT_BASE = 0x0ECCD630
HEAP_BUF_VA = 0x0C600000
PB_STATE_VA = HEAP_BUF_VA + 0x4560
PB_EXT_API_VA = HEAP_BUF_VA + 0x5240
PERF_DIRTY_ALL_VA = HEAP_BUF_VA + 0x5384

CUR_SCENE_VA = 0x0A171788
EDIT_MODE_VA = 0x0A170CF8
EDITABLE_TBL_VA = 0x0A171B32
PAL_BASE_VA = 0x0C821DFC
WTBL_VA = 0x0C821DB0
UI_STR_BASE_VA = 0x09FE6A60
MFD_SHEET_PTR_VA = 0x09990EF4
DEV4_READY_VA = 0x0A170CE8
SAVED_OTHER_UID_VA = 0x0A01D2C4
NISMO_FLAG_VA = 0x0A171C44
CDC_STATE_VA = 0x09F83E40

MLOG_VA = int(ABI["slots"]["mfd_log_code"]["start_va"])
MLOG_MAGIC = int(ABI["plugins"]["mfd_log"]["magic"])
ECUC_VA = int(ABI["slots"]["ecu_ctrl_code"]["start_va"])
ECUC_MAGIC = int(ABI["plugins"]["ecu_ctrl"]["magic"])
MMON_VA = int(ABI["slots"]["mfd_mon_code"]["start_va"])
MMON_MAGIC = int(ABI["plugins"]["mfd_mon"]["magic"])

# Hook pointer table addresses (23 main hooks matching ui_hook_tbl + 12 sysev hooks)
HOOK_ADDRS = [
    0x09A815BC,  # 0: hdr_draw
    0x09EFD214,  # 1: sheet_open
    0x09EFD424,  # 2: main_msg
    0x09EFD1FC,  # 3: main_close
    0x09EFD9F4,  # 4: pkr_sel
    0x09EFDA18,  # 5: pkr_back_1
    0x09EFDA30,  # 6: pkr_back_2
    0x09EFDA48,  # 7: pkr_back_btn
    0x08338C30,  # 8: touch
    0x0914C664,  # 9: sw
    0x098F1294,  # 10: others_open
    0x098F12A0,  # 11: others_close
    0x098F12AC,  # 12: others_sel
    0x098F12B8,  # 13: others_focus
    0x098F12C4,  # 14: others_scroll
    0x098F12E8,  # 15: others_exit1003
    0x098F1300,  # 16: others_back_touch
    0x098F1330,  # 17: others_back_key
    0x09EFD1D8,  # 18: main_open (r5==4, before FUN_091e5730)
    0x09EFD544,  # 19: meter_read_ans (0x0053000B)
    0x091E8138,  # 20: restore_mtrinfo (replaces 0x091E703C)
    0x09EFD1F0,  # 21: main_ev_close (r5==8, arms deferred DU map plane restore)
    0x08AE4B48,  # 22: hmi_post_swap (0x08AE47C0 -> 0x08A9C370, restores after VSync)
]
SYSEV_ADDRS = [0x098F1348 + i * 0x18 for i in range(12)]
OTHERS_HELP_VA = 0x098F1318  # MUST NOT BE HOOKED!
HMS_CUR_SCR_VA = 0x0BDA0870
HMS_IN_SWITCH_VA = 0x09FE6870
HMS_EFF_STATE_VA = 0x09FE6850

# Stock hook stubs
STK_BASE = 0x091E0000
STK_HOOK_VAs = [0x091EF100 + i * 0x10 for i in range(23)]
STK_SYSEV_VA = 0x08B0358C
STK_OTHERS_HELP_VA = 0x08B034F0

# Stubs for APP.BIN / VxWorks / fake sibling plugin functions
STUB_CSYNC = 0x092E2E40
STUB_GETSCR = 0x08AAAA18
STUB_FINDW = 0x08A9A618
STUB_INVAL = 0x08A9A520
STUB_INVAL2 = 0x08A9A59C
STUB_SETSC = 0x091E66E8
STUB_GOTO = 0x08AAADA0
STUB_LDSTR = 0x08ADC248
STUB_FRSTR = 0x08ADC478
STUB_SETHDR = 0x08B11460
STUB_REDRAW = 0x08A9C760
STUB_SETSEL = 0x08ABC3E8
STUB_DELALL = 0x08AC7614
STUB_INSERT = 0x08A85C60
STUB_PNUM = 0x091E7754
STUB_EN1 = 0x08ABD1AC
STUB_EN2 = 0x08B114A4
STUB_GPROP = 0x08A9BA9C
STUB_GSZ = 0x08A982CC
STUB_GFOC = 0x08A99660
STUB_GFOC2 = 0x08A99680
STUB_SFOC = 0x08A99940
STUB_CFOC = 0x08A99CA0
STUB_GPRS = 0x08A958DC
STUB_SIDX = 0x08AC7724
STUB_SCID = 0x08AC8C30
STUB_GSC = 0x091E76C8
STUB_GSL = 0x091E76FC
STUB_CRC32 = 0x0905D4E0
STUB_OPEN = 0x0933F560
STUB_READ = 0x0933FA40
STUB_WRITE = 0x0933FAA0
STUB_CLOSE = 0x0933F940
STUB_MKDIR = 0x09354F80
STUB_BEEP = 0x08A83BA8
STUB_CDC = 0x084EF81C
STUB_GLSW = 0x091E9148
STUB_SLSW = 0x091E9134
STUB_SNISMO = 0x091E9170
STUB_ENW = 0x08A993AC
STUB_STMR = 0x091E7E88
STUB_GTCK = 0x09370340
STUB_GHNT = 0x091ED6C0
STUB_SHNT_BANNER = 0x091E67C4
STUB_SAVE_CFG = 0x091E6FD4
STUB_NEWM = 0x08ACB8B0
STUB_ADDROW = 0x08AC72E8
STUB_GETLBL = 0x08ACC974
STUB_SETTXT = 0x08AE2500
STUB_SETM = 0x08AC9914
STUB_GETM = 0x08AC9A3C
STUB_DELM = 0x08ACB910
STUB_SETUID = 0x08AC7AB4
STUB_SETCHK = 0x08AC7CE8
STUB_GETROW = 0x08AC6E74
STUB_BRC = 0x08B0E898
STUB_SHNT = 0x08B154A8
STUB_FPOS = 0x08ABED84
STUB_FIDX = 0x08ABEF9C
STUB_STK_FOC = 0x08B034C4
STUB_SET_MFD_ACT = 0x08A66694
STUB_DU_ISVIS = 0x080B6808
STUB_XGL_DISPL = 0x08022308
STUB_GET_NEXT_SCR = 0x08AAAB08
MFD_ACTIVE_FLAG_VA = 0x09FE5CEC

# Fake pb_ext_api targets & sibling plugin ctrl_cmd handlers
STUB_EXT_SAVE_MFDLAY = 0x0C700100
STUB_EXT_PKR_ACTION = 0x0C700120
STUB_EXT_BOOT_LOAD = 0x0C700140
STUB_MLOG_CTRL = 0x0C700200
STUB_ECUC_CTRL = 0x0C700220
STUB_MMON_CTRL = 0x0C700240

FAKE_STATUS_STR_VA = 0x0C700400

# UI_STATE offsets (matching patches/app-mfd-ui.s lines 56-82)
OFF_INSTALLED = 0x04
OFF_ACTIVE_BANK = 0x10
OFF_B0_SEEDED = 0x14
OFF_BNK_BOOT_DONE = 0x18
OFF_BANK_COUNT = 0x1C
OFF_BNK_SEQ = 0x20
OFF_BFOC_ACTIVE = 0x28
OFF_BFOC_IDX = 0x2C
OFF_BFOC_PREV_W = 0x30
OFF_EAT_REL_KEY = 0x34
OFF_MAP_PLANES_HIDDEN = 0x38
OFF_INVAL_HDR = 0x3C
OFF_SUB_OPEN = 0x40
OFF_OTHERS_MENU = 0x44
OFF_EAT_BACK_REL = 0x48
OFF_AUTO_USB = 0x4C
OFF_USB_BOOT_DONE = 0x50
OFF_FOOTER_REFR = 0x58
OFF_SAVED_HOOKS = 0x60
OFF_BANK_COUNT_STR = 0xC0
OFF_BANK_STORE = 0x800  # Bank 0 @ 0x0A009D00, Bank 1 @ 0x0A009F80 (+0xA80), Bank 2 @ 0x0A00A200 (+0xD00)

HEAP_SLOT_VIEW_VA = HEAP_BUF_VA + 0x5D00
HEAP_LAYOUT_KIND_VA = HEAP_BUF_VA + 0x5D70
HEAP_HDD_LOADED_VA = HEAP_BUF_VA + 0x5D80
HEAP_CUSTOM_TITLES_VA = HEAP_BUF_VA + 0x5DA0
HEAP_DEFAULT_TITLES_VA = HEAP_BUF_VA + 0x5EE0
SCR_OBJ_VA = 0x0C823000


def _read_u32(qemu: QemuProcess, va: int) -> int:
    return struct.unpack("<I", qemu.read_memory(va, 4))[0]


def _read_u16(qemu: QemuProcess, va: int) -> int:
    return struct.unpack("<H", qemu.read_memory(va, 2))[0]


def _write_u32(qemu: QemuProcess, va: int, val: int) -> None:
    qemu.write_memory(va, struct.pack("<I", val & 0xFFFFFFFF))


def _write_u16(qemu: QemuProcess, va: int, val: int) -> None:
    qemu.write_memory(va, struct.pack("<H", val & 0xFFFF))


def _read_cstr(qemu: QemuProcess, va: int, maxlen: int = 128) -> str:
    raw = qemu.read_memory(va, maxlen)
    end = raw.find(b"\x00")
    return (raw[:end] if end >= 0 else raw).decode("ascii", errors="replace")


def _build_bank_slot(
    pal_cids: dict[int, int],
    slot_views: bytes | None = None,
    layout_kind: bytes | None = None,
    custom_titles: bytes | None = None,
    tail_meta: bytes = b"",
) -> bytes:
    # 308 B PAL (77 x u32) + 77 B slot_view + 11 B layout_kind + 220 B custom_titles + 24 B tail = 640 B
    pal = [0] * 77
    for idx, cid in pal_cids.items():
        pal[idx] = cid
    sv = slot_views if slot_views is not None else bytes(77)
    lk = layout_kind if layout_kind is not None else bytes(11)
    ct = custom_titles if custom_titles is not None else bytes(220)
    assert len(sv) == 77 and len(lk) == 11 and len(ct) == 220
    tail = bytearray(24)
    # payload+0x270 = bank1 + 0x270 = tail[8] (since 308+77+11+220 = 616 = 0x268; 0x270 - 0x268 = 8)
    for i, b in enumerate(tail_meta):
        tail[8 + i] = b
    out = struct.pack("<77I", *pal) + sv + lk + ct + bytes(tail)
    assert len(out) == 640
    return out


def _build_mfdbnk_v2(
    seq: int,
    bank1: bytes,
    bank2: bytes,
    corrupt_crc: bool = False,
) -> bytes:
    assert len(bank1) == 640 and len(bank2) == 640
    # CRC covers bytes 0x0C..0x510 (seq_num + 2x640 B = 1284 B), magic = "MFDB" (0x4244464D)
    body = struct.pack("<I", seq) + bank1 + bank2
    crc = zlib.crc32(body) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xDEADBEEF
    hdr = struct.pack("<III", 0x4244464D, 2, crc)
    return hdr + body


def _build_mfdbnk_v1_legacy(
    bank1: bytes,
    bank2: bytes,
    active_bank: int = 2,
) -> bytes:
    assert len(bank1) == 640 and len(bank2) == 640
    body = struct.pack("<I", active_bank) + bank1 + bank2
    crc = zlib.crc32(body) & 0xFFFFFFFF
    hdr = struct.pack("<III", 0x4244464D, 1, crc)
    return hdr + body


class MfdUiHarness:
    """QEMU SH-4 harness for MFD_UI with realistic stub dispatch and call logging."""

    def __init__(self, qemu: QemuProcess, blob: bytes) -> None:
        self.qemu = qemu
        self.blob = blob
        self.hdr = parse_mfd_ui_header(blob)
        self.calls: list[tuple[str, tuple[int, ...]]] = []
        self.files: dict[str, bytearray] = {}
        self.open_fds: dict[int, tuple[str, int, int]] = {}
        self.next_fd = 10
        self.mkdirs: list[str] = []
        self.rows: list[dict[str, Any]] = []
        self.selected_row = 0
        self.focused_widget = 0x0C821010
        self.cur_scene = 1
        self.cur_slot = 0
        self.lap_log_sw = 0
        self.mlog_accel_mode = 1
        self.mlog_usb_auto = 1
        self.mlog_cfg_flags = 0x11  # bit4=loaded, bit0=auto_usb_serial
        self.ecuc_enabled = 1
        self.goto_fires_lifecycle = False
        self.clobber_r4_in_gsl = False
        self.pkr_ctx_items: list[tuple[int, int]] = []
        self.last_refresh_scroll: int | None = None
        self.last_hint_sid: int | None = None
        self.last_focus_w: int | None = None
        self.plane_visible: dict[int, int] = {4: 1, 5: 0}
        self.next_screen_id: int | None = 0x01A00FCE
        self._bp_handlers: dict[int, Any] = {}
        self._bps_installed = False

    def install_breakpoints(self) -> None:
        if self._bps_installed:
            return
        self.qemu.insert_breakpoint(RETURN_SENTINEL)
        for va in self._bp_handlers:
            self.qemu.insert_breakpoint(va)
        self._bps_installed = True

    def reset(self) -> None:
        self.calls.clear()
        self.files.clear()
        self.open_fds.clear()
        self.next_fd = 10
        self.mkdirs.clear()
        self.rows.clear()
        self.selected_row = 0
        self.focused_widget = 0x0C821010
        self.cur_scene = 1
        self.cur_slot = 0
        self.lap_log_sw = 0
        self.mlog_accel_mode = 1
        self.mlog_usb_auto = 1
        self.mlog_cfg_flags = 0x11
        self.ecuc_enabled = 1
        self.goto_fires_lifecycle = False
        self.clobber_r4_in_gsl = False
        self.pkr_ctx_items.clear()
        self.last_refresh_scroll = None
        self.last_hint_sid = None
        self.last_focus_w = None
        self.plane_visible = {4: 1, 5: 0}
        self.next_screen_id = 0x01A00FCE
        _write_u32(self.qemu, MFD_ACTIVE_FLAG_VA, 0)

        # Load MFD_UI binary and zero its BSS state
        self.qemu.write_memory(MFD_UI_VA, self.blob)
        self.qemu.write_memory(MFD_UI_STATE_VA, bytes(MFD_UI_STATE_SIZE))

        # Zero heap_buf (layouts + pb_state + pb_ext_api + perf_cache + slot_view/layout_kind/titles)
        self.qemu.write_memory(HEAP_BUF_VA, bytes(0x6000))
        self.qemu.write_memory(V6_RT_BASE, bytes(0x40))
        _write_u32(self.qemu, V6_RT_BASE + 0x10, HEAP_BUF_VA)

        # Active screen object = MFD Main (0x01A02711)
        _write_u32(self.qemu, SCR_OBJ_VA, 0x01A02711)
        _write_u32(self.qemu, MFD_SHEET_PTR_VA, 0x01A02711)
        _write_u32(self.qemu, HMS_CUR_SCR_VA, 0x01A02711)
        _write_u32(self.qemu, HMS_IN_SWITCH_VA, 0)
        _write_u32(self.qemu, HMS_EFF_STATE_VA, 0xFFFFFFFF)

        # Populate pb_ext_api (+0x5240): save_mfdlay, pkr_action, boot_load
        _write_u32(self.qemu, PB_EXT_API_VA + 0x00, STUB_EXT_SAVE_MFDLAY)
        _write_u32(self.qemu, PB_EXT_API_VA + 0x04, STUB_EXT_PKR_ACTION)
        _write_u32(self.qemu, PB_EXT_API_VA + 0x0C, STUB_EXT_BOOT_LOAD)
        self.ext_boot_load_mode = "already"  # "already" | "hdd" | "confirmed_def" | "provisional"
        self.mmon_boot_load_rc = 3
        self.nismo_mode = 0
        self.now_tick = 12345
        _write_u16(self.qemu, 0x0A170CE4, 50)
        _write_u32(self.qemu, 0x0A170CEC, 99)
        _write_u32(self.qemu, 0x0A170CF0, 0)
        _write_u32(self.qemu, 0x0A171784, 0)
        _write_u32(self.qemu, 0x09990EF8, 0x01A02712)
        _write_u32(self.qemu, 0x09990EFC, 0x01A02713)
        _write_u32(self.qemu, 0x09990F00, 0x01A02714)

        # Fake sibling plugin headers for MFD_LOG and ECU_CTRL
        self.qemu.write_memory(
            MLOG_VA,
            struct.pack("<8I", MLOG_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MLOG_CTRL, 0, 0),
        )
        self.qemu.write_memory(
            ECUC_VA,
            struct.pack("<8I", ECUC_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_ECUC_CTRL, 0, 0),
        )
        # Clear MFD_MON header by default (existing tests run without MFD_MON; new test mounts it explicitly)
        self.qemu.write_memory(MMON_VA, bytes(32))
        self.mmon_warnings = 1
        self.mmon_beep = 0
        self.mmon_peak = 1
        self.mmon_tbl0: list[int] = [2, 3]
        self.qemu.write_memory(FAKE_STATUS_STR_VA, b"Log: OK (5 files)\x00")

        # Seed stock hooks & HELP (unhooked sentinel)
        for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAs):
            _write_u32(self.qemu, addr, stk)
        for addr in SYSEV_ADDRS:
            _write_u32(self.qemu, addr, STK_SYSEV_VA)
        _write_u32(self.qemu, OTHERS_HELP_VA, STK_OTHERS_HELP_VA)

        # Seed stock globals (real 11x16 B editable table & 12 B stride WTBL)
        _write_u32(self.qemu, CUR_SCENE_VA, 1)
        _write_u32(self.qemu, EDIT_MODE_VA, 0)
        ed_rows = b"".join(struct.pack("<8H", sc, 1, 0, 0, 1, 0, 0, 1) for sc in range(1, 12))
        self.qemu.write_memory(EDITABLE_TBL_VA, ed_rows)
        self.qemu.write_memory(PAL_BASE_VA, bytes(64 * 4))
        for s in range(7):
            _write_u32(self.qemu, WTBL_VA + s * 12, 0x0C821010 + s * 0x10)
        _write_u32(self.qemu, DEV4_READY_VA, 1)
        _write_u16(self.qemu, SAVED_OTHER_UID_VA, 0x00F4)
        _write_u32(self.qemu, NISMO_FLAG_VA, 0)
        _write_u32(self.qemu, CDC_STATE_VA, 0)

        # Seed Bank 0 default layout in PAL & heap_buf
        # Page 1: 6-up (layout_kind=0), slot 0 = cid 2; hdd_loaded = 1
        _write_u32(self.qemu, PAL_BASE_VA, 2)
        self.qemu.write_memory(HEAP_LAYOUT_KIND_VA, bytes([0] * 11))
        self.qemu.write_memory(HEAP_HDD_LOADED_VA, b"\x01")
        # Default title pointers (11 valid ASCII pointers)
        for i in range(11):
            _write_u32(self.qemu, HEAP_DEFAULT_TITLES_VA + i * 4, FAKE_STATUS_STR_VA)
        # Seed picker template @ 0x09990D70 (20 B zeroed)
        self.qemu.write_memory(0x09990D70, bytes(20))

        # Clear UI_STR slots 0x5F01..0x5F1E
        for sid in range(0x5F01, 0x5F1F):
            _write_u32(self.qemu, UI_STR_BASE_VA + sid * 4, 0)

        self._install_stubs()
        self.install_breakpoints()

    def _install_stubs(self) -> None:
        self._bp_handlers.clear()
        rts_nop = struct.pack("<HH", 0x000B, 0x0009)

        def reg(va: int, fn: Any) -> None:
            self.qemu.write_memory(va, rts_nop)
            self._bp_handlers[va] = fn

        for i, va in enumerate(STK_HOOK_VAs):
            reg(va, lambda q, r, idx=i: self._rec(f"stk_hook_{idx}", r[4], r[5], r[6], r[7]))

        reg(STUB_CSYNC, lambda q, r: 0)
        reg(STK_SYSEV_VA, lambda q, r: self._rec("stk_sysev", r[4], r[5]))
        reg(STUB_STK_FOC, lambda q, r: self._rec("stk_other_foc", r[4], r[5]))
        reg(STUB_BEEP, lambda q, r: self._rec("beep"))
        reg(STUB_CDC, lambda q, r: self._rec("cdc_start", r[4]))
        reg(STUB_INVAL, lambda q, r: self._rec("inval", r[4]))
        reg(STUB_INVAL2, lambda q, r: self._rec("inval2", r[4]))
        reg(STUB_REDRAW, lambda q, r: self._rec("redraw", r[4], r[5]))
        reg(STUB_SETHDR, lambda q, r: self._rec("set_hdr", r[4], r[5]))
        reg(STUB_EN1, lambda q, r: self._rec("en1", r[4], r[5]))
        reg(STUB_EN2, lambda q, r: self._rec("en2", r[4], r[5]))
        reg(STUB_GETSCR, lambda q, r: 0x0C823000)
        reg(STUB_FINDW, lambda q, r: 0x0C823100)
        reg(STUB_SETSC, lambda q, r: self._rec("set_scene", r[4]))
        reg(STUB_LDSTR, lambda q, r: 0x0C824000 + (r[4] & 0xFFFF))
        reg(STUB_FRSTR, lambda q, r: self._rec("free_str", r[4]))
        reg(STUB_PNUM, lambda q, r: 6)
        reg(STUB_GPROP, lambda q, r: self._rec("gprop", r[4], r[5]))
        reg(STUB_GSZ, lambda q, r: self._rec("gsz", r[4], r[5]))
        reg(STUB_GFOC, lambda q, r: self.focused_widget)
        reg(STUB_GFOC2, lambda q, r: self.focused_widget)
        reg(STUB_SFOC, self._stub_sfoc)
        reg(STUB_CFOC, lambda q, r: self._rec("clear_foc", r[4]))
        reg(STUB_GPRS, lambda q, r: 0)
        reg(STUB_GSC, lambda q, r: self.cur_scene)
        reg(STUB_GSL, self._stub_gsl)
        reg(STUB_CRC32, self._stub_crc32)
        reg(STUB_OPEN, self._stub_open)
        reg(STUB_READ, self._stub_read)
        reg(STUB_WRITE, self._stub_write)
        reg(STUB_CLOSE, self._stub_close)
        reg(STUB_MKDIR, self._stub_mkdir)
        reg(STUB_GOTO, self._stub_goto)
        reg(STUB_GLSW, lambda q, r: self.lap_log_sw)
        reg(STUB_SLSW, self._stub_slsw)
        reg(STUB_SNISMO, self._stub_snismo)
        reg(STUB_ENW, lambda q, r: self._rec("en_widget", r[4], r[5]))
        reg(STUB_STMR, lambda q, r: self._rec("start_timer", r[4], r[5]))
        reg(STUB_GTCK, lambda q, r: self.now_tick)
        reg(STUB_GHNT, lambda q, r: 0)
        reg(STUB_SHNT_BANNER, lambda q, r: self._rec("hint_banner", r[4]))
        reg(STUB_SAVE_CFG, lambda q, r: self._rec("save_cfg"))
        reg(STUB_SETSEL, self._stub_setsel)
        reg(STUB_DELALL, self._stub_delall)
        reg(STUB_INSERT, self._stub_insert)
        reg(STUB_SIDX, lambda q, r: self.selected_row)
        reg(STUB_SCID, self._stub_scid)
        reg(STUB_NEWM, lambda q, r: 0x0C825000 + len(self.rows) * 0x10)
        reg(STUB_ADDROW, self._stub_addrow)
        reg(STUB_GETLBL, lambda q, r: (r[4] + 4) if r[4] else 0)
        reg(STUB_SETTXT, self._stub_settxt)
        reg(STUB_SETM, lambda q, r: self._rec("set_mitem", r[4], r[5], r[6]))
        reg(STUB_GETM, self._stub_getm)
        reg(STUB_DELM, lambda q, r: self._rec("del_mitem", r[4]))
        reg(STUB_SETUID, self._stub_setuid)
        reg(STUB_SETCHK, self._stub_setchk)
        reg(STUB_GETROW, lambda q, r: 0x0C826000 + r[5] * 0x10)
        reg(STUB_BRC, lambda q, r: self._rec("breadcrumb", r[4], r[5], r[6]))
        reg(STUB_SHNT, self._stub_shnt)
        reg(STUB_FPOS, lambda q, r: 0)
        reg(STUB_FIDX, lambda q, r: self.selected_row)
        reg(STUB_SET_MFD_ACT, self._stub_set_mfd_active)
        reg(STUB_DU_ISVIS, lambda q, r: self.plane_visible.get(r[4], 0))
        reg(STUB_XGL_DISPL, self._stub_xgl_disp_layer)
        reg(STUB_GET_NEXT_SCR, self._stub_get_next_scr)

        reg(STUB_EXT_SAVE_MFDLAY, lambda q, r: self._rec("ext_save_mfdlay"))
        reg(STUB_EXT_PKR_ACTION, lambda q, r: self._rec("ext_pkr_action", r[4], r[5]))
        reg(STUB_EXT_BOOT_LOAD, self._stub_ext_boot_load)
        reg(STUB_MLOG_CTRL, self._stub_mlog_ctrl)
        reg(STUB_ECUC_CTRL, self._stub_ecuc_ctrl)
        reg(STUB_MMON_CTRL, self._stub_mmon_ctrl)

    def _rec(self, name: str, *args: int) -> int:
        self.calls.append((name, args))
        return 0

    def _stub_sfoc(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.focused_widget = r[4]
        self.last_focus_w = r[4]
        self.calls.append(("set_foc", (r[4],)))
        return 0

    def _stub_gsl(self, q: QemuProcess, r: dict[int, int]) -> int:
        if self.clobber_r4_in_gsl:
            q.write_register(4, 0xDEADBEEF)
        return self.cur_slot

    def _stub_crc32(self, q: QemuProcess, r: dict[int, int]) -> int:
        # 0x0905D4E0(init_crc=r4, buf=r5, len=r6)
        data = q.read_memory(r[5], r[6])
        return zlib.crc32(data, r[4]) & 0xFFFFFFFF

    def _stub_mkdir(self, q: QemuProcess, r: dict[int, int]) -> int:
        p = _read_cstr(q, r[4])
        self.mkdirs.append(p)
        self.calls.append(("mkdir", ()))
        return 0

    def _stub_open(self, q: QemuProcess, r: dict[int, int]) -> int:
        path = _read_cstr(q, r[4])
        flags = r[5]
        if flags & 0x0200:  # O_CREAT
            self.files[path] = bytearray()
            fd = self.next_fd
            self.next_fd += 1
            self.open_fds[fd] = (path, 0, flags)
            self.calls.append(("open_w", (fd,)))
            return fd
        if path not in self.files:
            self.calls.append(("open_r", (0,)))
            return 0xFFFFFFFF
        fd = self.next_fd
        self.next_fd += 1
        self.open_fds[fd] = (path, 0, flags)
        self.calls.append(("open_r", (fd,)))
        return fd

    def _stub_read(self, q: QemuProcess, r: dict[int, int]) -> int:
        fd, buf, count = r[4], r[5], r[6]
        if fd not in self.open_fds:
            return 0xFFFFFFFF
        path, pos, flags = self.open_fds[fd]
        data = bytes(self.files[path][pos : pos + count])
        q.write_memory(buf, data)
        self.open_fds[fd] = (path, pos + len(data), flags)
        return len(data)

    def _stub_write(self, q: QemuProcess, r: dict[int, int]) -> int:
        fd, buf, count = r[4], r[5], r[6]
        if fd not in self.open_fds:
            return 0xFFFFFFFF
        path, pos, flags = self.open_fds[fd]
        data = q.read_memory(buf, count)
        self.files[path].extend(data)
        self.open_fds[fd] = (path, pos + len(data), flags)
        return len(data)

    def _stub_close(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.open_fds.pop(r[4], None)
        return 0

    def _stub_slsw(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.lap_log_sw = r[4] & 1
        self.calls.append(("set_lap_log_sw", (self.lap_log_sw,)))
        return 0

    def _stub_setsel(self, q: QemuProcess, r: dict[int, int]) -> int:
        # r5 signed 32-bit
        idx = r[5] - 0x100000000 if r[5] >= 0x80000000 else r[5]
        self.last_refresh_scroll = idx
        self.calls.append(("refresh_list", (r[4], idx)))
        return 0

    def _stub_delall(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.rows.clear()
        self.pkr_ctx_items.clear()
        self.calls.append(("delall", (r[4],)))
        return 0

    def _stub_insert(self, q: QemuProcess, r: dict[int, int]) -> int:
        # 0x08A85C60(menu=r4, items_ptr=r5, count=r6): each item is 20 B {u32 uid, u32 sid, ...}
        menu, ptr, count = r[4], r[5], r[6]
        raw = q.read_memory(ptr, count * 20)
        for i in range(count):
            # In 08IT 20-byte picker item: +0x00 = uid (or +0x04/+0x08? check actual struct!)
            w0, w1, w2, w3, w4 = struct.unpack_from("<5I", raw, i * 20)
            self.pkr_ctx_items.append((w0, w1))
            self.calls.append(("pkr_insert", (menu, i, w0, w1, w2)))
        return 0

    def _stub_addrow(self, q: QemuProcess, r: dict[int, int]) -> int:
        idx = len(self.rows)
        self.rows.append({"idx": idx, "mitem": 0x0C825000 + idx * 0x10, "uid": -1, "chk": 0, "txt": 0})
        return idx

    def _stub_getm(self, q: QemuProcess, r: dict[int, int]) -> int:
        idx = r[5]
        if 0 <= idx < len(self.rows):
            return self.rows[idx]["mitem"]
        return 0

    def _stub_settxt(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.calls.append(("set_txt", (r[4], r[5])))
        return 0

    def _stub_setuid(self, q: QemuProcess, r: dict[int, int]) -> int:
        idx, uid = r[5], r[6] & 0xFFFF
        if 0 <= idx < len(self.rows):
            self.rows[idx]["uid"] = uid
        return 0

    def _stub_setchk(self, q: QemuProcess, r: dict[int, int]) -> int:
        idx, val = r[5], r[6] & 1
        if 0 <= idx < len(self.rows):
            self.rows[idx]["chk"] = val
        self.calls.append(("set_chk", (idx, val)))
        return 0

    def _stub_scid(self, q: QemuProcess, r: dict[int, int]) -> int:
        idx = r[5]
        if 0 <= idx < len(self.rows):
            return self.rows[idx]["uid"]
        return 0

    def _stub_shnt(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.last_hint_sid = r[4] & 0xFFFF
        self.calls.append(("show_hint", (self.last_hint_sid,)))
        return 0

    def _stub_set_mfd_active(self, q: QemuProcess, r: dict[int, int]) -> int:
        _write_u32(q, MFD_ACTIVE_FLAG_VA, 1)
        self.calls.append(("set_mfd_active", ()))
        return 0

    def _stub_xgl_disp_layer(self, q: QemuProcess, r: dict[int, int]) -> int:
        plane, vis = r[4], r[5]
        self.plane_visible[plane] = vis
        self.calls.append(("xgl_disp_layer", (plane, vis)))
        return 0

    def _stub_get_next_scr(self, q: QemuProcess, r: dict[int, int]) -> int:
        if self.next_screen_id is None:
            return 0
        # Real 0x08AAAB08 copies 12 bytes (0x0C) from 0x0BDA0888 via memcpy!
        # Writing non-zero sentinel words at +4 and +8 catches any stack under-allocation.
        q.write_memory(r[4], struct.pack("<3I", self.next_screen_id, 0xCAFEBABE, 0xDEADBEEF))
        return 1

    def _stub_mlog_ctrl(self, q: QemuProcess, r: dict[int, int]) -> int:
        cmd, arg0, arg1 = r[4], r[5], r[6]
        self.calls.append(("mlog_ctrl", (cmd, arg0, arg1)))
        if cmd == 1:
            return self.mlog_accel_mode
        if cmd == 2:
            self.mlog_accel_mode = arg0 & 1
            return self.mlog_accel_mode
        if cmd == 3:
            return 1
        if cmd == 4:
            return self.mlog_usb_auto
        if cmd == 5:
            self.mlog_usb_auto = arg0 & 1
            return self.mlog_usb_auto
        if cmd == 6:
            return 1
        if cmd == 7:
            return FAKE_STATUS_STR_VA
        if cmd == 9:
            return self.mlog_cfg_flags
        if cmd == 10:
            if arg0 == 0:
                self.mlog_cfg_flags = (self.mlog_cfg_flags & ~1) | (arg1 & 1)
            elif arg0 == 2:
                self.mlog_cfg_flags = (self.mlog_cfg_flags & ~0x60) | 0x20 | ((arg1 & 1) << 6)
            return 0
        return 0

    def _stub_ecuc_ctrl(self, q: QemuProcess, r: dict[int, int]) -> int:
        cmd, arg0 = r[4], r[5]
        self.calls.append(("ecuc_ctrl", (cmd, arg0)))
        if cmd == 1:
            return self.ecuc_enabled
        if cmd == 2:
            self.ecuc_enabled = arg0 & 1
            return self.ecuc_enabled
        return 0

    def _stub_mmon_ctrl(self, q: QemuProcess, r: dict[int, int]) -> int:
        cmd, arg0, arg1 = r[4], r[5], r[6]
        self.calls.append(("mmon_ctrl", (cmd, arg0, arg1)))
        if cmd == 1:
            return self.mmon_warnings
        if cmd == 2:
            self.mmon_warnings = 1 if arg0 else 0
            return self.mmon_warnings
        if cmd == 3:
            return self.mmon_beep
        if cmd == 4:
            self.mmon_beep = arg0 % 3
            return self.mmon_beep
        if cmd == 5:
            return self.mmon_peak
        if cmd == 6:
            self.mmon_peak = arg0 % 3
            return self.mmon_peak
        if cmd == 7:
            return 1 if arg1 in self.mmon_tbl0 else 0
        if cmd == 8:
            if arg1 in self.mmon_tbl0:
                self.mmon_tbl0.remove(arg1)
                return 0
            if len(self.mmon_tbl0) >= 6:
                return 0xFFFFFFFF
            self.mmon_tbl0.append(arg1)
            return 1
        if cmd == 9:
            return len(self.mmon_tbl0)
        if cmd == 13:
            return self.mmon_boot_load_rc
        if cmd == 16:
            return 3
        if cmd == 18:
            return 6
        return 0

    def _stub_snismo(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.nismo_mode = r[4]
        self.calls.append(("set_nismo", (r[4],)))
        return 0

    def _stub_ext_boot_load(self, q: QemuProcess, r: dict[int, int]) -> int:
        dev4_conf = r[4]
        self.calls.append(("ext_boot_load", (dev4_conf,)))
        if self.ext_boot_load_mode == "already":
            return 3
        if self.ext_boot_load_mode == "hdd":
            _write_u32(q, PAL_BASE_VA, 7)  # Bank 1 Page 1 cid=7 from MFDLAY.A/B
            q.write_memory(HEAP_HDD_LOADED_VA, b"\x01")
            self.ext_boot_load_mode = "already"
            return 1
        if self.ext_boot_load_mode == "confirmed_def":
            _write_u32(q, PAL_BASE_VA, 4)  # TOML page_defs default
            if dev4_conf or _read_u32(q, DEV4_READY_VA) == 1:
                q.write_memory(HEAP_HDD_LOADED_VA, b"\x01")
                self.ext_boot_load_mode = "already"
                return 2
            return 0
        # "provisional": /dev4 not mounted yet on frame 0
        _write_u32(q, PAL_BASE_VA, 4)
        return 0

    def _stub_goto(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.calls.append(("goto", (r[4], r[5])))
        # Simulate C6 real firmware lifecycle: _st_goto synchronously invokes main_close then sheet_open!
        if self.goto_fires_lifecycle:
            close_va = _read_u32(q, 0x09EFD1FC)
            open_va = _read_u32(q, 0x09EFD214)
            saved_regs = q.read_registers()
            self.call(close_va, 0x0C822000, 8, 0, 0, check_abi=False)
            self.call(open_va, 0x0C822000, 4, 0, 0, check_abi=False)
            for reg_id, val in enumerate(saved_regs):
                if reg_id != REGISTER_PC:
                    q.write_register(reg_id, val)
        return 0

    def call(
        self,
        entry_va: int,
        r4: int = 0,
        r5: int = 0,
        r6: int = 0,
        r7: int = 0,
        *,
        check_abi: bool = True,
    ) -> int:
        self.qemu.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        seed_registers(self.qemu, pc=entry_va)
        if not check_abi:
            sp = self.qemu.read_registers()[15]
            self.qemu.write_register(15, sp - 0x400)
        self.qemu.write_register(4, r4 & 0xFFFFFFFF)
        self.qemu.write_register(5, r5 & 0xFFFFFFFF)
        self.qemu.write_register(6, r6 & 0xFFFFFFFF)
        self.qemu.write_register(7, r7 & 0xFFFFFFFF)

        for _ in range(500):
            self.qemu.continue_execution()
            regs = self.qemu.read_registers()
            pc = regs[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                if check_abi:
                    require_registers_preserved(regs, special=False, scenario=f"call_0x{entry_va:08x}")
                return regs[0]
            if pc in self._bp_handlers:
                ret = self._bp_handlers[pc](self.qemu, regs) & 0xFFFFFFFF
                self.qemu.write_register(0, ret)
                self.qemu.write_register(REGISTER_PC, regs[REGISTER_PR])
            else:
                raise AssertionError(f"Unexpected stop at PC={pc:#010x}")
        raise AssertionError("Exceeded stub step limit")


@pytest.fixture(scope="module")
def ui_qemu() -> Any:
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_MFD_UI_BIN.is_file():
        pytest.skip(f"{DEFAULT_MFD_UI_BIN} not built")
    blob = load_mfd_ui_blob(DEFAULT_MFD_UI_BIN)
    with QemuProcess(qemu_bin) as (remote, _):
        yield MfdUiHarness(remote, blob)


def test_mfd_ui_install_warm_reload_and_restore(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu

    # Cold install (warm=0)
    assert h.call(h.hdr["install_va"], 0) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 0

    # All 18 main hooks + 12 sysev hooks replaced; HELP (0x098F1318) strictly UNHOOKED!
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAs):
        val = _read_u32(q, addr)
        assert MFD_UI_VA <= val < MFD_UI_VA + len(h.blob), f"Hook {addr:#x} not installed ({val:#x})"
        assert val != stk
    for addr in SYSEV_ADDRS:
        val = _read_u32(q, addr)
        assert MFD_UI_VA <= val < MFD_UI_VA + len(h.blob)
    assert _read_u32(q, OTHERS_HELP_VA) == STK_OTHERS_HELP_VA

    # pb_state ext callbacks registered; SIDs populated
    assert _read_u32(q, PB_STATE_VA + 0x24) != 0  # ext_save_fn
    assert _read_u32(q, PB_STATE_VA + 0x28) != 0  # ext_open_fn
    assert _read_u32(q, UI_STR_BASE_VA + 0x5F01 * 4) != 0
    assert _read_u32(q, UI_STR_BASE_VA + 0x5F1E * 4) != 0
    assert _read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 3"

    # Simulate Bank 2 active with 1+2 Page 1 layout (C3 warm reload invariant!)
    _write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1)
    _write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 2)
    _write_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE, 1)
    _write_u32(q, PB_STATE_VA + 0x30, 1)
    q.write_memory(MFD_UI_STATE_VA + OFF_BANK_STORE + 640 + 396, bytes([2] + [0] * 10))  # Bank 2 Page 1 = 1+2

    # Warm restore(1) -> Warm install(1): must preserve Bank 2, bank_count=2, bank_store & rewire all hooks!
    assert h.call(h.hdr["restore_va"], 1) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 0
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAs):
        assert _read_u32(q, addr) == stk

    assert h.call(h.hdr["install_va"], 1) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 2
    assert _read_u32(q, PB_STATE_VA + 0x30) == 1
    assert q.read_memory(MFD_UI_STATE_VA + OFF_BANK_STORE + 640 + 396, 1) == b"\x02"
    assert _read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 2"

    # Full restore(0): restores all 18 + 12 hooks, clears pb_state.ext_* & UI SIDs
    assert h.call(h.hdr["restore_va"], 0) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_INSTALLED) == 0
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAs):
        assert _read_u32(q, addr) == stk
    for addr in SYSEV_ADDRS:
        assert _read_u32(q, addr) == STK_SYSEV_VA
    assert _read_u32(q, PB_STATE_VA + 0x24) == 0
    assert _read_u32(q, PB_STATE_VA + 0x28) == 0
    assert _read_u32(q, UI_STR_BASE_VA + 0x5F01 * 4) == 0
    assert _read_u32(q, UI_STR_BASE_VA + 0x5F1E * 4) == 0


def test_mfd_ui_banks_ab_persistence_and_shrink(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)

    # Prepare MFDBNK.A (valid seq=1, active_bank=1, bank_count=3, Bank 2 Page 1 = 1+2 (0), cid=25, bad cid=99)
    # and MFDBNK.B (newer seq=2 but CORRUPT CRC -> must fall back cleanly to MFDBNK.A!)
    b1_ok = _build_bank_slot(
        pal_cids={0: 25, 1: 99},  # slot 1 cid=99 (>= 64) -> must sanitize to 1 (Blank)!
        layout_kind=bytes([0] + [1] * 10),  # Page 1 = 1+2 (0), Pages 2..G = 6Small (1)
        tail_meta=bytes([1, 3]),  # active_bank=1, bank_count=3
    )
    b2_ok = _build_bank_slot(
        pal_cids={0: 17},
        layout_kind=bytes([1] + [0] * 10),
    )

    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(_build_mfdbnk_v2(1, b1_ok, b2_ok))
    h.files["/dev4/USER/MFD/MTR/MFDBNK.B"] = bytearray(_build_mfdbnk_v2(2, b1_ok, b2_ok, corrupt_crc=True))

    # Trigger boot load via ui_main_open_hook (0x09EFD1D8)
    main_open_va = _read_u32(q, 0x09EFD1D8)
    h.call(main_open_va, 0x0C822000, 4, 0, 0)

    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_SEQ) == 1
    assert _read_u32(q, PB_STATE_VA + 0x30) == 1
    # Verify loaded Bank 2 into PAL & heap_buf AND sanitized bad pal cid=99 -> 1 (Blank)!
    assert _read_u32(q, PAL_BASE_VA + 0) == 25
    assert _read_u32(q, PAL_BASE_VA + 4) == 1
    assert q.read_memory(HEAP_LAYOUT_KIND_VA, 2) == b"\x00\x01"

    # Trigger deferred save via ctrl_cmd(4) -> writes MFDBNK.A (seq=2 even -> slot A) with valid CRC!
    h.calls.clear()
    h.call(h.hdr["ctrl_va"], 4, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_SEQ) == 2
    assert "/dev4/USER/MFD/MTR" in h.mkdirs
    saved_a = bytes(h.files["/dev4/USER/MFD/MTR/MFDBNK.A"])
    assert len(saved_a) == 1296
    magic, ver, crc, seq = struct.unpack_from("<4I", saved_a, 0)
    assert (magic, ver, seq) == (0x4244464D, 2, 2)
    assert crc == (zlib.crc32(saved_a[12:]) & 0xFFFFFFFF)

    # Shrink Number of Banks 3 -> 1 while on Bank 2: must force active_bank -> 0 and save!
    h.calls.clear()
    ret = h.call(h.hdr["ctrl_va"], 2, 1, 0)  # UI_CMD_SET_BANK_COUNT(1)
    assert ret == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 0
    assert _read_u32(q, PB_STATE_VA + 0x30) == 0
    assert _read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 1"
    # Bank 0 save must funnel through pb_ext_api.mfdm_save_mfdlay_fn and mark b0_seeded = 1!
    h.calls.clear()
    h.call(h.hdr["ctrl_va"], 4, 0, 0)
    assert any(c[0] == "ext_save_mfdlay" for c in h.calls)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_B0_SEEDED) == 1

    # Legacy MFDBNK.dat (v1) fallback test
    h.reset()
    h.call(h.hdr["install_va"], 0)
    h.files["/dev4/USER/MFD/MTR/MFDBNK.dat"] = bytearray(_build_mfdbnk_v1_legacy(b1_ok, b2_ok, active_bank=2))
    h.call(_read_u32(q, 0x09EFD1D8), 0x0C822000, 4, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 2
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert _read_u32(q, PAL_BASE_VA + 0) == 17


def test_mfd_ui_3step_picker_and_reset_accel(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    _write_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE, 1)

    # Set Page 1 Slot 1 (1-based) to cid=25 (Accel/Lap widget) and enable r4 clobber in 0x091E76FC!
    _write_u32(q, PAL_BASE_VA + 0, 25)
    h.cur_scene = 1
    h.cur_slot = 1  # 0x091E76FC returns 1-based slot (1..7)!
    h.clobber_r4_in_gsl = True
    h.mlog_accel_mode = 1

    # Open 3-Step Picker context menu via pb_state.ext_open_fn(r4=heap_buf, r5=pb_state)
    ext_open_va = _read_u32(q, PB_STATE_VA + 0x28)
    menu_ptr = 0x0C823100  # returned by STUB_FINDW
    sheet_p1_ptr = 0x0C823150
    _write_u32(q, PB_STATE_VA + 0x0C, menu_ptr)      # pb_state.list_w
    _write_u32(q, PB_STATE_VA + 0x14, sheet_p1_ptr)  # pb_state.sheet_p1
    h.calls.clear()
    h.call(ext_open_va, HEAP_BUF_VA, PB_STATE_VA, 0, 0)

    # Must have preserved menu_ptr, inserted 5 items including Reset Accel (0x0111), AND redrawn (sheet_p1, 3)!
    # [0x0110 Select Gauge, 0x0111 Reset Accel, 0x0102 Switch Layout, 0x0103 Rename Page, 0x0104 Reset Page]
    assert [uid for uid, _ in h.pkr_ctx_items] == [0x0110, 0x0111, 0x0102, 0x0103, 0x0104]
    assert _read_u32(q, PB_STATE_VA + 0x04) == 3  # picker_stage = 3 (Context Menu)
    assert ("redraw", (sheet_p1_ptr, 3)) in h.calls

    # Select 0x0102 (Change Layout): calls pb_ext_api.mfdm_pkr_action_fn(action_id=0x0102, 0) directly!
    pkr_list_va = _read_u32(q, 0x09EFD9F4)
    _write_u32(q, PB_STATE_VA + 0x04, 3)
    h.rows = [{"idx": 0, "mitem": 0, "uid": 0x0102, "chk": 0, "txt": 0}]
    h.selected_row = 0
    h.calls.clear()
    h.call(pkr_list_va, menu_ptr, 0, 0, 0)
    assert ("ext_pkr_action", (0x0102, 0)) in h.calls
    assert _read_u32(q, PB_STATE_VA + 0x04) == 3  # NOT corrupted!

    # Select 0x0111 (Reset Accel Times): calls MFD_LOG ctrl_cmd(3), resets picker_stage=0 & returns to MFD Main!
    h.rows = [{"idx": 0, "mitem": 0, "uid": 0x0111, "chk": 0, "txt": 0}]
    h.calls.clear()
    h.call(pkr_list_va, menu_ptr, 0, 0, 0)
    assert ("mlog_ctrl", (3, 0, 0)) in h.calls
    assert _read_u32(q, PB_STATE_VA + 0x04) == 0
    assert ("goto", (0x01A02711, 1)) in h.calls

    # Select 0x0104 (Reset Page) on Bank 2: defers 0x091E66E8 via footer_refresh_pend until ui_sheet_open_hook!
    _write_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK, 1)
    _write_u32(q, PB_STATE_VA + 0x04, 3)
    h.rows = [{"idx": 0, "mitem": 0, "uid": 0x0104, "chk": 0, "txt": 0}]
    h.calls.clear()
    h.call(pkr_list_va, menu_ptr, 0, 0, 0)
    assert not any(c[0] == "set_scene" for c in h.calls)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_FOOTER_REFR) == 1
    # Now ui_sheet_open_hook runs and executes deferred 0x091E66E8!
    h.call(_read_u32(q, 0x09EFD214), 0x0C822000, 4, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_FOOTER_REFR) == 0
    assert any(c[0] == "set_scene" for c in h.calls)


def test_mfd_ui_bank_focus_c6_and_diagonals(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    _write_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE, 1)
    _write_u32(q, MFD_UI_STATE_VA + 0x08, 1)  # mfd_main_on = 1
    h.goto_fires_lifecycle = True  # C6: _st_goto synchronously triggers main_close + sheet_open!

    sw_va = _read_u32(q, 0x0914C664)
    ev_va = 0x0C7F2100

    def send_sw(key_code: int, state: int, ev_id: int = 0x4A38) -> None:
        # ev_struct: +0x0A u16 ev_id, +0x0C u32 key_code, +0x10 u32 state (0=PUSH,1=REP,2=REL)
        pkt = bytearray(24)
        struct.pack_into("<H", pkt, 0x0A, ev_id)
        struct.pack_into("<II", pkt, 0x0C, key_code, state)
        q.write_memory(ev_va, bytes(pkt))
        h.call(sw_va, ev_va, 0, 0, 0)

    # Focused on Slot 0 (WTBL[0] = 0x0C821010) -> UP (0x01020200) PUSH enters Bank Focus Mode!
    h.focused_widget = 0x0C821010
    h.calls.clear()
    send_sw(0x01020200, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_PREV_W) == 0x0C821010

    # Paired UP release (state=2) swallowed cleanly while in Bank Focus Mode!
    h.calls.clear()
    send_sw(0x01020200, 2)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 1
    assert not any(c[0] == "stk_hook_9" for c in h.calls)

    # Diagonal UP+RIGHT (0x01020201) -> moves right to idx 1 cleanly (no leak!)
    h.calls.clear()
    send_sw(0x01020201, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_IDX) == 1
    assert not any(c[0] == "stk_hook_9" for c in h.calls)

    # ENTER (0x01020000) -> switches to Bank 2, fires _st_goto -> main_close -> sheet_open!
    # C6 CHECK: eat_rel_key MUST STILL BE 0x01020000 AFTER _st_goto completes!
    # A7 CHECK: ui_bank_switch sets heap_buf->perf_cache.dirty_all (+0x5384) = 1!
    _write_u32(q, HEAP_BUF_VA + 0x5384, 0)
    h.calls.clear()
    send_sw(0x01020000, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_EAT_REL_KEY) == 0x01020000
    assert _read_u32(q, HEAP_BUF_VA + 0x5384) == 1

    # Paired ENTER release (state=2) MUST be eaten (never forwarded to widget!)
    h.calls.clear()
    send_sw(0x01020000, 2)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_EAT_REL_KEY) == 0
    assert not any(c[0] == "stk_hook_9" for c in h.calls)

    # ctrl_cmd(5) (UI_CMD_CLEAR_BANK_FOCUS) clears bank_focus_active & queues header bar repaint!
    _write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 3)
    _write_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE, 1)
    _write_u32(q, MFD_UI_STATE_VA + 0x3C, 0)
    assert h.call(h.hdr["ctrl_va"], 5, 0, 0) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + 0x3C) == 1

    # When bank_count == 1, UP on slot 0 MUST NOT enter Bank Focus Mode!
    _write_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT, 1)
    h.focused_widget = 0x0C821010
    h.calls.clear()
    send_sw(0x01020200, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BFOC_ACTIVE) == 0
    assert any(c[0] == "stk_hook_9" for c in h.calls)


def test_mfd_ui_settings_other_c7_c8_c9_c10(ui_qemu: MfdUiHarness) -> None:
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.call(h.hdr["install_va"], 0)
    menu_ptr = 0x0C828000

    open_va = _read_u32(q, 0x098F1294)
    close_va = _read_u32(q, 0x098F12A0)
    sel_va = _read_u32(q, 0x098F12AC)
    back_key_va = _read_u32(q, 0x098F1330)
    sysev_va = _read_u32(q, SYSEV_ADDRS[0])

    # CRITICAL AUDIT FIX: Enter Settings -> Other -> GT-R MFD BEFORE MFD was ever opened (bnk_boot_done == 0)!
    # Persisted MFDBNK.A has bank_count=2 & custom Bank 2 Page 1 cid=56; opening submenu MUST boot MFDBNK.A first
    # (showing "Number of Banks: 2") and toggling Number of Banks MUST preserve custom Bank 2 (NEVER clobber with blanks!).
    b1_persisted = _build_bank_slot(pal_cids={0: 56}, layout_kind=bytes([0] + [1] * 10), tail_meta=bytes([0, 2]))
    b2_persisted = _build_bank_slot(pal_cids={0: 57}, layout_kind=bytes([1] * 11))
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(_build_mfdbnk_v2(4, b1_persisted, b2_persisted))

    # Open Settings -> Other: appends 2 rows (uid 0xF1 GT-R MFD, uid 0xF0 Auto USB Serial)
    h.call(open_va, menu_ptr, 4, 0, 0)
    assert [r["uid"] for r in h.rows] == [0x00F1, 0x00F0]
    assert h.last_refresh_scroll == -1

    # Select uid 0xF1 (Row 0): opens GT-R MFD submenu (6 items: 0xF2..0xF5, 0xF7, 0xF6)
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 2
    assert _read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 2"
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_STORE + 640) == 56  # Bank 2 preserved!
    assert [r["uid"] for r in h.rows] == [0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F7, 0x00F6]
    assert h.last_focus_w == 0x0C826000  # Row 0 explicitly focused
    assert h.last_hint_sid == 0x5F15     # Row 0 Help hint shown

    # All 12 system events MUST be gated while inside submenu!
    h.calls.clear()
    h.call(sysev_va, menu_ptr, 0, 0, 0)
    assert not any(c[0] == "stk_sysev" for c in h.calls)

    # ui_others_exit1003_hook MUST ignore non-0x1003 events (no beep, stay in submenu) & exit ONLY on 0x1003!
    exit1003_va = _read_u32(q, 0x098F12E8)
    ev_buf = 0x0C7F2000
    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0x1004, 0))
    h.calls.clear()
    h.call(exit1003_va, menu_ptr, ev_buf, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 1
    assert not any(c[0] == "beep" for c in h.calls)

    # C9 + C10: Select Row 5 (uid 0xF6 Status/Sync) -> calls MFD_LOG ctrl_cmd(6) and passes -1 to 0x08ABC3E8!
    h.selected_row = 5
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mlog_ctrl", (6, 0, 0)) in h.calls
    assert h.last_refresh_scroll == -1

    # Select Row 4 (uid 0xF7 Number of Banks): cycles 2 -> 3, writes MFDBNK.B (seq=5) WITH Bank 2 cid=56 intact!
    h.selected_row = 4
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BANK_COUNT) == 3
    assert _read_cstr(q, MFD_UI_STATE_VA + OFF_BANK_COUNT_STR) == "Number of Banks: 3"
    assert h.last_refresh_scroll == -1
    saved_b = bytes(h.files["/dev4/USER/MFD/MTR/MFDBNK.B"])
    assert struct.unpack_from("<I", saved_b, 12)[0] == 5  # seq=5
    assert struct.unpack_from("<I", saved_b, 16)[0] == 56  # Bank 2 Page 1 cid=56 NOT clobbered!

    # C8: Physical BACK push (r5[3]==0, r5[4]==0) exits submenu and arms eat_other_back_rel!
    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0, 0))  # push
    h.calls.clear()
    h.call(back_key_va, menu_ptr, ev_buf, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_EAT_BACK_REL) == 1
    assert [r["uid"] for r in h.rows] == [0x00F1, 0x00F0]
    assert not any(c[0] == "stk_hook_17" for c in h.calls)

    # Paired BACK REPEAT (r5[4]==1): MUST be swallowed while KEEPING eat_other_back_rel == 1!
    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0, 1))
    h.calls.clear()
    h.call(back_key_va, menu_ptr, ev_buf, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_EAT_BACK_REL) == 1
    assert not any(c[0] == "stk_hook_17" for c in h.calls)

    # Paired BACK RELEASE (r5[4]==2): MUST be swallowed and DISARM eat_other_back_rel == 0!
    q.write_memory(ev_buf, struct.pack("<5I", 0, 0, 0, 0, 2))
    h.calls.clear()
    h.call(back_key_va, menu_ptr, ev_buf, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_EAT_BACK_REL) == 0
    assert not any(c[0] == "stk_hook_17" for c in h.calls)

    # C7: Close Settings -> Other from inside submenu: MUST NOT append rows & MUST sanitize 0x0A01D2C4 = 0!
    h.selected_row = 0
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 1
    _write_u16(q, SAVED_OTHER_UID_VA, 0x00F5)
    row_count_before = len(h.rows)
    h.calls.clear()
    h.call(close_va, menu_ptr, 8, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_SUB_OPEN) == 0
    assert _read_u16(q, SAVED_OTHER_UID_VA) == 0
    assert len(h.rows) == row_count_before
    assert any(c[0] == "stk_hook_11" for c in h.calls)


def test_unified_sync_cold_boot_zero_flash(ui_qemu: MfdUiHarness) -> None:
    """Verify unified HMI_menu sync cold boot: zero flash on normal & clean boot, exact single reload if /dev4 lagged."""
    h = ui_qemu
    q = h.qemu

    # --- Case 1: Normal cold boot (/dev4 mounted on frame 0, MFDLAY + MFDBNK Bank 2 + MFDMON exist) ---
    h.reset()
    q.write_memory(
        MMON_VA,
        struct.pack("<8I", MMON_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MMON_CTRL, 0, 0),
    )
    _write_u32(q, DEV4_READY_VA, 0)  # 0x0A170CE8 == 0 on cold boot!
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "hdd"
    h.mmon_boot_load_rc = 1
    b1 = _build_bank_slot({0: 42}, tail_meta=bytes([1, 3]))  # active_bank=1 (Bank 2), bank_count=3
    b2 = _build_bank_slot({0: 43})
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(_build_mfdbnk_v2(10, b1, b2))
    # Seed stale MTRINFO.dat in 0x0C829FD0 (old layout cid=21, scene=3, nismo=1, lapsw=1)
    mtr = bytearray(0x7C)
    struct.pack_into("<I", mtr, 0x00, 3)   # stale scene=3
    struct.pack_into("<I", mtr, 0x04, 21)  # stale cid=21 (STEERING)
    struct.pack_into("<II", mtr, 0x74, 1, 1)  # nismo=1, lap_log_sw=1
    q.write_memory(0x0C829FD0, bytes(mtr))

    assert h.call(h.hdr["install_va"], 0) == 0
    mopen_va = _read_u32(q, 0x09EFD1D8)
    mra_va = _read_u32(q, 0x09EFD544)
    rmi_va = _read_u32(q, 0x091E8138)

    # Frame 0: MFD Main Screen OPEN (r5==4) synchronously loads MFDLAY + MFDBNK + MFDMON BEFORE stock 0x091E2E04!
    h.calls.clear()
    h.call(mopen_va, 0x0C822000, 4, 0, 0)
    assert _read_u32(q, 0x0A171784) == 1  # blocks stock FUN_091e5730 factory defaults!
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_ACTIVE_BANK) == 1
    assert _read_u32(q, PAL_BASE_VA) == 42  # Bank 2 already mounted BEFORE stock open!
    assert ("mmon_ctrl", (13, 1, 0)) in h.calls
    assert any(c[0] == "stk_hook_18" for c in h.calls)
    assert not any(c[0] == "goto" for c in h.calls)

    # ~150 ms later: HMI_restoreMeterInfo arrives -> restores Nismo/LapLog ONLY, NEVER clobbers 0x0C821DFC!
    h.calls.clear()
    h.call(rmi_va, 0, 0, 0, 0)
    assert h.nismo_mode == 1
    assert h.lap_log_sw == 1
    assert _read_u32(q, DEV4_READY_VA) == 1
    assert _read_u32(q, PAL_BASE_VA) == 42  # NOT overwritten by stale MTRINFO cid=21!

    # Same message: MSG_TYPE_HDLMFD_METER_READ_ANS (0x0053000B) -> enables 3 buttons, starts timer, ZERO goto flash!
    h.mmon_boot_load_rc = 3
    h.calls.clear()
    h.call(mra_va, 0x0C822000, 0, 0, 0)
    assert not any(c[0] == "goto" for c in h.calls)
    assert ("start_timer", (0x00010028, 50)) in h.calls
    assert ("hint_banner", (1,)) in h.calls
    assert _read_u32(q, 0x0A170CEC) == 0
    assert _read_u32(q, 0x0A170CF0) == h.now_tick
    assert len([c for c in h.calls if c[0] == "en_widget"]) == 3

    # --- Case 2: Clean machine (no HDD files at all) -> TOML defaults on frame 0, ZERO I/O storm, ZERO goto flash ---
    h.reset()
    _write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "confirmed_def"
    assert h.call(h.hdr["install_va"], 0) == 0
    mopen_va = _read_u32(q, 0x09EFD1D8)
    sopen_va = _read_u32(q, 0x09EFD214)
    mmsg_va = _read_u32(q, 0x09EFD424)
    mra_va = _read_u32(q, 0x09EFD544)

    h.call(mopen_va, 0x0C822000, 4, 0, 0)
    assert _read_u32(q, PAL_BASE_VA) == 4  # TOML page_defs shown on frame 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 0  # not yet confirmed!

    # Repeated sheet_open & main_msg ticks while 0x0A170CE8 == 0 MUST do ZERO open() or ext_boot_load calls!
    h.calls.clear()
    h.call(sopen_va, 0x0C822000, 4, 0, 0)
    h.call(mmsg_va, 0x0C822000, 0, 0, 0)
    assert not any(c[0] in ("open_r", "open_w", "ext_boot_load") for c in h.calls)

    # ui_ext_save_cb while hdd_loaded == 0 MUST NOT overwrite MFDLAY!
    ext_save_cb_va = _read_u32(q, PB_STATE_VA + 0x24)
    h.calls.clear()
    h.call(ext_save_cb_va, 0, 0, 0, 0)
    assert not any(c[0] == "ext_save_mfdlay" for c in h.calls)

    h.calls.clear()
    h.call(mra_va, 0x0C822000, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert not any(c[0] == "goto" for c in h.calls)  # ZERO flash when TOML defaults already shown!
    assert ("start_timer", (0x00010028, 50)) in h.calls
    assert ("hint_banner", (1,)) in h.calls

    # --- Case 3: Edge case (/dev4 unmounted on frame 0, ready on METER_READ_ANS with real MFDLAY) -> 1 clean goto ---
    h.reset()
    _write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "provisional"
    assert h.call(h.hdr["install_va"], 0) == 0
    mopen_va = _read_u32(q, 0x09EFD1D8)
    mmsg_va = _read_u32(q, 0x09EFD424)
    mra_va = _read_u32(q, 0x09EFD544)

    h.call(mopen_va, 0x0C822000, 4, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 0

    # /dev4 finishes mounting BEFORE METER_READ_ANS arrives: main_msg MUST NOT steal boot while 0x0A170CE8 == 0!
    h.ext_boot_load_mode = "hdd"
    h.calls.clear()
    h.call(mmsg_va, 0x0C822000, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 0
    # METER_READ_ANS loads real MFDLAY & triggers single clean goto (no duplicate hint_banner)!
    h.calls.clear()
    h.call(mra_va, 0x0C822000, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert _read_u32(q, PAL_BASE_VA) == 7
    assert ("goto", (0x01A02711, 1)) in h.calls
    assert not any(c[0] == "hint_banner" for c in h.calls)

    # --- Case 4: Hot-load on open MFD Main (0x0A170CE8 == 1, bnk_boot_done == 0, Bank 2 saved) -> single goto! ---
    h.reset()
    _write_u32(q, DEV4_READY_VA, 1)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    _write_u32(q, 0x0A171788, 3)  # cur_scene = 3
    h.ext_boot_load_mode = "hdd"
    b1 = _build_bank_slot({0: 42}, tail_meta=bytes([1, 3]))
    b2 = _build_bank_slot({0: 43})
    h.files["/dev4/USER/MFD/MTR/MFDBNK.A"] = bytearray(_build_mfdbnk_v2(12, b1, b2))
    assert h.call(h.hdr["install_va"], 0) == 0
    mmsg_va = _read_u32(q, 0x09EFD424)
    h.calls.clear()
    h.call(mmsg_va, 0x0C822000, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert _read_u32(q, PAL_BASE_VA) == 42
    assert ("goto", (0x01A02711, 3)) in h.calls

    # --- Case 5: Fresh machine Settings -> Other -> GT-R MFD BEFORE MFD Main (0x0A170CE8 == 0) persists edits! ---
    h.reset()
    _write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "confirmed_def"
    assert h.call(h.hdr["install_va"], 0) == 0
    open_va = _read_u32(q, 0x098F1294)
    sel_va = _read_u32(q, 0x098F12AC)
    rmi_va = _read_u32(q, 0x091E8138)
    menu_ptr = 0x0C828000
    h.call(open_va, menu_ptr, 4, 0, 0)
    h.selected_row = 0  # uid 0xF1 ("GT-R MFD")
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert ("mlog_ctrl", (10, 3, 0)) in h.calls  # confirm_dev4 to MFD_LOG!
    # Toggle Row 0 (uid 0xF2 "HDD Data Log (50Hz)") while 0x0A170CE8 == 0 -> persists via MFD_LOG PCFG!
    h.lap_log_sw = 0
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mlog_ctrl", (10, 2, 1)) in h.calls
    assert (h.mlog_cfg_flags & 0x60) == 0x60
    # Subsequent MFD Main open & stale MTRINFO.dat (nismo=0, lap_log_sw=0) MUST NOT roll back PCFG-owned logger!
    q.write_memory(0x0C829FD0, bytes(0x7C))
    h.nismo_mode = 0
    h.lap_log_sw = 0
    h.call(rmi_va, 0, 0, 0, 0)
    assert h.nismo_mode == 1 and h.lap_log_sw == 1
    # Cycle Number of Banks (uid 0xF7) -> MUST persist MFDBNK.B (seq=1 odd) even though 0x0A170CE8 == 0!
    f7_idx = [r["uid"] for r in h.rows].index(0x00F7)
    h.selected_row = f7_idx
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert "/dev4/USER/MFD/MTR/MFDBNK.B" in h.files

    # --- Case 6: MFDMON-only machine (0x0A170CE8 == 0, no MFDLAY/MFDBNK, MFDMON rc=1) propagates /dev4 confirm! ---
    h.reset()
    q.write_memory(
        MMON_VA,
        struct.pack("<8I", MMON_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MMON_CTRL, 0, 0),
    )
    _write_u32(q, DEV4_READY_VA, 0)
    q.write_memory(HEAP_HDD_LOADED_VA, b"\x00")
    h.ext_boot_load_mode = "confirmed_def"
    h.mmon_boot_load_rc = 1
    assert h.call(h.hdr["install_va"], 0) == 0
    mopen_va = _read_u32(q, 0x09EFD1D8)
    h.call(mopen_va, 0x0C822000, 4, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_BNK_BOOT_DONE) == 1
    assert q.read_memory(HEAP_HDD_LOADED_VA, 1)[0] == 1


def test_mfd_mon_picker_stage4_and_settings_9rows(ui_qemu: MfdUiHarness) -> None:
    """Verify MFD_MON integration in Picker (Stage 3/4/1) and Settings -> Other -> GT-R MFD (9 rows)."""
    h = ui_qemu
    h.reset()
    q = h.qemu

    # Mount fake MFD_MON plugin header @ 0x0A0DEC00
    q.write_memory(
        MMON_VA,
        struct.pack("<8I", MMON_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MMON_CTRL, 0, 0),
    )
    # Seed view_meta[2], [3], [44] for Stage 4 Checkbox Table Editor
    for cid, psid in ((2, 0x5102), (3, 0x5103), (44, 0x5144)):
        vm = struct.pack("<BBBBHHiiiiHHHH", cid, 1, 3, 0, psid, 0, 0, 100, 0, 0, psid, 0, 0, 0)
        q.write_memory(HEAP_BUF_VA + 0x4640 + cid * 32, vm)

    assert h.call(h.hdr["install_va"], 0) == 0
    open_ctx_va = _read_u32(q, PB_STATE_VA + 0x28)
    pkr_sel_va = _read_u32(q, 0x09EFD9F4)
    pkr_back_va = _read_u32(q, 0x09EFDA18)
    _write_u32(q, PB_STATE_VA + 0x0C, 0x0C827000)  # list_w
    _write_u32(q, PB_STATE_VA + 0x14, 0x0C827100)  # sheet_p1

    # 1. Context Menu on Table 1 (cid 60) -> includes "Edit Table Rows" (0x0112), NOT "Reset Peak"
    h.cur_scene = 1
    h.cur_slot = 1
    _write_u32(q, PAL_BASE_VA, 60)
    h.pkr_ctx_items.clear()
    h.call(open_ctx_va, HEAP_BUF_VA, PB_STATE_VA, 0, 0)
    ctx_ids = [item[0] for item in h.pkr_ctx_items]
    assert 0x0112 in ctx_ids and 0x0113 not in ctx_ids

    # Tap "Edit Table Rows" (0x0112) -> enters Stage 4 with native checkboxes for cid 2, 3, 44!
    h.rows = [{"uid": 0x0112, "chk": 0, "sid": 0x5F27}]
    h.selected_row = 0
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert _read_u32(q, PB_STATE_VA + 0x04) == 4
    assert [r["uid"] for r in h.rows] == [0x202, 0x203, 0x22C]
    assert [r["chk"] for r in h.rows] == [1, 1, 0]  # cid 2 & 3 checked, cid 44 unchecked!

    # Tap cid 44 (row 2) -> calls MON_CMD_TOGGLE_TABLE_ROW(8, 0, 44), sets checkbox ON, scroll=-1!
    h.selected_row = 2
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert ("mmon_ctrl", (8, 0, 44)) in h.calls
    assert h.rows[2]["chk"] == 1
    assert h.last_refresh_scroll == -1

    # Fill table to 6/6 and tap another row -> returns -1 -> plays beep!
    h.mmon_tbl0 = [2, 3, 4, 5, 6, 7]
    h.selected_row = 2
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert any(c[0] == "beep" for c in h.calls)

    # Press BACK in Stage 4 -> calls MON_CMD_SAVE_CFG (11) & returns cleanly to Stage 3!
    h.calls.clear()
    h.call(pkr_back_va, 0x0C827000, 0, 0, 0)
    assert ("mmon_ctrl", (11, 0, 0)) in h.calls
    assert _read_u32(q, PB_STATE_VA + 0x04) == 3

    # 2. Context Menu on WATER TEMP (cid 2) with peak_mode == 1 -> includes "Reset Peak" (0x0113)!
    _write_u32(q, PAL_BASE_VA, 2)
    h.pkr_ctx_items.clear()
    h.call(open_ctx_va, HEAP_BUF_VA, PB_STATE_VA, 0, 0)
    ctx_ids2 = [item[0] for item in h.pkr_ctx_items]
    assert 0x0113 in ctx_ids2 and 0x0112 not in ctx_ids2
    h.rows = [{"uid": 0x0113, "chk": 0, "sid": 0x5F28}]
    h.selected_row = 0
    h.calls.clear()
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert ("mmon_ctrl", (10, 2, 0)) in h.calls
    assert _read_u32(q, PB_STATE_VA + 0x04) == 0

    # 3. Stage 1 1-click commit for Table 1 (cid 60)!
    _write_u32(q, PB_STATE_VA + 0x04, 1)
    h.rows = [{"uid": 60, "chk": 0, "sid": 0x5F1F}]
    h.selected_row = 0
    h.call(pkr_sel_va, 0x0C827000, 0, 0, 0)
    assert _read_u32(q, PAL_BASE_VA) == 60
    assert _read_u32(q, PB_STATE_VA + 0x04) == 0

    # 4. Settings -> Other -> GT-R MFD with MFD_MON loaded -> 10 rows (0xF2..0xF5, 0xF7, 0xF8, 0xF9, 0xFA, 0xFB, 0xF6)!
    open_va = _read_u32(q, 0x098F1294)
    sel_va = _read_u32(q, 0x098F12AC)
    foc_va = _read_u32(q, 0x098F12B8)
    back_touch_va = _read_u32(q, 0x098F1300)
    back_key_va = _read_u32(q, 0x098F1330)
    menu_ptr = 0x0C828000
    h.rows.clear()
    h.call(open_va, menu_ptr, 4, 0, 0)
    h.selected_row = 0  # uid 0xF1 ("GT-R MFD")
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mmon_ctrl", (12, 0, 0)) in h.calls  # FORMAT_SETTINGS_STRS
    assert [r["uid"] for r in h.rows] == [
        0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F7, 0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00F6
    ]
    assert h.rows[5]["chk"] == 1  # Gauge Warnings ON by default

    # Toggle Row 0 (uid 0xF2 "HDD Data Log (50Hz)"): MUST use Nismo 0x0A171C44, set_lap_log_sw 0x091E9134, save 0x091E6FD4!
    _write_u32(q, 0x0A0373F4, 0xCAFEBABE)  # canary at formerly-buggy literal VA
    _write_u32(q, 0x0A171C44, 0)
    h.lap_log_sw = 0
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, 0x0A0373F4) == 0xCAFEBABE, "uid 0xF2 corrupted unrelated VA 0x0A0373F4!"
    assert _read_u32(q, 0x0A171C44) == 1, "uid 0xF2 did not set Nismo flag @ 0x0A171C44!"
    assert h.lap_log_sw == 1, "uid 0xF2 did not call set_lap_log_sw @ 0x091E9134!"
    assert any(c[0] == "save_cfg" for c in h.calls), "uid 0xF2 did not call HMI_saveMeterInfo @ 0x091E6FD4!"
    assert h.rows[0]["chk"] == 1

    # Toggle 0xF8 (row 5), cycle 0xF9 (row 6), cycle 0xFA (row 7), verify Focus hints 0x5F2C..0x5F2E + 0x5F32!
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

    # 5. Tap Row 8 (uid 0xFB "Parameter Config") -> enters nested submenu state 2 with 3 rows,
    #    tapping row 0x0100 drills down to Parameter Details (state 3), and BACK unwinds 3 -> 2 -> 1 -> 0!
    h.selected_row = 8
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mmon_ctrl", (16, 0, 0)) in h.calls  # MON_CMD_BUILD_PARAM_CFG
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 2
    assert [r["uid"] for r in h.rows] == [0x0100, 0x0101, 0x0102]
    assert [c[1][1] - 0x0C824000 for c in h.calls if c[0] == "set_txt"] == [0x5F38, 0x5F39, 0x5F3A]
    assert h.last_hint_sid == 0x5F34
    # Focus on Parameter Config row preserves 0x5F34 hint
    h.focused_widget = 0x0C826000
    h.call(foc_va, menu_ptr, 0, 0, 0)
    assert h.last_hint_sid == 0x5F34
    # Tapping row 0x0100 drills down to Parameter Details (state 3) via MON_CMD_BUILD_PARAM_DETAIL (18, idx=0)!
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert ("mmon_ctrl", (18, 0, 0)) in h.calls
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 3
    assert [r["uid"] for r in h.rows] == [0x0140, 0x0141, 0x0142, 0x0143, 0x0144, 0x0145]
    assert [c[1][1] - 0x0C824000 for c in h.calls if c[0] == "set_txt"] == [
        0x5F5C, 0x5F5D, 0x5F5E, 0x5F5F, 0x5F60, 0x5F61
    ]
    assert h.last_hint_sid == 0x5F36
    # Focus on Parameter Details row preserves 0x5F36 hint, and tapping it is a clean read-only no-op!
    h.focused_widget = 0x0C826000
    h.call(foc_va, menu_ptr, 0, 0, 0)
    assert h.last_hint_sid == 0x5F36
    h.selected_row = 0
    h.calls.clear()
    h.call(sel_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 3
    # Physical BACK PUSH + paired RELEASE steps 3 -> 2 WITHOUT double-exiting!
    evt_va = 0x0C701900
    q.write_memory(evt_va, struct.pack("<5I", 0, 0, 0, 0, 0))  # PUSH
    h.call(back_key_va, menu_ptr, evt_va, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 2
    q.write_memory(evt_va, struct.pack("<5I", 0, 0, 0, 0, 2))  # paired RELEASE -> MUST be swallowed!
    h.call(back_key_va, menu_ptr, evt_va, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 2
    # Next physical BACK PUSH + paired RELEASE returns 2 -> 1 (GT-R MFD) WITHOUT double-exiting to Settings > Other!
    q.write_memory(evt_va, struct.pack("<5I", 0, 0, 0, 0, 0))  # PUSH (r5[3]=0, r5[4]=0)
    h.call(back_key_va, menu_ptr, evt_va, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 1
    q.write_memory(evt_va, struct.pack("<5I", 0, 0, 0, 0, 2))  # paired RELEASE (r5[4]=2) -> MUST be swallowed!
    h.call(back_key_va, menu_ptr, evt_va, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 1
    # Touch BACK from state 1 -> state 0 (Settings > Other)
    h.call(back_touch_va, menu_ptr, 0, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + 0x40) == 0

    # 6. Peak Replay CARWINGS (0x01020033) & FUNCTION (0x0102003F) button hook + MFD exit clear_peak_view (cmd 17)
    sw_va = _read_u32(q, 0x0914C664)
    ev_close_va = _read_u32(q, 0x09EFD1F0)
    _write_u32(q, MFD_UI_STATE_VA + 0x08, 1)  # mfd_main_on = 1
    h.active_screen = 0x01A02711
    raw_va = 0x0C701940
    # Regression #2: orphan RELEASE and REPEAT right after entering MFD via CARWINGS (mfd_btn_state == 0)
    # MUST be silently swallowed without firing cmd 14 or cmd 15!
    h.calls.clear()
    for state in (1, 1, 2):
        q.write_memory(raw_va, struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", state))
        assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert not any(c[0] == "mmon_ctrl" for c in h.calls)
    # Short press CARWINGS: PUSH -> RELEASE calls MON_CMD_PEAK_KEY_SHORT (14)
    h.calls.clear()
    q.write_memory(raw_va, struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", 0))
    assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert ("mmon_ctrl", (14, 0, 0)) not in h.calls
    q.write_memory(raw_va, struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", 2))
    assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert ("mmon_ctrl", (14, 0, 0)) in h.calls
    # CARWINGS while in Bank Focus -> exits Bank Focus & handles PUSH+RELEASE as Peak Replay short press!
    _write_u32(q, MFD_UI_STATE_VA + 0x28, 1)  # bank_focus_active = 1
    h.calls.clear()
    q.write_memory(raw_va, struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", 0))
    assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert _read_u32(q, MFD_UI_STATE_VA + 0x28) == 0
    q.write_memory(raw_va, struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x01020033) + struct.pack("<I", 2))
    assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert ("mmon_ctrl", (14, 0, 0)) in h.calls
    # Hold 1s FUNCTION: PUSH -> REPEAT x2 -> RELEASE fires MON_CMD_PEAK_KEY_HOLD (15) ONCE and suppresses cmd 14 on RELEASE!
    h.calls.clear()
    for state in (0, 1, 1, 1, 2):
        q.write_memory(raw_va, struct.pack("<IIHHI", 0, 0, 0, 0x4A38, 0x0102003F) + struct.pack("<I", state))
        assert h.call(sw_va, raw_va, 0x0C701980, 0, 0) == 0
    assert h.calls.count(("mmon_ctrl", (15, 0, 0))) == 1
    assert ("mmon_ctrl", (14, 0, 0)) not in h.calls
    # Leaving MFD Main (next_screen != 0x01A02711) calls MON_CMD_CLEAR_PEAK_VIEW (17)!
    h.next_screen_id = 0x01A01025
    h.calls.clear()
    h.call(ev_close_va, 0x0C822000, 8, 0, 0)
    assert ("mmon_ctrl", (17, 0, 0)) in h.calls


def test_mfd_ui_map_plane_visibility_guard(ui_qemu: MfdUiHarness) -> None:
    """Verify DU map plane guard (Plane 4 main map & Plane 5 split map):
      1. ui_main_open_hook calls 0x08A66694 (0x09FE5CEC=1) BEFORE /dev4 I/O and hides visible
         Plane 4 / Plane 5, recording bitmask in UI_STATE+0x38.
      2. Internal MFD page/bank reload (0x09EFD1F0 with next_screen == 0x01A02711 followed by
         0x09EFD1D8) keeps map planes hidden with zero flicker and does not arm restore.
      3. True exit (next_screen == 0x01A01025 Settings / 0x01A00FCE MAP / None) arms bit 2
         (restore_armed) while KEEPING Plane 4/5 hidden during slow cold-boot Settings open;
         ui_hmi_post_swap_hook (0x08AE4B48) restores Plane 4/5 ONLY after in_screen_switch==0
         and cur_screen != 0x01A02711 (destination screen completed Plane 1 VSync swap!).
      4. Late cold-boot MDP turning Plane 4 back ON while MFD Main is open is caught and
         re-hidden on the next ui_hmi_post_swap_hook.
      5. Re-entering ui_main_open_hook while restore_armed==1 disarms bit 2 without losing bits 0..1.
      6. Warm hot-reload (restore(1) -> install(1)) preserves UI_STATE+0x38; full DEACTIVATE
         (restore(0)) restores map planes and both 0x09EFD1F0 and 0x08AE4B48 to stock.
    """
    h = ui_qemu
    h.reset()
    q = h.qemu
    h.plane_visible = {4: 1, 5: 1}
    h.call(h.hdr["install_va"], 0)

    main_open_va = _read_u32(q, 0x09EFD1D8)
    main_ev_close_va = _read_u32(q, 0x09EFD1F0)
    post_swap_va = _read_u32(q, 0x08AE4B48)
    assert main_ev_close_va != STK_HOOK_VAs[21]
    assert post_swap_va != STK_HOOK_VAs[22]

    # 1. Cold/MAP -> MFD open: 0x08A66694 + hide Plane 4 & 5 run BEFORE /dev4 open()
    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert _read_u32(q, MFD_ACTIVE_FLAG_VA) == 1
    assert h.plane_visible == {4: 0, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x3
    names = [c[0] for c in h.calls]
    assert names.index("set_mfd_active") < names.index("xgl_disp_layer")
    if "open_r" in names:
        assert names.index("set_mfd_active") < names.index("open_r")
    assert ("xgl_disp_layer", (4, 0)) in h.calls
    assert ("xgl_disp_layer", (5, 0)) in h.calls
    assert ("stk_hook_18", (0x0C822000, 4, 0, 0)) in h.calls

    # 2. Internal page/bank switch (next_screen == 0x01A02711): zero flicker, bit 2 NOT set
    h.next_screen_id = 0x01A02711
    h.calls.clear()
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    assert ("stk_hook_21", (0x0C822000, 8, 0, 0)) in h.calls
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x3

    # Re-enter ui_main_open_hook after internal switch: already hidden -> no duplicate xglDispLayer, mask stays 0x3
    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x3

    # 3. True exit to Settings (0x01A01025): CLOSE arms bit 2 (0x7) WITHOUT turning Plane 4/5 ON yet!
    h.next_screen_id = 0x01A01025
    h.calls.clear()
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x7

    # Mid-switch post-swap (in_screen_switch == 1) MUST keep Plane 4/5 hidden!
    _write_u32(q, HMS_IN_SWITCH_VA, 1)
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A01025)
    h.calls.clear()
    h.call(post_swap_va)
    assert ("stk_hook_22", (0, 0, 0, 0)) in [(c[0], (0, 0, 0, 0)) for c in h.calls if c[0] == "stk_hook_22"]
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x7

    # Mid-effect post-swap (effect_state != -1) MUST keep Plane 4/5 hidden!
    _write_u32(q, HMS_IN_SWITCH_VA, 0)
    _write_u32(q, HMS_EFF_STATE_VA, 4)
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A01025)
    h.calls.clear()
    h.call(post_swap_va)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x7

    # Still on MFD Main (cur_scr == 0x01A02711) MUST keep Plane 4/5 hidden!
    _write_u32(q, HMS_EFF_STATE_VA, 0xFFFFFFFF)
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
    h.calls.clear()
    h.call(post_swap_va)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}

    # Settings completes Plane 1 render + VSync swap (in_screen_switch == 0, cur_scr == 0x01A01025) -> restore!
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A01025)
    h.calls.clear()
    h.call(post_swap_va)
    assert ("xgl_disp_layer", (4, 1)) in h.calls
    assert ("xgl_disp_layer", (5, 1)) in h.calls
    assert h.plane_visible == {4: 1, 5: 1}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0

    # 4. Re-open with only Plane 4 visible (normal single map), exit with HMS_getNextScreenId -> 0,
    #    then post-swap restores ONLY Plane 4
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
    h.plane_visible = {4: 1, 5: 0}
    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert ("xgl_disp_layer", (4, 0)) in h.calls
    assert ("xgl_disp_layer", (5, 0)) not in h.calls
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    # Late cold-boot MDP enables Plane 4 while on MFD Main -> next post-swap catches & re-hides it!
    h.plane_visible[4] = 1
    h.calls.clear()
    h.call(post_swap_va)
    assert ("xgl_disp_layer", (4, 0)) in h.calls
    assert h.plane_visible[4] == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.next_screen_id = None
    h.calls.clear()
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible == {4: 0, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x5

    # Re-entering MFD OPEN before post-swap disarms bit 2 while preserving bit 0!
    h.calls.clear()
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1
    assert h.plane_visible == {4: 0, 5: 0}

    # Exit again and complete destination VSync swap -> only Plane 4 restored
    h.call(main_ev_close_va, 0x0C822000, 8, 0, 0)
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A00FCE)
    h.calls.clear()
    h.call(post_swap_va)
    assert ("xgl_disp_layer", (4, 1)) in h.calls
    assert ("xgl_disp_layer", (5, 1)) not in h.calls
    assert h.plane_visible == {4: 1, 5: 0}
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0

    # 5. Warm hot-reload (restore(1) -> install(1)) keeps Plane 4 hidden & preserves mask;
    #    full DEACTIVATE (restore(0)) restores Plane 4 & both 0x09EFD1F0 / 0x08AE4B48 to stock!
    _write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
    h.call(main_open_va, 0x0C822000, 4, 0, 0)
    assert h.plane_visible[4] == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.calls.clear()
    h.call(h.hdr["restore_va"], 1)
    assert not any(c[0] == "xgl_disp_layer" for c in h.calls)
    assert h.plane_visible[4] == 0
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.call(h.hdr["install_va"], 1)
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0x1

    h.calls.clear()
    h.call(h.hdr["restore_va"], 0)
    assert ("xgl_disp_layer", (4, 1)) in h.calls
    assert h.plane_visible[4] == 1
    assert _read_u32(q, MFD_UI_STATE_VA + OFF_MAP_PLANES_HIDDEN) == 0
    assert _read_u32(q, 0x09EFD1F0) == STK_HOOK_VAs[21]
    assert _read_u32(q, 0x08AE4B48) == STK_HOOK_VAs[22]

"""Shared QEMU SH-4 harness and constants for MFD_UI plugin tests."""

from __future__ import annotations

import shutil
import struct
from typing import TYPE_CHECKING
import zlib

import pytest

from tools.app_mfd_ui import (
    DEFAULT_MFD_UI_BIN,
    MFD_UI_ABI_VERSION,
    MFD_UI_STATE_SIZE,
    MFD_UI_STATE_VA,
    MFD_UI_VA,
    load_mfd_ui_blob,
    parse_mfd_ui_header,
)
from tools.mfd_abi import ABI
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    QemuProcess,
    require_registers_preserved,
    seed_registers,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from tools.qemu_sh4_execution import GdbRemote

    UiStubFn = Callable[[GdbRemote, list[int]], int]

V6_RT_BASE = 0x0ECCD630
HEAP_BUF_VA = 0x0C600000
PB_STATE_VA = HEAP_BUF_VA + 0x4560
PB_EXT_API_VA = HEAP_BUF_VA + 0x5240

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
STK_HOOK_VAS = [0x091EF100 + i * 0x10 for i in range(23)]
STK_SYSEV_VA = 0x08B0358C
STK_OTHERS_HELP_VA = 0x08B034F0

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
OFF_MFD_MAIN_ON = 0x08
OFF_BANK_REQ = 0x0C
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
OFF_INVAL_HDR_PEND = 0x3C
OFF_SUB_OPEN = 0x40
OFF_EAT_BACK_REL = 0x48
OFF_TOUCH_CAPTURED = 0x54
OFF_FOOTER_REFR = 0x58
OFF_BANK_COUNT_STR = 0xC0
OFF_BANK_STORE = 0x800

HEAP_LAYOUT_KIND_VA = HEAP_BUF_VA + 0x5D70
HEAP_HDD_LOADED_VA = HEAP_BUF_VA + 0x5D80
HEAP_DEFAULT_TITLES_VA = HEAP_BUF_VA + 0x5EE0
SCR_OBJ_VA = 0x0C823000


def read_u32(qemu: GdbRemote, va: int) -> int:
    return struct.unpack("<I", qemu.read_memory(va, 4))[0]


def read_u16(qemu: GdbRemote, va: int) -> int:
    return struct.unpack("<H", qemu.read_memory(va, 2))[0]


def write_u32(qemu: GdbRemote, va: int, val: int) -> None:
    qemu.write_memory(va, struct.pack("<I", val & 0xFFFFFFFF))


def write_u16(qemu: GdbRemote, va: int, val: int) -> None:
    qemu.write_memory(va, struct.pack("<H", val & 0xFFFF))


def read_cstr(qemu: GdbRemote, va: int, maxlen: int = 128) -> str:
    raw = qemu.read_memory(va, maxlen)
    end = raw.find(b"\x00")
    return (raw[:end] if end >= 0 else raw).decode("ascii", errors="replace")


def build_bank_slot(
    pal_cids: dict[int, int],
    slot_views: bytes | None = None,
    layout_kind: bytes | None = None,
    custom_titles: bytes | None = None,
    tail_meta: bytes = b"",
) -> bytes:
    pal = [0] * 77
    for idx, cid in pal_cids.items():
        pal[idx] = cid
    sv = slot_views if slot_views is not None else bytes(77)
    lk = layout_kind if layout_kind is not None else bytes(11)
    ct = custom_titles if custom_titles is not None else bytes(220)
    assert len(sv) == 77 and len(lk) == 11 and len(ct) == 220
    tail = bytearray(24)
    for i, b in enumerate(tail_meta):
        tail[8 + i] = b
    out = struct.pack("<77I", *pal) + sv + lk + ct + bytes(tail)
    assert len(out) == 640
    return out


def build_mfdbnk_v2(
    seq: int,
    bank1: bytes,
    bank2: bytes,
    corrupt_crc: bool = False,
) -> bytes:
    assert len(bank1) == 640 and len(bank2) == 640
    body = struct.pack("<I", seq) + bank1 + bank2
    crc = zlib.crc32(body) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xDEADBEEF
    hdr = struct.pack("<III", 0x4244464D, 2, crc)
    return hdr + body


def build_mfdbnk_v1_legacy(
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

    def __init__(self, qemu: GdbRemote, blob: bytes) -> None:
        self.qemu = qemu
        self.blob = blob
        self.hdr = parse_mfd_ui_header(blob)
        self.calls: list[tuple[str, tuple[int, ...]]] = []
        self.files: dict[str, bytearray] = {}
        self.open_fds: dict[int, tuple[str, int, int]] = {}
        self.next_fd = 10
        self.mkdirs: list[str] = []
        self.rows: list[dict[str, int]] = []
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
        self.pkr_ctx_items: list[tuple[int, int]] = []
        self.last_refresh_scroll: int | None = None
        self.last_hint_sid: int | None = None
        self.last_focus_w: int | None = None
        self.plane_visible: dict[int, int] = {4: 1, 5: 0}
        self.next_screen_id: int | None = 0x01A00FCE
        self.ext_boot_load_mode = "already"
        self.mmon_boot_load_rc = 3
        self.nismo_mode = 0
        self.now_tick = 12345
        self.mmon_warnings = 1
        self.mmon_beep = 0
        self.mmon_peak = 1
        self.mmon_tbl0: list[int] = [2, 3]
        self.xgl_fill_enabled = 0
        self.drawn_texts: list[tuple[int, int, int, int, str]] = []
        self._bp_handlers: dict[int, UiStubFn] = {}
        self._bps_installed = False

    def install_breakpoints(self) -> None:
        if self._bps_installed:
            return
        self.qemu.insert_breakpoint(RETURN_SENTINEL)
        for va in self._bp_handlers:
            self.qemu.insert_breakpoint(va)
        self._bps_installed = True

    def _reset_python_state(self) -> None:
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
        self.ext_boot_load_mode = "already"
        self.mmon_boot_load_rc = 3
        self.nismo_mode = 0
        self.now_tick = 12345
        self.mmon_warnings = 1
        self.mmon_beep = 0
        self.mmon_peak = 1
        self.mmon_tbl0 = [2, 3]
        self.xgl_fill_enabled = 0
        self.drawn_texts.clear()

    def _seed_memory_state(self) -> None:
        q = self.qemu
        write_u32(q, MFD_ACTIVE_FLAG_VA, 0)
        q.write_memory(MFD_UI_VA, self.blob)
        q.write_memory(MFD_UI_STATE_VA, bytes(MFD_UI_STATE_SIZE))
        q.write_memory(HEAP_BUF_VA, bytes(0x6000))
        q.write_memory(V6_RT_BASE, bytes(0x40))
        write_u32(q, V6_RT_BASE + 0x10, HEAP_BUF_VA)

        write_u32(q, SCR_OBJ_VA, 0x01A02711)
        write_u32(q, MFD_SHEET_PTR_VA, 0x01A02711)
        write_u32(q, HMS_CUR_SCR_VA, 0x01A02711)
        write_u32(q, HMS_IN_SWITCH_VA, 0)
        write_u32(q, HMS_EFF_STATE_VA, 0xFFFFFFFF)

        write_u32(q, PB_EXT_API_VA + 0x00, STUB_EXT_SAVE_MFDLAY)
        write_u32(q, PB_EXT_API_VA + 0x04, STUB_EXT_PKR_ACTION)
        write_u32(q, PB_EXT_API_VA + 0x0C, STUB_EXT_BOOT_LOAD)
        write_u16(q, 0x0A170CE4, 50)
        write_u32(q, 0x0A170CEC, 99)
        write_u32(q, 0x0A170CF0, 0)
        write_u32(q, 0x0A171784, 0)
        write_u32(q, 0x09990EF8, 0x01A02712)
        write_u32(q, 0x09990EFC, 0x01A02713)
        write_u32(q, 0x09990F00, 0x01A02714)

        q.write_memory(
            MLOG_VA,
            struct.pack(
                "<8I", MLOG_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_MLOG_CTRL, 0, 0
            ),
        )
        q.write_memory(
            ECUC_VA,
            struct.pack(
                "<8I", ECUC_MAGIC, MFD_UI_ABI_VERSION, 0, 0, 0, STUB_ECUC_CTRL, 0, 0
            ),
        )
        q.write_memory(MMON_VA, bytes(32))
        q.write_memory(FAKE_STATUS_STR_VA, b"Log: OK (5 files)\x00")

        for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAS, strict=True):
            write_u32(q, addr, stk)
        for addr in SYSEV_ADDRS:
            write_u32(q, addr, STK_SYSEV_VA)
        write_u32(q, OTHERS_HELP_VA, STK_OTHERS_HELP_VA)

        write_u32(q, CUR_SCENE_VA, 1)
        write_u32(q, EDIT_MODE_VA, 0)
        ed_rows = b"".join(
            struct.pack("<8H", sc, 1, 0, 0, 1, 0, 0, 1) for sc in range(1, 12)
        )
        q.write_memory(EDITABLE_TBL_VA, ed_rows)
        q.write_memory(PAL_BASE_VA, bytes(64 * 4))
        for s in range(7):
            write_u32(q, WTBL_VA + s * 12, 0x0C821010 + s * 0x10)
        write_u32(q, DEV4_READY_VA, 1)
        write_u16(q, SAVED_OTHER_UID_VA, 0x00F4)
        write_u32(q, NISMO_FLAG_VA, 0)
        write_u32(q, CDC_STATE_VA, 0)

        write_u32(q, PAL_BASE_VA, 2)
        q.write_memory(HEAP_LAYOUT_KIND_VA, bytes([0] * 11))
        q.write_memory(HEAP_HDD_LOADED_VA, b"\x01")
        for i in range(11):
            write_u32(q, HEAP_DEFAULT_TITLES_VA + i * 4, FAKE_STATUS_STR_VA)
        q.write_memory(0x09990D70, bytes(20))
        for sid in range(0x5F01, 0x5F1F):
            write_u32(q, UI_STR_BASE_VA + sid * 4, 0)

    def reset(self) -> None:
        self._reset_python_state()
        self._seed_memory_state()
        self._install_stubs()
        self.install_breakpoints()

    def _build_stub_table(self) -> list[tuple[int, UiStubFn]]:
        return [
            (0x092E2E40, lambda _q, _r: 0),  # cache_sync
            (STK_SYSEV_VA, lambda _q, r: self._rec("stk_sysev", r[4], r[5])),
            (0x08B034C4, lambda _q, r: self._rec("stk_other_foc", r[4], r[5])),
            (0x08A83BA8, lambda _q, _r: self._rec("beep")),
            (0x084EF81C, lambda _q, r: self._rec("cdc_start", r[4])),
            (0x08A9A520, lambda _q, r: self._rec("inval", r[4])),
            (0x08A9A59C, lambda _q, r: self._rec("inval2", r[4])),
            (0x08A9C760, lambda _q, r: self._rec("redraw", r[4], r[5])),
            (0x08B11460, lambda _q, r: self._rec("set_hdr", r[4], r[5])),
            (0x08ABD1AC, lambda _q, r: self._rec("en1", r[4], r[5])),
            (0x08B114A4, lambda _q, r: self._rec("en2", r[4], r[5])),
            (0x08AAAA18, lambda _q, _r: 0x0C823000),  # getscr
            (0x08A9A618, lambda _q, _r: 0x0C823100),  # findw
            (0x091E66E8, lambda _q, r: self._rec("set_scene", r[4])),
            (0x08ADC248, lambda _q, r: 0x0C824000 + (r[4] & 0xFFFF)),  # ldstr
            (0x08ADC478, lambda _q, r: self._rec("free_str", r[4])),
            (0x091E7754, lambda _q, _r: 6),  # pnum
            (0x08A9BA9C, lambda _q, r: self._rec("gprop", r[4], r[5])),
            (0x08A982CC, lambda _q, r: self._rec("gsz", r[4], r[5])),
            (0x08A99660, lambda _q, _r: self.focused_widget),
            (0x08A99680, lambda _q, _r: self.focused_widget),
            (0x08A99940, self._stub_sfoc),
            (0x08A99CA0, lambda _q, r: self._rec("clear_foc", r[4])),
            (0x08A958DC, lambda _q, _r: 0),  # gprs
            (0x091E76C8, lambda _q, _r: self.cur_scene),
            (0x091E76FC, self._stub_gsl),
            (0x0905D4E0, self._stub_crc32),
            (0x0933F560, self._stub_open),
            (0x0933FA40, self._stub_read),
            (0x0933FAA0, self._stub_write),
            (0x0933F940, self._stub_close),
            (0x09354F80, self._stub_mkdir),
            (0x08AAADA0, self._stub_goto),
            (0x091E9148, lambda _q, _r: self.lap_log_sw),
            (0x091E9134, self._stub_slsw),
            (0x091E9170, self._stub_snismo),
            (0x08A993AC, lambda _q, r: self._rec("en_widget", r[4], r[5])),
            (0x091E7E88, lambda _q, r: self._rec("start_timer", r[4], r[5])),
            (0x09370340, lambda _q, _r: self.now_tick),
            (0x091ED6C0, lambda _q, _r: 0),  # ghnt
            (0x091E67C4, lambda _q, r: self._rec("hint_banner", r[4])),
            (0x091E6FD4, lambda _q, _r: self._rec("save_cfg")),
            (0x08ABC3E8, self._stub_setsel),
            (0x08AC7614, self._stub_delall),
            (0x08A85C60, self._stub_insert),
            (0x08AC7724, lambda _q, _r: self.selected_row),
            (0x08AC8C30, self._stub_scid),
            (0x08ACB8B0, lambda _q, _r: 0x0C825000 + len(self.rows) * 0x10),
            (0x08AC72E8, self._stub_addrow),
            (0x08ACC974, lambda _q, r: (r[4] + 4) if r[4] else 0),
            (0x08AE2500, self._stub_settxt),
            (0x08AC9914, lambda _q, r: self._rec("set_mitem", r[4], r[5], r[6])),
            (0x08AC9A3C, self._stub_getm),
            (0x08ACB910, lambda _q, r: self._rec("del_mitem", r[4])),
            (0x08AC7AB4, self._stub_setuid),
            (0x08AC7CE8, self._stub_setchk),
            (0x08AC6E74, lambda _q, r: 0x0C826000 + r[5] * 0x10),
            (0x08B0E898, lambda _q, r: self._rec("breadcrumb", r[4], r[5], r[6])),
            (0x08B154A8, self._stub_shnt),
            (0x08ABED84, lambda _q, _r: 0),
            (0x08ABEF9C, lambda _q, _r: self.selected_row),
            (0x08A66694, self._stub_set_mfd_active),
            (0x080B6808, lambda _q, r: self.plane_visible.get(r[4], 0)),
            (0x08022308, self._stub_xgl_disp_layer),
            (0x08AAAB08, self._stub_get_next_scr),
            (0x091F9C08, lambda _q, r: self._rec("xgl_sctx", r[4], r[5])),
            (0x091F9C68, lambda _q, r: self._rec("xgl_rctx", r[4], r[5])),
            (0x0800A090, lambda _q, r: self._rec("xgl_sfnt", r[4], r[5])),
            (0x091F9E3C, lambda _q, r: self._rec("xgl_scol", r[4], r[5])),
            (0x0800A0EC, lambda _q, r: self._rec("xgl_sfsz", r[4], r[5], r[6])),
            (0x091F9CE0, lambda _q, r: self._rec("xgl_dimg", r[5], r[6], r[7])),
            (0x091F9EC4, self._stub_xgl_dtxt),
            (0x080056EC, lambda _q, _r: self.xgl_fill_enabled),
            (0x080075E4, lambda _q, r: self._rec("xgl_en", r[5])),
            (0x08007938, lambda _q, r: self._rec("xgl_dis", r[5])),
            (
                0x08014BDC,
                lambda q, r: self._rec(
                    "xgl_rect", r[5], r[6], r[7], read_u32(q, r[15])
                ),
            ),
            (STUB_EXT_SAVE_MFDLAY, lambda _q, _r: self._rec("ext_save_mfdlay")),
            (
                STUB_EXT_PKR_ACTION,
                lambda _q, r: self._rec("ext_pkr_action", r[4], r[5]),
            ),
            (STUB_EXT_BOOT_LOAD, self._stub_ext_boot_load),
            (STUB_MLOG_CTRL, self._stub_mlog_ctrl),
            (STUB_ECUC_CTRL, self._stub_ecuc_ctrl),
            (STUB_MMON_CTRL, self._stub_mmon_ctrl),
        ]

    def _install_stubs(self) -> None:
        self._bp_handlers.clear()
        rts_nop = struct.pack("<HH", 0x000B, 0x0009)
        for i, va in enumerate(STK_HOOK_VAS):
            self.qemu.write_memory(va, rts_nop)
            self._bp_handlers[va] = lambda _q, r, idx=i: self._rec(
                f"stk_hook_{idx}", r[4], r[5], r[6], r[7]
            )
        for va, fn in self._build_stub_table():
            self.qemu.write_memory(va, rts_nop)
            self._bp_handlers[va] = fn

    def _rec(self, name: str, *args: int) -> int:
        self.calls.append((name, args))
        return 0

    def _stub_sfoc(self, _q: GdbRemote, r: list[int]) -> int:
        self.focused_widget = r[4]
        self.last_focus_w = r[4]
        self.calls.append(("set_foc", (r[4],)))
        return 0

    def _stub_gsl(self, q: GdbRemote, _r: list[int]) -> int:
        if self.clobber_r4_in_gsl:
            q.write_register(4, 0xDEADBEEF)
        return self.cur_slot

    def _stub_crc32(self, q: GdbRemote, r: list[int]) -> int:
        data = q.read_memory(r[5], r[6])
        return zlib.crc32(data, r[4]) & 0xFFFFFFFF

    def _stub_mkdir(self, q: GdbRemote, r: list[int]) -> int:
        self.mkdirs.append(read_cstr(q, r[4]))
        self.calls.append(("mkdir", ()))
        return 0

    def _stub_open(self, q: GdbRemote, r: list[int]) -> int:
        path = read_cstr(q, r[4])
        flags = r[5]
        if flags & 0x0200:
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

    def _stub_read(self, q: GdbRemote, r: list[int]) -> int:
        fd, buf, count = r[4], r[5], r[6]
        if fd not in self.open_fds:
            return 0xFFFFFFFF
        path, pos, flags = self.open_fds[fd]
        data = bytes(self.files[path][pos : pos + count])
        q.write_memory(buf, data)
        self.open_fds[fd] = (path, pos + len(data), flags)
        return len(data)

    def _stub_write(self, q: GdbRemote, r: list[int]) -> int:
        fd, buf, count = r[4], r[5], r[6]
        if fd not in self.open_fds:
            return 0xFFFFFFFF
        path, pos, flags = self.open_fds[fd]
        data = q.read_memory(buf, count)
        self.files[path].extend(data)
        self.open_fds[fd] = (path, pos + len(data), flags)
        return len(data)

    def _stub_close(self, _q: GdbRemote, r: list[int]) -> int:
        self.open_fds.pop(r[4], None)
        return 0

    def _stub_slsw(self, _q: GdbRemote, r: list[int]) -> int:
        self.lap_log_sw = r[4] & 1
        self.calls.append(("set_lap_log_sw", (self.lap_log_sw,)))
        return 0

    def _stub_setsel(self, _q: GdbRemote, r: list[int]) -> int:
        idx = r[5] - 0x100000000 if r[5] >= 0x80000000 else r[5]
        self.last_refresh_scroll = idx
        self.calls.append(("refresh_list", (r[4], idx)))
        return 0

    def _stub_delall(self, _q: GdbRemote, r: list[int]) -> int:
        self.rows.clear()
        self.pkr_ctx_items.clear()
        self.calls.append(("delall", (r[4],)))
        return 0

    def _stub_insert(self, q: GdbRemote, r: list[int]) -> int:
        menu, ptr, count = r[4], r[5], r[6]
        raw = q.read_memory(ptr, count * 20)
        for i in range(count):
            w0, w1, w2, _w3, _w4 = struct.unpack_from("<5I", raw, i * 20)
            self.pkr_ctx_items.append((w0, w1))
            self.calls.append(("pkr_insert", (menu, i, w0, w1, w2)))
        return 0

    def _stub_addrow(self, _q: GdbRemote, _r: list[int]) -> int:
        idx = len(self.rows)
        self.rows.append(
            {
                "idx": idx,
                "mitem": 0x0C825000 + idx * 0x10,
                "uid": -1,
                "chk": 0,
                "txt": 0,
            }
        )
        return idx

    def _stub_getm(self, _q: GdbRemote, r: list[int]) -> int:
        idx = r[5]
        return self.rows[idx]["mitem"] if 0 <= idx < len(self.rows) else 0

    def _stub_settxt(self, _q: GdbRemote, r: list[int]) -> int:
        self.calls.append(("set_txt", (r[4], r[5])))
        return 0

    def _stub_setuid(self, _q: GdbRemote, r: list[int]) -> int:
        idx, uid = r[5], r[6] & 0xFFFF
        if 0 <= idx < len(self.rows):
            self.rows[idx]["uid"] = uid
        return 0

    def _stub_setchk(self, _q: GdbRemote, r: list[int]) -> int:
        idx, val = r[5], r[6] & 1
        if 0 <= idx < len(self.rows):
            self.rows[idx]["chk"] = val
        self.calls.append(("set_chk", (idx, val)))
        return 0

    def _stub_scid(self, _q: GdbRemote, r: list[int]) -> int:
        idx = r[5]
        return self.rows[idx]["uid"] if 0 <= idx < len(self.rows) else 0

    def _stub_shnt(self, _q: GdbRemote, r: list[int]) -> int:
        self.last_hint_sid = r[4] & 0xFFFF
        self.calls.append(("show_hint", (self.last_hint_sid,)))
        return 0

    def _stub_set_mfd_active(self, q: GdbRemote, _r: list[int]) -> int:
        write_u32(q, MFD_ACTIVE_FLAG_VA, 1)
        self.calls.append(("set_mfd_active", ()))
        return 0

    def _stub_xgl_disp_layer(self, _q: GdbRemote, r: list[int]) -> int:
        plane, vis = r[4], r[5]
        self.plane_visible[plane] = vis
        self.calls.append(("xgl_disp_layer", (plane, vis)))
        return 0

    def _stub_xgl_dtxt(self, q: GdbRemote, r: list[int]) -> int:
        bh = read_u32(q, r[15])
        str_ptr = read_u32(q, r[15] + 8)
        flags = read_u32(q, r[15] + 12)
        text = read_cstr(q, str_ptr) if str_ptr else ""
        self.drawn_texts.append((r[5], r[6], r[7], bh, text))
        self.calls.append(("xgl_dtxt", (r[5], r[6], r[7], bh, flags)))
        return 0

    def _stub_get_next_scr(self, q: GdbRemote, r: list[int]) -> int:
        if self.next_screen_id is None:
            return 0
        q.write_memory(
            r[4], struct.pack("<3I", self.next_screen_id, 0xCAFEBABE, 0xDEADBEEF)
        )
        return 1

    def _stub_mlog_ctrl(self, _q: GdbRemote, r: list[int]) -> int:
        cmd, arg0, arg1 = r[4], r[5], r[6]
        self.calls.append(("mlog_ctrl", (cmd, arg0, arg1)))
        if cmd == 2:
            self.mlog_accel_mode = arg0 & 1
        elif cmd == 5:
            self.mlog_usb_auto = arg0 & 1
        elif cmd == 10:
            if arg0 == 0:
                self.mlog_cfg_flags = (self.mlog_cfg_flags & ~1) | (arg1 & 1)
            elif arg0 == 2:
                self.mlog_cfg_flags = (
                    (self.mlog_cfg_flags & ~0x60) | 0x20 | ((arg1 & 1) << 6)
                )
        results = {
            1: self.mlog_accel_mode,
            2: self.mlog_accel_mode,
            3: 1,
            4: self.mlog_usb_auto,
            5: self.mlog_usb_auto,
            6: 1,
            7: FAKE_STATUS_STR_VA,
            9: self.mlog_cfg_flags,
        }
        return results.get(cmd, 0)

    def _stub_ecuc_ctrl(self, _q: GdbRemote, r: list[int]) -> int:
        cmd, arg0 = r[4], r[5]
        self.calls.append(("ecuc_ctrl", (cmd, arg0)))
        if cmd == 1:
            return self.ecuc_enabled
        if cmd == 2:
            self.ecuc_enabled = arg0 & 1
            return self.ecuc_enabled
        return 0

    def _toggle_mmon_tbl0(self, arg1: int) -> int:
        if arg1 in self.mmon_tbl0:
            self.mmon_tbl0.remove(arg1)
            return 0
        if len(self.mmon_tbl0) >= 6:
            return 0xFFFFFFFF
        self.mmon_tbl0.append(arg1)
        return 1

    def _stub_mmon_ctrl(self, _q: GdbRemote, r: list[int]) -> int:
        cmd, arg0, arg1 = r[4], r[5], r[6]
        self.calls.append(("mmon_ctrl", (cmd, arg0, arg1)))
        if cmd == 2:
            self.mmon_warnings = 1 if arg0 else 0
        elif cmd == 4:
            self.mmon_beep = arg0 % 3
        elif cmd == 6:
            self.mmon_peak = arg0 % 3
        elif cmd == 8:
            return self._toggle_mmon_tbl0(arg1)
        results = {
            1: self.mmon_warnings,
            2: self.mmon_warnings,
            3: self.mmon_beep,
            4: self.mmon_beep,
            5: self.mmon_peak,
            6: self.mmon_peak,
            7: 1 if arg1 in self.mmon_tbl0 else 0,
            9: len(self.mmon_tbl0),
            13: self.mmon_boot_load_rc,
            16: 3,
            18: 6,
        }
        return results.get(cmd, 0)

    def _stub_snismo(self, _q: GdbRemote, r: list[int]) -> int:
        self.nismo_mode = r[4]
        self.calls.append(("set_nismo", (r[4],)))
        return 0

    def _stub_ext_boot_load(self, q: GdbRemote, r: list[int]) -> int:
        dev4_conf = r[4]
        self.calls.append(("ext_boot_load", (dev4_conf,)))
        if self.ext_boot_load_mode == "already":
            return 3
        if self.ext_boot_load_mode == "hdd":
            write_u32(q, PAL_BASE_VA, 7)
            q.write_memory(HEAP_HDD_LOADED_VA, b"\x01")
            self.ext_boot_load_mode = "already"
            return 1
        if self.ext_boot_load_mode == "confirmed_def":
            write_u32(q, PAL_BASE_VA, 4)
            if dev4_conf or read_u32(q, DEV4_READY_VA) == 1:
                q.write_memory(HEAP_HDD_LOADED_VA, b"\x01")
                self.ext_boot_load_mode = "already"
                return 2
            return 0
        write_u32(q, PAL_BASE_VA, 4)
        return 0

    def _stub_goto(self, q: GdbRemote, r: list[int]) -> int:
        self.calls.append(("goto", (r[4], r[5])))
        if self.goto_fires_lifecycle:
            close_va = read_u32(q, 0x09EFD1FC)
            open_va = read_u32(q, 0x09EFD214)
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
        *args: int,
        check_abi: bool = True,
    ) -> int:
        r4, r5, r6, r7 = (*args, 0, 0, 0, 0)[:4]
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
                    require_registers_preserved(
                        regs, special=False, scenario=f"call_0x{entry_va:08x}"
                    )
                return regs[0]
            if pc in self._bp_handlers:
                ret = self._bp_handlers[pc](self.qemu, regs) & 0xFFFFFFFF
                self.qemu.write_register(0, ret)
                self.qemu.write_register(REGISTER_PC, regs[REGISTER_PR])
            else:
                raise AssertionError(f"Unexpected stop at PC={pc:#010x}")
        raise AssertionError("Exceeded stub step limit")


def create_ui_harness() -> Iterator[MfdUiHarness]:
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_MFD_UI_BIN.is_file():
        pytest.skip(f"{DEFAULT_MFD_UI_BIN} not built")
    blob = load_mfd_ui_blob(DEFAULT_MFD_UI_BIN)
    with QemuProcess(qemu_bin) as (remote, _):
        yield MfdUiHarness(remote, blob)

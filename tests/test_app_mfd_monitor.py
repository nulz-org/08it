"""QEMU SH-4 executable tests for MFD_MON plugin (ABI v2.0).

Covers:
  - Cold/warm install(0/1) & restore(0/1) including footer_w + 0xEC hook cleanup
  - Default 4 tables byte-exact parity against configs/custom-mfd.toml [tables]
  - view_meta[60..63] registration & 18 UI SIDs (0x5F1F..0x5F30) bind/clear
  - Typed ctrl_cmd (1..12): warnings/beep/peak toggles, table row toggle with 6-row cap
    (-1) and left compaction, Reset Peak (single cid, table 60..63, 0xFF all),
    dynamic strings ("Warning Beep: ...", "Peak Hold: ...", "Edit Table Rows (N / 6)")
  - 50 Hz tick_20ms: Peak Hold (Session + 5s decay after 250 ticks), TOML High & Low
    Warning evaluation, offline suppression, 0.5s hysteresis beep (OFF / Once / Repeat),
    EXT_INPUT_VALUE[27..30] dirty hash publication, off-page warning scanner skipping
    visible PAL slots and visible Table rows
  - Paint hooks (L0/L1/L2): Big (6-row) & Small (4-row) Tabular View with warning row tint,
    Dial peak tick + red center value, Numeric quiet corner peak (NO crimson fill!),
    Small Bar peak line + red title (skipped on Big Eco 20-bar), VIEW_AUTO guard
    (NO dial tick on non-dial stock widgets like GEAR/ACCEL)
  - Main Msg hook (0x09EFD424) & Minimal Borderless Footer Alert (0x01602713 + 0xEC)
  - Atomic A/B persistence (MFDMON.A / MFDMON.B) with CRC-32 & wrap-safe seq_num
"""

from __future__ import annotations

from pathlib import Path
import shutil
import struct
from typing import Any
import zlib

import pytest

from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_BIN,
    MFD_MON_ABI_VERSION,
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_MAGIC,
    MFD_MON_STATE_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
    load_mfd_mon_blob,
    parse_mfd_mon_header,
)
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
from tools.mfd_config import resolve_toml_tables

ROOT = Path(__file__).resolve().parents[1]
CONFIG_TOML = ROOT / "configs" / "custom-mfd.toml"

HEAP_BUF_PTR_VA = 0x0ECCD640
HEAP_BUF_VA = 0x0C600000
EXT_INPUT_VALUE_VA = HEAP_BUF_VA + 0x4200
VIEW_META_VA = HEAP_BUF_VA + 0x4640
PERF_DIRTY_ALL_VA = HEAP_BUF_VA + 0x5384
SLOT_VIEW_VA = HEAP_BUF_VA + 0x5D00

CUR_SCENE_VA = 0x0A171788
PAL_BASE_VA = 0x0C821DFC
WTBL_VA = 0x0C821DB0
UI_STR_BASE_VA = 0x09FE6A60
DEV4_READY_VA = 0x0A170CE8
FONT_TBL_PTR_VA = 0x09FE6958

# Hook pointer table addresses (5 hooks: L0, L1, L2, main_msg, main_open)
HOOK_ADDRS = [
    0x09990D3C,  # 0: L0
    0x09990D40,  # 1: L1
    0x09990D44,  # 2: L2
    0x09EFD424,  # 3: main_msg
    0x09EFD1D8,  # 4: main_open (Screen OPEN -> hooks footer_w before first PAINT!)
]
STK_HOOK_VAs = [0x091EF300 + i * 0x10 for i in range(5)]

# Stock APP.BIN / GDI / VxWorks stubs
STUB_CSYNC = 0x092E2E40
STUB_CRC32 = 0x0905D4E0
STUB_OPEN = 0x0933F560
STUB_READ = 0x0933FA40
STUB_WRITE = 0x0933FAA0
STUB_CLOSE = 0x0933F940
STUB_GETSCR = 0x08AAAA18
STUB_FINDW = 0x08A9A618
STUB_INVAL = 0x08A9A59C
STUB_BEEP = 0x08A83BA8
STUB_GPROP = 0x08A9BA9C
STUB_GSZ = 0x08A982CC
STUB_GFOC = 0x08A99660
STUB_GPRS = 0x08A958DC
STUB_SCTX = 0x091F9C08
STUB_RCTX = 0x091F9C68
STUB_DIMG = 0x091F9CE0
STUB_SCOL = 0x091F9E3C
STUB_SBG = 0x091F9EAC
STUB_DTXT = 0x091F9EC4
STUB_SFNT = 0x0800A090
STUB_SFSZ = 0x0800A0EC
STUB_SFTBL = 0x0800A14C
STUB_A1DC = 0x0800A1DC
STUB_A05C = 0x0800A05C
STUB_75E4 = 0x080075E4
STUB_A498 = 0x0800A498
STUB_A19C = 0x0800A19C
STUB_C364 = 0x0800C364
STUB_G56EC = 0x080056EC
STUB_G7938 = 0x08007938
STUB_G14BDC = 0x08014BDC
STUB_FOOTER_STOCK = 0x091E9F00

SCR_OBJ_VA = 0x0C823000
FOOTER_W_VA = 0x0C823200
STR_SCRATCH_VA = 0x0C701000

# MON_STATE offsets
OFF_MAGIC = 0x00
OFF_INSTALLED = 0x04
OFF_CFG_BOOTED = 0x08
OFF_CFG_SEQ = 0x0C
OFF_WARNINGS = 0x10
OFF_BEEP_MODE = 0x14
OFF_PEAK_MODE = 0x18
OFF_BEEP_REQ = 0x1C
OFF_OFFPAGE_CID = 0x20
OFF_OFFPAGE_VAL = 0x24
OFF_FTR_DIRTY = 0x28
OFF_FTR_LAST = 0x2C
OFF_FOOTER_W = 0x30
OFF_SAVED_FTR = 0x34
OFF_MAIN_ON = 0x38
OFF_TICK_CNT = 0x3C
OFF_SAVED_HOOKS = 0x40
OFF_TABLES = 0x50
OFF_PEAK_HI = 0x0080
OFF_PEAK_LO = 0x0180
OFF_CUR_VAL = 0x0280
OFF_CUR_VALID = 0x0380
OFF_PEAK_VALID = 0x03C0
OFF_WARN_ACTIVE = 0x0400
OFF_BEEP_ARMED = 0x0440
OFF_OK_STREAK = 0x0480
OFF_PEAK_AGE = 0x04C0
OFF_BEEP_CD = 0x0540
OFF_TICK_STYLE = 0x0078
OFF_PEAK_VIEW = 0x007C
OFF_WARN_STREAK = 0x0740
OFF_OFFPAGE_QUAL = 0x07C0
OFF_OFFPAGE_CNT = 0x0800
OFF_OFFPAGE_IDX = 0x0804
OFF_RESET_FLASH = 0x0814
OFF_PAINTING_PEAK = 0x0818


def _u32(q: QemuProcess, va: int) -> int:
    return struct.unpack("<I", q.read_memory(va, 4))[0]


def _s32(q: QemuProcess, va: int) -> int:
    return struct.unpack("<i", q.read_memory(va, 4))[0]


def _u16(q: QemuProcess, va: int) -> int:
    return struct.unpack("<H", q.read_memory(va, 2))[0]


def _u8(q: QemuProcess, va: int) -> int:
    return q.read_memory(va, 1)[0]


def _w32(q: QemuProcess, va: int, val: int) -> None:
    q.write_memory(va, struct.pack("<I", val & 0xFFFFFFFF))


def _ws32(q: QemuProcess, va: int, val: int) -> None:
    q.write_memory(va, struct.pack("<i", val))


def _w16(q: QemuProcess, va: int, val: int) -> None:
    q.write_memory(va, struct.pack("<H", val & 0xFFFF))


def _read_cstr(q: QemuProcess, va: int, max_len: int = 80) -> str:
    raw = q.read_memory(va, max_len)
    nul = raw.find(b"\x00")
    return (raw[:nul] if nul >= 0 else raw).decode("ascii", errors="replace")


class MfdMonHarness:
    def __init__(self, qemu: QemuProcess) -> None:
        self.qemu = qemu
        self.blob = load_mfd_mon_blob(DEFAULT_MFD_MON_BIN)
        self.hdr = parse_mfd_mon_header(self.blob)
        self.files: dict[str, bytes] = {}
        self.mkdirs: list[str] = []
        self.fail_next_write = False
        self._fds: dict[int, tuple[str, int, bytearray | None]] = {}
        self._next_fd = 10
        self.calls: list[tuple[str, tuple[int, ...]]] = []
        self.draw_rects: list[tuple[int, int, int, int, int]] = []  # (x0,y0,x1,y1,day_col)
        self.draw_texts: list[tuple[str, int, int, int, int, int]] = []  # (txt,x,y,w,h,day_col)
        self.cur_day_col = 0
        self.widget_cids: dict[int, int] = {}
        self.widget_sizes: dict[int, tuple[int, int]] = {}
        self._bp_handlers: dict[int, Any] = {}
        self._bp_installed: set[int] = set()
        self.active_screen_id = 0x01A02711
        self.scr_obj_va = SCR_OBJ_VA

    def reset(self) -> None:
        self.files.clear()
        self.mkdirs.clear()
        self.fail_next_write = False
        self._fds.clear()
        self._next_fd = 10
        self.calls.clear()
        self.draw_rects.clear()
        self.draw_texts.clear()
        self.cur_day_col = 0
        self.widget_cids.clear()
        self.widget_sizes.clear()
        self.active_screen_id = 0x01A02711
        self.scr_obj_va = SCR_OBJ_VA

        self.qemu.write_memory(MFD_MON_VA, self.blob)
        self.qemu.write_memory(MFD_MON_STATE_VA, bytes(MFD_MON_STATE_SIZE))
        self.qemu.write_memory(HEAP_BUF_VA, bytes(0x6000))
        _w32(self.qemu, HEAP_BUF_PTR_VA, HEAP_BUF_VA)
        _w32(self.qemu, CUR_SCENE_VA, 1)
        _w32(self.qemu, DEV4_READY_VA, 1)
        _w32(self.qemu, FONT_TBL_PTR_VA, 0x0C702000)

        # Screen & footer widget
        _w32(self.qemu, SCR_OBJ_VA, self.active_screen_id)
        self.qemu.write_memory(FOOTER_W_VA, bytes(0x100))
        _w32(self.qemu, FOOTER_W_VA + 0xEC, STUB_FOOTER_STOCK)
        self.widget_sizes[FOOTER_W_VA] = (460, 44)

        # Seed stock hooks
        for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAs):
            _w32(self.qemu, addr, stk)

        # Seed palettes & widget table (7 widgets, real 12-byte stride at 0x0C821DB0)
        self.qemu.write_memory(PAL_BASE_VA, bytes(11 * 7 * 4))
        self.qemu.write_memory(WTBL_VA, bytes(7 * 12))
        for s in range(7):
            _w32(self.qemu, WTBL_VA + s * 12, 0x0C821010 + s * 0x10)

        # Seed sample strings in UI string table
        self._str_cursor = STR_SCRATCH_VA
        self._seed_str(0x5001, "WATER TEMP")
        self._seed_str(0x5002, "C")
        self._seed_str(0x5003, "OIL TEMP")
        self._seed_str(0x5004, "AFR AVG")
        self._seed_str(0x5005, "AFR")
        self._seed_str(0x5006, "BOOST")
        self._seed_str(0x5007, "bar")
        self._seed_str(0x5008, "BATTERY")
        self._seed_str(0x5009, "V")
        self._seed_str(0x500A, "GEAR")
        self._seed_str(0x500B, "KNOCK CNT")
        self._seed_str(0x500C, "STFT AVG")
        self._seed_str(0x500D, "%")

        # Clear 0x5F1F..0x5F63 and MFDC runtime blob pointer
        for sid in range(0x5F1F, 0x5F64):
            _w32(self.qemu, UI_STR_BASE_VA + sid * 4, 0)
        _w32(self.qemu, 0x0ECCD630, 0)

        # Seed representative view_meta entries:
        # cid 2 (WATER TEMP): int (fmt=1), CAP_DIAL|CAP_NUMERIC, warn_high=110, range 50..130
        self.seed_view_meta(2, fmt=1, caps=0x03, flags=0x02, title_sid=0x5001, unit_sid=0x5002,
                            min_v=50, max_v=130, warn_low=0, warn_high=110, picker_sid=0x5001)
        # cid 3 (OIL TEMP): int (fmt=1), CAP_DIAL|CAP_NUMERIC, warn_high=125, range 60..140
        self.seed_view_meta(3, fmt=1, caps=0x03, flags=0x02, title_sid=0x5003, unit_sid=0x5002,
                            min_v=60, max_v=140, warn_low=0, warn_high=125, picker_sid=0x5003)
        # cid 44 (BATTERY): dec1 (fmt=2, x10), CAP_DIAL|CAP_NUMERIC, warn_low=118 (11.8V), warn_high=152 (15.2V)
        self.seed_view_meta(44, fmt=2, caps=0x03, flags=0x03, title_sid=0x5008, unit_sid=0x5009,
                            min_v=100, max_v=160, warn_low=118, warn_high=152, picker_sid=0x5008)
        # cid 45 (AFR AVG): dec1 (fmt=2, x10), CAP_DIAL|CAP_NUMERIC|CAP_ECO_BAR, warn_low=110, warn_high=158
        self.seed_view_meta(45, fmt=2, caps=0x07, flags=0x03, title_sid=0x5004, unit_sid=0x5005,
                            min_v=100, max_v=180, warn_low=110, warn_high=158, picker_sid=0x5004)
        # cid 8 (SPEED): int (fmt=1), CAP_DIAL|CAP_NUMERIC, VM_FLAG_SPEED_CENTI=0x08 (PACKED_PAIR / 100)
        self.seed_view_meta(8, fmt=1, caps=0x03, flags=0x08, title_sid=0x5006, unit_sid=0,
                            min_v=0, max_v=300, warn_low=0, warn_high=0, picker_sid=0x5006)
        # cid 15 (ABS G): VM_FLAG_GRAPH_F32_PTR=0x04 (float32 ring ptr, MUST be rejected as non-scalar!)
        self.seed_view_meta(15, fmt=3, caps=0x08, flags=0x04, title_sid=0x5006, unit_sid=0,
                            min_v=0, max_v=150, warn_low=0, warn_high=0, picker_sid=0x5006)
        # cid 20 (GEAR): special (CAP_SPECIAL=0x10), NO CAP_DIAL!
        self.seed_view_meta(20, fmt=8, caps=0x10, flags=0x00, title_sid=0x500A, unit_sid=0,
                            min_v=0, max_v=7, warn_low=0, warn_high=0, picker_sid=0x500A)
        # cid 50 (ACTIVE MAP): DIAL_FMT_MAP (fmt=5), discrete enum -> MUST NOT accumulate Peak Hold!
        self.seed_view_meta(50, fmt=5, caps=0x03, flags=0x00, title_sid=0x500A, unit_sid=0,
                            min_v=1, max_v=5, warn_low=0, warn_high=0, picker_sid=0x500A)
        # cid 41 (KNOCK CNT): instant off-page exception (warn_high=3, range 0..20)
        self.seed_view_meta(41, fmt=1, caps=0x03, flags=0x02, title_sid=0x500B, unit_sid=0,
                            min_v=0, max_v=20, warn_low=0, warn_high=3, picker_sid=0x500B)
        # cid 47 (STFT AVG): bipolar (-25..+25), bidirectional peak ticks, warn_low=-15, warn_high=15
        self.seed_view_meta(47, fmt=1, caps=0x07, flags=0x03, title_sid=0x500C, unit_sid=0x500D,
                            min_v=-25, max_v=25, warn_low=-15, warn_high=15, picker_sid=0x500C)

        self._install_stubs()

    def _seed_str(self, sid: int, text: str) -> None:
        raw = text.encode("ascii") + b"\x00"
        self.qemu.write_memory(self._str_cursor, raw)
        _w32(self.qemu, UI_STR_BASE_VA + sid * 4, self._str_cursor)
        self._str_cursor = (self._str_cursor + len(raw) + 3) & ~3

    def seed_view_meta(
        self,
        cid: int,
        *,
        fmt: int,
        caps: int,
        flags: int,
        title_sid: int,
        unit_sid: int,
        min_v: int,
        max_v: int,
        warn_low: int,
        warn_high: int,
        picker_sid: int,
    ) -> None:
        entry = struct.pack(
            "<BBBBHHiiiiHHHH",
            cid, fmt, caps, flags, title_sid, unit_sid,
            min_v, max_v, warn_low, warn_high,
            picker_sid, 0, 0, 0,
        )
        assert len(entry) == 32
        self.qemu.write_memory(VIEW_META_VA + cid * 32, entry)

    def set_sensor(self, cid: int, val: int, valid: bool = True, val1: int = 0) -> None:
        """Write live value into stock INPUT_VALUE (cid < 33) or EXT_INPUT_VALUE[cid-34] (cid >= 34)."""
        if 0 <= cid < 33:
            va = 0x0A1709E0 + cid * 12
            self.qemu.write_memory(va, struct.pack("<Iii", 2 if valid else 0, val, val1))
        elif 34 <= cid <= 55:
            slot = cid - 34
            va = EXT_INPUT_VALUE_VA + slot * 12
            self.qemu.write_memory(va, struct.pack("<Iii", 2 if valid else 0, val, val1))
        else:
            raise ValueError(f"Unsupported test cid={cid} (cid 33 is Blank)")

    def _rec(self, name: str, *args: int) -> int:
        self.calls.append((name, args))
        return 0

    def _install_stubs(self) -> None:
        self._bp_handlers.clear()
        rts_nop = struct.pack("<HH", 0x000B, 0x0009)

        def reg(va: int, fn: Any) -> None:
            self.qemu.write_memory(va, rts_nop)
            self._bp_handlers[va] = fn

        for i, va in enumerate(STK_HOOK_VAs):
            if i == 2:
                def _stk_l2(q: QemuProcess, r: dict[int, int]) -> int:
                    w = r[4]
                    w_val = _s32(q, w + 0x98) if w >= 0x0C000000 else 0
                    w_flg = _u32(q, w + 0x4C) if w >= 0x0C000000 else 0
                    self.calls.append(("stk_hook_2", (w, w_val, w_flg)))
                    return 0
                reg(va, _stk_l2)
            else:
                reg(va, lambda q, r, idx=i: self._rec(f"stk_hook_{idx}", r[4], r[5], r[6], r[7]))

        reg(STUB_FOOTER_STOCK, lambda q, r: self._rec("stk_footer", r[4], r[5], r[6], r[7]))
        reg(STUB_CSYNC, lambda q, r: 0)
        reg(STUB_CRC32, self._stub_crc32)
        reg(STUB_OPEN, self._stub_open)
        reg(STUB_READ, self._stub_read)
        reg(STUB_WRITE, self._stub_write)
        reg(STUB_CLOSE, self._stub_close)
        reg(0x09354F80, self._stub_mkdir)
        reg(STUB_GETSCR, self._stub_getscr)
        reg(STUB_FINDW, lambda q, r: (self._rec("find_w", r[4], r[5]), FOOTER_W_VA if r[5] == 0x01602713 else 0)[1])
        reg(STUB_INVAL, lambda q, r: self._rec("inval", r[4]))
        reg(STUB_BEEP, lambda q, r: self._rec("beep"))
        reg(STUB_GPROP, lambda q, r: self.widget_cids.get(r[4], 0))
        reg(STUB_GSZ, self._stub_gsz)
        reg(STUB_GFOC, lambda q, r: 0)
        reg(STUB_GPRS, lambda q, r: 0)
        reg(STUB_SCTX, lambda q, r: 0)
        reg(STUB_RCTX, lambda q, r: 0)
        reg(STUB_DIMG, lambda q, r: self._rec("dimg", r[5], r[6], r[7]))
        reg(STUB_SCOL, self._stub_scol)
        reg(STUB_SBG, lambda q, r: 0)
        reg(STUB_DTXT, self._stub_dtxt)
        reg(STUB_SFNT, lambda q, r: 0)
        reg(STUB_SFSZ, lambda q, r: 0)
        reg(STUB_SFTBL, lambda q, r: 0)
        reg(STUB_A1DC, lambda q, r: 0)
        reg(STUB_A05C, lambda q, r: 0)
        reg(STUB_75E4, lambda q, r: 0)
        reg(STUB_A498, lambda q, r: 0)
        reg(STUB_A19C, lambda q, r: 0)
        reg(STUB_C364, lambda q, r: 0)
        reg(STUB_G56EC, lambda q, r: 0)
        reg(STUB_G7938, lambda q, r: 0)
        reg(STUB_G14BDC, self._stub_fill_rect)

        if RETURN_SENTINEL not in self._bp_installed:
            self.qemu.insert_breakpoint(RETURN_SENTINEL)
            self._bp_installed.add(RETURN_SENTINEL)
        for va in self._bp_handlers:
            if va not in self._bp_installed:
                self.qemu.insert_breakpoint(va)
                self._bp_installed.add(va)

    def _stub_crc32(self, q: QemuProcess, r: dict[int, int]) -> int:
        # APP.BIN 0x0905D4E0: crc32(seed=r4, buf=r5, len=r6)
        data = q.read_memory(r[5], r[6])
        return zlib.crc32(data, r[4]) & 0xFFFFFFFF

    def _stub_open(self, q: QemuProcess, r: dict[int, int]) -> int:
        path = _read_cstr(q, r[4], 128)
        flags = r[5]
        self._rec("open", flags)
        if flags & 0x200:
            fd = self._next_fd
            self._next_fd += 1
            self._fds[fd] = (path, 0, bytearray())
            return fd
        if path not in self.files:
            return 0xFFFFFFFF
        fd = self._next_fd
        self._next_fd += 1
        self._fds[fd] = (path, 0, None)
        return fd

    def _stub_read(self, q: QemuProcess, r: dict[int, int]) -> int:
        fd, buf, count = r[4], r[5], r[6]
        if fd not in self._fds:
            return 0xFFFFFFFF
        path, pos, wbuf = self._fds[fd]
        if wbuf is not None:
            return 0
        data = self.files[path][pos : pos + count]
        if data:
            q.write_memory(buf, data)
        self._fds[fd] = (path, pos + len(data), None)
        return len(data)

    def _stub_mkdir(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.mkdirs.append(_read_cstr(q, r[4], 128))
        return 0

    def _stub_write(self, q: QemuProcess, r: dict[int, int]) -> int:
        fd, buf, count = r[4], r[5], r[6]
        if fd not in self._fds:
            return 0xFFFFFFFF
        if self.fail_next_write:
            self.fail_next_write = False
            return 0
        path, pos, wbuf = self._fds[fd]
        assert wbuf is not None
        data = q.read_memory(buf, count)
        wbuf.extend(data)
        self._fds[fd] = (path, pos + len(data), wbuf)
        return len(data)

    def _stub_close(self, q: QemuProcess, r: dict[int, int]) -> int:
        fd = r[4]
        if fd in self._fds:
            path, _, wbuf = self._fds.pop(fd)
            if wbuf is not None:
                self.files[path] = bytes(wbuf)
        return 0

    def _stub_getscr(self, q: QemuProcess, r: dict[int, int]) -> int:
        scr_va = getattr(self, "scr_obj_va", SCR_OBJ_VA)
        _w32(q, scr_va, self.active_screen_id)
        return scr_va

    def _stub_gsz(self, q: QemuProcess, r: dict[int, int]) -> int:
        w, h = self.widget_sizes.get(r[4], (260, 182))
        _w16(q, r[5], w)
        _w16(q, r[6], h)
        return 0

    def _stub_scol(self, q: QemuProcess, r: dict[int, int]) -> int:
        self.cur_day_col = r[5]
        return 0

    def _stub_fill_rect(self, q: QemuProcess, r: dict[int, int]) -> int:
        # 0x08014BDC(r4=gc, r5=x0, r6=y0, r7=x1, @(0,sp)=y1)
        x0 = struct.unpack("<i", struct.pack("<I", r[5]))[0]
        y0 = struct.unpack("<i", struct.pack("<I", r[6]))[0]
        x1 = struct.unpack("<i", struct.pack("<I", r[7]))[0]
        y1 = _s32(q, r[15])
        self.draw_rects.append((x0, y0, x1, y1, self.cur_day_col))
        return 0

    def _stub_dtxt(self, q: QemuProcess, r: dict[int, int]) -> int:
        sp = r[15]
        h, _maxc, str_ptr, _align = struct.unpack("<4I", q.read_memory(sp, 16))
        txt = _read_cstr(q, str_ptr, 64) if str_ptr else ""
        self.draw_texts.append((txt, r[5], r[6], r[7], h, self.cur_day_col))
        return 0

    def call(self, pc: int, args: dict[int, int] | None = None, *, check_abi: bool = True) -> int:
        self.qemu.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        seed_registers(self.qemu, pc=pc, arguments=args or {})
        steps = 0
        while True:
            stop = self.qemu.continue_execution()
            regs = self.qemu.read_registers()
            cur_pc = regs[REGISTER_PC]
            if cur_pc == RETURN_SENTINEL:
                if check_abi:
                    require_registers_preserved(regs, special=False, scenario=f"pc={pc:#x}")
                return regs[0]
            if cur_pc in self._bp_handlers:
                ret = self._bp_handlers[cur_pc](self.qemu, regs)
                self.qemu.write_register(0, (ret or 0) & 0xFFFFFFFF)
                self.qemu.write_register(REGISTER_PC, regs[REGISTER_PR])
                steps += 1
                if steps > 600:
                    raise AssertionError(f"Too many stub calls ({steps}) from {pc:#x}")
                continue
            raise AssertionError(f"Unexpected stop {stop} at PC={cur_pc:#x} (PR={regs[REGISTER_PR]:#x})")


@pytest.fixture(scope="module")
def harness() -> Any:
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_MFD_MON_BIN.is_file():
        pytest.skip(f"{DEFAULT_MFD_MON_BIN} not built")
    with QemuProcess(qemu_bin) as (remote, _):
        yield MfdMonHarness(remote)


def test_install_restore_toml_parity_and_ctrl_cmd(harness: MfdMonHarness) -> None:
    harness.reset()
    q = harness.qemu
    h = harness.hdr
    assert h["magic"] == MFD_MON_MAGIC
    assert h["abi_ver"] == MFD_MON_ABI_VERSION
    assert h["state_va"] == MFD_MON_STATE_VA

    # Cold install(0)
    assert harness.call(h["install_va"], {4: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_INSTALLED) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_WARNINGS) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_MODE) == 0  # OFF by default!
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_MODE) == 1  # Session by default!

    # Verify default 4 tables match configs/custom-mfd.toml [tables] byte-for-byte!
    expected_tables = resolve_toml_tables(CONFIG_TOML)
    for ti in range(4):
        got = tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES + ti * 6, 6))
        assert got == expected_tables[ti], f"Table {ti+1} default mismatch: {got} vs {expected_tables[ti]}"

    # Verify view_meta[60..63] registered & 18 UI SIDs (0x5F1F..0x5F30) bound!
    for i, cid in enumerate(range(60, 64)):
        vm = q.read_memory(VIEW_META_VA + cid * 32, 32)
        assert vm[0] == cid
        assert vm[2] == 0x10  # CAP_SPECIAL
        assert struct.unpack_from("<H", vm, 4)[0] == 0x5F23 + i
        assert struct.unpack_from("<H", vm, 0x18)[0] == 0x5F1F + i
    for sid in range(0x5F1F, 0x5F37):
        ptr = _u32(q, UI_STR_BASE_VA + sid * 4)
        assert ptr != 0, f"SID {sid:#x} unbound!"
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2A * 4)) == "Warning Beep: OFF"
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2B * 4)) == "Peak Hold: Session"

    # Typed ctrl_cmd toggles & table row editor (6-row cap + left compaction!)
    assert harness.call(h["ctrl_va"], {4: 9, 5: 0}) == 6
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2F * 4)) == "Edit Table Rows  (6 / 6)"
    # Adding 7th row to full table 0 returns -1 (0xFFFFFFFF)
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 20}) == 0xFFFFFFFF
    # Removing cid 3 (index 1 of table 0) returns 0 and compacts left!
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 3}) == 0
    assert harness.call(h["ctrl_va"], {4: 7, 5: 0, 6: 3}) == 0
    assert harness.call(h["ctrl_va"], {4: 9, 5: 0}) == 5
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2F * 4)) == "Edit Table Rows  (5 / 6)"
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (2, 45, 7, 41, 44, 0)
    # Adding cid 20 now succeeds (returns 1) in slot 5
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 20}) == 1
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (2, 45, 7, 41, 44, 20)

    # Toggle warnings / beep / peak via ctrl_cmd & check atomic A/B MFDMON.A/B persistence!
    assert harness.call(h["ctrl_va"], {4: 4, 5: 1}) == 1  # Beep -> Once
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2A * 4)) == "Warning Beep: Once"
    assert harness.call(h["ctrl_va"], {4: 6, 5: 2}) == 2  # Peak -> 5s Decay
    assert _read_cstr(q, _u32(q, UI_STR_BASE_VA + 0x5F2B * 4)) == "Peak Hold: 5s Decay"
    assert harness.call(h["ctrl_va"], {4: 11}) == 0  # SAVE_CFG
    assert "/dev4/USER/MFD/MTR/MFDMON.A" in harness.files or "/dev4/USER/MFD/MTR/MFDMON.B" in harness.files

    # Warm restore(1) & install(1) preserves edited tables & settings!
    assert harness.call(h["restore_va"], {4: 1}) == 0
    assert harness.call(h["install_va"], {4: 1}) == 0
    assert harness.call(h["ctrl_va"], {4: 3}) == 1
    assert harness.call(h["ctrl_va"], {4: 5}) == 2
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (2, 45, 7, 41, 44, 20)

    # Hook footer widget via main_msg_hook, then cold restore(0) MUST unhook footer_w + 0xEC too!
    mm_hook = _u32(q, HOOK_ADDRS[3])
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert _u32(q, FOOTER_W_VA + 0xEC) != STUB_FOOTER_STOCK

    assert harness.call(h["restore_va"], {4: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_INSTALLED) == 0
    assert _u32(q, FOOTER_W_VA + 0xEC) == STUB_FOOTER_STOCK
    for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAs):
        assert _u32(q, addr) == stk
    for sid in range(0x5F1F, 0x5F64):
        assert _u32(q, UI_STR_BASE_VA + sid * 4) == 0

    # Cold reboot install(0) + MON_CMD_BOOT_LOAD (13) tests all 4 return codes (0, 1, 2, 3)!
    saved_files = dict(harness.files)
    # 1) Cold-init guard: ctrl_cmd before install(0) returns 0 without touching MON_STATE!
    harness.reset()
    _w32(q, 0x0A170CE8, 0)
    assert harness.call(h["ctrl_va"], {4: 13, 5: 1}) == 0
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 0

    # No files + dev4_ready=0 + dev4_confirmed=0 -> rc=0 (PROVISIONAL, cfg_boot_done stays 0!)
    assert harness.call(h["install_va"], {4: 0}) == 0
    # Verify mon_main_msg_hook does ZERO open() calls while 0x0A170CE8 == 0 (no I/O storm!)
    mm_hook = _u32(q, HOOK_ADDRS[3])
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert not any(name == "open" for (name, _) in harness.calls)

    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 0
    # 2) Same, now dev4_confirmed=1 -> rc=2 (CONFIRMED_DEFAULTS, cfg_boot_done=1), next call -> rc=3!
    assert harness.call(h["ctrl_va"], {4: 13, 5: 1}) == 2
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 1
    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 3

    # Verify mkdir before write & cfg_seq unchanged on short write failure!
    harness.mkdirs.clear()
    harness.fail_next_write = True
    assert harness.call(h["ctrl_va"], {4: 11}) == 0
    assert "/dev4/USER/MFD" in harness.mkdirs and "/dev4/USER/MFD/MTR" in harness.mkdirs
    assert _u32(q, MFD_MON_STATE_VA + 0x0C) == 0  # seq NOT committed on failed write!
    assert harness.call(h["ctrl_va"], {4: 11}) == 0
    assert _u32(q, MFD_MON_STATE_VA + 0x0C) == 1  # committed on verified 64 B write!

    # 3) Cold reboot with saved MFDMON.A/B while 0x0A170CE8 == 0 -> rc=1 (LOADED_FROM_HDD on frame 0!)
    harness.reset()
    harness.files.update(saved_files)
    _w32(q, 0x0A170CE8, 0)
    assert harness.call(h["install_va"], {4: 0}) == 0
    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 1
    assert _u32(q, MFD_MON_STATE_VA + 0x08) == 1
    assert harness.call(h["ctrl_va"], {4: 13, 5: 0}) == 3  # ALREADY_LOADED
    assert harness.call(h["ctrl_va"], {4: 3}) == 1
    assert harness.call(h["ctrl_va"], {4: 5}) == 2
    assert tuple(q.read_memory(MFD_MON_STATE_VA + OFF_TABLES, 6)) == (2, 45, 7, 41, 44, 20)


def test_tick_peak_hold_warnings_hysteresis_and_offpage_scan(harness: MfdMonHarness) -> None:
    harness.reset()
    q = harness.qemu
    h = harness.hdr
    assert harness.call(h["install_va"], {4: 0}) == 0

    # Put Table 1 (cid 60) on Page 1 slot 0, OIL TEMP (cid 3) on slot 3, BATTERY (cid 44) off-page!
    # Wait: Table 1 contains [2, 3, 45, 7, 41, 44], so remove cid 44 from Table 1 first so cid 44 is truly off-page!
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 44}) == 0
    _w32(q, PAL_BASE_VA + 0 * 4, 60)  # Table 1 visible
    _w32(q, PAL_BASE_VA + 3 * 4, 3)   # OIL TEMP visible

    # Seed normal online values
    harness.set_sensor(2, 92, valid=True)    # WATER TEMP = 92 C (< 110)
    harness.set_sensor(3, 98, valid=True)    # OIL TEMP = 98 C (< 125)
    harness.set_sensor(44, 138, valid=True)  # BATTERY = 13.8 V (11.8..15.2)
    harness.set_sensor(45, 147, valid=True)  # AFR AVG = 14.7

    assert harness.call(h["tick_va"], {4: 1, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 92
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 2) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0
    # Table 1..4 dirty hashes published to EXT_INPUT_VALUE[26..29] (cid 60..63 - 34), slot 30 untouched!
    for tbl_i in range(4):
        assert _u32(q, EXT_INPUT_VALUE_VA + (26 + tbl_i) * 12) == 2
    assert _u32(q, EXT_INPUT_VALUE_VA + 30 * 12) == 0, "Out-of-bounds EXT_INPUT_VALUE[30] MUST stay zero!"

    # Verify VM_FLAG_SPEED_CENTI (cid 8 PACKED_PAIR): (0<<16)|8450 -> round(84.50) = 85; (2<<16)|0x49F0 = 150000 -> 1500
    harness.set_sensor(8, 0, valid=True, val1=8450)
    # Verify VM_FLAG_GRAPH_F32_PTR (cid 15): float32 ring pointer MUST be rejected as invalid (0)!
    harness.set_sensor(15, 0x0C601234, valid=True)
    # Verify DIAL_FMT_MAP (cid 50) & DIAL_FMT_GEAR (cid 20): cur_val updates, peak_valid stays 0!
    harness.set_sensor(50, 3, valid=True)
    harness.set_sensor(20, 4, valid=True)
    assert harness.call(h["tick_va"], {4: 99, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + 0x280 + 8 * 4) == 85
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 8 * 4) == 85
    assert _u8(q, MFD_MON_STATE_VA + 0x380 + 15) == 0  # GRAPH_F32_PTR rejected!
    assert _s32(q, MFD_MON_STATE_VA + 0x280 + 50 * 4) == 3
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 50) == 0  # MAP skips Peak Hold!
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 20) == 0  # GEAR skips Peak Hold!
    harness.set_sensor(8, 0, valid=False)
    harness.set_sensor(15, 0, valid=False)
    harness.set_sensor(50, 0, valid=False)
    harness.set_sensor(20, 0, valid=False)

    # Spike WATER TEMP to 114 C (>= 110 warn_high), keep beep OFF (default!)
    harness.set_sensor(2, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 2, 5: 0}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 2) == 1
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 114
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0  # Beep default OFF!
    # WATER TEMP (cid 2) IS inside visible Table 1 -> MUST NOT trigger off-page footer alert!
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0

    # Drop BATTERY (cid 44, off-page!) to 11.4 V (<= 11.8 warn_low) with Beep = Once (1)!
    # Off-page footer requires 5.0s sustain (250 ticks) for non-knock parameters, while beep fires immediately!
    assert harness.call(h["ctrl_va"], {4: 4, 5: 1}) == 1
    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 3, 5: 0}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 44) == 2  # Low warning!
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0      # Suppressed (< 5.0s sustain)!
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 1         # Beep fired once!

    # Next tick still warning -> beep disarmed (does NOT re-fire in Once mode)
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    assert harness.call(h["tick_va"], {4: 4, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0

    # Sustain BATTERY warning to 249 ticks (still 0), then 250th tick qualifies for off-page footer!
    for t in range(247):
        assert harness.call(h["tick_va"], {4: 5 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0      # 249 ticks -> not yet!
    assert harness.call(h["tick_va"], {4: 252, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 44     # 250 ticks (5.0s) -> qualified!
    assert _s32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_VAL) == 114

    # A5: Returning to OK immediately clears offpage_cid (never displays a normal value in red footer!)
    # AND pulls warn_streak back to 225 (0.5s anti-strobe margin) so 1-LSB jitter never strobes at 50 Hz,
    # while a sustained return to warning re-qualifies in 25 ticks (0.5s) instead of waiting 5.0s!
    harness.set_sensor(44, 138, valid=True)
    for t in range(5):
        assert harness.call(h["tick_va"], {4: 253 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0      # Cleared immediately on OK (A5)!
    # 1-tick bounce back to warning MUST NOT strobe footer immediately (warn_streak = 226 < 250)!
    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 260, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0      # Anti-strobe holds!
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0
    # 24 more ticks in warning (total 25 ticks = 0.5s) -> fast re-qualify!
    for t in range(24):
        assert harness.call(h["tick_va"], {4: 261 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 44     # Fast 0.5s re-qualify!

    # Sustained 26-tick OK (>= 0.5s) -> re-arms beep; footer cleared immediately while streak still >= 225 (< 2.0s)
    harness.set_sensor(44, 138, valid=True)
    for t in range(26):
        assert harness.call(h["tick_va"], {4: 285 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    # Complete 100 ticks (2.0s) continuous OK -> resets warn_streak so next warning needs full 5.0s sustain!
    for t in range(74):
        assert harness.call(h["tick_va"], {4: 311 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    harness.set_sensor(44, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 385, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0      # Streak was reset at 2.0s!

    # Remove cid 41 from Table 1 so KNOCK CNT is off-page -> MUST trigger IMMEDIATELY on tick 1!
    assert harness.call(h["ctrl_va"], {4: 8, 5: 0, 6: 41}) == 0
    harness.set_sensor(41, 5, valid=True)
    assert harness.call(h["tick_va"], {4: 366, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 41
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 1

    # Sustain BATTERY (cid 44) to 250 ticks alongside KNOCK CNT -> 2-item carousel rotates every 150 ticks (3.0s)!
    for t in range(249):
        assert harness.call(h["tick_va"], {4: 367 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 2
    first_cid = _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID)
    assert first_cid in (41, 44)
    for t in range(150):
        assert harness.call(h["tick_va"], {4: 620 + t, 5: 0}) == 0
    second_cid = _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID)
    assert second_cid in (41, 44) and second_cid != first_cid

    # Global Repeat beep metronome: with simultaneous warnings active (WATER TEMP + KNOCK CNT + BATTERY),
    # Repeat mode (beep_mode=2) MUST fire a steady single-rhythm cadence every 20 ticks (0.40s) with ZERO bursts,
    # and stop immediately once all warnings clear!
    assert harness.call(h["ctrl_va"], {4: 4, 5: 2}) == 2  # Beep = Repeat
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    _w32(q, MFD_MON_STATE_VA + 0x818, 0)  # global_beep_cd = 0
    beep_ticks: list[int] = []
    for t in range(65):
        assert harness.call(h["tick_va"], {4: 700 + t, 5: 0}) == 0
        if _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) != 0:
            beep_ticks.append(t)
            _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    assert beep_ticks == [0, 20, 40, 60], f"Expected steady 20-tick Repeat metronome, got {beep_ticks}"
    # Clear all active warnings -> stops immediately!
    harness.set_sensor(2, 90, valid=True)
    harness.set_sensor(41, 0, valid=True)
    harness.set_sensor(44, 138, valid=True)
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    for t in range(30):
        assert harness.call(h["tick_va"], {4: 800 + t, 5: 0}) == 0
        assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0
    # Once mode (beep_mode=1): 12-tick (0.24s) anti-burst guard suppresses a simultaneous second onset!
    assert harness.call(h["ctrl_va"], {4: 4, 5: 1}) == 1
    harness.set_sensor(2, 114, valid=True)
    assert harness.call(h["tick_va"], {4: 840, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 1
    _w32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ, 0)
    harness.set_sensor(41, 5, valid=True)  # Second warning 1 tick later -> suppressed by 12-tick guard!
    assert harness.call(h["tick_va"], {4: 841, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_BEEP_REQ) == 0

    # Offline sensor -> immediately clears warn_active & offpage_qual (zero false warnings!)
    harness.set_sensor(41, 0, valid=False)
    harness.set_sensor(44, 0, valid=False)
    assert harness.call(h["tick_va"], {4: 780, 5: 0}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_WARN_ACTIVE + 44) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0

    # Peak Hold 5s decay (mode=2): WATER TEMP settles at 95 (within [92..114]) -> decays after 250 ticks!
    assert harness.call(h["ctrl_va"], {4: 6, 5: 2}) == 2
    _w32(q, HEAP_BUF_VA + 0x5384, 0)
    harness.set_sensor(2, 95, valid=True)
    for t in range(249):
        assert harness.call(h["tick_va"], {4: 50 + t, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 114  # still holding at 249 ticks
    assert harness.call(h["tick_va"], {4: 300, 5: 0}) == 0
    assert _s32(q, MFD_MON_STATE_VA + OFF_PEAK_HI + 2 * 4) == 95   # decayed at tick 250!
    assert _u32(q, HEAP_BUF_VA + 0x5384) == 1                      # A7: decay expiry sets perf_cache.dirty_all!
    # A7 anti-churn: static sensor (peak_hi == peak_lo == cur_val) MUST NOT set dirty_all on next 250-tick expiry!
    _w32(q, HEAP_BUF_VA + 0x5384, 0)
    for t in range(250):
        assert harness.call(h["tick_va"], {4: 301 + t, 5: 0}) == 0
    assert _u32(q, HEAP_BUF_VA + 0x5384) == 0                      # Static sensor does NOT churn dirty_all!

    # Reset Peak ctrl_cmd(10, 2) clears peak_valid[2]
    assert harness.call(h["ctrl_va"], {4: 10, 5: 2}) == 0
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 2) == 0


def test_paint_tabular_overlays_and_minimal_footer(harness: MfdMonHarness) -> None:
    harness.reset()
    q = harness.qemu
    h = harness.hdr
    assert harness.call(h["install_va"], {4: 0}) == 0

    # Seed live values: WATER TEMP = 114 C (warn!), OIL TEMP = 98 C (normal), AFR AVG = 14.7, BATTERY offline
    harness.set_sensor(2, 114, valid=True)
    harness.set_sensor(3, 98, valid=True)
    harness.set_sensor(45, 147, valid=True)
    harness.set_sensor(44, 0, valid=False)
    assert harness.call(h["tick_va"], {4: 1, 5: 0}) == 0

    l2_hook = _u32(q, HOOK_ADDRS[2])
    mm_hook = _u32(q, HOOK_ADDRS[3])

    # 1. Big Tabular View (cid 60, 522x366): 6 rows, red tint on warning row, "---" on offline!
    w_tbl = 0x0C821010
    harness.widget_cids[w_tbl] = 60
    harness.widget_sizes[w_tbl] = (522, 366)
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_tbl, 5: 0x0C703000, 6: 10, 7: 50})
    # NO row background fill (0x003E0A0D) and NO 3px outer border; red value+unit only!
    assert not any(col == 0x003E0A0D for (_, _, _, _, col) in harness.draw_rects)
    assert any(txt == "114" and col == 0x00FF3838 for (txt, _, _, _, _, col) in harness.draw_texts)
    assert any(txt == "98" and col == 0x00EEF0F4 for (txt, _, _, _, _, col) in harness.draw_texts)
    assert any(txt == "14.7" for (txt, _, _, _, _, _) in harness.draw_texts)
    assert any(txt == "---" for (txt, _, _, _, _, _) in harness.draw_texts)

    # 1b. Table 3 (cid 62) DIAL_FMT_GEAR (cid 20, row 1): verify R35 (val >> 22) decoding for all gear states
    w_t3 = 0x0C821018
    harness.widget_cids[w_t3] = 62
    harness.widget_sizes[w_t3] = (260, 182)
    gear_cases = [
        (7 << 22, True, "P"),
        (8 << 22, True, "R"),
        (9 << 22, True, "N"),
        (0x40 << 22, True, "D"),
        ((0x40 | 3) << 22, True, "D3"),
        (4 << 22, True, "M4"),
        (0, True, "-"),
        (10 << 22, True, "-"),
        (0, False, "---"),
    ]
    for idx_g, (raw_word, is_valid, expected_txt) in enumerate(gear_cases):
        harness.set_sensor(20, raw_word, valid=is_valid)
        assert harness.call(h["tick_va"], {4: 500 + idx_g, 5: 0}) == 0
        harness.draw_texts.clear()
        harness.call(l2_hook, {4: w_t3, 5: 0x0C703000, 6: 534, 7: 234})
        texts = [txt for (txt, _, _, _, _, _) in harness.draw_texts]
        assert expected_txt in texts, f"gear word 0x{raw_word:08x} expected {expected_txt!r}, got {texts}"
    harness.set_sensor(20, 0, valid=False)

    # 2. Digital Numeric (cid 3, VIEW_NUMERIC=2): ZERO overlay rects AND ZERO corner peak text!
    w_num = 0x0C821020  # slot 1
    harness.widget_cids[w_num] = 3
    harness.widget_sizes[w_num] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 1, bytes([2]))  # VIEW_NUMERIC
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert len(harness.draw_rects) == 0 and len(harness.draw_texts) == 0

    # 3. Dial overlay (cid 2, VIEW_DIAL=1, warning active): red radial peak tick ONLY, NO red center digit repaint / NO black box!
    w_dial = 0x0C821030  # slot 2
    harness.widget_cids[w_dial] = 2
    harness.widget_sizes[w_dial] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 2, bytes([1]))  # VIEW_DIAL
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 534, 7: 50})
    assert any(col == 0x00FF3838 for (_, _, _, _, col) in harness.draw_rects)
    assert not any(col == 0x00030405 for (_, _, _, _, col) in harness.draw_rects), "MUST NOT paint black cutout box!"
    assert len(harness.draw_texts) == 0, "MUST NOT repaint center digits on dials!"

    # 3b. Bidirectional Dial ticks on AFR AVG (cid 45: min=100, max=180, warn_low=110, warn_high=158):
    #     Feed 108 (red peak_lo) then 148 (amber peak_hi) -> draws BOTH red peak_lo and amber peak_hi ticks!
    harness.set_sensor(45, 108, valid=True)
    assert harness.call(h["tick_va"], {4: 2, 5: 0}) == 0
    harness.set_sensor(45, 148, valid=True)
    assert harness.call(h["tick_va"], {4: 3, 5: 0}) == 0
    harness.widget_cids[w_dial] = 45
    # Small Dial (260x182): exact center (130,54), on-scale tick r=84..98 (7 centered 3x3 steps * 2 ticks = 14 rects)
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert any(col == 0x00FF3838 for (_, _, _, _, col) in harness.draw_rects)
    assert any(col == 0x00E8AE3A for (_, _, _, _, col) in harness.draw_rects)
    assert len(harness.draw_rects) == 14
    # Big Dial (522x366): exact center (260,129), on-scale tick r=171..191 (7 centered 3x3 steps * 2 ticks = 14 rects)
    harness.widget_sizes[w_dial] = (522, 366)
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert len(harness.draw_rects) == 14
    # Verify exact 12-o'clock geometry (AFR AVG = 14.0 -> 90 deg -> x0=259, x1=262, y0=129+172-1=300..129+190-1=318)
    harness.set_sensor(45, 140, valid=True)
    assert harness.call(h["ctrl_va"], {4: 10, 5: 45}) == 0
    assert harness.call(h["tick_va"], {4: 4, 5: 0}) == 0
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert harness.draw_rects[0][:4] == (259, 300, 262, 303), harness.draw_rects[0]
    assert harness.draw_rects[-1][:4] == (259, 318, 262, 321), harness.draw_rects[-1]
    # Restore bidirectional peaks (108 red low + 148 amber high) for Small Bar check below
    harness.set_sensor(45, 108, valid=True)
    assert harness.call(h["tick_va"], {4: 5, 5: 0}) == 0
    harness.set_sensor(45, 148, valid=True)
    assert harness.call(h["tick_va"], {4: 6, 5: 0}) == 0
    harness.widget_sizes[w_dial] = (260, 182)
    harness.widget_cids[w_dial] = 2

    # 4. VIEW_AUTO guard on GEAR (cid 20, special widget): MUST draw ZERO overlay rects/texts!
    w_gear = 0x0C821040  # slot 3
    harness.widget_cids[w_gear] = 20
    harness.widget_sizes[w_gear] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 3, bytes([0]))  # VIEW_AUTO
    harness.set_sensor(20, 3, valid=True)
    assert harness.call(h["tick_va"], {4: 4, 5: 0}) == 0
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_gear, 5: 0x0C703000, 6: 10, 7: 50})
    assert len(harness.draw_rects) == 0 and len(harness.draw_texts) == 0

    # 5. Small Bar overlay (cid 45, VIEW_ECO_BAR=3 Small): exact 13px ticks on left vertical scale axis (x=79..92), NO red title!
    w_bar = 0x0C821050  # slot 4
    harness.widget_cids[w_bar] = 45
    harness.widget_sizes[w_bar] = (260, 182)
    q.write_memory(SLOT_VIEW_VA + 4, bytes([3]))  # VIEW_ECO_BAR
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_bar, 5: 0x0C703000, 6: 0, 7: 0})
    assert any(x0 == 79 and x1 == 92 and col == 0x00E8AE3A for (x0, _, x1, _, col) in harness.draw_rects)
    assert any(x0 == 79 and x1 == 92 and col == 0x00FF3838 for (x0, _, x1, _, col) in harness.draw_rects)
    assert len(harness.draw_texts) == 0, "Bar overlay MUST NOT draw red title!"

    # 6. Minimal off-page footer alert (0x01602713 + 0xEC): sustain WATER TEMP (cid 2) off-page for 250 ticks -> "WATER TEMP  114 C"
    open_hook = _u32(q, HOOK_ADDRS[4])
    assert MFD_MON_VA <= open_hook < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE
    _w32(q, FOOTER_W_VA + 0xEC, STUB_FOOTER_STOCK)
    harness.calls.clear()
    assert harness.call(open_hook, {4: SCR_OBJ_VA, 5: 4, 6: 0, 7: 0}) == 0
    assert any(name == "stk_hook_4" for (name, _) in harness.calls)
    ftr_hook = _u32(q, FOOTER_W_VA + 0xEC)
    assert ftr_hook != STUB_FOOTER_STOCK
    # Put OIL TEMP on PAL (WATER TEMP not visible!) -> sustain 250 ticks so offpage_cid = 2
    _w32(q, PAL_BASE_VA, 3)
    for t in range(250):
        assert harness.call(h["tick_va"], {4: 10 + t, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 2
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 1
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(txt == "WATER TEMP  114 C" and col == 0x00FF3838 for (txt, _, _, _, _, col) in harness.draw_texts)
    # Zero-overdraw 8-step horizontal crimson gradient: 2 black strips + 16 wing bands + 1 center band = 19 rects
    assert len(harness.draw_rects) == 19
    assert any(col == 0x003C0609 for (_, _, _, _, col) in harness.draw_rects)

    # Add KNOCK CNT (cid 41, instant off-page!) -> count == 2 -> "[1/2] ..." prefix!
    harness.set_sensor(41, 4, valid=True)
    assert harness.call(h["tick_va"], {4: 265, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CNT) == 2
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(txt.startswith("[1/2] ") and col == 0x00FF3838 for (txt, _, _, _, _, col) in harness.draw_texts)

    # Simulate page recreation without OPEN (fresh footer_w with stock paint fn & synced dirty_rev):
    # mon_main_msg_hook MUST re-hook footer_w AND immediately invalidate it while offpage_cid != 0!
    _w32(q, FOOTER_W_VA + 0xEC, STUB_FOOTER_STOCK)
    dirty_rev = _u32(q, MFD_MON_STATE_VA + 0x28)
    _w32(q, MFD_MON_STATE_VA + 0x2C, dirty_rev)
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert _u32(q, FOOTER_W_VA + 0xEC) == ftr_hook
    assert any(name == "inval" and args == (FOOTER_W_VA,) for (name, args) in harness.calls)

    # B5 UAF-safe cache test:
    # - Same live scr_w + already-hooked footer_w -> skips HMS_findWidget!
    # - Recreated scr_w (e.g., HMS_gotoScreen self-reload on bank switch) -> MUST NOT trust stale footer_w, calls HMS_findWidget!
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert not any(name == "find_w" for (name, _) in harness.calls)
    harness.scr_obj_va = SCR_OBJ_VA + 0x100
    harness.calls.clear()
    harness.call(mm_hook, {4: 0, 5: 0, 6: 0, 7: 0})
    assert any(name == "find_w" for (name, _) in harness.calls)
    harness.scr_obj_va = SCR_OBJ_VA

    # 7. Peak Replay Peak MAX / Peak MIN / Peak Reset (ctrl_cmd 14, 15, 17) + L2 widget-field swap + Table peak display!
    # Seed cid 3 (OIL TEMP): cur=98, peak_hi=128, peak_lo=85
    harness.set_sensor(3, 128, valid=True)
    assert harness.call(h["tick_va"], {4: 266, 5: 0}) == 0
    harness.set_sensor(3, 85, valid=True)
    assert harness.call(h["tick_va"], {4: 267, 5: 0}) == 0
    harness.set_sensor(3, 98, valid=True)
    assert harness.call(h["tick_va"], {4: 268, 5: 0}) == 0

    # Prepare live widget memory for w_num (widget+0x98 = live 98, widget+0x4C = 0x10 valid)
    _w32(q, w_num + 0x98, 98)
    _w32(q, w_num + 0x4C, 0x10)

    # Short press -> PEAK MAX (1): immediately invalidates all 7 live widgets + footer, Table shows 128 red,
    # L2 passes peak_hi (128, invalid=0) into saved_hooks[2] via widget+0x98/+0x4C and restores live (98, 0x10)!
    harness.calls.clear()
    assert harness.call(h["ctrl_va"], {4: 14, 5: 0}) == 1
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_VIEW) == 1
    assert any(name == "inval" and args == (w_num,) for (name, args) in harness.calls)
    assert any(name == "inval" and args == (FOOTER_W_VA,) for (name, args) in harness.calls)
    harness.draw_rects.clear()
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(txt == "PEAK MAX" and col == 0x00E8AE3A for (txt, _, _, _, _, col) in harness.draw_texts)
    assert len(harness.draw_rects) == 19
    assert any(col == 0x003C2D09 for (_, _, _, _, col) in harness.draw_rects)
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_tbl, 5: 0x0C703000, 6: 10, 7: 50})
    assert any(txt == "128" and col == 0x00FF3838 for (txt, _, _, _, _, col) in harness.draw_texts)
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 128, 0x10)) in harness.calls
    assert _s32(q, w_num + 0x98) == 98 and _u32(q, w_num + 0x4C) == 0x10

    # Second short press -> PEAK MIN (2): L2 passes peak_lo (85, invalid=0) & Table shows 85!
    assert harness.call(h["ctrl_va"], {4: 14, 5: 0}) == 2
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(txt == "PEAK MIN" and col == 0x00E8AE3A for (txt, _, _, _, _, col) in harness.draw_texts)
    harness.draw_texts.clear()
    harness.call(l2_hook, {4: w_tbl, 5: 0x0C703000, 6: 10, 7: 50})
    assert any(txt == "85" for (txt, _, _, _, _, _) in harness.draw_texts)
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 85, 0x10)) in harness.calls
    assert _s32(q, w_num + 0x98) == 98 and _u32(q, w_num + 0x4C) == 0x10

    # SPEED_CENTI (cid 8, peak=142) -> widget+0x98 receives 14200 (142 * 100)!
    harness.set_sensor(8, 0, valid=True, val1=14200)
    assert harness.call(h["tick_va"], {4: 269, 5: 0}) == 0
    harness.widget_cids[w_num] = 8
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 14200, 0x10)) in harness.calls
    # A1: peak_valid == 0 (cid 44 offline, safe=[119,151] -> midpoint=135) -> widget+0x4C gets invalid bit 0 (0x11)
    # AND widget+0x98 receives neutral non-warning value 135 so stock 0x091F28AC NEVER paints red glow behind "***"!
    harness.widget_cids[w_num] = 44
    harness.calls.clear()
    harness.call(l2_hook, {4: w_num, 5: 0x0C703000, 6: 534, 7: 234})
    assert ("stk_hook_2", (w_num, 135, 0x11)) in harness.calls
    assert _s32(q, w_num + 0x98) == 98 and _u32(q, w_num + 0x4C) == 0x10
    harness.widget_cids[w_num] = 3

    # Hold 1s (ctrl_cmd 15) -> exits to LIVE, resets all peaks, shows "PEAKS RESET" for 75 ticks (1.5s)!
    assert harness.call(h["ctrl_va"], {4: 15, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_VIEW) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_RESET_FLASH) == 75
    assert _u8(q, MFD_MON_STATE_VA + OFF_PEAK_VALID + 3) == 0
    harness.draw_texts.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(txt == "PEAKS RESET" and col == 0x00E8AE3A for (txt, _, _, _, _, col) in harness.draw_texts)

    # When peak_hold_mode == 0 (OFF), ctrl_cmd 14 & 15 are clean no-ops (never blank screen to "---"!)
    assert harness.call(h["ctrl_va"], {4: 17, 5: 0}) == 0
    assert harness.call(h["ctrl_va"], {4: 6, 5: 0}) == 0  # Peak Hold OFF
    assert harness.call(h["ctrl_va"], {4: 14, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_PEAK_VIEW) == 0
    assert harness.call(h["ctrl_va"], {4: 15, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_RESET_FLASH) == 0
    assert harness.call(h["ctrl_va"], {4: 6, 5: 1}) == 1  # Restore Session

    # Regression #6: bidirectional gauge with peak_hi == peak_lo <= warn_low MUST draw RED (not amber)!
    harness.set_sensor(44, 114, valid=True)  # BATTERY 11.4 V <= 11.8 V warn_low (single value -> peak_hi == peak_lo)
    assert harness.call(h["tick_va"], {4: 269, 5: 0}) == 0
    harness.widget_cids[w_dial] = 44
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert any(col == 0x00FF3838 for (_, _, _, _, col) in harness.draw_rects)
    assert not any(col == 0x00E8AE3A for (_, _, _, _, col) in harness.draw_rects)
    harness.set_sensor(44, 0, valid=False)
    harness.widget_cids[w_dial] = 2

    # Regression A1 (LIVE mode):
    # - BATTERY (cid 44: min=100, max=160, warn_low=118, warn_high=152 -> safe=[119,151] -> 135)
    # - KNOCK CNT (cid 41: min=0, max=20, warn_high=1 -> safe=[0,0] -> 0, NOT raw midpoint 10 which would trigger red!)
    _w32(q, w_dial + 0x98, 0)
    _w32(q, w_dial + 0x4C, 0x11)
    harness.widget_cids[w_dial] = 44
    harness.calls.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert ("stk_hook_2", (w_dial, 135, 0x11)) in harness.calls
    assert _s32(q, w_dial + 0x98) == 0 and _u32(q, w_dial + 0x4C) == 0x11
    harness.seed_view_meta(41, fmt=1, caps=0x03, flags=0x02, title_sid=0x500B, unit_sid=0,
                           min_v=0, max_v=20, warn_low=0, warn_high=1, picker_sid=0x500B)
    _w32(q, w_dial + 0x98, 5)
    _w32(q, w_dial + 0x4C, 0x11)
    harness.widget_cids[w_dial] = 41
    harness.calls.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert ("stk_hook_2", (w_dial, 0, 0x11)) in harness.calls
    assert _s32(q, w_dial + 0x98) == 5 and _u32(q, w_dial + 0x4C) == 0x11
    _w32(q, w_dial + 0x4C, 0x10)
    harness.widget_cids[w_dial] = 2

    # Regression A4: VIEW_AUTO on cid 9 (Accelerator Opening) AND cid 22 (Brake) MUST draw DIAL radial ticks!
    harness.seed_view_meta(9, fmt=1, caps=0x03, flags=0x00, title_sid=0x500C, unit_sid=0x500D,
                           min_v=0, max_v=100, warn_low=0, warn_high=0, picker_sid=0x500C)
    harness.seed_view_meta(22, fmt=1, caps=0x03, flags=0x00, title_sid=0x500C, unit_sid=0x500D,
                           min_v=0, max_v=80, warn_low=0, warn_high=0, picker_sid=0x500C)
    harness.set_sensor(9, 50, valid=True)
    harness.set_sensor(22, 40, valid=True)
    assert harness.call(h["tick_va"], {4: 270, 5: 0}) == 0
    q.write_memory(SLOT_VIEW_VA + 2, bytes([0]))  # VIEW_AUTO on slot 2
    harness.widget_cids[w_dial] = 9
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert len(harness.draw_rects) == 7  # Dial 7 radial 3x3 dots
    assert not any(x0 == 79 and x1 == 92 for (x0, _, x1, _, _) in harness.draw_rects)
    harness.widget_cids[w_dial] = 22
    harness.draw_rects.clear()
    harness.call(l2_hook, {4: w_dial, 5: 0x0C703000, 6: 0, 7: 0})
    assert len(harness.draw_rects) == 7  # cid 22 (BRAKE) stock Dial draws radial peak tick!
    q.write_memory(SLOT_VIEW_VA + 2, bytes([1]))
    harness.widget_cids[w_dial] = 2

    # 8. ctrl_cmd 16 (BUILD_PARAM_CFG): formats active view_meta[2..55] into 64-byte slots SIDs 0x5F38..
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

    # 8b. ctrl_cmd 18 (BUILD_PARAM_DETAIL): reads live MFDC header + MfdDesc from *(u32*)0x0ECCD630!
    mfdc_va = 0x0C680000
    can_ids_off = 0x40
    descs_off = 0x44
    hdr = bytearray(0x40)
    hdr[0:4] = b"MFDC"
    struct.pack_into("<HH", hdr, 0x14, 1, 1)  # can_id_count=1, desc_count=1
    struct.pack_into("<II", hdr, 0x1C, can_ids_off, descs_off)
    can_ids_bin = struct.pack("<HH", 0x6F3, 0)
    # MfdDesc (40 bytes) for OIL TEMP (cid 3 -> target_ext_id = 4):
    # B2.0 8b uLE, rshift=0, timeout=300 (3000ms clear), scale=1, offset=-40, valid=0..250, clamp=0..200
    desc_bin = struct.pack(
        "<HBBBBBBBBHiiiiiiI",
        0,     # can_id_idx = 0 (0x6F3)
        2,     # start_byte = 2
        0,     # start_bit = 0
        8,     # bit_length = 8
        0x00,  # flags: unsigned LE, timeout clear
        4,     # target_ext_id = cid(3) + 1
        0,     # slot_kind = 0 (scalar)
        0,     # rshift = 0
        0,     # pad
        300,   # timeout_ticks = 300 (3000 ms)
        1,     # scale_fp = 1
        -40,   # offset_out = -40
        0,     # valid_min = 0
        250,   # valid_max = 250
        0,     # clamp_min = 0
        200,   # clamp_max = 200
        0,     # reserved/pad (bytes 36..39)
    )
    assert len(desc_bin) == 40
    q.write_memory(mfdc_va, bytes(hdr) + can_ids_bin + desc_bin)
    _w32(q, 0x0ECCD630, mfdc_va)

    def _read_detail(idx: int) -> list[str]:
        n = harness.call(h["ctrl_va"], {4: 18, 5: idx})
        out = []
        for k in range(n):
            p = _u32(q, UI_STR_BASE_VA + (0x5F5C + k) * 4)
            assert p != 0
            out.append(q.read_memory(p, 64).split(b"\x00", 1)[0].decode("ascii"))
        return out

    idx_oil = next(i for i, s in enumerate(rows_txt) if s.startswith("OIL TEMP:"))
    det_oil = _read_detail(idx_oil)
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
    det_water = _read_detail(idx_water)
    assert det_water[0] == "WATER TEMP  (cid 2, int)"
    assert det_water[1] == "CAN: Stock 08IT built-in decoder"
    assert det_water[2] == "Range: 50..130 C"
    assert det_water[3] == "Warn: High>=110"

    idx_gear = next(i for i, s in enumerate(rows_txt) if s.startswith("GEAR: Enum"))
    det_gear = _read_detail(idx_gear)
    assert "Range: Enum R,N,1..6" in det_gear
    assert "Warn: None" in det_gear
    _w32(q, 0x0ECCD630, 0)

    # When warnings clear (sensor offline) -> footer hook passes cleanly through to stock footer paint!
    harness.set_sensor(2, 0, valid=False)
    harness.set_sensor(41, 0, valid=False)
    assert harness.call(h["tick_va"], {4: 270, 5: 0}) == 0
    assert _u32(q, MFD_MON_STATE_VA + OFF_OFFPAGE_CID) == 0
    harness.calls.clear()
    harness.call(ftr_hook, {4: FOOTER_W_VA, 5: 0x0C703000, 6: 170, 7: 4})
    assert any(name == "stk_footer" for (name, _) in harness.calls)


def test_mfdm_pic_no_unrelocated_internal_jsr() -> None:
    """MFDM is PIC (.org 0x0) relocated at runtime; forbid direct jsr @rN on raw internal labels."""
    import re

    asm_path = ROOT / "patches" / "app-mfd-v6-config-module.s"
    lines = asm_path.read_text(encoding="utf-8").splitlines()
    labels = {m.group(1) for ln in lines if (m := re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*):", ln))}
    pool_internal: dict[str, str] = {}
    for i, ln in enumerate(lines):
        m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*):\s*$", ln)
        if m and i + 1 < len(lines):
            m2 = re.match(r"^\s*\.long\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?://.*)?$", lines[i + 1])
            if m2 and m2.group(1) in labels:
                pool_internal[m.group(1)] = m2.group(1)

    offenders: list[str] = []
    for sym, target in pool_internal.items():
        for j, ln in enumerate(lines):
            if re.search(rf"\bmov\.l\s+{sym}\s*,\s*r(\d+)", ln):
                window = "\n".join(lines[j : min(len(lines), j + 5)])
                if "jsr " in window and "v6_pic_call" not in window and "add " not in window and "sub " not in window:
                    offenders.append(f"line {j + 1}: {sym} -> {target}")
    assert not offenders, f"Unrelocated PIC internal calls in MFDM: {offenders}"

"""Shared QEMU SH-4 test harness and constants for MFD_MON plugin tests."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
import shutil
import struct
import zlib

import pytest

from tools.app_mfd_monitor import (
    DEFAULT_MFD_MON_BIN,
    MFD_MON_STATE_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
    load_mfd_mon_blob,
    parse_mfd_mon_header,
)
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    GdbRemote,
    QemuProcess,
    require_registers_preserved,
    seed_registers,
)

ROOT = Path(__file__).resolve().parents[1]
CONFIG_TOML = ROOT / "configs" / "custom-mfd.toml"

HEAP_BUF_PTR_VA = 0x0ECCD640
HEAP_BUF_VA = 0x0C600000
EXT_INPUT_VALUE_VA = HEAP_BUF_VA + 0x4200
VIEW_META_VA = HEAP_BUF_VA + 0x4640
SLOT_VIEW_VA = HEAP_BUF_VA + 0x5D00

CUR_SCENE_VA = 0x0A171788
PAL_BASE_VA = 0x0C821DFC
WTBL_VA = 0x0C821DB0
UI_STR_BASE_VA = 0x09FE6A60
DEV4_READY_VA = 0x0A170CE8
FONT_TBL_PTR_VA = 0x09FE6958

HOOK_ADDRS = [
    0x09990D3C,
    0x09990D40,
    0x09990D44,
    0x09EFD424,
    0x09EFD1D8,
]
STK_HOOK_VAS = [0x091EF300 + i * 0x10 for i in range(5)]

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

OFF_INSTALLED = 0x04
OFF_WARNINGS = 0x10
OFF_BEEP_MODE = 0x14
OFF_PEAK_MODE = 0x18
OFF_BEEP_REQ = 0x1C
OFF_OFFPAGE_CID = 0x20
OFF_OFFPAGE_VAL = 0x24
OFF_TABLES = 0x50
OFF_PEAK_HI = 0x0080
OFF_PEAK_VALID = 0x03C0
OFF_WARN_ACTIVE = 0x0400
OFF_PEAK_VIEW = 0x007C
OFF_OFFPAGE_CNT = 0x0800
OFF_RESET_FLASH = 0x0814

StubFn = Callable[[GdbRemote, list[int]], int]

_SAMPLE_STRINGS = (
    (0x5001, "WATER TEMP"),
    (0x5002, "C"),
    (0x5003, "OIL TEMP"),
    (0x5004, "AFR AVG"),
    (0x5005, "AFR"),
    (0x5006, "BOOST"),
    (0x5007, "bar"),
    (0x5008, "BATTERY"),
    (0x5009, "V"),
    (0x500A, "GEAR"),
    (0x500B, "KNOCK CNT"),
    (0x500C, "STFT AVG"),
    (0x500D, "%"),
)

_DEFAULT_VIEW_META = (
    (2, 1, 0x03, 0x02, 0x5001, 0x5002, 50, 130, 0, 110, 0x5001),
    (3, 1, 0x03, 0x02, 0x5003, 0x5002, 60, 140, 0, 125, 0x5003),
    (44, 2, 0x03, 0x03, 0x5008, 0x5009, 100, 160, 118, 152, 0x5008),
    (45, 2, 0x07, 0x03, 0x5004, 0x5005, 100, 180, 110, 158, 0x5004),
    (8, 1, 0x03, 0x08, 0x5006, 0, 0, 300, 0, 0, 0x5006),
    (15, 3, 0x08, 0x04, 0x5006, 0, 0, 150, 0, 0, 0x5006),
    (20, 8, 0x10, 0x00, 0x500A, 0, 0, 7, 0, 0, 0x500A),
    (50, 5, 0x03, 0x00, 0x500A, 0, 1, 5, 0, 0, 0x500A),
    (41, 1, 0x03, 0x02, 0x500B, 0, 0, 20, 0, 3, 0x500B),
    (47, 1, 0x07, 0x03, 0x500C, 0x500D, -25, 25, -15, 15, 0x500C),
)

_NOOP_STUBS = (
    STUB_CSYNC,
    STUB_GFOC,
    STUB_GPRS,
    STUB_SCTX,
    STUB_RCTX,
    STUB_SBG,
    STUB_SFNT,
    STUB_SFSZ,
    STUB_SFTBL,
    STUB_A1DC,
    STUB_A05C,
    STUB_75E4,
    STUB_A498,
    STUB_A19C,
    STUB_C364,
    STUB_G56EC,
    STUB_G7938,
)


def _u32(q: GdbRemote, va: int) -> int:
    return struct.unpack("<I", q.read_memory(va, 4))[0]


def _s32(q: GdbRemote, va: int) -> int:
    return struct.unpack("<i", q.read_memory(va, 4))[0]


def _u16(q: GdbRemote, va: int) -> int:
    return struct.unpack("<H", q.read_memory(va, 2))[0]


def _u8(q: GdbRemote, va: int) -> int:
    return q.read_memory(va, 1)[0]


def _w32(q: GdbRemote, va: int, val: int) -> None:
    q.write_memory(va, struct.pack("<I", val & 0xFFFFFFFF))


def _w16(q: GdbRemote, va: int, val: int) -> None:
    q.write_memory(va, struct.pack("<H", val & 0xFFFF))


def _read_cstr(q: GdbRemote, va: int, max_len: int = 80) -> str:
    raw = q.read_memory(va, max_len)
    nul = raw.find(b"\x00")
    return (raw[:nul] if nul >= 0 else raw).decode("ascii", errors="replace")


class MfdMonHarness:
    def __init__(self, qemu: GdbRemote) -> None:
        self.qemu = qemu
        self.blob = load_mfd_mon_blob(DEFAULT_MFD_MON_BIN)
        self.hdr = parse_mfd_mon_header(self.blob)
        self.files: dict[str, bytes] = {}
        self.mkdirs: list[str] = []
        self.fail_next_write = False
        self._fds: dict[int, tuple[str, int, bytearray | None]] = {}
        self._next_fd = 10
        self.calls: list[tuple[str, tuple[int, ...]]] = []
        self.draw_rects: list[tuple[int, int, int, int, int]] = []
        self.draw_texts: list[tuple[str, int, int, int, int, int]] = []
        self.cur_day_col = 0
        self.widget_cids: dict[int, int] = {}
        self.widget_sizes: dict[int, tuple[int, int]] = {}
        self._bp_handlers: dict[int, StubFn] = {}
        self._bp_installed: set[int] = set()
        self.active_screen_id = 0x01A02711
        self.scr_obj_va = SCR_OBJ_VA
        self._str_cursor = STR_SCRATCH_VA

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

        self._seed_ram_layout()
        self._seed_strings_and_meta()
        self._install_stubs()

    def _seed_ram_layout(self) -> None:
        self.qemu.write_memory(MFD_MON_VA, self.blob)
        self.qemu.write_memory(MFD_MON_STATE_VA, bytes(MFD_MON_STATE_SIZE))
        self.qemu.write_memory(HEAP_BUF_VA, bytes(0x6000))
        _w32(self.qemu, HEAP_BUF_PTR_VA, HEAP_BUF_VA)
        _w32(self.qemu, CUR_SCENE_VA, 1)
        _w32(self.qemu, DEV4_READY_VA, 1)
        _w32(self.qemu, FONT_TBL_PTR_VA, 0x0C702000)

        _w32(self.qemu, SCR_OBJ_VA, self.active_screen_id)
        self.qemu.write_memory(FOOTER_W_VA, bytes(0x100))
        _w32(self.qemu, FOOTER_W_VA + 0xEC, STUB_FOOTER_STOCK)
        self.widget_sizes[FOOTER_W_VA] = (460, 44)

        for addr, stk in zip(HOOK_ADDRS, STK_HOOK_VAS, strict=True):
            _w32(self.qemu, addr, stk)

        self.qemu.write_memory(PAL_BASE_VA, bytes(11 * 7 * 4))
        self.qemu.write_memory(WTBL_VA, bytes(7 * 12))
        for s in range(7):
            _w32(self.qemu, WTBL_VA + s * 12, 0x0C821010 + s * 0x10)

    def _seed_strings_and_meta(self) -> None:
        self._str_cursor = STR_SCRATCH_VA
        for sid, text in _SAMPLE_STRINGS:
            self._seed_str(sid, text)
        for sid in range(0x5F1F, 0x5F64):
            _w32(self.qemu, UI_STR_BASE_VA + sid * 4, 0)
        _w32(self.qemu, 0x0ECCD630, 0)

        for (
            cid,
            fmt,
            caps,
            flags,
            title_sid,
            unit_sid,
            min_v,
            max_v,
            warn_low,
            warn_high,
            picker_sid,
        ) in _DEFAULT_VIEW_META:
            self.seed_view_meta(
                cid,
                fmt=fmt,
                caps=caps,
                flags=flags,
                title_sid=title_sid,
                unit_sid=unit_sid,
                min_v=min_v,
                max_v=max_v,
                warn_low=warn_low,
                warn_high=warn_high,
                picker_sid=picker_sid,
            )

    def _seed_str(self, sid: int, text: str) -> None:
        raw = text.encode("ascii") + b"\x00"
        self.qemu.write_memory(self._str_cursor, raw)
        _w32(self.qemu, UI_STR_BASE_VA + sid * 4, self._str_cursor)
        self._str_cursor = (self._str_cursor + len(raw) + 3) & ~3

    def seed_view_meta(  # noqa: PLR0913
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
            cid,
            fmt,
            caps,
            flags,
            title_sid,
            unit_sid,
            min_v,
            max_v,
            warn_low,
            warn_high,
            picker_sid,
            0,
            0,
            0,
        )
        assert len(entry) == 32
        self.qemu.write_memory(VIEW_META_VA + cid * 32, entry)

    def set_sensor(self, cid: int, val: int, valid: bool = True, val1: int = 0) -> None:
        """Write live value into stock INPUT_VALUE (cid < 33) or EXT_INPUT_VALUE[cid-34] (cid >= 34)."""
        if 0 <= cid < 33:
            va = 0x0A1709E0 + cid * 12
            self.qemu.write_memory(
                va, struct.pack("<Iii", 2 if valid else 0, val, val1)
            )
        elif 34 <= cid <= 55:
            slot = cid - 34
            va = EXT_INPUT_VALUE_VA + slot * 12
            self.qemu.write_memory(
                va, struct.pack("<Iii", 2 if valid else 0, val, val1)
            )
        else:
            raise ValueError(f"Unsupported test cid={cid} (cid 33 is Blank)")

    def _rec(self, name: str, *args: int) -> int:
        self.calls.append((name, args))
        return 0

    def _install_stubs(self) -> None:
        self._bp_handlers.clear()
        rts_nop = struct.pack("<HH", 0x000B, 0x0009)

        def reg(va: int, fn: StubFn) -> None:
            self.qemu.write_memory(va, rts_nop)
            self._bp_handlers[va] = fn

        def _stk_l2(q: GdbRemote, r: list[int]) -> int:
            w = r[4]
            w_val = _s32(q, w + 0x98) if w >= 0x0C000000 else 0
            w_flg = _u32(q, w + 0x4C) if w >= 0x0C000000 else 0
            self.calls.append(("stk_hook_2", (w, w_val, w_flg)))
            return 0

        for i, va in enumerate(STK_HOOK_VAS):
            if i == 2:
                reg(va, _stk_l2)
            else:
                reg(
                    va,
                    lambda _q, r, idx=i: self._rec(
                        f"stk_hook_{idx}", r[4], r[5], r[6], r[7]
                    ),
                )

        reg(
            STUB_FOOTER_STOCK,
            lambda _q, r: self._rec("stk_footer", r[4], r[5], r[6], r[7]),
        )
        for va in _NOOP_STUBS:
            reg(va, lambda _q, _r: 0)

        active_stubs: tuple[tuple[int, StubFn], ...] = (
            (STUB_CRC32, self._stub_crc32),
            (STUB_OPEN, self._stub_open),
            (STUB_READ, self._stub_read),
            (STUB_WRITE, self._stub_write),
            (STUB_CLOSE, self._stub_close),
            (0x09354F80, self._stub_mkdir),
            (STUB_GETSCR, self._stub_getscr),
            (STUB_FINDW, self._stub_findw),
            (STUB_INVAL, lambda _q, r: self._rec("inval", r[4])),
            (STUB_BEEP, lambda _q, _r: self._rec("beep")),
            (STUB_GPROP, lambda _q, r: self.widget_cids.get(r[4], 0)),
            (STUB_GSZ, self._stub_gsz),
            (STUB_DIMG, lambda _q, r: self._rec("dimg", r[5], r[6], r[7])),
            (STUB_SCOL, self._stub_scol),
            (STUB_DTXT, self._stub_dtxt),
            (STUB_G14BDC, self._stub_fill_rect),
        )
        for va, fn in active_stubs:
            reg(va, fn)

        if RETURN_SENTINEL not in self._bp_installed:
            self.qemu.insert_breakpoint(RETURN_SENTINEL)
            self._bp_installed.add(RETURN_SENTINEL)
        for va in self._bp_handlers:
            if va not in self._bp_installed:
                self.qemu.insert_breakpoint(va)
                self._bp_installed.add(va)

    def _stub_findw(self, q: GdbRemote, r: list[int]) -> int:
        self._rec("find_w", r[4], r[5])
        return FOOTER_W_VA if r[5] == 0x01602713 else 0

    def _stub_crc32(self, q: GdbRemote, r: list[int]) -> int:
        data = q.read_memory(r[5], r[6])
        return zlib.crc32(data, r[4]) & 0xFFFFFFFF

    def _stub_open(self, q: GdbRemote, r: list[int]) -> int:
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

    def _stub_read(self, q: GdbRemote, r: list[int]) -> int:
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

    def _stub_mkdir(self, q: GdbRemote, r: list[int]) -> int:
        self.mkdirs.append(_read_cstr(q, r[4], 128))
        return 0

    def _stub_write(self, q: GdbRemote, r: list[int]) -> int:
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

    def _stub_close(self, q: GdbRemote, r: list[int]) -> int:
        fd = r[4]
        if fd in self._fds:
            path, _, wbuf = self._fds.pop(fd)
            if wbuf is not None:
                self.files[path] = bytes(wbuf)
        return 0

    def _stub_getscr(self, q: GdbRemote, r: list[int]) -> int:
        scr_va = self.scr_obj_va
        _w32(q, scr_va, self.active_screen_id)
        return scr_va

    def _stub_gsz(self, q: GdbRemote, r: list[int]) -> int:
        w, h = self.widget_sizes.get(r[4], (260, 182))
        _w16(q, r[5], w)
        _w16(q, r[6], h)
        return 0

    def _stub_scol(self, q: GdbRemote, r: list[int]) -> int:
        self.cur_day_col = r[5]
        return 0

    def _stub_fill_rect(self, q: GdbRemote, r: list[int]) -> int:
        x0 = struct.unpack("<i", struct.pack("<I", r[5]))[0]
        y0 = struct.unpack("<i", struct.pack("<I", r[6]))[0]
        x1 = struct.unpack("<i", struct.pack("<I", r[7]))[0]
        y1 = _s32(q, r[15])
        self.draw_rects.append((x0, y0, x1, y1, self.cur_day_col))
        return 0

    def _stub_dtxt(self, q: GdbRemote, r: list[int]) -> int:
        sp = r[15]
        h, _maxc, str_ptr, _align = struct.unpack("<4I", q.read_memory(sp, 16))
        txt = _read_cstr(q, str_ptr, 64) if str_ptr else ""
        self.draw_texts.append((txt, r[5], r[6], r[7], h, self.cur_day_col))
        return 0

    def call(
        self, pc: int, args: dict[int, int] | None = None, *, check_abi: bool = True
    ) -> int:
        self.qemu.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        seed_registers(self.qemu, pc=pc, arguments=args or {})
        steps = 0
        while True:
            stop = self.qemu.continue_execution()
            regs = self.qemu.read_registers()
            cur_pc = regs[REGISTER_PC]
            if cur_pc == RETURN_SENTINEL:
                if check_abi:
                    require_registers_preserved(
                        regs, special=False, scenario=f"pc={pc:#x}"
                    )
                return int(regs[0])
            if cur_pc in self._bp_handlers:
                ret = self._bp_handlers[cur_pc](self.qemu, regs)
                self.qemu.write_register(0, (ret or 0) & 0xFFFFFFFF)
                self.qemu.write_register(REGISTER_PC, regs[REGISTER_PR])
                steps += 1
                if steps > 600:
                    raise AssertionError(f"Too many stub calls ({steps}) from {pc:#x}")
                continue
            raise AssertionError(
                f"Unexpected stop {stop} at PC={cur_pc:#x} (PR={regs[REGISTER_PR]:#x})"
            )


def create_monitor_harness() -> Iterator[MfdMonHarness]:
    qemu_bin = shutil.which("qemu-system-sh4")
    if qemu_bin is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not DEFAULT_MFD_MON_BIN.is_file():
        pytest.skip(f"{DEFAULT_MFD_MON_BIN} not built")
    with QemuProcess(qemu_bin) as (remote, _):
        yield MfdMonHarness(remote)

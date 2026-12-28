"""Offline unit tests and live QEMU SH7751R verification for tools/bench_dump.py."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import struct
import tomllib
from typing import TYPE_CHECKING

import pytest

from tools import bench_dump as bd
from tools._bench_dump.discovery import (
    _CACHE_ENABLE_SIG,
    _IOLIB_CLOSE_DELTA,
    _IOLIB_IOCTL_DELTA,
    _IOLIB_LSEEK_DELTA,
    _IOLIB_READ_DELTA,
    _IOLIB_WRITE_DELTA,
    _MALLOC_FREE_SIG,
    _TASK_DELAY_HINT_DELTA,
    DiscoveredTarget,
    UniversalDumpError,
    discover_target_primitives,
    discover_target_primitives_from_image,
    discover_target_primitives_with_reader,
    make_console_reader,
    read_live_app_header,
)
from tools._bench_dump.session import (
    DEFAULT_UNIVERSAL_DUMPER_ASM,
    DEFAULT_UNIVERSAL_DUMPER_BIN,
    DEFAULT_UNIVERSAL_MINILOADER_ASM,
    DEFAULT_UNIVERSAL_MINILOADER_BIN,
    UMRL_CFG_OFFSET_IN_ALLOC,
    UMRL_OFFSET_IN_ALLOC,
    URD1_ALLOC_SIZE,
    URD1_MAGIC_U32,
    URD1_PARAM_OFFSET_IN_ALLOC,
    URD1_PARAM_SIZE,
    URD1_PROTO_VERSION,
    assemble_universal_dumper,
    exit_and_free_urd1,
    load_universal_dumper_blob,
    load_universal_miniloader_blob,
    pack_umrl_cfg,
    pack_urd1_param,
    run_universal_dump_session,
    stage_and_enter_urd1,
    urd1_session,
)
from tools._bench_serial_flash.delta import make_valid_eac_image
from tools._bench_serial_flash.protocol import (
    CMD_PROBE,
    CMD_QUIT,
    CMD_READ_BASE,
    CMD_READ_MEM,
    CMD_READY,
    ERR_ARG,
    ERR_CMD,
    MINILOADER_READY_TOKEN,
    PROBE_TARGET_BAK,
    PROBE_TARGET_BIN,
    SFL1_MAGIC_BYTES,
    SFR1_MAGIC_BYTES,
    SerialFlashError,
    Sfl1Client,
    crc32_u32,
)
from tools._resolve_target.catalog import LOCAL_APP_IMAGES, RUNTIME_BASE
from tools._resolve_target.signatures import ResolverError, load_signatures
from tools.app_console_serial_adapter import ConsoleResponseSessionError
from tools.build_firmware import DUMPER_REQUIRED_IDS, BuildError

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Synthetic 08IT memory-image builder (completely non-X2J92044 VAs, family X1G)
# ---------------------------------------------------------------------------


def _emit_movl(
    mem: dict[int, bytearray], insn_va: int, reg: int, pool_va: int, val: int
) -> None:
    disp = (pool_va - ((insn_va & ~3) + 4)) // 4
    assert 0 <= disp <= 0xFF
    hw = 0xD000 | ((reg & 0xF) << 8) | disp
    _write_mem(mem, insn_va, struct.pack("<H", hw))
    _write_mem(mem, pool_va, struct.pack("<I", val))


def _write_mem(mem: dict[int, bytearray], va: int, data: bytes) -> None:
    for base, buf in mem.items():
        if base <= va and va + len(data) <= base + len(buf):
            off = va - base
            buf[off : off + len(data)] = data
            return
    raise AssertionError(f"Unmapped synthetic write @ 0x{va:08x}+{len(data)}")


def _write_sig(
    mem: dict[int, bytearray], va: int, sig: Sequence[Sequence[int]]
) -> None:
    raw = b"".join(struct.pack("<H", int(pair[0])) for pair in sig)
    _write_mem(mem, va, raw)


def _populate_synthetic_header_and_boot(
    mem: dict[int, bytearray],
    *,
    family: str,
    release: str,
    addrs: dict[str, int],
    sigs: dict[str, dict[str, list[list[int]]]],
) -> None:
    _write_mem(
        mem,
        RUNTIME_BASE,
        struct.pack(
            "<10I",
            0x434D504C,
            addrs["entry_va"],
            0,
            0xFFFFFFFF,
            RUNTIME_BASE,
            0x09C00000,
            0x09C00000,
            0x09F00000,
            0x09F00000,
            0x0DF00000,
        ),
    )
    _write_mem(mem, RUNTIME_BASE + 0x110, family.encode("ascii"))
    _write_mem(mem, RUNTIME_BASE + 0x160, release.encode("ascii") + b"\x00")
    _emit_movl(
        mem, addrs["entry_va"] + 0x08, 0, addrs["entry_va"] + 0x18, addrs["usr_init_va"]
    )
    _emit_movl(
        mem,
        addrs["usr_init_va"] + 0x0E,
        9,
        addrs["usr_init_va"] + 0xBC,
        addrs["cache_enable_va"],
    )
    _emit_movl(
        mem,
        addrs["usr_init_va"] + 0x12,
        10,
        addrs["usr_init_va"] + 0xC0,
        addrs["cache_lib_init_va"],
    )
    _emit_movl(
        mem,
        addrs["usr_init_va"] + 0x8C,
        4,
        addrs["usr_init_va"] + 0xE0,
        addrs["usr_root_va"],
    )
    _write_sig(mem, addrs["cache_enable_va"], _CACHE_ENABLE_SIG)
    _emit_movl(
        mem,
        addrs["cache_enable_va"] + 0x02,
        1,
        addrs["cache_enable_va"] + 0x2C,
        addrs["cache_vtable_va"],
    )
    _write_mem(
        mem, addrs["cache_vtable_va"] + 0x1C, struct.pack("<I", addrs["ctxt_va"])
    )
    _write_sig(mem, addrs["ctxt_va"], sigs["cacheSh7750TextUpdate"]["sig"])


def _build_synthetic_target_memory(
    *,
    family: str = "X1G",
    release: str = "X1G22061",
    shift_malloc_by: int = 0,
    shift_task_delay: bool = False,
) -> tuple[dict[int, bytearray], dict[str, int]]:
    """Construct minimal valid synthetic 08IT memory windows for Stage 0 discovery."""
    sigs = load_signatures()["functions"]
    mem_init_va = 0x08FA0000
    mem_show_init_va = 0x08FA1000
    malloc_va = mem_show_init_va - 0x60 - shift_malloc_by
    free_va = malloc_va + 0x20
    open_va = 0x08F9A000
    delay_va = open_va + _TASK_DELAY_HINT_DELTA
    addrs = {
        "entry_va": 0x08002500,
        "usr_init_va": 0x08F00000,
        "usr_root_va": 0x08F00100,
        "cache_lib_init_va": 0x08F80000,
        "cache_enable_va": 0x08F80040,
        "cache_vtable_va": 0x09D10000,
        "ctxt_va": 0x08F3E080,
        "malloc_va": malloc_va,
        "free_va": free_va,
        "open_va": open_va,
        "close_va": open_va + _IOLIB_CLOSE_DELTA,
        "read_va": open_va + _IOLIB_READ_DELTA,
        "write_va": open_va + _IOLIB_WRITE_DELTA,
        "ioctl_va": open_va + _IOLIB_IOCTL_DELTA,
        "lseek_va": open_va + _IOLIB_LSEEK_DELTA,
        "delay_va": 0 if shift_task_delay else delay_va,
    }
    mem: dict[int, bytearray] = {
        RUNTIME_BASE: bytearray(0x800),
        addrs["usr_init_va"]: bytearray(0x500),
        addrs["cache_lib_init_va"]: bytearray(0x200),
        addrs["cache_vtable_va"]: bytearray(0x100),
        addrs["ctxt_va"]: bytearray(0x100),
        mem_init_va - 0x300: bytearray(0x400),
        mem_show_init_va - 0x300: bytearray(0x400),
        open_va: bytearray(0x800),
        delay_va: bytearray(0x100),
    }
    _populate_synthetic_header_and_boot(
        mem, family=family, release=release, addrs=addrs, sigs=sigs
    )
    ur = addrs["usr_root_va"]
    _emit_movl(mem, ur + 0x02, 1, ur + 0x200, mem_init_va)
    _emit_movl(mem, ur + 0x18, 1, ur + 0x204, mem_show_init_va)
    _emit_movl(mem, ur + 0x64, 8, ur + 0x208, addrs["ioctl_va"])
    _emit_movl(mem, ur + 0x90, 1, ur + 0x20C, open_va)

    for va, callee in ((malloc_va, 0x08FA0500), (free_va, 0x08FA05A0)):
        _write_sig(mem, va, _MALLOC_FREE_SIG)
        _emit_movl(mem, va + 0x04, 1, va + 0x18, callee)
        _emit_movl(mem, va + 0x08, 4, va + 0x1C, 0x0A500100)

    for name in ("open", "close", "read", "write", "ioctl", "lseek"):
        _write_sig(mem, addrs[f"{name}_va"], sigs[name]["sig"])
    if not shift_task_delay:
        _write_sig(mem, delay_va, sigs["taskDelay"]["sig"])
    return mem, addrs


def _make_dict_reader(mem: dict[int, bytearray]) -> Callable[[int, int], bytes]:
    def _read(va: int, size: int) -> bytes:
        for base, buf in mem.items():
            if base <= va and va + size <= base + len(buf):
                off = va - base
                return bytes(buf[off : off + size])
        if va >= RUNTIME_BASE and va + size <= 0x0E000000:
            return b"\x00" * size
        raise UniversalDumpError(f"Unmapped read 0x{va:08x}+{size}")

    return _read


class _MockUniversalConsole:
    """In-memory mock of `xanavi>` console (`d`, `m`, `call`) + UMRL + URD1."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        mem: dict[int, bytearray],
        addrs: dict[str, int],
        files: dict[str, bytes],
        extra_mem: dict[int, bytes] | None = None,
        fail_umrl_crc: bool = False,
        fail_cache_sync: bool = False,
        corrupt_mem_after_words: int | None = None,
        quit_console_tail: bytes = b"\r\nvalue = 0, = 0x0\r\nxanavi>",
    ) -> None:
        self.mem = {k: bytearray(v) for k, v in mem.items()}
        if extra_mem is not None:
            for va, data in extra_mem.items():
                self.mem[va] = bytearray(data)
        self.addrs = addrs
        self.files = dict(files)
        self.fail_umrl_crc = fail_umrl_crc
        self.fail_cache_sync = fail_cache_sync
        self.corrupt_mem_after_words = corrupt_mem_after_words
        self.quit_console_tail = quit_console_tail
        self.alloc_va = 0x0E400000
        self.freed: list[int] = []
        self.cache_synced: list[tuple[int, int]] = []
        self.probe_calls: list[int] = []
        self.mem_words_written = 0
        self.mode = "console"
        self.mem_cursor = 0
        self.umrl_dst = 0
        self.umrl_rem = 0
        self.umrl_exp_crc = 0
        self.umrl_buf = bytearray()
        self.rx_out = bytearray()
        self.console_in = bytearray()
        self.urd_in = bytearray()
        self.active_path_bin = ""
        self.active_path_bak = ""

    def _read_bytes(self, va: int, size: int) -> bytes:
        for base, buf in self.mem.items():
            if base <= va and va + size <= base + len(buf):
                off = va - base
                return bytes(buf[off : off + size])
        raise AssertionError(f"Mock read unmapped 0x{va:08x}+{size}")

    def _write_bytes(self, va: int, data: bytes) -> None:
        for base, buf in self.mem.items():
            if base <= va and va + len(data) <= base + len(buf):
                off = va - base
                buf[off : off + len(data)] = data
                return
        raise AssertionError(f"Mock write unmapped 0x{va:08x}+{len(data)}")

    def _emit_sfr1(self, cmd: int, seq: int, status: int, val0: int, val1: int) -> None:
        body = struct.pack(
            "<4sHHiII",
            SFR1_MAGIC_BYTES,
            cmd & 0xFFFF,
            seq & 0xFFFF,
            status,
            val0 & 0xFFFFFFFF,
            val1 & 0xFFFFFFFF,
        )
        self.rx_out.extend(body + struct.pack("<I", crc32_u32(body)))

    def write(self, data: bytes) -> int:
        if self.mode == "umrl":
            take = min(len(data), self.umrl_rem)
            self.umrl_buf.extend(data[:take])
            self.umrl_rem -= take
            if self.umrl_rem == 0:
                self._write_bytes(self.umrl_dst, bytes(self.umrl_buf))
                ok = (not self.fail_umrl_crc) and (
                    crc32_u32(bytes(self.umrl_buf)) == self.umrl_exp_crc
                )
                rc = 0 if ok else -1
                rc_u = rc & 0xFFFFFFFF
                self.mode = "console"
                self.rx_out.extend(
                    f"\r\nvalue = {rc}, = 0x{rc_u:x}\r\nxanavi>".encode("ascii")
                )
            return len(data)
        if self.mode == "urd1":
            self.urd_in.extend(data)
            self._process_urd1()
            return len(data)

        self.console_in.extend(data)
        while b"\r" in self.console_in:
            idx = self.console_in.index(b"\r")
            line = bytes(self.console_in[:idx]).decode("ascii")
            del self.console_in[: idx + 1]
            self._handle_console_line(line)
        return len(data)

    def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
        _ = timeout_seconds
        if not self.rx_out:
            return b""
        n = min(max_bytes, len(self.rx_out))
        out = bytes(self.rx_out[:n])
        del self.rx_out[:n]
        return out

    def close(self) -> None:
        return None

    def _format_d(self, va: int, count: int) -> bytes:
        raw = self._read_bytes(va, count * 4)
        words = struct.unpack(f"<{count}I", raw)
        lines: list[str] = []
        first_row = va & ~0xF
        end = va + count * 4
        w_idx = 0
        row = first_row
        while row < end:
            row_vals: list[str] = []
            for slot in range(4):
                cell = row + slot * 4
                if va <= cell < end:
                    row_vals.append(f"{words[w_idx]:08x}")
                    w_idx += 1
                else:
                    row_vals.append("        ")
            lines.append(f"{row:08x}:  {' '.join(row_vals)}  *................*")
            row += 16
        return ("\r\n".join(lines) + "\r\nxanavi>").encode("ascii")

    def _handle_call(self, s: str) -> None:
        parts = [int(tok, 0) for tok in s[5:].split(",")]
        fn, args = parts[0], parts[1:]
        if fn == self.addrs["malloc_va"]:
            self.mem[self.alloc_va] = bytearray(args[0])
            ret = self.alloc_va
            self.rx_out.extend(
                f"{s}\r\nvalue = {ret}, = 0x{ret:x}\r\nxanavi>".encode("ascii")
            )
        elif fn == self.addrs["free_va"]:
            self.freed.append(args[0])
            self.rx_out.extend(f"{s}\r\nvalue = 0, = 0x0\r\nxanavi>".encode("ascii"))
        elif fn == self.addrs["ctxt_va"]:
            self.cache_synced.append((args[0], args[1]))
            rc = -1 if self.fail_cache_sync else 0
            self.rx_out.extend(
                f"{s}\r\nvalue = {rc}, = 0x{rc & 0xFFFFFFFF:x}\r\nxanavi>".encode(
                    "ascii"
                )
            )
        elif fn == self.alloc_va + UMRL_OFFSET_IN_ALLOC:
            self.umrl_dst, self.umrl_rem, self.umrl_exp_crc = args[0], args[1], args[3]
            assert args[2] == self.alloc_va + UMRL_CFG_OFFSET_IN_ALLOC
            self.umrl_buf.clear()
            self.mode = "umrl"
            self.rx_out.extend(f"{s}\r\n".encode("ascii") + MINILOADER_READY_TOKEN)
        elif fn == self.alloc_va and args[0] == URD1_MAGIC_U32:
            param = self._read_bytes(args[1], URD1_PARAM_SIZE)
            self.active_path_bin = param[0x40:0x60].split(b"\x00", 1)[0].decode("ascii")
            self.active_path_bak = param[0x60:0x80].split(b"\x00", 1)[0].decode("ascii")
            self.mode = "urd1"
            self.rx_out.extend(f"{s}\r\n".encode("ascii"))
            self._emit_sfr1(CMD_READY, 0, 0, URD1_PROTO_VERSION, 0x0F)
        else:
            raise AssertionError(f"Unexpected call in mock: {s!r}")

    def _handle_console_line(self, line: str) -> None:
        s = line.strip()
        if self.mode == "mem":
            if s == "q":
                self.mode = "console"
                self.rx_out.extend(b"q\r\nxanavi>")
            elif s == "":
                self.mem_cursor += 4
                self.rx_out.extend(
                    f"\r\n{self.mem_cursor:08x}:  00000000-".encode("ascii")
                )
            else:
                self._write_bytes(self.mem_cursor, struct.pack("<I", int(s, 16)))
                self.mem_words_written += 1
                self.mem_cursor += 4
                reported_addr = self.mem_cursor
                if (
                    self.corrupt_mem_after_words is not None
                    and self.mem_words_written == self.corrupt_mem_after_words
                ):
                    reported_addr += 0x100
                self.rx_out.extend(
                    f"{s}\r\n{reported_addr:08x}:  00000000-".encode("ascii")
                )
            return
        if s == "":
            self.rx_out.extend(b"\r\nxanavi>")
        elif s.startswith("d "):
            addr_s, cnt_s, width_s = s[2:].split(",")
            assert int(width_s, 0) == 4
            self.rx_out.extend(
                f"{s}\r\n".encode("ascii")
                + self._format_d(int(addr_s, 0), int(cnt_s, 0))
            )
        elif s.startswith("m "):
            addr_s, width_s = s[2:].split(",")
            assert int(width_s, 0) == 4
            self.mem_cursor = int(addr_s, 0)
            self.mode = "mem"
            self.rx_out.extend(
                f"{s}\r\n{self.mem_cursor:08x}:  00000000-".encode("ascii")
            )
        elif s.startswith("call "):
            self._handle_call(s)
        else:
            raise AssertionError(f"Unexpected console line: {s!r}")

    def _dispatch_urd1_cmd(self, cmd: int, seq: int, arg0: int, arg1: int) -> bool:
        if cmd == CMD_PROBE:
            self.probe_calls.append(arg0)
            path = (
                self.active_path_bin
                if arg0 == PROBE_TARGET_BIN
                else (self.active_path_bak if arg0 == PROBE_TARGET_BAK else "")
            )
            if not path:
                self._emit_sfr1(cmd, seq, ERR_ARG, arg0, 0)
            elif path not in self.files:
                self._emit_sfr1(cmd, seq, -11, 0xFFFFFFFF, 0)
            else:
                d = self.files[path]
                self._emit_sfr1(cmd, seq, 0, len(d), crc32_u32(d))
            return False
        if cmd == CMD_READ_BASE:
            d = self.files[self.active_path_bin]
            chunk = d[arg0 : arg0 + arg1]
            self._emit_sfr1(cmd, seq, 0, len(chunk), crc32_u32(chunk) if chunk else 0)
            self.rx_out.extend(chunk)
            return False
        if cmd == CMD_READ_MEM:
            chunk = self._read_bytes(arg0, arg1)
            self._emit_sfr1(cmd, seq, 0, len(chunk), crc32_u32(chunk))
            self.rx_out.extend(chunk)
            return False
        if cmd == CMD_QUIT:
            self._emit_sfr1(cmd, seq, 0, 0, 0)
            self.mode = "console"
            self.rx_out.extend(self.quit_console_tail)
            return True
        self._emit_sfr1(cmd, seq, ERR_CMD, cmd, 0)
        return False

    def _process_urd1(self) -> None:
        while len(self.urd_in) >= 24:
            idx = self.urd_in.find(SFL1_MAGIC_BYTES)
            if idx < 0:
                return
            if idx > 0:
                del self.urd_in[:idx]
            if len(self.urd_in) < 24:
                return
            _m, cmd, seq, arg0, arg1, plen, _wire_crc = struct.unpack_from(
                "<4sHHIIII", self.urd_in, 0
            )
            if len(self.urd_in) < 24 + plen:
                return
            del self.urd_in[: 24 + plen]
            if self._dispatch_urd1_cmd(cmd, seq, arg0, arg1):
                return


# ---------------------------------------------------------------------------
# 1. Pure read-only Stage 0 discovery tests (offline, zero proprietary images)
# ---------------------------------------------------------------------------


def test_universal_discovery_synthetic_x1g_console_and_fallbacks() -> None:
    mem, addrs = _build_synthetic_target_memory(family="X1G", release="X1G22061")
    transport = _MockUniversalConsole(mem=mem, addrs=addrs, files={})

    hdr = read_live_app_header(transport)
    assert hdr.family == "X1G"
    assert hdr.release == "X1G22061"

    target = discover_target_primitives(transport)
    assert target.family == "X1G"
    assert target.release == "X1G22061"
    assert target.path_bin == "/dev1/X1G/APP/APP.BIN"
    assert target.path_bak == "/dev1/X1G/APP/APP.BAK"
    assert target.malloc_va == addrs["malloc_va"]
    assert target.free_va == addrs["free_va"]
    assert target.cache_text_update_va == addrs["ctxt_va"]
    assert target.open_va == addrs["open_va"]
    assert target.close_va == addrs["close_va"]
    assert target.read_va == addrs["read_va"]
    assert target.write_va == addrs["write_va"]
    assert target.ioctl_va == addrs["ioctl_va"]
    assert target.lseek_va == addrs["lseek_va"]
    assert target.task_delay_va == addrs["delay_va"]

    # Fallback paths: shifted malloc/free window + shifted taskDelay -> task_delay_va == 0
    mem2, addrs2 = _build_synthetic_target_memory(
        family="X2U", release="X2U10009", shift_malloc_by=0x40, shift_task_delay=True
    )
    target2 = discover_target_primitives_with_reader(_make_dict_reader(mem2))
    assert target2.family == "X2U"
    assert target2.malloc_va == addrs2["malloc_va"]
    assert target2.free_va == addrs2["free_va"]
    assert target2.task_delay_va == 0
    assert target2.to_dict()["primitives"]["taskDelay"] == "on_device_scan"


def test_universal_discovery_rejects_invalid_headers_and_bad_signatures() -> None:
    # Bad family bytes
    mem, _ = _build_synthetic_target_memory(family="X1G")
    _write_mem(mem, RUNTIME_BASE + 0x110, b"ZZZ")
    with pytest.raises(UniversalDumpError, match="Invalid APP family"):
        discover_target_primitives_with_reader(_make_dict_reader(mem))

    # Bad text_start
    mem, _ = _build_synthetic_target_memory()
    _write_mem(mem, RUNTIME_BASE + 0x10, struct.pack("<I", 0x09000000))
    with pytest.raises(UniversalDumpError, match="Unexpected APP text_start"):
        discover_target_primitives_with_reader(_make_dict_reader(mem))

    # Corrupted cacheSh7750TextUpdate opcode -> refuses before staging
    mem, addrs = _build_synthetic_target_memory()
    _write_mem(mem, addrs["ctxt_va"], b"\xff\xff\xff\xff")
    with pytest.raises(UniversalDumpError, match="cacheSh7750TextUpdate"):
        discover_target_primitives_with_reader(_make_dict_reader(mem))

    # Corrupted malloc/free wrappers -> refuses before staging
    mem, addrs = _build_synthetic_target_memory()
    _write_mem(mem, addrs["malloc_va"], b"\x09\x00" * 16)
    with pytest.raises(UniversalDumpError, match="malloc/free"):
        discover_target_primitives_with_reader(_make_dict_reader(mem))

    # Corrupted ioLib read opcode -> refuses before staging
    mem, addrs = _build_synthetic_target_memory()
    _write_mem(mem, addrs["read_va"], b"\x09\x00" * 16)
    with pytest.raises(UniversalDumpError, match="ioLib primitives"):
        discover_target_primitives_with_reader(_make_dict_reader(mem))


# ---------------------------------------------------------------------------
# 2. Parameter packing, mock end-to-end dump/probe/NOR, and cleanup tests
# ---------------------------------------------------------------------------


def test_pack_umrl_cfg_and_urd1_param() -> None:
    cfg = pack_umrl_cfg(0x11111111, 0x22222222, 0x33333333)
    assert len(cfg) == 16
    assert struct.unpack("<4I", cfg) == (0x11111111, 0x22222222, 0x33333333, 0)

    mem, _ = _build_synthetic_target_memory(family="X1G", release="X1G22061")
    target = discover_target_primitives_with_reader(_make_dict_reader(mem))
    p = pack_urd1_param(target, self_base=0x0E100000)
    assert len(p) == URD1_PARAM_SIZE
    assert struct.unpack_from("<2I", p, 0) == (URD1_MAGIC_U32, 0x0E100000)
    assert p[0x40:0x60].startswith(b"/dev1/X1G/APP/APP.BIN\x00")
    assert p[0x60:0x80].startswith(b"/dev1/X1G/APP/APP.BAK\x00")

    with pytest.raises(UniversalDumpError, match="exceeds"):
        pack_urd1_param(target, self_base=0x0E100000, path_bin_override="/" + "A" * 32)


def test_universal_dump_session_end_to_end_and_error_cleanup(tmp_path: Path) -> None:
    mem, addrs = _build_synthetic_target_memory(family="X1G", release="X1G22061")
    app_bin = make_valid_eac_image(bytes(((i * 31 + 5) & 0xFF) for i in range(4092)))
    app_bak = make_valid_eac_image(bytes(((i * 17 + 9) & 0xFF) for i in range(2044)))
    nor_bot = bytes(((i * 23 + 11) & 0xFF) for i in range(4096))
    fake_dumper = b"\x09\x00" * 600  # 1200 B (> 1024 -> exercises 2 UMRL chunks)
    fake_mini = b"\x09\x00" * 32  # 64 B

    # 1. Full read-only APP.BIN dump + receipt + cache reuse
    tr = _MockUniversalConsole(
        mem=mem,
        addrs=addrs,
        files={"/dev1/X1G/APP/APP.BIN": app_bin, "/dev1/X1G/APP/APP.BAK": app_bak},
        extra_mem={0xA0000000: nor_bot},
    )
    backup_dir = tmp_path / "backups"
    logs: list[str] = []
    rep1 = run_universal_dump_session(
        tr,
        port="/dev/cu.mock",
        dumper_blob=fake_dumper,
        miniloader_blob=fake_mini,
        backup_dir=backup_dir,
        chunk_size=1024,
        log=logs.append,
    )
    assert rep1["action"] == "dumped"
    assert rep1["reused"] is False
    dump_path = Path(rep1["backup_path"])
    assert dump_path.name.startswith("X1G22061_APP_")
    assert dump_path.read_bytes() == app_bin
    receipt = json.loads(Path(rep1["receipt_path"]).read_text(encoding="utf-8"))
    assert receipt["pld_family"] == "X1G"
    assert receipt["pld_version"] == "X1G22061"
    assert receipt["trailing_checksum_valid"] is True
    assert tr.freed == [tr.alloc_va]
    assert len(tr.cache_synced) == 2
    assert tr.probe_calls == [PROBE_TARGET_BIN]

    # Second run reuses verified cache
    rep2 = run_universal_dump_session(
        tr,
        port="/dev/cu.mock",
        dumper_blob=fake_dumper,
        miniloader_blob=fake_mini,
        backup_dir=backup_dir,
        log=lambda _m: None,
    )
    assert rep2["reused"] is True

    # 2. --probe-only
    rep_probe = run_universal_dump_session(
        tr,
        port="/dev/cu.mock",
        dumper_blob=fake_dumper,
        miniloader_blob=fake_mini,
        probe_only=True,
        log=lambda _m: None,
    )
    assert rep_probe["action"] == "probe_only"
    assert rep_probe["app_bin"]["size_bytes"] == len(app_bin)
    assert rep_probe["app_bak"]["size_bytes"] == len(app_bak)

    # 3. --dump-bak
    bak_out = tmp_path / "bak.bin"
    rep_bak = run_universal_dump_session(
        tr,
        port="/dev/cu.mock",
        dumper_blob=fake_dumper,
        miniloader_blob=fake_mini,
        out_path=bak_out,
        dump_bak=True,
        log=lambda _m: None,
    )
    assert rep_bak["action"] == "dumped"
    assert bak_out.read_bytes() == app_bak

    # 4. --dump-mem (NOR BOT)
    bot_out = tmp_path / "bot.bin"
    rep_mem = run_universal_dump_session(
        tr,
        port="/dev/cu.mock",
        dumper_blob=fake_dumper,
        miniloader_blob=fake_mini,
        dump_mem_path=bot_out,
        mem_addr=0xA0000000,
        mem_size=len(nor_bot),
        chunk_size=1024,
        log=lambda _m: None,
    )
    assert rep_mem["action"] == "dump_mem"
    assert bot_out.read_bytes() == nor_bot

    # 5. Staging failure frees allocated RAM cleanly
    tr_bad = _MockUniversalConsole(mem=mem, addrs=addrs, files={}, fail_umrl_crc=True)
    target = discover_target_primitives(tr_bad)
    with pytest.raises(UniversalDumpError, match="UMRL transfer/CRC"):
        stage_and_enter_urd1(tr_bad, target, fake_dumper, fake_mini)
    assert tr_bad.freed == [tr_bad.alloc_va]

    tr_cs = _MockUniversalConsole(mem=mem, addrs=addrs, files={}, fail_cache_sync=True)
    target_cs = discover_target_primitives(tr_cs)
    with pytest.raises(UniversalDumpError, match="cacheTextUpdate"):
        stage_and_enter_urd1(tr_cs, target_cs, fake_dumper, fake_mini)
    assert tr_cs.freed == [tr_cs.alloc_va]


def test_universal_assembly_has_zero_hardcoded_addresses_or_writes() -> None:
    dumper_src = DEFAULT_UNIVERSAL_DUMPER_ASM.read_text(encoding="utf-8")
    mini_src = DEFAULT_UNIVERSAL_MINILOADER_ASM.read_text(encoding="utf-8")

    for label, src in (("URD1", dumper_src), ("UMRL", mini_src)):
        # Strip comments before scanning code/data directives
        code_only = "\n".join(line.split("//", 1)[0] for line in src.splitlines())
        # Zero hardcoded 0x08.. / 0x09.. / 0x0A.. firmware VAs
        bad_vas = re.findall(r"\.long\s+0x0[89aA][0-9a-fA-F]{6}\b", code_only)
        assert not bad_vas, f"{label} contains hardcoded firmware VA(s): {bad_vas}"
        # Zero hardcoded X2J family paths or write open flags (0x0601)
        assert "X2J" not in code_only, f"{label} references hardcoded X2J"
        assert "0x0601" not in code_only.lower(), f"{label} contains O_CREAT/O_WRONLY"
        assert "unlink" not in code_only.lower(), f"{label} references unlink"
        assert "rename" not in code_only.lower(), f"{label} references rename"


def test_bench_dump_cli_errors_without_ghidra_or_conflicting_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = bd.main(["--dump-bot", str(tmp_path / "a"), "--dump-mem", str(tmp_path / "b")])
    assert rc == 1
    assert "Cannot combine" in capsys.readouterr().err

    empty_root = tmp_path / "empty_repo"
    empty_root.mkdir()
    monkeypatch.setattr(bd, "check_ghidra_available", lambda _r=ROOT: (False, "none"))
    with pytest.raises(UniversalDumpError, match=r"--blobs-dir sh4-blobs\.zip"):
        bd.load_cli_dumper_blobs(None, root=empty_root)

    with pytest.raises(UniversalDumpError):
        bd.load_cli_dumper_blobs(tmp_path / "nonexistent.zip", root=empty_root)

    assert URD1_ALLOC_SIZE > URD1_PARAM_OFFSET_IN_ALLOC + URD1_PARAM_SIZE
    assert isinstance(BuildError("ok"), Exception)


def test_urd1_session_and_exit_and_free_robustness() -> None:
    mem, addrs = _build_synthetic_target_memory(family="X1G", release="X1G22061")
    fake_dumper = b"\x09\x00" * 64
    fake_mini = b"\x09\x00" * 32

    # 1. exit_and_free_urd1 tolerates async noise before value= and after xanavi>
    tr_noisy = _MockUniversalConsole(
        mem=mem,
        addrs=addrs,
        files={},
        quit_console_tail=b"[async] cf released\r\nvalue = 0, = 0x0\r\nxanavi>[late] task log\r\n",
    )
    target = discover_target_primitives(tr_noisy)
    alloc_va, client, _ready = stage_and_enter_urd1(
        tr_noisy, target, fake_dumper, fake_mini
    )
    assert exit_and_free_urd1(tr_noisy, client, alloc_va, target.free_va) == 0
    assert tr_noisy.freed == [tr_noisy.alloc_va]

    # 2. exit_and_free_urd1 still frees alloc_va best-effort when rc parsing fails
    tr_bad_rc = _MockUniversalConsole(
        mem=mem,
        addrs=addrs,
        files={},
        quit_console_tail=b"\r\nvalue = 1, = 0x99\r\nxanavi>",
    )
    target2 = discover_target_primitives(tr_bad_rc)
    alloc_va2, client2, _ready2 = stage_and_enter_urd1(
        tr_bad_rc, target2, fake_dumper, fake_mini
    )
    with pytest.raises(ConsoleResponseSessionError, match="disagree"):
        exit_and_free_urd1(tr_bad_rc, client2, alloc_va2, target2.free_va)
    assert tr_bad_rc.freed == [tr_bad_rc.alloc_va]

    # 3. urd1_session suppresses teardown error on body exception, propagates on success
    def _fail_exit(*_args: object) -> int:
        raise SerialFlashError("teardown boom")

    with (
        pytest.raises(RuntimeError, match="body boom"),
        urd1_session(
            tr_noisy,
            target,
            fake_dumper,
            fake_mini,
            log=lambda _m: None,
            exit_fn=_fail_exit,
        ),
    ):
        raise RuntimeError("body boom")

    tr_ok = _MockUniversalConsole(mem=mem, addrs=addrs, files={})
    with (
        pytest.raises(SerialFlashError, match="teardown boom"),
        urd1_session(
            tr_ok,
            target,
            fake_dumper,
            fake_mini,
            log=lambda _m: None,
            exit_fn=_fail_exit,
        ),
    ):
        pass


def test_upload_blob_via_m_exits_mem_mode_and_frees_alloc_on_failure() -> None:
    mem, addrs = _build_synthetic_target_memory(family="X1G", release="X1G22061")
    tr = _MockUniversalConsole(
        mem=mem, addrs=addrs, files={}, corrupt_mem_after_words=3
    )
    target = discover_target_primitives(tr)
    with pytest.raises(ConsoleResponseSessionError, match="did not advance"):
        stage_and_enter_urd1(tr, target, b"\x09\x00" * 64, b"\x09\x00" * 32)
    assert tr.mode == "console"
    assert tr.freed == [tr.alloc_va]


def test_console_reader_framing_no_echo_and_retries() -> None:
    mem, addrs = _build_synthetic_target_memory(family="X1G", release="X1G22061")
    helper = _MockUniversalConsole(mem=mem, addrs=addrs, files={})
    expected = helper._read_bytes(RUNTIME_BASE, 16)
    valid_no_echo = helper._format_d(RUNTIME_BASE, 4)

    class _ScriptedDisplayTransport:
        def __init__(self, script: list[bytes]) -> None:
            self.script = list(script)
            self.writes: list[bytes] = []
            self.rx = bytearray()

        def write(self, data: bytes) -> int:
            self.writes.append(data)
            if data == b"\r":
                self.rx.extend(b"\r\nxanavi>")
            elif self.script:
                self.rx.extend(self.script.pop(0))
            return len(data)

        def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
            _ = timeout_seconds
            if not self.rx:
                return b""
            out = bytes(self.rx[:max_bytes])
            del self.rx[:max_bytes]
            return out

        def close(self) -> None:
            return None

    # 1. No-echo response + trailing async log after xanavi>
    tr1 = _ScriptedDisplayTransport([valid_no_echo + b"[async] after prompt\r\n"])
    assert make_console_reader(tr1, max_retries=2)(RUNTIME_BASE, 16) == expected

    # 2. First attempt corrupted -> _sync_root_prompt -> retry succeeds with echoed frame
    cmd = f"d 0x{RUNTIME_BASE:08x},4,4".encode("ascii")
    tr2 = _ScriptedDisplayTransport(
        [
            b"garbage row\r\nxanavi>",
            b"stale noise\r\nxanavi>" + cmd + b"\r\n" + valid_no_echo + b"tail",
        ]
    )
    assert make_console_reader(tr2, max_retries=3)(RUNTIME_BASE, 16) == expected
    assert b"\r" in tr2.writes

    # 3. Exhausting retries wraps error in UniversalDumpError
    tr3 = _ScriptedDisplayTransport([b"broken\r\nxanavi>", b"still broken\r\nxanavi>"])
    with pytest.raises(UniversalDumpError, match="after 2 attempts"):
        make_console_reader(tr3, max_retries=2)(RUNTIME_BASE, 16)


def test_assemble_universal_dumper_uses_synthetic_assemble_all(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools import build_firmware as bf  # noqa: PLC0415

    fake_root = tmp_path / "repo"
    built_d = fake_root / DEFAULT_UNIVERSAL_DUMPER_BIN.relative_to(ROOT)
    built_m = fake_root / DEFAULT_UNIVERSAL_MINILOADER_BIN.relative_to(ROOT)
    calls: list[dict[str, object]] = []

    def _fake_assemble_all(**kwargs: object) -> dict[str, object]:
        calls.append(dict(kwargs))
        built_d.parent.mkdir(parents=True, exist_ok=True)
        built_d.write_bytes(b"\x09\x00" * 16)
        built_m.write_bytes(b"\x09\x00" * 8)
        return {
            "modules": [
                {"id": "universal_dumper", "action": "assembled"},
                {"id": "universal_miniloader", "action": "assembled"},
            ]
        }

    monkeypatch.setattr(bf, "assemble_all", _fake_assemble_all)
    custom_d = tmp_path / "out" / "dumper.bin"
    custom_m = tmp_path / "out" / "mini.bin"
    res = assemble_universal_dumper(
        dumper_out=custom_d, miniloader_out=custom_m, root=fake_root
    )
    assert calls == [
        {
            "force": True,
            "module_ids": DUMPER_REQUIRED_IDS,
            "synthetic_project": True,
            "root": fake_root,
        }
    ]
    assert res["dumper"]["id"] == "universal_dumper"
    assert custom_d.read_bytes() == b"\x09\x00" * 16
    assert custom_m.read_bytes() == b"\x09\x00" * 8


def test_bench_dump_prevalidates_flags_and_handles_cli_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    opened: list[str] = []
    monkeypatch.setattr(
        bd,
        "open_serial_transport",
        lambda port, **_kw: opened.append(port),
    )

    bad_invocations = [
        ["--dump-bak", "--probe-only"],
        ["--chunk-size", "0"],
        ["--chunk-size", "999999"],
        ["--dump-mem", str(tmp_path / "m.bin"), "--mem-size", "0"],
        [
            "--dump-mem",
            str(tmp_path / "m.bin"),
            "--mem-addr",
            "0xffffff00",
            "--mem-size",
            "0x200",
        ],
        ["--dump-bot", str(tmp_path / "b.bin"), "--probe-only"],
        ["--dump-bot", str(tmp_path / "b.bin"), "--dump-bak"],
        ["--dump-bot", str(tmp_path / "b.bin"), "--resolve"],
        ["--dump-bot", str(tmp_path / "b.bin"), "--output", str(tmp_path / "x.bin")],
        ["--probe-only", "--resolve"],
        ["--probe-only", "--output", str(tmp_path / "x.bin")],
    ]
    for argv in bad_invocations:
        assert bd.main(argv) == 1
        assert "error:" in capsys.readouterr().err
    assert opened == []

    # Direct session API also rejects --dump-bak + --probe-only before touching transport
    with pytest.raises(UniversalDumpError, match="Cannot combine --probe-only"):
        run_universal_dump_session(
            _MockUniversalConsole(mem={}, addrs={}, files={}),
            port="/dev/cu.mock",
            dumper_blob=b"\x09\x00" * 16,
            miniloader_blob=b"\x09\x00" * 8,
            dump_bak=True,
            probe_only=True,
        )

    # CLI catches ConsoleResponseSessionError cleanly
    monkeypatch.setattr(
        bd, "load_cli_dumper_blobs", lambda _d: (b"\x09\x00" * 16, b"\x09\x00" * 8)
    )

    def _boom_open(_port: str, **_kw: object) -> object:
        raise ConsoleResponseSessionError("malformed frame")

    monkeypatch.setattr(bd, "open_serial_transport", _boom_open)
    assert bd.main(["--port", "/dev/cu.mock"]) == 1
    assert "malformed frame" in capsys.readouterr().err

    # _attach_target_resolution catches ResolverError and preserves dump report
    bad_dump = tmp_path / "bad.bin"
    bad_dump.write_bytes(b"\x00" * 64)
    monkeypatch.setattr(
        bd,
        "resolve_app_image",
        lambda _data: (_ for _ in ()).throw(ResolverError("APP image too small")),
    )
    rep: dict[str, object] = {"action": "dumped", "backup_path": str(bad_dump)}
    bd._attach_target_resolution(rep)
    assert rep["target_resolution_error"] == "APP image too small"
    assert "Skipped target map" in capsys.readouterr().err
    assert isinstance(Sfl1Client, type)


# ---------------------------------------------------------------------------
# 3. All 7 local real firmware images + live QEMU SH7751R verification
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_stage0_discovery_matches_all_7_local_firmware_images() -> None:
    checked = 0
    for rel, rel_path in LOCAL_APP_IMAGES:
        img_path = ROOT / rel_path
        if not img_path.is_file():
            continue
        tgt = tomllib.loads((ROOT / "defs" / "targets" / f"{rel}.toml").read_text())
        sfl = tgt["sfl1_primitives"]
        discovered: DiscoveredTarget = discover_target_primitives_from_image(
            img_path.read_bytes()
        )
        assert discovered.release == rel
        assert discovered.family == tgt["image"]["family"]
        assert discovered.path_bin == f"/dev1/{discovered.family}/APP/APP.BIN"
        assert discovered.cache_text_update_va == sfl["cacheSh7750TextUpdate"]
        assert discovered.open_va == sfl["open"]
        assert discovered.close_va == sfl["close"]
        assert discovered.read_va == sfl["read"]
        assert discovered.write_va == sfl["write"]
        assert discovered.ioctl_va == sfl["ioctl"]
        assert discovered.lseek_va == sfl["lseek"]
        assert discovered.task_delay_va == sfl["taskDelay"]
        checked += 1
    if checked == 0:
        pytest.skip("No proprietary APP.BIN binaries under work/ (offline CI)")
    assert checked == len(LOCAL_APP_IMAGES)


@pytest.mark.slow
def test_universal_dumper_live_qemu_sh7751r() -> None:
    if shutil.which("qemu-system-sh4") is None:
        pytest.skip("qemu-system-sh4 not installed")
    if not (
        DEFAULT_UNIVERSAL_DUMPER_BIN.is_file()
        and DEFAULT_UNIVERSAL_MINILOADER_BIN.is_file()
    ):
        pytest.skip("Assembled URD1/UMRL blobs not present in work/")

    d_blob = load_universal_dumper_blob(auto_assemble=False)
    m_blob = load_universal_miniloader_blob(auto_assemble=False)
    report = bd.verify_universal_dumper_in_qemu(
        dumper_blob=d_blob, miniloader_blob=m_blob
    )
    assert all(v == "PASS" for v in report["scenarios"].values())
    assert len(report["scenarios"]) == 14

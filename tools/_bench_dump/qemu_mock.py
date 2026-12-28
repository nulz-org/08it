"""Mock VxWorks ABI hook environment for live QEMU SH7751R verification of UMRL/URD1."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from tools._bench_dump.discovery import DiscoveredTarget
from tools.app_console_serial_adapter import hex32
from tools.qemu_sh4_execution import REGISTER_PC, AbiHooks, GdbRemote

if TYPE_CHECKING:
    from collections.abc import Callable

# Synthetic non-X2J92044 hook addresses inside QEMU SH7751R RAM proving zero
# X2J92044 address assumptions in either UMRL or URD1.
URD_STAGER_VA = 0x0E100000
URD_PIC_ALT_VA = 0x0E345678
URD_UMRL_VA = 0x0E102000
URD_UMRL_CFG_VA = 0x0E102200
URD_PARAM_VA = 0x0E102400
URD_DST_VA = 0x0E103000
URD_HEAP_BASE = 0x0E140000

# Synthetic scanned `.text` window holding exact 16-insn signatures for co/cf/delay
SYNTH_TEXT_START = 0x0E200000
SYNTH_TEXT_END = 0x0E200400

HOOK_MALLOC = 0x0E1F0000
HOOK_FREE = 0x0E1F0020
HOOK_OPEN = 0x0E1F0040
HOOK_CLOSE = 0x0E1F0060
HOOK_READ = 0x0E1F0080
HOOK_WRITE = 0x0E1F00A0
HOOK_IOCTL = 0x0E1F00C0
HOOK_LSEEK = 0x0E1F00E0
HOOK_TASK_DELAY = 0x0E1F0100
HOOK_CO = 0x0E1F0120
HOOK_CF = 0x0E1F0140

# Scanned entry addresses inside [SYNTH_TEXT_START, SYNTH_TEXT_END)
SCANNED_CO_VA = SYNTH_TEXT_START + 0x040
SCANNED_CF_VA = SYNTH_TEXT_START + 0x120
SCANNED_DELAY_VA = SYNTH_TEXT_START + 0x260

ALL_HOOK_ADDRESSES: tuple[int, ...] = (
    HOOK_MALLOC,
    HOOK_FREE,
    HOOK_OPEN,
    HOOK_CLOSE,
    HOOK_READ,
    HOOK_WRITE,
    HOOK_IOCTL,
    HOOK_LSEEK,
    HOOK_TASK_DELAY,
    HOOK_CO,
    HOOK_CF,
    SCANNED_CO_VA,
    SCANNED_CF_VA,
    SCANNED_DELAY_VA,
)

# Exact 16-insn signature bytes for synthetic `.text` scan scenarios
SIG_CO_WORDS: tuple[int, ...] = (
    0x2F86,
    0x2F96,
    0x2FE6,
    0x4F22,
    0x6EF3,
    0xD11A,
    0x410B,
    0x6943,
    0x2008,
    0x8F27,
    0xE0FF,
    0xD822,
    0xD133,
    0x410B,
    0x0009,
    0x6182,
)
SIG_CF_WORDS: tuple[int, ...] = (
    0x2F86,
    0x2FE6,
    0x4F22,
    0xD105,
    0x410B,
    0x6EF3,
    0x2008,
    0x8F17,
    0xE0FF,
    0xD811,
    0xD112,
    0x410B,
    0x0009,
    0x6182,
    0x3100,
    0x8F0F,
)
SIG_DELAY_WORDS: tuple[int, ...] = (
    0x2F86,
    0xD144,
    0xD245,
    0x2F96,
    0x2FA6,
    0x2FE6,
    0x4F22,
    0x6843,
    0x6222,
    0x6A13,
    0x6912,
    0x4215,
    0x8F12,
    0x6EF3,
    0xD146,
    0x410B,
)


def pack_words(words: tuple[int, ...]) -> bytes:
    return struct.pack(f"<{len(words)}H", *words)


def make_mock_target(
    *,
    family: str = "X1G",
    release: str = "X1G22061",
    text_start: int = SYNTH_TEXT_START,
    text_end: int = SYNTH_TEXT_END,
    task_delay_va: int = HOOK_TASK_DELAY,
) -> DiscoveredTarget:
    return DiscoveredTarget(
        family=family,
        release=release,
        entry_va=0x08002500,
        text_start=text_start,
        text_end=text_end,
        data_start=text_end,
        data_end=text_end + 0x1000,
        bss_start=text_end + 0x1000,
        bss_end=text_end + 0x2000,
        usr_init_va=0x08E00000,
        usr_root_va=0x08E00100,
        cache_lib_vtable_va=0x09F00000,
        malloc_va=HOOK_MALLOC,
        free_va=HOOK_FREE,
        cache_text_update_va=0x08E3E080,
        open_va=HOOK_OPEN,
        close_va=HOOK_CLOSE,
        read_va=HOOK_READ,
        write_va=HOOK_WRITE,
        ioctl_va=HOOK_IOCTL,
        lseek_va=HOOK_LSEEK,
        task_delay_va=task_delay_va,
        path_bin=f"/dev1/{family}/APP/APP.BIN",
        path_bak=f"/dev1/{family}/APP/APP.BAK",
    )


class MockUniversalEnv(AbiHooks):
    """Minimal VxWorks ABI mock at arbitrary non-X2J92044 addresses."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        files: dict[str, bytes],
        rx_stream: bytes,
        malloc_fail: bool = False,
        fail_lseek: bool = False,
        fail_file_read: bool = False,
        fail_tty_write: bool = False,
        co_rc: int = 0,
        max_tty_read_chunk: int = 19,
        max_file_read_chunk: int = 512,
    ) -> None:
        super().__init__({})
        self.files: dict[str, bytes] = dict(files)
        self.rx = bytearray(rx_stream)
        self.tx = bytearray()
        self.malloc_fail = malloc_fail
        self.fail_lseek = fail_lseek
        self.fail_file_read = fail_file_read
        self.fail_tty_write = fail_tty_write
        self.co_rc = co_rc
        self.max_tty_read_chunk = max_tty_read_chunk
        self.max_file_read_chunk = max_file_read_chunk
        self.next_fd = 10
        self.open_fds: dict[int, dict[str, Any]] = {}
        self.open_log: list[tuple[str, int]] = []
        self.allocs: dict[int, int] = {}
        self.freed: list[int] = []
        self.ioctls: list[tuple[int, int, int]] = []
        self.delays: list[int] = []
        self.co_calls: list[int] = []
        self.cf_calls = 0
        self._heap_cursor = URD_HEAP_BASE

        self._reg_handlers: dict[int, Callable[[list[int]], int]] = {
            HOOK_MALLOC: self._h_malloc,
            HOOK_FREE: self._h_free,
            HOOK_CLOSE: self._h_close,
            HOOK_LSEEK: self._h_lseek,
            HOOK_IOCTL: self._h_ioctl,
            HOOK_TASK_DELAY: self._h_delay,
            SCANNED_DELAY_VA: self._h_delay,
            HOOK_CO: self._h_co,
            SCANNED_CO_VA: self._h_co,
            HOOK_CF: self._h_cf,
            SCANNED_CF_VA: self._h_cf,
        }
        self._mem_handlers: dict[int, Callable[[GdbRemote, list[int]], int]] = {
            HOOK_OPEN: self._h_open,
            HOOK_READ: self._h_read,
            HOOK_WRITE: self._h_write,
        }

    @staticmethod
    def _read_cstr(remote: GdbRemote, ptr: int) -> str:
        raw = remote.read_memory(ptr, 64)
        nul = raw.find(b"\x00")
        return (raw[:nul] if nul >= 0 else raw).decode("ascii")

    def _h_malloc(self, regs: list[int]) -> int:
        if self.malloc_fail:
            return 0
        ptr = self._heap_cursor
        self._heap_cursor = (ptr + regs[4] + 0xFF) & ~0xFF
        self.allocs[ptr] = regs[4]
        return ptr

    def _h_free(self, regs: list[int]) -> int:
        self.freed.append(regs[4])
        return 0

    def _h_co(self, regs: list[int]) -> int:
        self.co_calls.append(regs[4])
        return self.co_rc & 0xFFFFFFFF

    def _h_cf(self, regs: list[int]) -> int:
        _ = regs
        self.cf_calls += 1
        return 0

    def _h_delay(self, regs: list[int]) -> int:
        assert self.ioctls == [(0, 3, 0)], f"taskDelay order wrong: {self.ioctls}"
        self.delays.append(regs[4])
        return 0

    def _h_ioctl(self, regs: list[int]) -> int:
        self.ioctls.append((regs[4], regs[5], regs[6]))
        return 0

    def _h_open(self, remote: GdbRemote, regs: list[int]) -> int:
        path = self._read_cstr(remote, regs[4])
        flags = regs[5]
        self.open_log.append((path, flags))
        assert flags == 0, (
            f"Non-O_RDONLY open attempted by URD1: {path!r} flags={flags}"
        )
        if path not in self.files:
            return 0xFFFFFFFF
        fd = self.next_fd
        self.next_fd += 1
        self.open_fds[fd] = {"path": path, "pos": 0}
        return fd

    def _h_close(self, regs: list[int]) -> int:
        fd = regs[4]
        if fd in self.open_fds:
            del self.open_fds[fd]
            return 0
        return 0xFFFFFFFF

    def _h_lseek(self, regs: list[int]) -> int:
        fd, offset, whence = regs[4], regs[5], regs[6]
        if self.fail_lseek or whence != 0 or fd not in self.open_fds:
            return 0xFFFFFFFF
        self.open_fds[fd]["pos"] = offset
        return offset

    def _h_read(self, remote: GdbRemote, regs: list[int]) -> int:
        fd, buf, count = regs[4], regs[5], regs[6]
        if fd == 0:
            if not self.rx:
                return 0
            n = min(count, len(self.rx), self.max_tty_read_chunk)
            chunk = bytes(self.rx[:n])
            del self.rx[:n]
            remote.write_memory(buf, chunk)
            return n
        info = self.open_fds.get(fd)
        if info is None or self.fail_file_read:
            return 0xFFFFFFFF
        data = self.files[info["path"]]
        pos = int(info["pos"])
        if pos >= len(data):
            return 0
        n = min(count, len(data) - pos, self.max_file_read_chunk)
        remote.write_memory(buf, data[pos : pos + n])
        info["pos"] = pos + n
        return n

    def _h_write(self, remote: GdbRemote, regs: list[int]) -> int:
        fd, buf, count = regs[4], regs[5], regs[6]
        assert fd == 1, f"URD1 attempted write to non-stdout fd={fd}"
        if self.fail_tty_write:
            return 0xFFFFFFFF
        self.tx.extend(remote.read_memory(buf, count))
        return count

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        reg_fn = self._reg_handlers.get(pc)
        if reg_fn is not None:
            ret = reg_fn(registers) & 0xFFFFFFFF
        else:
            mem_fn = self._mem_handlers.get(pc)
            if mem_fn is None:
                raise RuntimeError(f"Unhandled hook PC {hex32(pc)}")
            ret = mem_fn(remote, registers) & 0xFFFFFFFF
        self.finish_dispatch(remote, registers, ret, {"service": hex32(pc)})

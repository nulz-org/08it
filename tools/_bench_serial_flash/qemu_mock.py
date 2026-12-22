"""Mock VxWorks/DU/XGL ABI hook environment for live QEMU SH7751R verification."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from tools._bench_serial_flash.protocol import (
    CACHE_TEXT_UPDATE_VA,
    CONSOLE_LOCK_CO_VA,
    CONSOLE_UNLOCK_CF_VA,
    CRC32_VA,
    DU_IS_PLANE_VIS_VA,
    DU_SET_DISP_DIM_VA,
    DU_SET_PLANE_POS_VA,
    DU_SET_PLANE_VIS_VA,
    DU_SET_PLANE_WIN_VA,
    OSM_FREE_VA,
    OSM_MALLOC_VA,
    VX_CLOSE_VA,
    VX_IOCTL_VA,
    VX_LSEEK_VA,
    VX_OPEN_VA,
    VX_READ_VA,
    VX_RENAME_VA,
    VX_TASK_DELAY_VA,
    VX_UNLINK_VA,
    VX_WRITE_VA,
    XGL_SWAP_LAYER_POS_VA,
    crc32_u32,
)
from tools.app_console_serial_adapter import hex32
from tools.qemu_sh4_execution import REGISTER_PC, AbiHooks, GdbRemote

if TYPE_CHECKING:
    from collections.abc import Callable

STAGER_VA = 0x0E100000
HEAP_BASE = 0x0E120000

HOOK_ADDRESSES = (
    OSM_MALLOC_VA,
    OSM_FREE_VA,
    CONSOLE_LOCK_CO_VA,
    CONSOLE_UNLOCK_CF_VA,
    VX_TASK_DELAY_VA,
    VX_IOCTL_VA,
    VX_OPEN_VA,
    VX_CLOSE_VA,
    VX_READ_VA,
    VX_WRITE_VA,
    VX_LSEEK_VA,
    VX_UNLINK_VA,
    VX_RENAME_VA,
    CRC32_VA,
    DU_SET_DISP_DIM_VA,
    DU_IS_PLANE_VIS_VA,
    DU_SET_PLANE_POS_VA,
    DU_SET_PLANE_WIN_VA,
    DU_SET_PLANE_VIS_VA,
    XGL_SWAP_LAYER_POS_VA,
    CACHE_TEXT_UPDATE_VA,
)


class MockVxWorksEnv(AbiHooks):
    def __init__(  # noqa: PLR0913
        self,
        *,
        files: dict[str, bytes],
        rx_stream: bytes,
        malloc_fail: bool = False,
        du_fail_dim: bool = False,
        capture_fb: bool = False,
        fail_rename_pair: tuple[str, str] | None = None,
        max_tty_read_chunk: int = 17,
    ) -> None:
        super().__init__({})
        self.files: dict[str, bytearray] = {k: bytearray(v) for k, v in files.items()}
        self.rx = bytearray(rx_stream)
        self.tx = bytearray()
        self.malloc_fail = malloc_fail
        self.du_fail_dim = du_fail_dim
        self.capture_fb = capture_fb
        self.fail_rename_pair = fail_rename_pair
        self.max_tty_read_chunk = max_tty_read_chunk
        self.next_fd = 10
        self.open_fds: dict[int, dict[str, Any]] = {}
        self.allocs: dict[int, int] = {}
        self.freed: list[int] = []
        self.ioctls: list[tuple[int, int, int]] = []
        self.delays: list[int] = []
        self.co_calls: list[int] = []
        self.cf_calls: int = 0
        self.rename_log: list[tuple[str, str]] = []
        self.unlink_log: list[str] = []
        self.du_calls: list[tuple[str, tuple[int, ...]]] = []
        self.csync_calls: list[tuple[int, int]] = []
        self.fb_snapshots: list[bytes] = []
        self._heap_cursor = HEAP_BASE

        self._reg_handlers: dict[int, Callable[[list[int]], int]] = {
            OSM_MALLOC_VA: self._h_malloc,
            OSM_FREE_VA: self._h_free,
            CONSOLE_LOCK_CO_VA: self._h_co,
            CONSOLE_UNLOCK_CF_VA: self._h_cf,
            VX_TASK_DELAY_VA: self._h_delay,
            VX_IOCTL_VA: self._h_ioctl,
            VX_CLOSE_VA: self._h_close,
            VX_LSEEK_VA: self._h_lseek,
            DU_IS_PLANE_VIS_VA: self._h_du_isv,
            DU_SET_PLANE_POS_VA: self._h_du_pos,
            DU_SET_PLANE_VIS_VA: self._h_du_vis,
            XGL_SWAP_LAYER_POS_VA: self._h_xgl_swap,
        }
        self._mem_handlers: dict[int, Callable[[GdbRemote, list[int]], int]] = {
            VX_OPEN_VA: self._h_open,
            VX_READ_VA: self._h_read,
            VX_WRITE_VA: self._h_write,
            VX_UNLINK_VA: self._h_unlink,
            VX_RENAME_VA: self._h_rename,
            CRC32_VA: self._h_crc32,
            DU_SET_DISP_DIM_VA: self._h_du_dim,
            DU_SET_PLANE_WIN_VA: self._h_du_win,
            CACHE_TEXT_UPDATE_VA: self._h_csync,
        }

    @staticmethod
    def _read_cstr(remote: GdbRemote, ptr: int) -> str:
        raw = remote.read_memory(ptr, 128)
        nul = raw.find(b"\x00")
        return (raw[:nul] if nul >= 0 else raw).decode("ascii")

    def _h_malloc(self, regs: list[int]) -> int:
        size = regs[4]
        if self.malloc_fail:
            return 0
        ptr = self._heap_cursor
        self._heap_cursor = (ptr + size + 0xFF) & ~0xFF
        self.allocs[ptr] = size
        return ptr

    def _h_free(self, regs: list[int]) -> int:
        self.freed.append(regs[4])
        return 0

    def _h_co(self, regs: list[int]) -> int:
        self.co_calls.append(regs[4])
        return 0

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
        if flags == 0:
            if path not in self.files:
                return 0xFFFFFFFF
            fd = self.next_fd
            self.next_fd += 1
            self.open_fds[fd] = {"path": path, "pos": 0, "mode": "r"}
            return fd
        if flags == 0x0601:
            self.files[path] = bytearray()
            fd = self.next_fd
            self.next_fd += 1
            self.open_fds[fd] = {"path": path, "pos": 0, "mode": "w"}
            return fd
        return 0xFFFFFFFF

    def _h_close(self, regs: list[int]) -> int:
        fd = regs[4]
        if fd in self.open_fds:
            del self.open_fds[fd]
            return 0
        return 0xFFFFFFFF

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
        if info is None:
            return 0xFFFFFFFF
        data = self.files[info["path"]]
        pos = int(info["pos"])
        if pos >= len(data):
            return 0
        n = min(count, len(data) - pos, 32768)
        remote.write_memory(buf, bytes(data[pos : pos + n]))
        info["pos"] = pos + n
        return n

    def _h_write(self, remote: GdbRemote, regs: list[int]) -> int:
        fd, buf, count = regs[4], regs[5], regs[6]
        chunk = remote.read_memory(buf, count)
        if fd == 1:
            self.tx.extend(chunk)
            return len(chunk)
        info = self.open_fds.get(fd)
        if info is None:
            return 0xFFFFFFFF
        self.files[info["path"]].extend(chunk)
        info["pos"] = int(info["pos"]) + len(chunk)
        return len(chunk)

    def _h_lseek(self, regs: list[int]) -> int:
        fd, offset, whence = regs[4], regs[5], regs[6]
        info = self.open_fds.get(fd)
        if info is None or whence != 0:
            return 0xFFFFFFFF
        info["pos"] = offset
        return offset

    def _h_unlink(self, remote: GdbRemote, regs: list[int]) -> int:
        path = self._read_cstr(remote, regs[4])
        self.unlink_log.append(path)
        if path in self.files:
            del self.files[path]
            return 0
        return 0xFFFFFFFF

    def _h_rename(self, remote: GdbRemote, regs: list[int]) -> int:
        old = self._read_cstr(remote, regs[4])
        new = self._read_cstr(remote, regs[5])
        self.rename_log.append((old, new))
        if self.fail_rename_pair == (old, new):
            return 0xFFFFFFFF
        if old not in self.files:
            return 0xFFFFFFFF
        self.files[new] = self.files.pop(old)
        return 0

    def _h_crc32(self, remote: GdbRemote, regs: list[int]) -> int:
        seed, buf, length = regs[4], regs[5], regs[6]
        data = remote.read_memory(buf, length)
        return crc32_u32(data, seed)

    def _h_du_isv(self, regs: list[int]) -> int:
        self.du_calls.append(("isv", (regs[4],)))
        return 0

    def _h_du_dim(self, remote: GdbRemote, regs: list[int]) -> int:
        sp = regs[15]
        buf1, buf2, stride_w, height = struct.unpack("<4I", remote.read_memory(sp, 16))
        self.du_calls.append(
            ("dim", (regs[4], regs[5], regs[6], regs[7], buf1, buf2, stride_w, height))
        )
        return 0xFFFFFFFF if self.du_fail_dim else 0

    def _h_du_pos(self, regs: list[int]) -> int:
        self.du_calls.append(("pos", (regs[4], regs[5], regs[6])))
        return 0

    def _h_du_win(self, remote: GdbRemote, regs: list[int]) -> int:
        win_h = struct.unpack("<I", remote.read_memory(regs[15], 4))[0]
        self.du_calls.append(("win", (regs[4], regs[5], regs[6], regs[7], win_h)))
        return 0

    def _h_du_vis(self, regs: list[int]) -> int:
        self.du_calls.append(("vis", (regs[4], regs[5])))
        return 0

    def _h_xgl_swap(self, regs: list[int]) -> int:
        self.du_calls.append(("swap", (regs[4], regs[5])))
        return 0

    def _h_csync(self, remote: GdbRemote, regs: list[int]) -> int:
        addr, length = regs[4], regs[5]
        self.csync_calls.append((addr, length))
        if self.capture_fb and length in (0xBB800, 0x70800):
            fb_base = addr if length == 0xBB800 else addr - 112 * 800 * 2
            bar_row = remote.read_memory(fb_base + 244 * 800 * 2, 800 * 2)
            self.fb_snapshots.append(bar_row)
        return 0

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

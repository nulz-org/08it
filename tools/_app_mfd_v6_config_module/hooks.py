"""QEMU ABI hooks for MFDM-v6 heap, tick, and HDD file I/O."""

from __future__ import annotations

import struct

from tools.qemu_sh4_execution import (
    MODULE_BASE,
    REGISTER_PC,
    AbiHooks,
    GdbRemote,
    u32,
)


def read_u32(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<I", remote.read_memory(va, 4))[0])


class _V6AbiHooks(AbiHooks):
    """AbiHooks subclass supporting arbitrary OSM_Malloc heap sizes, mutable tick, and HDD writes."""

    def __init__(self, files: dict[str, bytes], *, tick: int = 1000) -> None:
        super().__init__(files, service_results={"raw_tick": tick})
        self._heap_cursor = 0x0F100000
        self._module_alloc_idx = 0
        self.freed_addresses: list[int] = []
        self._write_fds: dict[int, tuple[str, bytearray]] = {}
        self._next_write_fd = 0x40

    def set_tick(self, tick: int) -> None:
        self.service_results["raw_tick"] = tick

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc == 0x08209608:  # OSM_Malloc
            size = registers[4]
            if size == 0x10000:
                addr = MODULE_BASE + (self._module_alloc_idx % 2) * 0x10000
                self._module_alloc_idx += 1
            else:
                addr = self._heap_cursor
                self._heap_cursor = (self._heap_cursor + size + 0x1F) & ~0x1F
            self.finish_dispatch(
                remote,
                registers,
                u32(addr),
                {"service": "malloc", "size": size, "address": hex(addr)},
            )
            return
        if pc == 0x082096BC:  # OSM_Free
            self.freed_addresses.append(registers[4])
            self.finish_dispatch(
                remote,
                registers,
                0,
                {"service": "free", "address": hex(registers[4])},
            )
            return
        if pc == 0x0933F560 and (registers[5] & 0x200):  # open(..., O_CREAT|O_TRUNC)
            raw = remote.read_memory(registers[4], 64)
            path = raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            fd = self._next_write_fd
            self._next_write_fd += 1
            buf = bytearray()
            self._write_fds[fd] = (path, buf)
            self.files[path] = b""
            self.finish_dispatch(
                remote,
                registers,
                fd,
                {"service": "open_write", "path": path, "fd": fd},
            )
            return
        if pc == 0x09354F80:  # mkdir
            self.finish_dispatch(remote, registers, 0, {"service": "mkdir"})
            return
        if pc == 0x0933FAA0:  # write(fd, buf, len)
            fd = registers[4]
            ptr = registers[5]
            length = registers[6]
            if fd in self._write_fds:
                path, buf = self._write_fds[fd]
                chunk = remote.read_memory(ptr, length)
                buf.extend(chunk)
                self.files[path] = bytes(buf)
                rc = length
            else:
                rc = 0xFFFFFFFF
            self.finish_dispatch(
                remote,
                registers,
                rc,
                {"service": "write", "fd": fd, "len": length},
            )
            return
        if pc == 0x0933F940 and registers[4] in self._write_fds:  # close(write_fd)
            fd = registers[4]
            path, buf = self._write_fds.pop(fd)
            self.files[path] = bytes(buf)
            self.finish_dispatch(
                remote,
                registers,
                0,
                {"service": "close_write", "path": path, "fd": fd},
            )
            return
        super().dispatch(remote, registers)

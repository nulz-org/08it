"""Extended AbiHooks for live QEMU SH-4 persistent bundle verification."""

from __future__ import annotations

from collections.abc import Callable
import struct

from tools._app_mfd_persistent_bundle.constants import STOCK_DIAL_SNPRINTF_VA
from tools.app_carplay_streamer import CARPLAY_STATE_VA
from tools.app_image import hex32
from tools.qemu_sh4_execution import (
    MODULE_BASE,
    REGISTER_PC,
    REGISTER_PR,
    AbiHooks,
    GdbRemote,
    QemuExecutionError,
    u32,
)

ExtraStub = Callable[[GdbRemote, list[int]], int | None]

_CACHE_OPS: frozenset[int] = frozenset({0x092E2560, 0x092E2780, 0x092E2AC0})
_SYNC_OPS: frozenset[int] = frozenset(
    {0x0936C1E0, 0x092E6800, 0x092E65E0, 0x0936F160, 0x0936F1E0}
)
_DU_DSP_OPS: frozenset[int] = frozenset(
    {
        0x080B66CC,
        0x080B6808,
        0x080B6950,
        0x080B6A4C,
        0x080B72C0,
        0x080B72E0,
        0x080B7340,
        0x080B735C,
        0x08022308,
        0x080223AC,
        0x0846089C,
    }
)


def _ret(remote: GdbRemote, registers: list[int], val: int) -> None:
    remote.write_register(0, u32(val))
    remote.write_register(REGISTER_PC, registers[REGISTER_PR])


class PersistentV6Hooks(AbiHooks):
    """AbiHooks subclass supporting arbitrary OSM_Malloc sizes and stock snprintf emulation."""

    def __init__(  # noqa: PLR0913
        self,
        files: dict[str, bytes],
        *,
        can_payload: bytes = b"",
        service_results: dict[str, list[int] | int] | None = None,
        tick: int = 1000,
        heap_start: int = 0x0F100000,
        extra_stubs: dict[int, ExtraStub] | None = None,
    ) -> None:
        merged: dict[str, list[int] | int] = dict(service_results or {})
        merged.setdefault("raw_tick", tick)
        super().__init__(files, can_payload=can_payload, service_results=merged)
        self._heap_cursor = heap_start
        self._carplay_heap_cursor = 0x0F400000
        self._msgq_next = 0x50001000
        self._sem_next = 0x51001000
        self._write_fds: dict[int, tuple[str, bytearray]] = {}
        self._next_write_fd = 0x40
        self._extra_stubs: dict[int, ExtraStub] = dict(extra_stubs or {})
        self._handlers: dict[int, Callable[[GdbRemote, list[int]], None]] = {
            0x08209608: self._handle_malloc,
            0x082096BC: self._handle_free,
            0x09338280: self._handle_memset,
            0x0936A360: self._handle_msgq_create,
            0x0936A6A0: self._handle_msgq_delete,
            0x0936C960: self._handle_sem_create,
            0x084C1B08: self._handle_usb_drv_install,
            0x084C1F64: self._handle_usb_drv_uninstall,
            0x0936DBC0: self._handle_task_spawn,
            0x09370340: self._handle_tick_get,
            0x08209D50: self._handle_osm_sleep,
            0x08338134: self._handle_stock_touch,
            0x0914C684: self._handle_stock_sw,
            STOCK_DIAL_SNPRINTF_VA: self._handle_dial_snprintf,
            0x0933FAA0: self._handle_write,
        }

    def set_tick(self, tick: int) -> None:
        self.service_results["raw_tick"] = tick

    def _handle_malloc(self, remote: GdbRemote, registers: list[int]) -> None:
        size = registers[4]
        if size == 0x10000:
            default_addr = MODULE_BASE
        elif size in (0xBB820, 0x10020):
            default_addr = self._carplay_heap_cursor
            self._carplay_heap_cursor = (
                self._carplay_heap_cursor + ((size + 0xFF) & ~0x1F)
            ) & 0xFFFFFFFF
        else:
            default_addr = self._heap_cursor
            self._heap_cursor = (self._heap_cursor + ((size + 15) & ~15)) & 0xFFFFFFFF
        addr = self.configured_result("malloc", default_addr)
        self.calls.append({"service": "malloc", "size": size, "result": hex32(addr)})
        _ret(remote, registers, addr)

    def _handle_free(self, remote: GdbRemote, registers: list[int]) -> None:
        self.calls.append({"service": "free", "address": hex32(registers[4])})
        _ret(remote, registers, 0)

    def _handle_memset(self, remote: GdbRemote, registers: list[int]) -> None:
        dst, val, length = registers[4], registers[5] & 0xFF, registers[6]
        if length <= 0x2000:
            remote.write_memory(dst, bytes([val]) * length)
        self.calls.append({"service": "memset", "dst": hex32(dst), "len": length})
        _ret(remote, registers, dst)

    def _handle_msgq_create(self, remote: GdbRemote, registers: list[int]) -> None:
        qid = self._msgq_next
        self._msgq_next += 0x10
        self.calls.append({"service": "msgQCreate", "ret": hex32(qid)})
        _ret(remote, registers, qid)

    def _handle_msgq_delete(self, remote: GdbRemote, registers: list[int]) -> None:
        self.calls.append({"service": "msgQDelete", "qid": hex32(registers[4])})
        _ret(remote, registers, 0)

    def _handle_sem_create(self, remote: GdbRemote, registers: list[int]) -> None:
        sid = self._sem_next
        self._sem_next += 0x10
        self.calls.append({"service": "semMCreate", "ret": hex32(sid)})
        _ret(remote, registers, sid)

    def _handle_usb_drv_install(self, remote: GdbRemote, registers: list[int]) -> None:
        self.calls.append(
            {
                "service": "usbClassDrvInstall",
                "vid": registers[6],
                "pid": registers[7],
            }
        )
        _ret(remote, registers, 7)

    def _handle_usb_drv_uninstall(
        self, remote: GdbRemote, registers: list[int]
    ) -> None:
        self.calls.append({"service": "usbClassDrvUninstall", "drv_num": registers[4]})
        _ret(remote, registers, 0)

    def _handle_task_spawn(self, remote: GdbRemote, registers: list[int]) -> None:
        self.calls.append(
            {"service": "taskSpawn", "prio": registers[5], "stack": registers[7]}
        )
        _ret(remote, registers, 0x70001234)

    def _handle_tick_get(self, remote: GdbRemote, registers: list[int]) -> None:
        raw_tick = self.service_results.get("raw_tick", 1000)
        tick_val = raw_tick if isinstance(raw_tick, int) else raw_tick[0]
        _ret(remote, registers, tick_val)

    def _handle_osm_sleep(self, remote: GdbRemote, registers: list[int]) -> None:
        if struct.unpack("<I", remote.read_memory(CARPLAY_STATE_VA + 0x5C, 4))[0] != 0:
            remote.write_memory(CARPLAY_STATE_VA + 0x7C, struct.pack("<I", 1))
        self.calls.append({"service": "delay", "ms": registers[4]})
        _ret(remote, registers, 0)

    def _handle_stock_touch(self, remote: GdbRemote, registers: list[int]) -> None:
        self.calls.append(
            {
                "service": "stock_touch",
                "state": registers[4],
                "x": registers[5],
                "y": registers[6],
            }
        )
        _ret(remote, registers, 0x11110001)

    def _handle_stock_sw(self, remote: GdbRemote, registers: list[int]) -> None:
        self.calls.append(
            {
                "service": "stock_sw",
                "raw_msg": hex32(registers[4]),
                "out_evt": hex32(registers[5]),
            }
        )
        _ret(remote, registers, 0x22220002)

    def _handle_dial_snprintf(self, remote: GdbRemote, registers: list[int]) -> None:
        dst = registers[4]
        cap = registers[5]
        fmt_va = registers[6]
        val_u32 = registers[7]
        val_s32 = val_u32 - 0x100000000 if (val_u32 & 0x80000000) else val_u32
        fmt_raw = remote.read_memory(fmt_va, 32).split(b"\x00", 1)[0].decode("ascii")
        if fmt_raw == "***":
            rendered = "***"
        elif fmt_raw == "%d":
            rendered = str(val_s32)
        else:
            raise QemuExecutionError(f"Unexpected dial snprintf fmt: {fmt_raw!r}")
        enc = rendered.encode("ascii")[: max(0, cap - 1)] + b"\x00"
        remote.write_memory(dst, enc)
        _ret(remote, registers, len(enc) - 1)

    def _handle_write(self, remote: GdbRemote, registers: list[int]) -> None:
        fd = registers[4]
        ptr = registers[5]
        length = registers[6]
        if fd in self._write_fds:
            path, buf = self._write_fds[fd]
            buf.extend(remote.read_memory(ptr, length))
            self.files[path] = bytes(buf)
            rc = length
        else:
            rc = 0xFFFFFFFF
        self.calls.append({"service": "write", "fd": fd, "len": length})
        _ret(remote, registers, rc)

    def _dispatch_group_or_write_fd(
        self, remote: GdbRemote, registers: list[int], pc: int
    ) -> bool:
        if pc in _CACHE_OPS:
            self.calls.append(
                {
                    "service": "cache_op",
                    "pc": hex32(pc),
                    "addr": hex32(registers[5]),
                    "len": registers[6],
                }
            )
            _ret(remote, registers, 0)
            return True
        if pc in _SYNC_OPS:
            self.calls.append(
                {"service": "sync_op", "pc": hex32(pc), "arg0": hex32(registers[4])}
            )
            _ret(remote, registers, 0)
            return True
        if pc in _DU_DSP_OPS:
            self.calls.append(
                {
                    "service": "du_dsp_op",
                    "pc": hex32(pc),
                    "r4": registers[4],
                    "r5": registers[5],
                }
            )
            _ret(remote, registers, 0)
            return True
        if pc == 0x0933F560 and (registers[5] & 0x200):  # open(..., O_CREAT|O_TRUNC)
            path = self.read_c_string(remote, registers[4])
            fd = self._next_write_fd
            self._next_write_fd += 1
            self._write_fds[fd] = (path, bytearray())
            self.files[path] = b""
            self.calls.append({"service": "open_write", "path": path, "fd": fd})
            _ret(remote, registers, fd)
            return True
        if pc == 0x0933F940 and registers[4] in self._write_fds:
            fd = registers[4]
            path, buf = self._write_fds.pop(fd)
            self.files[path] = bytes(buf)
            self.calls.append({"service": "close_write", "path": path, "fd": fd})
            _ret(remote, registers, 0)
            return True
        return False

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc in self._extra_stubs:
            rc = self._extra_stubs[pc](remote, registers)
            _ret(remote, registers, rc or 0)
            return
        handler = self._handlers.get(pc)
        if handler is not None:
            handler(remote, registers)
            return
        if self._dispatch_group_or_write_fd(remote, registers, pc):
            return
        super().dispatch(remote, registers)

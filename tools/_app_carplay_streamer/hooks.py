"""Mock X2J92044 APP.BIN runtime hooks for QEMU SH7751R verification."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from tools._app_carplay_streamer.constants import (
    ADDR_CACHE_CLEAR,
    ADDR_CACHE_FLUSH,
    ADDR_CACHE_INVAL,
    ADDR_CHAIN_SW,
    ADDR_CHAIN_TOUCH,
    ADDR_DSP_REPLY_TID,
    ADDR_DSP_START,
    ADDR_DSP_STOP,
    ADDR_DSP_WRITE,
    ADDR_DU_GET_ACTIVE_BUF,
    ADDR_DU_IS_VIS,
    ADDR_DU_SET_BUFS,
    ADDR_DU_SET_CMODE,
    ADDR_DU_SET_POS,
    ADDR_DU_SET_STRIDE,
    ADDR_DU_SET_WIN,
    ADDR_DU_SWAP,
    ADDR_MEMCPY,
    ADDR_MEMSET,
    ADDR_MSGQ_CREATE,
    ADDR_MSGQ_DELETE,
    ADDR_MSGQ_RECV,
    ADDR_MSGQ_SEND,
    ADDR_OSM_FREE,
    ADDR_OSM_MALLOC,
    ADDR_OSM_SLEEP,
    ADDR_SEM_DELETE,
    ADDR_SEM_GIVE,
    ADDR_SEM_M_CREATE,
    ADDR_SEM_TAKE,
    ADDR_STOCK_SW,
    ADDR_STOCK_TOUCH,
    ADDR_TASK_LOCK,
    ADDR_TASK_SPAWN,
    ADDR_TASK_UNLOCK,
    ADDR_TEXT_UPDATE,
    ADDR_TICK_GET,
    ADDR_USB_DRV_INSTALL,
    ADDR_USB_DRV_UNINSTALL,
    ADDR_USBD_ABORT_REQ,
    ADDR_USBD_CREATE_PIPE,
    ADDR_USBD_XFER,
    ADDR_XGL_DISP_LAYER,
    ADDR_XGL_SWAP_LAYER,
    SCRATCH_HEAP_BASE,
    hex32,
)
from tools._app_carplay_streamer.runner import read_u32, write_u32
from tools.qemu_sh4_execution import REGISTER_PC, REGISTER_PR, GdbRemote

if TYPE_CHECKING:
    from collections.abc import Callable


class CarplayQemuHooks:
    """Mock X2J92044 APP.BIN runtime hooks for QEMU SH7751R verification."""

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []
        self.poison_seq = 0
        self.tick = 0x1000
        self.heap_cursor = SCRATCH_HEAP_BASE
        self.malloc_fail_at: int | None = None
        self.malloc_count = 0
        self.msgq_next = 0x50001000
        self.msgq_fail_at: int | None = None
        self.msgq_count = 0
        self.sem_next = 0x51001000
        self.sem_fail_at: int | None = None
        self.sem_count = 0
        self.usb_drv_install_rc = 7
        self.task_spawn_rc = 0x70001234
        self.du_active_buf = 0
        self.du_p3_visible = 0
        self.dsp_start_rc = 0
        self.dsp_write_rc = 0
        self.create_pipe_rcs: list[int] = []
        self.usbd_xfer_rcs: list[int] = []
        self.usbd_abort_rcs: list[int] = []
        self.next_req_id = 1
        self.msgq_recv_replies: list[tuple[int, bytes | None]] = []
        self.on_sleep: Callable[[GdbRemote, int], None] | None = None
        self.on_abort: Callable[[GdbRemote], None] | None = None
        self.on_msgq_recv: Callable[[GdbRemote, int, int], None] | None = None
        self.task_lock_depth = 0
        self.sem_held: set[int] = set()
        self._handlers: dict[
            int,
            Callable[[GdbRemote, list[int], dict[str, object]], int],
        ] = {
            ADDR_OSM_MALLOC: self._h_malloc,
            ADDR_OSM_FREE: self._h_free,
            ADDR_OSM_SLEEP: self._h_sleep,
            ADDR_MEMSET: self._h_memset,
            ADDR_MEMCPY: self._h_memcpy,
            ADDR_CACHE_FLUSH: self._h_cache_flush,
            ADDR_CACHE_CLEAR: self._h_cache_clear,
            ADDR_CACHE_INVAL: self._h_cache_inval,
            ADDR_TEXT_UPDATE: self._h_text_update,
            ADDR_TICK_GET: self._h_tick_get,
            ADDR_TASK_LOCK: self._h_task_lock,
            ADDR_TASK_UNLOCK: self._h_task_unlock,
            ADDR_SEM_M_CREATE: self._h_sem_m_create,
            ADDR_SEM_DELETE: self._h_sem_delete,
            ADDR_SEM_TAKE: self._h_sem_take,
            ADDR_SEM_GIVE: self._h_sem_give,
            ADDR_DU_IS_VIS: self._h_du_is_vis,
            ADDR_DU_SET_CMODE: self._h_du_set_cmode,
            ADDR_DU_SET_BUFS: self._h_du_set_bufs,
            ADDR_DU_SET_STRIDE: self._h_du_set_stride,
            ADDR_DU_SET_POS: self._h_du_set_pos,
            ADDR_DU_SET_WIN: self._h_du_set_win,
            ADDR_XGL_DISP_LAYER: self._h_xgl_disp_layer,
            ADDR_DU_SWAP: self._h_du_swap,
            ADDR_DU_GET_ACTIVE_BUF: self._h_du_get_active_buf,
            ADDR_XGL_SWAP_LAYER: self._h_xgl_swap_layer,
            ADDR_DSP_START: self._h_dsp_start,
            ADDR_DSP_STOP: self._h_dsp_stop,
            ADDR_DSP_WRITE: self._h_dsp_write,
            ADDR_MSGQ_CREATE: self._h_msgq_create,
            ADDR_MSGQ_DELETE: self._h_msgq_delete,
            ADDR_MSGQ_SEND: self._h_msgq_send,
            ADDR_MSGQ_RECV: self._h_msgq_recv,
            ADDR_USB_DRV_INSTALL: self._h_usb_drv_install,
            ADDR_USB_DRV_UNINSTALL: self._h_usb_drv_uninstall,
            ADDR_USBD_CREATE_PIPE: self._h_usbd_create_pipe,
            ADDR_USBD_XFER: self._h_usbd_xfer,
            ADDR_USBD_ABORT_REQ: self._h_usbd_abort_req,
            ADDR_TASK_SPAWN: self._h_task_spawn,
            ADDR_STOCK_TOUCH: self._h_stock_touch,
            ADDR_CHAIN_TOUCH: self._h_chain_touch,
            ADDR_STOCK_SW: self._h_stock_sw,
            ADDR_CHAIN_SW: self._h_chain_sw,
        }

    def reset_calls(self) -> None:
        self.calls.clear()

    def hook_addresses(self) -> list[int]:
        return list(self._handlers.keys())

    @staticmethod
    def _read_stack_u32(gdb: GdbRemote, sp: int, count: int) -> list[int]:
        raw = gdb.read_memory(sp, count * 4)
        return list(struct.unpack(f"<{count}I", raw))

    def _h_malloc(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4 = regs[4]
        self.malloc_count += 1
        if self.malloc_fail_at == self.malloc_count:
            result = 0
        else:
            result = self.heap_cursor
            self.heap_cursor = ((self.heap_cursor + r4 + 0x100) & ~0x1F) + 8
        detail.update({"fn": "OSM_Malloc", "size": r4, "ret": hex32(result)})
        return result

    def _h_free(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "OSM_Free", "ptr": hex32(regs[4])})
        return 0

    def _h_sleep(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "OSM_Sleep", "ms": regs[4]})
        if self.on_sleep is not None:
            self.on_sleep(gdb, regs[4])
        return 0

    def _h_memset(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4, r5, r6 = regs[4], regs[5], regs[6]
        chunk = bytes([r5 & 0xFF]) * min(r6, 4096)
        off = 0
        while off < r6:
            n = min(4096, r6 - off)
            gdb.write_memory(r4 + off, chunk[:n])
            off += n
        detail.update({"fn": "memset", "dst": hex32(r4), "val": r5, "len": r6})
        return r4

    def _h_memcpy(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4, r5, r6 = regs[4], regs[5], regs[6]
        off = 0
        while off < r6:
            n = min(4096, r6 - off)
            data = gdb.read_memory(r5 + off, n)
            gdb.write_memory(r4 + off, data)
            off += n
        detail.update({"fn": "memcpy", "dst": hex32(r4), "src": hex32(r5), "len": r6})
        return r4

    def _h_cache_flush(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {
                "fn": "cacheSh7750Flush",
                "type": regs[4],
                "addr": hex32(regs[5]),
                "len": regs[6],
            }
        )
        return 0

    def _h_cache_clear(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {
                "fn": "cacheSh7750Clear",
                "type": regs[4],
                "addr": hex32(regs[5]),
                "len": regs[6],
            }
        )
        return 0

    def _h_cache_inval(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {
                "fn": "cacheSh7750Invalidate",
                "type": regs[4],
                "addr": hex32(regs[5]),
                "len": regs[6],
            }
        )
        return 0

    def _h_text_update(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {"fn": "cacheSh7750TextUpdate", "addr": hex32(regs[4]), "len": regs[5]}
        )
        return 0

    def _h_tick_get(
        self, _gdb: GdbRemote, _regs: list[int], detail: dict[str, object]
    ) -> int:
        result = self.tick
        self.tick += 1
        detail.update({"fn": "tickGet", "ret": result})
        return result

    def _h_task_lock(
        self, _gdb: GdbRemote, _regs: list[int], detail: dict[str, object]
    ) -> int:
        self.task_lock_depth += 1
        detail.update({"fn": "taskLock", "depth": self.task_lock_depth})
        return 0

    def _h_task_unlock(
        self, _gdb: GdbRemote, _regs: list[int], detail: dict[str, object]
    ) -> int:
        assert self.task_lock_depth > 0, "taskUnlock without matching taskLock"
        self.task_lock_depth -= 1
        detail.update({"fn": "taskUnlock", "depth": self.task_lock_depth})
        return 0

    def _h_sem_m_create(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        self.sem_count += 1
        if self.sem_fail_at == self.sem_count:
            result = 0
        else:
            result = self.sem_next
            self.sem_next += 0x10
        detail.update({"fn": "semMCreate", "opts": regs[4], "ret": hex32(result)})
        return result

    def _h_sem_delete(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4 = regs[4]
        assert r4 not in self.sem_held, f"semDelete while held: {hex32(r4)}"
        detail.update({"fn": "semDelete", "sem": hex32(r4)})
        return 0

    def _h_sem_take(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4, r5 = regs[4], regs[5]
        assert r4 not in self.sem_held, f"recursive/deadlock semTake on {hex32(r4)}"
        self.sem_held.add(r4)
        detail.update({"fn": "semTake", "sem": hex32(r4), "timeout": r5})
        return 0

    def _h_sem_give(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4 = regs[4]
        assert r4 in self.sem_held, f"semGive without semTake on {hex32(r4)}"
        self.sem_held.remove(r4)
        detail.update({"fn": "semGive", "sem": hex32(r4)})
        return 0

    def _h_du_is_vis(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        result = self.du_p3_visible if regs[4] == 3 else 0
        detail.update({"fn": "DU_isPlaneVisible", "plane": regs[4], "ret": result})
        return result

    def _h_du_set_cmode(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "DU_setColorMode", "plane": regs[4], "mode": regs[5]})
        return 0

    def _h_du_set_bufs(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4, r5, r6, r7 = regs[4], regs[5], regs[6], regs[7]
        assert (r5 & 0xF) == 0, "DU framebuffer 0 must be 16-B aligned"
        assert (r6 & 0xF) == 0, "DU framebuffer 1 must be 16-B aligned"
        detail.update(
            {
                "fn": "DU_setBufAddrs",
                "plane": r4,
                "fb0": hex32(r5),
                "fb1": hex32(r6),
                "fb2": hex32(r7),
            }
        )
        return 0

    def _h_du_set_stride(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {"fn": "DU_setStride", "plane": regs[4], "w": regs[5], "h": regs[6]}
        )
        return 0

    def _h_du_set_pos(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {"fn": "DU_setPlanePosition", "plane": regs[4], "x": regs[5], "y": regs[6]}
        )
        return 0

    def _h_du_set_win(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        h = self._read_stack_u32(gdb, regs[15], 1)[0]
        detail.update(
            {
                "fn": "DU_setPlaneWindow",
                "plane": regs[4],
                "x": regs[5],
                "y": regs[6],
                "w": regs[7],
                "h": h,
            }
        )
        return 0

    def _h_xgl_disp_layer(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        if regs[4] == 3:
            self.du_p3_visible = 1 if regs[5] != 0 else 0
        detail.update({"fn": "xglDispLayer", "plane": regs[4], "vis": regs[5]})
        return 0

    def _h_du_swap(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        self.du_active_buf ^= 1
        detail.update({"fn": "DU_swapBuffer", "plane": regs[4]})
        return 0

    def _h_du_get_active_buf(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        result = self.du_active_buf
        detail.update({"fn": "DU_getActiveBufIdx", "plane": regs[4], "ret": result})
        return result

    def _h_xgl_swap_layer(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "xglSwapLayerPosition", "a": regs[4], "b": regs[5]})
        return 0

    def _h_dsp_start(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        req = gdb.read_memory(regs[4], 52)
        fmt = struct.unpack_from("<H", req, 8)[0]
        result = self.dsp_start_rc
        if result == 0:
            write_u32(gdb, ADDR_DSP_REPLY_TID, 0x70001234)
        detail.update(
            {
                "fn": "IOM_Dsp_startDecode",
                "fmt": fmt,
                "req": req.hex(),
                "rc": result,
            }
        )
        return result

    def _h_dsp_stop(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "IOM_Dsp_stopDecode", "stream": regs[4], "evt": regs[5]})
        return 0

    def _h_dsp_write(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        result = self.dsp_write_rc
        detail.update(
            {
                "fn": "IOM_Dsp_requestWriteStream",
                "idx": regs[4],
                "len": regs[5],
                "rc": result,
            }
        )
        return result

    def _h_msgq_create(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        self.msgq_count += 1
        if self.msgq_fail_at == self.msgq_count:
            result = 0
        else:
            result = self.msgq_next
            self.msgq_next += 0x10
        detail.update(
            {"fn": "msgQCreate", "max": regs[4], "len": regs[5], "ret": hex32(result)}
        )
        return result

    def _h_msgq_delete(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "msgQDelete", "qid": hex32(regs[4])})
        return 0

    def _h_msgq_send(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        prio = self._read_stack_u32(gdb, regs[15], 1)[0]
        payload = gdb.read_memory(regs[5], regs[6])
        detail.update(
            {
                "fn": "msgQSend",
                "qid": hex32(regs[4]),
                "len": regs[6],
                "timeout": regs[7],
                "prio": prio,
                "words": list(struct.unpack("<3I", payload)),
            }
        )
        return 0

    def _h_msgq_recv(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        if self.msgq_recv_replies:
            rc, data = self.msgq_recv_replies.pop(0)
        else:
            rc, data = 0xFFFFFFFF, None
        if data is not None:
            gdb.write_memory(regs[5], data)
        if self.on_msgq_recv is not None:
            self.on_msgq_recv(gdb, regs[4], regs[7])
        detail.update(
            {
                "fn": "msgQReceive",
                "qid": hex32(regs[4]),
                "buf": hex32(regs[5]),
                "timeout": regs[7],
                "rc": rc,
            }
        )
        return rc

    def _h_usb_drv_install(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        s = self._read_stack_u32(gdb, regs[15], 11)
        assert s[0] != 0, f"usbClassDrvInstall pInit NULL: {[hex(x) for x in s]}"
        assert s[6] != 0, f"usbClassDrvInstall open NULL: {[hex(x) for x in s]}"
        assert s[7] != 0, f"usbClassDrvInstall close NULL: {[hex(x) for x in s]}"
        assert s[10] != 0, f"usbClassDrvInstall ioctl NULL: {[hex(x) for x in s]}"
        result = self.usb_drv_install_rc
        detail.update(
            {
                "fn": "usbClassDrvInstall",
                "class": regs[4],
                "subclass": regs[5],
                "vid": regs[6],
                "pid": regs[7],
                "pInit": hex32(s[0]),
                "pCheck": hex32(s[1]),
                "pInsert": hex32(s[2]),
                "pRemove": hex32(s[3]),
                "create": hex32(s[4]),
                "delete": hex32(s[5]),
                "open": hex32(s[6]),
                "close": hex32(s[7]),
                "read": hex32(s[8]),
                "write": hex32(s[9]),
                "ioctl": hex32(s[10]),
                "rc": result,
            }
        )
        return result

    def _h_usb_drv_uninstall(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update({"fn": "usbClassDrvUninstall", "drv_num": regs[4]})
        return 0

    def _h_usbd_create_pipe(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        rc = self.create_pipe_rcs.pop(0) if self.create_pipe_rcs else 0
        pipe_val = 0x60000100 if regs[5] == 0 else 0x60000200
        if rc == 0:
            gdb.write_memory(regs[7], struct.pack("<I", pipe_val))
        detail.update(
            {
                "fn": "usbdCreatePipe",
                "iface": hex32(regs[4]),
                "mode": regs[5],
                "type": regs[6],
                "out_ptr": hex32(regs[7]),
                "rc": rc,
            }
        )
        return rc

    def _h_usbd_xfer(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        r4, r5, r6, r7 = regs[4], regs[5], regs[6], regs[7]
        s = self._read_stack_u32(gdb, regs[15], 5)
        rc = self.usbd_xfer_rcs.pop(0) if self.usbd_xfer_rcs else 0
        pkt_bytes = gdb.read_memory(r7, s[0]) if (r6 & 1) else b""
        req_id = 0
        if rc == 0:
            req_id = self.next_req_id
            self.next_req_id += 1
            write_u32(gdb, s[4], req_id)
        detail.update(
            {
                "fn": "usbdDataTransfer",
                "pipe": hex32(r4),
                "type": r5,
                "ope": hex32(r6),
                "buf": hex32(r7),
                "len": s[0],
                "timeout": s[1],
                "cb": hex32(s[2]),
                "cb_arg": hex32(s[3]),
                "req_ptr": hex32(s[4]),
                "req_id": req_id,
                "rc": rc,
                "out_pkt": pkt_bytes,
            }
        )
        return rc

    def _h_usbd_abort_req(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        rc = self.usbd_abort_rcs.pop(0) if self.usbd_abort_rcs else 0
        if self.on_abort is not None:
            self.on_abort(gdb)
        detail.update(
            {
                "fn": "usbdAbortRequest",
                "pipe": hex32(regs[4]),
                "req_id": regs[5],
                "rc": rc,
            }
        )
        return rc

    def _h_task_spawn(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        s = self._read_stack_u32(gdb, regs[15], 11)
        name = (
            gdb.read_memory(regs[4], 16).split(b"\x00", 1)[0].decode("ascii", "replace")
        )
        result = self.task_spawn_rc
        detail.update(
            {
                "fn": "taskSpawn",
                "name": name,
                "prio": regs[5],
                "opts": regs[6],
                "stack": regs[7],
                "entry": hex32(s[0]),
                "arg0": hex32(s[1]),
                "rc": result,
            }
        )
        return result

    def _h_stock_touch(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {
                "fn": "stock_touch_dispatch",
                "state": regs[4],
                "x": regs[5],
                "y": regs[6],
            }
        )
        return 0x11110001

    def _h_chain_touch(
        self, _gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        detail.update(
            {
                "fn": "chained_touch_hook",
                "state": regs[4],
                "x": regs[5],
                "y": regs[6],
            }
        )
        return 0x33330003

    def _h_stock_sw(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        sw_state = read_u32(gdb, regs[4] + 0x10)
        detail.update(
            {
                "fn": "stock_hmi_sw",
                "raw_msg": hex32(regs[4]),
                "out_evt": hex32(regs[5]),
                "state": sw_state,
            }
        )
        return 0x22220002

    def _h_chain_sw(
        self, gdb: GdbRemote, regs: list[int], detail: dict[str, object]
    ) -> int:
        sw_state = read_u32(gdb, regs[4] + 0x10)
        detail.update(
            {
                "fn": "chained_sw_hook",
                "raw_msg": hex32(regs[4]),
                "out_evt": hex32(regs[5]),
                "state": sw_state,
            }
        )
        return 0x44440004

    def dispatch(self, gdb: GdbRemote, regs: list[int]) -> bool:
        pc = regs[REGISTER_PC]
        handler = self._handlers.get(pc)
        if handler is None:
            return False
        detail: dict[str, object] = {"pc": hex32(pc)}
        result = handler(gdb, regs, detail)
        self.calls.append(detail)
        self.poison_seq += 1
        for reg_idx in range(1, 8):
            gdb.write_register(reg_idx, 0xA5000000 | (self.poison_seq << 8) | reg_idx)
        gdb.write_register(0, result & 0xFFFFFFFF)
        gdb.write_register(REGISTER_PC, regs[REGISTER_PR])
        return True

#!/usr/bin/env python3
"""Build, QEMU-verify, and generate xanavi> RAM-staging scripts for the
position-independent SH-4 CarPlay USB 2.0 HS Bulk client (CP08 v1).

Verifies `patches/app-carplay-streamer.s` against `X2J92044 APP.BIN`:
  1. Position independence (byte-identical blob at 0x10000000 and 0x11000000).
  2. Independent QEMU SH7751R execution of every entry point, error/rollback
     path, 32-byte aligned buffer allocation, hardware active-buffer double
     buffering, DMA cache coherence, USB transfer abort/req_id matching,
     mutex/taskLock synchronization, touch/switch/encoder hooks, Impose OSD
     window sync, worker loop, and clean synchronized uninstall.
  3. 100% instruction-address coverage and 100% conditional-branch outcome
     coverage with caller-saved register poisoning (r1..r7) and strict
     callee-saved register (r8..r14, sp, pr) preservation checks.
  4. Optional xanavi> RAM staging transcript generator (`--stage-ram`) for
     non-persistent live bench testing without touching HDD APP.BIN.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib
from typing import Any, Callable, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.mfd_abi import ABI
from tools.carplay_protocol import (
    AUDIO_FMT_PCM44,
    AUDIO_FMT_PCM48,
    CP08_MAGIC,
    CTRL_AUDIO_STOP,
    CTRL_HIDE,
    CTRL_PING,
    CTRL_SHOW,
    ENC_MENU,
    ENC_VOLUME,
    KEY_BACK,
    KEY_ENTER,
    STATE_PUSH,
    STATE_RELEASE,
    STATE_REPEAT,
    USB_IFACE_CLASS,
    USB_IFACE_SUBCLASS,
    USB_PID,
    USB_VID,
    EncoderPacket,
    KeyPacket,
    StatusPacket,
    TouchPacket,
    decode_packet,
    encode_audio_pcm,
    encode_ctrl,
    encode_video_rect,
)
from tools.qemu_sh4_execution import (
    PROTECTED_GENERAL,
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    STACK_TOP,
    QemuProcess,
)

SCHEMA_VERSION = 2
SOURCE_PATH = Path("patches/app-carplay-streamer.s")
DEFAULT_CARPLAY_BIN = ROOT / "work" / "carplay-streamer" / "app-carplay-streamer.bin"
DEFAULT_BIN_10 = Path("work/carplay-streamer/cp08-10000000.bin")
DEFAULT_BIN_11 = Path("work/carplay-streamer/cp08-11000000.bin")
DEFAULT_LST_10 = Path("work/carplay-streamer/app-carplay-streamer.lst")
DEFAULT_EVIDENCE_PATH = Path("refs/app-carplay-streamer-evidence.json")

CARPLAY_MAGIC = int(ABI["plugins"]["carplay"]["magic"])  # "CP08"
CARPLAY_ABI_VERSION = int(ABI["abi_version"])
CARPLAY_VA = int(ABI["slots"]["carplay_code"]["start_va"])
CARPLAY_CODE_MAX_SIZE = int(ABI["slots"]["carplay_code"]["size"])
CARPLAY_STATE_VA = int(ABI["slots"]["carplay_state"]["start_va"])
CARPLAY_STATE_SIZE = int(ABI["slots"]["carplay_state"]["size"])

EXPECTED_BLOB_SIZE = 4512
EXPECTED_BLOB_SHA256 = (
    "68d7da32d7a8cbc3b0baf2701496b986e18e56689a574697975ac905cc17fa83"
)

LOAD_BASE = CARPLAY_VA
CTX_SIZE = 0x0300

# Fixed entry offsets from module_base (+0x00..+0x1F is Layer 2 ABI v2.0 header)
ENTRY_APPLY_PACKET = 0x20
ENTRY_TOUCH_HOOK = 0x24
ENTRY_SW_HOOK = 0x28
ENTRY_SET_VISIBLE = 0x2C
ENTRY_USB_INIT = 0x30
ENTRY_USB_INSERT = 0x34
ENTRY_USB_REMOVE = 0x38
ENTRY_SYNC_IMPOSE = 0x3C
ENTRY_USB_CB = 0x40
ENTRY_WORKER_STEP = 0x44
ENTRY_WORKER_LOOP = 0x48
ENTRY_INSTALL = 0x4C
ENTRY_UNINSTALL = 0x50
ENTRY_NOOP = 0x54
CTX_PTR_SLOT_OFF = 0x68

# Mock chained hook targets (simulating ECU_CTRL -> MFD_UI -> stock)
ADDR_CHAIN_TOUCH = 0x0A0CEC04
ADDR_CHAIN_SW = 0x0A0CEC08

# X2J92044 APP.BIN verified addresses
ADDR_XGL_DISP_LAYER = 0x08022308
ADDR_XGL_SWAP_LAYER = 0x080223AC
ADDR_DU_IS_VIS = 0x080B6808
ADDR_DU_SET_POS = 0x080B6950
ADDR_DU_SET_WIN = 0x080B6A4C
ADDR_DU_SWAP = 0x080B70D4
ADDR_DU_SET_CMODE = 0x080B72C0
ADDR_DU_SET_BUFS = 0x080B72E0
ADDR_DU_GET_ACTIVE_BUF = 0x080B7340
ADDR_DU_SET_STRIDE = 0x080B735C
ADDR_OSM_MALLOC = 0x08209608
ADDR_OSM_FREE = 0x082096BC
ADDR_OSM_SLEEP = 0x08209D50
ADDR_STOCK_TOUCH = 0x08338134
ADDR_TOUCH_LITERAL = 0x08338C30
ADDR_DSP_START = 0x08460418
ADDR_DSP_STOP = 0x0846089C
ADDR_DSP_WRITE = 0x08460FF0
ADDR_USB_DRV_INSTALL = 0x084C1B08
ADDR_USB_DRV_UNINSTALL = 0x084C1F64
ADDR_USBD_CREATE_PIPE = 0x084C4234
ADDR_USBD_XFER = 0x084C4D70
ADDR_USBD_ABORT_REQ = 0x084C51EC
ADDR_SW_LITERAL = 0x0914C664
ADDR_STOCK_SW = 0x0914C684
ADDR_CACHE_FLUSH = 0x092E2560
ADDR_CACHE_CLEAR = 0x092E2780
ADDR_CACHE_INVAL = 0x092E2AC0
ADDR_TEXT_UPDATE = 0x092E2E40
ADDR_SEM_GIVE = 0x092E65E0
ADDR_SEM_TAKE = 0x092E6800
ADDR_MEMCPY = 0x093381E0
ADDR_MEMSET = 0x09338280
ADDR_MSGQ_CREATE = 0x0936A360
ADDR_MSGQ_DELETE = 0x0936A6A0
ADDR_MSGQ_SEND = 0x0936AA60
ADDR_MSGQ_RECV = 0x0936ADE0
ADDR_SEM_DELETE = 0x0936C1E0
ADDR_SEM_M_CREATE = 0x0936C960
ADDR_TASK_SPAWN = 0x0936DBC0
ADDR_TASK_LOCK = 0x0936F160
ADDR_TASK_UNLOCK = 0x0936F1E0
ADDR_TICK_GET = 0x09370340
ADDR_IMPOSE_MGR_PTR = 0x09FE670C
ADDR_DSP_BUF0 = 0x0D31A09C
ADDR_DSP_BUF1 = 0x0D32209C
ADDR_DSP_REPLY_TID = 0x0D32A0B8

# QEMU scratch regions (disjoint from APP literals and stack)
SCRATCH_CTX = 0x0C600000
SCRATCH_PKT = 0x0C610000
SCRATCH_IMPOSE_MGR = 0x0C620000
SCRATCH_RAW_MSG = 0x0C621000
SCRATCH_OUT_EVT = 0x0C621100
SCRATCH_EP0_PIPE = 0x0C622000
SCRATCH_IFACE = 0x0C622100
# Intentionally 8-byte (not 16/32-byte) aligned heap start to verify alignment logic!
SCRATCH_HEAP_BASE = 0x0E000008

COND_BRANCH_PREFIXES = (0x89, 0x8B, 0x8D, 0x8F)


def _hex32(val: int) -> str:
    return f"0x{val & 0xFFFFFFFF:08x}"


def parse_carplay_header(blob: bytes) -> dict[str, int]:
    if len(blob) < 32:
        raise ValueError(f"CARPLAY blob too short: {len(blob)}")
    magic, abi_ver, install_va, restore_va, tick_va, ctrl_va, state_va, flags = struct.unpack_from(
        "<8I", blob, 0
    )
    if magic != CARPLAY_MAGIC or abi_ver != CARPLAY_ABI_VERSION:
        raise ValueError(f"Invalid CARPLAY header: magic={magic:#x}, abi={abi_ver:#x}")
    return {
        "magic": magic,
        "abi_ver": abi_ver,
        "install_va": install_va,
        "restore_va": restore_va,
        "tick_va": tick_va,
        "ctrl_va": ctrl_va,
        "state_va": state_va,
        "flags": flags,
    }


def load_carplay_blob(path: Path = DEFAULT_CARPLAY_BIN) -> bytes:
    blob = path.read_bytes()
    if len(blob) < 32 or len(blob) > CARPLAY_CODE_MAX_SIZE:
        raise ValueError(f"Invalid CARPLAY blob size: {len(blob)}")
    parse_carplay_header(blob)
    return blob


def parse_instruction_map_from_source(source_path: Path, base: int = LOAD_BASE) -> set[int]:
    """Deterministically collect every SH-4 instruction PC from the assembly source
    (excluding .long literal pool words and alignment padding)."""
    insns: set[int] = set()
    pc = base
    for raw in source_path.read_text(encoding="utf-8").splitlines():
        s = raw.split("//", 1)[0].strip()
        if not s or s.endswith(":"):
            continue
        if s.startswith(".align"):
            align = int(s.split()[1], 0)
            pc = (pc + align - 1) & ~(align - 1)
        elif s.startswith(".long"):
            pc += 4 * len(s[5:].split(","))
        elif s.startswith(".word"):
            pc += 2 * len(s[5:].split(","))
        elif s.startswith(".byte"):
            pc += len(s[5:].split(","))
        else:
            insns.add(pc)
            pc += 2
    return insns


def find_conditional_branches(
    blob: bytes, insn_pcs: set[int], base: int = LOAD_BASE
) -> dict[int, tuple[int, int]]:
    branches: dict[int, tuple[int, int]] = {}
    for pc in sorted(insn_pcs):
        off = pc - base
        word = struct.unpack_from("<H", blob, off)[0]
        hi = (word >> 8) & 0xFF
        if hi in COND_BRANCH_PREFIXES:
            disp = word & 0xFF
            if disp >= 0x80:
                disp -= 0x100
            taken = pc + 4 + (disp * 2)
            fallthrough = pc + (4 if hi in (0x8D, 0x8F) else 2)
            branches[pc] = (taken, fallthrough)
    return branches


class CarplayQemuHooks:
    """Mock X2J92044 APP.BIN runtime hooks for QEMU SH7751R verification."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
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
        self.on_sleep: Callable[[Any, int], None] | None = None
        self.on_abort: Callable[[Any], None] | None = None
        self.on_msgq_recv: Callable[[Any, int, int], None] | None = None
        self.task_lock_depth = 0
        self.sem_held: set[int] = set()

    def reset_calls(self) -> None:
        self.calls.clear()

    def hook_addresses(self) -> list[int]:
        return [
            ADDR_XGL_DISP_LAYER,
            ADDR_XGL_SWAP_LAYER,
            ADDR_DU_IS_VIS,
            ADDR_DU_SET_POS,
            ADDR_DU_SET_WIN,
            ADDR_DU_SWAP,
            ADDR_DU_SET_CMODE,
            ADDR_DU_SET_BUFS,
            ADDR_DU_GET_ACTIVE_BUF,
            ADDR_DU_SET_STRIDE,
            ADDR_OSM_MALLOC,
            ADDR_OSM_FREE,
            ADDR_OSM_SLEEP,
            ADDR_STOCK_TOUCH,
            ADDR_CHAIN_TOUCH,
            ADDR_DSP_START,
            ADDR_DSP_STOP,
            ADDR_DSP_WRITE,
            ADDR_USB_DRV_INSTALL,
            ADDR_USB_DRV_UNINSTALL,
            ADDR_USBD_CREATE_PIPE,
            ADDR_USBD_XFER,
            ADDR_USBD_ABORT_REQ,
            ADDR_STOCK_SW,
            ADDR_CHAIN_SW,
            ADDR_CACHE_FLUSH,
            ADDR_CACHE_CLEAR,
            ADDR_CACHE_INVAL,
            ADDR_TEXT_UPDATE,
            ADDR_SEM_GIVE,
            ADDR_SEM_TAKE,
            ADDR_MEMCPY,
            ADDR_MEMSET,
            ADDR_MSGQ_CREATE,
            ADDR_MSGQ_DELETE,
            ADDR_MSGQ_SEND,
            ADDR_MSGQ_RECV,
            ADDR_SEM_DELETE,
            ADDR_SEM_M_CREATE,
            ADDR_TASK_SPAWN,
            ADDR_TASK_LOCK,
            ADDR_TASK_UNLOCK,
            ADDR_TICK_GET,
        ]

    def _read_stack_u32(self, gdb: Any, sp: int, count: int) -> list[int]:
        raw = gdb.read_memory(sp, count * 4)
        return list(struct.unpack(f"<{count}I", raw))

    def dispatch(self, gdb: Any, regs: list[int]) -> bool:
        pc = regs[REGISTER_PC]
        r4, r5, r6, r7 = regs[4], regs[5], regs[6], regs[7]
        sp = regs[15]
        result = 0
        detail: dict[str, Any] = {"pc": _hex32(pc)}

        if pc == ADDR_OSM_MALLOC:
            self.malloc_count += 1
            if self.malloc_fail_at == self.malloc_count:
                result = 0
            else:
                result = self.heap_cursor
                # Keep 8-byte alignment (non-16/32) to prove alignment mask works
                self.heap_cursor = ((self.heap_cursor + r4 + 0x100) & ~0x1F) + 8
            detail.update({"fn": "OSM_Malloc", "size": r4, "ret": _hex32(result)})
        elif pc == ADDR_OSM_FREE:
            detail.update({"fn": "OSM_Free", "ptr": _hex32(r4)})
        elif pc == ADDR_OSM_SLEEP:
            detail.update({"fn": "OSM_Sleep", "ms": r4})
            if self.on_sleep is not None:
                self.on_sleep(gdb, r4)
        elif pc == ADDR_MEMSET:
            # Chunk large memset calls (e.g. 768 KiB framebuffers) to stay well
            # within QEMU GDB RSP packet buffer limits.
            chunk = bytes([r5 & 0xFF]) * min(r6, 4096)
            off = 0
            while off < r6:
                n = min(4096, r6 - off)
                gdb.write_memory(r4 + off, chunk[:n])
                off += n
            result = r4
            detail.update({"fn": "memset", "dst": _hex32(r4), "val": r5, "len": r6})
        elif pc == ADDR_MEMCPY:
            off = 0
            while off < r6:
                n = min(4096, r6 - off)
                data = gdb.read_memory(r5 + off, n)
                gdb.write_memory(r4 + off, data)
                off += n
            result = r4
            detail.update({"fn": "memcpy", "dst": _hex32(r4), "src": _hex32(r5), "len": r6})
        elif pc == ADDR_CACHE_FLUSH:
            detail.update({"fn": "cacheSh7750Flush", "type": r4, "addr": _hex32(r5), "len": r6})
        elif pc == ADDR_CACHE_CLEAR:
            detail.update({"fn": "cacheSh7750Clear", "type": r4, "addr": _hex32(r5), "len": r6})
        elif pc == ADDR_CACHE_INVAL:
            detail.update({"fn": "cacheSh7750Invalidate", "type": r4, "addr": _hex32(r5), "len": r6})
        elif pc == ADDR_TEXT_UPDATE:
            detail.update({"fn": "cacheSh7750TextUpdate", "addr": _hex32(r4), "len": r5})
        elif pc == ADDR_TICK_GET:
            result = self.tick
            self.tick += 1
            detail.update({"fn": "tickGet", "ret": result})
        elif pc == ADDR_TASK_LOCK:
            self.task_lock_depth += 1
            detail.update({"fn": "taskLock", "depth": self.task_lock_depth})
        elif pc == ADDR_TASK_UNLOCK:
            assert self.task_lock_depth > 0, "taskUnlock without matching taskLock"
            self.task_lock_depth -= 1
            detail.update({"fn": "taskUnlock", "depth": self.task_lock_depth})
        elif pc == ADDR_SEM_M_CREATE:
            self.sem_count += 1
            if self.sem_fail_at == self.sem_count:
                result = 0
            else:
                result = self.sem_next
                self.sem_next += 0x10
            detail.update({"fn": "semMCreate", "opts": r4, "ret": _hex32(result)})
        elif pc == ADDR_SEM_DELETE:
            assert r4 not in self.sem_held, f"semDelete while held: {_hex32(r4)}"
            detail.update({"fn": "semDelete", "sem": _hex32(r4)})
        elif pc == ADDR_SEM_TAKE:
            assert r4 not in self.sem_held, f"recursive/deadlock semTake on {_hex32(r4)}"
            self.sem_held.add(r4)
            detail.update({"fn": "semTake", "sem": _hex32(r4), "timeout": r5})
        elif pc == ADDR_SEM_GIVE:
            assert r4 in self.sem_held, f"semGive without semTake on {_hex32(r4)}"
            self.sem_held.remove(r4)
            detail.update({"fn": "semGive", "sem": _hex32(r4)})
        elif pc == ADDR_DU_IS_VIS:
            result = self.du_p3_visible if r4 == 3 else 0
            detail.update({"fn": "DU_isPlaneVisible", "plane": r4, "ret": result})
        elif pc == ADDR_DU_SET_CMODE:
            detail.update({"fn": "DU_setColorMode", "plane": r4, "mode": r5})
        elif pc == ADDR_DU_SET_BUFS:
            assert (r5 & 0xF) == 0 and (r6 & 0xF) == 0, "DU framebuffers must be 16-B aligned"
            detail.update({
                "fn": "DU_setBufAddrs",
                "plane": r4, "fb0": _hex32(r5), "fb1": _hex32(r6), "fb2": _hex32(r7),
            })
        elif pc == ADDR_DU_SET_STRIDE:
            detail.update({"fn": "DU_setStride", "plane": r4, "w": r5, "h": r6})
        elif pc == ADDR_DU_SET_POS:
            detail.update({"fn": "DU_setPlanePosition", "plane": r4, "x": r5, "y": r6})
        elif pc == ADDR_DU_SET_WIN:
            h = self._read_stack_u32(gdb, sp, 1)[0]
            detail.update({"fn": "DU_setPlaneWindow", "plane": r4, "x": r5, "y": r6, "w": r7, "h": h})
        elif pc == ADDR_XGL_DISP_LAYER:
            if r4 == 3:
                self.du_p3_visible = 1 if r5 != 0 else 0
            detail.update({"fn": "xglDispLayer", "plane": r4, "vis": r5})
        elif pc == ADDR_DU_SWAP:
            self.du_active_buf ^= 1
            detail.update({"fn": "DU_swapBuffer", "plane": r4})
        elif pc == ADDR_DU_GET_ACTIVE_BUF:
            result = self.du_active_buf
            detail.update({"fn": "DU_getActiveBufIdx", "plane": r4, "ret": result})
        elif pc == ADDR_XGL_SWAP_LAYER:
            detail.update({"fn": "xglSwapLayerPosition", "a": r4, "b": r5})
        elif pc == ADDR_DSP_START:
            req = gdb.read_memory(r4, 52)
            fmt = struct.unpack_from("<H", req, 8)[0]
            result = self.dsp_start_rc
            if result == 0:
                # Mirror stock APP.BIN storing caller taskId at 0x0d32a0b8
                _write_u32(gdb, ADDR_DSP_REPLY_TID, 0x70001234)
            detail.update({"fn": "IOM_Dsp_startDecode", "fmt": fmt, "req": req.hex(), "rc": result})
        elif pc == ADDR_DSP_STOP:
            detail.update({"fn": "IOM_Dsp_stopDecode", "stream": r4, "evt": r5})
        elif pc == ADDR_DSP_WRITE:
            result = self.dsp_write_rc
            detail.update({"fn": "IOM_Dsp_requestWriteStream", "idx": r4, "len": r5, "rc": result})
        elif pc == ADDR_MSGQ_CREATE:
            self.msgq_count += 1
            if self.msgq_fail_at == self.msgq_count:
                result = 0
            else:
                result = self.msgq_next
                self.msgq_next += 0x10
            detail.update({"fn": "msgQCreate", "max": r4, "len": r5, "ret": _hex32(result)})
        elif pc == ADDR_MSGQ_DELETE:
            detail.update({"fn": "msgQDelete", "qid": _hex32(r4)})
        elif pc == ADDR_MSGQ_SEND:
            prio = self._read_stack_u32(gdb, sp, 1)[0]
            payload = gdb.read_memory(r5, r6)
            detail.update({
                "fn": "msgQSend", "qid": _hex32(r4), "len": r6, "timeout": r7,
                "prio": prio, "words": list(struct.unpack("<3I", payload)),
            })
        elif pc == ADDR_MSGQ_RECV:
            if self.msgq_recv_replies:
                rc, data = self.msgq_recv_replies.pop(0)
            else:
                rc, data = 0xFFFFFFFF, None
            if data is not None:
                gdb.write_memory(r5, data)
            if self.on_msgq_recv is not None:
                self.on_msgq_recv(gdb, r4, r7)
            result = rc
            detail.update({
                "fn": "msgQReceive", "qid": _hex32(r4), "buf": _hex32(r5),
                "timeout": r7, "rc": rc,
            })
        elif pc == ADDR_USB_DRV_INSTALL:
            # Exact X2J92044 0x084c1b08 ABI: 4 regs + 11 stack words (0x2c B);
            # s[5] is ignored delete slot; pInit (s[0]), open (s[6]), close (s[7]), ioctl (s[10]) required != 0!
            s = self._read_stack_u32(gdb, sp, 11)
            assert s[0] != 0 and s[6] != 0 and s[7] != 0 and s[10] != 0, (
                f"usbClassDrvInstall required callback NULL in 15-arg ABI: {[hex(x) for x in s]}"
            )
            result = self.usb_drv_install_rc
            detail.update({
                "fn": "usbClassDrvInstall",
                "class": r4, "subclass": r5, "vid": r6, "pid": r7,
                "pInit": _hex32(s[0]), "pCheck": _hex32(s[1]),
                "pInsert": _hex32(s[2]), "pRemove": _hex32(s[3]),
                "create": _hex32(s[4]), "delete": _hex32(s[5]),
                "open": _hex32(s[6]), "close": _hex32(s[7]),
                "read": _hex32(s[8]), "write": _hex32(s[9]), "ioctl": _hex32(s[10]),
                "rc": result,
            })
        elif pc == ADDR_USB_DRV_UNINSTALL:
            detail.update({"fn": "usbClassDrvUninstall", "drv_num": r4})
        elif pc == ADDR_USBD_CREATE_PIPE:
            rc = self.create_pipe_rcs.pop(0) if self.create_pipe_rcs else 0
            pipe_val = 0x60000100 if r5 == 0 else 0x60000200
            if rc == 0:
                gdb.write_memory(r7, struct.pack("<I", pipe_val))
            result = rc
            detail.update({
                "fn": "usbdCreatePipe", "iface": _hex32(r4), "mode": r5,
                "type": r6, "out_ptr": _hex32(r7), "rc": rc,
            })
        elif pc == ADDR_USBD_XFER:
            s = self._read_stack_u32(gdb, sp, 5)
            rc = self.usbd_xfer_rcs.pop(0) if self.usbd_xfer_rcs else 0
            pkt_bytes = gdb.read_memory(r7, s[0]) if (r6 & 1) else b""
            req_id = 0
            if rc == 0:
                req_id = self.next_req_id
                self.next_req_id += 1
                _write_u32(gdb, s[4], req_id)
            result = rc
            detail.update({
                "fn": "usbdDataTransfer", "pipe": _hex32(r4), "type": r5,
                "ope": _hex32(r6), "buf": _hex32(r7), "len": s[0],
                "timeout": s[1], "cb": _hex32(s[2]), "cb_arg": _hex32(s[3]),
                "req_ptr": _hex32(s[4]), "req_id": req_id, "rc": rc,
                "out_pkt": pkt_bytes,
            })
        elif pc == ADDR_USBD_ABORT_REQ:
            rc = self.usbd_abort_rcs.pop(0) if self.usbd_abort_rcs else 0
            result = rc
            if self.on_abort is not None:
                self.on_abort(gdb)
            detail.update({"fn": "usbdAbortRequest", "pipe": _hex32(r4), "req_id": r5, "rc": rc})
        elif pc == ADDR_TASK_SPAWN:
            s = self._read_stack_u32(gdb, sp, 11)
            name = gdb.read_memory(r4, 16).split(b"\x00", 1)[0].decode("ascii", "replace")
            result = self.task_spawn_rc
            detail.update({
                "fn": "taskSpawn", "name": name, "prio": r5, "opts": r6,
                "stack": r7, "entry": _hex32(s[0]), "arg0": _hex32(s[1]),
                "rc": result,
            })
        elif pc == ADDR_STOCK_TOUCH:
            result = 0x11110001
            detail.update({"fn": "stock_touch_dispatch", "state": r4, "x": r5, "y": r6})
        elif pc == ADDR_CHAIN_TOUCH:
            result = 0x33330003
            detail.update({"fn": "chained_touch_hook", "state": r4, "x": r5, "y": r6})
        elif pc == ADDR_STOCK_SW:
            result = 0x22220002
            sw_state = _read_u32(gdb, r4 + 0x10)
            detail.update({"fn": "stock_hmi_sw", "raw_msg": _hex32(r4), "out_evt": _hex32(r5), "state": sw_state})
        elif pc == ADDR_CHAIN_SW:
            result = 0x44440004
            sw_state = _read_u32(gdb, r4 + 0x10)
            detail.update({"fn": "chained_sw_hook", "raw_msg": _hex32(r4), "out_evt": _hex32(r5), "state": sw_state})
        else:
            return False

        self.calls.append(detail)
        self.poison_seq += 1
        for reg_idx in range(1, 8):
            gdb.write_register(reg_idx, 0xA5000000 | (self.poison_seq << 8) | reg_idx)
        gdb.write_register(0, result & 0xFFFFFFFF)
        gdb.write_register(REGISTER_PC, regs[REGISTER_PR])
        return True


def _exec_traced_call(
    gdb: Any,
    hooks: CarplayQemuHooks,
    blob: bytes,
    entry: int,
    *,
    r4: int = 0,
    r5: int = 0,
    r6: int = 0,
    r7: int = 0,
    visited_pcs: set[int],
    branch_outcomes: dict[int, set[str]],
    branches: dict[int, tuple[int, int]],
    insn_pcs: set[int],
    max_steps: int = 12000,
) -> int:
    sp = STACK_TOP - 0x80
    gdb.write_register(REGISTER_SR, 0x700000F0)
    gdb.write_register(REGISTER_PC, entry)
    gdb.write_register(REGISTER_PR, RETURN_SENTINEL)
    gdb.write_register(15, sp)
    gdb.write_register(4, r4 & 0xFFFFFFFF)
    gdb.write_register(5, r5 & 0xFFFFFFFF)
    gdb.write_register(6, r6 & 0xFFFFFFFF)
    gdb.write_register(7, r7 & 0xFFFFFFFF)
    for reg_idx, seed in PROTECTED_GENERAL.items():
        gdb.write_register(reg_idx, seed)

    hook_set = set(hooks.hook_addresses())
    steps = 0
    while steps < max_steps:
        regs = gdb.read_registers()
        pc = regs[REGISTER_PC]
        if pc == RETURN_SENTINEL:
            for reg_idx, seed in PROTECTED_GENERAL.items():
                if regs[reg_idx] != seed:
                    raise RuntimeError(
                        f"callee-saved r{reg_idx} clobbered at entry {_hex32(entry)}: "
                        f"got {_hex32(regs[reg_idx])} expected {_hex32(seed)}"
                    )
            if regs[15] != sp:
                raise RuntimeError(
                    f"stack pointer mismatch at entry {_hex32(entry)}: "
                    f"{_hex32(regs[15])} != {_hex32(sp)}"
                )
            if regs[REGISTER_PR] != RETURN_SENTINEL:
                raise RuntimeError(f"PR clobbered at entry {_hex32(entry)}")
            if hooks.task_lock_depth != 0:
                raise RuntimeError(f"taskLock leaked at entry {_hex32(entry)}")
            if hooks.sem_held:
                raise RuntimeError(f"semaphore leaked at entry {_hex32(entry)}: {hooks.sem_held}")
            return regs[0]

        if pc in hook_set:
            if not hooks.dispatch(gdb, regs):
                raise RuntimeError(f"unhandled hook at {_hex32(pc)}")
            continue

        prev_pc = pc
        if pc in insn_pcs:
            visited_pcs.add(pc)
            # QEMU single-steps SH-4 delayed branches/jumps/rts together with their delay slot
            word = struct.unpack_from("<H", blob, pc - LOAD_BASE)[0]
            hi4 = (word >> 12) & 0xF
            if (
                word == 0x000B
                or hi4 in (0xA, 0xB)
                or (word & 0xF0FF) in (0x400B, 0x402B, 0x0003, 0x0023)
            ):
                if (pc + 2) in insn_pcs:
                    visited_pcs.add(pc + 2)

        gdb.single_step_execution()
        steps += 1

        if prev_pc in branches:
            next_pc = gdb.read_registers()[REGISTER_PC]
            taken, fallthrough = branches[prev_pc]
            if next_pc == taken:
                branch_outcomes[prev_pc].add("taken")
            elif next_pc == fallthrough:
                branch_outcomes[prev_pc].add("not_taken")
            else:
                raise RuntimeError(
                    f"unexpected branch target {_hex32(next_pc)} from {_hex32(prev_pc)}"
                )

    raise RuntimeError(f"QEMU call at {_hex32(entry)} exceeded {max_steps} steps")


def _read_u32(gdb: Any, addr: int) -> int:
    return struct.unpack("<I", gdb.read_memory(addr, 4))[0]


def _write_u32(gdb: Any, addr: int, val: int) -> None:
    gdb.write_memory(addr, struct.pack("<I", val & 0xFFFFFFFF))


def _write_raw_sw_msg(gdb: Any, event: int, code: int, w10: int, w14: int = 0, w18: int = 0) -> None:
    buf = bytearray(0x24)
    struct.pack_into("<H", buf, 0x0A, event)
    struct.pack_into("<I", buf, 0x0C, code)
    struct.pack_into("<I", buf, 0x10, w10)
    struct.pack_into("<i", buf, 0x14, w14)
    struct.pack_into("<I", buf, 0x18, w18)
    gdb.write_memory(SCRATCH_RAW_MSG, bytes(buf))


def _pop_tx_ring_packets(gdb: Any, ctx_addr: int) -> list[bytes]:
    head = _read_u32(gdb, ctx_addr + 0x38)
    tail = _read_u32(gdb, ctx_addr + 0x3C)
    out: list[bytes] = []
    while tail != head:
        slot = ctx_addr + 0x100 + tail * 32
        raw_hdr = gdb.read_memory(slot, 16)
        _, _, _, _, plen = struct.unpack("<IHHII", raw_hdr)
        out.append(gdb.read_memory(slot, 16 + plen))
        tail = (tail + 1) & 15
    _write_u32(gdb, ctx_addr + 0x3C, tail)
    return out


def run_qemu_verification(
    blob: bytes,
    *,
    source_path: Path = ROOT / SOURCE_PATH,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    insn_pcs = parse_instruction_map_from_source(source_path, LOAD_BASE)
    branches = find_conditional_branches(blob, insn_pcs, LOAD_BASE)
    visited_pcs: set[int] = set()
    branch_outcomes: dict[int, set[str]] = {pc: set() for pc in branches}
    hooks = CarplayQemuHooks()
    scenarios: list[str] = []

    with QemuProcess(qemu_executable) as (gdb, _supported):
        qemu_version = QemuProcess(qemu_executable).version()
        gdb.write_memory(LOAD_BASE, blob)
        gdb.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        # Seed stock literals and ImposeMgr pointer
        _write_u32(gdb, ADDR_TOUCH_LITERAL, ADDR_STOCK_TOUCH)
        _write_u32(gdb, ADDR_SW_LITERAL, ADDR_STOCK_SW)
        _write_u32(gdb, ADDR_IMPOSE_MGR_PTR, 0)

        def call(entry_off: int, r4: int = 0, r5: int = 0, r6: int = 0, r7: int = 0) -> int:
            return _exec_traced_call(
                gdb,
                hooks,
                blob,
                LOAD_BASE + entry_off,
                r4=r4,
                r5=r5,
                r6=r6,
                r7=r7,
                visited_pcs=visited_pcs,
                branch_outcomes=branch_outcomes,
                branches=branches,
                insn_pcs=insn_pcs,
            )

        # 1. cp08_noop
        assert call(ENTRY_NOOP) == 0
        scenarios.append("noop")

        # 2. cp08_install rollback paths (null ctx, 3 mallocs, 2 msgQs, 2 sems, usbDrv, taskSpawn)
        assert call(ENTRY_INSTALL, 0) == 0xFFFFFFFF
        for fail_idx in (1, 2, 3):
            hooks.reset_calls()
            hooks.malloc_count = 0
            hooks.malloc_fail_at = fail_idx
            hooks.msgq_count = 0
            hooks.msgq_fail_at = None
            hooks.sem_count = 0
            hooks.sem_fail_at = None
            assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
            assert _read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
            assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == fail_idx - 1
        hooks.malloc_fail_at = None
        for fail_q in (1, 2):
            hooks.reset_calls()
            hooks.malloc_count = 0
            hooks.msgq_count = 0
            hooks.msgq_fail_at = fail_q
            assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
            assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == 3
            assert len([c for c in hooks.calls if c["fn"] == "msgQDelete"]) == fail_q - 1
        hooks.msgq_fail_at = None
        for fail_s in (1, 2):
            hooks.reset_calls()
            hooks.malloc_count = 0
            hooks.msgq_count = 0
            hooks.sem_count = 0
            hooks.sem_fail_at = fail_s
            assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
            assert len([c for c in hooks.calls if c["fn"] == "msgQDelete"]) == 2
            assert len([c for c in hooks.calls if c["fn"] == "semDelete"]) == fail_s - 1
        hooks.sem_fail_at = None
        # taskSpawn runs BEFORE usbClassDrvInstall: failure rolls back cleanly without touching USB
        hooks.reset_calls()
        hooks.task_spawn_rc = 0xFFFFFFFF
        assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert not [c for c in hooks.calls if c["fn"] == "usbClassDrvInstall"]
        assert not [c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall"]
        assert len([c for c in hooks.calls if c["fn"] == "semDelete"]) == 2
        hooks.task_spawn_rc = 0x70001234
        # usbClassDrvInstall failure stops spawned worker & rolls back all resources cleanly
        hooks.reset_calls()
        hooks.usb_drv_install_rc = 0xFFFFFFFF
        hooks.on_sleep = lambda g, _ms: _write_u32(g, SCRATCH_CTX + 0x7C, 1)
        assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        hooks.on_sleep = None
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_STOCK_TOUCH
        assert _read_u32(gdb, ADDR_SW_LITERAL) == ADDR_STOCK_SW
        assert not [c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall"]
        assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == 3
        hooks.usb_drv_install_rc = 7
        scenarios.append("install_rollback_all_paths")

        # 3. cp08_install full success (32-B alignment, SEM_INVERSION_SAFE, zero DU writes at boot!)
        hooks.reset_calls()
        hooks.heap_cursor = SCRATCH_HEAP_BASE  # intentionally 0x...08
        hooks.du_active_buf = 0
        assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x00) == CP08_MAGIC
        assert _read_u32(gdb, SCRATCH_CTX + 0x0C) == 1  # back_buf_idx default = 1
        assert _read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == SCRATCH_CTX
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == LOAD_BASE + ENTRY_TOUCH_HOOK
        assert _read_u32(gdb, ADDR_SW_LITERAL) == LOAD_BASE + ENTRY_SW_HOOK
        assert not [c for c in hooks.calls if c["fn"].startswith("DU_")]  # zero cold-boot DU/DS1PR race!
        sem_creates = [c for c in hooks.calls if c["fn"] == "semMCreate"]
        assert len(sem_creates) == 2 and all(c["opts"] == 0x09 for c in sem_creates)
        fb0 = _read_u32(gdb, SCRATCH_CTX + 0x10)
        fb1 = _read_u32(gdb, SCRATCH_CTX + 0x14)
        rx_buf = _read_u32(gdb, SCRATCH_CTX + 0x18)
        fb0_raw = _read_u32(gdb, SCRATCH_CTX + 0xB4)
        fb1_raw = _read_u32(gdb, SCRATCH_CTX + 0xB8)
        rx_buf_raw = _read_u32(gdb, SCRATCH_CTX + 0xBC)
        assert (fb0 & 0x1F) == 0 and (fb1 & 0x1F) == 0 and (rx_buf & 0x1F) == 0
        assert fb0 > fb0_raw and fb1 > fb1_raw and rx_buf > rx_buf_raw
        assert [c for c in hooks.calls if c["fn"] == "cacheSh7750Clear"][0]["addr"] == _hex32(rx_buf)
        usb_inst = [c for c in hooks.calls if c["fn"] == "usbClassDrvInstall"][0]
        assert (usb_inst["class"], usb_inst["subclass"], usb_inst["vid"], usb_inst["pid"]) == (
            USB_IFACE_CLASS, USB_IFACE_SUBCLASS, USB_VID, USB_PID
        )
        assert usb_inst["pInit"] == _hex32(LOAD_BASE + ENTRY_USB_INIT)
        assert usb_inst["open"] == _hex32(LOAD_BASE + ENTRY_NOOP)
        assert usb_inst["close"] == _hex32(LOAD_BASE + ENTRY_NOOP)
        assert usb_inst["ioctl"] == _hex32(LOAD_BASE + ENTRY_NOOP)
        spawn = [c for c in hooks.calls if c["fn"] == "taskSpawn"][0]
        assert spawn["name"] == "CP08_RX"
        assert spawn["opts"] == 0
        assert spawn["entry"] == _hex32(LOAD_BASE + ENTRY_WORKER_LOOP)
        assert spawn["arg0"] == _hex32(SCRATCH_CTX)
        # Re-install while already installed MUST be rejected without clobbering ctx/hooks
        hooks.reset_calls()
        assert call(ENTRY_INSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert not hooks.calls
        assert _read_u32(gdb, SCRATCH_CTX + 0x00) == CP08_MAGIC
        scenarios.append("install_success_aligned_and_reinstall_guard")

        # 4. cp08_sync_impose & cp08_set_visible (usb_connected guard + live Impose refresh + null state_sem)
        saved_ssem = _read_u32(gdb, SCRATCH_CTX + 0xE0)
        _write_u32(gdb, SCRATCH_CTX + 0xE0, 0)
        assert call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0  # exercises state_sem==0 branches + mgr==NULL
        _write_u32(gdb, SCRATCH_CTX + 0xE0, saved_ssem)

        _write_u32(gdb, ADDR_IMPOSE_MGR_PTR, SCRATCH_IMPOSE_MGR)
        _write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 0)
        assert call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0  # count == 0 -> no change
        _write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 1)
        assert call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0  # count == 1 while hidden -> updates flag only
        assert _read_u32(gdb, SCRATCH_CTX + 0x08) == 1
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0  # already hidden -> no-op
        # USB disconnected -> cp08_set_visible(ctx, 1) MUST refuse to open Plane 3!
        _write_u32(gdb, SCRATCH_CTX + 0x40, 0)
        hooks.reset_calls()
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 0
        assert not [c for c in hooks.calls if c["fn"] == "xglDispLayer"]
        # Mark USB connected; first test Plane 3 busy guard (e.g. SFL1 HUD active -> must refuse!)
        _write_u32(gdb, SCRATCH_CTX + 0x40, 1)
        hooks.du_p3_visible = 1
        hooks.reset_calls()
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 0
        assert not [c for c in hooks.calls if c["fn"] in ("xglSwapLayerPosition", "xglDispLayer", "DU_setBufAddrs")]
        hooks.du_p3_visible = 0
        # Plane 3 free; clear cached impose_active=0 while live ImposeMgr==1 -> show MUST program Plane 3 + h=400!
        _write_u32(gdb, SCRATCH_CTX + 0x08, 0)
        hooks.reset_calls()
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
        assert [c for c in hooks.calls if c["fn"] == "DU_setColorMode"][-1]["mode"] == 2
        assert [c for c in hooks.calls if c["fn"] == "DU_setBufAddrs"][-1]["fb0"] == _hex32(fb0)
        assert [c for c in hooks.calls if c["fn"] == "DU_setStride"][-1]["w"] == 800
        assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 400
        assert [c for c in hooks.calls if c["fn"] == "xglDispLayer"][-1]["vis"] == 1
        assert _read_u32(gdb, SCRATCH_CTX + 0x08) == 1
        hooks.reset_calls()
        _write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 0)
        assert call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0  # visible, impose 1->0 -> h=480
        assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 480
        hooks.reset_calls()
        _write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 2)
        assert call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0  # visible, impose 0->1 -> h=400
        assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 400
        _write_u32(gdb, SCRATCH_IMPOSE_MGR + 0x14, 0)
        assert call(ENTRY_SYNC_IMPOSE, SCRATCH_CTX) == 0
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0  # hide via xglDispLayer(3, 0)
        hooks.reset_calls()
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0  # show with live impose=0 -> h=480
        assert [c for c in hooks.calls if c["fn"] == "DU_setPlaneWindow"][-1]["h"] == 480
        scenarios.append("impose_and_visibility_mutex_safe")

        # 5. cp08_apply_packet validation errors
        assert call(ENTRY_APPLY_PACKET, 0, SCRATCH_PKT, 16) == 0xFFFFFFFF
        assert call(ENTRY_APPLY_PACKET, SCRATCH_CTX, 0, 16) == 0xFFFFFFFF
        assert call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 15) == 0xFFFFFFFF
        assert call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 65025) == 0xFFFFFFFF
        gdb.write_memory(SCRATCH_PKT, struct.pack("<IHHII", 0xDEADBEEF, 1, 0, 0, 0))
        assert call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 16) == 0xFFFFFFFF
        gdb.write_memory(SCRATCH_PKT, struct.pack("<IHHII", CP08_MAGIC, 1, 0, 0, 8))
        assert call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 16) == 0xFFFFFFFF
        gdb.write_memory(SCRATCH_PKT, struct.pack("<IHHII", CP08_MAGIC, 0x99, 0, 0, 0))
        assert call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, 16) == 0xFFFFFFFF
        scenarios.append("packet_header_validation")

        # 6. VIDEO_RECT errors + fast full-width path (writes to back_buf=fb1!) + EOF + slow sub-rect (fb0!)
        def send_raw(pkt: bytes) -> int:
            gdb.write_memory(SCRATCH_PKT, pkt)
            return call(ENTRY_APPLY_PACKET, SCRATCH_CTX, SCRATCH_PKT, len(pkt))

        assert send_raw(struct.pack("<IHHIIHHHH", CP08_MAGIC, 1, 0, 0, 8, 0, 0, 0, 0)) == 0xFFFFFFFF
        for rect in ((0, 0, 0, 1, 2), (0, 0, 1, 0, 2), (799, 0, 2, 1, 4), (0, 479, 1, 2, 4), (0, 0, 2, 2, 4)):
            x, y, w, h, pbytes = rect
            raw = struct.pack("<IHHIIHHHH", CP08_MAGIC, 1, 0, 0, 8 + pbytes, x, y, w, h) + b"\x00" * pbytes
            assert send_raw(raw) == 0xFFFFFFFF
        # null back_buf check (frame_in_progress=0 queries DU_getActiveBufIdx=0 -> back=1 -> fb1)
        _write_u32(gdb, SCRATCH_CTX + 0x14, 0)
        assert send_raw(encode_video_rect(0, 0, 2, 1, b"\x11\x22\x33\x44")) == 0xFFFFFFFF
        _write_u32(gdb, SCRATCH_CTX + 0x14, fb1)
        _write_u32(gdb, SCRATCH_CTX + 0xE4, 0)  # reset frame_in_progress to verify fresh sync

        # Fast path: 1st packet of frame queries DU_getActiveBufIdx(3)=0 -> back_buf=fb1, frame_in_progress=1
        row_pixels = bytes([0x5A, 0xA5]) * 800
        hooks.reset_calls()
        assert send_raw(encode_video_rect(0, 2, 800, 1, row_pixels, seq=1, eof=False)) == 0
        assert len([c for c in hooks.calls if c["fn"] == "DU_getActiveBufIdx"]) == 1
        assert _read_u32(gdb, SCRATCH_CTX + 0xE4) == 1
        assert gdb.read_memory(fb1 + 2 * 1600, 16) == row_pixels[:16]
        assert not [c for c in hooks.calls if c["fn"] == "DU_swapBuffer"]

        # Fast path with EOF (2nd packet of same frame -> skips DU_getActiveBufIdx, resets frame_in_progress=0)
        hooks.reset_calls()
        assert send_raw(encode_video_rect(0, 3, 800, 1, row_pixels, seq=2, eof=True)) == 0
        assert not [c for c in hooks.calls if c["fn"] == "DU_getActiveBufIdx"]
        assert [c for c in hooks.calls if c["fn"] == "cacheSh7750Flush"][0]["addr"] == _hex32(fb1)
        assert [c for c in hooks.calls if c["fn"] == "DU_swapBuffer"][0]["plane"] == 3
        assert _read_u32(gdb, SCRATCH_CTX + 0x0C) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0xE4) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x1C) == 1

        # Slow sub-rect path (x=10, y=5, w=4, h=2) starts new frame -> DU_getActiveBufIdx=1 -> targets fb0!
        sub_px = b"\x01\x02\x03\x04\x05\x06\x07\x08" + b"\x11\x12\x13\x14\x15\x16\x17\x18"
        hooks.reset_calls()
        assert send_raw(encode_video_rect(10, 5, 4, 2, sub_px, seq=3, eof=False)) == 0
        assert len([c for c in hooks.calls if c["fn"] == "DU_getActiveBufIdx"]) == 1
        assert gdb.read_memory(fb0 + 5 * 1600 + 20, 8) == sub_px[:8]
        assert gdb.read_memory(fb0 + 6 * 1600 + 20, 8) == sub_px[8:]
        assert send_raw(encode_video_rect(0, 7, 4, 1, sub_px[:8], seq=4, eof=False)) == 0
        assert gdb.read_memory(fb0 + 7 * 1600, 8) == sub_px[:8]
        scenarios.append("video_rect_hw_synced_double_buffering")

        # 7. AUDIO_PCM errors + disconnect guard + DSP reply TID clear + D-cache flush + ping-pong
        assert send_raw(struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 4, 9, 0)) == 0xFFFFFFFF
        assert send_raw(struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 4 + 32772, 9, 0) + b"\x00" * 32772) == 0xFFFFFFFF
        assert send_raw(struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 10, 9, 0) + b"\x00" * 6) == 0xFFFFFFFF
        assert send_raw(struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 8, 6, 0) + b"\x00" * 4) == 0xFFFFFFFF
        assert send_raw(struct.pack("<IHHIIHH", CP08_MAGIC, 2, 0, 0, 8, 10, 0) + b"\x00" * 4) == 0xFFFFFFFF

        pcm_a = b"\x10\x20\x30\x40\x50\x60\x70\x80"
        # Disconnected USB -> pkt_audio MUST reject under state_sem without starting DSP!
        _write_u32(gdb, SCRATCH_CTX + 0x40, 0)
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0xFFFFFFFF
        _write_u32(gdb, SCRATCH_CTX + 0x40, 1)
        hooks.dsp_start_rc = 0xFFFFFF9B
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0xFFFFFFFF
        hooks.dsp_start_rc = 0

        hooks.reset_calls()
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0
        assert gdb.read_memory(ADDR_DSP_BUF0, 8) == pcm_a
        assert _read_u32(gdb, ADDR_DSP_REPLY_TID) == 0  # cleared to suppress OSM_MsgSend spam
        assert [c for c in hooks.calls if c["fn"] == "cacheSh7750Flush"][0]["addr"] == _hex32(ADDR_DSP_BUF0)
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_startDecode"][0]["fmt"] == 9
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_requestWriteStream"][0]["idx"] == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x24) == 1

        pcm_b = b"\xAA\xBB\xCC\xDD\xEE\xFF\x01\x02"
        hooks.reset_calls()
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_b)) == 0
        assert gdb.read_memory(ADDR_DSP_BUF1, 8) == pcm_b
        assert [c for c in hooks.calls if c["fn"] == "cacheSh7750Flush"][0]["addr"] == _hex32(ADDR_DSP_BUF1)
        assert not [c for c in hooks.calls if c["fn"] == "IOM_Dsp_startDecode"]
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_requestWriteStream"][0]["idx"] == 1

        hooks.dsp_write_rc = 0xFFFFFF9A
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0xFFFFFFFF
        hooks.dsp_write_rc = 0

        hooks.reset_calls()
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM44, pcm_a)) == 0
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_stopDecode"]
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_startDecode"][0]["fmt"] == 8
        assert _read_u32(gdb, ADDR_DSP_REPLY_TID) == 0
        scenarios.append("audio_pcm_flush_and_reply_tid_clear")

        # 8. CTRL packets (errors, HIDE, SHOW, AUDIO_STOP x2, PING + ring full)
        assert send_raw(struct.pack("<IHHIII", CP08_MAGIC, 3, 0, 0, 4, 1)) == 0xFFFFFFFF
        assert send_raw(encode_ctrl(99, 0)) == 0xFFFFFFFF
        assert send_raw(encode_ctrl(CTRL_HIDE)) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 0
        assert send_raw(encode_ctrl(CTRL_SHOW)) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 1
        assert send_raw(encode_ctrl(CTRL_AUDIO_STOP)) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x20) == 0
        assert send_raw(encode_ctrl(CTRL_AUDIO_STOP)) == 0
        assert send_raw(encode_ctrl(CTRL_PING)) == 0
        pkts = _pop_tx_ring_packets(gdb, SCRATCH_CTX)
        assert len(pkts) == 1
        st = decode_packet(pkts[0])
        assert isinstance(st, StatusPacket) and st.visible == 1 and st.rx_frames == 1

        for _ in range(16):
            assert send_raw(encode_ctrl(CTRL_PING)) == 0
        assert len(_pop_tx_ring_packets(gdb, SCRATCH_CTX)) == 15
        scenarios.append("ctrl_and_ring_overflow")

        # 9. cp08_touch_hook (null ctx -> stock, hidden -> chained hook, orig=0 -> stock fallback, PUSH/REPEAT/RELEASE)
        _write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, 0)
        assert call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x11110001
        _write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, SCRATCH_CTX)
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0
        assert call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x11110001
        # Verify chaining to prior Layer 2 touch hook (e.g. ECU_CTRL -> MFD_UI -> stock)
        _write_u32(gdb, SCRATCH_CTX + 0x68, ADDR_CHAIN_TOUCH)
        assert call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x33330003
        # Verify null orig_touch_fn safely falls back to stock 0x08338134
        _write_u32(gdb, SCRATCH_CTX + 0x68, 0)
        assert call(ENTRY_TOUCH_HOOK, STATE_PUSH, 100, 200) == 0x11110001
        _write_u32(gdb, SCRATCH_CTX + 0x68, ADDR_STOCK_TOUCH)

        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
        assert call(ENTRY_TOUCH_HOOK, STATE_PUSH, 120, 456) == 0
        assert call(ENTRY_TOUCH_HOOK, STATE_REPEAT, 950, 600) == 0
        assert call(ENTRY_TOUCH_HOOK, STATE_RELEASE, 0, 0) == 0
        t_pkts = [decode_packet(p) for p in _pop_tx_ring_packets(gdb, SCRATCH_CTX)]
        assert len(t_pkts) == 3
        assert isinstance(t_pkts[0], TouchPacket) and (t_pkts[0].state, t_pkts[0].x, t_pkts[0].y) == (0, 120, 23)
        assert isinstance(t_pkts[1], TouchPacket) and (t_pkts[1].state, t_pkts[1].x, t_pkts[1].y) == (1, 799, 0)
        assert isinstance(t_pkts[2], TouchPacket) and (t_pkts[2].state, t_pkts[2].x, t_pkts[2].y) == (2, 799, 0)
        scenarios.append("touch_hook_all_paths")

        # 10. cp08_sw_hook (disconnected BACK guard, long BACK + STATUS notify, symmetric short BACK)
        _write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, 0)
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, SCRATCH_CTX)

        _write_raw_sw_msg(gdb, 0x9999, 0, 0)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        # Verify chaining to prior Layer 2 switch hook + null fallback to stock 0x0914C684
        _write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_CHAIN_SW)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x44440004
        _write_u32(gdb, SCRATCH_CTX + 0x6C, 0)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_STOCK_SW)

        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 0) == 0
        _write_u32(gdb, SCRATCH_CTX + 0x40, 0)  # disconnected!
        _write_raw_sw_msg(gdb, 0x4A39, ENC_MENU, 0, -1, 1)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_raw_sw_msg(gdb, 0x4A38, KEY_ENTER, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, 3)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        # Long-press BACK while disconnected -> must NOT open blank Plane 3!
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002

        # Connect USB -> short BACK while hidden is deferred to RELEASE & replayed as synthetic PUSH!
        _write_u32(gdb, SCRATCH_CTX + 0x40, 1)
        # 1) With chained hook (ADDR_CHAIN_SW): PUSH swallowed, RELEASE replays state=0 -> restores state=2
        _write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_CHAIN_SW)
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x34) == 2
        hooks.reset_calls()
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x44440004
        assert [c for c in hooks.calls if c["fn"] == "chained_sw_hook"][-1]["state"] == 0
        assert _read_u32(gdb, SCRATCH_RAW_MSG + 0x10) == STATE_RELEASE
        # 2) With orig_sw_fn == 0 -> synthetic PUSH falls back to stock 0x0914C684
        _write_u32(gdb, SCRATCH_CTX + 0x6C, 0)
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        hooks.reset_calls()
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        assert [c for c in hooks.calls if c["fn"] == "stock_hmi_sw"][-1]["state"] == 0
        _write_u32(gdb, SCRATCH_CTX + 0x6C, ADDR_STOCK_SW)

        # Long-press BACK while hidden & USB connected: PUSH + REPEAT #1 swallowed (ZERO spurious back-nav!),
        # REPEAT #2 opens CarPlay and enqueues STATUS(visible=1), REPEAT #3 & RELEASE swallowed!
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 1
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)  # rep=3 with long_fired=1 -> consume
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        st_toggle = [decode_packet(p) for p in _pop_tx_ring_packets(gdb, SCRATCH_CTX)]
        assert len(st_toggle) == 1 and isinstance(st_toggle[0], StatusPacket) and st_toggle[0].visible == 1

        # Long-press BACK while visible -> hides CarPlay (exercises visible!=0 branch in sw_back_repeat)
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        st_hide = [decode_packet(p) for p in _pop_tx_ring_packets(gdb, SCRATCH_CTX)]
        assert len(st_hide) == 1 and isinstance(st_hide[0], StatusPacket) and st_hide[0].visible == 0

        # Show again and test symmetric short BACK (PUSH + RELEASE), ENTER, 8-way D-pad (diagonals swallowed!), encoders
        assert call(ENTRY_SET_VISIBLE, SCRATCH_CTX, 1) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_REPEAT)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_BACK, STATE_RELEASE)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, KEY_ENTER, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, 0x01020204, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, 0x01020201, STATE_PUSH)  # diagonal UR -> swallowed (0), NOT leaked!
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, 0x01020207, STATE_PUSH)  # diagonal UL -> swallowed (0), NOT leaked!
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0
        _write_raw_sw_msg(gdb, 0x4A38, 0x01020999, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_raw_sw_msg(gdb, 0x4A39, ENC_VOLUME, 0, 1, 1)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x22220002
        _write_raw_sw_msg(gdb, 0x4A39, ENC_MENU, 0, -1, 2)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0

        sw_pkts = [decode_packet(p) for p in _pop_tx_ring_packets(gdb, SCRATCH_CTX)]
        assert len(sw_pkts) == 5
        assert isinstance(sw_pkts[0], KeyPacket) and sw_pkts[0].code == KEY_BACK and sw_pkts[0].state == STATE_PUSH
        assert isinstance(sw_pkts[1], KeyPacket) and sw_pkts[1].code == KEY_BACK and sw_pkts[1].state == STATE_RELEASE
        assert isinstance(sw_pkts[2], KeyPacket) and sw_pkts[2].code == KEY_ENTER
        assert isinstance(sw_pkts[3], KeyPacket) and sw_pkts[3].code == 0x01020204
        assert isinstance(sw_pkts[4], EncoderPacket) and (sw_pkts[4].code, sw_pkts[4].direct, sw_pkts[4].pulse) == (ENC_MENU, -1, 2)
        scenarios.append("sw_hook_all_paths")

        # 11. USB lifecycle callbacks (init, insert, remove with usb_sem + null usb_sem, cb)
        assert call(ENTRY_USB_INIT, 0) == 0xFFFFFFFF
        _write_u32(gdb, SCRATCH_EP0_PIPE + 4, 0)
        assert call(ENTRY_USB_INIT, SCRATCH_EP0_PIPE) == 0xFFFFFFFF
        _write_u32(gdb, SCRATCH_EP0_PIPE + 4, SCRATCH_IFACE)
        _write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, 0)
        assert call(ENTRY_USB_INIT, SCRATCH_EP0_PIPE) == 0xFFFFFFFF
        assert call(ENTRY_USB_INSERT, 7) == 0
        assert call(ENTRY_USB_REMOVE, 7) == 0
        _write_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF, SCRATCH_CTX)

        assert call(ENTRY_USB_INIT, SCRATCH_EP0_PIPE) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x44) == SCRATCH_IFACE
        # Exercise usb_sem == 0 branch once on insert
        saved_usem = _read_u32(gdb, SCRATCH_CTX + 0x78)
        _write_u32(gdb, SCRATCH_CTX + 0x78, 0)
        assert call(ENTRY_USB_INSERT, 7) == 0
        _write_u32(gdb, SCRATCH_CTX + 0x78, saved_usem)
        assert call(ENTRY_USB_INSERT, 7) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x40) == 1

        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0
        assert send_raw(encode_ctrl(CTRL_PING)) == 0  # seed stale uplink entry
        _write_u32(gdb, SCRATCH_CTX + 0xE8, 1)  # simulate armed persistent RX
        _write_u32(gdb, SCRATCH_CTX + 0xEC, 77)
        assert _read_u32(gdb, SCRATCH_CTX + 0x38) != _read_u32(gdb, SCRATCH_CTX + 0x3C)
        hooks.reset_calls()
        assert call(ENTRY_USB_REMOVE, 7) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x40) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0xEC) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x38) == _read_u32(gdb, SCRATCH_CTX + 0x3C)
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_stopDecode"]
        assert call(ENTRY_USB_REMOVE, 7) == 0

        hooks.reset_calls()
        assert call(ENTRY_USB_CB, 0x50001000, 0, 42, 64024) == 0
        mq = [c for c in hooks.calls if c["fn"] == "msgQSend"][0]
        assert mq["words"] == [0, 42, 64024]
        scenarios.append("usb_callbacks_synchronized")

        # 12. cp08_worker_step (independent pipe recovery, TX race recovery, persistent Bulk IN)
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0  # disconnected -> idle
        _write_u32(gdb, SCRATCH_CTX + 0x40, 1)  # connected, iface == 0 -> idle
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
        _write_u32(gdb, SCRATCH_CTX + 0x44, SCRATCH_IFACE)
        hooks.create_pipe_rcs = [1]  # IN fail
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        hooks.create_pipe_rcs = [0, 1]  # IN ok, OUT fail -> pipe_in stays valid, pipe_out == 0
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        assert _read_u32(gdb, SCRATCH_CTX + 0x48) != 0 and _read_u32(gdb, SCRATCH_CTX + 0x4C) == 0
        # Recovery WITHOUT clearing pipe_in: must create ONLY pipe_out (mode=1)
        hooks.create_pipe_rcs = [0]
        hooks.usbd_xfer_rcs = [1]  # RX submit fail
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None)]  # drain rx_msgq empty
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        cp_calls = [c for c in hooks.calls if c["fn"] == "usbdCreatePipe"]
        assert len(cp_calls) == 1 and cp_calls[0]["mode"] == 1
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 0

        # Enqueue 7 uplink packets to test TX drain, just-finished TX recovery, and error paths:
        #   step A: pkt 1 (stale drain + TX ok), pkt 2 (TX timeout + abort rc=0 + just-finished status==0/req_id match -> OK!),
        #           pkt 3 (TX status != 0 -> early exit -1)
        #   step B: pkt 4 (TX req_id mismatch -> early exit -1)
        #   step C: pkt 5 (TX timeout + abort rc=0 + cancelled status==1 -> early exit -1)
        #   step D: pkt 6 (TX timeout + abort rc=0 + follow-up msgQ timeout -> early exit -1)
        #   step E: pkt 7 (TX timeout + abort rc=1 -> early exit -1)
        for _ in range(7):
            assert send_raw(encode_ctrl(CTRL_PING)) == 0
        # Step A: pkt 1 ok (req 100), pkt 2 timeout->abort->just-finished ok (req 101), pkt 3 status=5 (req 102)
        hooks.next_req_id = 100
        hooks.usbd_xfer_rcs = [0, 0, 0]
        hooks.usbd_abort_rcs = [0]
        hooks.msgq_recv_replies = [
            (12, struct.pack("<3I", 9, 99, 0)),
            (0xFFFFFFFF, None),
            (12, struct.pack("<3I", 0, 100, 32)),
            (0xFFFFFFFF, None),
            (0xFFFFFFFF, None),  # TX timeout
            (12, struct.pack("<3I", 0, 101, 32)),  # just-finished reply -> recovered as success!
            (0xFFFFFFFF, None),
            (12, struct.pack("<3I", 5, 102, 0)),
        ]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        assert len([c for c in hooks.calls if c["fn"] == "cacheSh7750Flush"]) == 3
        # Step B: pkt 4 req_id mismatch -> early exit
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 999, 32))]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        # Step C: pkt 5 timeout + abort rc=0 + cancelled reply (status=1) -> early exit
        hooks.usbd_xfer_rcs = [0]
        hooks.usbd_abort_rcs = [0]
        hooks.msgq_recv_replies = [
            (0xFFFFFFFF, None),
            (0xFFFFFFFF, None),
            (12, struct.pack("<3I", 1, 104, 0)),
        ]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        # Step D: pkt 6 timeout + abort rc=0 + follow-up msgQ timeout -> early exit
        hooks.usbd_xfer_rcs = [0]
        hooks.usbd_abort_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (0xFFFFFFFF, None), (0xFFFFFFFF, None)]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        # Step E: pkt 7 timeout + abort rc=1 -> early exit
        hooks.usbd_xfer_rcs = [0]
        hooks.usbd_abort_rcs = [1]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (0xFFFFFFFF, None)]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        # Also test TX submit fail (enqueue 1 more)
        assert send_raw(encode_ctrl(CTRL_PING)) == 0
        hooks.usbd_xfer_rcs = [1]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None)]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        assert _read_u32(gdb, SCRATCH_CTX + 0x38) == _read_u32(gdb, SCRATCH_CTX + 0x3C)

        # Persistent Bulk IN: arms once with len == 0xFE00 (65024 B), waits 2 ticks (20 ms)
        # outside usb_sem, and does NOT call usbdAbortRequest on timeout!
        hooks.next_req_id = 200
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (0xFFFFFFFF, None)]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 1
        assert _read_u32(gdb, SCRATCH_CTX + 0xEC) == 200
        assert not [c for c in hooks.calls if c["fn"] == "usbdAbortRequest"]
        rx_sub = [c for c in hooks.calls if c["fn"] == "usbdDataTransfer"][0]
        assert rx_sub["len"] == 0xFE00
        rx_wait = [c for c in hooks.calls if c["fn"] == "msgQReceive"][-1]
        assert rx_wait["timeout"] == 2
        fn_order_idle = [c["fn"] for c in hooks.calls]
        assert fn_order_idle.index("semGive") < len(fn_order_idle) - 1  # unlocked before rx_msgq wait!

        # Next step while rx_in_flight == 1: skips RX submit, drains TX, then simulates
        # disconnect waking rx_msgq (usb_connected becomes 0 before re-locking) -> clean idle 0!
        assert send_raw(encode_ctrl(CTRL_PING)) == 0
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [
            (0xFFFFFFFF, None),  # drain tx_msgq
            (12, struct.pack("<3I", 0, 201, 32)),  # TX ok
            (12, struct.pack("<3I", 1, 200, 0)),  # abort wakeup from uhubDisconnectPort
        ]
        err_before = _read_u32(gdb, SCRATCH_CTX + 0x74)

        def on_rx_disconnect(g: Any, _qid: int, timeout: int) -> None:
            if timeout == 2:
                _write_u32(g, SCRATCH_CTX + 0x40, 0)

        hooks.on_msgq_recv = on_rx_disconnect
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0
        hooks.on_msgq_recv = None
        assert _read_u32(gdb, SCRATCH_CTX + 0x74) == err_before  # no spurious err_count++!
        assert len([c for c in hooks.calls if c["fn"] == "usbdDataTransfer"]) == 1  # TX only!
        _write_u32(gdb, SCRATCH_CTX + 0x40, 1)  # reconnect for error checks (rx_in_flight still 1 -> req 200)

        # RX nonzero USB status -> clears rx_in_flight, returns -1
        hooks.msgq_recv_replies = [(12, struct.pack("<3I", 5, 200, 0))]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 0

        # RX req_id mismatch -> clears rx_in_flight, returns -1
        hooks.next_req_id = 210
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 999, 16))]
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF

        # RX ZLP (actual_bytes == 0 < 16) -> MUST skip cacheSh7750Invalidate and return -1!
        hooks.next_req_id = 211
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 211, 0))]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        assert not [c for c in hooks.calls if c["fn"] == "cacheSh7750Invalidate"]

        # RX bad packet payload (>= 16 B) -> cacheSh7750Invalidate + apply_packet fail -> -1
        gdb.write_memory(rx_buf, b"\x00" * 16)
        hooks.next_req_id = 212
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 212, 16))]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 0xFFFFFFFF
        assert [c for c in hooks.calls if c["fn"] == "cacheSh7750Invalidate"][0]["addr"] == _hex32(rx_buf)

        # RX valid CTRL_SHOW -> usb_sem unlocked BEFORE apply_packet -> returns 1!
        valid_show = encode_ctrl(CTRL_SHOW, seq=99)
        gdb.write_memory(rx_buf, valid_show)
        hooks.next_req_id = 213
        hooks.usbd_xfer_rcs = [0]
        hooks.msgq_recv_replies = [(0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 213, len(valid_show)))]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_STEP, SCRATCH_CTX) == 1
        assert _read_u32(gdb, SCRATCH_CTX + 0x04) == 1
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
        fn_order = [c["fn"] for c in hooks.calls]
        assert fn_order.index("semGive") < fn_order.index("cacheSh7750Invalidate")
        scenarios.append("worker_step_persistent_rx_and_tx_recovery")

        # 13. cp08_worker_loop:
        #   pass 1: valid packet (no sleep) -> error (sleep #1 sets usb_connected=0) ->
        #           disconnected idle (sleep #2 sets stop_flag=1, rx_in_flight=0 -> exit without abort)
        #   pass 2: connected persistent RX timeout -> skips OSM_Sleep -> 2nd wait sets stop_flag=1 ->
        #           loop_exit aborts armed RX (rc=0) + drains cancelled cb -> worker_exited=1
        #   pass 3: stop_flag=1 with armed RX and abort rc != 0 -> skips follow-up recv -> worker_exited=1
        sleep_calls = 0

        def on_sleep_pass1(g: Any, _ms: int) -> None:
            nonlocal sleep_calls
            sleep_calls += 1
            if sleep_calls == 1:
                _write_u32(g, SCRATCH_CTX + 0x40, 0)
            elif sleep_calls == 2:
                _write_u32(g, SCRATCH_CTX + 0x5C, 1)

        hooks.on_sleep = on_sleep_pass1
        gdb.write_memory(rx_buf, valid_show)
        hooks.next_req_id = 300
        hooks.usbd_xfer_rcs = [0, 1]
        hooks.msgq_recv_replies = [
            (0xFFFFFFFF, None), (12, struct.pack("<3I", 0, 300, len(valid_show))),
            (0xFFFFFFFF, None),
        ]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_LOOP, SCRATCH_CTX) == 0
        assert sleep_calls == 2
        assert not [c for c in hooks.calls if c["fn"] == "usbdAbortRequest"]
        assert _read_u32(gdb, SCRATCH_CTX + 0x7C) == 1

        _write_u32(gdb, SCRATCH_CTX + 0x40, 1)
        _write_u32(gdb, SCRATCH_CTX + 0x5C, 0)
        _write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
        rx_waits = 0

        def on_rx_wait_stop(g: Any, _qid: int, timeout: int) -> None:
            nonlocal rx_waits
            if timeout == 2:
                rx_waits += 1
                if rx_waits == 2:
                    _write_u32(g, SCRATCH_CTX + 0x5C, 1)

        hooks.on_sleep = None
        hooks.on_msgq_recv = on_rx_wait_stop
        hooks.next_req_id = 310
        hooks.usbd_xfer_rcs = [0]
        hooks.usbd_abort_rcs = [0]
        hooks.msgq_recv_replies = [
            (0xFFFFFFFF, None),  # drain rx_msgq
            (0xFFFFFFFF, None),  # wait #1 timeout -> skips OSM_Sleep!
            (0xFFFFFFFF, None),  # wait #2 timeout -> sets stop_flag=1
            (12, struct.pack("<3I", 1, 310, 0)),  # loop_exit abort drain
        ]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_LOOP, SCRATCH_CTX) == 0
        hooks.on_msgq_recv = None
        assert rx_waits == 2
        assert not [c for c in hooks.calls if c["fn"] == "OSM_Sleep"]
        ab_calls = [c for c in hooks.calls if c["fn"] == "usbdAbortRequest"]
        assert len(ab_calls) == 1 and ab_calls[0]["req_id"] == 310
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x7C) == 1

        # Pass 3: loop_exit with armed RX and usbdAbortRequest rc != 0
        _write_u32(gdb, SCRATCH_CTX + 0x5C, 1)
        _write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
        _write_u32(gdb, SCRATCH_CTX + 0xE8, 1)
        _write_u32(gdb, SCRATCH_CTX + 0xEC, 311)
        hooks.usbd_abort_rcs = [1]
        hooks.reset_calls()
        assert call(ENTRY_WORKER_LOOP, SCRATCH_CTX) == 0
        assert not [c for c in hooks.calls if c["fn"] == "msgQReceive"]
        assert _read_u32(gdb, SCRATCH_CTX + 0xE8) == 0
        assert _read_u32(gdb, SCRATCH_CTX + 0x7C) == 1
        scenarios.append("worker_loop_persistent_rx_and_clean_abort_exit")

        # 14. cp08_uninstall:
        #   - null ctx -> 0
        #   - usb_connected == 1 -> -1 BEFORE stopping worker (stop_flag stays 0 -> NO zombie worker!)
        #   - usb_connected == 0 & worker_exited == 0 (timeout) -> -1 (busy, NO frees!)
        #   - usb attaches mid-wait -> -1 (uninst_chk_usb2 guard, NO frees!)
        #   - usb_connected == 0 & worker_exited == 1 -> 0 (quiesce sleep + full cleanup)
        #   - 2nd empty call (r11 == 0, no hooks) -> 0 (skip quiesce + skip all frees)
        assert call(ENTRY_UNINSTALL, 0) == 0
        assert send_raw(encode_audio_pcm(AUDIO_FMT_PCM48, pcm_a)) == 0
        # Busy case 1: usb_connected == 1 -> refuses BEFORE setting stop_flag (CP08_RX stays alive!)
        _write_u32(gdb, SCRATCH_CTX + 0x5C, 0)
        _write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
        hooks.reset_calls()
        assert call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert _read_u32(gdb, SCRATCH_CTX + 0x5C) == 0  # worker NOT killed!
        assert not [c for c in hooks.calls if c["fn"] in ("OSM_Sleep", "usbClassDrvUninstall", "OSM_Free")]
        assert [c for c in hooks.calls if c["fn"] == "IOM_Dsp_stopDecode"]
        # Busy case 2: usb_connected == 0, worker does not exit -> timeout -> -1 (NO frees!)
        _write_u32(gdb, SCRATCH_CTX + 0x40, 0)
        hooks.reset_calls()
        assert call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        assert _read_u32(gdb, SCRATCH_CTX + 0x5C) == 1
        assert not [c for c in hooks.calls if c["fn"] in ("usbClassDrvUninstall", "OSM_Free")]
        # Busy case 3: USB attaches while waiting for worker exit -> uninst_chk_usb2 returns -1!
        _write_u32(gdb, SCRATCH_CTX + 0x7C, 0)
        wait_sleeps = 0

        def on_uninst_sleep_replug(g: Any, _ms: int) -> None:
            nonlocal wait_sleeps
            wait_sleeps += 1
            if wait_sleeps == 2:
                _write_u32(g, SCRATCH_CTX + 0x7C, 1)
                _write_u32(g, SCRATCH_CTX + 0x40, 1)

        hooks.on_sleep = on_uninst_sleep_replug
        hooks.reset_calls()
        assert call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0xFFFFFFFF
        hooks.on_sleep = None
        assert wait_sleeps == 2
        assert not [c for c in hooks.calls if c["fn"] in ("usbClassDrvUninstall", "OSM_Free")]
        # Re-arm one hook literal slot to verify quiesce sleep on clean uninstall
        _write_u32(gdb, SCRATCH_CTX + 0x68, ADDR_STOCK_TOUCH)
        _write_u32(gdb, SCRATCH_CTX + 0x40, 0)  # USB unplugged!
        hooks.reset_calls()
        assert call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_STOCK_TOUCH
        assert _read_u32(gdb, ADDR_SW_LITERAL) == ADDR_STOCK_SW
        assert _read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
        assert [c for c in hooks.calls if c["fn"] == "OSM_Sleep"]  # hook quiesce sleep
        assert [c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall"][0]["drv_num"] == 7
        assert len([c for c in hooks.calls if c["fn"] == "msgQDelete"]) == 2
        assert len([c for c in hooks.calls if c["fn"] == "semDelete"]) == 2
        freed = [c["ptr"] for c in hooks.calls if c["fn"] == "OSM_Free"]
        assert freed == [_hex32(fb0_raw), _hex32(fb1_raw), _hex32(rx_buf_raw)]

        # Empty 2nd clean call (worker_exited=1, usb_connected=0, no hooks, module_base=0)
        _write_u32(gdb, SCRATCH_CTX + 0x64, 0)
        hooks.reset_calls()
        assert call(ENTRY_UNINSTALL, SCRATCH_CTX) == 0
        assert not [c for c in hooks.calls if c["fn"] == "OSM_Sleep"]
        scenarios.append("uninstall_busy_guards_and_full_cleanup")

        # 15. Layer 2 ABI v2.0 plugin lifecycle (install/restore warm=0/1, ctrl_cmd 1..4, chaining)
        hdr = parse_carplay_header(blob)
        assert hdr["tick_va"] == 0
        assert hdr["state_va"] == CARPLAY_STATE_VA
        l2_inst_off = hdr["install_va"] - LOAD_BASE
        l2_rest_off = hdr["restore_va"] - LOAD_BASE
        l2_cmd_off = hdr["ctrl_va"] - LOAD_BASE

        # Before install: restore(0/1) -> 0, ctrl_cmd returns 0/-1 safely
        assert _read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
        assert call(l2_rest_off, 0) == 0
        assert call(l2_rest_off, 1) == 0
        assert call(l2_cmd_off, 1) == 0
        assert call(l2_cmd_off, 2, 1) == 0xFFFFFFFF
        assert call(l2_cmd_off, 3) == 0
        assert call(l2_cmd_off, 4) == 0
        assert call(l2_cmd_off, 99) == 0xFFFFFFFF

        # Cold Layer 2 install chains over prior ECU_CTRL/MFD_UI hook pointers
        _write_u32(gdb, ADDR_TOUCH_LITERAL, ADDR_CHAIN_TOUCH)
        _write_u32(gdb, ADDR_SW_LITERAL, ADDR_CHAIN_SW)
        hooks.reset_calls()
        hooks.heap_cursor = SCRATCH_HEAP_BASE
        assert call(l2_inst_off, 0) == 0
        assert call(l2_cmd_off, 4) == CARPLAY_STATE_VA
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == LOAD_BASE + ENTRY_TOUCH_HOOK
        assert _read_u32(gdb, ADDR_SW_LITERAL) == LOAD_BASE + ENTRY_SW_HOOK
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x68) == ADDR_CHAIN_TOUCH
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x6C) == ADDR_CHAIN_SW
        assert call(ENTRY_TOUCH_HOOK, STATE_PUSH, 50, 50) == 0x33330003
        _write_raw_sw_msg(gdb, 0x4A38, KEY_ENTER, STATE_PUSH)
        assert call(ENTRY_SW_HOOK, SCRATCH_RAW_MSG, SCRATCH_OUT_EVT) == 0x44440004

        # Idempotent re-call of l2_install(0) when already attached preserves chained pointers
        hooks.reset_calls()
        assert call(l2_inst_off, 0) == 0
        assert not [c for c in hooks.calls if c["fn"] == "OSM_Malloc"]
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x68) == ADDR_CHAIN_TOUCH
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x6C) == ADDR_CHAIN_SW

        # ctrl_cmd: get_status bitmask, set_visible guard & toggle, get_rx_frames
        assert call(l2_cmd_off, 1) == 0x01  # installed only
        assert call(l2_cmd_off, 2, 1) == 0xFFFFFFFF  # refused while usb_connected == 0
        _write_u32(gdb, CARPLAY_STATE_VA + 0x40, 1)  # usb_connected = 1
        assert call(l2_cmd_off, 1) == 0x03
        assert call(l2_cmd_off, 2, 1) == 0  # show
        assert call(l2_cmd_off, 1) == 0x07  # installed | usb | visible
        _write_u32(gdb, CARPLAY_STATE_VA + 0x20, AUDIO_FMT_PCM48)
        _write_u32(gdb, CARPLAY_STATE_VA + 0x08, 1)  # impose_active = 1
        assert call(l2_cmd_off, 1) == 0x1F  # all 5 status bits
        _write_u32(gdb, CARPLAY_STATE_VA + 0x1C, 77)
        assert call(l2_cmd_off, 3) == 77
        assert call(l2_cmd_off, 2, 0) == 0  # hide
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x04) == 0
        _write_u32(gdb, CARPLAY_STATE_VA + 0x20, 0)
        _write_u32(gdb, CARPLAY_STATE_VA + 0x08, 0)
        _pop_tx_ring_packets(gdb, CARPLAY_STATE_VA)

        # Warm USB hot-reload (l2_restore(1) -> l2_install(1)): detaches/reattaches hooks ONLY,
        # preserving CP08_RX worker, USB driver, and 1.56 MiB buffers!
        hooks.reset_calls()
        assert call(l2_rest_off, 1) == 0
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_CHAIN_TOUCH
        assert _read_u32(gdb, ADDR_SW_LITERAL) == ADDR_CHAIN_SW
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x5C) == 0  # stop_flag untouched!
        assert not [c for c in hooks.calls if c["fn"] in ("OSM_Free", "usbClassDrvUninstall")]
        assert call(l2_rest_off, 1) == 0  # idempotent when already detached
        hooks.reset_calls()
        assert call(l2_inst_off, 1) == 0
        assert not [c for c in hooks.calls if c["fn"] in ("OSM_Malloc", "taskSpawn", "usbClassDrvInstall")]
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == LOAD_BASE + ENTRY_TOUCH_HOOK
        assert _read_u32(gdb, ADDR_SW_LITERAL) == LOAD_BASE + ENTRY_SW_HOOK
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x68) == ADDR_CHAIN_TOUCH
        assert _read_u32(gdb, CARPLAY_STATE_VA + 0x6C) == ADDR_CHAIN_SW

        # Cold Layer 2 DEACTIVATE (l2_restore(0)) unwinds everything cleanly
        _write_u32(gdb, CARPLAY_STATE_VA + 0x40, 0)
        _write_u32(gdb, CARPLAY_STATE_VA + 0x7C, 1)
        hooks.reset_calls()
        assert call(l2_rest_off, 0) == 0
        assert _read_u32(gdb, ADDR_TOUCH_LITERAL) == ADDR_CHAIN_TOUCH
        assert _read_u32(gdb, ADDR_SW_LITERAL) == ADDR_CHAIN_SW
        assert _read_u32(gdb, LOAD_BASE + CTX_PTR_SLOT_OFF) == 0
        assert [c for c in hooks.calls if c["fn"] == "usbClassDrvUninstall"][0]["drv_num"] == 7
        assert len([c for c in hooks.calls if c["fn"] == "OSM_Free"]) == 3
        scenarios.append("layer2_abi_lifecycle_and_ctrl_cmd")

    missing_insns = sorted(insn_pcs - visited_pcs)
    missing_branches = {
        _hex32(pc): sorted({"taken", "not_taken"} - outcomes)
        for pc, outcomes in sorted(branch_outcomes.items())
        if len(outcomes) != 2
    }
    if missing_insns or missing_branches:
        raise RuntimeError(
            f"Incomplete QEMU coverage: missing_insns={[hex(x) for x in missing_insns[:10]]} "
            f"(total {len(missing_insns)}), missing_branches={missing_branches}"
        )

    return {
        "qemu_version": qemu_version,
        "cpu": "sh7751r",
        "scenario_count": len(scenarios),
        "instructions_covered": len(visited_pcs),
        "instructions_total": len(insn_pcs),
        "conditional_branches": len(branches),
        "branch_outcomes_covered": sum(len(v) for v in branch_outcomes.values()),
        "branch_outcomes_total": len(branches) * 2,
        "coverage_complete": True,
        "scenarios": scenarios,
    }


def generate_xanavi_ram_staging_lines(blob: bytes, code_addr: int, ctx_addr: int) -> list[str]:
    """Generate a bounded xanavi> console script to stage the PIC client in RAM
    (non-persistent: a reboot restores stock APP.BIN cleanly)."""
    if len(blob) % 4 != 0:
        raise ValueError("blob length must be 4-byte aligned")
    crc32 = zlib.crc32(blob) & 0xFFFFFFFF
    lines = [
        f"# CP08 v1 SH-4 CarPlay client RAM staging ({len(blob)} B, CRC32=0x{crc32:08x})",
        f"# Allocate code & ctx first if not fixed: call 0x08209608,{len(blob)} ; call 0x08209608,{CTX_SIZE}",
        f"m 0x{code_addr:08x},4",
    ]
    for off in range(0, len(blob), 4):
        word = struct.unpack_from("<I", blob, off)[0]
        lines.append(f"{word:08x}")
    lines.extend([
        "q",
        f"call 0x0905d4e0,0,0x{code_addr:08x},{len(blob)}  # APP_crc32Update -> expect 0x{crc32:08x}",
        f"call 0x092e2e40,0x{code_addr:08x},{len(blob)}    # cacheSh7750TextUpdate",
        f"call 0x{code_addr + ENTRY_INSTALL:08x},0x{ctx_addr:08x}  # cp08_install(ctx)",
        f"# Clean uninstall: call 0x{code_addr + ENTRY_UNINSTALL:08x},0x{ctx_addr:08x}",
    ])
    return lines


def build_report(
    root: Path = ROOT,
    *,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    source_path = root / SOURCE_PATH
    source_bytes = source_path.read_bytes()
    bin_l2 = DEFAULT_CARPLAY_BIN if root == ROOT else (root / DEFAULT_CARPLAY_BIN.relative_to(ROOT))
    bin10 = root / DEFAULT_BIN_10
    bin11 = root / DEFAULT_BIN_11
    if bin_l2.is_file():
        blob = bin_l2.read_bytes()
        pic_verified = (
            bin10.is_file()
            and bin11.is_file()
            and bin10.read_bytes()[0x20:] == blob[0x20:]
            and bin11.read_bytes()[0x20:] == blob[0x20:]
        )
    else:
        existing = json.loads((root / DEFAULT_EVIDENCE_PATH).read_text(encoding="utf-8"))
        blob = bytes.fromhex(existing["assembled_blob"]["hex"])
        pic_verified = existing["assembled_blob"]["pic_body_identical_across_bases"]

    blob_sha256 = hashlib.sha256(blob).hexdigest()
    if len(blob) != EXPECTED_BLOB_SIZE:
        raise ValueError(f"blob size mismatch: {len(blob)} != {EXPECTED_BLOB_SIZE}")
    if EXPECTED_BLOB_SHA256 is not None and blob_sha256 != EXPECTED_BLOB_SHA256:
        raise ValueError(f"blob sha256 mismatch: {blob_sha256} != {EXPECTED_BLOB_SHA256}")

    hdr = parse_carplay_header(blob)
    qemu_report = run_qemu_verification(
        blob, source_path=source_path, qemu_executable=qemu_executable
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "verified Layer 2 ABI v2.0 SH-4 CP08 v1 CarPlay USB 2.0 HS Bulk "
            "plugin targeting X2J92044 APP.BIN (0x0A0EEC00 / BSS 0x0A00E500) "
            "with chained touch/switch hooks, warm hot-reload preservation, "
            "PIC body [0x20:], and 100% QEMU SH7751R instruction and branch coverage"
        ),
        "source": {
            "path": str(SOURCE_PATH),
            "size_bytes": len(source_bytes),
            "sha256": hashlib.sha256(source_bytes).hexdigest(),
        },
        "layer2_header": {k: _hex32(v) for k, v in hdr.items()},
        "assembled_blob": {
            "va": _hex32(CARPLAY_VA),
            "size_bytes": len(blob),
            "headroom_bytes": CARPLAY_CODE_MAX_SIZE - len(blob),
            "sha256": blob_sha256,
            "crc32": f"0x{zlib.crc32(blob) & 0xFFFFFFFF:08x}",
            "pic_body_identical_across_bases": pic_verified,
            "hex": blob.hex(),
        },
        "qemu_execution": qemu_report,
        "deployable": True,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify CP08 v1 SH-4 client in QEMU and generate RAM staging script."
    )
    parser.add_argument("--qemu", default="qemu-system-sh4")
    parser.add_argument("--output", type=Path, help="Write JSON evidence file")
    parser.add_argument("--check", type=Path, help="Compare against existing JSON evidence")
    parser.add_argument("--stage-ram", action="store_true", help="Print xanavi> RAM staging lines")
    parser.add_argument("--code-addr", type=lambda s: int(s, 0), default=0x0EFF0000)
    parser.add_argument("--ctx-addr", type=lambda s: int(s, 0), default=0x0EFF2000)
    args = parser.parse_args(argv)

    if args.stage_ram:
        bin_l2 = DEFAULT_CARPLAY_BIN
        if bin_l2.is_file():
            blob = bin_l2.read_bytes()
        else:
            existing = json.loads((ROOT / DEFAULT_EVIDENCE_PATH).read_text(encoding="utf-8"))
            blob = bytes.fromhex(existing["assembled_blob"]["hex"])
        print("\n".join(generate_xanavi_ram_staging_lines(blob, args.code_addr, args.ctx_addr)))
        return 0

    report = build_report(ROOT, qemu_executable=args.qemu)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"ERROR: evidence differs from {args.check}", file=sys.stderr)
            return 1
        print(f"OK: evidence matches {args.check}")
        return 0
    if args.output is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

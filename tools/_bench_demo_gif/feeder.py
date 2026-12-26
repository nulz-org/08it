"""PIC SH-4 background CAN mailbox feeder (DFED) builder and RAM session."""

from __future__ import annotations

import contextlib
import hashlib
import shutil
import struct
import time
from typing import TYPE_CHECKING, Any, Self

from tools._bench_serial_flash.protocol import (
    OSM_FREE_VA,
    OSM_MALLOC_VA,
    SerialFlashError,
)
from tools._bench_serial_flash.session import (
    call_u32,
    stage_miniloader,
    upload_ram_bytes,
)
from tools._build_firmware.manifest import (
    CAN_FEEDER_MAX_SIZE,
    DEFAULT_CAN_FEEDER_ASM,
    DEFAULT_CAN_FEEDER_BIN,
)
from tools.app_console_serial_adapter import (
    ConsoleResponseFrameBuffer,
    _encode_console_line,
    _read_until_root_prompt,
    display_call_line,
    hex32,
    parse_display_words,
)
from tools.mfd_abi import ABI

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path

    from tools.serial_transport import ByteTransport

DFED_MAGIC_U32 = 0x44454644  # "DFED"
DFED_CTX_SIZE = 64
DFED_RECORD_SIZE = 12
MAX_MAILBOXES = 17

# X2J92044 OS & MFS1 addresses (from defs/targets/X2J92044.toml and defs/mfd-abi.toml)
TASK_SPAWN_VA = 0x0936DBC0
TASK_DELAY_VA = 0x0936F580
TICK_GET_VA = 0x09370340
CONTROL_BASE_VA = int(ABI["fixed_ram"]["control_base"])
MAILBOXES_BASE_VA = int(ABI["fixed_ram"]["mailboxes_base"])

EXPECTED_CAN_FEEDER_SIZE = 372
EXPECTED_CAN_FEEDER_SHA256 = (
    "a31db85cb0cd7ed575ac55d80a40844055ddee8b9a3c3d0334eb765724c8729c"
)


def assemble_can_feeder(
    asm_path: Path = DEFAULT_CAN_FEEDER_ASM,
    out_path: Path = DEFAULT_CAN_FEEDER_BIN,
) -> dict[str, Any]:
    """Assemble position-independent SH-4 DFED feeder via synthetic Ghidra project."""
    from tools.build_firmware import assemble_all  # noqa: PLC0415

    if asm_path.resolve() != DEFAULT_CAN_FEEDER_ASM.resolve():
        raise ValueError(
            f"Unsupported custom asm_path {asm_path}; expected {DEFAULT_CAN_FEEDER_ASM}"
        )
    result = assemble_all(
        module_ids=("bench_can_feeder",),
        synthetic_project=True,
        force=True,
    )
    mod_info = result["modules"][0]
    if out_path.resolve() != DEFAULT_CAN_FEEDER_BIN.resolve():
        out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(DEFAULT_CAN_FEEDER_BIN, out_path)
    return {
        "out_path": str(out_path),
        "size_bytes": mod_info["size_bytes"],
        "headroom_bytes": mod_info["headroom_bytes"],
        "sha256": mod_info["sha256"],
    }


def load_can_feeder_blob(
    path: Path = DEFAULT_CAN_FEEDER_BIN,
    *,
    auto_assemble: bool = True,
) -> bytes:
    if not path.is_file():
        if not auto_assemble:
            raise FileNotFoundError(f"Missing assembled CAN feeder blob: {path}")
        assemble_can_feeder(out_path=path)
    blob = path.read_bytes()
    if len(blob) == 0 or len(blob) % 4 != 0 or len(blob) > CAN_FEEDER_MAX_SIZE:
        raise ValueError(f"Invalid CAN feeder blob size: {len(blob)}")
    actual = hashlib.sha256(blob).hexdigest()
    if actual != EXPECTED_CAN_FEEDER_SHA256:
        raise ValueError(
            f"CAN feeder SHA-256 mismatch: {actual} != {EXPECTED_CAN_FEEDER_SHA256}"
        )
    return blob


def pack_feeder_records(
    ticks: Sequence[Sequence[tuple[int, bytes]]],
    can_id_to_mb: Mapping[int, int],
) -> tuple[bytes, int]:
    """Encode tick schedules into fixed-width 12-byte DFED mailbox records."""
    if not ticks:
        raise ValueError("CAN feeder schedule must have at least one tick")
    frames_per_tick = max(len(t) for t in ticks)
    if frames_per_tick <= 0 or frames_per_tick > MAX_MAILBOXES:
        raise ValueError(
            f"frames_per_tick must be in 1..{MAX_MAILBOXES}, got {frames_per_tick}"
        )
    out = bytearray(len(ticks) * frames_per_tick * DFED_RECORD_SIZE)
    pos = 0
    for tick_frames in ticks:
        for idx in range(frames_per_tick):
            if idx < len(tick_frames):
                can_id, payload = tick_frames[idx]
                if len(payload) > 8:
                    raise ValueError(f"CAN payload too long ({len(payload)} B)")
                mb_idx = can_id_to_mb.get(can_id, 0xFF)
                padded = payload.ljust(8, b"\x00")
                data_lo, data_hi = struct.unpack("<II", padded)
                struct.pack_into(
                    "<BBHII",
                    out,
                    pos,
                    mb_idx,
                    len(payload),
                    0,
                    data_lo,
                    data_hi,
                )
            else:
                struct.pack_into("<BBHII", out, pos, 0xFF, 0, 0, 0, 0)
            pos += DFED_RECORD_SIZE
    return bytes(out), frames_per_tick


def pack_feeder_ctx(  # noqa: PLR0913
    *,
    num_ticks: int,
    frames_per_tick: int,
    delay_ticks: int,
    loop_mode: bool,
    data_ptr: int,
    fn_task_spawn: int = TASK_SPAWN_VA,
    fn_task_delay: int = TASK_DELAY_VA,
    fn_tick_get: int = TICK_GET_VA,
    mailboxes_base: int = MAILBOXES_BASE_VA,
    task_name: bytes = b"DFD\x00",
) -> bytes:
    """Pack 64-byte DFED control context."""
    if len(task_name) != 4 or task_name[3] != 0:
        raise ValueError("task_name must be 3 ASCII bytes + NUL terminator")
    return struct.pack(
        "<15I4s",
        DFED_MAGIC_U32,
        0,  # stop_flag
        0,  # state
        0,  # tick_index
        num_ticks,
        frames_per_tick,
        delay_ticks,
        1 if loop_mode else 0,
        fn_task_spawn,
        fn_task_delay,
        fn_tick_get,
        mailboxes_base,
        data_ptr,
        0,  # task_id
        0,  # cycles_done
        task_name,
    )


def _read_u32_words(
    transport: ByteTransport,
    addr: int,
    count: int,
    width_bytes: int = 4,
) -> tuple[int, ...]:
    while transport.read(4096, 0.03):
        pass
    frames = ConsoleResponseFrameBuffer()
    transport.write(b"\r")
    _read_until_root_prompt(transport, frames, timeout_seconds=5.0)
    transport.write(_encode_console_line(display_call_line(addr, count, width_bytes)))
    out = _read_until_root_prompt(transport, frames, timeout_seconds=5.0)
    return parse_display_words(out, addr, count, width_bytes)


def read_mfs1_can_id_map(transport: ByteTransport) -> dict[int, int]:
    """Read live MFS1 registered CAN ID -> mailbox index map from control_base."""
    reg_count = _read_u32_words(transport, CONTROL_BASE_VA + 0x4C, 1, 4)[0]
    if reg_count <= 0 or reg_count > MAX_MAILBOXES:
        raise RuntimeError(f"Unexpected MFS1 registered_count: {reg_count}")
    reg_ids = _read_u32_words(transport, CONTROL_BASE_VA + 0xB0, reg_count, 2)
    return {can_id: idx for idx, can_id in enumerate(reg_ids)}


class RamCanFeederSession:
    """Stages MRL1 + DFED once and runs per-scene 20 Hz CAN mailbox schedules."""

    def __init__(
        self,
        transport: ByteTransport,
        *,
        feeder_blob: bytes | None = None,
    ) -> None:
        self.transport = transport
        self.feeder_blob = (
            feeder_blob if feeder_blob is not None else load_can_feeder_blob()
        )
        self.can_id_to_mb: dict[int, int] = {}
        self._mini_va: int = 0
        self._buf_va: int = 0
        self._ctx_va: int = 0
        self._delay_ticks: int = 5
        self._active: bool = False

    def __enter__(self) -> Self:
        self.can_id_to_mb = read_mfs1_can_id_map(self.transport)
        self._mini_va = stage_miniloader(self.transport)
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        try:
            self.stop_schedule()
        finally:
            if self._mini_va != 0:
                with contextlib.suppress(SerialFlashError, OSError, RuntimeError):
                    call_u32(
                        self.transport, OSM_FREE_VA, self._mini_va, timeout_seconds=3.0
                    )
                self._mini_va = 0

    def start_schedule(
        self,
        ticks: Sequence[Sequence[tuple[int, bytes]]],
        *,
        delay_ticks: int = 5,
        loop_mode: bool = True,
    ) -> dict[str, int]:
        """Upload one scene CAN schedule into RAM and spawn the DFED worker task."""
        self.stop_schedule()
        records, frames_per_tick = pack_feeder_records(ticks, self.can_id_to_mb)
        code_padded_len = (len(self.feeder_blob) + 15) & ~15
        total_size = code_padded_len + DFED_CTX_SIZE + len(records)

        alloc_va = call_u32(self.transport, OSM_MALLOC_VA, total_size)
        if alloc_va == 0 or (alloc_va & 3) != 0:
            raise RuntimeError(
                f"OSM_Malloc({total_size}) failed for DFED: {hex32(alloc_va)}"
            )
        self._buf_va = alloc_va
        ctx_va = alloc_va + code_padded_len
        data_va = ctx_va + DFED_CTX_SIZE
        self._ctx_va = ctx_va
        self._delay_ticks = max(1, delay_ticks)

        code_block = self.feeder_blob.ljust(code_padded_len, b"\x00")
        ctx_block = pack_feeder_ctx(
            num_ticks=len(ticks),
            frames_per_tick=frames_per_tick,
            delay_ticks=delay_ticks,
            loop_mode=loop_mode,
            data_ptr=data_va,
        )
        try:
            return self._upload_and_spawn(
                alloc_va, ctx_va, code_block, ctx_block + records
            )
        except Exception:
            self.stop_schedule()
            raise

    def _upload_and_spawn(
        self,
        alloc_va: int,
        ctx_va: int,
        code_block: bytes,
        payload_block: bytes,
    ) -> dict[str, int]:
        upload_ram_bytes(
            self.transport,
            alloc_va,
            code_block,
            mini_va=self._mini_va,
            verify_crc=True,
            sync_icache=True,
            label="DFED code",
        )
        upload_ram_bytes(
            self.transport,
            ctx_va,
            payload_block,
            mini_va=self._mini_va,
            verify_crc=True,
            sync_icache=False,
            label="DFED schedule",
        )
        task_id = call_u32(self.transport, alloc_va, ctx_va)
        if task_id in (0, 0xFFFFFFFF):
            raise RuntimeError(f"dfed_start failed: task_id={hex32(task_id)}")
        self._active = True
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            st = self.read_status()
            if st["state"] == 1 and st["cycles_done"] >= 1:
                return st
            time.sleep(0.05)
        raise RuntimeError(f"DFED worker did not start: {self.read_status()}")

    def read_status(self) -> dict[str, int]:
        if self._ctx_va == 0:
            return {"state": 0, "tick_index": 0, "cycles_done": 0, "task_id": 0}
        words = _read_u32_words(self.transport, self._ctx_va, 15, 4)
        return {
            "stop_flag": words[1],
            "state": words[2],
            "tick_index": words[3],
            "num_ticks": words[4],
            "task_id": words[13],
            "cycles_done": words[14],
        }

    def stop_schedule(self) -> None:
        if self._active and self._ctx_va != 0:
            # Write stop_flag = 1 at ctx + 0x04
            upload_ram_bytes(
                self.transport,
                self._ctx_va + 4,
                struct.pack("<I", 1),
                mini_va=None,
                verify_crc=False,
                sync_icache=False,
            )
            timeout_s = max(2.0, self._delay_ticks * 0.01 * 3 + 1.0)
            deadline = time.monotonic() + timeout_s
            exited = False
            last_status: dict[str, int] | None = None
            while time.monotonic() < deadline:
                last_status = self.read_status()
                if last_status["state"] == 2:
                    exited = True
                    break
                time.sleep(0.05)
            if not exited:
                raise RuntimeError(
                    f"DFED worker did not exit within {timeout_s:.1f}s "
                    f"(leaving executable buffer allocated): {last_status}"
                )
            # Yield SYS_shell (prio 102) so lower-priority DFD (prio 125) completes epilogue + rts
            call_u32(self.transport, TASK_DELAY_VA, 2, timeout_seconds=3.0)
            self._active = False
        if self._buf_va != 0:
            with contextlib.suppress(SerialFlashError, OSError, RuntimeError):
                call_u32(self.transport, OSM_FREE_VA, self._buf_va, timeout_seconds=3.0)
            self._buf_va = 0
            self._ctx_va = 0

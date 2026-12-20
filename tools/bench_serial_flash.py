#!/usr/bin/env python3
"""Persistent serial APP.BIN flasher for the Nissan/Infiniti 08IT (X2J92044).

Stages a compact, position-independent SH-4 binary (SFL1) into an
OSM_Malloc RAM buffer over the USB CDC-ACM xanavi> console, verifies its RAM
CRC-32, synchronizes I-cache, and runs a CRC-32-framed binary session over
/tyCo/usb (raw mode) to:

  1. Probe /dev1/X2J/APP/APP.BIN (and APP.BAK) read-only for exact size & CRC-32.
  2. Stream either a compact delta patch (COPY_BASE from live APP.BIN + WRITE_DATA
     for changed spans) or a full image into /dev1/X2J/APP/APP.TMP.
  3. Close APP.TMP, re-read every byte fresh from HDD1, and verify BOTH full
     IEEE CRC-32 and the native 08IT end-around-carry trailing checksum (== 0).
  4. Atomically promote APP.TMP -> APP.BAK -> APP.BIN and synchronize APP.BAK
     using the stock PLD_Exe commit sequence with rollback on pre-commit failure.
  5. Restore /tyCo/usb OPT_TERMINAL (0x7f), free all heap buffers, and optionally
     trigger a clean normal reboot via `0x082bdd5c(0)` + `0x082be0e4()` (never
     `usbrb 0`, which sets SRAM `MapRenew` mode 2 / CONSULT-III USB Rewrite).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import glob
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import time
from typing import Any, Callable, Sequence
import zlib

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.app_console_serial_adapter import (
    BenchConsoleError,
    ByteTransport,
    find_default_08it_device,
    hex32,
    open_serial_transport,
    parse_call_result,
    parse_memory_prompt,
)
from tools.app_update_path import trailing_checksum_observation

# Exact X2J92044 APP.BIN runtime primitives (Ghidra-verified)
OSM_MALLOC_VA = 0x08209608
OSM_FREE_VA = 0x082096BC
CONSOLE_LOCK_CO_VA = 0x0820B010
CONSOLE_UNLOCK_CF_VA = 0x0820B09C
SRAM_SET_REBOOT_MODE_VA = 0x082BDD5C
SYS_REBOOT_VA = 0x082BE0E4
CACHE_TEXT_UPDATE_VA = 0x092E2E40
CRC32_VA = 0x0905D4E0
VX_OPEN_VA = 0x0933F560
VX_UNLINK_VA = 0x0933F820
VX_CLOSE_VA = 0x0933F940
VX_RENAME_VA = 0x0933F9A0
VX_READ_VA = 0x0933FA40
VX_WRITE_VA = 0x0933FAA0
VX_IOCTL_VA = 0x0933FB00
VX_LSEEK_VA = 0x0933FB20
VX_TASK_DELAY_VA = 0x0936F580
DU_SET_DISP_DIM_VA = 0x080B66CC
DU_SET_PLANE_VIS_VA = 0x080B6774
DU_IS_PLANE_VIS_VA = 0x080B6808
DU_SET_PLANE_POS_VA = 0x080B6950
DU_SET_PLANE_WIN_VA = 0x080B6A4C
XGL_SWAP_LAYER_POS_VA = 0x080223AC

EXPECTED_APP_SIZE = 35_443_668

# SFL1 / SFR1 framed wire protocol constants
SFL1_MAGIC_BYTES = b"SFL1"
SFL1_MAGIC_U32 = 0x314C4653
SFR1_MAGIC_BYTES = b"SFR1"
SFR1_MAGIC_U32 = 0x31524653
PROMOTE_COMMIT_MAGIC = 0x434F4D54  # "COMT"
PROTOCOL_VERSION = 0x00010000
MAX_WRITE_CHUNK = 1024
MAX_READ_CHUNK = 65536
DEFAULT_DUMP_CHUNK = 16384
REQ_HDR_SIZE = 24
RESP_SIZE = 24

CMD_READY = 0
CMD_PROBE = 1
CMD_OPEN_TMP = 2
CMD_COPY_BASE = 3
CMD_WRITE_DATA = 4
CMD_CLOSE_AND_VERIFY_TMP = 5
CMD_PROMOTE = 6
CMD_QUIT = 7
CMD_READ_BASE = 8

PROBE_TARGET_BIN = 0
PROBE_TARGET_BAK = 1
PROBE_TARGET_TMP = 2

ERR_CRC = -2
ERR_LEN = -3
ERR_CMD = -4
ERR_ARG = -5

DEFAULT_STAGER_ASM = ROOT / "patches" / "app-serial-flasher.s"
DEFAULT_STAGER_BIN = (
    ROOT / "work" / "ghidra-exports" / "serial-flasher" / "app-serial-flasher.bin"
)
DEFAULT_STAGER_MAX_SIZE = 16128  # leaves [0x3F00..0x4000) for MRL1 inside 16 KiB alloc
DEFAULT_MINILOADER_ASM = ROOT / "patches" / "app-serial-miniloader.s"
DEFAULT_MINILOADER_BIN = (
    ROOT / "work" / "ghidra-exports" / "serial-flasher" / "app-serial-miniloader.bin"
)
DEFAULT_MINILOADER_MAX_SIZE = 256
MINILOADER_OFFSET_IN_ALLOC = 0x3F00
MINILOADER_READY_TOKEN = b"RDY1"
DEFAULT_TARGET_IMAGE = ROOT / "work" / "app-mfd-persistent-bundle" / "APP0001"
DEFAULT_STOCK_BASE = ROOT / "work" / "hdd1-root" / "X2J" / "APP" / "APP.BIN"
DEFAULT_LAST_FLASHED_CACHE = (
    ROOT / "work" / "serial-flasher" / "last-flashed-app.bin"
)
EXPECTED_STAGER_SIZE = 12628
EXPECTED_STAGER_SHA256 = (
    "229bb7d53da432569eaa1d59755759a9ce22a907e0dd9bbea7f56e6ec4af0770"
)
EXPECTED_MINILOADER_SIZE = 108
EXPECTED_MINILOADER_SHA256 = (
    "c8effc035cd6400b93d12692e9ff40346c5df2a5627a1b29571da07dbfe4d8e4"
)

STATUS_NAMES: dict[int, str] = {
    0: "OK",
    -1: "ERR_GUARD",
    -2: "ERR_CRC",
    -3: "ERR_LEN_OR_TRANSPORT",
    -4: "ERR_UNKNOWN_CMD",
    -5: "ERR_BAD_ARG",
    -10: "ERR_OPEN_TMP",
    -11: "ERR_OPEN_BIN",
    -12: "ERR_NOT_OPEN",
    -13: "ERR_SEEK",
    -14: "ERR_BASE_READ",
    -15: "ERR_TMP_WRITE",
    -16: "ERR_WRITE_ARG",
    -17: "ERR_WRITE_IO",
    -18: "ERR_VERIFY_IO",
    -19: "ERR_VERIFY_SIZE",
    -20: "ERR_VERIFY_CRC",
    -21: "ERR_VERIFY_EAC",
    -30: "ERR_PROMOTE_GATE",
    -31: "ERR_RENAME_TMP_TO_BAK",
    -32: "ERR_RENAME_BIN_TO_TMP",
    -33: "ERR_RENAME_BAK_TO_BIN_ROLLED_BACK",
    -34: "ERR_SYNC_BAK_APP_BIN_COMMITTED",
}


class SerialFlashError(RuntimeError):
    """Raised when staging, framing, verification, or flashing fails."""


@dataclass(frozen=True)
class Sfr1Response:
    cmd: int
    seq: int
    status: int
    val0: int
    val1: int


@dataclass(frozen=True)
class CopyOp:
    src_offset: int
    length: int


@dataclass(frozen=True)
class WriteOp:
    data: bytes


DeltaOp = CopyOp | WriteOp


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def crc32_u32(data: bytes, seed: int = 0) -> int:
    return zlib.crc32(data, seed) & 0xFFFFFFFF


def status_label(code: int) -> str:
    return STATUS_NAMES.get(code, f"ERR({code})")


# ---------------------------------------------------------------------------
# Stager assembly and loading
# ---------------------------------------------------------------------------


def _assemble_sh4_pic(
    asm_path: Path,
    out_path: Path,
    max_size: int,
) -> dict[str, Any]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_path = out_path.with_suffix(".raw.bin")
    lst_path = out_path.with_suffix(".lst")
    raw_path.unlink(missing_ok=True)
    lst_path.unlink(missing_ok=True)
    cmd = [
        str(ROOT / "tools" / "ghidra" / "headless-analyze.sh"),
        str(ROOT / "work" / "ghidra-projects"),
        "v36mfd-app",
        "-process",
        "APP.BIN",
        "-noanalysis",
        "-readOnly",
        "-scriptPath",
        str(ROOT / "tools" / "ghidra"),
        "-postScript",
        "AssembleSh4.java",
        str(asm_path),
        str(raw_path),
        "0x00000000",
        f"0x{max_size:08x}",
        "0000",
        str(lst_path),
    ]
    res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if res.returncode != 0 or not raw_path.exists():
        raise SerialFlashError(
            f"AssembleSh4 failed (rc={res.returncode}):\n"
            f"{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )
    used_match = re.search(r"V36_ASM status=PASS .* used=(\d+)", res.stdout)
    if used_match is None:
        raise SerialFlashError(
            f"AssembleSh4 did not report V36_ASM PASS:\n{res.stdout[-1000:]}"
        )
    # Compute exact high-water byte end from the listing (usedBytes excludes .align padding holes!).
    high_water = 0
    for line in lst_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)\s", line)
        if m:
            addr = int(m.group(1), 16)
            nbytes = len(m.group(2)) // 2
            if addr + nbytes > high_water:
                high_water = addr + nbytes
    used = int(used_match.group(1))
    code_len = (max(used, high_water) + 3) & ~3
    raw = raw_path.read_bytes()
    code = raw[:code_len]
    if len(code) == 0 or len(code) > max_size:
        raise SerialFlashError(f"Unexpected assembled size: {len(code)}")
    out_path.write_bytes(code)
    return {
        "asm_path": str(asm_path),
        "out_path": str(out_path),
        "size_bytes": len(code),
        "headroom_bytes": max_size - len(code),
        "sha256": sha256_bytes(code),
        "crc32": hex32(crc32_u32(code)),
    }


def assemble_serial_flasher(
    asm_path: Path = DEFAULT_STAGER_ASM,
    out_path: Path = DEFAULT_STAGER_BIN,
    miniloader_asm: Path = DEFAULT_MINILOADER_ASM,
    miniloader_out: Path = DEFAULT_MINILOADER_BIN,
) -> dict[str, Any]:
    """Assemble both SFL1 stager and MRL1 raw-binary micro-loader via Ghidra."""
    stager = _assemble_sh4_pic(asm_path, out_path, DEFAULT_STAGER_MAX_SIZE)
    miniloader = _assemble_sh4_pic(
        miniloader_asm, miniloader_out, DEFAULT_MINILOADER_MAX_SIZE
    )
    return {"stager": stager, "miniloader": miniloader}


def load_serial_flasher_blob(
    path: Path = DEFAULT_STAGER_BIN,
    *,
    auto_assemble: bool = True,
) -> bytes:
    if not path.is_file():
        if not auto_assemble:
            raise SerialFlashError(f"Missing assembled stager blob: {path}")
        assemble_serial_flasher(out_path=path)
    blob = path.read_bytes()
    if len(blob) == 0 or len(blob) % 4 != 0 or len(blob) > DEFAULT_STAGER_MAX_SIZE:
        raise SerialFlashError(f"Invalid stager blob size: {len(blob)}")
    return blob


def load_miniloader_blob(
    path: Path = DEFAULT_MINILOADER_BIN,
    *,
    auto_assemble: bool = True,
) -> bytes:
    if not path.is_file():
        if not auto_assemble:
            raise SerialFlashError(f"Missing assembled miniloader blob: {path}")
        assemble_serial_flasher(miniloader_out=path)
    blob = path.read_bytes()
    if len(blob) == 0 or len(blob) % 4 != 0 or len(blob) > DEFAULT_MINILOADER_MAX_SIZE:
        raise SerialFlashError(f"Invalid miniloader blob size: {len(blob)}")
    return blob


# ---------------------------------------------------------------------------
# Delta planner & offline verifier
# ---------------------------------------------------------------------------


def build_delta_ops(
    base_bytes: bytes,
    target_bytes: bytes,
    *,
    coalesce_gap: int = 512,
    max_write_chunk: int = MAX_WRITE_CHUNK,
) -> list[DeltaOp]:
    """Compute a deterministic CopyOp / WriteOp sequence transforming base -> target.

    Equal regions become CopyOp(src_offset, length) executed at full HDD speed on
    the head unit; differing spans (coalesced across tiny gaps <= coalesce_gap to
    minimize serial round-trips) become chunked WriteOp(data) frames.
    """
    if max_write_chunk <= 0 or max_write_chunk > MAX_WRITE_CHUNK:
        raise ValueError(f"max_write_chunk out of range: {max_write_chunk}")
    if coalesce_gap < 0:
        raise ValueError(f"coalesce_gap must be >= 0: {coalesce_gap}")

    n_base = len(base_bytes)
    n_target = len(target_bytes)
    common = min(n_base, n_target)

    # Fast 4 KiB block scan to find candidate differing spans quickly on 35 MiB images
    raw_spans: list[tuple[int, int]] = []
    block = 4096
    mv_base = memoryview(base_bytes)
    mv_target = memoryview(target_bytes)

    pos = 0
    while pos < common:
        end = min(common, pos + block)
        if mv_base[pos:end] == mv_target[pos:end]:
            pos = end
            continue
        # Refine inside differing block
        i = pos
        while i < end:
            if base_bytes[i] == target_bytes[i]:
                i += 1
                continue
            start = i
            while i < end and base_bytes[i] != target_bytes[i]:
                i += 1
            if raw_spans and start - raw_spans[-1][1] <= coalesce_gap:
                raw_spans[-1] = (raw_spans[-1][0], i)
            else:
                raw_spans.append((start, i))
        pos = end

    if n_target > common:
        if raw_spans and common - raw_spans[-1][1] <= coalesce_gap:
            raw_spans[-1] = (raw_spans[-1][0], n_target)
        else:
            raw_spans.append((common, n_target))

    ops: list[DeltaOp] = []
    cursor = 0
    for start, end in raw_spans:
        if start > cursor:
            ops.append(CopyOp(src_offset=cursor, length=start - cursor))
        off = start
        while off < end:
            step = min(max_write_chunk, end - off)
            ops.append(WriteOp(data=target_bytes[off : off + step]))
            off += step
        cursor = end
    if cursor < n_target:
        ops.append(CopyOp(src_offset=cursor, length=n_target - cursor))
    return ops


def build_full_write_ops(
    target_bytes: bytes,
    *,
    max_write_chunk: int = MAX_WRITE_CHUNK,
) -> list[WriteOp]:
    if max_write_chunk <= 0 or max_write_chunk > MAX_WRITE_CHUNK:
        raise ValueError(f"max_write_chunk out of range: {max_write_chunk}")
    ops: list[WriteOp] = []
    for off in range(0, len(target_bytes), max_write_chunk):
        ops.append(WriteOp(data=target_bytes[off : off + max_write_chunk]))
    return ops


def apply_delta_ops(base_bytes: bytes | None, ops: Sequence[DeltaOp]) -> bytes:
    """Reference host execution of CopyOp / WriteOp for pre-flight verification."""
    out = bytearray()
    for op in ops:
        if isinstance(op, CopyOp):
            if base_bytes is None:
                raise SerialFlashError("CopyOp requires base_bytes")
            if op.src_offset < 0 or op.src_offset + op.length > len(base_bytes):
                raise SerialFlashError(f"CopyOp out of bounds: {op}")
            out.extend(base_bytes[op.src_offset : op.src_offset + op.length])
        else:
            out.extend(op.data)
    return bytes(out)


def summarize_ops(ops: Sequence[DeltaOp]) -> dict[str, int]:
    copy_ops = sum(1 for o in ops if isinstance(o, CopyOp))
    copy_bytes = sum(o.length for o in ops if isinstance(o, CopyOp))
    write_ops = sum(1 for o in ops if isinstance(o, WriteOp))
    write_bytes = sum(len(o.data) for o in ops if isinstance(o, WriteOp))
    return {
        "total_ops": len(ops),
        "copy_ops": copy_ops,
        "copy_bytes": copy_bytes,
        "write_ops": write_ops,
        "write_bytes": write_bytes,
        "output_bytes": copy_bytes + write_bytes,
    }


# ---------------------------------------------------------------------------
# SFL1 / SFR1 binary wire framing
# ---------------------------------------------------------------------------


def encode_request(
    cmd: int,
    seq: int,
    arg0: int = 0,
    arg1: int = 0,
    payload: bytes = b"",
) -> bytes:
    if len(payload) > MAX_WRITE_CHUNK:
        raise SerialFlashError(f"Payload exceeds {MAX_WRITE_CHUNK} B: {len(payload)}")
    hdr_wo_crc = struct.pack(
        "<4sHHIII",
        SFL1_MAGIC_BYTES,
        cmd & 0xFFFF,
        seq & 0xFFFF,
        arg0 & 0xFFFFFFFF,
        arg1 & 0xFFFFFFFF,
        len(payload),
    )
    pkt_crc = crc32_u32(payload, crc32_u32(hdr_wo_crc, 0))
    return hdr_wo_crc + struct.pack("<I", pkt_crc) + payload


def decode_response(frame: bytes) -> Sfr1Response:
    if len(frame) != RESP_SIZE:
        raise SerialFlashError(f"Expected {RESP_SIZE}-byte SFR1 frame, got {len(frame)}")
    magic, cmd, seq, status, val0, val1, wire_crc = struct.unpack("<4sHHiIII", frame)
    if magic != SFR1_MAGIC_BYTES:
        raise SerialFlashError(f"Bad SFR1 magic: {magic!r}")
    calc_crc = crc32_u32(frame[:20], 0)
    if calc_crc != wire_crc:
        raise SerialFlashError(
            f"SFR1 CRC mismatch: calc={hex32(calc_crc)} wire={hex32(wire_crc)}"
        )
    return Sfr1Response(cmd=cmd, seq=seq, status=status, val0=val0, val1=val1)


class Sfl1Client:
    """Stop-and-wait binary protocol client speaking SFL1/SFR1 over ByteTransport."""

    def __init__(
        self,
        transport: ByteTransport,
        *,
        default_timeout: float = 30.0,
        max_crc_retries: int = 3,
    ) -> None:
        self._transport = transport
        self._default_timeout = default_timeout
        self._max_crc_retries = max_crc_retries
        self._seq = 0
        self._rx_buf = bytearray()

    def _read_exact(self, n: int, timeout_seconds: float) -> bytes:
        deadline = time.monotonic() + timeout_seconds
        while len(self._rx_buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise SerialFlashError(
                    f"Timed out waiting for {n} bytes from target (have {len(self._rx_buf)} B)"
                )
            chunk = self._transport.read(max(n - len(self._rx_buf), 256), min(0.25, rem))
            if chunk:
                self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def _read_sfr1(self, timeout_seconds: float) -> Sfr1Response:
        """Scan RX stream for a valid CRC-32-checked 24-byte SFR1 response frame."""
        deadline = time.monotonic() + timeout_seconds
        while True:
            idx = self._rx_buf.find(SFR1_MAGIC_BYTES)
            if idx >= 0:
                if idx > 0:
                    del self._rx_buf[:idx]
                if len(self._rx_buf) >= RESP_SIZE:
                    candidate = bytes(self._rx_buf[:RESP_SIZE])
                    try:
                        resp = decode_response(candidate)
                    except SerialFlashError:
                        del self._rx_buf[:1]
                        continue
                    del self._rx_buf[:RESP_SIZE]
                    return resp
            elif len(self._rx_buf) > 4096:
                del self._rx_buf[:-3]

            rem = deadline - time.monotonic()
            if rem <= 0:
                raise SerialFlashError(
                    f"Timed out waiting for SFR1 response (tail={bytes(self._rx_buf[-64:])!r})"
                )
            chunk = self._transport.read(1024, min(0.2, rem))
            if chunk:
                self._rx_buf.extend(chunk)

    def wait_ready(self, timeout_seconds: float = 10.0) -> Sfr1Response:
        """Wait for exact 24-byte SFR1 READY frame (skipping command echo)."""
        resp = self._read_sfr1(timeout_seconds)
        if resp.cmd != CMD_READY or resp.status != 0:
            raise SerialFlashError(f"Unexpected READY banner: {resp}")
        return resp

    def request(
        self,
        cmd: int,
        arg0: int = 0,
        arg1: int = 0,
        payload: bytes = b"",
        *,
        timeout_seconds: float | None = None,
        allow_error: bool = False,
    ) -> Sfr1Response:
        timeout = self._default_timeout if timeout_seconds is None else timeout_seconds
        self._seq = (self._seq + 1) & 0xFFFF
        seq = self._seq
        pkt = encode_request(cmd, seq, arg0, arg1, payload)

        for attempt in range(self._max_crc_retries + 1):
            self._transport.write(pkt)
            resp = self._read_sfr1(timeout)
            if resp.cmd != cmd or resp.seq != seq:
                raise SerialFlashError(
                    f"Response mismatch: expected (cmd={cmd}, seq={seq}), got {resp}"
                )
            if resp.status == ERR_CRC and attempt < self._max_crc_retries:
                continue
            if resp.status != 0 and not allow_error:
                raise SerialFlashError(
                    f"Target returned {status_label(resp.status)} ({resp.status}) "
                    f"for cmd={cmd} seq={seq} val0={hex32(resp.val0)} val1={hex32(resp.val1)}"
                )
            return resp
        raise SerialFlashError(f"Exceeded CRC retries for cmd={cmd} seq={seq}")

    def probe(self, target: int = PROBE_TARGET_BIN, *, timeout_seconds: float = 90.0) -> tuple[int, int]:
        resp = self.request(CMD_PROBE, target, 0, timeout_seconds=timeout_seconds)
        return resp.val0, resp.val1

    def open_tmp(self, *, use_base_copy: bool, total_size: int = 0) -> tuple[int, int]:
        resp = self.request(
            CMD_OPEN_TMP, 1 if use_base_copy else 0, total_size, timeout_seconds=15.0
        )
        return resp.val0, resp.val1

    def copy_base(self, src_offset: int, length: int, *, timeout_seconds: float = 120.0) -> Sfr1Response:
        return self.request(CMD_COPY_BASE, src_offset, length, timeout_seconds=timeout_seconds)

    def write_data(self, chunk: bytes, *, timeout_seconds: float = 15.0) -> Sfr1Response:
        return self.request(CMD_WRITE_DATA, 0, 0, chunk, timeout_seconds=timeout_seconds)

    def close_and_verify_tmp(
        self, expected_size: int, expected_crc: int, *, timeout_seconds: float = 120.0
    ) -> Sfr1Response:
        return self.request(
            CMD_CLOSE_AND_VERIFY_TMP,
            expected_size,
            expected_crc,
            timeout_seconds=timeout_seconds,
        )

    def promote(self, expected_crc: int, *, timeout_seconds: float = 120.0) -> Sfr1Response:
        return self.request(
            CMD_PROMOTE,
            expected_crc,
            PROMOTE_COMMIT_MAGIC,
            timeout_seconds=timeout_seconds,
        )

    def quit(self, *, keep_ui: bool = False, timeout_seconds: float = 10.0) -> Sfr1Response:
        return self.request(CMD_QUIT, 1 if keep_ui else 0, 0, timeout_seconds=timeout_seconds)

    def read_base(
        self,
        offset: int,
        length: int,
        *,
        timeout_seconds: float = 15.0,
    ) -> bytes:
        """Read up to ``length`` (1..65536) bytes from live APP.BIN with CRC-32 check."""
        if not (1 <= length <= MAX_READ_CHUNK):
            raise SerialFlashError(
                f"read_base length {length} outside [1, {MAX_READ_CHUNK}]"
            )
        for attempt in range(self._max_crc_retries + 1):
            resp = self.request(
                CMD_READ_BASE,
                offset,
                length,
                timeout_seconds=timeout_seconds,
            )
            actual = resp.val0
            if actual > length:
                raise SerialFlashError(
                    f"Target returned read_base length {actual} > requested {length}"
                )
            if actual == 0:
                return b""
            data = self._read_exact(actual, timeout_seconds)
            if crc32_u32(data) == resp.val1:
                return data
            if attempt >= self._max_crc_retries:
                raise SerialFlashError(
                    f"read_base CRC mismatch at offset {hex32(offset)}: "
                    f"got {hex32(crc32_u32(data))}, expected {hex32(resp.val1)}"
                )
        raise SerialFlashError(f"Exceeded CRC retries in read_base at {hex32(offset)}")

    def drain_buffered(self) -> bytes:
        out = bytes(self._rx_buf)
        self._rx_buf.clear()
        return out


# ---------------------------------------------------------------------------
# xanavi> console RAM staging (OSM_Malloc -> m -> CRC-32 -> cacheTextUpdate -> call)
# ---------------------------------------------------------------------------


def find_default_device() -> str:
    return find_default_08it_device(SerialFlashError)


def _read_until(
    transport: ByteTransport,
    predicate: Callable[[bytes], bool],
    *,
    timeout_seconds: float = 10.0,
    seed: bytes = b"",
) -> bytes:
    buf = bytearray(seed)
    deadline = time.monotonic() + timeout_seconds
    while True:
        if predicate(bytes(buf)):
            return bytes(buf)
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise SerialFlashError(
                f"Timed out waiting for console prompt (got {len(buf)} B, tail={bytes(buf[-80:])!r})"
            )
        chunk = transport.read(4096, min(0.15, rem))
        if chunk:
            buf.extend(chunk)


def _sync_root_prompt(transport: ByteTransport, timeout_seconds: float = 5.0) -> None:
    # Drain any stale buffered bytes first (including freshly opened CDC startup banner)
    while transport.read(4096, 0.1):
        pass
    transport.write(b"\r")
    _read_until(transport, lambda b: b"xanavi>" in b[-64:], timeout_seconds=timeout_seconds)
    while transport.read(4096, 0.05):
        pass


def _call_u32(
    transport: ByteTransport,
    func_va: int,
    *args: int,
    timeout_seconds: float = 10.0,
) -> int:
    arg_str = ",".join(hex32(a) if a > 0xFFFF else str(a) for a in args)
    cmd = f"call {hex32(func_va)}" + (f",{arg_str}" if arg_str else "")
    transport.write((cmd + "\r").encode("ascii"))
    raw = _read_until(
        transport,
        lambda b: b"value =" in b and b"xanavi>" in b[-64:],
        timeout_seconds=timeout_seconds,
    )
    return parse_call_result(raw)


def _upload_blob_via_m(
    transport: ByteTransport,
    dest_va: int,
    blob: bytes,
    *,
    progress_cb: Callable[[int, int], None] | None = None,
) -> None:
    """Write 4-byte-aligned blob to RAM via lockstep interactive `m <addr>,4`."""
    if len(blob) % 4 != 0:
        raise SerialFlashError("Blob length must be divisible by 4")
    word_count = len(blob) // 4
    words = struct.unpack(f"<{word_count}I", blob)

    transport.write(f"m {hex32(dest_va)},4\r".encode("ascii"))
    prompt_re = re.compile(rb"[0-9a-f]{8}:  [0-9a-f]{8}-\s*$")
    raw = _read_until(transport, lambda b: bool(prompt_re.search(b[-48:])), timeout_seconds=5.0)
    parse_memory_prompt(raw, dest_va, 4)

    for idx, word in enumerate(words):
        next_addr = dest_va + (idx + 1) * 4
        transport.write(f"{word:08x}\r".encode("ascii"))
        raw = _read_until(transport, lambda b: bool(prompt_re.search(b[-48:])), timeout_seconds=5.0)
        parse_memory_prompt(raw, next_addr, 4)
        if progress_cb and ((idx + 1) % 64 == 0 or idx + 1 == word_count):
            progress_cb(idx + 1, word_count)

    transport.write(b"q\r")
    _read_until(transport, lambda b: b"xanavi>" in b[-64:], timeout_seconds=5.0)


def _upload_blob_via_miniloader(
    transport: ByteTransport,
    mini_va: int,
    dest_va: int,
    blob: bytes,
) -> None:
    """Stream arbitrary blob into RAM at full USB 2.0 HS binary speed via MRL1."""
    offset = 0
    while offset < len(blob):
        chunk = blob[offset : offset + MAX_WRITE_CHUNK]
        cmd = f"call {hex32(mini_va)},{hex32(dest_va + offset)},{len(chunk)}\r"
        transport.write(cmd.encode("ascii"))
        # Wait until target emits exact 4-byte "RDY1" (after switching to OPT_RAW)
        buf = bytearray()
        deadline = time.monotonic() + 5.0
        while True:
            idx = buf.find(MINILOADER_READY_TOKEN)
            if idx >= 0:
                leftover = bytes(buf[idx + len(MINILOADER_READY_TOKEN) :])
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise SerialFlashError(
                    f"Timed out waiting for MRL1 RDY1 at offset {offset} (tail={bytes(buf[-64:])!r})"
                )
            got = transport.read(1024, min(0.15, rem))
            if got:
                buf.extend(got)

        transport.write(chunk)
        raw = _read_until(
            transport,
            lambda b: b"xanavi>" in b[-64:],
            timeout_seconds=10.0,
            seed=leftover,
        )
        rc = parse_call_result(b"\n" + raw)
        if rc != 0:
            raise SerialFlashError(
                f"MRL1 failed at offset {offset} (len={len(chunk)}): remaining={rc}"
            )
        offset += len(chunk)


def stage_and_enter_sfl1(
    transport: ByteTransport,
    stager_blob: bytes,
    *,
    miniloader_blob: bytes | None = None,
    progress_cb: Callable[[int, int], None] | None = None,
) -> tuple[int, Sfl1Client, Sfr1Response]:
    """Allocate 8 KiB RAM, fast-upload & CRC-verify SFL1 stager, sync I-cache, enter session."""
    if len(stager_blob) > MINILOADER_OFFSET_IN_ALLOC:
        raise SerialFlashError(
            f"Stager size {len(stager_blob)} exceeds MRL1 offset {MINILOADER_OFFSET_IN_ALLOC}"
        )
    _sync_root_prompt(transport)
    alloc_size = 0x4000
    alloc_va = _call_u32(transport, OSM_MALLOC_VA, alloc_size)
    if alloc_va == 0 or (alloc_va & 3) != 0:
        raise SerialFlashError(f"OSM_Malloc({alloc_size}) failed: {hex32(alloc_va)}")

    try:
        mini = (
            miniloader_blob
            if miniloader_blob is not None
            else load_miniloader_blob(auto_assemble=True)
        )
        if mini:
            mini_va = alloc_va + MINILOADER_OFFSET_IN_ALLOC
            _upload_blob_via_m(transport, mini_va, mini, progress_cb=progress_cb)
            mini_hw_crc = _call_u32(transport, CRC32_VA, 0, mini_va, len(mini))
            mini_exp_crc = crc32_u32(mini)
            if mini_hw_crc != mini_exp_crc:
                raise SerialFlashError(
                    f"Miniloader RAM CRC mismatch at {hex32(mini_va)}: "
                    f"hw={hex32(mini_hw_crc)} expected={hex32(mini_exp_crc)}"
                )
            sync_mini = _call_u32(transport, CACHE_TEXT_UPDATE_VA, mini_va, len(mini))
            if sync_mini != 0:
                raise SerialFlashError(f"cacheTextUpdate(MRL1) failed: {sync_mini}")
            _upload_blob_via_miniloader(transport, mini_va, alloc_va, stager_blob)
        else:
            _upload_blob_via_m(transport, alloc_va, stager_blob, progress_cb=progress_cb)

        hw_crc = _call_u32(transport, CRC32_VA, 0, alloc_va, len(stager_blob))
        exp_crc = crc32_u32(stager_blob)
        if hw_crc != exp_crc:
            raise SerialFlashError(
                f"Stager RAM CRC mismatch at {hex32(alloc_va)}: "
                f"hw={hex32(hw_crc)} expected={hex32(exp_crc)}"
            )
        sync_rc = _call_u32(transport, CACHE_TEXT_UPDATE_VA, alloc_va, len(stager_blob))
        if sync_rc != 0:
            raise SerialFlashError(f"cacheTextUpdate failed: {sync_rc}")

        client = Sfl1Client(transport)
        cmd = f"call {hex32(alloc_va)},{hex32(SFL1_MAGIC_U32)},{hex32(alloc_va)}\r"
        transport.write(cmd.encode("ascii"))
        ready = client.wait_ready(timeout_seconds=10.0)
        return alloc_va, client, ready
    except Exception:
        # Best-effort free if we haven't entered raw mode yet
        try:
            _sync_root_prompt(transport, timeout_seconds=2.0)
            _call_u32(transport, OSM_FREE_VA, alloc_va, timeout_seconds=2.0)
        except Exception:
            pass
        raise


def exit_and_free_sfl1(
    transport: ByteTransport,
    client: Sfl1Client,
    alloc_va: int,
    *,
    keep_ui: bool = False,
) -> int:
    """Cleanly terminate SFL1 session, return to xanavi>, and OSM_Free stager buffer."""
    client.quit(keep_ui=keep_ui)
    leftover = client.drain_buffered()
    raw = _read_until(
        transport,
        lambda b: b"xanavi>" in b[-64:],
        timeout_seconds=10.0,
        seed=leftover,
    )
    rc = parse_call_result(b"\n" + raw)
    _call_u32(transport, OSM_FREE_VA, alloc_va)
    return rc


# ---------------------------------------------------------------------------
# High-level flash orchestration
# ---------------------------------------------------------------------------


def validate_target_app_image(
    data: bytes,
    *,
    allow_any_size: bool = False,
) -> dict[str, Any]:
    if not allow_any_size and len(data) != EXPECTED_APP_SIZE:
        raise SerialFlashError(
            f"Target image size {len(data)} != expected {EXPECTED_APP_SIZE} "
            f"(pass --allow-any-size to override)"
        )
    if len(data) < 8 or len(data) % 4 != 0:
        raise SerialFlashError(f"Target image length {len(data)} must be >= 8 and divisible by 4")
    chk = trailing_checksum_observation(data)
    if not chk["valid_as_complete_descriptor_region"]:
        raise SerialFlashError(f"Target image trailing checksum is INVALID: {chk}")
    return {
        "size_bytes": len(data),
        "crc32": crc32_u32(data),
        "sha256": sha256_bytes(data),
        "trailing_checksum": chk,
    }


def select_matching_base(
    live_size: int,
    live_crc: int,
    candidates: Sequence[Path],
) -> tuple[Path, bytes] | None:
    seen: set[Path] = set()
    for path in candidates:
        resolved = path.resolve()
        if resolved in seen or not resolved.is_file():
            continue
        seen.add(resolved)
        if resolved.stat().st_size != live_size:
            continue
        data = resolved.read_bytes()
        if crc32_u32(data) == live_crc:
            return resolved, data
    return None


def execute_flash_session(
    client: Sfl1Client,
    target_bytes: bytes,
    *,
    base_candidates: Sequence[Path] = (),
    stage_only: bool = False,
    force_full: bool = False,
    force_if_same: bool = False,
    delta_only: bool = False,
    coalesce_gap: int = 512,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Execute probe -> (delta or full) stage -> disk read-back verify -> optional promote."""
    target_crc = crc32_u32(target_bytes)
    target_size = len(target_bytes)

    t0 = time.monotonic()
    live_size, live_crc = client.probe(PROBE_TARGET_BIN)
    t_probe = time.monotonic() - t0
    log(
        f"[probe] /dev1/X2J/APP/APP.BIN: {live_size:,} B, CRC-32 {hex32(live_crc)} ({t_probe:.2f}s)"
    )

    if live_size == target_size and live_crc == target_crc and not force_if_same:
        log("[skip] Live APP.BIN already matches target CRC-32; nothing to write.")
        return {
            "action": "already_up_to_date",
            "live_size": live_size,
            "live_crc32": hex32(live_crc),
            "promoted": False,
        }

    matched_base: tuple[Path, bytes] | None = None
    if not force_full:
        matched_base = select_matching_base(live_size, live_crc, base_candidates)

    if matched_base is not None:
        base_path, base_bytes = matched_base
        ops: Sequence[DeltaOp] = build_delta_ops(
            base_bytes, target_bytes, coalesce_gap=coalesce_gap
        )
        # Pre-flight verify delta plan in memory before touching target HDD
        rebuilt = apply_delta_ops(base_bytes, ops)
        if rebuilt != target_bytes:
            raise SerialFlashError("Internal error: delta plan did not reconstruct target image")
        mode = "delta"
        summary = summarize_ops(ops)
        log(
            f"[plan] Delta from {base_path.name}: "
            f"{summary['copy_bytes']:,} B HDD copy ({summary['copy_ops']} ops) + "
            f"{summary['write_bytes']:,} B serial write ({summary['write_ops']} ops)"
        )
    else:
        if delta_only:
            raise SerialFlashError(
                f"No local base image matched live APP.BIN ({live_size} B, {hex32(live_crc)}) "
                "and --delta-only was set"
            )
        ops = build_full_write_ops(target_bytes)
        mode = "full"
        summary = summarize_ops(ops)
        log(
            f"[plan] Full upload (no local base matched {hex32(live_crc)}): "
            f"{summary['write_bytes']:,} B ({summary['write_ops']} ops)"
        )

    t_xfer_start = time.monotonic()
    client.open_tmp(use_base_copy=(mode == "delta"), total_size=target_size)

    bytes_done = 0
    last_log = t_xfer_start
    for idx, op in enumerate(ops):
        if isinstance(op, CopyOp):
            client.copy_base(op.src_offset, op.length)
            bytes_done += op.length
        else:
            client.write_data(op.data)
            bytes_done += len(op.data)
        now = time.monotonic()
        if now - last_log >= 1.5 or idx + 1 == len(ops):
            pct = 100.0 * bytes_done / max(1, target_size)
            log(f"  [stage] {bytes_done:,} / {target_size:,} B ({pct:.1f}%) [{idx + 1}/{len(ops)} ops]")
            last_log = now
    t_xfer = time.monotonic() - t_xfer_start

    t_ver_start = time.monotonic()
    ver = client.close_and_verify_tmp(target_size, target_crc)
    t_ver = time.monotonic() - t_ver_start
    log(
        f"[verify] APP.TMP read-back PASS: CRC-32 {hex32(ver.val0)}, "
        f"EAC validation {hex32(ver.val1)} ({t_ver:.2f}s)"
    )

    promoted = False
    t_prom = 0.0
    if not stage_only:
        t_prom_start = time.monotonic()
        pr = client.promote(target_crc)
        t_prom = time.monotonic() - t_prom_start
        promoted = True
        log(
            f"[promote] Atomic commit + APP.BAK sync PASS: steps={pr.val0}, "
            f"CRC-32 {hex32(pr.val1)} ({t_prom:.2f}s)"
        )
    else:
        log("[stage-only] Skipping promote; verified image left at /dev1/X2J/APP/APP.TMP.")

    return {
        "action": "flashed" if promoted else "staged_only",
        "mode": mode,
        "base_path": str(matched_base[0]) if matched_base else None,
        "summary": summary,
        "live_before": {"size": live_size, "crc32": hex32(live_crc)},
        "target": {"size": target_size, "crc32": hex32(target_crc)},
        "promoted": promoted,
        "timings_s": {
            "probe": round(t_probe, 3),
            "stage": round(t_xfer, 3),
            "verify": round(t_ver, 3),
            "promote": round(t_prom, 3),
            "total": round(time.monotonic() - t0, 3),
        },
    }


# ---------------------------------------------------------------------------
# Live QEMU SH7751R verification of the exact assembled SH-4 binary
# ---------------------------------------------------------------------------


def _make_valid_eac_image(body: bytes) -> bytes:
    """Append the 4-byte trailing end-around-carry word so validation_value == 0."""
    if len(body) < 4 or len(body) % 4 != 0:
        raise ValueError("body length must be >= 4 and divisible by 4")
    total = 0
    for (w,) in struct.iter_unpack("<I", body):
        nxt = (total + w) & 0xFFFFFFFF
        carry = 1 if nxt < total else 0
        total = (nxt + carry) & 0xFFFFFFFF
    trailer = (-total) & 0xFFFFFFFF
    out = body + struct.pack("<I", trailer)
    chk = trailing_checksum_observation(out)
    assert chk["valid_as_complete_descriptor_region"], chk
    return out


def verify_serial_flasher_in_qemu(
    stager_blob: bytes | None = None,
    *,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    """Execute the exact assembled SFL1 SH-4 stager under live QEMU SH7751R.

    Exercises:
      1. Guard rejections (bad magic, zero self_base) & OSM_Malloc failure.
      2. Full delta session with stray CR/LF resync, CRC error + retry, ERR_LEN,
         ERR_CMD, CMD_PROBE, CMD_OPEN_TMP, CMD_COPY_BASE (including seeks),
         CMD_WRITE_DATA, CMD_CLOSE_AND_VERIFY_TMP (cross-64KiB EAC + CRC-32),
         CMD_PROMOTE (all 6 atomic steps + APP.BAK sync), and CMD_QUIT (restoring
         OPT_TERMINAL=0x7f and OSM_Free).
      3. Verification failures (bad size, bad CRC, bad EAC) and PROMOTE gate denial.
      4. Step-4 rename failure automatic rollback (restoring APP.TMP -> APP.BIN).
    """
    from tools.qemu_sh4_execution import (
        REGISTER_PC,
        RETURN_SENTINEL,
        AbiHooks,
        QemuProcess,
        require_registers_preserved,
        run_with_hooks,
        seed_registers,
    )

    blob = stager_blob if stager_blob is not None else load_serial_flasher_blob()
    stager_va = 0x0E100000
    heap_base = 0x0E120000

    class MockVxWorksEnv(AbiHooks):
        def __init__(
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
            self._heap_cursor = heap_base

            self._handlers = {
                OSM_MALLOC_VA: self._h_malloc,
                OSM_FREE_VA: self._h_free,
                CONSOLE_LOCK_CO_VA: self._h_co,
                CONSOLE_UNLOCK_CF_VA: self._h_cf,
                VX_TASK_DELAY_VA: self._h_delay,
                VX_IOCTL_VA: self._h_ioctl,
                VX_OPEN_VA: self._h_open,
                VX_CLOSE_VA: self._h_close,
                VX_READ_VA: self._h_read,
                VX_WRITE_VA: self._h_write,
                VX_LSEEK_VA: self._h_lseek,
                VX_UNLINK_VA: self._h_unlink,
                VX_RENAME_VA: self._h_rename,
                CRC32_VA: self._h_crc32,
                DU_SET_DISP_DIM_VA: self._h_du_dim,
                DU_IS_PLANE_VIS_VA: self._h_du_isv,
                DU_SET_PLANE_POS_VA: self._h_du_pos,
                DU_SET_PLANE_WIN_VA: self._h_du_win,
                DU_SET_PLANE_VIS_VA: self._h_du_vis,
                XGL_SWAP_LAYER_POS_VA: self._h_xgl_swap,
                CACHE_TEXT_UPDATE_VA: self._h_csync,
            }

        @staticmethod
        def _read_cstr(rem: Any, ptr: int) -> str:
            raw = rem.read_memory(ptr, 128)
            nul = raw.find(b"\x00")
            return (raw[:nul] if nul >= 0 else raw).decode("ascii")

        def _h_malloc(self, rem: Any, regs: list[int]) -> int:
            size = regs[4]
            if self.malloc_fail:
                return 0
            ptr = self._heap_cursor
            self._heap_cursor = (ptr + size + 0xFF) & ~0xFF
            self.allocs[ptr] = size
            return ptr

        def _h_free(self, rem: Any, regs: list[int]) -> int:
            self.freed.append(regs[4])
            return 0

        def _h_co(self, rem: Any, regs: list[int]) -> int:
            self.co_calls.append(regs[4])
            return 0

        def _h_cf(self, rem: Any, regs: list[int]) -> int:
            self.cf_calls += 1
            return 0

        def _h_delay(self, rem: Any, regs: list[int]) -> int:
            # Must happen BEFORE OPT_TERMINAL (0x7f) is restored so TX drains raw
            assert self.ioctls == [(0, 3, 0)], f"taskDelay order wrong: {self.ioctls}"
            self.delays.append(regs[4])
            return 0

        def _h_ioctl(self, rem: Any, regs: list[int]) -> int:
            self.ioctls.append((regs[4], regs[5], regs[6]))
            return 0

        def _h_open(self, rem: Any, regs: list[int]) -> int:
            path = self._read_cstr(rem, regs[4])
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

        def _h_close(self, rem: Any, regs: list[int]) -> int:
            fd = regs[4]
            if fd in self.open_fds:
                del self.open_fds[fd]
                return 0
            return 0xFFFFFFFF

        def _h_read(self, rem: Any, regs: list[int]) -> int:
            fd, buf, count = regs[4], regs[5], regs[6]
            if fd == 0:
                if not self.rx:
                    return 0
                n = min(count, len(self.rx), self.max_tty_read_chunk)
                chunk = bytes(self.rx[:n])
                del self.rx[:n]
                rem.write_memory(buf, chunk)
                return n
            info = self.open_fds.get(fd)
            if info is None:
                return 0xFFFFFFFF
            data = self.files[info["path"]]
            pos = info["pos"]
            if pos >= len(data):
                return 0
            # Deliberately split large file reads to test fill loops
            n = min(count, len(data) - pos, 32768)
            rem.write_memory(buf, bytes(data[pos : pos + n]))
            info["pos"] = pos + n
            return n

        def _h_write(self, rem: Any, regs: list[int]) -> int:
            fd, buf, count = regs[4], regs[5], regs[6]
            chunk = rem.read_memory(buf, count)
            if fd == 1:
                self.tx.extend(chunk)
                return len(chunk)
            info = self.open_fds.get(fd)
            if info is None:
                return 0xFFFFFFFF
            self.files[info["path"]].extend(chunk)
            info["pos"] += len(chunk)
            return len(chunk)

        def _h_lseek(self, rem: Any, regs: list[int]) -> int:
            fd, offset, whence = regs[4], regs[5], regs[6]
            info = self.open_fds.get(fd)
            if info is None or whence != 0:
                return 0xFFFFFFFF
            info["pos"] = offset
            return offset

        def _h_unlink(self, rem: Any, regs: list[int]) -> int:
            path = self._read_cstr(rem, regs[4])
            self.unlink_log.append(path)
            if path in self.files:
                del self.files[path]
                return 0
            return 0xFFFFFFFF

        def _h_rename(self, rem: Any, regs: list[int]) -> int:
            old = self._read_cstr(rem, regs[4])
            new = self._read_cstr(rem, regs[5])
            self.rename_log.append((old, new))
            if self.fail_rename_pair == (old, new):
                return 0xFFFFFFFF
            if old not in self.files:
                return 0xFFFFFFFF
            self.files[new] = self.files.pop(old)
            return 0

        def _h_crc32(self, rem: Any, regs: list[int]) -> int:
            seed, buf, length = regs[4], regs[5], regs[6]
            data = rem.read_memory(buf, length)
            return crc32_u32(data, seed)

        def _h_du_isv(self, rem: Any, regs: list[int]) -> int:
            self.du_calls.append(("isv", (regs[4],)))
            return 0

        def _h_du_dim(self, rem: Any, regs: list[int]) -> int:
            sp = regs[15]
            buf1, buf2, stride_w, height = struct.unpack("<4I", rem.read_memory(sp, 16))
            self.du_calls.append(
                ("dim", (regs[4], regs[5], regs[6], regs[7], buf1, buf2, stride_w, height))
            )
            return 0xFFFFFFFF if self.du_fail_dim else 0

        def _h_du_pos(self, rem: Any, regs: list[int]) -> int:
            self.du_calls.append(("pos", (regs[4], regs[5], regs[6])))
            return 0

        def _h_du_win(self, rem: Any, regs: list[int]) -> int:
            win_h = struct.unpack("<I", rem.read_memory(regs[15], 4))[0]
            self.du_calls.append(("win", (regs[4], regs[5], regs[6], regs[7], win_h)))
            return 0

        def _h_du_vis(self, rem: Any, regs: list[int]) -> int:
            self.du_calls.append(("vis", (regs[4], regs[5])))
            return 0

        def _h_xgl_swap(self, rem: Any, regs: list[int]) -> int:
            self.du_calls.append(("swap", (regs[4], regs[5])))
            return 0

        def _h_csync(self, rem: Any, regs: list[int]) -> int:
            addr, length = regs[4], regs[5]
            self.csync_calls.append((addr, length))
            if self.capture_fb and length in (0xBB800, 0x70800):
                fb_base = addr if length == 0xBB800 else addr - 112 * 800 * 2
                # Sample the progress-bar mid row (y=244) in 1 GDB packet (1,600 B)
                bar_row = rem.read_memory(fb_base + 244 * 800 * 2, 800 * 2)
                self.fb_snapshots.append(bar_row)
            return 0

        def dispatch(self, rem: Any, regs: list[int]) -> None:
            pc = regs[REGISTER_PC]
            fn = self._handlers.get(pc)
            if fn is None:
                raise RuntimeError(f"Unhandled hook PC {hex32(pc)}")
            ret = fn(rem, regs) & 0xFFFFFFFF
            self.finish_dispatch(rem, regs, ret, {"service": hex32(pc)})

    def parse_all_tx(tx: bytes) -> list[Sfr1Response]:
        assert len(tx) % RESP_SIZE == 0, f"Unaligned TX length {len(tx)}"
        return [
            decode_response(tx[i : i + RESP_SIZE])
            for i in range(0, len(tx), RESP_SIZE)
        ]

    # Build synthetic cross-64KiB base & target images (70,000 B > 65,536 B!)
    base_body = bytes(((i * 37 + 11) & 0xFF) for i in range(69996))
    base_img = _make_valid_eac_image(base_body)
    target_body = bytearray(base_body)
    target_body[100:140] = b"V36MFD_DELTA_SPAN_ONE___________________"
    target_body[66000:67200] = bytes(((i * 13 + 7) & 0xFF) for i in range(1200))
    target_img = _make_valid_eac_image(bytes(target_body))
    assert len(base_img) == 70000 and len(target_img) == 70000

    results: dict[str, Any] = {}

    with QemuProcess(qemu_executable) as (rem, _supported):
        rem.write_memory(stager_va, blob)
        rem.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        rem.insert_breakpoint(RETURN_SENTINEL)
        for va in (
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
        ):
            rem.write_memory(va, b"\x09\x00\x09\x00")
            rem.insert_breakpoint(va)

        # Scenario 1: Bad magic / zero base / malloc failure
        for name, r4, r5, mfail, exp_r0 in [
            ("bad_magic", 0xDEADBEEF, stager_va, False, 0xFFFFFFFF),
            ("zero_base", SFL1_MAGIC_U32, 0, False, 0xFFFFFFFF),
            ("malloc_fail", SFL1_MAGIC_U32, stager_va, True, 0xFFFFFFFE),
        ]:
            env = MockVxWorksEnv(files={}, rx_stream=b"", malloc_fail=mfail)
            seed_registers(rem, pc=stager_va, arguments={4: r4, 5: r5})
            _stop, regs = run_with_hooks(rem, env, name)
            require_registers_preserved(regs, special=False, scenario=name)
            assert regs[0] == exp_r0, f"{name}: r0={hex32(regs[0])} != {hex32(exp_r0)}"
            assert env.ioctls == [], f"{name}: unexpected ioctls {env.ioctls}"
            results[name] = "PASS"

        # Scenario 2: Complete delta session + error recovery + atomic promote
        ops = build_delta_ops(base_img, target_img, coalesce_gap=64)
        assert apply_delta_ops(base_img, ops) == target_img
        stream = bytearray()
        # Inject stray CR/LF + partial magic before first packet
        stream.extend(b"\r\nSFSFL")
        seq = 0

        def push(cmd: int, arg0: int = 0, arg1: int = 0, payload: bytes = b"") -> int:
            nonlocal seq
            seq += 1
            stream.extend(encode_request(cmd, seq, arg0, arg1, payload))
            return seq

        # 2a. PROBE APP.BIN
        s_probe = push(CMD_PROBE, PROBE_TARGET_BIN)
        # 2b. Corrupt CRC packet -> expect ERR_CRC (-2)
        seq += 1
        bad_pkt = bytearray(encode_request(CMD_PROBE, seq, PROBE_TARGET_BIN))
        bad_pkt[20] ^= 0xFF
        stream.extend(bad_pkt)
        s_bad_crc = seq
        # 2c. Oversized length packet -> expect ERR_LEN (-3)
        seq += 1
        hdr_oversize = struct.pack("<4sHHIII", SFL1_MAGIC_BYTES, CMD_WRITE_DATA, seq, 0, 0, 2048)
        stream.extend(hdr_oversize + struct.pack("<I", crc32_u32(hdr_oversize)))
        s_bad_len = seq
        # 2d. Unknown command -> expect ERR_CMD (-4)
        s_bad_cmd = push(99, 0, 0)
        # 2e. Premature PROMOTE before verify -> expect ERR_PROMOTE_GATE (-30)
        s_premature_promote = push(CMD_PROMOTE, crc32_u32(target_img), PROMOTE_COMMIT_MAGIC)
        # 2f. OPEN_TMP (delta mode, arg1 = total_size) + delta ops
        s_open = push(CMD_OPEN_TMP, 1, len(target_img))
        op_seqs: list[int] = []
        for op in ops:
            if isinstance(op, CopyOp):
                op_seqs.append(push(CMD_COPY_BASE, op.src_offset, op.length))
            else:
                op_seqs.append(push(CMD_WRITE_DATA, 0, 0, op.data))
        # 2g. CLOSE_AND_VERIFY_TMP (wrong CRC first -> -20, then exact -> 0)
        s_bad_ver = push(CMD_CLOSE_AND_VERIFY_TMP, len(target_img), crc32_u32(target_img) ^ 1)
        s_ok_ver = push(CMD_CLOSE_AND_VERIFY_TMP, len(target_img), crc32_u32(target_img))
        # 2h. PROMOTE -> 0
        s_promote = push(CMD_PROMOTE, crc32_u32(target_img), PROMOTE_COMMIT_MAGIC)
        # 2i. Second PROMOTE (replay must fail gate -30!)
        s_replay_promote = push(CMD_PROMOTE, crc32_u32(target_img), PROMOTE_COMMIT_MAGIC)
        # 2j. QUIT -> 0
        s_quit = push(CMD_QUIT, 0, 0)

        env2 = MockVxWorksEnv(
            files={
                "/dev1/X2J/APP/APP.BIN": base_img,
                "/dev1/X2J/APP/APP.BAK": base_img,
            },
            rx_stream=bytes(stream),
            capture_fb=True,
        )
        seed_registers(rem, pc=stager_va, arguments={4: SFL1_MAGIC_U32, 5: stager_va})
        _stop, regs = run_with_hooks(rem, env2, "delta_full_session")
        require_registers_preserved(regs, special=False, scenario="delta_full_session")
        assert regs[0] == 0, f"Expected r0=0, got {hex32(regs[0])}"
        assert env2.ioctls == [(0, 3, 0), (0, 3, 0x7F)], f"Bad ioctls: {env2.ioctls}"
        assert env2.delays == [10], f"Expected taskDelay(10) before ioctl(0x7f), got {env2.delays}"
        assert env2.co_calls == [0x1E] and env2.cf_calls == 1, f"Bad co/cf: {env2.co_calls}/{env2.cf_calls}"
        assert len(env2.allocs) == 2 and set(env2.freed) == set(env2.allocs.keys())
        assert env2.open_fds == {}, f"Leaked fds: {env2.open_fds}"
        # Plane 3 HUD lifecycle verified: open -> render multiple stages/pcts -> close & restore z-order!
        du_ops = [op for op, _ in env2.du_calls]
        assert du_ops == ["isv", "dim", "pos", "win", "swap", "vis", "vis", "swap"], f"Bad DU seq: {env2.du_calls}"
        assert env2.du_calls[1][1][0:3] == (3, 0, 2) and env2.du_calls[1][1][5:8] == (0, 800, 480)
        assert env2.du_calls[2][1] == (3, 0, 0)
        assert env2.du_calls[3][1] == (3, 0, 0, 800, 480)
        assert env2.du_calls[4][1] == (1, 3) and env2.du_calls[5][1] == (3, 1)
        assert env2.du_calls[6][1] == (3, 0) and env2.du_calls[7][1] == (1, 3)
        assert len(env2.fb_snapshots) >= 5  # open(0%), stage, verify, commit, sync_bak, done(100%)
        # Final frame before close is Update Complete (flat OEM white 0x77BD at y=244!)
        assert struct.pack("<H", 0x77BD) in env2.fb_snapshots[-1]

        resps = parse_all_tx(bytes(env2.tx))
        by_seq = {(r.cmd, r.seq): r for r in resps}
        assert by_seq[(CMD_READY, 0)].status == 0
        assert by_seq[(CMD_READY, 0)].val0 == PROTOCOL_VERSION
        assert by_seq[(CMD_PROBE, s_probe)].status == 0
        assert by_seq[(CMD_PROBE, s_probe)].val0 == len(base_img)
        assert by_seq[(CMD_PROBE, s_probe)].val1 == crc32_u32(base_img)
        assert by_seq[(CMD_PROBE, s_bad_crc)].status == ERR_CRC
        assert by_seq[(CMD_WRITE_DATA, s_bad_len)].status == ERR_LEN
        assert by_seq[(99, s_bad_cmd)].status == ERR_CMD
        assert by_seq[(CMD_PROMOTE, s_premature_promote)].status == -30
        assert by_seq[(CMD_OPEN_TMP, s_open)].status == 0
        assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, s_bad_ver)].status == -20
        assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, s_ok_ver)].status == 0
        assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, s_ok_ver)].val0 == crc32_u32(target_img)
        assert by_seq[(CMD_CLOSE_AND_VERIFY_TMP, s_ok_ver)].val1 == 0
        assert by_seq[(CMD_PROMOTE, s_promote)].status == 0
        assert by_seq[(CMD_PROMOTE, s_promote)].val0 == 6
        assert by_seq[(CMD_PROMOTE, s_replay_promote)].status == -30
        assert by_seq[(CMD_QUIT, s_quit)].status == 0

        # Both APP.BIN and APP.BAK must equal target_img, and APP.TMP must be removed!
        assert bytes(env2.files["/dev1/X2J/APP/APP.BIN"]) == target_img
        assert bytes(env2.files["/dev1/X2J/APP/APP.BAK"]) == target_img
        assert "/dev1/X2J/APP/APP.TMP" not in env2.files
        results["delta_full_session"] = {
            "status": "PASS",
            "responses": len(resps),
            "ops": len(ops),
            "renames": len(env2.rename_log),
        }

        # Scenario 3: Bad EAC checksum rejected (-21)
        bad_eac_img = bytearray(target_img)
        bad_eac_img[-1] ^= 0x01  # break trailing checksum while host supplies matching CRC-32
        s3 = bytearray()
        s3.extend(encode_request(CMD_OPEN_TMP, 1, 0, 0))
        seq3 = 1
        for chunk_off in range(0, len(bad_eac_img), MAX_WRITE_CHUNK):
            seq3 += 1
            s3.extend(
                encode_request(
                    CMD_WRITE_DATA,
                    seq3,
                    0,
                    0,
                    bytes(bad_eac_img[chunk_off : chunk_off + MAX_WRITE_CHUNK]),
                )
            )
        seq3 += 1
        s3_ver = seq3
        s3.extend(
            encode_request(
                CMD_CLOSE_AND_VERIFY_TMP,
                seq3,
                len(bad_eac_img),
                crc32_u32(bytes(bad_eac_img)),
            )
        )
        seq3 += 1
        s3.extend(encode_request(CMD_QUIT, seq3, 0, 0))
        env3 = MockVxWorksEnv(
            files={"/dev1/X2J/APP/APP.BIN": base_img},
            rx_stream=bytes(s3),
            max_tty_read_chunk=1024,
        )
        seed_registers(rem, pc=stager_va, arguments={4: SFL1_MAGIC_U32, 5: stager_va})
        _stop, regs = run_with_hooks(rem, env3, "bad_eac_rejected")
        require_registers_preserved(regs, special=False, scenario="bad_eac_rejected")
        assert regs[0] == 0
        resps3 = parse_all_tx(bytes(env3.tx))
        ver3 = [r for r in resps3 if r.seq == s3_ver][0]
        assert ver3.status == -21, f"Expected -21 (ERR_VERIFY_EAC), got {ver3}"
        assert bytes(env3.files["/dev1/X2J/APP/APP.BIN"]) == base_img
        results["bad_eac_rejected"] = "PASS"

        # Scenario 4: Step-4 rename failure rolls back APP.TMP -> APP.BIN automatically
        s4 = bytearray()
        s4.extend(encode_request(CMD_OPEN_TMP, 1, 1, 0))
        s4.extend(encode_request(CMD_COPY_BASE, 2, 0, len(base_img)))
        s4.extend(
            encode_request(
                CMD_CLOSE_AND_VERIFY_TMP, 3, len(base_img), crc32_u32(base_img)
            )
        )
        s4.extend(
            encode_request(CMD_PROMOTE, 4, crc32_u32(base_img), PROMOTE_COMMIT_MAGIC)
        )
        s4.extend(encode_request(CMD_QUIT, 5, 0, 0))
        env4 = MockVxWorksEnv(
            files={
                "/dev1/X2J/APP/APP.BIN": base_img,
                "/dev1/X2J/APP/APP.BAK": base_img,
            },
            rx_stream=bytes(s4),
            fail_rename_pair=("/dev1/X2J/APP/APP.BAK", "/dev1/X2J/APP/APP.BIN"),
            max_tty_read_chunk=1024,
        )
        seed_registers(rem, pc=stager_va, arguments={4: SFL1_MAGIC_U32, 5: stager_va})
        _stop, regs = run_with_hooks(rem, env4, "step4_rollback")
        require_registers_preserved(regs, special=False, scenario="step4_rollback")
        assert regs[0] == 0
        resps4 = parse_all_tx(bytes(env4.tx))
        prom4 = [r for r in resps4 if r.cmd == CMD_PROMOTE][0]
        assert prom4.status == -33, f"Expected -33 rollback, got {prom4}"
        assert bytes(env4.files["/dev1/X2J/APP/APP.BIN"]) == base_img
        results["step4_rollback"] = "PASS"

        # Scenario 5: PIC invariance at a distinct arbitrary OSM_Malloc VA (0x0E345678)
        pic_va = 0x0E345678
        rem.write_memory(pic_va, blob)
        s5 = bytearray()
        s5.extend(encode_request(CMD_PROBE, 1, PROBE_TARGET_BIN, 0))
        s5.extend(encode_request(CMD_QUIT, 2, 0, 0))
        env5 = MockVxWorksEnv(
            files={"/dev1/X2J/APP/APP.BIN": target_img},
            rx_stream=bytes(s5),
            max_tty_read_chunk=64,
        )
        seed_registers(rem, pc=pic_va, arguments={4: SFL1_MAGIC_U32, 5: pic_va})
        _stop, regs = run_with_hooks(rem, env5, "pic_relocation")
        require_registers_preserved(regs, special=False, scenario="pic_relocation")
        assert regs[0] == 0
        resps5 = parse_all_tx(bytes(env5.tx))
        probe5 = [r for r in resps5 if r.cmd == CMD_PROBE][0]
        assert probe5.status == 0
        assert probe5.val0 == len(target_img)
        assert probe5.val1 == crc32_u32(target_img)
        results["pic_relocation"] = "PASS"

        # Scenario 6: MRL1 raw-binary micro-loader (happy fragmented read + early EOF)
        mini_blob = load_miniloader_blob()
        mini_va = stager_va + MINILOADER_OFFSET_IN_ALLOC
        dst_va = stager_va + 0x8000
        rem.write_memory(mini_va, mini_blob)
        sample_payload = bytes(((i * 43 + 9) & 0xFF) for i in range(1024))
        env6 = MockVxWorksEnv(files={}, rx_stream=sample_payload, max_tty_read_chunk=13)
        seed_registers(rem, pc=mini_va, arguments={4: dst_va, 5: len(sample_payload)})
        _stop, regs = run_with_hooks(rem, env6, "miniloader_happy")
        require_registers_preserved(regs, special=False, scenario="miniloader_happy")
        assert regs[0] == 0
        assert bytes(env6.tx) == MINILOADER_READY_TOKEN
        assert env6.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
        assert rem.read_memory(dst_va, len(sample_payload)) == sample_payload

        env6_eof = MockVxWorksEnv(files={}, rx_stream=sample_payload[:100], max_tty_read_chunk=37)
        seed_registers(rem, pc=mini_va, arguments={4: dst_va, 5: 256})
        _stop, regs = run_with_hooks(rem, env6_eof, "miniloader_eof")
        require_registers_preserved(regs, special=False, scenario="miniloader_eof")
        assert regs[0] == 156  # 256 - 100 remaining
        assert env6_eof.ioctls == [(0, 3, 0), (0, 3, 0x7F)]
        results["miniloader"] = "PASS"

        # Scenario 7: CMD_READ_BASE (arg checks, seek, sequential cached read, partial/EOF, clean fd close)
        s7 = bytearray()
        s7.extend(encode_request(CMD_READ_BASE, 1, 0, 0))  # len=0 -> ERR_ARG (-5)
        s7.extend(encode_request(CMD_READ_BASE, 2, 0, MAX_READ_CHUNK + 1))  # oversize -> ERR_ARG (-5)
        s7.extend(encode_request(CMD_READ_BASE, 3, 512, 700))  # seek to 512, read 700 B
        s7.extend(encode_request(CMD_READ_BASE, 4, 1212, 800))  # sequential (no lseek!)
        s7.extend(encode_request(CMD_READ_BASE, 5, len(base_img) - 100, 500))  # partial -> 100 B
        s7.extend(encode_request(CMD_READ_BASE, 6, len(base_img), 64))  # EOF -> 0 B
        s7.extend(encode_request(CMD_QUIT, 7, 0, 0))

        env7 = MockVxWorksEnv(
            files={"/dev1/X2J/APP/APP.BIN": base_img},
            rx_stream=bytes(s7),
            max_tty_read_chunk=64,
        )
        seed_registers(rem, pc=stager_va, arguments={4: SFL1_MAGIC_U32, 5: stager_va})
        _stop, regs = run_with_hooks(rem, env7, "cmd_read_base")
        require_registers_preserved(regs, special=False, scenario="cmd_read_base")
        assert regs[0] == 0
        assert env7.open_fds == {}, f"Leaked fds after CMD_READ_BASE: {env7.open_fds}"
        # Parse interleaved SFR1 headers + raw payloads from env7.tx
        tx7 = bytes(env7.tx)
        pos = 0
        r_ready7 = decode_response(tx7[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert r_ready7.cmd == CMD_READY and r_ready7.status == 0
        r_arg0 = decode_response(tx7[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert r_arg0.cmd == CMD_READ_BASE and r_arg0.seq == 1 and r_arg0.status == ERR_ARG
        r_arg_hi = decode_response(tx7[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert r_arg_hi.cmd == CMD_READ_BASE and r_arg_hi.seq == 2 and r_arg_hi.status == ERR_ARG
        for exp_seq, exp_off, exp_len in (
            (3, 512, 700),
            (4, 1212, 800),
            (5, len(base_img) - 100, 100),
            (6, len(base_img), 0),
        ):
            rr = decode_response(tx7[pos : pos + RESP_SIZE])
            pos += RESP_SIZE
            assert rr.cmd == CMD_READ_BASE and rr.seq == exp_seq and rr.status == 0
            assert rr.val0 == exp_len
            chunk = tx7[pos : pos + exp_len]
            pos += exp_len
            expected_slice = base_img[exp_off : exp_off + exp_len]
            assert chunk == expected_slice
            assert rr.val1 == (crc32_u32(expected_slice) if exp_len else 0)
        r_quit7 = decode_response(tx7[pos : pos + RESP_SIZE])
        pos += RESP_SIZE
        assert r_quit7.cmd == CMD_QUIT and r_quit7.status == 0 and pos == len(tx7)
        assert env7.du_calls == [], f"Read-only CMD_READ_BASE must not open Plane 3 HUD: {env7.du_calls}"
        results["cmd_read_base"] = "PASS"

        # Scenario 8a: CMD_QUIT(arg0=1) keeps green REBOOTING Plane 3 HUD visible through reboot!
        s8a = bytearray()
        s8a.extend(encode_request(CMD_OPEN_TMP, 1, 1, len(base_img)))
        s8a.extend(encode_request(CMD_QUIT, 2, 1, 0))
        env8a = MockVxWorksEnv(
            files={"/dev1/X2J/APP/APP.BIN": base_img},
            rx_stream=bytes(s8a),
            capture_fb=True,
            max_tty_read_chunk=64,
        )
        seed_registers(rem, pc=stager_va, arguments={4: SFL1_MAGIC_U32, 5: stager_va})
        _stop, regs8a = run_with_hooks(rem, env8a, "hud_keep_on_reboot")
        require_registers_preserved(regs8a, special=False, scenario="hud_keep_on_reboot")
        assert regs8a[0] == 0
        assert [op for op, _ in env8a.du_calls] == ["isv", "dim", "pos", "win", "swap", "vis"]
        assert struct.pack("<H", 0x77BD) in env8a.fb_snapshots[-1]
        assert len(env8a.allocs) == 2 and len(env8a.freed) == 1  # workspace freed, FB kept for reboot
        results["hud_keep_on_reboot"] = "PASS"

        # Scenario 8b: DU_setDispDimension failure (e.g. Plane 3 busy) -> fail-open, flash completes & zero leaks!
        s8b = bytearray()
        s8b.extend(encode_request(CMD_OPEN_TMP, 1, 1, len(base_img)))
        s8b.extend(encode_request(CMD_COPY_BASE, 2, 0, len(base_img)))
        s8b.extend(
            encode_request(CMD_CLOSE_AND_VERIFY_TMP, 3, len(base_img), crc32_u32(base_img))
        )
        s8b.extend(encode_request(CMD_QUIT, 4, 0, 0))
        env8b = MockVxWorksEnv(
            files={"/dev1/X2J/APP/APP.BIN": base_img},
            rx_stream=bytes(s8b),
            du_fail_dim=True,
            max_tty_read_chunk=64,
        )
        seed_registers(rem, pc=stager_va, arguments={4: SFL1_MAGIC_U32, 5: stager_va})
        _stop, regs8b = run_with_hooks(rem, env8b, "hud_fail_open")
        require_registers_preserved(regs8b, special=False, scenario="hud_fail_open")
        assert regs8b[0] == 0
        assert [op for op, _ in env8b.du_calls] == ["isv", "dim"]  # aborted cleanly after dim=-1
        assert len(env8b.allocs) == 2 and set(env8b.freed) == set(env8b.allocs.keys())
        r8b = parse_all_tx(bytes(env8b.tx))
        assert all(r.status == 0 for r in r8b)
        results["hud_fail_open"] = "PASS"

    return {
        "stager_size_bytes": len(blob),
        "stager_sha256": sha256_bytes(blob),
        "miniloader_size_bytes": len(mini_blob),
        "miniloader_sha256": sha256_bytes(mini_blob),
        "scenarios": results,
    }


def dump_base_app(
    client: Sfl1Client,
    out_path: Path,
    *,
    chunk_size: int = DEFAULT_DUMP_CHUNK,
    progress_cb: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Stream live /dev1/X2J/APP/APP.BIN over CMD_READ_BASE with resume & dual checksum verification."""
    if not (1 <= chunk_size <= MAX_READ_CHUNK):
        raise SerialFlashError(f"chunk_size {chunk_size} outside [1, {MAX_READ_CHUNK}]")
    total_size, expected_crc = client.probe(PROBE_TARGET_BIN)
    if total_size == 0:
        raise SerialFlashError("Target APP.BIN reported size 0")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = out_path.with_suffix(out_path.suffix + ".part")

    # Resume safely from .part if smaller than total_size
    offset = 0
    if part_path.is_file():
        existing = part_path.stat().st_size
        if 0 < existing < total_size:
            offset = existing
        else:
            part_path.unlink()

    t0 = time.monotonic()
    mode = "r+b" if offset > 0 else "wb"
    with part_path.open(mode) as fh:
        if offset > 0:
            fh.seek(offset)
        while offset < total_size:
            want = min(chunk_size, total_size - offset)
            chunk = client.read_base(offset, want)
            if not chunk:
                raise SerialFlashError(
                    f"Unexpected EOF from target APP.BIN at {offset}/{total_size}"
                )
            fh.write(chunk)
            offset += len(chunk)
            if progress_cb is not None:
                progress_cb(offset, total_size)

    raw = part_path.read_bytes()
    actual_crc = crc32_u32(raw)
    if len(raw) != total_size or actual_crc != expected_crc:
        raise SerialFlashError(
            f"Dumped APP.BIN verification failed: size={len(raw)}/{total_size}, "
            f"crc32={hex32(actual_crc)}/{hex32(expected_crc)}"
        )
    eac = trailing_checksum_observation(raw)
    if out_path.exists():
        try:
            out_path.chmod(0o644)
        except OSError:
            pass
    part_path.replace(out_path)
    return {
        "out_path": str(out_path),
        "size_bytes": len(raw),
        "crc32": hex32(actual_crc),
        "sha256": sha256_bytes(raw),
        "trailing_checksum_valid": bool(eac["valid_as_complete_descriptor_region"]),
        "elapsed_seconds": round(time.monotonic() - t0, 2),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Persistent APP.BIN serial flasher for 08IT (X2J92044) over USB CDC-ACM."
    )
    parser.add_argument(
        "image",
        nargs="?",
        type=Path,
        default=DEFAULT_TARGET_IMAGE,
        help=f"Target APP.BIN / APP0001 image to flash (default: {DEFAULT_TARGET_IMAGE})",
    )
    parser.add_argument("--port", help="Serial device path (default: auto-detect 08IT USB CDC)")
    parser.add_argument("--base", type=Path, help="Explicit local base APP.BIN for delta mode")
    parser.add_argument(
        "--blobs-dir",
        type=Path,
        default=None,
        help="Directory or prebuilt sh4-blobs.zip containing SFL1/MRL1 binaries (skips Ghidra)",
    )
    parser.add_argument("--assemble", action="store_true", help="Assemble SH-4 stager via Ghidra and exit")
    parser.add_argument("--verify-qemu", action="store_true", help="Run live QEMU SH-4 verification and exit")
    parser.add_argument("--probe", action="store_true", help="Read-only probe of APP.BIN & APP.BAK on target")
    parser.add_argument(
        "--dump-base",
        type=Path,
        default=None,
        help="Read-only download of live /dev1/X2J/APP/APP.BIN over USB CDC to the given path",
    )
    parser.add_argument(
        "--dump-chunk",
        type=int,
        default=DEFAULT_DUMP_CHUNK,
        help=f"Chunk size for --dump-base in bytes (1..{MAX_READ_CHUNK}, default: {DEFAULT_DUMP_CHUNK})",
    )
    parser.add_argument("--stage-only", action="store_true", help="Write & verify APP.TMP without promoting")
    parser.add_argument("--full", action="store_true", help="Force full upload (skip delta mode)")
    parser.add_argument("--delta-only", action="store_true", help="Abort if no local base matches live APP.BIN")
    parser.add_argument("--force", action="store_true", help="Flash even if live APP.BIN already matches CRC-32")
    parser.add_argument("--allow-any-size", action="store_true", help="Allow image size != 35,443,668 bytes")
    parser.add_argument(
        "--reboot",
        action="store_true",
        help="Trigger clean normal reboot (`0x082bdd5c(0)` + `0x082be0e4()`) after promote",
    )
    parser.add_argument("--coalesce-gap", type=int, default=512, help="Max unchanged gap to coalesce in delta (default: 512)")
    args = parser.parse_args(argv)

    if args.assemble:
        print(json.dumps(assemble_serial_flasher(), indent=2))
        return 0

    if args.verify_qemu:
        print(json.dumps(verify_serial_flasher_in_qemu(), indent=2))
        return 0

    miniloader_blob: bytes | None = None
    if args.blobs_dir is not None:
        from tools.build_firmware import resolved_blobs_context

        with resolved_blobs_context(args.blobs_dir) as blobs:
            stager_blob = load_serial_flasher_blob(
                blobs.path_for("serial_flasher"), auto_assemble=False
            )
            miniloader_blob = load_miniloader_blob(
                blobs.path_for("serial_miniloader"), auto_assemble=False
            )
    else:
        stager_blob = load_serial_flasher_blob(auto_assemble=True)
    port = args.port or find_default_device()

    if args.probe:
        print(f"[open] {port} (read-only probe)")
        transport = open_serial_transport(port, error_cls=SerialFlashError)
        try:
            alloc_va, client, ready = stage_and_enter_sfl1(
                transport, stager_blob, miniloader_blob=miniloader_blob
            )
            print(
                f"[ready] SFL1 stager @ {hex32(alloc_va)} "
                f"(proto={hex32(ready.val0)}, max_chunk={ready.val1})"
            )
            bin_size, bin_crc = client.probe(PROBE_TARGET_BIN)
            print(f"  /dev1/X2J/APP/APP.BIN: {bin_size:,} B, CRC-32 {hex32(bin_crc)}")
            bak_resp = client.request(CMD_PROBE, PROBE_TARGET_BAK, 0, timeout_seconds=90.0, allow_error=True)
            if bak_resp.status == 0:
                print(f"  /dev1/X2J/APP/APP.BAK: {bak_resp.val0:,} B, CRC-32 {hex32(bak_resp.val1)}")
            else:
                print(f"  /dev1/X2J/APP/APP.BAK: {status_label(bak_resp.status)}")
            rc = exit_and_free_sfl1(transport, client, alloc_va)
            print(f"[done] Clean exit (rc={rc}), RAM freed.")
        finally:
            transport.close()
        return 0

    if args.dump_base is not None:
        print(f"[open] {port} (read-only APP.BIN dump -> {args.dump_base})")
        transport = open_serial_transport(port, error_cls=SerialFlashError)
        try:
            alloc_va, client, ready = stage_and_enter_sfl1(
                transport, stager_blob, miniloader_blob=miniloader_blob
            )
            print(
                f"[ready] SFL1 stager @ {hex32(alloc_va)} "
                f"(proto={hex32(ready.val0)}, max_chunk={ready.val1})"
            )
            last_pct = -1

            def _prog(done: int, total: int) -> None:
                nonlocal last_pct
                pct = (done * 100) // total
                if pct >= last_pct + 5 or done == total:
                    last_pct = pct
                    print(f"  dump {pct:3d}% ({done:,}/{total:,} B)")

            report = dump_base_app(
                client,
                args.dump_base,
                chunk_size=args.dump_chunk,
                progress_cb=_prog,
            )
            rc = exit_and_free_sfl1(transport, client, alloc_va)
            print(f"[done] Clean exit (rc={rc}), RAM freed.")
            print(json.dumps(report, indent=2))
        finally:
            transport.close()
        return 0

    if not args.image.is_file():
        raise SerialFlashError(f"Target image not found: {args.image}")
    target_bytes = args.image.read_bytes()
    meta = validate_target_app_image(target_bytes, allow_any_size=args.allow_any_size)
    print(
        f"[target] {args.image}: {meta['size_bytes']:,} B, "
        f"CRC-32 {hex32(meta['crc32'])}, SHA-256 {meta['sha256'][:16]}..."
    )

    candidates: list[Path] = []
    if args.base:
        candidates.append(args.base)
    candidates.extend([DEFAULT_LAST_FLASHED_CACHE, DEFAULT_STOCK_BASE])

    print(f"[open] {port}")
    transport = open_serial_transport(port, error_cls=SerialFlashError)
    try:
        t_stage0 = time.monotonic()
        alloc_va, client, ready = stage_and_enter_sfl1(
            transport, stager_blob, miniloader_blob=miniloader_blob
        )
        print(
            f"[ready] SFL1 stager staged @ {hex32(alloc_va)} "
            f"({len(stager_blob)} B in {time.monotonic() - t_stage0:.2f}s)"
        )
        promoted_for_reboot = False
        try:
            report = execute_flash_session(
                client,
                target_bytes,
                base_candidates=candidates,
                stage_only=args.stage_only,
                force_full=args.full,
                force_if_same=args.force,
                delta_only=args.delta_only,
                coalesce_gap=args.coalesce_gap,
            )
            promoted_for_reboot = bool(report.get("promoted") and args.reboot)
        finally:
            rc = exit_and_free_sfl1(
                transport, client, alloc_va, keep_ui=promoted_for_reboot
            )
            print(f"[exit] SFL1 exited cleanly (rc={rc}), stager RAM freed.")

        if report.get("promoted"):
            DEFAULT_LAST_FLASHED_CACHE.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(args.image, DEFAULT_LAST_FLASHED_CACHE)
            print(f"[cache] Saved base copy to {DEFAULT_LAST_FLASHED_CACHE}")
            if args.reboot:
                print("[reboot] Clearing SRAM boot mode (0) and triggering clean normal reboot...")
                _call_u32(transport, SRAM_SET_REBOOT_MODE_VA, 0)
                transport.write(f"call {hex32(SYS_REBOOT_VA)}\r".encode("ascii"))
                time.sleep(0.2)
    finally:
        transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

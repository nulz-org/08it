"""SFL1/SFR1 binary framing protocol, constants, blob assembly, and wire client."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import time
from typing import TYPE_CHECKING, Any
import zlib

from tools.app_console_serial_adapter import hex32

if TYPE_CHECKING:
    from tools.serial_transport import ByteTransport

ROOT = Path(__file__).resolve().parents[2]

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
CMD_READ_MEM = 9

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
DEFAULT_LAST_FLASHED_CACHE = ROOT / "work" / "serial-flasher" / "last-flashed-app.bin"
EXPECTED_STAGER_SIZE = 12672
EXPECTED_STAGER_SHA256 = (
    "a9a4a9808cf86bb645ed0c43140f6f981e3a67013205d67dd88a942fd6b8eeca"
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
    res = subprocess.run(  # noqa: S603
        cmd, cwd=ROOT, capture_output=True, text=True, check=False
    )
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
    high_water = 0
    for line in lst_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)\s", line)
        if m:
            addr = int(m.group(1), 16)
            nbytes = len(m.group(2)) // 2
            high_water = max(high_water, addr + nbytes)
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
        raise SerialFlashError(
            f"Expected {RESP_SIZE}-byte SFR1 frame, got {len(frame)}"
        )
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
            chunk = self._transport.read(
                max(n - len(self._rx_buf), 256), min(0.25, rem)
            )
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

    def request(  # noqa: PLR0913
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

    def probe(
        self, target: int = PROBE_TARGET_BIN, *, timeout_seconds: float = 90.0
    ) -> tuple[int, int]:
        resp = self.request(CMD_PROBE, target, 0, timeout_seconds=timeout_seconds)
        return resp.val0, resp.val1

    def open_tmp(self, *, use_base_copy: bool, total_size: int = 0) -> tuple[int, int]:
        resp = self.request(
            CMD_OPEN_TMP, 1 if use_base_copy else 0, total_size, timeout_seconds=15.0
        )
        return resp.val0, resp.val1

    def copy_base(
        self, src_offset: int, length: int, *, timeout_seconds: float = 120.0
    ) -> Sfr1Response:
        return self.request(
            CMD_COPY_BASE, src_offset, length, timeout_seconds=timeout_seconds
        )

    def write_data(
        self, chunk: bytes, *, timeout_seconds: float = 15.0
    ) -> Sfr1Response:
        return self.request(
            CMD_WRITE_DATA, 0, 0, chunk, timeout_seconds=timeout_seconds
        )

    def close_and_verify_tmp(
        self, expected_size: int, expected_crc: int, *, timeout_seconds: float = 120.0
    ) -> Sfr1Response:
        return self.request(
            CMD_CLOSE_AND_VERIFY_TMP,
            expected_size,
            expected_crc,
            timeout_seconds=timeout_seconds,
        )

    def promote(
        self, expected_crc: int, *, timeout_seconds: float = 120.0
    ) -> Sfr1Response:
        return self.request(
            CMD_PROMOTE,
            expected_crc,
            PROMOTE_COMMIT_MAGIC,
            timeout_seconds=timeout_seconds,
        )

    def quit(
        self, *, keep_ui: bool = False, timeout_seconds: float = 10.0
    ) -> Sfr1Response:
        return self.request(
            CMD_QUIT, 1 if keep_ui else 0, 0, timeout_seconds=timeout_seconds
        )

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

    def read_mem(
        self,
        address: int,
        length: int,
        *,
        timeout_seconds: float = 15.0,
    ) -> bytes:
        """Read ``length`` (1..65536) bytes from target address space with CRC-32 check."""
        if not (1 <= length <= MAX_READ_CHUNK):
            raise SerialFlashError(
                f"read_mem length {length} outside [1, {MAX_READ_CHUNK}]"
            )
        for attempt in range(self._max_crc_retries + 1):
            resp = self.request(
                CMD_READ_MEM,
                address & 0xFFFFFFFF,
                length,
                timeout_seconds=timeout_seconds,
            )
            actual = resp.val0
            if actual != length:
                raise SerialFlashError(
                    f"Target returned read_mem length {actual} != requested {length}"
                )
            data = self._read_exact(actual, timeout_seconds)
            if crc32_u32(data) == resp.val1:
                return data
            if attempt >= self._max_crc_retries:
                raise SerialFlashError(
                    f"read_mem CRC mismatch at {hex32(address)}: "
                    f"got {hex32(crc32_u32(data))}, expected {hex32(resp.val1)}"
                )
        raise SerialFlashError(f"Exceeded CRC retries in read_mem at {hex32(address)}")

    def drain_buffered(self) -> bytes:
        out = bytes(self._rx_buf)
        self._rx_buf.clear()
        return out

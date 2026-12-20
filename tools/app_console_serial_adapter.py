#!/usr/bin/env python3
"""POSIX TTY serial adapter and read-only bench telemetry / NOR Flash dumper
for the 08IT USB CDC-ACM xanavi> console (VID 0x04a4, PID 0x0083).

Provides:
1. Exact static verification of the read-only bench command suite and `d` +
   CRC-32 NOR Flash / PROM dump contract against X2J92044 APP.BIN.
2. A zero-external-dependency POSIX TTY (`termios` / `select`) transport adapter
   wrapping the checked offline `ResponsePacedMfdpSession` and
   `ResponsePacedMfm1Session` state machines without bypassing response pacing.
3. `BenchReadOnlyCollector` for capturing the verified read-only telemetry
   bundle (SYS_CNF tables, `ver`, `verall 0`, `ms 0`, `proms`, `switch 2`,
   `xrcnf`, `0xb80f0022`, `0x09f74810`, `MGR_CAN` handle count).
4. `BenchFlashDumper` for resumable, 4 KiB-chunked, 64 KiB hardware-CRC-32-
   verified read-only dumps of target X2J NOR Flash (`0xa0000000..0xa03fffff`)
   and PROM (`0xa0380000..0xa03fffff`) over `d` + `call 0x0905d4e0`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence

if __package__:
    from .serial_transport import (
        PySerialTransport,
        discover_08it_serial_ports,
        find_default_08it_device,
        open_serial_transport,
    )
    from .app_console_ram_transport import (
        COMMAND_TABLE_SHA256,
        CRC32_FUNCTION_ADDRESS,
        MAXIMUM_CONSOLE_LINE_BYTES,
        TARGET_APP_SHA256,
        hex32,
    )
    from .app_image import AddressMap, read_u32
    from .app_sh4_core_bot_contracts import (
        DEFAULT_APP_PATH,
        EXPECTED_APP_SHA256,
        EXPECTED_APP_SIZE,
    )
else:
    from serial_transport import (
        PySerialTransport,
        discover_08it_serial_ports,
        find_default_08it_device,
        open_serial_transport,
    )
    from app_console_ram_transport import (
        COMMAND_TABLE_SHA256,
        CRC32_FUNCTION_ADDRESS,
        MAXIMUM_CONSOLE_LINE_BYTES,
        TARGET_APP_SHA256,
        hex32,
    )
    from app_image import AddressMap, read_u32
    from app_sh4_core_bot_contracts import (
        DEFAULT_APP_PATH,
        EXPECTED_APP_SHA256,
        EXPECTED_APP_SIZE,
    )

ROOT_PROMPT = "xanavi>"
DISPLAY_COMMAND = "d"
MAXIMUM_RESPONSE_BYTES = 65536


class ConsoleResponseSessionError(ValueError):
    """Raised when a console response violates the xanavi> wire format."""


def display_call_line(address: int, item_count: int, width_bytes: int) -> str:
    """Render one bounded stock `d` request."""

    if item_count <= 0:
        raise ConsoleResponseSessionError("display item count must be positive")
    if width_bytes not in (1, 2, 4):
        raise ConsoleResponseSessionError("display width is unsupported")
    if address < 0 or address >= (1 << 32):
        raise ConsoleResponseSessionError("display address is outside uint32")
    if address % width_bytes:
        raise ConsoleResponseSessionError("display address is unaligned")
    end = address + item_count * width_bytes
    if end > (1 << 32):
        raise ConsoleResponseSessionError("display interval wraps uint32")
    return f"{DISPLAY_COMMAND} {hex32(address)},{item_count},{width_bytes}"


def seeded_crc32_call_line(seed: int, address: int, size_bytes: int) -> str:
    """Render the stock incremental CRC-32 call with an explicit seed."""

    if size_bytes <= 0 or size_bytes >= (1 << 32):
        raise ConsoleResponseSessionError("CRC-32 size is outside uint32")
    return (
        f"call {hex32(CRC32_FUNCTION_ADDRESS)},{hex32(seed)},{hex32(address)},"
        f"{hex32(size_bytes)}"
    )


def _normalize_response(response: str | bytes) -> str:
    if isinstance(response, bytes):
        raw = response
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError as error:
            raise ConsoleResponseSessionError(
                "console response is not ASCII"
            ) from error
    else:
        text = response
        try:
            raw = text.encode("ascii")
        except UnicodeEncodeError as error:
            raise ConsoleResponseSessionError(
                "console response is not ASCII"
            ) from error
    if len(raw) > MAXIMUM_RESPONSE_BYTES:
        raise ConsoleResponseSessionError("console response exceeds bound")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def require_root_prompt(response: str | bytes) -> str:
    """Return response data preceding the final exact root prompt."""

    text = _normalize_response(response)
    prompt_offset = text.rfind(ROOT_PROMPT)
    if prompt_offset < 0:
        raise ConsoleResponseSessionError("root prompt is missing")
    if text[prompt_offset + len(ROOT_PROMPT) :].strip():
        raise ConsoleResponseSessionError("data follows the root prompt")
    return text[:prompt_offset]


def parse_call_result(response: str | bytes) -> int:
    """Parse the exact signed/hexadecimal pair emitted by stock `call`."""

    body = require_root_prompt(response)
    matches = re.findall(
        r"\nvalue = (-?[0-9]+), = 0x([0-9a-f]{1,8})\n",
        body,
    )
    if len(matches) != 1:
        raise ConsoleResponseSessionError(
            "call response does not contain one exact result"
        )
    decimal_text, hexadecimal_text = matches[0]
    unsigned = int(hexadecimal_text, 16)
    signed = unsigned if unsigned < 0x80000000 else unsigned - (1 << 32)
    if int(decimal_text, 10) != signed:
        raise ConsoleResponseSessionError(
            "call decimal and hexadecimal results disagree"
        )
    return unsigned


def parse_display_words(
    response: str | bytes,
    expected_address: int,
    item_count: int,
    width_bytes: int,
) -> tuple[int, ...]:
    """Parse exact-width values from stock 16-byte `d` display rows."""

    display_call_line(expected_address, item_count, width_bytes)
    body = require_root_prompt(response)
    row_pattern = re.compile(r"(?m)^([0-9a-f]{8}):  (.*)$")
    digits = width_bytes * 2
    value_pattern = re.compile(
        rf"(?<![0-9a-f])([0-9a-f]{{{digits}}})(?![0-9a-f])"
    )
    rows: dict[int, tuple[int, ...]] = {}
    for match in row_pattern.finditer(body):
        row_address = int(match.group(1), 16)
        value_area = match.group(2).split("  *", 1)[0]
        values = tuple(
            int(token, 16) for token in value_pattern.findall(value_area)
        )
        if row_address in rows:
            raise ConsoleResponseSessionError("duplicate display row")
        rows[row_address] = values

    end_address = expected_address + item_count * width_bytes
    first_row = expected_address & ~0xF
    last_row = (end_address - 1) & ~0xF
    result: list[int] = []
    row_address = first_row
    while row_address <= last_row:
        row_start = max(expected_address, row_address)
        row_end = min(end_address, row_address + 16)
        expected_values = (row_end - row_start) // width_bytes
        values = rows.get(row_address)
        if values is None:
            raise ConsoleResponseSessionError(
                f"display row {row_address:08x} is missing"
            )
        if len(values) != expected_values:
            raise ConsoleResponseSessionError(
                f"display row {row_address:08x} has unexpected value count"
            )
        result.extend(values)
        row_address += 16

    if len(result) != item_count:
        raise ConsoleResponseSessionError("display value count mismatch")
    return tuple(result)


def parse_memory_prompt(
    response: str | bytes,
    expected_address: int,
    width_bytes: int,
) -> int:
    """Validate the interactive `m` prompt and return its old memory value."""

    if width_bytes not in (1, 2, 4):
        raise ConsoleResponseSessionError("memory prompt width is unsupported")
    text = _normalize_response(response)
    if ROOT_PROMPT in text:
        raise ConsoleResponseSessionError(
            "root prompt appeared inside interactive memory mode"
        )
    digits = width_bytes * 2
    match = re.search(
        rf"([0-9a-f]{{8}}):  ([0-9a-f]{{{digits}}})-\s*$",
        text,
    )
    if match is None:
        raise ConsoleResponseSessionError("interactive memory prompt is missing")
    if int(match.group(1), 16) != expected_address:
        raise ConsoleResponseSessionError(
            "interactive memory prompt address did not advance as expected"
        )
    return int(match.group(2), 16)


class ConsoleResponseFrameBuffer:
    """Bound split byte-stream input without opening a transport device."""

    def __init__(self) -> None:
        self.buffer = bytearray()

    @property
    def pending_size_bytes(self) -> int:
        return len(self.buffer)

    def _append(self, chunk: bytes) -> None:
        if not isinstance(chunk, bytes):
            raise ConsoleResponseSessionError("response chunk must be bytes")
        if len(self.buffer) + len(chunk) > MAXIMUM_RESPONSE_BYTES:
            raise ConsoleResponseSessionError("response frame exceeds bound")
        self.buffer.extend(chunk)

    def feed_root(self, chunk: bytes) -> bytes | None:
        """Return one frame ending at the exact root prompt when complete."""

        self._append(chunk)
        marker = ROOT_PROMPT.encode("ascii")
        prompt_offset = self.buffer.find(marker)
        if prompt_offset < 0:
            return None
        frame_end = prompt_offset + len(marker)
        frame = bytes(self.buffer[:frame_end])
        del self.buffer[:frame_end]
        return frame

    def feed_memory(
        self,
        chunk: bytes,
        expected_address: int,
        width_bytes: int,
    ) -> bytes | None:
        """Return one frame ending at the exact expected interactive prompt."""

        if width_bytes not in (1, 2, 4):
            raise ConsoleResponseSessionError("memory frame width is unsupported")
        self._append(chunk)
        digits = width_bytes * 2
        pattern = re.compile(
            rf"{expected_address:08x}:  [0-9a-f]{{{digits}}}-".encode("ascii")
        )
        match = pattern.search(self.buffer)
        if match is None:
            return None
        frame_end = match.end()
        frame = bytes(self.buffer[:frame_end])
        del self.buffer[:frame_end]
        return frame


SCHEMA_VERSION = 1
DEFAULT_OUTPUT_PATH = Path("refs/app-console-bench-evidence.json")
APP_BASE_ADDRESS = 0x08002000

# Verified console registry addresses and handlers in X2J92044 APP.BIN
COMMAND_REGISTRY_START = 0x09F4FE48
COMMAND_REGISTRY_COUNT = 254

VERIFIED_BENCH_HANDLERS: tuple[tuple[int, str, int, str], ...] = (
    (8, "proms", 0x0820DF64, "Show 9 PROM block status and mirror map"),
    (13, "ver", 0x082BFEC8, "Show BOT (flash) and APP (HDD) version headers"),
    (36, "m", 0x0820C5CC, "Interactive memory write (used only by MFDP/MFM1 sessions)"),
    (37, "d", 0x0820C75C, "Memory display wrapped by co(0x1e)/cf() console lock"),
    (38, "ms", 0x09342D20, "VxWorks memPartShow(*memSysPartId, type)"),
    (69, "call", 0x082BFDE8, "Indirect call (used for read-only CRC-32 and module events)"),
    (128, "sys", 0x082C0100, "SYS_CNF table read/inspect"),
    (175, "switch", 0x0914E900, "Center-switch unit_id read (`switch 2`)"),
    (211, "verall", 0x082CD3CC, "Show all subsystem versions (`verall 0`, read-only)"),
    (215, "xrcnf", 0x084F7EA8, "Decode factory/vehicle configuration table"),
    (241, "mgrcan", 0x08B3EF14, "MGR_CAN status and bus filter inspection"),
    (243, "mgrvcan", 0x0831FC18, "MGR_VCAN config/status inspection"),
)

CONSOLE_LOCK_CO_ADDR = 0x0820B010
CONSOLE_UNLOCK_CF_ADDR = 0x0820B09C
DISPLAY_HANDLER_ADDR = 0x0820C75C
DISPLAY_POOL_CO_PTR = 0x0820C934
DISPLAY_POOL_CF_PTR = 0x0820C974
MS_HANDLER_ADDR = 0x09342D20
MS_MEM_SYS_PART_PTR = 0x09342D38
MS_MEM_PART_SHOW_PTR = 0x09342D3C
EXPECTED_MEM_SYS_PART_ADDR = 0x0A1CD3A8
EXPECTED_MEM_PART_SHOW_ADDR = 0x09342D40

# Verified memory targets for read-only bench inspection and NOR Flash dump
STRAP_REGISTER_ADDR = 0xB80F0022
APP_BOOT_MODE_ADDR = 0x09F74810
MGR_CAN_HANDLE_COUNT_ADDR = 0x0A01EAD4
BOT_BANK0_FAMILY_ADDR = 0xA00110DC
BOT_BANK1_CMPL_ADDR = 0xA0181000

NOR_FLASH_BASE = 0xA0000000
NOR_FLASH_FULL_SIZE = 0x00400000  # 4 MiB: trampoline + Bank0 + OPNG/Bank1 + PROM
NOR_FLASH_BANK0_SIZE = 0x00180000  # 1.5 MiB: trampoline (64 KiB) + Bank0 (1472 KiB)
PROM_BASE = 0xA0380000
PROM_SIZE = 0x00080000  # 512 KiB: PROM blocks 0..8

# Chunking parameters proven safe against MAXIMUM_RESPONSE_BYTES = 65536
DEFAULT_DUMP_CHUNK_BYTES = 4096  # 1024 uint32 words -> 256 rows -> ~18,176 B ASCII
DEFAULT_DUMP_SECTOR_BYTES = 65536  # 16 chunks -> 1 hardware CRC-32 call per 64 KiB
ASCII_BYTES_PER_16B_ROW = 71  # "%08x:  " (10) + 4*(8+1) (36) + "  *16*\r\n" (23..25)

READ_ONLY_TELEMETRY_COMMANDS: tuple[tuple[str, str], ...] = (
    ("ver", "BOT flash and APP HDD version metadata"),
    ("verall 0", "All peripheral/subsystem firmware versions (read-only action 0)"),
    ("ms 0", "Live VxWorks memSysPartId summary headroom"),
    ("proms", "Status and mirror table of PROM blocks 0..8"),
    ("switch 2", "Active center-switch unit_id"),
    ("xrcnf", "Factory configuration and VehicleType decode"),
    ("sys 2 1 1 1", "SYS_CNF_read DefaultTable DataId 1 (VehicleType)"),
    ("sys 2 1 2 1", "SYS_CNF_read ConfigTable DataId 1 (VehicleType)"),
    ("sys 2 4 1", "SYS_CNF_autoSelRead DataId 1 (effective VehicleType)"),
    ("sys 2 3 1", "SYS_CNF_allRead DefaultTable"),
    ("sys 2 3 2", "SYS_CNF_allRead ConfigTable"),
    ("sys 2 6", "SYS_CNF_autoSelAllRead effective table"),
    (display_call_line(STRAP_REGISTER_ADDR, 1, 2), "Raw 16-bit hardware strap register 0xb80f0022"),
    (display_call_line(APP_BOOT_MODE_ADDR, 1, 4), "Latched APP boot mode (1..8)"),
    (display_call_line(MGR_CAN_HANDLE_COUNT_ADDR, 1, 4), "Live MGR_CAN allocated handle count"),
    (display_call_line(BOT_BANK0_FAMILY_ADDR, 1, 4), "Installed BOT Bank0 family bytes at 0xa00110dc"),
    (display_call_line(BOT_BANK1_CMPL_ADDR, 1, 4), "Installed BOT Bank1/OPNG CMPL marker at 0xa0181000"),
)

# Strictly forbidden write/destructive command prefixes for read-only bench helpers
FORBIDDEN_READ_ONLY_PREFIXES: tuple[str, ...] = (
    "m ",
    "sys 2 7",
    "sys 2 8",
    "sys 2 9",
    "sys 2 99",
    "usbrb",
    "rm ",
    "pld",
    "switch 1",
    "switch 3",
)


class BenchConsoleError(RuntimeError):
    """Raised when the serial adapter, telemetry collector, or dumper fails."""


class ByteTransport(Protocol):
    """Minimal non-blocking byte stream transport (POSIX TTY, PTY, or mock)."""

    def write(self, data: bytes) -> int: ...
    def read(self, max_bytes: int, timeout_seconds: float) -> bytes: ...
    def close(self) -> None: ...


class PosixTtyTransport:
    """Zero-dependency POSIX TTY transport configured in raw mode for /tyCo/usb.

    `/tyCo/usb` runs VxWorks `OPT_TERMINAL` (`0x7f`: echo ON, CR<->LF ON,
    canonical line mode ON), so the host TTY must be set to raw mode to avoid
    double echoing or newline mangling.
    """

    def __init__(
        self,
        fd: int,
        *,
        owns_fd: bool = True,
        configure_raw: bool = True,
        baud_rate: int = 115200,
    ) -> None:
        self._fd = fd
        self._owns_fd = owns_fd
        self._closed = False
        self._saved_termios: list[Any] | None = None
        if configure_raw and os.isatty(fd):
            import termios
            import tty

            self._saved_termios = termios.tcgetattr(fd)
            tty.setraw(fd, termios.TCSANOW)
            attrs = termios.tcgetattr(fd)
            speed_const = getattr(termios, f"B{baud_rate}", termios.B115200)
            attrs[4] = speed_const
            attrs[5] = speed_const
            attrs[2] |= termios.CLOCAL | termios.CREAD
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
            termios.tcflush(fd, termios.TCIOFLUSH)

    @classmethod
    def open_path(
        cls,
        device_path: str | Path,
        *,
        baud_rate: int = 115200,
    ) -> "PosixTtyTransport":
        flags = os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK
        fd = os.open(str(device_path), flags)
        return cls(fd, owns_fd=True, configure_raw=True, baud_rate=baud_rate)

    def write(self, data: bytes) -> int:
        if self._closed:
            raise BenchConsoleError("transport is closed")
        import select

        total = 0
        view = memoryview(data)
        while total < len(view):
            _, writable, _ = select.select([], [self._fd], [], 5.0)
            if not writable:
                raise BenchConsoleError("timed out waiting for TTY write readiness")
            written = os.write(self._fd, view[total:])
            if written <= 0:
                raise BenchConsoleError("short write on TTY transport")
            total += written
        return total

    def read(self, max_bytes: int, timeout_seconds: float) -> bytes:
        if self._closed:
            raise BenchConsoleError("transport is closed")
        import select

        ready, _, _ = select.select([self._fd], [], [], max(0.0, timeout_seconds))
        if not ready:
            return b""
        try:
            return os.read(self._fd, max_bytes)
        except BlockingIOError:
            return b""
        except OSError as error:
            # Linux/macOS PTY raises EIO when peer closes
            raise BenchConsoleError(f"TTY read failed: {error}") from error

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._saved_termios is not None:
            try:
                import termios

                termios.tcsetattr(self._fd, termios.TCSANOW, self._saved_termios)
            except OSError:
                pass
        if self._owns_fd:
            os.close(self._fd)


def _encode_console_line(line: str, line_ending: bytes = b"\r") -> bytes:
    if "\r" in line or "\n" in line:
        raise BenchConsoleError("console line must not embed CR or LF")
    raw = line.encode("ascii")
    if len(raw) + 1 > MAXIMUM_CONSOLE_LINE_BYTES:
        raise BenchConsoleError(
            f"console line exceeds {MAXIMUM_CONSOLE_LINE_BYTES}-byte SYS_shell limit"
        )
    return raw + line_ending


def _validate_read_only_command(command: str) -> None:
    stripped = command.strip()
    if not stripped:
        raise BenchConsoleError("read-only command must be non-empty")
    lowered = stripped.lower()
    for prefix in FORBIDDEN_READ_ONLY_PREFIXES:
        if lowered == prefix.strip() or lowered.startswith(prefix):
            raise BenchConsoleError(
                f"command {command!r} is forbidden in read-only bench mode"
            )
    if lowered.startswith("call "):
        # Only stock read-only CRC-32 calls are permitted in read-only mode
        expected_prefix = f"call {hex32(CRC32_FUNCTION_ADDRESS)},"
        if not lowered.startswith(expected_prefix):
            raise BenchConsoleError(
                f"only read-only CRC-32 call ({expected_prefix}...) is permitted"
            )


def _read_until_root_prompt(
    transport: ByteTransport,
    frames: ConsoleResponseFrameBuffer,
    *,
    timeout_seconds: float,
    read_chunk_bytes: int = 2048,
) -> bytes:
    # First check if a full prompt is already buffered from a previous read
    if frames.pending_size_bytes:
        frame = frames.feed_root(b"")
        if frame is not None:
            return frame

    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise BenchConsoleError("timed out waiting for xanavi> root prompt")
        chunk = transport.read(read_chunk_bytes, min(remaining, 0.25))
        if not chunk:
            continue
        frame = frames.feed_root(chunk)
        if frame is not None:
            return frame


class BenchReadOnlyCollector:
    """Execute verified read-only telemetry commands over a console transport."""

    def __init__(
        self,
        transport: ByteTransport,
        *,
        line_ending: bytes = b"\r",
        timeout_seconds: float = 5.0,
    ) -> None:
        self.transport = transport
        self.line_ending = line_ending
        self.timeout_seconds = timeout_seconds
        self.frames = ConsoleResponseFrameBuffer()

    def sync_prompt(self) -> str:
        self.transport.write(self.line_ending)
        frame = _read_until_root_prompt(
            self.transport,
            self.frames,
            timeout_seconds=self.timeout_seconds,
        )
        return require_root_prompt(frame)

    def run_command(self, command: str) -> dict[str, Any]:
        _validate_read_only_command(command)
        self.transport.write(_encode_console_line(command, self.line_ending))
        frame = _read_until_root_prompt(
            self.transport,
            self.frames,
            timeout_seconds=self.timeout_seconds,
        )
        body = require_root_prompt(frame)
        return {
            "command": command,
            "response_size_bytes": len(frame),
            "response_sha256": hashlib.sha256(frame).hexdigest(),
            "body": body,
        }

    def collect_all(
        self,
        commands: Sequence[tuple[str, str]] = READ_ONLY_TELEMETRY_COMMANDS,
    ) -> dict[str, Any]:
        banner = self.sync_prompt()
        results: list[dict[str, Any]] = []
        parsed_reads: dict[str, Any] = {}
        for command, description in commands:
            entry = self.run_command(command)
            entry["description"] = description
            if command == display_call_line(STRAP_REGISTER_ADDR, 1, 2):
                raw_strap = parse_display_words(
                    entry["body"] + ROOT_PROMPT, STRAP_REGISTER_ADDR, 1, 2
                )[0]
                selector = (~raw_strap) & 0x38
                parsed_reads["strap_0xb80f0022"] = {
                    "raw_u16": f"0x{raw_strap:04x}",
                    "boot_mode_selector": f"0x{selector:02x}",
                    "brk_bit6": (raw_strap >> 6) & 1,
                }
            elif command == display_call_line(APP_BOOT_MODE_ADDR, 1, 4):
                val = parse_display_words(
                    entry["body"] + ROOT_PROMPT, APP_BOOT_MODE_ADDR, 1, 4
                )[0]
                parsed_reads["app_boot_mode"] = val
            elif command == display_call_line(MGR_CAN_HANDLE_COUNT_ADDR, 1, 4):
                val = parse_display_words(
                    entry["body"] + ROOT_PROMPT, MGR_CAN_HANDLE_COUNT_ADDR, 1, 4
                )[0]
                parsed_reads["mgr_can_handle_count"] = val
            elif command == display_call_line(BOT_BANK0_FAMILY_ADDR, 1, 4):
                val = parse_display_words(
                    entry["body"] + ROOT_PROMPT, BOT_BANK0_FAMILY_ADDR, 1, 4
                )[0]
                parsed_reads["bot_bank0_family_word"] = hex32(val)
                parsed_reads["bot_bank0_family_ascii"] = val.to_bytes(4, "little")[
                    :3
                ].decode("ascii", errors="replace")
            elif command == display_call_line(BOT_BANK1_CMPL_ADDR, 1, 4):
                val = parse_display_words(
                    entry["body"] + ROOT_PROMPT, BOT_BANK1_CMPL_ADDR, 1, 4
                )[0]
                parsed_reads["bot_bank1_cmpl_word"] = hex32(val)
            results.append(entry)
        return {
            "schema_version": SCHEMA_VERSION,
            "banner_sha256": hashlib.sha256(banner.encode("ascii", errors="replace")).hexdigest(),
            "command_count": len(results),
            "parsed_reads": parsed_reads,
            "commands": results,
        }


@dataclass(frozen=True)
class FlashDumpPlan:
    """Deterministic chunk and hardware CRC-32 schedule for a read-only dump."""

    name: str
    start_address: int
    size_bytes: int
    chunk_bytes: int = DEFAULT_DUMP_CHUNK_BYTES
    sector_bytes: int = DEFAULT_DUMP_SECTOR_BYTES

    def validate(self) -> None:
        if self.start_address % 16 != 0:
            raise BenchConsoleError("dump start address must be 16-byte aligned")
        if self.size_bytes <= 0 or self.size_bytes % 16 != 0:
            raise BenchConsoleError("dump size must be positive and 16-byte aligned")
        if self.chunk_bytes <= 0 or self.chunk_bytes % 16 != 0:
            raise BenchConsoleError("dump chunk size must be 16-byte aligned")
        if self.chunk_bytes > 12288:
            raise BenchConsoleError("dump chunk exceeds safe 64 KiB response margin")
        if self.sector_bytes <= 0 or self.sector_bytes % self.chunk_bytes != 0:
            raise BenchConsoleError("sector size must be a positive multiple of chunk size")
        if self.size_bytes % self.chunk_bytes != 0:
            raise BenchConsoleError("dump size must be a multiple of chunk size")

    def summary(self) -> dict[str, Any]:
        self.validate()
        chunk_count = self.size_bytes // self.chunk_bytes
        sector_count = (self.size_bytes + self.sector_bytes - 1) // self.sector_bytes
        rows_per_chunk = self.chunk_bytes // 16
        est_ascii_per_chunk = rows_per_chunk * ASCII_BYTES_PER_16B_ROW + 32
        est_total_ascii = chunk_count * est_ascii_per_chunk + sector_count * 48
        return {
            "name": self.name,
            "start_address": hex32(self.start_address),
            "end_address": hex32(self.start_address + self.size_bytes),
            "size_bytes": self.size_bytes,
            "chunk_bytes": self.chunk_bytes,
            "chunk_words_u32": self.chunk_bytes // 4,
            "chunk_count": chunk_count,
            "sector_bytes": self.sector_bytes,
            "crc32_verification_calls": sector_count,
            "estimated_ascii_per_chunk_bytes": est_ascii_per_chunk,
            "fits_maximum_response_bytes": est_ascii_per_chunk < MAXIMUM_RESPONSE_BYTES,
            "estimated_total_ascii_bytes": est_total_ascii,
            "estimated_seconds_at_50kbps": round(est_total_ascii / 50_000.0, 1),
            "estimated_seconds_at_200kbps": round(est_total_ascii / 200_000.0, 1),
        }


class BenchFlashDumper:
    """Resumable, chunked, hardware-CRC-32-verified read-only NOR Flash dumper."""

    def __init__(
        self,
        transport: ByteTransport,
        *,
        line_ending: bytes = b"\r",
        timeout_seconds: float = 30.0,
        max_chunk_retries: int = 3,
        skip_blank_sectors: bool = False,
    ) -> None:
        self.transport = transport
        self.line_ending = line_ending
        self.timeout_seconds = timeout_seconds
        self.max_chunk_retries = max_chunk_retries
        self.skip_blank_sectors = skip_blank_sectors
        self.frames = ConsoleResponseFrameBuffer()

    def _sync_prompt(self) -> None:
        self.transport.write(self.line_ending)
        _read_until_root_prompt(
            self.transport,
            self.frames,
            timeout_seconds=self.timeout_seconds,
        )

    def _read_chunk(self, address: int, size_bytes: int) -> bytes:
        word_count = size_bytes // 4
        cmd = display_call_line(address, word_count, 4)
        last_error: Exception | None = None
        for _ in range(self.max_chunk_retries):
            try:
                self.transport.write(_encode_console_line(cmd, self.line_ending))
                frame = _read_until_root_prompt(
                    self.transport,
                    self.frames,
                    timeout_seconds=self.timeout_seconds,
                )
                words = parse_display_words(frame, address, word_count, 4)
                return b"".join(word.to_bytes(4, "little") for word in words)
            except (BenchConsoleError, ConsoleResponseSessionError) as error:
                last_error = error
                # Resynchronize to root prompt before retry
                self.frames = ConsoleResponseFrameBuffer()
                self._sync_prompt()
        raise BenchConsoleError(
            f"failed to dump chunk at {hex32(address)} after {self.max_chunk_retries} retries: {last_error}"
        )

    def _query_target_crc32(self, address: int, size_bytes: int) -> int:
        cmd = seeded_crc32_call_line(0, address, size_bytes)
        _validate_read_only_command(cmd)
        self.transport.write(_encode_console_line(cmd, self.line_ending))
        frame = _read_until_root_prompt(
            self.transport,
            self.frames,
            timeout_seconds=self.timeout_seconds,
        )
        return parse_call_result(frame)

    def _verify_target_crc32(self, address: int, data: bytes) -> int:
        expected_crc = zlib.crc32(data) & 0xFFFFFFFF
        target_crc = self._query_target_crc32(address, len(data))
        if target_crc != expected_crc:
            raise BenchConsoleError(
                f"target hardware CRC-32 mismatch at {hex32(address)} "
                f"(size {len(data)}): target={hex32(target_crc)}, local={hex32(expected_crc)}"
            )
        return target_crc

    def dump_region(
        self,
        plan: FlashDumpPlan,
        output_path: Path,
        *,
        progress_callback: Callable[[int, int], None] | None = None,
    ) -> dict[str, Any]:
        plan.validate()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        part_path = output_path.with_suffix(output_path.suffix + ".part")
        ckpt_path = output_path.with_suffix(output_path.suffix + ".checkpoint.json")

        verified_offset = 0
        sector_crcs: list[dict[str, Any]] = []
        if ckpt_path.is_file() and part_path.is_file():
            ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
            if (
                ckpt.get("start_address") == hex32(plan.start_address)
                and ckpt.get("size_bytes") == plan.size_bytes
                and ckpt.get("chunk_bytes") == plan.chunk_bytes
                and ckpt.get("sector_bytes") == plan.sector_bytes
            ):
                candidate_offset = int(ckpt.get("verified_offset", 0))
                if (
                    0 < candidate_offset <= plan.size_bytes
                    and candidate_offset % plan.sector_bytes == 0
                    and part_path.stat().st_size == candidate_offset
                ):
                    verified_offset = candidate_offset
                    sector_crcs = list(ckpt.get("sector_crcs", []))

        self._sync_prompt()

        mode = "r+b" if verified_offset > 0 else "wb"
        with part_path.open(mode) as handle:
            if verified_offset > 0:
                handle.seek(verified_offset)
                handle.truncate(verified_offset)

            offset = verified_offset
            while offset < plan.size_bytes:
                sector_len = min(plan.sector_bytes, plan.size_bytes - offset)
                sector_addr = plan.start_address + offset
                blank_ff = b"\xff" * sector_len
                if self.skip_blank_sectors:
                    pre_crc = self._query_target_crc32(sector_addr, sector_len)
                    if pre_crc == (zlib.crc32(blank_ff) & 0xFFFFFFFF):
                        sector_bytes = blank_ff
                        crc32_val = pre_crc
                        if progress_callback is not None:
                            progress_callback(offset + sector_len, plan.size_bytes)
                    else:
                        sector_bytes = b""
                        crc32_val = 0
                else:
                    sector_bytes = b""
                    crc32_val = 0

                if not sector_bytes:
                    sector_buf = bytearray()
                    chunk_off = 0
                    while chunk_off < sector_len:
                        chunk_addr = sector_addr + chunk_off
                        chunk_data = self._read_chunk(chunk_addr, plan.chunk_bytes)
                        sector_buf.extend(chunk_data)
                        chunk_off += plan.chunk_bytes
                        if progress_callback is not None:
                            progress_callback(offset + chunk_off, plan.size_bytes)

                    sector_bytes = bytes(sector_buf)
                    crc32_val = self._verify_target_crc32(sector_addr, sector_bytes)
                handle.write(sector_bytes)
                handle.flush()
                offset += sector_len
                sector_crcs.append(
                    {
                        "address": hex32(sector_addr),
                        "size_bytes": sector_len,
                        "crc32": hex32(crc32_val),
                    }
                )
                ckpt_path.write_text(
                    json.dumps(
                        {
                            "start_address": hex32(plan.start_address),
                            "size_bytes": plan.size_bytes,
                            "chunk_bytes": plan.chunk_bytes,
                            "sector_bytes": plan.sector_bytes,
                            "verified_offset": offset,
                            "sector_crcs": sector_crcs,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )

        # Finalize atomically after all sectors passed hardware CRC-32
        final_bytes = part_path.read_bytes()
        if len(final_bytes) != plan.size_bytes:
            raise BenchConsoleError("finalized dump size mismatch")
        whole_crc32 = self._verify_target_crc32(plan.start_address, final_bytes)
        part_path.replace(output_path)
        if ckpt_path.is_file():
            ckpt_path.unlink()

        return {
            "name": plan.name,
            "start_address": hex32(plan.start_address),
            "size_bytes": plan.size_bytes,
            "resumed_from_offset": verified_offset,
            "sector_count": len(sector_crcs),
            "whole_region_crc32": hex32(whole_crc32),
            "sha256": hashlib.sha256(final_bytes).hexdigest(),
            "output_path": str(output_path),
            "sector_crcs": sector_crcs,
        }


def _read_c_string(data: bytes, amap: AddressMap, addr: int, limit: int = 128) -> str:
    off = amap.address_to_offset(addr)
    raw = data[off : off + limit].split(b"\x00", 1)[0]
    return raw.decode("ascii")


def build_bench_evidence_report(app_path: Path = DEFAULT_APP_PATH) -> dict[str, Any]:
    """Verify all static console bench telemetry and NOR Flash dump contracts
    against the exact X2J92044 APP.BIN image.
    """

    app_data = app_path.read_bytes()
    app_sha256 = hashlib.sha256(app_data).hexdigest()
    if len(app_data) != EXPECTED_APP_SIZE or app_sha256 != EXPECTED_APP_SHA256:
        raise BenchConsoleError(
            f"APP.BIN identity mismatch: size={len(app_data)}, sha256={app_sha256}"
        )
    amap = AddressMap(APP_BASE_ADDRESS, len(app_data))

    # 1. Verify command registry SHA-256 and exact handler bindings
    reg_off = amap.address_to_offset(COMMAND_REGISTRY_START)
    reg_bytes = app_data[reg_off : reg_off + (COMMAND_REGISTRY_COUNT + 1) * 8]
    reg_sha256 = hashlib.sha256(reg_bytes).hexdigest()
    if reg_sha256 != COMMAND_TABLE_SHA256:
        raise BenchConsoleError("command registry SHA-256 mismatch")

    verified_commands: list[dict[str, Any]] = []
    for index, expected_name, expected_handler, role in VERIFIED_BENCH_HANDLERS:
        rec_addr = COMMAND_REGISTRY_START + index * 8
        name_ptr = read_u32(app_data, amap.address_to_offset(rec_addr))
        handler_addr = read_u32(app_data, amap.address_to_offset(rec_addr + 4))
        actual_name = _read_c_string(app_data, amap, name_ptr)
        if actual_name != expected_name or handler_addr != expected_handler:
            raise BenchConsoleError(
                f"command registry entry {index} mismatch: "
                f"got ({actual_name!r}, {hex32(handler_addr)})"
            )
        verified_commands.append(
            {
                "index": index,
                "name": actual_name,
                "handler_address": hex32(handler_addr),
                "role": role,
            }
        )

    # 2. Verify `d` handler wraps output in co(0x1e)/cf() console lock
    d_co_ptr = read_u32(app_data, amap.address_to_offset(DISPLAY_POOL_CO_PTR))
    d_cf_ptr = read_u32(app_data, amap.address_to_offset(DISPLAY_POOL_CF_PTR))
    if d_co_ptr != CONSOLE_LOCK_CO_ADDR or d_cf_ptr != CONSOLE_UNLOCK_CF_ADDR:
        raise BenchConsoleError("`d` handler console-lock literal pool mismatch")

    # 3. Verify `ms` handler calls memPartShow(*memSysPartId, type)
    ms_part_ptr = read_u32(app_data, amap.address_to_offset(MS_MEM_SYS_PART_PTR))
    ms_show_ptr = read_u32(app_data, amap.address_to_offset(MS_MEM_PART_SHOW_PTR))
    if ms_part_ptr != EXPECTED_MEM_SYS_PART_ADDR or ms_show_ptr != EXPECTED_MEM_PART_SHOW_ADDR:
        raise BenchConsoleError("`ms` handler memPartShow literal pool mismatch")

    # 4. Verify `verall` action-0 read-only branch prologue
    verall_off = amap.address_to_offset(0x082CD3CC)
    verall_entry_words = struct.unpack_from("<12H", app_data, verall_off)
    # 0x082cd3dc: mov r4,r12 (0x6c43 -> wait: verified bytes 4c64 = 0x644c mov r4,r12; 4824 = 0x2448 tst r4,r4; 138d = 0x8d13 bt/s)
    if verall_entry_words[8:11] != (0x644C, 0x2448, 0x8D13):
        raise BenchConsoleError(
            f"verall action-0 dispatch bytes mismatch: {[hex(w) for w in verall_entry_words[8:11]]}"
        )

    # 5. Validate all read-only telemetry commands against line-length and write guards
    telemetry_entries: list[dict[str, Any]] = []
    for cmd, desc in READ_ONLY_TELEMETRY_COMMANDS:
        _validate_read_only_command(cmd)
        encoded = _encode_console_line(cmd)
        telemetry_entries.append(
            {
                "command": cmd,
                "wire_bytes": len(encoded),
                "description": desc,
            }
        )

    # 6. Build deterministic NOR Flash / PROM dump plans
    dump_plans = [
        FlashDumpPlan("x2j_prom_blocks_0_8", PROM_BASE, PROM_SIZE).summary(),
        FlashDumpPlan("x2j_bot_trampoline_and_bank0", NOR_FLASH_BASE, NOR_FLASH_BANK0_SIZE).summary(),
        FlashDumpPlan("x2j_nor_flash_full_4mib", NOR_FLASH_BASE, NOR_FLASH_FULL_SIZE).summary(),
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "app_path": DEFAULT_APP_PATH.as_posix(),
            "app_size_bytes": len(app_data),
            "app_sha256": app_sha256,
            "command_registry_sha256": reg_sha256,
        },
        "verified_bench_handlers": verified_commands,
        "display_console_lock_contract": {
            "display_handler": hex32(DISPLAY_HANDLER_ADDR),
            "lock_co_literal_address": hex32(DISPLAY_POOL_CO_PTR),
            "lock_co_target": hex32(d_co_ptr),
            "unlock_cf_literal_address": hex32(DISPLAY_POOL_CF_PTR),
            "unlock_cf_target": hex32(d_cf_ptr),
            "note": "`d` acquires recursive console lock co(0x1e) before printing rows and releases cf() before returning to xanavi>.",
        },
        "mem_show_contract": {
            "ms_handler": hex32(MS_HANDLER_ADDR),
            "mem_sys_part_id_ptr": hex32(ms_part_ptr),
            "mem_part_show_target": hex32(ms_show_ptr),
        },
        "crc32_verification_contract": {
            "function_address": hex32(CRC32_FUNCTION_ADDRESS),
            "sample_64k_call": seeded_crc32_call_line(0, NOR_FLASH_BASE, DEFAULT_DUMP_SECTOR_BYTES),
        },
        "read_only_telemetry_suite": telemetry_entries,
        "nor_flash_dump_plans": dump_plans,
        "usb_cdc_host_adapter_contract": {
            "vid": "0x04a4",
            "pid": "0x0083",
            "target_tty_options": "0x7f (OPT_TERMINAL: echo ON, CR<->LF ON, canonical line mode ON)",
            "host_tty_mode": "POSIX raw mode (CLOCAL | CREAD, VMIN=0, VTIME=0)",
            "supported_sessions": [
                "ResponsePacedMfdpSession",
                "ResponsePacedMfm1Session",
                "BenchReadOnlyCollector",
                "BenchFlashDumper",
            ],
        },
    }


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify bench console contracts or run POSIX TTY read-only telemetry / NOR Flash dumps."
    )
    parser.add_argument(
        "--app",
        type=Path,
        default=DEFAULT_APP_PATH,
        help="Path to X2J92044 APP.BIN for static verification",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Write static bench evidence JSON to this path",
    )
    parser.add_argument(
        "--check",
        type=Path,
        help="Verify generated static evidence matches an existing JSON file",
    )
    parser.add_argument(
        "--port",
        type=str,
        help="Live USB CDC-ACM serial device path (only opened when explicitly requested)",
    )
    parser.add_argument(
        "--collect-telemetry",
        type=Path,
        help="With --port, run the read-only telemetry suite and write JSON here",
    )
    parser.add_argument(
        "--dump-region",
        choices=("prom-config", "prom", "bank0", "full"),
        help="With --port and --dump-out, run a resumable CRC-32-verified read-only NOR Flash dump",
    )
    parser.add_argument(
        "--dump-out",
        type=Path,
        help="Destination file path for --dump-region",
    )
    parser.add_argument(
        "--chunk-bytes",
        type=int,
        default=1024,
        help="Bytes per `d` command during live dump (default: 1024 for /tyCo/usb reliability)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-command response timeout in seconds for live TTY sessions (default: 30.0)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    if args.port is not None:
        transport = open_serial_transport(args.port, error_cls=BenchConsoleError)
        try:
            if args.collect_telemetry is not None:
                collector = BenchReadOnlyCollector(transport)
                report = collector.collect_all()
                args.collect_telemetry.parent.mkdir(parents=True, exist_ok=True)
                args.collect_telemetry.write_text(
                    json.dumps(report, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            elif args.dump_region is not None:
                if args.dump_out is None:
                    raise BenchConsoleError("--dump-region requires --dump-out")
                plan_map = {
                    "prom-config": FlashDumpPlan(
                        "x2j_prom_config_sector_64k",
                        0xA03F0000,
                        0x10000,
                        chunk_bytes=args.chunk_bytes,
                    ),
                    "prom": FlashDumpPlan(
                        "x2j_prom_blocks_0_8",
                        PROM_BASE,
                        PROM_SIZE,
                        chunk_bytes=args.chunk_bytes,
                    ),
                    "bank0": FlashDumpPlan(
                        "x2j_bot_trampoline_and_bank0",
                        NOR_FLASH_BASE,
                        NOR_FLASH_BANK0_SIZE,
                        chunk_bytes=args.chunk_bytes,
                    ),
                    "full": FlashDumpPlan(
                        "x2j_nor_flash_full_4mib",
                        NOR_FLASH_BASE,
                        NOR_FLASH_FULL_SIZE,
                        chunk_bytes=args.chunk_bytes,
                    ),
                }
                dumper = BenchFlashDumper(
                    transport,
                    timeout_seconds=args.timeout,
                    skip_blank_sectors=True,
                )
                start_t = time.monotonic()

                def _progress(done: int, total: int) -> None:
                    if done == total or done % 8192 == 0:
                        elapsed = max(time.monotonic() - start_t, 0.001)
                        pct = 100.0 * done / total
                        print(
                            f"[{pct:5.1f}%] {done}/{total} B ({done / elapsed:.0f} B/s)",
                            file=sys.stderr,
                            flush=True,
                        )

                summary = dumper.dump_region(
                    plan_map[args.dump_region],
                    args.dump_out,
                    progress_callback=_progress,
                )
                print(json.dumps(summary, indent=2, sort_keys=True))
            else:
                raise BenchConsoleError("--port requires --collect-telemetry or --dump-region")
        finally:
            transport.close()
        return 0

    report = build_bench_evidence_report(args.app)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if rendered != expected:
            print(f"ERROR: bench evidence differs from {args.check}", file=sys.stderr)
            return 1
        print(f"OK: bench evidence matches {args.check}")
        return 0
    if args.output is None:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Wire protocol parsing, framing, constants, and validation for xanavi> console."""

from __future__ import annotations

from pathlib import Path
import re
import time
from typing import Protocol

from tools.app_console_ram_transport import (
    CRC32_FUNCTION_ADDRESS,
    MAXIMUM_CONSOLE_LINE_BYTES,
    hex32,
)

ROOT_PROMPT = "xanavi>"
DISPLAY_COMMAND = "d"
MAXIMUM_RESPONSE_BYTES = 65536


class ConsoleResponseSessionError(ValueError):
    """Raised when a console response violates the xanavi> wire format."""


class BenchConsoleError(RuntimeError):
    """Raised when the serial adapter, telemetry collector, or dumper fails."""


class ByteTransport(Protocol):
    """Minimal non-blocking byte stream transport (POSIX TTY, PTY, or mock)."""

    def write(self, data: bytes) -> int: ...
    def read(self, max_bytes: int, timeout_seconds: float) -> bytes: ...
    def close(self) -> None: ...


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


def has_call_response(
    raw: bytes | bytearray,
    cmd_prefix: bytes | None = None,
) -> bool:
    """Return True once `value = ... xanavi>` appears after the echoed command."""
    start = 0
    if cmd_prefix is not None:
        echo_idx = raw.rfind(cmd_prefix)
        if echo_idx < 0:
            return False
        start = echo_idx + len(cmd_prefix)
    val_idx = raw.find(b"value =", start)
    return val_idx >= 0 and raw.find(b"xanavi>", val_idx) >= 0


def trim_call_response(
    raw: bytes,
    cmd_prefix: bytes | None = None,
) -> bytes:
    """Isolate a single `call` response frame between command echo and `xanavi>`."""
    view = raw
    if cmd_prefix is not None:
        echo_idx = view.rfind(cmd_prefix)
        if echo_idx >= 0:
            view = view[echo_idx:]
    val_idx = view.find(b"value =")
    if val_idx >= 0:
        prompt_idx = view.find(b"xanavi>", val_idx)
        if prompt_idx >= 0:
            return b"\n" + view[: prompt_idx + len(b"xanavi>")]
    return view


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
    value_pattern = re.compile(rf"(?<![0-9a-f])([0-9a-f]{{{digits}}})(?![0-9a-f])")
    rows: dict[int, tuple[int, ...]] = {}
    for match in row_pattern.finditer(body):
        row_address = int(match.group(1), 16)
        value_area = match.group(2).split("  *", 1)[0]
        values = tuple(int(token, 16) for token in value_pattern.findall(value_area))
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

COMMAND_REGISTRY_START = 0x09F4FE48
COMMAND_REGISTRY_COUNT = 254

VERIFIED_BENCH_HANDLERS: tuple[tuple[int, str, int, str], ...] = (
    (8, "proms", 0x0820DF64, "Show 9 PROM block status and mirror map"),
    (13, "ver", 0x082BFEC8, "Show BOT (flash) and APP (HDD) version headers"),
    (36, "m", 0x0820C5CC, "Interactive memory write (used only by MFDP/MFM1 sessions)"),
    (37, "d", 0x0820C75C, "Memory display wrapped by co(0x1e)/cf() console lock"),
    (38, "ms", 0x09342D20, "VxWorks memPartShow(*memSysPartId, type)"),
    (
        69,
        "call",
        0x082BFDE8,
        "Indirect call (used for read-only CRC-32 and module events)",
    ),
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

STRAP_REGISTER_ADDR = 0xB80F0022
APP_BOOT_MODE_ADDR = 0x09F74810
MGR_CAN_HANDLE_COUNT_ADDR = 0x0A01EAD4
BOT_BANK0_FAMILY_ADDR = 0xA00110DC
BOT_BANK1_CMPL_ADDR = 0xA0181000

NOR_FLASH_BASE = 0xA0000000
NOR_FLASH_FULL_SIZE = 0x00400000
NOR_FLASH_BANK0_SIZE = 0x00180000
PROM_BASE = 0xA0380000
PROM_SIZE = 0x00080000

DEFAULT_DUMP_CHUNK_BYTES = 4096
DEFAULT_DUMP_SECTOR_BYTES = 65536
ASCII_BYTES_PER_16B_ROW = 71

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
    (
        display_call_line(STRAP_REGISTER_ADDR, 1, 2),
        "Raw 16-bit hardware strap register 0xb80f0022",
    ),
    (display_call_line(APP_BOOT_MODE_ADDR, 1, 4), "Latched APP boot mode (1..8)"),
    (
        display_call_line(MGR_CAN_HANDLE_COUNT_ADDR, 1, 4),
        "Live MGR_CAN allocated handle count",
    ),
    (
        display_call_line(BOT_BANK0_FAMILY_ADDR, 1, 4),
        "Installed BOT Bank0 family bytes at 0xa00110dc",
    ),
    (
        display_call_line(BOT_BANK1_CMPL_ADDR, 1, 4),
        "Installed BOT Bank1/OPNG CMPL marker at 0xa0181000",
    ),
)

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

"""Generate a bounded xanavi console transcript for exact RAM staging."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING, Any
import zlib

if TYPE_CHECKING:
    from collections.abc import Sequence

SCHEMA_VERSION = 1
UINT32_LIMIT = 1 << 32
TARGET_APP_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
COMMAND_TABLE_SHA256 = (
    "d9ecc788014256e1adb45ff53babd7c66586282b768e93c9b4c0a69a4816fb30"
)
CRC32_FUNCTION_ADDRESS = 0x0905D4E0
CACHE_SYNC_FUNCTION_ADDRESS = 0x092E2E40
MEMORY_COMMAND = "m"
CALL_COMMAND = "call"
MEMORY_MODE_TERMINATOR = "q"
MAXIMUM_CONSOLE_LINE_BYTES = 79


class ConsoleRamTransportError(ValueError):
    """Raised when a bounded transcript cannot be generated or verified."""


def hex32(value: int) -> str:
    """Render one unsigned target word."""

    if value < 0 or value >= UINT32_LIMIT:
        raise ConsoleRamTransportError(f"value outside uint32: {value}")
    return f"0x{value:08x}"


def hex_exclusive_boundary(value: int) -> str:
    """Render an exclusive interval boundary in the uint32 address space."""

    if value < 0 or value > UINT32_LIMIT:
        raise ConsoleRamTransportError(
            f"exclusive boundary outside uint32 address space: {value}"
        )
    if value == UINT32_LIMIT:
        return "0x100000000"
    return hex32(value)


def parse_uint32(value: str) -> int:
    """Parse one CLI integer constrained to a target uint32."""

    try:
        parsed = int(value, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid integer: {value}") from error
    if parsed < 0 or parsed >= UINT32_LIMIT:
        raise argparse.ArgumentTypeError(f"integer outside uint32: {value}")
    return parsed


def parse_exclusive_boundary(value: str) -> int:
    """Parse an exclusive interval end, allowing exactly 2**32."""

    try:
        parsed = int(value, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid integer: {value}") from error
    if parsed < 0 or parsed > UINT32_LIMIT:
        raise argparse.ArgumentTypeError(
            f"exclusive boundary outside uint32 address space: {value}"
        )
    return parsed


@dataclass(frozen=True)
class MemoryWriteSession:
    """One interactive `m` session with a fixed native access width."""

    payload_offset: int
    destination_address: int
    access_width_bytes: int
    values: tuple[int, ...]

    @property
    def size_bytes(self) -> int:
        return len(self.values) * self.access_width_bytes

    @property
    def end_address_exclusive(self) -> int:
        return self.destination_address + self.size_bytes

    def lines(self) -> list[str]:
        digits = self.access_width_bytes * 2
        header = (
            f"{MEMORY_COMMAND} {hex32(self.destination_address)},"
            f"{self.access_width_bytes}"
        )
        result = [header]
        result.extend(f"{value:0{digits}x}" for value in self.values)
        result.append(MEMORY_MODE_TERMINATOR)
        return result

    def manifest_record(self) -> dict[str, Any]:
        return {
            "payload_offset": self.payload_offset,
            "destination_address": hex32(self.destination_address),
            "end_address_exclusive": hex_exclusive_boundary(self.end_address_exclusive),
            "access_width_bytes": self.access_width_bytes,
            "item_count": len(self.values),
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class ReplayedTranscript:
    """Writes and calls recovered from one generated transcript."""

    memory: dict[int, int]
    calls: tuple[str, ...]


@dataclass(frozen=True)
class GeneratedTransport:
    """Deterministic transcript and its self-contained manifest."""

    transcript: str
    manifest: dict[str, Any]


def _validate_interval(
    payload_size: int,
    destination_address: int,
    allowed_start: int,
    allowed_end_exclusive: int,
) -> int:
    if payload_size <= 0:
        raise ConsoleRamTransportError("payload must not be empty")
    if payload_size >= UINT32_LIMIT:
        raise ConsoleRamTransportError("payload size does not fit uint32")
    if allowed_start < 0 or allowed_start >= UINT32_LIMIT:
        raise ConsoleRamTransportError("allowed start is outside uint32")
    if allowed_end_exclusive <= allowed_start:
        raise ConsoleRamTransportError("allowed interval must be nonempty")
    if allowed_end_exclusive > UINT32_LIMIT:
        raise ConsoleRamTransportError("allowed end exceeds address space")
    if destination_address < 0 or destination_address >= UINT32_LIMIT:
        raise ConsoleRamTransportError("destination is outside uint32")

    end_address_exclusive = destination_address + payload_size
    if end_address_exclusive > UINT32_LIMIT:
        raise ConsoleRamTransportError("payload wraps the address space")
    if destination_address < allowed_start:
        raise ConsoleRamTransportError("destination precedes allowed interval")
    if end_address_exclusive > allowed_end_exclusive:
        raise ConsoleRamTransportError("payload exceeds allowed interval")
    return end_address_exclusive


def build_memory_write_sessions(
    payload: bytes,
    destination_address: int,
) -> tuple[MemoryWriteSession, ...]:
    """Encode exact bytes using aligned native words and byte-width edges."""

    if not payload:
        raise ConsoleRamTransportError("payload must not be empty")
    if destination_address < 0 or destination_address >= UINT32_LIMIT:
        raise ConsoleRamTransportError("destination is outside uint32")
    if destination_address + len(payload) > UINT32_LIMIT:
        raise ConsoleRamTransportError("payload wraps the address space")

    sessions: list[MemoryWriteSession] = []
    payload_offset = 0
    leading_size = min((-destination_address) & 3, len(payload))
    if leading_size:
        values = tuple(payload[:leading_size])
        sessions.append(
            MemoryWriteSession(
                payload_offset=0,
                destination_address=destination_address,
                access_width_bytes=1,
                values=values,
            )
        )
        payload_offset = leading_size

    word_count = (len(payload) - payload_offset) // 4
    if word_count:
        word_bytes = payload[payload_offset : payload_offset + word_count * 4]
        values = tuple(
            int.from_bytes(word_bytes[index : index + 4], "little")
            for index in range(0, len(word_bytes), 4)
        )
        sessions.append(
            MemoryWriteSession(
                payload_offset=payload_offset,
                destination_address=destination_address + payload_offset,
                access_width_bytes=4,
                values=values,
            )
        )
        payload_offset += len(word_bytes)

    if payload_offset < len(payload):
        values = tuple(payload[payload_offset:])
        sessions.append(
            MemoryWriteSession(
                payload_offset=payload_offset,
                destination_address=destination_address + payload_offset,
                access_width_bytes=1,
                values=values,
            )
        )

    if not sessions:
        raise ConsoleRamTransportError("no memory-write sessions were generated")
    return tuple(sessions)


def crc32_call_line(destination_address: int, payload_size: int) -> str:
    return (
        f"{CALL_COMMAND} {hex32(CRC32_FUNCTION_ADDRESS)},0,"
        f"{hex32(destination_address)},{hex32(payload_size)}"
    )


def cache_sync_call_line(destination_address: int, payload_size: int) -> str:
    return (
        f"{CALL_COMMAND} {hex32(CACHE_SYNC_FUNCTION_ADDRESS)},"
        f"{hex32(destination_address)},{hex32(payload_size)}"
    )


def render_transcript(
    sessions: Sequence[MemoryWriteSession],
    destination_address: int,
    payload_size: int,
    *,
    executable: bool,
) -> str:
    lines: list[str] = []
    for session in sessions:
        lines.extend(session.lines())
    lines.append(crc32_call_line(destination_address, payload_size))
    if executable:
        lines.append(cache_sync_call_line(destination_address, payload_size))

    for line in lines:
        try:
            encoded = line.encode("ascii")
        except UnicodeEncodeError as error:
            raise ConsoleRamTransportError("transcript is not ASCII") from error
        if len(encoded) > MAXIMUM_CONSOLE_LINE_BYTES:
            raise ConsoleRamTransportError(
                f"console line exceeds {MAXIMUM_CONSOLE_LINE_BYTES} bytes"
            )
    return "\n".join(lines) + "\n"


MEMORY_START_PATTERN = re.compile(r"^m (0x[0-9a-f]{8}),(1|4)$")
CALL_PATTERN = re.compile(r"^call 0x[0-9a-f]{8}(?:,(?:0|0x[0-9a-f]{8})){1,10}$")


def _apply_memory_value(
    memory: dict[int, int],
    current_address: int,
    current_width: int,
    line: str,
    line_number: int,
) -> int:
    expected_digits = current_width * 2
    if re.fullmatch(rf"[0-9a-f]{{{expected_digits}}}", line) is None:
        raise ConsoleRamTransportError(
            f"invalid memory value on line {line_number}: {line!r}"
        )
    value = int(line, 16)
    for byte_index in range(current_width):
        address = current_address + byte_index
        if address >= UINT32_LIMIT:
            raise ConsoleRamTransportError("memory write wraps address space")
        if address in memory:
            raise ConsoleRamTransportError(
                f"duplicate memory write at {hex32(address)}"
            )
        memory[address] = (value >> (byte_index * 8)) & 0xFF
    return current_address + current_width


def replay_transcript(transcript: str) -> ReplayedTranscript:
    """Strictly replay the subset emitted by this generator."""

    memory: dict[int, int] = {}
    calls: list[str] = []
    current_address: int | None = None
    current_width = 0

    for line_number, line in enumerate(transcript.splitlines(), start=1):
        if current_address is None:
            memory_match = MEMORY_START_PATTERN.fullmatch(line)
            if memory_match is not None:
                current_address = int(memory_match.group(1), 16)
                current_width = int(memory_match.group(2), 10)
                if current_address % current_width:
                    raise ConsoleRamTransportError(
                        f"unaligned memory session on line {line_number}"
                    )
                continue
            if CALL_PATTERN.fullmatch(line) is not None:
                calls.append(line)
                continue
            raise ConsoleRamTransportError(
                f"unsupported transcript line {line_number}: {line!r}"
            )

        if line == MEMORY_MODE_TERMINATOR:
            current_address = None
            current_width = 0
            continue

        current_address = _apply_memory_value(
            memory, current_address, current_width, line, line_number
        )

    if current_address is not None:
        raise ConsoleRamTransportError("unterminated interactive memory session")
    return ReplayedTranscript(memory=memory, calls=tuple(calls))


def verify_generated_transport(
    payload: bytes,
    destination_address: int,
    transcript: str,
    *,
    executable: bool,
) -> ReplayedTranscript:
    replayed = replay_transcript(transcript)
    expected_memory = {
        destination_address + index: value for index, value in enumerate(payload)
    }
    if replayed.memory != expected_memory:
        raise ConsoleRamTransportError(
            "replayed memory does not match the exact payload interval"
        )

    expected_calls = [crc32_call_line(destination_address, len(payload))]
    if executable:
        expected_calls.append(cache_sync_call_line(destination_address, len(payload)))
    if replayed.calls != tuple(expected_calls):
        raise ConsoleRamTransportError("verification call sequence mismatch")
    return replayed


def generate_transport(
    payload: bytes,
    destination_address: int,
    allowed_start: int,
    allowed_end_exclusive: int,
    *,
    executable: bool = False,
) -> GeneratedTransport:
    """Build and independently replay one bounded logical transcript."""

    payload = bytes(payload)
    end_address_exclusive = _validate_interval(
        len(payload),
        destination_address,
        allowed_start,
        allowed_end_exclusive,
    )
    sessions = build_memory_write_sessions(payload, destination_address)
    transcript = render_transcript(
        sessions,
        destination_address,
        len(payload),
        executable=executable,
    )
    replayed = verify_generated_transport(
        payload,
        destination_address,
        transcript,
        executable=executable,
    )

    payload_sha256 = hashlib.sha256(payload).hexdigest()
    payload_crc32 = zlib.crc32(payload) & 0xFFFFFFFF
    signed_crc32 = (
        payload_crc32 if payload_crc32 < 0x80000000 else payload_crc32 - UINT32_LIMIT
    )
    transcript_bytes = transcript.encode("ascii")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "target": {
            "app_sha256": TARGET_APP_SHA256,
            "command_table_sha256": COMMAND_TABLE_SHA256,
            "console_prompt": "xanavi>",
            "memory_write_command": MEMORY_COMMAND,
            "call_command": CALL_COMMAND,
            "crc32_function_address": hex32(CRC32_FUNCTION_ADDRESS),
            "cache_sync_function_address": hex32(CACHE_SYNC_FUNCTION_ADDRESS),
        },
        "payload": {
            "size_bytes": len(payload),
            "sha256": payload_sha256,
            "crc32": hex32(payload_crc32),
            "executable": executable,
        },
        "destination": {
            "start_address": hex32(destination_address),
            "end_address_exclusive": hex_exclusive_boundary(end_address_exclusive),
            "allowed_start_address": hex32(allowed_start),
            "allowed_end_address_exclusive": hex_exclusive_boundary(
                allowed_end_exclusive
            ),
        },
        "encoding": {
            "target_byte_order": "little",
            "word_access_width_bytes": 4,
            "edge_access_width_bytes": 1,
            "memory_mode_terminator": MEMORY_MODE_TERMINATOR,
            "write_sessions": [session.manifest_record() for session in sessions],
        },
        "verification": {
            "replayed_byte_count": len(replayed.memory),
            "replayed_payload_sha256": hashlib.sha256(
                bytes(
                    replayed.memory[address]
                    for address in range(destination_address, end_address_exclusive)
                )
            ).hexdigest(),
            "crc32_call": crc32_call_line(destination_address, len(payload)),
            "expected_crc32_unsigned": payload_crc32,
            "expected_crc32_signed": signed_crc32,
            "expected_crc32_console_output": (
                f"\nvalue = {signed_crc32}, = 0x{payload_crc32:x}\n"
            ),
            "cache_sync_call": (
                cache_sync_call_line(destination_address, len(payload))
                if executable
                else None
            ),
        },
        "transcript": {
            "encoding": "ASCII",
            "line_count": len(transcript.splitlines()),
            "size_bytes": len(transcript_bytes),
            "sha256": hashlib.sha256(transcript_bytes).hexdigest(),
        },
        "safety": {
            "automatic_serial_io": False,
            "crc_result_automatically_compared": False,
            "hardware_execution_verified": False,
            "raw_unpaced_stream_verified": False,
            "adoption_call_included": False,
            "direct_publication_writes_included": False,
            "allowed_interval_status": (
                "caller-declared; allocation ownership is not proven by this tool"
            ),
            "required_pacing": (
                "Send one line only after the corresponding console prompt; "
                "raw bulk streaming is not verified."
            ),
            "required_next_gate": (
                "Compare the returned CRC-32 before invoking a separately "
                "verified bounded adoption entry."
            ),
        },
    }
    return GeneratedTransport(transcript=transcript, manifest=manifest)


def _prepare_outputs(
    input_path: Path,
    transcript_path: Path,
    manifest_path: Path,
    *,
    force: bool,
) -> None:
    resolved_input = input_path.resolve()
    resolved_outputs = (transcript_path.resolve(), manifest_path.resolve())
    if resolved_outputs[0] == resolved_outputs[1]:
        raise ConsoleRamTransportError(
            "transcript and manifest outputs must be different"
        )
    if resolved_input in resolved_outputs:
        raise ConsoleRamTransportError("output must not replace the input payload")
    for path in (transcript_path, manifest_path):
        if path.exists() and not force:
            raise ConsoleRamTransportError(
                f"output already exists without --force: {path}"
            )
        path.parent.mkdir(parents=True, exist_ok=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Generate but do not transmit a bounded xanavi console RAM transcript."
        )
    )
    parser.add_argument("payload", type=Path, help="exact local payload")
    parser.add_argument(
        "--destination",
        type=parse_uint32,
        required=True,
        help="verified destination start address",
    )
    parser.add_argument(
        "--allowed-start",
        type=parse_uint32,
        required=True,
        help="inclusive start of the separately verified staging interval",
    )
    parser.add_argument(
        "--allowed-end",
        type=parse_exclusive_boundary,
        required=True,
        help="exclusive end of the separately verified staging interval",
    )
    parser.add_argument(
        "--executable",
        action="store_true",
        help="append the verified combined cache-sync call",
    )
    parser.add_argument(
        "--transcript",
        type=Path,
        required=True,
        help="ASCII transcript output path",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="JSON manifest output path",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace the two declared generated outputs",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        payload = args.payload.read_bytes()
        generated = generate_transport(
            payload,
            args.destination,
            args.allowed_start,
            args.allowed_end,
            executable=args.executable,
        )
        _prepare_outputs(
            args.payload,
            args.transcript,
            args.manifest,
            force=args.force,
        )
        args.transcript.write_text(generated.transcript, encoding="ascii")
        args.manifest.write_text(
            json.dumps(generated.manifest, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except (ConsoleRamTransportError, OSError) as error:
        parser.error(str(error))

    summary = {
        "payload_sha256": generated.manifest["payload"]["sha256"],
        "payload_size_bytes": generated.manifest["payload"]["size_bytes"],
        "transcript": str(args.transcript),
        "manifest": str(args.manifest),
        "hardware_changed": False,
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

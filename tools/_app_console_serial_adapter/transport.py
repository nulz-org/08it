"""POSIX TTY transport, read-only telemetry collector, and resumable flash dumper."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
import select
import termios
import tty
from typing import TYPE_CHECKING, Any
import zlib

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from pathlib import Path

from tools._app_console_serial_adapter.wire import (
    APP_BOOT_MODE_ADDR,
    ASCII_BYTES_PER_16B_ROW,
    BOT_BANK0_FAMILY_ADDR,
    BOT_BANK1_CMPL_ADDR,
    DEFAULT_DUMP_CHUNK_BYTES,
    DEFAULT_DUMP_SECTOR_BYTES,
    MAXIMUM_RESPONSE_BYTES,
    MGR_CAN_HANDLE_COUNT_ADDR,
    READ_ONLY_TELEMETRY_COMMANDS,
    ROOT_PROMPT,
    SCHEMA_VERSION,
    STRAP_REGISTER_ADDR,
    BenchConsoleError,
    ByteTransport,
    ConsoleResponseFrameBuffer,
    ConsoleResponseSessionError,
    _encode_console_line,
    _read_until_root_prompt,
    _validate_read_only_command,
    display_call_line,
    parse_call_result,
    parse_display_words,
    require_root_prompt,
    seeded_crc32_call_line,
)
from tools.app_console_ram_transport import hex32


class PosixTtyTransport:
    """Zero-dependency POSIX TTY transport configured in raw mode for /tyCo/usb."""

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
    ) -> PosixTtyTransport:
        flags = os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK
        fd = os.open(str(device_path), flags)
        return cls(fd, owns_fd=True, configure_raw=True, baud_rate=baud_rate)

    def write(self, data: bytes) -> int:
        if self._closed:
            raise BenchConsoleError("transport is closed")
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
        ready, _, _ = select.select([self._fd], [], [], max(0.0, timeout_seconds))
        if not ready:
            return b""
        try:
            return os.read(self._fd, max_bytes)
        except BlockingIOError:
            return b""
        except OSError as error:
            raise BenchConsoleError(f"TTY read failed: {error}") from error

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._saved_termios is not None:
            with contextlib.suppress(OSError):
                termios.tcsetattr(self._fd, termios.TCSANOW, self._saved_termios)
        if self._owns_fd:
            os.close(self._fd)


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
            _record_parsed_read(command, entry["body"], parsed_reads)
            results.append(entry)
        return {
            "schema_version": SCHEMA_VERSION,
            "banner_sha256": hashlib.sha256(
                banner.encode("ascii", errors="replace")
            ).hexdigest(),
            "command_count": len(results),
            "parsed_reads": parsed_reads,
            "commands": results,
        }


def _record_parsed_read(command: str, body: str, parsed_reads: dict[str, Any]) -> None:
    framed = body + ROOT_PROMPT
    if command == display_call_line(STRAP_REGISTER_ADDR, 1, 2):
        raw_strap = parse_display_words(framed, STRAP_REGISTER_ADDR, 1, 2)[0]
        selector = (~raw_strap) & 0x38
        parsed_reads["strap_0xb80f0022"] = {
            "raw_u16": f"0x{raw_strap:04x}",
            "boot_mode_selector": f"0x{selector:02x}",
            "brk_bit6": (raw_strap >> 6) & 1,
        }
    elif command == display_call_line(APP_BOOT_MODE_ADDR, 1, 4):
        parsed_reads["app_boot_mode"] = parse_display_words(
            framed, APP_BOOT_MODE_ADDR, 1, 4
        )[0]
    elif command == display_call_line(MGR_CAN_HANDLE_COUNT_ADDR, 1, 4):
        parsed_reads["mgr_can_handle_count"] = parse_display_words(
            framed, MGR_CAN_HANDLE_COUNT_ADDR, 1, 4
        )[0]
    elif command == display_call_line(BOT_BANK0_FAMILY_ADDR, 1, 4):
        val = parse_display_words(framed, BOT_BANK0_FAMILY_ADDR, 1, 4)[0]
        parsed_reads["bot_bank0_family_word"] = hex32(val)
        parsed_reads["bot_bank0_family_ascii"] = val.to_bytes(4, "little")[:3].decode(
            "ascii", errors="replace"
        )
    elif command == display_call_line(BOT_BANK1_CMPL_ADDR, 1, 4):
        val = parse_display_words(framed, BOT_BANK1_CMPL_ADDR, 1, 4)[0]
        parsed_reads["bot_bank1_cmpl_word"] = hex32(val)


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
            raise BenchConsoleError(
                "sector size must be a positive multiple of chunk size"
            )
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

    def _load_checkpoint(
        self, plan: FlashDumpPlan, ckpt_path: Path, part_path: Path
    ) -> tuple[int, list[dict[str, Any]]]:
        if not (ckpt_path.is_file() and part_path.is_file()):
            return 0, []
        ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
        if not (
            ckpt.get("start_address") == hex32(plan.start_address)
            and ckpt.get("size_bytes") == plan.size_bytes
            and ckpt.get("chunk_bytes") == plan.chunk_bytes
            and ckpt.get("sector_bytes") == plan.sector_bytes
        ):
            return 0, []
        candidate_offset = int(ckpt.get("verified_offset", 0))
        if (
            0 < candidate_offset <= plan.size_bytes
            and candidate_offset % plan.sector_bytes == 0
            and part_path.stat().st_size == candidate_offset
        ):
            return candidate_offset, list(ckpt.get("sector_crcs", []))
        return 0, []

    def _read_sector(
        self,
        plan: FlashDumpPlan,
        offset: int,
        sector_len: int,
        progress_callback: Callable[[int, int], None] | None,
    ) -> tuple[bytes, int]:
        sector_addr = plan.start_address + offset
        if self.skip_blank_sectors:
            blank_ff = b"\xff" * sector_len
            pre_crc = self._query_target_crc32(sector_addr, sector_len)
            if pre_crc == (zlib.crc32(blank_ff) & 0xFFFFFFFF):
                if progress_callback is not None:
                    progress_callback(offset + sector_len, plan.size_bytes)
                return blank_ff, pre_crc

        sector_buf = bytearray()
        chunk_off = 0
        while chunk_off < sector_len:
            chunk_data = self._read_chunk(sector_addr + chunk_off, plan.chunk_bytes)
            sector_buf.extend(chunk_data)
            chunk_off += plan.chunk_bytes
            if progress_callback is not None:
                progress_callback(offset + chunk_off, plan.size_bytes)

        sector_bytes = bytes(sector_buf)
        crc32_val = self._verify_target_crc32(sector_addr, sector_bytes)
        return sector_bytes, crc32_val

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

        verified_offset, sector_crcs = self._load_checkpoint(plan, ckpt_path, part_path)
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
                sector_bytes, crc32_val = self._read_sector(
                    plan, offset, sector_len, progress_callback
                )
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

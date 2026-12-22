"""Tests for tools/app_console_serial_adapter.py over POSIX PTY and static evidence."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
from typing import TYPE_CHECKING
import zlib

import pytest

if TYPE_CHECKING:
    from collections.abc import Sequence

if sys.platform != "win32":
    import pty
    import select

from tools.app_console_ram_transport import CRC32_FUNCTION_ADDRESS, hex32
from tools.app_console_serial_adapter import (
    APP_BOOT_MODE_ADDR,
    BOT_BANK0_FAMILY_ADDR,
    BOT_BANK1_CMPL_ADDR,
    DEFAULT_APP_PATH,
    DEFAULT_OUTPUT_PATH,
    MGR_CAN_HANDLE_COUNT_ADDR,
    NOR_FLASH_BASE,
    ROOT_PROMPT,
    STRAP_REGISTER_ADDR,
    BenchConsoleError,
    BenchFlashDumper,
    BenchReadOnlyCollector,
    ConsoleResponseSessionError,
    FlashDumpPlan,
    PosixTtyTransport,
    _build_arg_parser,
    _validate_read_only_command,
    build_bench_evidence_report,
    display_call_line,
    seeded_crc32_call_line,
)

ROOT = Path(__file__).resolve().parents[1]


def render_call_response(value: int) -> str:
    unsigned = value & 0xFFFFFFFF
    signed = unsigned if unsigned < 0x80000000 else unsigned - (1 << 32)
    return f"\nvalue = {signed}, = 0x{unsigned:x}\n\n{ROOT_PROMPT}"


def render_memory_prompt(address: int, width_bytes: int, value: int = 0) -> str:
    digits = width_bytes * 2
    mask = (1 << (width_bytes * 8)) - 1
    return f"{address:08x}:  {value & mask:0{digits}x}-"


def render_display_response(
    address: int,
    values: Sequence[int],
    width_bytes: int,
) -> str:
    display_call_line(address, len(values), width_bytes)
    end_address = address + len(values) * width_bytes
    line_address = address & ~0xF
    value_index = 0
    lines: list[str] = []
    digits = width_bytes * 2
    while line_address < end_address:
        fields: list[str] = []
        ascii_bytes = bytearray(b"." * 16)
        slot_count = 16 // width_bytes
        for slot in range(slot_count):
            item_address = line_address + slot * width_bytes
            if address <= item_address < end_address:
                value = values[value_index]
                value_index += 1
                fields.append(f"{value:0{digits}x}")
                raw = value.to_bytes(width_bytes, "little")
                offset = item_address - line_address
                for byte_index, byte_value in enumerate(raw):
                    if byte_value == 0x20 or 0x21 <= byte_value <= 0x7E:
                        ascii_bytes[offset + byte_index] = byte_value
            else:
                fields.append(" " * digits)
        ascii_text = ascii_bytes.decode("ascii")
        lines.append(f"{line_address:08x}:  " + " ".join(fields) + f"   *{ascii_text}*")
        line_address += 16
    if value_index != len(values):
        raise ConsoleResponseSessionError("synthetic display omitted values")
    return "\n".join(lines) + f"\n\n{ROOT_PROMPT}"


@dataclass(frozen=True)
class _PtyConsoleOptions:
    echo: bool = True
    fragment_bytes: int = 37
    corrupt_crc_at: int | None = None
    drop_after_commands: int | None = None
    inject_async_log: bool = False


class _PtyFakeConsole:
    """Simulated /tyCo/usb OPT_TERMINAL peer running on a POSIX PTY master fd."""

    def __init__(
        self,
        memory: dict[int, bytes],
        *,
        options: _PtyConsoleOptions | None = None,
    ) -> None:
        opts = options or _PtyConsoleOptions()
        self.master_fd, self.slave_fd = pty.openpty()
        self.memory = dict(memory)
        self.echo = opts.echo
        self.fragment_bytes = opts.fragment_bytes
        self.corrupt_crc_at = opts.corrupt_crc_at
        self.drop_after_commands = opts.drop_after_commands
        self.inject_async_log = opts.inject_async_log
        self._stop = threading.Event()
        self.commands_seen: list[str] = []
        self._in_mem_mode = False
        self._mem_addr = 0
        self._mem_width = 4
        self._mem_buf: dict[int, bytearray] = {}
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        for fd in (self.master_fd, self.slave_fd):
            with contextlib.suppress(OSError):
                os.close(fd)

    def _read_mem(self, address: int, size: int) -> bytes:
        for base, blob in self.memory.items():
            if base <= address and address + size <= base + len(blob):
                off = address - base
                return blob[off : off + size]
        for base, buf in self._mem_buf.items():
            if base <= address and address + size <= base + len(buf):
                off = address - base
                return bytes(buf[off : off + size])
        return b"\x00" * size

    def _write_mem(self, address: int, raw: bytes) -> None:
        for base, buf in self._mem_buf.items():
            if base <= address and address + len(raw) <= base + len(buf):
                off = address - base
                buf[off : off + len(raw)] = raw
                return
        # Allocate a 1 KiB slot on first write
        slot_base = address & ~0x3FF
        buf = bytearray(1024)
        off = address - slot_base
        buf[off : off + len(raw)] = raw
        self._mem_buf[slot_base] = buf

    def _send_fragmented(self, payload: bytes) -> None:
        # Simulate OPT_CRMOD translating LF -> CRLF and chunked USB bulk packets
        wire = payload.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        for idx in range(0, len(wire), self.fragment_bytes):
            os.write(self.master_fd, wire[idx : idx + self.fragment_bytes])

    def _handle_mem_mode_line(self, line: str) -> bytes:
        if line.lower() == "q":
            self._in_mem_mode = False
            return ("\n\n" + ROOT_PROMPT).encode("ascii")
        val = int(line, 16)
        self._write_mem(self._mem_addr, val.to_bytes(self._mem_width, "little"))
        self._mem_addr += self._mem_width
        return render_memory_prompt(self._mem_addr, self._mem_width, 0).encode("ascii")

    def _handle_display_command(self, line: str, prefix_log: bytes) -> bytes:
        parts = [p.strip() for p in line[2:].split(",")]
        addr = int(parts[0], 0)
        count = int(parts[1], 0)
        width = int(parts[2], 0)
        raw = self._read_mem(addr, count * width)
        vals = [
            int.from_bytes(raw[i : i + width], "little")
            for i in range(0, len(raw), width)
        ]
        return prefix_log + render_display_response(addr, vals, width).encode("ascii")

    def _handle_call_command(self, line: str, prefix_log: bytes) -> bytes:
        parts = [int(p.strip(), 0) for p in line[5:].split(",")]
        fn = parts[0]
        if fn == CRC32_FUNCTION_ADDRESS:
            seed, addr, size = parts[1], parts[2], parts[3]
            data = self._read_mem(addr, size)
            crc = zlib.crc32(data, seed) & 0xFFFFFFFF
            if self.corrupt_crc_at is not None and addr == self.corrupt_crc_at:
                crc ^= 0x00000001
            return prefix_log + render_call_response(crc).encode("ascii")
        return render_call_response(0).encode("ascii")

    def _handle_line(self, line: str) -> bytes:
        if self._in_mem_mode:
            return self._handle_mem_mode_line(line)

        if not line:
            return ("\n" + ROOT_PROMPT).encode("ascii")

        self.commands_seen.append(line)
        prefix_log = b"[ASYNC] MGR_CAN tick ok\n" if self.inject_async_log else b""

        if line.startswith("d "):
            return self._handle_display_command(line, prefix_log)

        if line.startswith("m "):
            parts = [p.strip() for p in line[2:].split(",")]
            self._mem_addr = int(parts[0], 0)
            self._mem_width = int(parts[1], 0)
            self._in_mem_mode = True
            return render_memory_prompt(self._mem_addr, self._mem_width, 0).encode(
                "ascii"
            )

        if line.startswith("call "):
            return self._handle_call_command(line, prefix_log)

        return (f"OK:{line}\n\n{ROOT_PROMPT}").encode("ascii")

    def _run(self) -> None:
        line_buf = bytearray()
        while not self._stop.is_set():
            ready, _, _ = select.select([self.master_fd], [], [], 0.05)
            if not ready:
                continue
            try:
                data = os.read(self.master_fd, 256)
            except OSError:
                break
            if not data:
                break
            for byte in data:
                if byte in (0x0D, 0x0A):
                    line = line_buf.decode("ascii", errors="replace").strip()
                    line_buf.clear()
                    if self.echo and line:
                        self._send_fragmented((line + "\n").encode("ascii"))
                    if (
                        self.drop_after_commands is not None
                        and len(self.commands_seen) >= self.drop_after_commands
                    ):
                        return
                    resp = self._handle_line(line)
                    self._send_fragmented(resp)
                else:
                    line_buf.append(byte)


def test_bench_evidence_json_structure_and_live_match() -> None:
    evidence_path = ROOT / DEFAULT_OUTPUT_PATH
    assert evidence_path.is_file()
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["schema_version"] == 1
    assert len(evidence["verified_bench_handlers"]) == 12
    assert evidence["display_console_lock_contract"]["lock_co_target"] == "0x0820b010"
    assert evidence["display_console_lock_contract"]["unlock_cf_target"] == "0x0820b09c"
    assert evidence["mem_show_contract"]["mem_sys_part_id_ptr"] == "0x0a1cd3a8"
    assert evidence["mem_show_contract"]["mem_part_show_target"] == "0x09342d40"
    assert all(
        plan["fits_maximum_response_bytes"] for plan in evidence["nor_flash_dump_plans"]
    )

    app_path = ROOT / DEFAULT_APP_PATH
    if app_path.is_file():
        rebuilt = build_bench_evidence_report(app_path)
        assert rebuilt == evidence


@pytest.mark.parametrize(
    "forbidden",
    [
        "m 0x0eccdf9c,4",
        "sys 2 7 1 1 0x5245",
        "sys 2 8 1",
        "sys 2 9 1 1 0x5245",
        "sys 2 99",
        "usbrb 0",
        "rm /x/test",
        "pld 0",
        "switch 1 0x3f",
        "switch 3 0 0xd0",
        "call 0x08002000,1,2",
        "",
    ],
)
def test_read_only_guard_rejects_write_commands(forbidden: str) -> None:
    with pytest.raises(BenchConsoleError):
        _validate_read_only_command(forbidden)


def test_flash_dump_plan_validation() -> None:
    valid = FlashDumpPlan(
        "test", NOR_FLASH_BASE, 16384, chunk_bytes=4096, sector_bytes=8192
    )
    summary = valid.summary()
    assert summary["chunk_count"] == 4
    assert summary["crc32_verification_calls"] == 2
    assert summary["fits_maximum_response_bytes"] is True

    with pytest.raises(BenchConsoleError):
        FlashDumpPlan("bad_align", NOR_FLASH_BASE + 4, 4096).validate()
    with pytest.raises(BenchConsoleError):
        FlashDumpPlan(
            "bad_chunk", NOR_FLASH_BASE, 4096, chunk_bytes=16384, sector_bytes=16384
        ).validate()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_pty_read_only_telemetry_collector() -> None:
    memory = {
        STRAP_REGISTER_ADDR: (0x0047).to_bytes(
            2, "little"
        ),  # (~0x0047)&0x38 = 0x38, brk bit6 = 1
        APP_BOOT_MODE_ADDR: (1).to_bytes(4, "little"),
        MGR_CAN_HANDLE_COUNT_ADDR: (42).to_bytes(4, "little"),
        BOT_BANK0_FAMILY_ADDR: b"X2J\x00",
        BOT_BANK1_CMPL_ADDR: b"CMPL",
    }
    peer = _PtyFakeConsole(
        memory,
        options=_PtyConsoleOptions(echo=True, fragment_bytes=29, inject_async_log=True),
    )
    peer.start()
    transport = PosixTtyTransport(peer.slave_fd, owns_fd=False, configure_raw=True)
    try:
        collector = BenchReadOnlyCollector(transport, timeout_seconds=3.0)
        report = collector.collect_all()
        assert report["command_count"] == 17
        parsed = report["parsed_reads"]
        assert parsed["strap_0xb80f0022"]["raw_u16"] == "0x0047"
        assert parsed["strap_0xb80f0022"]["brk_bit6"] == 1
        assert parsed["app_boot_mode"] == 1
        assert parsed["mgr_can_handle_count"] == 42
        assert parsed["bot_bank0_family_ascii"] == "X2J"
        assert parsed["bot_bank1_cmpl_word"] == hex32(int.from_bytes(b"CMPL", "little"))
    finally:
        transport.close()
        peer.stop()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_pty_flash_dumper_resume_and_crc_verification(tmp_path: Path) -> None:
    # 16 KiB synthetic flash region with 2 sectors of 8 KiB and 4 KiB chunks
    payload = bytes((i * 37 + 11) & 0xFF for i in range(16384))
    plan = FlashDumpPlan(
        "mini_bot", NOR_FLASH_BASE, len(payload), chunk_bytes=4096, sector_bytes=8192
    )
    out_file = tmp_path / "x2j-bot.bin"

    # First run drops connection after sector 0 completes (2 chunks + 1 CRC = 3 commands)
    peer1 = _PtyFakeConsole(
        {NOR_FLASH_BASE: payload}, options=_PtyConsoleOptions(drop_after_commands=4)
    )
    peer1.start()
    transport1 = PosixTtyTransport(peer1.slave_fd, owns_fd=False, configure_raw=True)
    try:
        dumper1 = BenchFlashDumper(
            transport1, timeout_seconds=0.35, max_chunk_retries=1
        )
        with pytest.raises(BenchConsoleError):
            dumper1.dump_region(plan, out_file)
    finally:
        transport1.close()
        peer1.stop()

    assert out_file.with_suffix(".bin.checkpoint.json").is_file()

    # Second run resumes cleanly from offset 8192 and verifies whole-region CRC-32
    peer2 = _PtyFakeConsole(
        {NOR_FLASH_BASE: payload},
        options=_PtyConsoleOptions(echo=True, fragment_bytes=53, inject_async_log=True),
    )
    peer2.start()
    transport2 = PosixTtyTransport(peer2.slave_fd, owns_fd=False, configure_raw=True)
    try:
        dumper2 = BenchFlashDumper(transport2, timeout_seconds=3.0)
        summary = dumper2.dump_region(plan, out_file)
    finally:
        transport2.close()
        peer2.stop()

    assert summary["resumed_from_offset"] == 8192
    assert summary["sha256"] == hashlib.sha256(payload).hexdigest()
    assert out_file.read_bytes() == payload
    assert not out_file.with_suffix(".bin.checkpoint.json").is_file()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_pty_flash_dumper_detects_crc_mismatch(tmp_path: Path) -> None:
    payload = bytes(range(256)) * 32  # 8 KiB
    plan = FlashDumpPlan(
        "bad_crc", NOR_FLASH_BASE, len(payload), chunk_bytes=4096, sector_bytes=8192
    )
    peer = _PtyFakeConsole(
        {NOR_FLASH_BASE: payload},
        options=_PtyConsoleOptions(corrupt_crc_at=NOR_FLASH_BASE),
    )
    peer.start()
    transport = PosixTtyTransport(peer.slave_fd, owns_fd=False, configure_raw=True)
    try:
        dumper = BenchFlashDumper(transport, timeout_seconds=3.0)
        with pytest.raises(BenchConsoleError, match="CRC-32 mismatch"):
            dumper.dump_region(plan, tmp_path / "corrupt.bin")
    finally:
        transport.close()
        peer.stop()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX PTY test")
def test_pty_flash_dumper_skips_blank_ff_sectors(tmp_path: Path) -> None:
    sector_size = 8192
    blank_sector = b"\xff" * sector_size
    data_sector = bytes((i * 29 + 7) & 0xFF for i in range(sector_size))
    payload = blank_sector + data_sector
    plan = FlashDumpPlan(
        "mixed_blank",
        NOR_FLASH_BASE,
        len(payload),
        chunk_bytes=1024,
        sector_bytes=sector_size,
    )
    out_file = tmp_path / "mixed.bin"
    progress_events: list[tuple[int, int]] = []

    peer = _PtyFakeConsole(
        {NOR_FLASH_BASE: payload},
        options=_PtyConsoleOptions(echo=True, fragment_bytes=47),
    )
    peer.start()
    transport = PosixTtyTransport(peer.slave_fd, owns_fd=False, configure_raw=True)
    try:
        dumper = BenchFlashDumper(
            transport,
            timeout_seconds=3.0,
            skip_blank_sectors=True,
        )
        summary = dumper.dump_region(
            plan,
            out_file,
            progress_callback=lambda done, total: progress_events.append((done, total)),
        )
    finally:
        transport.close()
        peer.stop()

    assert out_file.read_bytes() == payload
    assert summary["sha256"] == hashlib.sha256(payload).hexdigest()
    assert progress_events[0] == (sector_size, len(payload))
    assert progress_events[-1] == (len(payload), len(payload))
    # Blank sector 0 must not issue any `d` display commands; only sector 1 chunks are read.
    display_cmds = [cmd for cmd in peer.commands_seen if cmd.startswith("d ")]
    assert len(display_cmds) == sector_size // 1024
    assert all(not cmd.startswith(f"d {hex32(NOR_FLASH_BASE)}") for cmd in display_cmds)
    assert seeded_crc32_call_line(0, NOR_FLASH_BASE, sector_size) in peer.commands_seen


def test_arg_parser_prom_config_and_dump_options() -> None:
    parser = _build_arg_parser()
    args = parser.parse_args(
        [
            "--port",
            "/dev/null",
            "--dump-region",
            "prom-config",
            "--dump-out",
            "out.bin",
        ]
    )
    assert args.dump_region == "prom-config"
    assert args.chunk_bytes == 1024
    assert args.timeout == 30.0

    custom = parser.parse_args(
        [
            "--port",
            "/dev/null",
            "--dump-region",
            "prom",
            "--dump-out",
            "prom.bin",
            "--chunk-bytes",
            "2048",
            "--timeout",
            "45.5",
        ]
    )
    assert custom.chunk_bytes == 2048
    assert custom.timeout == 45.5

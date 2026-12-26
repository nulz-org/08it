"""POSIX TTY serial adapter and read-only bench telemetry / NOR Flash dumper
for the 08IT USB CDC-ACM xanavi> console (VID 0x04a4, PID 0x0083).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence


if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_console_serial_adapter.evidence import (
    _read_c_string,
    build_bench_evidence_report,
)
from tools._app_console_serial_adapter.transport import (
    BenchFlashDumper,
    BenchReadOnlyCollector,
    FlashDumpPlan,
    PosixTtyTransport,
)
from tools._app_console_serial_adapter.wire import (
    APP_BASE_ADDRESS,
    APP_BOOT_MODE_ADDR,
    ASCII_BYTES_PER_16B_ROW,
    BOT_BANK0_FAMILY_ADDR,
    BOT_BANK1_CMPL_ADDR,
    COMMAND_REGISTRY_COUNT,
    COMMAND_REGISTRY_START,
    CONSOLE_LOCK_CO_ADDR,
    CONSOLE_UNLOCK_CF_ADDR,
    DEFAULT_DUMP_CHUNK_BYTES,
    DEFAULT_DUMP_SECTOR_BYTES,
    DEFAULT_OUTPUT_PATH,
    DISPLAY_COMMAND,
    DISPLAY_HANDLER_ADDR,
    DISPLAY_POOL_CF_PTR,
    DISPLAY_POOL_CO_PTR,
    EXPECTED_MEM_PART_SHOW_ADDR,
    EXPECTED_MEM_SYS_PART_ADDR,
    FORBIDDEN_READ_ONLY_PREFIXES,
    MAXIMUM_RESPONSE_BYTES,
    MGR_CAN_HANDLE_COUNT_ADDR,
    MS_HANDLER_ADDR,
    MS_MEM_PART_SHOW_PTR,
    MS_MEM_SYS_PART_PTR,
    NOR_FLASH_BANK0_SIZE,
    NOR_FLASH_BASE,
    NOR_FLASH_FULL_SIZE,
    PROM_BASE,
    PROM_SIZE,
    READ_ONLY_TELEMETRY_COMMANDS,
    ROOT_PROMPT,
    SCHEMA_VERSION,
    STRAP_REGISTER_ADDR,
    VERIFIED_BENCH_HANDLERS,
    BenchConsoleError,
    ByteTransport,
    ConsoleResponseFrameBuffer,
    ConsoleResponseSessionError,
    _encode_console_line,
    _normalize_response,
    _read_until_root_prompt,
    _validate_read_only_command,
    display_call_line,
    has_call_response,
    parse_call_result,
    parse_display_words,
    parse_memory_prompt,
    require_root_prompt,
    seeded_crc32_call_line,
    trim_call_response,
)
from tools.app_console_ram_transport import (
    COMMAND_TABLE_SHA256,
    CRC32_FUNCTION_ADDRESS,
    MAXIMUM_CONSOLE_LINE_BYTES,
    TARGET_APP_SHA256,
    hex32,
)
from tools.app_sh4_core_bot_contracts import (
    DEFAULT_APP_PATH,
    EXPECTED_APP_SHA256,
    EXPECTED_APP_SIZE,
)
from tools.serial_transport import (
    PySerialTransport,
    discover_08it_serial_ports,
    find_default_08it_device,
    open_serial_transport,
)

__all__ = [
    "APP_BASE_ADDRESS",
    "APP_BOOT_MODE_ADDR",
    "ASCII_BYTES_PER_16B_ROW",
    "BOT_BANK0_FAMILY_ADDR",
    "BOT_BANK1_CMPL_ADDR",
    "COMMAND_REGISTRY_COUNT",
    "COMMAND_REGISTRY_START",
    "COMMAND_TABLE_SHA256",
    "CONSOLE_LOCK_CO_ADDR",
    "CONSOLE_UNLOCK_CF_ADDR",
    "CRC32_FUNCTION_ADDRESS",
    "DEFAULT_APP_PATH",
    "DEFAULT_DUMP_CHUNK_BYTES",
    "DEFAULT_DUMP_SECTOR_BYTES",
    "DEFAULT_OUTPUT_PATH",
    "DISPLAY_COMMAND",
    "DISPLAY_HANDLER_ADDR",
    "DISPLAY_POOL_CF_PTR",
    "DISPLAY_POOL_CO_PTR",
    "EXPECTED_APP_SHA256",
    "EXPECTED_APP_SIZE",
    "EXPECTED_MEM_PART_SHOW_ADDR",
    "EXPECTED_MEM_SYS_PART_ADDR",
    "FORBIDDEN_READ_ONLY_PREFIXES",
    "MAXIMUM_CONSOLE_LINE_BYTES",
    "MAXIMUM_RESPONSE_BYTES",
    "MGR_CAN_HANDLE_COUNT_ADDR",
    "MS_HANDLER_ADDR",
    "MS_MEM_PART_SHOW_PTR",
    "MS_MEM_SYS_PART_PTR",
    "NOR_FLASH_BANK0_SIZE",
    "NOR_FLASH_BASE",
    "NOR_FLASH_FULL_SIZE",
    "PROM_BASE",
    "PROM_SIZE",
    "READ_ONLY_TELEMETRY_COMMANDS",
    "ROOT_PROMPT",
    "SCHEMA_VERSION",
    "STRAP_REGISTER_ADDR",
    "TARGET_APP_SHA256",
    "VERIFIED_BENCH_HANDLERS",
    "BenchConsoleError",
    "BenchFlashDumper",
    "BenchReadOnlyCollector",
    "ByteTransport",
    "ConsoleResponseFrameBuffer",
    "ConsoleResponseSessionError",
    "FlashDumpPlan",
    "PosixTtyTransport",
    "PySerialTransport",
    "_build_arg_parser",
    "_encode_console_line",
    "_normalize_response",
    "_read_c_string",
    "_read_until_root_prompt",
    "_validate_read_only_command",
    "build_bench_evidence_report",
    "discover_08it_serial_ports",
    "display_call_line",
    "find_default_08it_device",
    "has_call_response",
    "hex32",
    "main",
    "open_serial_transport",
    "parse_call_result",
    "parse_display_words",
    "parse_memory_prompt",
    "require_root_prompt",
    "seeded_crc32_call_line",
    "trim_call_response",
]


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


def _run_live_port_command(args: argparse.Namespace) -> int:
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
            return 0
        if args.dump_region is None:
            raise BenchConsoleError(
                "--port requires --collect-telemetry or --dump-region"
            )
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
    finally:
        transport.close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    if args.port is not None:
        return _run_live_port_command(args)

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

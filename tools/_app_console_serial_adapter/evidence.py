"""Static bench console evidence verification against X2J92044 APP.BIN."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pathlib import Path

from tools._app_console_serial_adapter.transport import FlashDumpPlan
from tools._app_console_serial_adapter.wire import (
    APP_BASE_ADDRESS,
    COMMAND_REGISTRY_COUNT,
    COMMAND_REGISTRY_START,
    CONSOLE_LOCK_CO_ADDR,
    CONSOLE_UNLOCK_CF_ADDR,
    DEFAULT_DUMP_SECTOR_BYTES,
    DISPLAY_HANDLER_ADDR,
    DISPLAY_POOL_CF_PTR,
    DISPLAY_POOL_CO_PTR,
    EXPECTED_MEM_PART_SHOW_ADDR,
    EXPECTED_MEM_SYS_PART_ADDR,
    MS_HANDLER_ADDR,
    MS_MEM_PART_SHOW_PTR,
    MS_MEM_SYS_PART_PTR,
    NOR_FLASH_BANK0_SIZE,
    NOR_FLASH_BASE,
    NOR_FLASH_FULL_SIZE,
    PROM_BASE,
    PROM_SIZE,
    READ_ONLY_TELEMETRY_COMMANDS,
    SCHEMA_VERSION,
    VERIFIED_BENCH_HANDLERS,
    BenchConsoleError,
    _encode_console_line,
    _validate_read_only_command,
    seeded_crc32_call_line,
)
from tools.app_console_ram_transport import (
    COMMAND_TABLE_SHA256,
    CRC32_FUNCTION_ADDRESS,
    hex32,
)
from tools.app_image import AddressMap, read_u32
from tools.app_sh4_core_bot_contracts import (
    DEFAULT_APP_PATH,
    EXPECTED_APP_SHA256,
    EXPECTED_APP_SIZE,
)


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

    d_co_ptr = read_u32(app_data, amap.address_to_offset(DISPLAY_POOL_CO_PTR))
    d_cf_ptr = read_u32(app_data, amap.address_to_offset(DISPLAY_POOL_CF_PTR))
    if d_co_ptr != CONSOLE_LOCK_CO_ADDR or d_cf_ptr != CONSOLE_UNLOCK_CF_ADDR:
        raise BenchConsoleError("`d` handler console-lock literal pool mismatch")

    ms_part_ptr = read_u32(app_data, amap.address_to_offset(MS_MEM_SYS_PART_PTR))
    ms_show_ptr = read_u32(app_data, amap.address_to_offset(MS_MEM_PART_SHOW_PTR))
    if (
        ms_part_ptr != EXPECTED_MEM_SYS_PART_ADDR
        or ms_show_ptr != EXPECTED_MEM_PART_SHOW_ADDR
    ):
        raise BenchConsoleError("`ms` handler memPartShow literal pool mismatch")

    verall_off = amap.address_to_offset(0x082CD3CC)
    verall_entry_words = struct.unpack_from("<12H", app_data, verall_off)
    if verall_entry_words[8:11] != (0x644C, 0x2448, 0x8D13):
        raise BenchConsoleError(
            f"verall action-0 dispatch bytes mismatch: {[hex(w) for w in verall_entry_words[8:11]]}"
        )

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

    dump_plans = [
        FlashDumpPlan("x2j_prom_blocks_0_8", PROM_BASE, PROM_SIZE).summary(),
        FlashDumpPlan(
            "x2j_bot_trampoline_and_bank0", NOR_FLASH_BASE, NOR_FLASH_BANK0_SIZE
        ).summary(),
        FlashDumpPlan(
            "x2j_nor_flash_full_4mib", NOR_FLASH_BASE, NOR_FLASH_FULL_SIZE
        ).summary(),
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
            "sample_64k_call": seeded_crc32_call_line(
                0, NOR_FLASH_BASE, DEFAULT_DUMP_SECTOR_BYTES
            ),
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

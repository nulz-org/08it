"""Binary readers and section verifiers for BOT loader service console evidence."""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from tools._bot_console_evidence.specs import (
    BAUD_RECORD_BYTES,
    BAUD_ROW_STATUS,
    BAUD_TABLE_ROWS,
    BAUD_TOLERANCE,
    CODE_REGIONS,
    COMMAND_NAME_MAX_BYTES,
    COMMAND_NAMES,
    COMMAND_RECORD_BYTES,
    COMMAND_TABLE_POINTER_SITE,
    COMMAND_TABLE_TERMINATOR,
    INVARIANT_COMMAND_HANDLERS,
    INVARIANT_LITERALS,
    LAYOUT_VARIANTS,
    LOADER_BUILD_STAMP_OFFSET,
    LOADER_BUILD_STAMP_SIZE,
    LOADER_RELEASE_OFFSET,
    LOADER_RELEASE_SIZE,
    LOADER_SOURCE_ID_OFFSET,
    LOADER_SOURCE_ID_SIZE,
    POINTER_TEXTS,
    PROM_BLOCK_RECORD_BYTES,
    PROM_BLOCKS,
    SCIF_PERIPHERAL_CLOCK_HZ,
    VERSION_LOCAL_LITERAL_SITES,
    BotConsoleError,
    CodeRegionSpec,
    LayoutVariant,
    LiteralSpec,
    PointerTextSpec,
)


def hex32(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08x}"


def read_u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise BotConsoleError(f"offset {hex32(offset)} is outside the image")
    return struct.unpack_from("<H", data, offset)[0]


def read_u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise BotConsoleError(f"offset {hex32(offset)} is outside the image")
    return struct.unpack_from("<I", data, offset)[0]


def read_text(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= len(data):
        raise BotConsoleError(f"text offset {hex32(offset)} is outside the image")
    window = data[offset : offset + limit]
    end = window.find(b"\x00")
    if end < 0:
        raise BotConsoleError(f"text at {hex32(offset)} is not terminated")
    try:
        return window[:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise BotConsoleError(f"text at {hex32(offset)} is not ASCII") from error


def read_fixed_text(data: bytes, offset: int, size: int) -> str:
    if offset < 0 or offset + size > len(data):
        raise BotConsoleError(f"text offset {hex32(offset)} is outside the image")
    window = data[offset : offset + size]
    try:
        return window.decode("ascii")
    except UnicodeDecodeError as error:
        raise BotConsoleError(f"text at {hex32(offset)} is not ASCII") from error


def verify_loader_identity(data: bytes) -> dict[str, Any]:
    release = read_fixed_text(data, LOADER_RELEASE_OFFSET, LOADER_RELEASE_SIZE)
    return {
        "release": release,
        "release_offset": hex32(LOADER_RELEASE_OFFSET),
        "source_id": read_text(data, LOADER_SOURCE_ID_OFFSET, LOADER_SOURCE_ID_SIZE),
        "source_id_offset": hex32(LOADER_SOURCE_ID_OFFSET),
        "build_stamp": read_fixed_text(
            data, LOADER_BUILD_STAMP_OFFSET, LOADER_BUILD_STAMP_SIZE
        ),
        "build_stamp_offset": hex32(LOADER_BUILD_STAMP_OFFSET),
    }


def select_variant(release: str) -> LayoutVariant:
    for variant in LAYOUT_VARIANTS:
        if release in variant.releases:
            return variant
    raise BotConsoleError(f"release {release} has no reviewed data layout")


def verify_code_regions(
    data: bytes, specs: tuple[CodeRegionSpec, ...] = CODE_REGIONS
) -> list[dict[str, Any]]:
    records = []
    for spec in specs:
        if spec.offset + spec.size > len(data):
            raise BotConsoleError(f"region {spec.identifier} exceeds the image")
        digest = hashlib.sha256(data[spec.offset : spec.offset + spec.size]).hexdigest()
        if digest != spec.sha256:
            raise BotConsoleError(
                f"region {spec.identifier} at {hex32(spec.offset)} is {digest}"
            )
        records.append(
            {
                "id": spec.identifier,
                "offset": hex32(spec.offset),
                "size_bytes": spec.size,
                "sha256": digest,
            }
        )
    return records


def verify_invariant_literals(
    data: bytes, specs: tuple[LiteralSpec, ...] = INVARIANT_LITERALS
) -> list[dict[str, Any]]:
    records = []
    for spec in specs:
        actual = (
            read_u16(data, spec.offset)
            if spec.width == 2
            else read_u32(data, spec.offset)
        )
        if actual != spec.value:
            raise BotConsoleError(
                f"literal {spec.identifier} at {hex32(spec.offset)} is "
                f"0x{actual:0{spec.width * 2}x}"
            )
        records.append(
            {
                "id": spec.identifier,
                "offset": hex32(spec.offset),
                "width_bytes": spec.width,
                "value": f"0x{actual:0{spec.width * 2}x}",
            }
        )
    return records


def verify_version_local_literals(
    data: bytes,
    variant: LayoutVariant,
    sites: tuple[tuple[str, int | None], ...] = VERSION_LOCAL_LITERAL_SITES,
) -> list[dict[str, Any]]:
    records = []
    for identifier, site in sites:
        expected = variant.literals[identifier]
        if site is None:
            records.append(
                {
                    "id": identifier,
                    "site": None,
                    "value": hex32(expected),
                }
            )
            continue
        actual = read_u32(data, site)
        if actual != expected:
            raise BotConsoleError(
                f"{variant.identifier}: literal {identifier} at {hex32(site)} "
                f"is {hex32(actual)}, expected {hex32(expected)}"
            )
        records.append(
            {
                "id": identifier,
                "site": hex32(site),
                "value": hex32(actual),
            }
        )
    return records


def verify_pointer_texts(
    data: bytes, specs: tuple[PointerTextSpec, ...] = POINTER_TEXTS
) -> list[dict[str, Any]]:
    records = []
    for spec in specs:
        address = read_u32(data, spec.offset)
        actual = read_text(data, address, len(spec.text) + 1)
        if actual != spec.text:
            raise BotConsoleError(
                f"text {spec.identifier} at {hex32(address)} is {actual!r}"
            )
        records.append(
            {
                "id": spec.identifier,
                "pointer_site": hex32(spec.offset),
                "address": hex32(address),
                "text": actual,
            }
        )
    return records


def read_command_table(
    data: bytes, base: int, limit: int = len(COMMAND_NAMES)
) -> tuple[tuple[str, int], ...]:
    records: list[tuple[str, int]] = []
    offset = base
    while True:
        if len(records) > limit:
            raise BotConsoleError("command table has no terminator record")
        name_pointer = read_u32(data, offset)
        handler = read_u32(data, offset + 4)
        name = read_text(data, name_pointer, COMMAND_NAME_MAX_BYTES)
        records.append((name, handler))
        offset += COMMAND_RECORD_BYTES
        if name == COMMAND_TABLE_TERMINATOR:
            return tuple(records)


def verify_command_registry(
    data: bytes,
    variant: LayoutVariant,
    expected_names: tuple[str, ...] = COMMAND_NAMES,
    expected_handlers: dict[str, int] | None = None,
) -> dict[str, Any]:
    if expected_handlers is None:
        expected_handlers = INVARIANT_COMMAND_HANDLERS
    base = variant.literals["command_table"]
    records = read_command_table(data, base, len(expected_names))
    names = tuple(name for name, _ in records)
    if names != expected_names:
        raise BotConsoleError("command table names differ from the reviewed set")
    if len(set(names)) != len(names):
        raise BotConsoleError("command table repeats a command name")
    handlers = dict(records)
    for name, expected in expected_handlers.items():
        if handlers[name] != expected:
            raise BotConsoleError(
                f"command {name} resolves to {hex32(handlers[name])}, "
                f"expected {hex32(expected)}"
            )
    for name, handler in records:
        if name == COMMAND_TABLE_TERMINATOR:
            continue
        if handler == 0:
            raise BotConsoleError(f"command {name} has no handler")
    size = len(records) * COMMAND_RECORD_BYTES
    return {
        "base": hex32(base),
        "pointer_site": hex32(COMMAND_TABLE_POINTER_SITE),
        "record_bytes": COMMAND_RECORD_BYTES,
        "record_layout": ["name_pointer", "handler"],
        "record_count": len(records),
        "executable_command_count": len(records) - 1,
        "terminator": COMMAND_TABLE_TERMINATOR,
        "sha256": hashlib.sha256(data[base : base + size]).hexdigest(),
        "commands": [
            {"name": name, "handler": hex32(handler)} for name, handler in records
        ],
    }


def verify_console_binding(data: bytes) -> dict[str, Any]:
    prefix = read_text(data, read_u32(data, 0x00011850), 16)
    return {
        "device_path": f"{prefix}0",
        "device_prefix": prefix,
        "device_format": read_text(data, read_u32(data, 0x0001184C), 8),
        "channel": read_u16(data, 0x000116DC) & 0xFF,
        "channel_immediate_site": hex32(0x000116DC),
        "open": {
            "call_site": hex32(0x00011746),
            "flags": read_u16(data, 0x00011744) & 0xFF,
        },
        "ioctl": {
            "baud": {
                "call_site": hex32(0x00011750),
                "function": read_u16(data, 0x00011752) & 0xFF,
                "vxworks_function": "FIOBAUDRATE",
                "value": read_u16(data, 0x00011812),
                "value_site": hex32(0x00011812),
            },
            "line": {
                "call_site": hex32(0x00011758),
                "function": read_u16(data, 0x00011756) & 0xFF,
                "vxworks_function": "FIOSETOPTIONS",
                "value": read_u16(data, 0x0001175A) & 0xFF,
            },
        },
        "buffer_bytes": read_u16(data, 0x00011810),
        "buffer_size_site": hex32(0x00011810),
    }


def verify_scif_controller(data: bytes) -> dict[str, Any]:
    return {
        "register_base": hex32(read_u32(data, 0x000410C0)),
        "channel_offset": f"0x{read_u16(data, 0x00041042):04x}",
        "peripheral_clock_hz": read_u32(data, 0x000410CC),
        "settings_command": "pdicscif <ch> <cmd> [param]",
        "settings_functions": {
            "1": "show settings",
            "2": "show status",
            "3": "show register",
            "4": "debug on",
            "5": "debug off",
            "6": "show register",
        },
        "settings_handler": hex32(0x00040DC4),
        "maximum_channel": 9,
    }


def baud_from_divider(clock_hz: int, cks: int, brr: int) -> float:
    return clock_hz / (32 * (1 << (2 * cks)) * (brr + 1))


def closest_divider(clock_hz: int, baud: int) -> tuple[int, int] | None:
    """Return the smallest clock select whose bit-rate register fits the field."""
    for cks in range(4):
        brr = round(clock_hz / (32 * (1 << (2 * cks)) * baud)) - 1
        if 0 <= brr <= 0xFF:
            return cks, brr
    return None


def verify_baud_table(
    data: bytes, variant: LayoutVariant, row_count: int = BAUD_TABLE_ROWS
) -> dict[str, Any]:
    base = variant.literals["baud_table"]
    rows = []
    for index in range(row_count):
        offset = base + index * BAUD_RECORD_BYTES
        requested = read_u32(data, offset)
        divider = read_u16(data, offset + 4)
        reserved = read_u16(data, offset + 6)
        if requested == 0 or reserved != 0:
            raise BotConsoleError(f"baud row {index} at {hex32(offset)} is invalid")
        cks = divider & 0xFF
        brr = divider >> 8
        if cks > 3:
            raise BotConsoleError(f"baud row {index} has clock select {cks}")
        produced = baud_from_divider(SCIF_PERIPHERAL_CLOCK_HZ, cks, brr)
        deviation = (produced - requested) / requested
        closest = closest_divider(SCIF_PERIPHERAL_CLOCK_HZ, requested)
        if closest is None:
            status = "unreachable"
        elif abs(deviation) <= BAUD_TOLERANCE:
            status = "matched"
        else:
            status = "mismatched"
        if BAUD_ROW_STATUS.get(requested, "matched") != status:
            raise BotConsoleError(
                f"baud row {requested} is {status}: clock select {cks}, "
                f"bit-rate register {brr}, {produced:.2f} bps"
            )
        row: dict[str, Any] = {
            "requested_bps": requested,
            "clock_select": cks,
            "bit_rate_register": brr,
            "produced_bps": round(produced, 2),
            "deviation": round(deviation, 6),
            "status": status,
        }
        if status == "mismatched" and closest is not None:
            row["closest_divider"] = {
                "clock_select": closest[0],
                "bit_rate_register": closest[1],
                "produced_bps": round(
                    baud_from_divider(SCIF_PERIPHERAL_CLOCK_HZ, *closest), 2
                ),
            }
        rows.append(row)
    terminator = base + row_count * BAUD_RECORD_BYTES
    if read_u32(data, terminator) != 0 or read_u32(data, terminator + 4) != 0:
        raise BotConsoleError("baud table is not terminated by a zero record")
    size = (row_count + 1) * BAUD_RECORD_BYTES
    return {
        "record_bytes": BAUD_RECORD_BYTES,
        "record_layout": ["requested_bps", "clock_select", "bit_rate_register"],
        "row_count": row_count,
        "peripheral_clock_hz": SCIF_PERIPHERAL_CLOCK_HZ,
        "divider_expression": "bps = clock / (32 * 4**clock_select * (brr + 1))",
        "tolerance": BAUD_TOLERANCE,
        "sha256": hashlib.sha256(data[base : base + size]).hexdigest(),
        "rows": rows,
    }


def verify_prom_blocks(
    data: bytes,
    variant: LayoutVariant,
    expected_blocks: tuple[tuple[int, int, int, int], ...] = PROM_BLOCKS,
) -> dict[str, Any]:
    base = variant.literals["prom_block_table"]
    if base != variant.literals["prom_status_block_table"]:
        raise BotConsoleError("PROM dump and status commands use different tables")
    size_field_pointer = read_u32(data, 0x00018E84)
    if size_field_pointer != base + 12:
        raise BotConsoleError(
            f"PROM status size field points to {hex32(size_field_pointer)}"
        )
    flash_base = read_u32(data, 0x00018CC8)
    blocks = []
    for index, expected in enumerate(expected_blocks):
        offset = base + index * PROM_BLOCK_RECORD_BYTES
        record = struct.unpack_from("<4I", data, offset)
        if record != expected:
            raise BotConsoleError(f"PROM block {index} at {hex32(offset)} is {record}")
        identifier, work_offset, prom_offset, size_bytes = record
        blocks.append(
            {
                "id": identifier,
                "work_offset": hex32(work_offset),
                "prom_offset": hex32(prom_offset),
                "size_bytes": size_bytes,
                "true_prom_address": hex32(flash_base + prom_offset),
            }
        )
    size = len(expected_blocks) * PROM_BLOCK_RECORD_BYTES
    return {
        "record_bytes": PROM_BLOCK_RECORD_BYTES,
        "record_layout": ["id", "work_offset", "prom_offset", "size_bytes"],
        "flash_base": hex32(flash_base),
        "sha256": hashlib.sha256(data[base : base + size]).hexdigest(),
        "blocks": blocks,
    }


def verify_memory_commands(data: bytes) -> dict[str, Any]:
    return {
        "dump": {
            "name": "d",
            "handler": hex32(0x000175B4),
            "arguments": ["address", "element_count", "element_bytes"],
            "sticky_state": {
                "address": hex32(read_u32(data, 0x00017798)),
                "element_count": hex32(read_u32(data, 0x00017790)),
                "element_bytes": hex32(read_u32(data, 0x00017794)),
            },
            "element_widths": [1, 2, 4],
            "invalid_width_fallback": 1,
            "line_bytes": 16,
            "address_alignment": "address &= -element_bytes",
        },
        "read": {
            "name": "m",
            "handler": hex32(0x00017424),
            "arguments": ["address", "element_bytes"],
            "sticky_state": {"element_bytes": hex32(read_u32(data, 0x00017588))},
            "element_widths": [1, 2, 4],
        },
        "call": {
            "name": "call",
            "handler": hex32(0x0001EFA0),
            "argument_count": 10,
            "argument_locations": [
                "r4",
                "r5",
                "r6",
                "r7",
                "stack+0x00",
                "stack+0x04",
                "stack+0x08",
                "stack+0x0c",
                "stack+0x10",
                "stack+0x14",
            ],
        },
        "prom_dump": {
            "name": "promd",
            "handler": hex32(0x00018C04),
            "arguments": ["block", "element_count"],
            "maximum_block": 8,
            "sticky_state": {"element_count": hex32(read_u32(data, 0x00018CAC))},
            "reused_dump_handler": hex32(read_u32(data, 0x00018CCC)),
            "dumped_areas": [
                "true PROM data",
                "dummy PROM area",
                "write work area",
            ],
        },
        "prom_status": {
            "name": "proms",
            "handler": hex32(0x00018DBC),
            "arguments": [],
            "columns": ["ID", "work", "prom", "memsize", "usedsize"],
        },
    }

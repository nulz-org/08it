#!/usr/bin/env python3
"""Verify the 08IT loader service console in exact registered BOT images."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import write_report
    from .memgraph.model import (
        DEFAULT_REGISTRY,
        ROOT,
        GraphModelError,
        read_registry,
        verify_image,
    )
else:  # pragma: no cover - direct script execution
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from app_image import write_report  # type: ignore[no-redef]
    from memgraph.model import (  # type: ignore[no-redef]
        DEFAULT_REGISTRY,
        ROOT,
        GraphModelError,
        read_registry,
        verify_image,
    )


SCHEMA_VERSION = 1

# The loader runs from the flash bank mapped at physical zero, so every file
# offset below is also the loader runtime address.
LOADER_RELEASE_OFFSET = 0x000110DC
LOADER_RELEASE_SIZE = 8
LOADER_SOURCE_ID_OFFSET = 0x00011090
LOADER_SOURCE_ID_SIZE = 12
LOADER_BUILD_STAMP_OFFSET = 0x000110C4
LOADER_BUILD_STAMP_SIZE = 19

COMMAND_TABLE_POINTER_SITE = 0x00020B6C
COMMAND_RECORD_BYTES = 8
COMMAND_TABLE_TERMINATOR = "btm"
COMMAND_NAME_MAX_BYTES = 16

SCIF_PERIPHERAL_CLOCK_HZ = 48_000_000
BAUD_RECORD_BYTES = 8
BAUD_TABLE_ROWS = 20
BAUD_TOLERANCE = 0.01

PROM_BLOCK_RECORD_BYTES = 16
PROM_BLOCK_ROWS = 9

# Sections that hold the same values in every reviewed release, and sections
# that carry the release-local layout.
INVARIANT_SECTIONS = (
    "code_regions",
    "invariant_literals",
    "console_binding",
    "scif_controller",
    "baud_table",
    "memory_commands",
    "prom_blocks",
)
IMAGE_SECTIONS = (
    "input",
    "loader_identity",
    "layout_variant",
    "version_local_literals",
    "referenced_texts",
    "command_registry",
)


class BotConsoleError(ValueError):
    """An expected loader service-console property is absent or different."""


@dataclass(frozen=True)
class CodeRegionSpec:
    identifier: str
    offset: int
    size: int
    sha256: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    offset: int
    width: int
    value: int


@dataclass(frozen=True)
class PointerTextSpec:
    identifier: str
    offset: int
    text: str


@dataclass(frozen=True)
class LayoutVariant:
    identifier: str
    releases: tuple[str, ...]
    literals: dict[str, int]


# Every code region is byte-identical across all six reviewed European loader
# releases. Their literal pools are release-local and are checked separately.
CODE_REGIONS = (
    CodeRegionSpec(
        "console_device_setup",
        0x000116C0,
        0xB0,
        "1b1abc8395b1c44e783d7dee674111090042245bddecf4c8d62b0c074e9f9af5",
    ),
    CodeRegionSpec(
        "console_lock",
        0x00015E68,
        0x70,
        "c014eb26222a8925c9898d8f6393270ff02ed3e6416331890b06caa80d3f66c5",
    ),
    CodeRegionSpec(
        "console_release",
        0x00015EF4,
        0x4A,
        "cee0ce69a09d5b62cd7ac2c50d2bf47f7414b28a50fdccdad835ed7f41b9a772",
    ),
    CodeRegionSpec(
        "scif_settings_command",
        0x00040DC4,
        0x7A,
        "1ee87c60b326e7fc61b5915fe37fbc3af0ec690c3d6954f16adfd0796120803b",
    ),
    CodeRegionSpec(
        "scif_settings_report",
        0x00040F60,
        0xE0,
        "3de9b8534ffde59d0370e8cdaf398ed5c4e4a70b98a0b8d4d180eda73a1d2fe0",
    ),
    CodeRegionSpec(
        "memory_dump_handler",
        0x000175B4,
        0x1D8,
        "129840363c2e8e20cddc0ace8f1c8a524c5f997b73ae60419fd3962e7950f4a6",
    ),
    CodeRegionSpec(
        "memory_read_handler",
        0x00017424,
        0x15C,
        "b1d230783cc58f1f0689a675a6a0f41131db71a5f15c3972fa259e437b791fd3",
    ),
    CodeRegionSpec(
        "call_handler",
        0x0001EFA0,
        0x4C,
        "1b3b0680df6fbe70a41fec984ecfbf4187aabd5aeb2ee14767f62a6af8303858",
    ),
    CodeRegionSpec(
        "prom_dump_handler",
        0x00018C04,
        0xA6,
        "eb5130bfcd34a9d1a2e2780764690dc4d83e83b3f5f8d1f722995abd24e4d65b",
    ),
    CodeRegionSpec(
        "prom_status_handler",
        0x00018DBC,
        0xB8,
        "a7bff1ada6ddd9fcbc5135fad42af3d9bee9dc063977809ada40fd20e4c2b03c",
    ),
)

# Immediates and pool words that are identical in all six reviewed releases.
INVARIANT_LITERALS = (
    LiteralSpec("console_channel_immediate", 0x000116DC, 2, 0xE900),
    LiteralSpec("console_open_flags_immediate", 0x00011744, 2, 0xE502),
    LiteralSpec("console_buffer_size", 0x00011810, 2, 0x0200),
    LiteralSpec("console_baud", 0x00011812, 2, 0x2580),
    LiteralSpec("console_baud_ioctl_immediate", 0x00011752, 2, 0xE504),
    LiteralSpec("console_line_ioctl_immediate", 0x00011756, 2, 0xE503),
    LiteralSpec("console_line_value_immediate", 0x0001175A, 2, 0xE67F),
    LiteralSpec("scif_channel_offset", 0x00041042, 2, 0x1000),
    LiteralSpec("scif_base", 0x000410C0, 4, 0xFF923000),
    LiteralSpec("scif_peripheral_clock", 0x000410CC, 4, SCIF_PERIPHERAL_CLOCK_HZ),
    LiteralSpec("dump_count_state", 0x00017790, 4, 0x13C223F0),
    LiteralSpec("dump_width_state", 0x00017794, 4, 0x13C223F4),
    LiteralSpec("dump_address_state", 0x00017798, 4, 0x13C223F8),
    LiteralSpec("read_width_state", 0x00017588, 4, 0x13C223EC),
    LiteralSpec("dump_console_lock", 0x0001778C, 4, 0x00015E68),
    LiteralSpec("dump_console_release", 0x000177CC, 4, 0x00015EF4),
    LiteralSpec("read_console_lock", 0x00017580, 4, 0x00015E68),
    LiteralSpec("read_console_release", 0x000175B0, 4, 0x00015EF4),
    LiteralSpec("prom_dump_count_state", 0x00018CAC, 4, 0x13C22410),
    LiteralSpec("prom_flash_base", 0x00018CC8, 4, 0xA0380000),
    LiteralSpec("prom_status_flash_base", 0x00018E8C, 4, 0xA0380000),
    LiteralSpec("prom_dump_reuses_memory_dump", 0x00018CCC, 4, 0x000175B4),
)

# Pool words whose target address is release-local while the referenced text is
# identical. Checking the text binds both the pointer and its content.
POINTER_TEXTS = (
    PointerTextSpec("console_device_prefix", 0x00011850, "/tyCo/"),
    PointerTextSpec("console_device_format", 0x0001184C, "%s%d"),
    PointerTextSpec("dump_address_prefix", 0x000177A4, "%08x:  "),
    PointerTextSpec("dump_missing_element_pad", 0x000177AC, "%*s "),
    PointerTextSpec("dump_element_separator", 0x000177B0, " "),
    PointerTextSpec("dump_line_wrap", 0x000177B4, "  *%16s*\n%08x:  "),
    PointerTextSpec("dump_byte_element", 0x000177C0, "%02x"),
    PointerTextSpec("dump_word_element", 0x000177B8, "%04x"),
    PointerTextSpec("dump_long_element", 0x000177BC, "%08x"),
    PointerTextSpec("dump_line_tail", 0x000177C8, "  *%16s*\n"),
    PointerTextSpec("read_byte_line", 0x0001759C, "%08x:  %02x-"),
    PointerTextSpec("read_word_line", 0x000175A0, "%08x:  %04x-"),
    PointerTextSpec("read_long_line", 0x000175A4, "%08x:  %08x-"),
    PointerTextSpec("read_element_continuation", 0x00017598, "%x%1s"),
    PointerTextSpec("call_result_line", 0x0001EFF0, "\nvalue = %d, = 0x%x\n"),
    PointerTextSpec("prom_block_header", 0x00018CB4, "**** Block #%d ****\n"),
    PointerTextSpec("prom_true_data_header", 0x00018CB8, "**** TRUE PROM DATA ****\n"),
    PointerTextSpec(
        "prom_dummy_area_header", 0x00018CD4, "**** DUMMY PROM AREA ****\n"
    ),
    PointerTextSpec(
        "prom_write_work_header", 0x00018CDC, "**** WRITE WORK AREA ****\n"
    ),
    PointerTextSpec(
        "prom_status_header",
        0x00018E7C,
        "\nID    work        prom        memsize usedsize\n",
    ),
    PointerTextSpec("prom_status_row", 0x00018E90, "#%2d  0x%-8x  0x%-8x  %8d"),
    PointerTextSpec("prom_status_used_size", 0x00018EA0, "  %7d"),
    PointerTextSpec("prom_status_written", 0x00018EA4, " (Written) "),
    PointerTextSpec("prom_status_unused_size", 0x00018EA8, "  ------"),
    PointerTextSpec("prom_status_blank", 0x00018EAC, " (Blank)  "),
    PointerTextSpec("prom_status_mirror", 0x00018EB8, " (#%d is Mirror)"),
    PointerTextSpec("scif_baud_row", 0x00041080, "baud rate(bps)      | %d\n"),
    PointerTextSpec("scif_base_row", 0x000410C4, "PDIC_SCIF_BASE      | 0x%08x\n"),
    PointerTextSpec(
        "scif_channel_offset_row", 0x000410C8, "PDIC_SCIF_CH_OFFSET | 0x%08x\n"
    ),
    PointerTextSpec("scif_clock_row", 0x000410D0, "PDIC_SCIF_PPHI      | %d\n"),
)

VERSION_LOCAL_LITERAL_SITES = (
    ("command_table", 0x00020B6C),
    ("console_name_buffer", 0x00011840),
    ("console_descriptor_slot", 0x00011838),
    ("console_open", 0x00011860),
    ("console_ioctl", 0x00011844),
    ("prom_block_table", 0x00018CC4),
    ("prom_status_block_table", 0x00018E80),
    ("read_address_state", 0x00017584),
    ("read_output_state", 0x00017590),
    ("dump_output_state", 0x000177C4),
    ("prom_work_base", 0x00018CD8),
    ("prom_status_work_base", 0x00018E88),
    ("prom_write_work_base", 0x00018CE0),
    ("baud_table", None),
)

LAYOUT_VARIANTS = (
    LayoutVariant(
        identifier="loader-data-13a8e4",
        releases=("X1EH0001", "X2ED0001", "X3E80002"),
        literals={
            "command_table": 0x0013A8E4,
            "console_name_buffer": 0x13C8D308,
            "console_descriptor_slot": 0x13E4EF38,
            "console_open": 0x000E1320,
            "console_ioctl": 0x000E18C0,
            "read_address_state": 0x13C5C4AC,
            "read_output_state": 0x13C5A350,
            "dump_output_state": 0x13C5A350,
            "prom_block_table": 0x00111238,
            "prom_status_block_table": 0x00111238,
            "prom_work_base": 0x13C8DF98,
            "prom_status_work_base": 0x13C8DF98,
            "prom_write_work_base": 0x13D21ED4,
            "baud_table": 0x00145944,
        },
    ),
    LayoutVariant(
        identifier="loader-data-13a7e4",
        releases=("X1EG0001", "X2EC0001", "X3E50002"),
        literals={
            "command_table": 0x0013A7E4,
            "console_name_buffer": 0x13C8D2E8,
            "console_descriptor_slot": 0x13E4EF18,
            "console_open": 0x000E1220,
            "console_ioctl": 0x000E17C0,
            "read_address_state": 0x13C5C48C,
            "read_output_state": 0x13C5A330,
            "dump_output_state": 0x13C5A330,
            "prom_block_table": 0x00111138,
            "prom_status_block_table": 0x00111138,
            "prom_work_base": 0x13C8DF78,
            "prom_status_work_base": 0x13C8DF78,
            "prom_write_work_base": 0x13D21EB4,
            "baud_table": 0x00145844,
        },
    ),
)

COMMAND_NAMES = (
    "i", "ts", "tr", "tshow", "oses", "osee", "co", "cf", "proms", "promd",
    "sd", "sas", "oss", "ver", "es", "ee", "pw", "prc", "sc", "sca",
    "xcv", "b", "bd", "bdall", "c", "cret", "s", "so", "ti", "l",
    "mRegs", "e", "tt", "dbgHelp", "spy", "spyStop", "m", "d", "ms", "ex",
    "exd", "exc", "cs", "mqs", "mqsa", "iodev", "iollist", "iolring",
    "ioltime", "ioltimer", "docan", "mcan", "iomsgi", "pdicadc", "pdichcan",
    "pdicscif", "pdicspd", "pdictmu", "pmgradc", "dspsd", "dspst", "pmgrgps",
    "pmgrspd", "iomsgio", "iodpt", "acm", "mgrmcan", "call", "fcopy", "wdd",
    "bp", "bpp", "bpa", "bpc", "bps", "bpb", "lt", "lte", "obj", "rm",
    "ls", "dus", "dusa", "bpss", "audio", "atd", "sys", "pdicusart",
    "gdicscpu", "swm", "tc", "tce", "tcp", "devs", "drvs", "fds", "verall",
    "mgrcan", "candiag", "mgrvcan", COMMAND_TABLE_TERMINATOR,
)

# Handlers that keep the same entry address in all six reviewed releases.
INVARIANT_COMMAND_HANDLERS = {
    "i": 0x000173F0,
    "co": 0x00015E68,
    "cf": 0x00015EF4,
    "proms": 0x00018DBC,
    "promd": 0x00018C04,
    "ver": 0x0001F080,
    "m": 0x00017424,
    "d": 0x000175B4,
    "call": 0x0001EFA0,
    "fcopy": 0x000362DC,
    "pdicscif": 0x00040DC4,
    "sys": 0x0001F2B8,
    COMMAND_TABLE_TERMINATOR: 0x00000000,
}

# Two rows do not describe their own rate at the observed peripheral clock.
# The 75 bps rate needs a bit-rate register beyond the 8-bit field, and the
# 7200 bps row carries the divider of the 9600 bps row.
BAUD_ROW_STATUS = {75: "unreachable", 7200: "mismatched"}

PROM_BLOCKS = (
    (0, 0x00000000, 0x00000000, 0x0001FFF0),
    (1, 0x00000000, 0x00020000, 0x0001FFF0),
    (2, 0x00040000, 0x00074000, 0x00001FF0),
    (3, 0x00042000, 0x00076000, 0x00001FF0),
    (4, 0x00044000, 0x00078000, 0x00000020),
    (5, 0x00044030, 0x0007A000, 0x00000020),
    (6, 0x00044060, 0x0007C000, 0x00001FF0),
    (7, 0x00046060, 0x0007E000, 0x00001FF0),
    (8, 0x00048060, 0x00072000, 0x000002B0),
)

INTERPRETATION_LIMITS = (
    "The console binding is a static code and literal observation; no hardware"
    " session confirms the electrical link, framing, or console availability.",
    "The reviewed loader command registry exposes memory read, memory dump, and"
    " arbitrary-call entries, but no checked block-transfer or checksum"
    " protocol.",
    "The memory commands validate neither the address nor the mapped size, and"
    " they perform no cache synchronization.",
    "Only the peripheral clock, divider table, and initial ioctl are reviewed;"
    " no reviewed path changes the console rate from a registry command.",
    "The ioctl function numbers are observed; their FIOBAUDRATE and"
    " FIOSETOPTIONS names come from the documented VxWorks values and no"
    " loader symbol confirms them.",
    "The PROM block table describes loader-side offsets and bases; block"
    " contents, write behavior, and mirror semantics are unreviewed.",
    "Reviewed releases are the six European update-package loaders; the"
    " installed Japanese loader is unread.",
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
        "source_id": read_text(
            data, LOADER_SOURCE_ID_OFFSET, LOADER_SOURCE_ID_SIZE
        ),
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
        digest = hashlib.sha256(
            data[spec.offset : spec.offset + spec.size]
        ).hexdigest()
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
    return clock_hz / (32 * (4**cks) * (brr + 1))


def closest_divider(clock_hz: int, baud: int) -> tuple[int, int] | None:
    """Return the smallest clock select whose bit-rate register fits the field."""
    for cks in range(4):
        brr = round(clock_hz / (32 * (4**cks) * baud)) - 1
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
        row = {
            "requested_bps": requested,
            "clock_select": cks,
            "bit_rate_register": brr,
            "produced_bps": round(produced, 2),
            "deviation": round(deviation, 6),
            "status": status,
        }
        if status == "mismatched":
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
            raise BotConsoleError(
                f"PROM block {index} at {hex32(offset)} is {record}"
            )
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
            "sticky_state": {
                "element_count": hex32(read_u32(data, 0x00018CAC))
            },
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


def analyze_image(
    image: Any, *, root: Path = ROOT
) -> dict[str, dict[str, Any]]:
    if image.component != "BOT":
        raise BotConsoleError(f"{image.id} is not a loader image")
    data = verify_image(image, root=root).read_bytes()
    identity = verify_loader_identity(data)
    if identity["release"] != image.release:
        raise BotConsoleError(
            f"{image.id} carries release {identity['release']}, "
            f"registered as {image.release}"
        )
    variant = select_variant(identity["release"])
    return {
        "input": {
            "image_id": image.id,
            "family": image.family,
            "component": image.component,
            "release": image.release,
            "path": image.local_path,
            "size_bytes": image.size_bytes,
            "sha256": image.sha256,
        },
        "loader_identity": identity,
        "layout_variant": {
            "id": variant.identifier,
            "releases": list(variant.releases),
        },
        "version_local_literals": verify_version_local_literals(data, variant),
        "referenced_texts": verify_pointer_texts(data),
        "command_registry": verify_command_registry(data, variant),
        "code_regions": verify_code_regions(data),
        "invariant_literals": verify_invariant_literals(data),
        "console_binding": verify_console_binding(data),
        "scif_controller": verify_scif_controller(data),
        "baud_table": verify_baud_table(data, variant),
        "memory_commands": verify_memory_commands(data),
        "prom_blocks": verify_prom_blocks(data, variant),
    }


def select_images(images: dict[str, Any], image_ids: list[str]) -> list[Any]:
    if not image_ids:
        selected = [image for image in images.values() if image.component == "BOT"]
        if not selected:
            raise BotConsoleError("the registry holds no loader image")
        return selected
    selected = []
    for image_id in image_ids:
        if image_id not in images:
            raise BotConsoleError(f"{image_id} is not a registered firmware image")
        selected.append(images[image_id])
    return selected


def split_sections(
    analyses: list[dict[str, dict[str, Any]]]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Separate the release-invariant sections from the per-image sections."""
    produced = {name for analysis in analyses for name in analysis}
    expected = set(INVARIANT_SECTIONS) | set(IMAGE_SECTIONS)
    if produced != expected:
        raise BotConsoleError(
            f"analysis sections {sorted(produced)} differ from {sorted(expected)}"
        )
    reference = analyses[0]
    for analysis in analyses[1:]:
        for name in INVARIANT_SECTIONS:
            if analysis[name] != reference[name]:
                raise BotConsoleError(
                    f"section {name} differs between "
                    f"{reference['input']['image_id']} and "
                    f"{analysis['input']['image_id']}"
                )
    invariants = {name: reference[name] for name in INVARIANT_SECTIONS}
    per_image = [
        {name: analysis[name] for name in IMAGE_SECTIONS} for analysis in analyses
    ]
    return invariants, per_image


def analyze_console_evidence(
    image_ids: list[str] | None = None,
    *,
    registry_path: Path = DEFAULT_REGISTRY,
    root: Path = ROOT,
) -> dict[str, Any]:
    images = read_registry(registry_path, root=root)
    selected = select_images(images, list(image_ids or ()))
    analyses = [analyze_image(image, root=root) for image in selected]
    invariants, per_image = split_sections(analyses)
    return {
        "schema_version": SCHEMA_VERSION,
        "images": per_image,
        "invariants": invariants,
        "interpretation_limits": list(INTERPRETATION_LIMITS),
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "image_id",
        nargs="*",
        help="registered loader image identifiers (default: every BOT image)",
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY,
        help=f"firmware image registry (default: {DEFAULT_REGISTRY})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = analyze_console_evidence(
            args.image_id, registry_path=args.registry
        )
    except (BotConsoleError, GraphModelError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.output:
        write_report(args.output, report)
    else:
        json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

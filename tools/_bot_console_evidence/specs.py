"""Constants, dataclasses, and reviewed specifications for BOT console evidence."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 1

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
    "i",
    "ts",
    "tr",
    "tshow",
    "oses",
    "osee",
    "co",
    "cf",
    "proms",
    "promd",
    "sd",
    "sas",
    "oss",
    "ver",
    "es",
    "ee",
    "pw",
    "prc",
    "sc",
    "sca",
    "xcv",
    "b",
    "bd",
    "bdall",
    "c",
    "cret",
    "s",
    "so",
    "ti",
    "l",
    "mRegs",
    "e",
    "tt",
    "dbgHelp",
    "spy",
    "spyStop",
    "m",
    "d",
    "ms",
    "ex",
    "exd",
    "exc",
    "cs",
    "mqs",
    "mqsa",
    "iodev",
    "iollist",
    "iolring",
    "ioltime",
    "ioltimer",
    "docan",
    "mcan",
    "iomsgi",
    "pdicadc",
    "pdichcan",
    "pdicscif",
    "pdicspd",
    "pdictmu",
    "pmgradc",
    "dspsd",
    "dspst",
    "pmgrgps",
    "pmgrspd",
    "iomsgio",
    "iodpt",
    "acm",
    "mgrmcan",
    "call",
    "fcopy",
    "wdd",
    "bp",
    "bpp",
    "bpa",
    "bpc",
    "bps",
    "bpb",
    "lt",
    "lte",
    "obj",
    "rm",
    "ls",
    "dus",
    "dusa",
    "bpss",
    "audio",
    "atd",
    "sys",
    "pdicusart",
    "gdicscpu",
    "swm",
    "tc",
    "tce",
    "tcp",
    "devs",
    "drvs",
    "fds",
    "verall",
    "mgrcan",
    "candiag",
    "mgrvcan",
    COMMAND_TABLE_TERMINATOR,
)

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
    (
        "The console binding is a static code and literal observation; no hardware"
        " session confirms the electrical link, framing, or console availability."
    ),
    (
        "The reviewed loader command registry exposes memory read, memory dump, and"
        " arbitrary-call entries, but no checked block-transfer or checksum"
        " protocol."
    ),
    (
        "The memory commands validate neither the address nor the mapped size, and"
        " they perform no cache synchronization."
    ),
    (
        "Only the peripheral clock, divider table, and initial ioctl are reviewed;"
        " no reviewed path changes the console rate from a registry command."
    ),
    (
        "The ioctl function numbers are observed; their FIOBAUDRATE and"
        " FIOSETOPTIONS names come from the documented VxWorks values and no"
        " loader symbol confirms them."
    ),
    (
        "The PROM block table describes loader-side offsets and bases; block"
        " contents, write behavior, and mirror semantics are unreviewed."
    ),
    (
        "Reviewed releases are the six European update-package loaders; the"
        " installed Japanese loader is unread."
    ),
)

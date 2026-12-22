"""Constants, dataclasses, and reviewed APP/stage-0 specifications."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 3
MASK32 = 0xFFFFFFFF
TARGET_APP_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"

NOP_PATTERN = bytes.fromhex("0900")
MINIMUM_USEFUL_NOP_RUN = 128
CODE_CAVE_ADDRESS = 0x082D9680
CODE_CAVE_END_EXCLUSIVE = 0x082D9800
CODE_CAVE_SIZE = CODE_CAVE_END_EXCLUSIVE - CODE_CAVE_ADDRESS

STAGE0_SOURCE_LOGICAL_PATH = "patches/app-mfd-ram-module-stage0.s"
STAGE0_SOURCE_SHA256 = (
    "0324c98f38df6bcb1e3d5ec06019d2f90cf9dfbd83fd03ba202c5716681c9de3"
)
STAGE0_BLOB_SHA256 = "49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c"
STAGE0_USED_BYTES = 382

CONTROL_BLOCK_ADDRESS = 0x0ECCD510
STAGE1_BUFFER_ADDRESS = 0x0ECCDF90
STAGE1_BUFFER_CAPACITY = 0x580
STAGE1_ENTRY_ADDRESS = STAGE1_BUFFER_ADDRESS + 0x0C
STAGE1_HEADER_SIZE = 0x0C
STAGE1_MAX_FILE_SIZE = STAGE1_BUFFER_CAPACITY - 1
STAGE1_MIN_FILE_SIZE = STAGE1_HEADER_SIZE + 2
STAGE1_MAGIC_BYTES = b"MFD1"
STAGE1_MAGIC_WORD = int.from_bytes(STAGE1_MAGIC_BYTES, "little")
STAGE1_PATH = "/x/MFD1"
MFD_INIT_READY_OFFSET = 0x08
MFD_INIT_READY_VALUE = 1

ORIGINAL_POOL_BOUNDARY = 0x0ECCD510
RESERVED_POOL_BOUNDARY = ORIGINAL_POOL_BOUNDARY + 0x1000
POOL_BOUNDARY_FILE_OFFSETS = (0x24, 0x2D8)
POOL_BOUNDARY_LITERAL_ADDRESS = 0x09F65148


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LiteralSpec:
    identifier: str
    address: int
    expected_value: int


@dataclass(frozen=True)
class InstructionSpec:
    identifier: str
    address: int
    expected_opcode: int
    meaning: str


@dataclass(frozen=True)
class CStringSpec:
    identifier: str
    address: int
    expected: str


@dataclass(frozen=True)
class HookSpec:
    identifier: str
    instruction_addresses: tuple[int, ...]
    literal_address: int
    original_target: int
    wrapper_address: int


@dataclass(frozen=True)
class BlobLiteralSpec:
    identifier: str
    address: int
    width_bytes: int
    expected_value: int


REVIEWED_REGIONS = (
    RegionSpec(
        "graphics_cache_call_precedent",
        0x0803B14C,
        194,
        "be297f9483d06e26008179126a44a85138d3ab4ddfe5ea1ffa10cf39cb426037",
    ),
    RegionSpec(
        "cache_flush_dispatch_wrapper",
        0x0933A300,
        32,
        "e66600124c459488284213bfe841373b640a3dd1352d438f2508d6e3d862e859",
    ),
    RegionSpec(
        "cache_invalidate_dispatch_wrapper",
        0x0933A340,
        32,
        "c5114104062b519431ff3b428bdf8fa162e66a91572d05f0a446eba5ce9202c2",
    ),
    RegionSpec(
        "cache_dispatch_initialization",
        0x092E1FC0,
        534,
        "3d6d19c315790f6c974fd933e13b17ec32d539b349e906d64d80dd11458adec5",
    ),
    RegionSpec(
        "combined_cache_sync",
        0x092E2E40,
        64,
        "f2e18ce36b4bbfa2745a8ddc8cad801c7146730e17fac7967aff3ea5ca9d4efb",
    ),
    RegionSpec(
        "dynamic_word_write_and_sync",
        0x092E58C0,
        236,
        "45cc236be6c67439e18289f88557e95031955a6a4c6de47374a5f1e5e2c1209b",
    ),
    RegionSpec(
        "millisecond_task_delay",
        0x08209D50,
        26,
        "3a1a9a506c7a437ed5b4bcabfac7272105321ca06092d5864dd205fb9e75707b",
    ),
    RegionSpec(
        "osm_malloc",
        0x08209608,
        88,
        "3be4df6b2c2bec48517b4b67a01bed46023bdcbe54146db45765756615f71a49",
    ),
    RegionSpec(
        "osm_free",
        0x082096BC,
        58,
        "3e602d504188c0f943684c46039eeccfd6a97a295280cc1faa1071dc62bdfe22",
    ),
    RegionSpec(
        "usb_media_eligibility",
        0x08F42CBC,
        112,
        "68dbed824822ba4b0dc062b2b1d9ecb5d7fcdfec4ac02da2821b9aa2e6266189",
    ),
    RegionSpec(
        "app_file_open_wrapper",
        0x0933F560,
        20,
        "fcadde8dbb631d341ccc9b06f6a6e9454c7709df812dcf93ec93c9d0465d3ea5",
    ),
    RegionSpec(
        "app_file_close_wrapper",
        0x0933F940,
        64,
        "15ead1dad9dd8dfba25df4d9d059652d3fe2e8ebfbf85c22b85811d1975dd807",
    ),
    RegionSpec(
        "app_file_read_wrapper",
        0x0933FA40,
        80,
        "2ab65cf6ae4255e7d31a752113171981cf9294d8036fb26041938290f31a7096",
    ),
    RegionSpec(
        "stock_incremental_crc32",
        0x0905D4E0,
        86,
        "73b6c8355e154604637bea7b6846ae6b1952ff7cf2fec4217b96ba15b0b10232",
    ),
)


REVIEWED_LITERALS = (
    LiteralSpec("cache_dispatch_table_from_initializer", 0x092E21CC, 0x0A1CD2DC),
    LiteralSpec("cache_flush_implementation", 0x092E21D8, 0x092E2560),
    LiteralSpec("cache_invalidate_implementation", 0x092E21DC, 0x092E2AC0),
    LiteralSpec("combined_cache_sync_implementation", 0x092E21E4, 0x092E2E40),
    LiteralSpec("cache_dispatch_table_from_sync", 0x092E2E80, 0x0A1CD2DC),
    LiteralSpec("cache_dispatch_table_from_writer", 0x092E59C8, 0x0A1CD2DC),
    LiteralSpec("graphics_cache_flush_wrapper", 0x0803B220, 0x0933A300),
    LiteralSpec("graphics_cache_flush_error", 0x0803B224, 0x0937DCE8),
    LiteralSpec("graphics_cache_invalidate_wrapper", 0x0803B228, 0x0933A340),
    LiteralSpec("graphics_cache_invalidate_error", 0x0803B22C, 0x0937DD08),
    LiteralSpec("cache_flush_wrapper_dispatch", 0x0933A32C, 0x0A1CD2DC),
    LiteralSpec("cache_invalidate_wrapper_dispatch", 0x0933A36C, 0x0A1CD2DC),
    LiteralSpec("delay_milliseconds_to_ticks", 0x08209D6C, 0x092F3880),
    LiteralSpec("delay_task_primitive", 0x08209D70, 0x0936F580),
    LiteralSpec("osm_malloc_partition_target", 0x08209664, 0x09342C80),
    LiteralSpec("osm_free_partition_target", 0x08209704, 0x09342CA0),
)


REVIEWED_INSTRUCTIONS = (
    InstructionSpec(
        "cache_sync_load_flush_slot",
        0x092E2E4E,
        0x5214,
        "load dispatch-table slot +0x10",
    ),
    InstructionSpec(
        "cache_sync_flush_selector",
        0x092E2E5A,
        0xE401,
        "set first argument to 1",
    ),
    InstructionSpec(
        "cache_sync_flush_address",
        0x092E2E5C,
        0x6583,
        "forward address as second argument",
    ),
    InstructionSpec(
        "cache_sync_flush_call",
        0x092E2E5E,
        0x420B,
        "call dispatch-table slot +0x10",
    ),
    InstructionSpec(
        "cache_sync_load_invalidate_slot",
        0x092E2E68,
        0x51A5,
        "load dispatch-table slot +0x14",
    ),
    InstructionSpec(
        "cache_sync_invalidate_selector",
        0x092E2E6A,
        0xE400,
        "set first argument to 0",
    ),
    InstructionSpec(
        "cache_sync_invalidate_address",
        0x092E2E6C,
        0x6583,
        "forward address as second argument",
    ),
    InstructionSpec(
        "cache_sync_invalidate_call",
        0x092E2E6E,
        0x410B,
        "call dispatch-table slot +0x14",
    ),
    InstructionSpec(
        "dynamic_writer_store",
        0x092E595C,
        0x28C2,
        "store the caller's word at the computed RAM address",
    ),
    InstructionSpec(
        "dynamic_writer_load_flush_slot",
        0x092E595E,
        0x5214,
        "load dispatch-table slot +0x10 after the store",
    ),
    InstructionSpec(
        "dynamic_writer_flush_selector",
        0x092E5966,
        0xE401,
        "set first argument to 1",
    ),
    InstructionSpec(
        "dynamic_writer_flush_address",
        0x092E5968,
        0x6583,
        "pass the computed RAM address",
    ),
    InstructionSpec(
        "dynamic_writer_flush_call",
        0x092E596A,
        0x420B,
        "call dispatch-table slot +0x10 for four bytes",
    ),
    InstructionSpec(
        "dynamic_writer_load_combined_slot",
        0x092E598A,
        0x51C7,
        "load dispatch-table slot +0x1c",
    ),
    InstructionSpec(
        "dynamic_writer_combined_address",
        0x092E5990,
        0x6483,
        "pass the computed RAM address",
    ),
    InstructionSpec(
        "dynamic_writer_combined_call",
        0x092E5992,
        0x410B,
        "call combined cache synchronization for four bytes",
    ),
    InstructionSpec(
        "delay_conversion_base",
        0x08209D5A,
        0xE50A,
        "pass decimal 10 to the millisecond-to-tick conversion",
    ),
    InstructionSpec(
        "delay_task_call",
        0x08209D5E,
        0x410B,
        "call the task-delay primitive with the converted value",
    ),
    InstructionSpec(
        "malloc_partition_call",
        0x0820961A,
        0x410B,
        "call system-partition allocation with the requested size",
    ),
    InstructionSpec(
        "free_partition_call",
        0x082096E2,
        0x410B,
        "call system-partition free with the supplied pointer",
    ),
)


REVIEWED_STRINGS = (
    CStringSpec(
        "cache_flush_error_text",
        0x0937DCE8,
        "xglFlush : cache flush error",
    ),
    CStringSpec(
        "cache_invalidate_error_text",
        0x0937DD08,
        "xglFlush : cache invalidate error",
    ),
)


STAGE0_HOOKS = (
    HookSpec(
        "descriptor_initialization",
        (0x09200F88,),
        0x09200FF0,
        0x09208148,
        0x082D97AC,
    ),
    HookSpec(
        "usb_warning_publication",
        (0x089D9A00, 0x089D9A4E),
        0x089D9ACC,
        0x089D9E34,
        0x082D9680,
    ),
    HookSpec(
        "descriptor_worker",
        (0x0920117C,),
        0x09201198,
        0x09201DA0,
        0x082D96A8,
    ),
)


STAGE0_SYMBOLS = (
    ("usb_warning_wrapper", 0x082D9680),
    ("usb_warning_return", 0x082D969A),
    ("usb_warning_stock", 0x082D96A4),
    ("descriptor_worker_wrapper", 0x082D96A8),
    ("worker_return", 0x082D96CC),
    ("descriptor_worker_stock", 0x082D96D4),
    ("stage1_usb_ready", 0x082D96D8),
    ("read_loop", 0x082D9712),
    ("read_complete", 0x082D9734),
    ("call_stage1_usb", 0x082D9788),
    ("close_and_fail", 0x082D9796),
    ("loader_return", 0x082D979E),
    ("descriptor_init_wrapper", 0x082D97AC),
    ("control_block", 0x082D97C4),
    ("stage1_buffer", 0x082D97C8),
    ("stage1_entry_address", 0x082D97CC),
    ("module_magic", 0x082D97D0),
    ("module_path", 0x082D97D4),
    ("file_open", 0x082D97D8),
    ("file_read", 0x082D97DC),
    ("file_close", 0x082D97E0),
    ("usb_eligibility", 0x082D97E4),
    ("crc32", 0x082D97E8),
    ("cache_sync", 0x082D97EC),
    ("descriptor_init_stock", 0x082D97F0),
    ("stage1_capacity", 0x082D97F4),
    ("module_path_text", 0x082D97F6),
)


STAGE0_BLOB_LITERALS = (
    BlobLiteralSpec("usb_warning_stock", 0x082D96A4, 4, 0x089D9E34),
    BlobLiteralSpec("descriptor_worker_stock", 0x082D96D4, 4, 0x09201DA0),
    BlobLiteralSpec("control_block", 0x082D97C4, 4, CONTROL_BLOCK_ADDRESS),
    BlobLiteralSpec("stage1_buffer", 0x082D97C8, 4, STAGE1_BUFFER_ADDRESS),
    BlobLiteralSpec("stage1_entry", 0x082D97CC, 4, STAGE1_ENTRY_ADDRESS),
    BlobLiteralSpec("stage1_magic", 0x082D97D0, 4, STAGE1_MAGIC_WORD),
    BlobLiteralSpec("stage1_path", 0x082D97D4, 4, 0x082D97F6),
    BlobLiteralSpec("file_open", 0x082D97D8, 4, 0x0933F560),
    BlobLiteralSpec("file_read", 0x082D97DC, 4, 0x0933FA40),
    BlobLiteralSpec("file_close", 0x082D97E0, 4, 0x0933F940),
    BlobLiteralSpec("usb_eligibility", 0x082D97E4, 4, 0x08F42CBC),
    BlobLiteralSpec("crc32", 0x082D97E8, 4, 0x0905D4E0),
    BlobLiteralSpec("cache_sync", 0x082D97EC, 4, 0x092E2E40),
    BlobLiteralSpec("descriptor_init_stock", 0x082D97F0, 4, 0x09208148),
    BlobLiteralSpec("stage1_capacity", 0x082D97F4, 2, STAGE1_BUFFER_CAPACITY),
)


STAGE0_GUARD_INSTRUCTIONS = (
    InstructionSpec(
        "usb_ready_flag_load",
        0x082D96F6,
        0x50B2,
        "load control +0x08 only when no exact stage-1 entry is published",
    ),
    InstructionSpec(
        "usb_ready_flag_test",
        0x082D96F8,
        0x8801,
        "require the MFD initialization-ready value 1",
    ),
    InstructionSpec(
        "usb_ready_flag_reject",
        0x082D96FA,
        0x8B50,
        "return without file input when MFD initialization is incomplete",
    ),
    InstructionSpec(
        "stage1_usb_call",
        0x082D978C,
        0x410B,
        "call the validated stage-1 entry before publishing it to the worker",
    ),
    InstructionSpec(
        "stage1_entry_publish",
        0x082D9790,
        0x1B83,
        "publish control +0x0c only after the first stage-1 call returns",
    ),
    InstructionSpec(
        "init_ready_clear",
        0x082D97B0,
        0x1102,
        "clear control +0x08 before changing the control block",
    ),
    InstructionSpec(
        "init_abi_clear",
        0x082D97B2,
        0x1101,
        "clear control +0x04 for a fresh stage-1 ABI",
    ),
    InstructionSpec(
        "init_entry_clear",
        0x082D97B4,
        0x1103,
        "clear the published stage-1 entry",
    ),
    InstructionSpec(
        "init_ready_value",
        0x082D97BA,
        0xE001,
        "prepare the MFD initialization-ready value 1",
    ),
    InstructionSpec(
        "init_ready_publish",
        0x082D97BC,
        0x1102,
        "publish control +0x08 after marker and entry initialization",
    ),
)

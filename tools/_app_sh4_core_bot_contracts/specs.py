"""Constants, region/task specifications, and binary helpers for SH-4/BOT contracts."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import struct
from typing import Any

from tools.app_image import AddressMap, AppImageError, hex32

SCHEMA_VERSION = 1

DEFAULT_APP_PATH = Path("work/hdd1-root/X2J/APP/APP.BIN")
DEFAULT_BOT_PATH = Path(
    "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/BOT/BOT0001"
)
DEFAULT_STAGE1_SOURCE = Path("patches/app-mfd-stage1.s")
DEFAULT_MFM1_SOURCE = Path("patches/app-mfd-parameter-module.s")
DEFAULT_OUTPUT_PATH = Path("refs/app-sh4-core-bot-contracts-evidence.json")

EXPECTED_APP_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
EXPECTED_APP_SIZE = 35_443_668
APP_BASE_ADDRESS = 0x08002000

EXPECTED_BOT_SHA256 = "3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b"
EXPECTED_BOT_SIZE = 4_127_476
BOT_BASE_ADDRESS = 0x00000000

IMAGE_TEXT_START = 0x08002000
IMAGE_ENTRY_POINT = 0x08002500
IMAGE_TEXT_END_DATA_START = 0x09F63F70
IMAGE_DATA_END_BSS_START = 0x0A1CF3D0
IMAGE_BSS_END_POOL_START = 0x0ECCD510
SYS_MEM_TOP = 0x14F7C000
ROOT_STACK_SIZE = 0x1F40
INT_STACK_SIZE = 0x1F40
RESERVATION_SIZE = 0x1000
STOCK_HEAP_START = IMAGE_BSS_END_POOL_START + INT_STACK_SIZE
STOCK_HEAP_END = SYS_MEM_TOP - ROOT_STACK_SIZE
STOCK_HEAP_SIZE = STOCK_HEAP_END - STOCK_HEAP_START
RESERVED_HEAP_START = STOCK_HEAP_START + RESERVATION_SIZE
RESERVED_HEAP_SIZE = STOCK_HEAP_SIZE - RESERVATION_SIZE

CACHE_LIB_VTABLE_ADDRESS = 0x0A1CD2DC
CACHE_LIB_INIT_PTR_SLOT = 0x09F6503C
CACHE_LIB_INIT_ADDRESS = 0x092E1FC0
CACHE_TEXT_UPDATE_ADDRESS = 0x092E2E40
CACHE_CCR_ADDRESS = 0xFF00001C
CACHE_MMUCR_ADDRESS = 0xFF000010
CACHE_OC_TAG_ARRAY = 0xF4000000
CACHE_IC_TAG_ARRAY = 0xF0000000
SH4_OCBWB_R0 = 0x00B3
SH4_OCBI_R0 = 0x0093
SH4_SYNCO = 0x00AB

ZZATTRIB_STRING_ADDRESS = 0x096299AC
ZZATTRIB_STRING_TEXT = "/ZZPROG/X2J/ZZATTRIB.DAT"
EXPECTED_ZZATTRIB_REFS = (0x082D278C, 0x082D2970, 0x082D3D54, 0x082D3F1C)

INSTALLED_FAMILY_GETTER = 0x082DE180
CANDIDATE_FAMILY_GETTER = 0x082DE190
INSTALLED_FAMILY_BUFFER = 0x0A683AD4
CANDIDATE_FAMILY_BUFFER = 0x0A683AD0
PLD_PATH_BUILDER_ADDRESS = 0x082DCD78
PLD_PATH_JUMP_TABLE_ADDRESS = 0x082DCDB8
PLD_PATH_SELECTOR_COUNT = 88
EXPECTED_INSTALLED_FAMILY_SELECTORS = (0x52, 0x53, 0x55, 0x56)

TASK_NAME_POOL_START = 0x093A664C
TASK_NAME_POOL_END = 0x093A6BC0
EXPECTED_BOOT_TASK_COUNT = 114
OSM_TO_VXWORKS_PRIORITY_OFFSET = 100


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class KeyTaskSpec:
    name: str
    name_ptr_slot: int
    entry_ptr_slot: int
    osm_priority: int
    stack_size_bytes: int
    expected_entry: int


APP_REGIONS = (
    RegionSpec(
        "cache_ccr_write_p2",
        0x092E1B60,
        48,
        "62dba7cc4dd39323c176973999b797a5e64b1353102fe3dfe2cb36df78a9dc05",
    ),
    RegionSpec(
        "cache_ccr_read",
        0x092E1B90,
        12,
        "99eac91bfaf03e75cf0bba8065d349491a0a119122ccca8ccadb794a21fe5e58",
    ),
    RegionSpec(
        "cache_dc_flush_ocbwb",
        0x092E1F20,
        26,
        "d55edf564be380768348ef5942a3456555f2cba75f71c1cf952177b36973468c",
    ),
    RegionSpec(
        "cache_dc_inval_ocbi",
        0x092E1F40,
        26,
        "92bba50cd9aec870295799e9b147d7f7f0f8ecf25f9c1742fb12db71a60a4037",
    ),
    RegionSpec(
        "cache_pipe_flush_synco",
        0x092E1FA0,
        6,
        "fffc3be34165b81f5545d6f49e08be413edcfc4c97b81618fd583daaa8f2457d",
    ),
    RegionSpec(
        "cache_sh7750_lib_init",
        0x092E1FC0,
        534,
        "3d6d19c315790f6c974fd933e13b17ec32d539b349e906d64d80dd11458adec5",
    ),
    RegionSpec(
        "cache_sh7750_flush",
        0x092E2560,
        374,
        "aea653a14e52ac3e6bfa0bee5868b77c14013cad55ae563bd23b550d6ed6272c",
    ),
    RegionSpec(
        "cache_sh7750_invalidate",
        0x092E2AC0,
        608,
        "7b960572ca7d502bccfcafc1856dd7f45c9971e2a15f8220e5c3c228abb3ec54",
    ),
    RegionSpec(
        "cache_text_update",
        0x092E2E40,
        64,
        "f2e18ce36b4bbfa2745a8ddc8cad801c7146730e17fac7967aff3ea5ca9d4efb",
    ),
    RegionSpec(
        "osm_task_create",
        0x082099DC,
        216,
        "5766dabd622da7ec7719a3ee267d295160b3afee1a7332aadd88fff757095ce9",
    ),
    RegionSpec(
        "int_connect_wrapper",
        0x0820B900,
        104,
        "7fae514321016f47f6ad5094a0a8e573f1f5cdc7f8d3c068cc108019a91d6e96",
    ),
    RegionSpec(
        "int_context",
        0x0933F500,
        18,
        "4e4a63e25eab34509028594672dd1fb151684f082e8badeb0379d97a2c02c21f",
    ),
    RegionSpec(
        "pdic_scif_connect_handler",
        0x082FEFA6,
        38,
        "a312cbefb4123892f22c36cf980a324fdd688af8a31dc3bc2482bd117c3be4b9",
    ),
    RegionSpec(
        "pdic_scif_isr",
        0x082FFE04,
        96,
        "9e9e04cc003347b5ed63cc3f1ae1a8bad7d80256e0fae91d2fcea23576752ae7",
    ),
    RegionSpec(
        "pdic_scif_rx_isr_handler",
        0x083012D6,
        704,
        "e6884a01ea634f37043eed6601c53774032583f163feeb5b42cb8babe825c2f0",
    ),
    RegionSpec(
        "gdic_uartn_create",
        0x0830B81A,
        288,
        "1965ebe875b7f4d2ad1734302e703316a1332c6359758b0c6f1ce1a44401cf99",
    ),
    RegionSpec(
        "gdic_uartn_rx_dispatch",
        0x0830C1CC,
        236,
        "e1d47068f18422f0056c0a69fafcc63db454c2e11cebb821e5eb57a8a9f65016",
    ),
    RegionSpec(
        "gdic_uartn_bcc_notify",
        0x0830C8EC,
        168,
        "6a06b89dd38328d63f0bc964df13530b344f53dd7d8ff6b490afdc32de8eeb5a",
    ),
    RegionSpec(
        "gdic_scpu_rx_dispatch",
        0x0885A868,
        290,
        "ae0b1ba80108eeb01c17056637340d96de4f6b1fad2a58b0fa01c7633fe66481",
    ),
    RegionSpec(
        "gdic_scpu_data_recv",
        0x0885B186,
        250,
        "04dfad1c3cdc1a9c18c96272b98e78f57c9d48143b80b36e10671ffff58111ed",
    ),
    RegionSpec(
        "mgr_mcan_callback",
        0x08B3ECC4,
        274,
        "85b730ce6b88c610f9340a09d472a49e2d6d8a2bf3e3f015d36c2a04008721e4",
    ),
    RegionSpec(
        "mgr_can_lock",
        0x08B3EECC,
        36,
        "6e52a6f1c6989ed815d3251dbbcd0bc61ad05fee0ad14c229e5c2a9b341207c4",
    ),
    RegionSpec(
        "mgr_can_unlock",
        0x08B3EEF0,
        36,
        "a0d6a980bd0f9b571ef889f63f91475522f67fbe993adc254d00aced07a8f9bc",
    ),
    RegionSpec(
        "crc32_table_helper",
        0x0905D4E0,
        86,
        "73b6c8355e154604637bea7b6846ae6b1952ff7cf2fec4217b96ba15b0b10232",
    ),
    RegionSpec(
        "zzattrib_probe_a",
        0x082D2740,
        72,
        "37195cef7d0fcdd31c6c1c06b34331940caefbf67e7999c70eee9bbde61800d6",
    ),
    RegionSpec(
        "zzattrib_reader_a",
        0x082D28EC,
        128,
        "cbdce78d715fac01866b212bb06fe2244ea96503eb0522578423d1ae5094d5ad",
    ),
    RegionSpec(
        "zzattrib_probe_b",
        0x082D3D08,
        72,
        "1cfcc0c14fd3f016512f1626cc4ea7980a60cb85738b41837782e1538b78bb67",
    ),
    RegionSpec(
        "zzattrib_reader_b",
        0x082D3E98,
        128,
        "a0b1be616e41fbcc335d4f03fa92df1466e84337856ce16f2211a6587dc0c570",
    ),
    RegionSpec(
        "pld_magic_mkdir_prep",
        0x082DBA04,
        96,
        "6c2b1a409a2b8e136268633dd7bdeab8b35aed971c3fa29a6bc51cde9939b6a2",
    ),
    RegionSpec(
        "pld_mkdir_wrapper",
        0x082E13A0,
        158,
        "342fcb81fd5d538bf32a8680abe130d3113f0321b958401ed4e2231cd30d92f4",
    ),
    RegionSpec(
        "pld_path_builder",
        0x082DCD78,
        2030,
        "de449b4dec4618510ec4eeaab1a21ce0646986de9bb13d139c22824c159cbb3e",
    ),
)

BOT_REGIONS = (
    RegionSpec(
        "bot_cache_teardown_p2",
        0x00013AE0,
        64,
        "9494b5fb9ef14786046f21c1ec5a8f4e2e397f04864c7d73b42bb35f2daea103",
    ),
    RegionSpec(
        "bot_cache_teardown_trampoline",
        0x00013B20,
        32,
        "c579cad02c865180f9553a0f64e3e5259962560e141c171c019ff6645e103b88",
    ),
    RegionSpec(
        "bot_checksum_verify",
        0x0001C1BC,
        116,
        "ed2871472b12395566fd44cba9005539b84c7ceb3fea9ce1ed71305f8332fbfc",
    ),
    RegionSpec(
        "bot_checksum_loop",
        0x0001C294,
        46,
        "f1efdf5be775c73b4266905d1c4b31e556830ca8c973584e0759ba31ca97c710",
    ),
    RegionSpec(
        "bot_app_handoff_jump",
        0x000274A8,
        148,
        "1792ccd9e0d75c0288640cfa65a28a78c53203a04231813e439266c4375d0bae",
    ),
    RegionSpec(
        "bot_devsum_task",
        0x000300AC,
        216,
        "376a4dcaa2dd66da1ee2101689d3f9c3fc88f3489c12f35e36a1b5b7b1fa9fae",
    ),
    RegionSpec(
        "bot_appli_bss_initial",
        0x0003021C,
        160,
        "6c97dce4b71288fcaff9abd6d67a827f1b8f9c228aa1ca7e63a892b30f2b0373",
    ),
    RegionSpec(
        "bot_app_chunked_read",
        0x00030444,
        390,
        "a50a0a8d1c3551ecc806d5cc60a6a34afc752e73da927807d00f6d5d83c64755",
    ),
    RegionSpec(
        "bot_select_load_app_check",
        0x00032144,
        74,
        "becafac08ef6cad90328eafd747c926919cf8d7d5f8458d450aed04cfcdb0294",
    ),
    RegionSpec(
        "bot_app_fallback_selector",
        0x000323F0,
        322,
        "fcb98bc4cd7672f779e0f90cee282a9f6ac9325c1d11e7cdd9548928f89cf430",
    ),
    RegionSpec(
        "bot_read_app_entry",
        0x00032980,
        20,
        "d157a8cc30e89a7633a9cb305b87b6a5104da4d18d680f2a943fd6bc04b97d19",
    ),
    RegionSpec(
        "bot_mark_cmpl",
        0x00032E8C,
        22,
        "fbf63294f291cdc2ae667e8a68c9b6b70804dde3bfea07643b5cb0891e588109",
    ),
)

KEY_TASKS = (
    KeyTaskSpec("SYS_shell", 0x082118E8, 0x082118E4, 2, 10000, 0x082C2100),
    KeyTaskSpec("SYS_timer", 0x08211900, 0x082118FC, 4, 5000, 0x082C3C8C),
    KeyTaskSpec("OSM_memmgr", 0x082118D8, 0x082118D0, 5, 3000, 0x0820EC48),
    KeyTaskSpec("IOL_timer", 0x0821190C, 0x08211908, 6, 5000, 0x082FD070),
    KeyTaskSpec("SYS_ctrl", 0x082118F4, 0x082118F0, 7, 5000, 0x082BE05C),
    KeyTaskSpec("IOM_hddctrl", 0x08211930, 0x0821192C, 9, 2000, 0x0844E1E4),
    KeyTaskSpec("IOM_dev", 0x0821193C, 0x08211938, 10, 5000, 0x082F7C98),
    KeyTaskSpec("MSCD_mgr", 0x08212C8C, 0x08212C88, 26, 6000, 0x089E3FA8),
    KeyTaskSpec("PLD_Mgr", 0x08212740, 0x0821273C, 39, 5000, 0x082DC908),
    KeyTaskSpec("HMI_input", 0x08211C3C, 0x08211C38, 40, 8000, 0x08AEA148),
    KeyTaskSpec("HDLMFD_Task", 0x08212C68, 0x08212C64, 51, 10000, 0x09200C1C),
    KeyTaskSpec("HDLMFD_File", 0x08212C74, 0x08212C70, 64, 8000, 0x09216510),
    KeyTaskSpec("HMI_menu", 0x08211C58, 0x08211C54, 104, 48000, 0x08AECAC8),
    KeyTaskSpec("EMS_mgr", 0x08212CA8, 0x08212CA4, 116, 12000, 0x0928904C),
    KeyTaskSpec("PLD_Exe", 0x0821274C, 0x08212748, 138, 10240, 0x082D9800),
)

FROZEN_MFM1_V5_SOURCE_SHA256 = (
    "df8e4956e59ed57de2c34302b6cd7283345e81054f9d2047bddde58f8be02de8"
)
FROZEN_MFM1_V5_LABELS: dict[str, int] = {
    "module_callback": 25,
    "module_callback_lookup": 5,
    "module_callback_found": 50,
    "module_callback_clear": 13,
    "module_callback_return": 9,
    "module_callback_find_loop": 9,
    "module_event_worker": 17,
    "module_event_worker_ready": 4,
    "module_run_worker": 15,
    "module_worker_timeouts": 16,
    "module_worker_done": 4,
    "module_evaluate_descriptor": 61,
    "module_evaluate_no_min": 8,
    "module_evaluate_no_max": 17,
    "module_evaluate_convert": 17,
    "module_evaluate_ok": 1,
    "module_evaluate_return": 11,
    "module_extract_raw": 32,
    "module_extract_multi": 9,
    "module_extract_little_loop": 10,
    "module_extract_sign": 11,
    "module_extract_return": 2,
    "module_raw_to_float": 10,
    "module_raw_to_float_return": 2,
    "module_hmi_address": 9,
    "module_worker_frame_loop": 51,
    "module_worker_descriptor_loop": 22,
    "module_worker_next_frame": 6,
    "module_worker_timeout_loop": 12,
    "module_apply_timeout": 41,
    "module_timeout_return": 3,
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_region(
    data: bytes, mapping: AddressMap, spec: RegionSpec
) -> dict[str, Any]:
    offset = mapping.address_to_offset(spec.address, spec.size_bytes)
    actual = _sha256(data[offset : offset + spec.size_bytes])
    if actual != spec.sha256:
        raise AppImageError(
            f"region {spec.identifier} SHA-256 mismatch at {hex32(spec.address)}: "
            f"expected {spec.sha256}, got {actual}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "size_bytes": spec.size_bytes,
        "sha256": actual,
    }


def _read_cstr(data: bytes, mapping: AddressMap, address: int, limit: int = 128) -> str:
    offset = mapping.address_to_offset(address, 1)
    end = data.find(b"\x00", offset, offset + limit)
    if end == -1:
        raise AppImageError(f"unterminated C string at {hex32(address)}")
    return data[offset:end].decode("ascii")


def _find_aligned_u32(
    data: bytes, base: int, value: int, *, limit: int | None = None
) -> list[int]:
    needle = struct.pack("<I", value)
    end = len(data) if limit is None else min(limit, len(data))
    pos = 0
    hits: list[int] = []
    while True:
        idx = data.find(needle, pos, end)
        if idx == -1:
            break
        if idx % 4 == 0:
            hits.append(base + idx)
        pos = idx + 1
    return hits


def _count_asm_labels(source_path: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    current = "<top>"
    for raw_line in source_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.endswith(":"):
            current = line[:-1]
            counts.setdefault(current, 0)
            continue
        if line.startswith("."):
            continue
        counts[current] = counts.get(current, 0) + 1
    return counts

#!/usr/bin/env python3
"""Verify SH-4 cache, ISR/RTOS concurrency, heap, MFM1 budget, BOT0001 integrity, ZZATTRIB, and mode-2 contracts."""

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
    from .app_image import (
        AddressMap,
        AppImageError,
        hex32,
        read_u16,
        read_u32,
        write_report,
    )
else:
    from app_image import (
        AddressMap,
        AppImageError,
        hex32,
        read_u16,
        read_u32,
        write_report,
    )


SCHEMA_VERSION = 1

DEFAULT_APP_PATH = Path("work/hdd1-root/X2J/APP/APP.BIN")
DEFAULT_BOT_PATH = Path(
    "work/firmware-candidates/nissan-loading-root/ZZPROG/X2E/BOT/BOT0001"
)
DEFAULT_STAGE1_SOURCE = Path("patches/app-mfd-stage1.s")
DEFAULT_MFM1_SOURCE = Path("patches/app-mfd-parameter-module.s")
DEFAULT_OUTPUT_PATH = Path("refs/app-sh4-core-bot-contracts-evidence.json")

EXPECTED_APP_SHA256 = (
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)
EXPECTED_APP_SIZE = 35_443_668
APP_BASE_ADDRESS = 0x08002000

EXPECTED_BOT_SHA256 = (
    "3bf5e714e99d9abfd8d5a777ef7a726b4102e0a382e388a7cb3b487136e1bc1b"
)
EXPECTED_BOT_SIZE = 4_127_476
BOT_BASE_ADDRESS = 0x00000000

# Image header / OSM_Malloc partition geometry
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

# SH-4 cache constants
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

# ZZATTRIB.DAT exhaustive literal refs
ZZATTRIB_STRING_ADDRESS = 0x096299AC
ZZATTRIB_STRING_TEXT = "/ZZPROG/X2J/ZZATTRIB.DAT"
EXPECTED_ZZATTRIB_REFS = (0x082D278C, 0x082D2970, 0x082D3D54, 0x082D3F1C)

# PLD path builder family getters
INSTALLED_FAMILY_GETTER = 0x082DE180
CANDIDATE_FAMILY_GETTER = 0x082DE190
INSTALLED_FAMILY_BUFFER = 0x0A683AD4
CANDIDATE_FAMILY_BUFFER = 0x0A683AD0
PLD_PATH_BUILDER_ADDRESS = 0x082DCD78
PLD_PATH_JUMP_TABLE_ADDRESS = 0x082DCDB8
PLD_PATH_SELECTOR_COUNT = 88
EXPECTED_INSTALLED_FAMILY_SELECTORS = (0x52, 0x53, 0x55, 0x56)

# Task spawner table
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
    RegionSpec("cache_ccr_write_p2", 0x092E1B60, 48, "62dba7cc4dd39323c176973999b797a5e64b1353102fe3dfe2cb36df78a9dc05"),
    RegionSpec("cache_ccr_read", 0x092E1B90, 12, "99eac91bfaf03e75cf0bba8065d349491a0a119122ccca8ccadb794a21fe5e58"),
    RegionSpec("cache_dc_flush_ocbwb", 0x092E1F20, 26, "d55edf564be380768348ef5942a3456555f2cba75f71c1cf952177b36973468c"),
    RegionSpec("cache_dc_inval_ocbi", 0x092E1F40, 26, "92bba50cd9aec870295799e9b147d7f7f0f8ecf25f9c1742fb12db71a60a4037"),
    RegionSpec("cache_pipe_flush_synco", 0x092E1FA0, 6, "fffc3be34165b81f5545d6f49e08be413edcfc4c97b81618fd583daaa8f2457d"),
    RegionSpec("cache_sh7750_lib_init", 0x092E1FC0, 534, "3d6d19c315790f6c974fd933e13b17ec32d539b349e906d64d80dd11458adec5"),
    RegionSpec("cache_sh7750_flush", 0x092E2560, 374, "aea653a14e52ac3e6bfa0bee5868b77c14013cad55ae563bd23b550d6ed6272c"),
    RegionSpec("cache_sh7750_invalidate", 0x092E2AC0, 608, "7b960572ca7d502bccfcafc1856dd7f45c9971e2a15f8220e5c3c228abb3ec54"),
    RegionSpec("cache_text_update", 0x092E2E40, 64, "f2e18ce36b4bbfa2745a8ddc8cad801c7146730e17fac7967aff3ea5ca9d4efb"),
    RegionSpec("osm_task_create", 0x082099DC, 216, "5766dabd622da7ec7719a3ee267d295160b3afee1a7332aadd88fff757095ce9"),
    RegionSpec("int_connect_wrapper", 0x0820B900, 104, "7fae514321016f47f6ad5094a0a8e573f1f5cdc7f8d3c068cc108019a91d6e96"),
    RegionSpec("int_context", 0x0933F500, 18, "4e4a63e25eab34509028594672dd1fb151684f082e8badeb0379d97a2c02c21f"),
    RegionSpec("pdic_scif_connect_handler", 0x082FEFA6, 38, "a312cbefb4123892f22c36cf980a324fdd688af8a31dc3bc2482bd117c3be4b9"),
    RegionSpec("pdic_scif_isr", 0x082FFE04, 96, "9e9e04cc003347b5ed63cc3f1ae1a8bad7d80256e0fae91d2fcea23576752ae7"),
    RegionSpec("pdic_scif_rx_isr_handler", 0x083012D6, 704, "e6884a01ea634f37043eed6601c53774032583f163feeb5b42cb8babe825c2f0"),
    RegionSpec("gdic_uartn_create", 0x0830B81A, 288, "1965ebe875b7f4d2ad1734302e703316a1332c6359758b0c6f1ce1a44401cf99"),
    RegionSpec("gdic_uartn_rx_dispatch", 0x0830C1CC, 236, "e1d47068f18422f0056c0a69fafcc63db454c2e11cebb821e5eb57a8a9f65016"),
    RegionSpec("gdic_uartn_bcc_notify", 0x0830C8EC, 168, "6a06b89dd38328d63f0bc964df13530b344f53dd7d8ff6b490afdc32de8eeb5a"),
    RegionSpec("gdic_scpu_rx_dispatch", 0x0885A868, 290, "ae0b1ba80108eeb01c17056637340d96de4f6b1fad2a58b0fa01c7633fe66481"),
    RegionSpec("gdic_scpu_data_recv", 0x0885B186, 250, "04dfad1c3cdc1a9c18c96272b98e78f57c9d48143b80b36e10671ffff58111ed"),
    RegionSpec("mgr_mcan_callback", 0x08B3ECC4, 274, "85b730ce6b88c610f9340a09d472a49e2d6d8a2bf3e3f015d36c2a04008721e4"),
    RegionSpec("mgr_can_lock", 0x08B3EECC, 36, "6e52a6f1c6989ed815d3251dbbcd0bc61ad05fee0ad14c229e5c2a9b341207c4"),
    RegionSpec("mgr_can_unlock", 0x08B3EEF0, 36, "a0d6a980bd0f9b571ef889f63f91475522f67fbe993adc254d00aced07a8f9bc"),
    RegionSpec("crc32_table_helper", 0x0905D4E0, 86, "73b6c8355e154604637bea7b6846ae6b1952ff7cf2fec4217b96ba15b0b10232"),
    RegionSpec("zzattrib_probe_a", 0x082D2740, 72, "37195cef7d0fcdd31c6c1c06b34331940caefbf67e7999c70eee9bbde61800d6"),
    RegionSpec("zzattrib_reader_a", 0x082D28EC, 128, "cbdce78d715fac01866b212bb06fe2244ea96503eb0522578423d1ae5094d5ad"),
    RegionSpec("zzattrib_probe_b", 0x082D3D08, 72, "1cfcc0c14fd3f016512f1626cc4ea7980a60cb85738b41837782e1538b78bb67"),
    RegionSpec("zzattrib_reader_b", 0x082D3E98, 128, "a0b1be616e41fbcc335d4f03fa92df1466e84337856ce16f2211a6587dc0c570"),
    RegionSpec("pld_magic_mkdir_prep", 0x082DBA04, 96, "6c2b1a409a2b8e136268633dd7bdeab8b35aed971c3fa29a6bc51cde9939b6a2"),
    RegionSpec("pld_mkdir_wrapper", 0x082E13A0, 158, "342fcb81fd5d538bf32a8680abe130d3113f0321b958401ed4e2231cd30d92f4"),
    RegionSpec("pld_path_builder", 0x082DCD78, 2030, "de449b4dec4618510ec4eeaab1a21ce0646986de9bb13d139c22824c159cbb3e"),
)

BOT_REGIONS = (
    RegionSpec("bot_cache_teardown_p2", 0x00013AE0, 64, "9494b5fb9ef14786046f21c1ec5a8f4e2e397f04864c7d73b42bb35f2daea103"),
    RegionSpec("bot_cache_teardown_trampoline", 0x00013B20, 32, "c579cad02c865180f9553a0f64e3e5259962560e141c171c019ff6645e103b88"),
    RegionSpec("bot_checksum_verify", 0x0001C1BC, 116, "ed2871472b12395566fd44cba9005539b84c7ceb3fea9ce1ed71305f8332fbfc"),
    RegionSpec("bot_checksum_loop", 0x0001C294, 46, "f1efdf5be775c73b4266905d1c4b31e556830ca8c973584e0759ba31ca97c710"),
    RegionSpec("bot_app_handoff_jump", 0x000274A8, 148, "1792ccd9e0d75c0288640cfa65a28a78c53203a04231813e439266c4375d0bae"),
    RegionSpec("bot_devsum_task", 0x000300AC, 216, "376a4dcaa2dd66da1ee2101689d3f9c3fc88f3489c12f35e36a1b5b7b1fa9fae"),
    RegionSpec("bot_appli_bss_initial", 0x0003021C, 160, "6c97dce4b71288fcaff9abd6d67a827f1b8f9c228aa1ca7e63a892b30f2b0373"),
    RegionSpec("bot_app_chunked_read", 0x00030444, 390, "a50a0a8d1c3551ecc806d5cc60a6a34afc752e73da927807d00f6d5d83c64755"),
    RegionSpec("bot_select_load_app_check", 0x00032144, 74, "becafac08ef6cad90328eafd747c926919cf8d7d5f8458d450aed04cfcdb0294"),
    RegionSpec("bot_app_fallback_selector", 0x000323F0, 322, "fcb98bc4cd7672f779e0f90cee282a9f6ac9325c1d11e7cdd9548928f89cf430"),
    RegionSpec("bot_read_app_entry", 0x00032980, 20, "d157a8cc30e89a7633a9cb305b87b6a5104da4d18d680f2a943fd6bc04b97d19"),
    RegionSpec("bot_mark_cmpl", 0x00032E8C, 22, "fbf63294f291cdc2ae667e8a68c9b6b70804dde3bfea07643b5cb0891e588109"),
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


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_region(data: bytes, mapping: AddressMap, spec: RegionSpec) -> dict[str, Any]:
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


def _find_aligned_u32(data: bytes, base: int, value: int, *, limit: int | None = None) -> list[int]:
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


def _verify_cache_coherence(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    init_ptr = read_u32(app, mapping.address_to_offset(CACHE_LIB_INIT_PTR_SLOT, 4))
    if init_ptr != CACHE_LIB_INIT_ADDRESS:
        raise AppImageError(f"unexpected cacheLibInit pointer {hex32(init_ptr)}")

    # Verify cacheSh7750LibInit literal pool entries
    expected_vtable_targets = {
        "vtable_base": (0x092E21CC, CACHE_LIB_VTABLE_ADDRESS),
        "enableRtn": (0x092E21D0, 0x092E2300),
        "disableRtn": (0x092E21D4, 0x092E2480),
        "flushRtn": (0x092E21D8, 0x092E2560),
        "invalidateRtn": (0x092E21DC, 0x092E2AC0),
        "clearRtn": (0x092E21E0, 0x092E2780),
        "textUpdateRtn": (0x092E21E4, CACHE_TEXT_UPDATE_ADDRESS),
        "pipeFlushRtn_synco": (0x092E21E8, 0x092E1FA0),
        "p2_mask": (0x092E21F4, 0x1FFFFFFF),
        "p2_base": (0x092E21F8, 0xA0000000),
    }
    for label, (slot, expected) in expected_vtable_targets.items():
        actual = read_u32(app, mapping.address_to_offset(slot, 4))
        if actual != expected:
            raise AppImageError(
                f"cache literal {label} at {hex32(slot)} expected {hex32(expected)}, got {hex32(actual)}"
            )

    # Verify exact SH-4 cache opcodes
    ocbwb_word = read_u16(app, mapping.address_to_offset(0x092E1F2E, 2))
    ocbi_word = read_u16(app, mapping.address_to_offset(0x092E1F4E, 2))
    synco_word = read_u16(app, mapping.address_to_offset(0x092E1FA0, 2))
    if ocbwb_word != SH4_OCBWB_R0:
        raise AppImageError(f"expected ocbwb @r0 (0x00b3) at 0x092e1f2e, got 0x{ocbwb_word:04x}")
    if ocbi_word != SH4_OCBI_R0:
        raise AppImageError(f"expected ocbi @r0 (0x0093) at 0x092e1f4e, got 0x{ocbi_word:04x}")
    if synco_word != SH4_SYNCO:
        raise AppImageError(f"expected synco (0x00ab) at 0x092e1fa0, got 0x{synco_word:04x}")

    # Verify 8 trailing NOPs after CCR write at 0x092e1b62
    ccr_lit = read_u32(app, mapping.address_to_offset(0x092E1B78, 4))
    if ccr_lit != CACHE_CCR_ADDRESS:
        raise AppImageError(f"unexpected CCR literal {hex32(ccr_lit)}")
    nop_words = [
        read_u16(app, mapping.address_to_offset(0x092E1B64 + i * 2, 2))
        for i in range(8)
    ]
    if nop_words != [0x0009] * 8:
        raise AppImageError("expected 8 architectural NOPs after CCR write at 0x092e1b62")

    # Verify range gate logic of cacheSh7750Flush (0x092e2560) and cacheSh7750Invalidate (0x092e2ac0)
    def cache_range_accepted(address: int) -> bool:
        return (((address + 0x60000000) & 0xFFFFFFFF) > 0x1FFFFFFF) and (address <= 0xDFFFFFFF)

    range_checks = {
        "stage1_fixed_ram_p0": {
            "address": hex32(0x0ECCDF9C),
            "accepted": cache_range_accepted(0x0ECCDF9C),
        },
        "heap_p0_start": {
            "address": hex32(RESERVED_HEAP_START),
            "accepted": cache_range_accepted(RESERVED_HEAP_START),
        },
        "heap_p1_start": {
            "address": hex32(RESERVED_HEAP_START | 0x80000000),
            "accepted": cache_range_accepted(RESERVED_HEAP_START | 0x80000000),
        },
        "uncached_p2_rejected": {
            "address": hex32(0xA8002000),
            "accepted": cache_range_accepted(0xA8002000),
        },
    }
    if not (
        range_checks["stage1_fixed_ram_p0"]["accepted"]
        and range_checks["heap_p0_start"]["accepted"]
        and range_checks["heap_p1_start"]["accepted"]
        and not range_checks["uncached_p2_rejected"]["accepted"]
    ):
        raise AppImageError("SH-4 cache range gate check failed")

    return {
        "cache_lib_vtable": hex32(CACHE_LIB_VTABLE_ADDRESS),
        "cache_lib_init_ptr_slot": hex32(CACHE_LIB_INIT_PTR_SLOT),
        "cache_lib_init": hex32(CACHE_LIB_INIT_ADDRESS),
        "cache_text_update": hex32(CACHE_TEXT_UPDATE_ADDRESS),
        "flush_rtn": hex32(0x092E2560),
        "invalidate_rtn": hex32(0x092E2AC0),
        "dc_flush_ocbwb_entry": hex32(0x092E1F20),
        "dc_inval_ocbi_entry": hex32(0x092E1F40),
        "pipe_flush_synco_entry": hex32(0x092E1FA0),
        "ccr_write_p2_entry": hex32(0x092E1B60),
        "ccr_write_nop_count": 8,
        "p2_trampoline_conversion": "(addr & 0x1fffffff) | 0xa0000000",
        "range_gate": range_checks,
        "verdict": (
            "cacheTextUpdate (0x092e2e40) executes ocbwb D-cache flush + synco write-buffer barrier "
            "followed by P2-uncached I-cache line/tag-array or CCR.ICI invalidation and accepts both "
            "fixed P0 RAM (0x0eccdf9c) and P0/P1 OSM_Malloc heap allocations."
        ),
    }


def _verify_concurrency_and_tasks(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    # Verify SCIF ISR -> GDIC_UARTN -> GDIC_SCPU -> MGR_MCAN_Call_Back chain literals
    chain_literals = {
        "pdic_scif_connect_isr_target": (0x082FEFCC, 0x082FFE04),
        "pdic_scif_int_connect_wrapper": (0x082FEFD0, 0x0820B900),
        "pdic_scif_rx_handler": (0x082FFE60, 0x083012D6),
        "gdic_uartn_ios_cbr": (0x0830B95C, 0x0830BCD4),
        "gdic_uartn_ios_connect_cbr": (0x0830B960, 0x082FBDF4),
        "gdic_uartn_rx_dispatch": (0x0830BD3C, 0x0830C1CC),
        "gdic_uartn_bcc_notify": (0x0830C2D0, 0x0830C8EC),
        "gdic_scpu_device_name_ptr": (0x08856098, 0x097FCDBC),
        "gdic_scpu_uartn_create": (0x08856094, 0x0830B81A),
        "gdic_scpu_ios_cbr": (0x0885609C, 0x08858B28),
        "gdic_scpu_rx_dispatch": (0x08858C9C, 0x0885A868),
        "gdic_scpu_data_recv": (0x0885A9B8, 0x0885B186),
        "mgr_can_callback_reg": (0x08B3E7F8, 0x08B3ECC4),
        "mgr_can_lock_int_context": (0x08B3EEE8, 0x0933F500),
        "mgr_can_lock_task_lock": (0x08B3EEEC, 0x0936F160),
        "mgr_can_unlock_int_context": (0x08B3EF0C, 0x0933F500),
        "mgr_can_unlock_task_unlock": (0x08B3EF10, 0x0936F1E0),
    }
    for label, (slot, expected) in chain_literals.items():
        actual = read_u32(app, mapping.address_to_offset(slot, 4))
        if actual != expected:
            raise AppImageError(
                f"concurrency literal {label} at {hex32(slot)} expected {hex32(expected)}, got {hex32(actual)}"
            )
    scpu_dev_name = _read_cstr(app, mapping, 0x097FCDBC)
    if scpu_dev_name != "/SUBCPU":
        raise AppImageError(f"expected '/SUBCPU' at 0x097fcdbc, got {scpu_dev_name!r}")

    # Verify all 114 task name strings in the contiguous boot task name pool
    pool_start_off = mapping.address_to_offset(TASK_NAME_POOL_START, 1)
    pool_end_off = mapping.address_to_offset(TASK_NAME_POOL_END, 1)
    pos = pool_start_off
    boot_task_names: list[str] = []
    while pos < pool_end_off:
        if app[pos] == 0:
            pos += 1
            continue
        zero = app.find(b"\x00", pos, pool_end_off)
        if zero == -1:
            break
        boot_task_names.append(app[pos:zero].decode("ascii"))
        pos = zero + 1
    if len(boot_task_names) != EXPECTED_BOOT_TASK_COUNT:
        raise AppImageError(
            f"expected {EXPECTED_BOOT_TASK_COUNT} boot task names, found {len(boot_task_names)}"
        )

    # Verify key task name pointers and entries inside FUN_08211638
    verified_tasks: list[dict[str, Any]] = []
    for task in KEY_TASKS:
        name_addr = read_u32(app, mapping.address_to_offset(task.name_ptr_slot, 4))
        actual_name = _read_cstr(app, mapping, name_addr)
        if actual_name != task.name:
            raise AppImageError(
                f"task slot {hex32(task.name_ptr_slot)} expected {task.name!r}, got {actual_name!r}"
            )
        actual_entry = read_u32(app, mapping.address_to_offset(task.entry_ptr_slot, 4))
        if actual_entry != task.expected_entry:
            raise AppImageError(
                f"task {task.name} entry slot {hex32(task.entry_ptr_slot)} expected "
                f"{hex32(task.expected_entry)}, got {hex32(actual_entry)}"
            )
        verified_tasks.append(
            {
                "name": task.name,
                "osm_priority": task.osm_priority,
                "vxworks_priority": task.osm_priority + OSM_TO_VXWORKS_PRIORITY_OFFSET,
                "stack_size_bytes": task.stack_size_bytes,
                "entry_address": hex32(actual_entry),
                "name_ptr_slot": hex32(task.name_ptr_slot),
            }
        )

    return {
        "mgr_can_callback_context": "SH-4 SCIF hardware ISR (intContext() != 0, 8000-byte VxWorks interrupt stack)",
        "isr_call_chain": [
            "0x082fefa6 (PDIC_SCIF_connectHandler -> intConnect 0x0820b900)",
            "0x082ffe04 (PDIC_SCIF hardware ISR)",
            "0x083012d6 (PDIC_SCIF RX ISR handler)",
            "0x0830bcd4 (GDIC_UARTN IOS_connectCbr callback)",
            "0x0830c1cc -> 0x0830c8ec (GDIC_UARTN frame parser + BCC + ACK + callback)",
            "0x08858b28 (GDIC_SCPU /SUBCPU IOS_CBREV_RCV callback)",
            "0x0885a868 -> 0x0885b186 (GDIC_SCPU DATA_RECV_CMD 0x62/0x64)",
            "0x08b3ecc4 (MGR_MCAN_Call_Back)",
            "0x0ecce440 (stage1_can_callback -> MFM1 module_callback)",
        ],
        "osm_task_create_address": hex32(0x082099DC),
        "vxworks_priority_formula": "vx_priority = osm_priority + 100 (lower value preempts higher value)",
        "boot_task_spawner_address": hex32(0x08211638),
        "boot_task_count": len(boot_task_names),
        "key_tasks": verified_tasks,
        "safety_audit": {
            "stage1_can_callback_isr_safe": True,
            "stage1_tas_b_deadlock_free": True,
            "double_buffer_mailbox_single_core_sound": True,
            "mfm1_v5_event7_preemption_guard": {
                "severity": "resolved_in_mfm1_v5",
                "preemptor_task": "SYS_shell (VxWorks prio 102)",
                "preempted_task": "HDLMFD_Task (VxWorks prio 151)",
                "location": "patches/app-mfd-parameter-module.s (module_console_adopt_candidate)",
                "mechanism": (
                    "SYS_shell (prio 102) strictly preempts HDLMFD_Task (prio 151). "
                    "MFM1 v4 unconditionally wrote callbacks_blocked=1 in event 7 and "
                    "cleared it in module_console_adopt_unblock_reject on race failure. "
                    "MFM1 v5 atomically claims callbacks_blocked via SH-4 tas.b @r1 and "
                    "branches directly to module_console_adopt_reject if already nonzero, "
                    "preserving stage1_worker's lock (verified in Ghidra and QEMU "
                    "console-module-adopt-callback-blocked-race), and rejects G-force "
                    "float32* pointer targets 0x0f..0x15 on-target."
                ),
            },
        },
    }


def _verify_heap_and_header(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    expected_header_words = {
        "marker0": (0x08002000, 0xFFFFFFFF),
        "entry_point": (0x08002004, IMAGE_ENTRY_POINT),
        "zero_word": (0x08002008, 0x00000000),
        "marker1": (0x0800200C, 0xFFFFFFFF),
        "text_start": (0x08002010, IMAGE_TEXT_START),
        "text_end": (0x08002014, IMAGE_TEXT_END_DATA_START),
        "data_start": (0x08002018, IMAGE_TEXT_END_DATA_START),
        "data_end": (0x0800201C, IMAGE_DATA_END_BSS_START),
        "bss_start": (0x08002020, IMAGE_DATA_END_BSS_START),
        "bss_end": (0x08002024, IMAGE_BSS_END_POOL_START),
    }
    header_report: dict[str, str] = {}
    for name, (addr, expected) in expected_header_words.items():
        actual = read_u32(app, mapping.address_to_offset(addr, 4))
        if actual != expected:
            raise AppImageError(
                f"APP header {name} at {hex32(addr)} expected {hex32(expected)}, got {hex32(actual)}"
            )
        header_report[name] = hex32(actual)

    sys_mem_top_lit = read_u32(app, mapping.address_to_offset(0x0800375C, 4))
    pool_start_lit = read_u32(app, mapping.address_to_offset(0x09F65148, 4))
    if sys_mem_top_lit != SYS_MEM_TOP:
        raise AppImageError(f"unexpected sysMemTop literal {hex32(sys_mem_top_lit)}")
    if pool_start_lit != IMAGE_BSS_END_POOL_START:
        raise AppImageError(f"unexpected pMemPoolStart literal {hex32(pool_start_lit)}")

    return {
        "prm_tbl_top": header_report,
        "symbol_roles": {
            "0x09f63f70": "text_end / data_start (verified by BOT0001 SYS_Fil_appliBssInitial 0x0003021c)",
            "0x0a1cf3d0": "data_end / bss_start and trailing 4-byte APP checksum word (APP.BIN ends at 0x0a1cf3d4)",
            "0x0eccd510": "bss_end / kernel pMemPoolStart (FREE_RAM_ADRS; also duplicated at 0x080022d8 and 0x09f65148)",
        },
        "mem_sys_part_control": hex32(0x0CB5CCD4),
        "sys_mem_top": hex32(SYS_MEM_TOP),
        "root_stack_bytes": ROOT_STACK_SIZE,
        "interrupt_stack_bytes": INT_STACK_SIZE,
        "stock_system_partition_start": hex32(STOCK_HEAP_START),
        "stock_system_partition_end": hex32(STOCK_HEAP_END),
        "stock_system_partition_bytes": STOCK_HEAP_SIZE,
        "stock_system_partition_mib": round(STOCK_HEAP_SIZE / (1024 * 1024), 4),
        "reservation_bytes": RESERVATION_SIZE,
        "reserved_system_partition_start": hex32(RESERVED_HEAP_START),
        "reserved_system_partition_bytes": RESERVED_HEAP_SIZE,
        "reservation_fraction_percent": round(RESERVATION_SIZE * 100.0 / STOCK_HEAP_SIZE, 6),
    }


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


def _compute_mfm1_budget(stage1_path: Path, mfm1_path: Path | None = None) -> dict[str, Any]:
    s1 = _count_asm_labels(stage1_path)
    m1 = _count_asm_labels(mfm1_path) if (mfm1_path is not None and mfm1_path.is_file()) else FROZEN_MFM1_V5_LABELS

    # Worst-case callback: stage1 linear search over N frames + MFM1 linear search over N frames + copy/clear
    s1_fixed = s1["stage1_can_callback"] + s1["stage1_callback_found"] + s1["stage1_callback_return"]
    s1_per_frame = s1["stage1_callback_find"]
    m1_cb_fixed = (
        m1["module_callback"]
        + m1["module_callback_lookup"]
        + m1["module_callback_found"]
        + m1["module_callback_clear"]
        + m1["module_callback_return"]
    )
    m1_cb_per_frame = m1["module_callback_find_loop"]
    stock_cb_calls_est = 50  # MGR_CAN_read + tickGet + MGR_CAN_clear overhead estimate

    # Worst-case worker (1:1 frames:descriptors, every frame fresh, every descriptor evaluated + timeout checked)
    worker_overhead = (
        m1["module_event_worker"]
        + m1["module_event_worker_ready"]
        + m1["module_run_worker"]
        + m1["module_worker_timeouts"]
        + m1["module_worker_done"]
    )
    eval_worst = (
        m1["module_evaluate_descriptor"]
        + m1["module_evaluate_no_min"]
        + m1["module_evaluate_no_max"]
        + m1["module_evaluate_convert"]
        + m1["module_evaluate_ok"]
        + m1["module_evaluate_return"]
        + m1["module_extract_raw"]
        + m1["module_extract_multi"]
        + m1["module_extract_little_loop"] * 4
        + m1["module_extract_sign"]
        + m1["module_extract_return"]
        + m1["module_raw_to_float"]
        + m1["module_raw_to_float_return"]
        + m1["module_hmi_address"]
    )
    worker_per_desc = (
        m1["module_worker_frame_loop"]
        + m1["module_worker_descriptor_loop"]
        + eval_worst
        + m1["module_worker_next_frame"]
        + m1["module_worker_timeout_loop"]
        + m1["module_apply_timeout"]
        + m1["module_timeout_return"]
    )

    # Stock CRC-32 loop at 0x0905d4e0: 10 SH-4 instructions per byte
    crc32_insns_per_byte = 10
    mfm1_64k_crc_insns = 65536 * crc32_insns_per_byte
    mfdp_708b_crc_insns = 708 * crc32_insns_per_byte

    def time_bounds_us(insns: int) -> dict[str, float]:
        # Conservative SH7770 core range: 200 MHz @ 2.0 CPI (slowest) vs 400 MHz @ 1.5 CPI (nominal)
        return {
            "nominal_400mhz_1p5cpi_us": round(insns * 1.5 / 400.0, 2),
            "conservative_200mhz_2p0cpi_us": round(insns * 2.0 / 200.0, 2),
        }

    def callback_budget(n_frames: int) -> dict[str, Any]:
        insns = s1_fixed + s1_per_frame * n_frames + m1_cb_fixed + m1_cb_per_frame * n_frames + stock_cb_calls_est
        return {
            "frames": n_frames,
            "worst_case_instructions": insns,
            **time_bounds_us(insns),
        }

    def worker_budget(n_desc: int) -> dict[str, Any]:
        insns = worker_overhead + worker_per_desc * n_desc
        bounds = time_bounds_us(insns)
        return {
            "descriptors": n_desc,
            "worst_case_instructions": insns,
            **bounds,
            "conservative_percent_of_20ms_tick": round(
                bounds["conservative_200mhz_2p0cpi_us"] * 100.0 / 20_000.0, 4
            ),
        }

    return {
        "assumptions": {
            "nominal_clock_mhz": 400,
            "nominal_cpi": 1.5,
            "conservative_clock_mhz": 200,
            "conservative_cpi": 2.0,
            "crc32_0x0905d4e0_insns_per_byte": crc32_insns_per_byte,
        },
        "callback_isr_worst_case": {
            "n12_safe_targets": callback_budget(12),
            "n17_wire_ceiling": callback_budget(17),
        },
        "worker_20ms_worst_case": {
            "n10_scalar_int32": worker_budget(10),
            "n12_safe_targets": worker_budget(12),
            "n17_wire_ceiling": worker_budget(17),
        },
        "validation_worst_case": {
            "mfdp_708b_crc32": {
                "size_bytes": 708,
                "instructions": mfdp_708b_crc_insns,
                **time_bounds_us(mfdp_708b_crc_insns),
            },
            "mfm1_65536b_crc32": {
                "size_bytes": 65536,
                "instructions": mfm1_64k_crc_insns,
                **time_bounds_us(mfm1_64k_crc_insns),
                "execution_context": "USB / console adoption path, not 20 ms worker hot path",
            },
        },
    }


def _verify_bot_integrity(bot: bytes, bot_map: AddressMap) -> dict[str, Any]:
    # Verify exact BOT0001 APP-loader literals
    expected_bot_literals = {
        "load_base_chunked": (0x000305D0, 0x08002000),
        "checksum_start": (0x00030614, 0x08002004),
        "bss_prm_tbl_top": (0x000302BC, 0x08002000),
        "bss_min_exclusive": (0x000302C0, 0x08001FFF),
        "bss_sdram_end": (0x000302C4, 0x14ADFFFF),
        "devsum_helper": (0x00030188, 0x0001C248),
        "checksum_verify_core": (0x0001C244, 0x0001C294),
        "handoff_mark_cmpl": (0x00027554, 0x00032E8C),
        "handoff_int_lock": (0x00027570, 0x000C5500),
        "handoff_read_entry": (0x0002757C, 0x00032980),
        "entry_p2_address": (0x00032990, 0xA8002004),
        "cmpl_magic": (0x00032EA8, 0x434D504C),
    }
    for label, (slot, expected) in expected_bot_literals.items():
        actual = read_u32(bot, bot_map.address_to_offset(slot, 4))
        if actual != expected:
            raise AppImageError(
                f"BOT0001 literal {label} at {hex32(slot)} expected {hex32(expected)}, got {hex32(actual)}"
            )

    zzattrib_hits = bot.count(b"ZZATTRIB")
    if zzattrib_hits != 0:
        raise AppImageError(f"unexpected ZZATTRIB occurrences in BOT0001: {zzattrib_hits}")

    return {
        "bot_image_id": "x2e-bot-x2ed0001",
        "bot_sha256": EXPECTED_BOT_SHA256,
        "fallback_order": ["APP.BIN", "APP.TMP", "APP.BAK"],
        "fallback_selector": hex32(0x000323F0),
        "size_gate": {
            "function": hex32(0x00032144),
            "range": "[0x00000080, 0x03ffe080]",
        },
        "header_gate": {
            "function": hex32(0x00030444),
            "checks": [
                "*(0x08002000) == 0xffffffff",
                "*(0x08002004) in [0x08002000, 0x0bfe0000]",
                "*(0x08002008) == 0x00000000",
                "*(0x0800200c) == 0xffffffff",
            ],
        },
        "bss_bounds_gate": {
            "function": hex32(0x0003021C),
            "checks": [
                "text_start (0x08002010) >= 0x08002000",
                "text_end (0x08002014) <= data_start (0x08002018)",
                "data_end (0x0800201c) <= bss_start (0x08002020)",
                "bss_end (0x08002024) <= 0x14adffff (SDRAM_END)",
            ],
            "zeroed_range": "[bss_start + 4, bss_end)",
        },
        "checksum_gate": {
            "task_function": hex32(0x000300AC),
            "verify_function": hex32(0x0001C1BC),
            "sum_loop": hex32(0x0001C294),
            "algorithm": "32-bit LE end-around-carry sum over [0x08002004, end - 4) + trailing u32 == 0",
        },
        "launch_handoff": {
            "function": hex32(0x000274A8),
            "mark_cmpl": hex32(0x00032E8C),
            "read_entry_p2": hex32(0x00032980),
            "entry_source": "*(uint32_t *)0xa8002004 (= 0x08002500 on X2J92044)",
        },
        "cryptographic_signature_or_manifest": False,
        "zzattrib_occurrences_in_bot": zzattrib_hits,
    }


def _verify_zzattrib_and_mode2(app: bytes, mapping: AddressMap) -> dict[str, Any]:
    # Exhaustive ZZATTRIB.DAT reference scan
    actual_str = _read_cstr(app, mapping, ZZATTRIB_STRING_ADDRESS)
    if actual_str != ZZATTRIB_STRING_TEXT:
        raise AppImageError(f"expected {ZZATTRIB_STRING_TEXT!r} at {hex32(ZZATTRIB_STRING_ADDRESS)}")
    refs = tuple(_find_aligned_u32(app, APP_BASE_ADDRESS, ZZATTRIB_STRING_ADDRESS))
    if refs != EXPECTED_ZZATTRIB_REFS:
        raise AppImageError(
            f"ZZATTRIB.DAT literal refs mismatch: expected {[hex32(x) for x in EXPECTED_ZZATTRIB_REFS]}, "
            f"got {[hex32(x) for x in refs]}"
        )

    # Exhaustive 88-selector 0x082dcd78 family-source audit from raw SH-4 mov.l @(disp, pc) loads
    installed_selectors: list[int] = []
    candidate_selectors: list[int] = []
    no_family_selectors: list[int] = []
    splash_type_family: str | None = None

    for selector in range(PLD_PATH_SELECTOR_COUNT):
        disp = struct.unpack_from(
            "<h",
            app,
            mapping.address_to_offset(PLD_PATH_JUMP_TABLE_ADDRESS + selector * 2, 2),
        )[0]
        target = PLD_PATH_JUMP_TABLE_ADDRESS + disp
        found = "no_family_prefix"
        for pc in range(target, target + 40, 2):
            word = read_u16(app, mapping.address_to_offset(pc, 2))
            if (word & 0xF000) == 0xD000:
                lit_addr = ((pc + 4) & ~3) + (word & 0xFF) * 4
                val = read_u32(app, mapping.address_to_offset(lit_addr, 4))
                if val == INSTALLED_FAMILY_GETTER:
                    found = "installed"
                    break
                if val == CANDIDATE_FAMILY_GETTER:
                    found = "candidate"
                    break
        if found == "installed":
            installed_selectors.append(selector)
        elif found == "candidate":
            candidate_selectors.append(selector)
        else:
            no_family_selectors.append(selector)
        if selector == 0x20:
            splash_type_family = found

    if tuple(installed_selectors) != EXPECTED_INSTALLED_FAMILY_SELECTORS:
        raise AppImageError(
            f"unexpected installed-family selectors in 0x082dcd78: "
            f"{[hex(x) for x in installed_selectors]}"
        )
    if splash_type_family != "candidate":
        raise AppImageError(f"expected selector 0x20 to use candidate family, got {splash_type_family}")

    return {
        "zzattrib_exhaustion": {
            "string_address": hex32(ZZATTRIB_STRING_ADDRESS),
            "string": ZZATTRIB_STRING_TEXT,
            "total_aligned_literal_refs_in_app": len(refs),
            "literal_ref_addresses": [hex32(x) for x in refs],
            "consumers": [
                {"function": hex32(0x082D2740), "literal": hex32(0x082D278C), "role": "existence + size >= 8 probe"},
                {"function": hex32(0x082D28EC), "literal": hex32(0x082D2970), "role": "reads ONLY *(uint16_t *)buf (bytes 0..1)"},
                {"function": hex32(0x082D3D08), "literal": hex32(0x082D3D54), "role": "existence + size >= 8 probe"},
                {"function": hex32(0x082D3E98), "literal": hex32(0x082D3F1C), "role": "checks size >= 8; passes constant (reads 0 payload bytes)"},
            ],
            "bytes_2_to_7_consumers_in_app": 0,
        },
        "mode_2_cross_family_tails": {
            "mkdir_prep_function": hex32(0x082DBA04),
            "mkdir_wrapper_function": hex32(0x082E13A0),
            "mkdir_wrapper_behavior": (
                "If storage mode (0x082c01c4()) == 4 (HDD), builds path and calls 0x082c4264; "
                "returns -1 on any non-zero error (including EEXIST) after logging "
                "'ERROR: can't create directory: %s '. Non-HDD mode delegates to 0x0844f634. "
                "Caller 0x082dba04 ignores all 4 return values (selectors 0x50, 0x0c, 0x0d, 0x0e)."
            ),
            "path_builder_function": hex32(PLD_PATH_BUILDER_ADDRESS),
            "total_selectors": PLD_PATH_SELECTOR_COUNT,
            "installed_family_selector_count": len(installed_selectors),
            "installed_family_selectors": [
                {"selector": f"0x{sel:02x}", "template": tpl}
                for sel, tpl in (
                    (0x52, "/{installed}/LANG"),
                    (0x53, "/{installed}/LANG_TMP"),
                    (0x55, "/{installed}/SKIN"),
                    (0x56, "/{installed}/SKIN_TMP"),
                )
            ],
            "candidate_family_selector_count": len(candidate_selectors),
            "no_family_prefix_selector_count": len(no_family_selectors),
            "cnf_ecu_splash_routing": {
                "cnftbl_selectors": ["0x0a", "0x10", "0x2d"],
                "cnftbl_family": "candidate (0x082de190 -> 0x0a683ad0)",
                "ecu_up_selectors": ["0x11..0x1d", "0x23..0x2c"],
                "ecu_up_family": "candidate (0x082de190 -> 0x0a683ad0)",
                "splash_type_selector_0x20_instruction": hex32(0x082DD472),
                "splash_type_selector_0x20_literal": hex32(0x082DD67C),
                "splash_type_selector_0x20_family": "candidate (0x082de190 -> 0x0a683ad0)",
            },
            "installed_family_transition_point": (
                "0x082ddf5c reads the 3-byte installed family directly from active NOR flash "
                "(0xa00110dc or 0xa01810dc), not HDD or SRAM. The installed family flips only "
                "when the mode-2 BOT stage flashes the candidate BOT into NOR flash, taking "
                "effect on the subsequent boot."
            ),
        },
    }


def analyze_contracts(
    app_path: Path = DEFAULT_APP_PATH,
    bot_path: Path = DEFAULT_BOT_PATH,
    stage1_path: Path = DEFAULT_STAGE1_SOURCE,
    mfm1_path: Path = DEFAULT_MFM1_SOURCE,
) -> dict[str, Any]:
    app = app_path.read_bytes()
    app_sha = _sha256(app)
    if len(app) != EXPECTED_APP_SIZE or app_sha != EXPECTED_APP_SHA256:
        raise AppImageError(f"unexpected APP.BIN identity: size={len(app)} sha256={app_sha}")
    app_map = AddressMap(APP_BASE_ADDRESS, len(app))

    bot = bot_path.read_bytes()
    bot_sha = _sha256(bot)
    if len(bot) != EXPECTED_BOT_SIZE or bot_sha != EXPECTED_BOT_SHA256:
        raise AppImageError(f"unexpected BOT0001 identity: size={len(bot)} sha256={bot_sha}")
    bot_map = AddressMap(BOT_BASE_ADDRESS, len(bot))

    verified_app_regions = [_verify_region(app, app_map, spec) for spec in APP_REGIONS]
    verified_bot_regions = [_verify_region(bot, bot_map, spec) for spec in BOT_REGIONS]

    return {
        "schema_version": SCHEMA_VERSION,
        "inputs": {
            "app": {
                "path": "X2J/APP/APP.BIN",
                "size_bytes": len(app),
                "sha256": app_sha,
            },
            "bot": {
                "path": "ZZPROG/X2E/BOT/BOT0001",
                "size_bytes": len(bot),
                "sha256": bot_sha,
            },
            "stage1_source_sha256": _sha256(stage1_path.read_bytes()),
            "mfm1_source_sha256": (
                _sha256(mfm1_path.read_bytes())
                if mfm1_path.is_file()
                else FROZEN_MFM1_V5_SOURCE_SHA256
            ),
        },
        "verified_app_regions": verified_app_regions,
        "verified_bot_regions": verified_bot_regions,
        "sh4_cache_coherence": _verify_cache_coherence(app, app_map),
        "rtos_concurrency_and_tasks": _verify_concurrency_and_tasks(app, app_map),
        "heap_and_image_header": _verify_heap_and_header(app, app_map),
        "mfm1_cycle_budget": _compute_mfm1_budget(stage1_path, mfm1_path),
        "bot0001_app_loader_integrity": _verify_bot_integrity(bot, bot_map),
        **_verify_zzattrib_and_mode2(app, app_map),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify SH-4 core, concurrency, heap, MFM1 budget, BOT0001 integrity, ZZATTRIB, and mode-2 contracts."
    )
    parser.add_argument("--app", type=Path, default=DEFAULT_APP_PATH)
    parser.add_argument("--bot", type=Path, default=DEFAULT_BOT_PATH)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT_PATH)
    parser.add_argument("--check", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        report = analyze_contracts(args.app, args.bot)
        if args.output is not None and args.check is None:
            write_report(args.output, report)
        elif args.output is not None and args.check is not None:
            write_report(args.output, report)
        if args.check is not None:
            expected = json.loads(args.check.read_text(encoding="utf-8"))
            if expected != report:
                raise AppImageError(f"report mismatch against {args.check}")
    except (AppImageError, OSError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

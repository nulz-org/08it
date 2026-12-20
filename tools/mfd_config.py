#!/usr/bin/env python3
"""Unified 08IT custom MFD configuration compiler, validator, and evaluator.

Compiles a human-editable TOML configuration (referencing `configs/signals-catalog.toml`
and/or inline custom `[signal.<id>]` definitions) into a compact, CRC-32-verified
`MFDC` v3 binary (`config.bin`, <= 16 KiB) consumed by `MFDM-v6` both:
  1. Live in RAM via USB hot-reload (`/x/MFD/config.bin`), and
  2. Embedded inside persistent `APP0001` for cold boot with no USB stick.

Every `MFDC` payload carries:
  - Sorted standard 11-bit CAN ID list (<= 17 IDs)
  - Unified signal-to-slot descriptors (`MfdDesc`, 40 bytes each) covering:
      * 10 standard dial/bar slots (`ext 3..8, 10, 12, 14, 23`)
      * Special digital/bar/packed slots (`ext 9` Speed, `ext 11` Torque, `ext 21` Gear, `ext 22` Steering)
      * 5 scrolling 20-second line graph slots (`ext 16..20`, Q16 -> IEEE-754 float32 ring buffers)
  - Custom UI string bindings (`str_binds`) allocated strictly from verified
    unreferenced NULL slots of `X2J92044`'s UI string table (`0x09fe6a60`)
  - Strictly whitelisted RAM presentation patches (`ram_patches`) updating
    active gauge scales (`0x0a172dd0`), gauge resources (`0x0a173274`),
    unit-variant tables (`0x09f0147c` / `0x09f016d4`), palette picker tables
    (`0x0a17179c..0x0a171b28`), canvas text/axis tables (`0x0a1736a0..0x0a1766a0`),
    and optional default `Custom 1..4` layouts (`0x0c821dfc`)
  - Per-dial digital readout format table (`dial_fmt[32]`) for `dial_digital_fmt_hook`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
import tomllib
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MFDC_MAGIC = b"MFDC"
MFDC_VERSION = 3
MFDC_MAX_SIZE = 16384
# 136-byte (0x88) aligned MFDC v3 header (Phase B universal views + 11 editable pages):
#   +0x00 4s  magic ("MFDC")
#   +0x04 u32 version (3)
#   +0x08 u32 total_size
#   +0x0C u32 crc32 (over [0x10 .. total_size))
#   +0x10 u32 flags
#   +0x14 u16 can_id_count (<= 17)
#   +0x16 u16 desc_count (<= 64)
#   +0x18 u16 str_bind_count (<= 384)
#   +0x1A u16 ram_run_count (<= 128)
#   +0x1C u32 can_ids_off
#   +0x20 u32 descs_off
#   +0x24 u32 str_binds_off
#   +0x28 u32 ram_patches_off
#   +0x2C u32 str_pool_off
#   +0x30 u16 ext_slot_count (<= 30, Stage 2 custom dial slots content_id 34..63)
#   +0x32 u16 reserved_u16 (0)
#   +0x34 u32 ext_slots_off
#   +0x38 64s dial_fmt[64] (per-dial digital format for content_id 0..63)
#   +0x78 u32 view_meta_off (array of view_meta_count x 32-byte MfdViewMeta)
#   +0x7C u16 view_meta_count (<= 64)
#   +0x7E u16 ui_sids_count (<= 80)
#   +0x80 u32 page_defs_off (11 x 16-byte MfdPageDef = 176 bytes, ordered by scene 1..11)
#   +0x84 u32 ui_sids_off (ui_sids_count x u16 UI string IDs for 2-step Picker + Rename Page)
MFDC_HEADER_STRUCT = struct.Struct("<4sIIIIHHHHIIIIIHHI64sIHHI I".replace(" ", ""))
MFDC_HEADER_SIZE = MFDC_HEADER_STRUCT.size  # 136 bytes (0x88)
# 32-byte (0x20) universal view metadata record per displayable parameter (content_id 2..63):
#   +0x00 u8  content_id
#   +0x01 u8  fmt (DIAL_FMT_*)
#   +0x02 u8  capabilities (CAP_DIAL|CAP_NUMERIC|CAP_ECO_BAR|CAP_GRAPH|CAP_SPECIAL|CAP_TORQUE_BAR)
#   +0x03 u8  flags (VM_FLAG_*)
#   +0x04 u16 title_sid (UI string ID in 0x09fe6a60)
#   +0x06 u16 unit_sid (UI string ID in 0x09fe6a60, 0 = none)
#   +0x08 s32 min_val (display integer units)
#   +0x0C s32 max_val
#   +0x10 s32 warn_low (INT32_MIN when unused)
#   +0x14 s32 warn_high (INT32_MAX when unused)
#   +0x18 u16 picker_sid (human-readable name for 2-step Picker)
#   +0x1A u16 min_sid (axis/bar low tick string ID)
#   +0x1C u16 mid_sid (axis/bar mid tick string ID)
#   +0x1E u16 max_sid (axis/bar high tick string ID)
MFDC_VIEW_META_STRUCT = struct.Struct("<BBBBHHiiiiHHHH")
MFDC_VIEW_META_SIZE = MFDC_VIEW_META_STRUCT.size  # 32 bytes
# 16-byte per-page default layout (11 pages ordered by scene_id 1..11 -> index 0..10):
#   +0x00 7B  cid[7] (content_id for pal0..pal6)
#   +0x07 7B  view[7] (VIEW_* mode for pal0..pal6)
#   +0x0E u8  layout_kind (0=big_2small, 1=6small)
#   +0x0F u8  reserved (0)
MFDC_PAGE_DEF_STRUCT = struct.Struct("<7B7BBB")
MFDC_PAGE_DEF_SIZE = MFDC_PAGE_DEF_STRUCT.size  # 16 bytes
# 100-byte (0x64) aligned Stage 2 extended dial slot record:
#   +0x00 u32 content_id (34..63)
#   +0x04 u32 picker_str_id
#   +0x08 u32 short_str_id
#   +0x0C u32 slot_flags (bit0=show_in_big_picker, bit1=show_in_small_picker)
#   +0x10 9*f32 scale[9] (content_id_f32, min, max, warn_lo, warn_hi, warn_lo, warn_hi, clip_min, clip_max)
#   +0x34 12*u32 res[12] (content_id, layout_subtype, ticks[0..6], title_sid, unit_sid, unit2_sid)
MFDC_EXT_SLOT_STRUCT = struct.Struct("<IIII9f12I")
MFDC_EXT_SLOT_SIZE = MFDC_EXT_SLOT_STRUCT.size  # 100 bytes
# 40-byte aligned descriptor struct:
#   +0x00 u16 can_id_idx
#   +0x02 u8  start_byte (0..7)
#   +0x03 u8  start_bit (0..7)
#   +0x04 u8  bit_length (1..32)
#   +0x05 u8  flags (bit0=signed, bit1=big_endian, bit2=timeout_disable, bit3=invalid_hold_last)
#   +0x06 u8  target_ext_id (3..23 for stock slots, 35..64 for Stage 2 custom dials 34..63)
#   +0x07 u8  slot_kind (0=scalar_int32, 1=packed_pair_v0_v1, 2=packed_u32_v0, 3=gforce_ring_f32)
#   +0x08 u8  rshift (0..28)
#   +0x09 u8  ring_idx (0..4 for gforce_ring_f32, else 0)
#   +0x0A u16 timeout_ticks (10 ms ticks)
#   +0x0C s32 scale_fp
#   +0x10 s32 offset_out
#   +0x14 s32 valid_min
#   +0x18 s32 valid_max
#   +0x1C s32 clamp_min
#   +0x20 s32 clamp_max
#   +0x24 u32 reserved (0) -> total 40 bytes (0x28), naturally 4-byte aligned!
MFDC_DESC_STRUCT = struct.Struct("<HBBBBBBBBHiiiiiiI")
MFDC_DESC_SIZE = MFDC_DESC_STRUCT.size  # 40 bytes
MFDC_STR_BIND_STRUCT = struct.Struct("<HH")
MFDC_RAM_RUN_HEADER_STRUCT = struct.Struct("<II")

MAX_CAN_IDS = 17
MAX_DESCS = 64
MAX_STR_BINDS = 384
MAX_RAM_RUNS = 128
MAX_RAM_PATCH_WORDS = 512
MAX_EXT_SLOTS = 30
MAX_UI_SIDS = 80
EXT_SLOT_MIN_ID = 34
EXT_SLOT_MAX_ID = 63
EXT_SLOT_FLAG_BIG_PICKER = 1 << 0
EXT_SLOT_FLAG_SMALL_PICKER = 1 << 1

# MFDC header flags
FLAG_UNLOCK_BIG_PICKER = 1 << 0
FLAG_LINEAR_EXT6 = 1 << 1
FLAG_LINEAR_EXT8 = 1 << 2
FLAG_APPLY_DEFAULT_SCENES = 1 << 3
FLAG_STRIP_FUEL_ECO = 1 << 4
FLAG_PHASE_B_VIEWS = 1 << 5

# Phase B universal view modes (stored per (scene 0..10, slot 0..6))
VIEW_AUTO = 0
VIEW_DIAL = 1
VIEW_NUMERIC = 2
VIEW_ECO_BAR = 3
VIEW_BAR = VIEW_ECO_BAR
VIEW_GRAPH = 4
VIEW_SPECIAL = 5
VIEW_TORQUE_BAR = 6

VIEW_MODE_BY_NAME: dict[str, int] = {
    "auto": VIEW_AUTO,
    "default": VIEW_AUTO,
    "dial": VIEW_DIAL,
    "numeric": VIEW_NUMERIC,
    "bar": VIEW_ECO_BAR,
    "eco_bar": VIEW_ECO_BAR,
    "eco": VIEW_ECO_BAR,
    "history": VIEW_ECO_BAR,
    "graph": VIEW_GRAPH,
    "special": VIEW_SPECIAL,
    "torque_bar": VIEW_TORQUE_BAR,
    "vbar": VIEW_TORQUE_BAR,
    "gradient_bar": VIEW_TORQUE_BAR,
}

# Phase B parameter view capability bitmask
CAP_DIAL = 1 << 0
CAP_NUMERIC = 1 << 1
CAP_ECO_BAR = 1 << 2
CAP_BAR = CAP_ECO_BAR
CAP_GRAPH = 1 << 3
CAP_SPECIAL = 1 << 4
CAP_TORQUE_BAR = 1 << 5

# Phase B MfdViewMeta flags
VM_FLAG_WARN_LOW = 1 << 0
VM_FLAG_WARN_HIGH = 1 << 1
VM_FLAG_GRAPH_F32_PTR = 1 << 2
VM_FLAG_SPEED_CENTI = 1 << 3

PAGE_LAYOUT_BIG_2SMALL = 0
PAGE_LAYOUT_6SMALL = 1

# Scene 1..11 mapping: key -> (scene_1based, default_row_index_in_0a170880, title_va)
SCENE_SPECS: dict[str, tuple[int, int, int]] = {
    "1": (1, 0, 0x0A1707EC),
    "2": (2, 1, 0x0A1707F4),
    "3": (3, 9, 0x0A170834),
    "4": (4, 10, 0x0A17083C),
    "A": (5, 2, 0x0A1707FC),
    "B": (6, 3, 0x0A170804),
    "C": (7, 4, 0x0A17080C),
    "D": (8, 5, 0x0A170814),
    "E": (9, 6, 0x0A17081C),
    "F": (10, 7, 0x0A170824),
    "G": (11, 8, 0x0A17082C),
}

STOCK_DEFAULT_PAGES: dict[int, tuple[tuple[int, ...], int]] = {
    1: ((7, 0, 0, 3, 0, 0, 4), PAGE_LAYOUT_BIG_2SMALL),
    2: ((0, 2, 3, 4, 10, 6, 5), PAGE_LAYOUT_6SMALL),
    3: ((1, 0, 0, 1, 0, 0, 1), PAGE_LAYOUT_BIG_2SMALL),
    4: ((0, 1, 1, 1, 1, 1, 1), PAGE_LAYOUT_6SMALL),
    5: ((16, 0, 0, 7, 0, 0, 9), PAGE_LAYOUT_BIG_2SMALL),
    6: ((17, 0, 0, 8, 0, 0, 22), PAGE_LAYOUT_BIG_2SMALL),
    7: ((18, 0, 0, 8, 0, 0, 21), PAGE_LAYOUT_BIG_2SMALL),
    8: ((20, 0, 0, 8, 0, 0, 20), PAGE_LAYOUT_BIG_2SMALL),
    9: ((23, 0, 0, 14, 0, 0, 23), PAGE_LAYOUT_BIG_2SMALL),
    10: ((25, 0, 0, 8, 0, 0, 27), PAGE_LAYOUT_BIG_2SMALL),
    11: ((28, 0, 0, 11, 0, 0, 29), PAGE_LAYOUT_BIG_2SMALL),
}

STOCK_DEFAULT_PAGE_TITLES: dict[int, str] = {
    1: "PRESET 1",
    2: "PRESET 2",
    3: "PRESET 3",
    4: "PRESET 4",
    5: "ACCELERATION",
    6: "BRAKING",
    7: "STEERING",
    8: "GEAR POSITION",
    9: "FUEL ECONOMY",
    10: "TIME LOGGER",
    11: "DRIVERS NOTES",
}

# Fixed UI strings for the 2-step Picker (indices 0..16 in MFDC ui_sids[])
# Indices 17..27: 11 dedicated per-page title SIDs (scenes 1..11, mutated via stock 08IT keyboard)
PHASE_B_UI_STRINGS: tuple[str, ...] = (
    "Analog Dial",                 # [0]
    "Digital Numeric",             # [1]
    "Segmented Bar",               # [2] Small VIEW_ECO_BAR
    "20-Bar History",              # [3] Big VIEW_ECO_BAR
    "20s Line Graph",              # [4] Big VIEW_GRAPH
    "Gradient Bar",                # [5] Small VIEW_TORQUE_BAR
    "Native / Special",            # [6] VIEW_SPECIAL
    "Empty (Clear Slot)",          # [7]
    "Switch Layout to 6 Gauges",   # [8]
    "Switch Layout to 1+2 Gauges", # [9]
    "Rename Page",                 # [10]
    "Reset Page to Default",       # [11]
    "Step 1: Select Parameter",    # [12]
    "Step 2: Select View Style",   # [13]
    "sec.",                        # [14] ECO Big history X-axis unit
    "Time Logger",                 # [15] cid 25 (Big)
    "Total Time",                  # [16] cid 27 (Small)
)

# Stock read-only special content IDs selectable in Special view
SPECIAL_SLOT_IDS: dict[str, int] = {
    "time_log": 25,
    "total_time": 27,
    "steering": 21,
    "gear": 20,
    "gear_eff": 20,
    "absolute_g": 15,
    "accel_g": 16,
    "brake_g": 17,
    "cornering_g": 18,
    "accel_braking_g": 19,
}

# Descriptor flags
DESC_FLAG_SIGNED = 1 << 0
DESC_FLAG_BIG_ENDIAN = 1 << 1
DESC_FLAG_TIMEOUT_DISABLE = 1 << 2
DESC_FLAG_INVALID_HOLD = 1 << 3
DESC_FLAG_COMPUTED = 1 << 4
DESC_FLAG_LOOKUP_MAP = 1 << 5
DESC_FLAG_NO_PUBLISH = 1 << 6

# Computed descriptor opcodes (stored in can_id_idx u16 when DESC_FLAG_COMPUTED is set)
COMP_OP_AVG = 0
COMP_OP_MIN = 1
COMP_OP_MAX = 2
COMP_OP_DIFF = 3
COMP_OP_ABS_DIFF = 4
COMP_OP_SUM = 5
COMP_OP_BIT_OR = 6
COMP_OP_HYPOT = 7
COMP_OP_DV_DT = 8
COMP_OP_FALLBACK_OR = 9

COMP_OP_BY_NAME: dict[str, int] = {
    "avg": COMP_OP_AVG,
    "min": COMP_OP_MIN,
    "max": COMP_OP_MAX,
    "diff": COMP_OP_DIFF,
    "abs_diff": COMP_OP_ABS_DIFF,
    "sum": COMP_OP_SUM,
    "bit_or": COMP_OP_BIT_OR,
    "hypot": COMP_OP_HYPOT,
    "dv_dt": COMP_OP_DV_DT,
    "fallback_or": COMP_OP_FALLBACK_OR,
}

# Dead/MFD-only R35 CAN IDs skipped in HDLMFD_VcanInit (+4 freed Sub-CPU AFCAN0 RX slots)
DEAD_R35_CAN_IDS: frozenset[int] = frozenset({0x292, 0x2D5, 0x2DE, 0x580, 0x59A})

# Slot kinds
SLOT_KIND_SCALAR_INT32 = 0
SLOT_KIND_PACKED_PAIR = 1
SLOT_KIND_PACKED_U32 = 2
SLOT_KIND_GFORCE_RING_F32 = 3

# Digital readout format codes (dial_fmt[internal_id] & MfdViewMeta.fmt)
DIAL_FMT_STOCK_DEFAULT = 0
DIAL_FMT_INT = 1
DIAL_FMT_DEC1 = 2
DIAL_FMT_DEC2 = 3
DIAL_FMT_SIGNED_INT = 4
DIAL_FMT_MAP = 5
DIAL_FMT_NONE = 6
DIAL_FMT_SPEED = 7
DIAL_FMT_GEAR = 8

DIAL_FMT_NAMES: dict[str, int] = {
    "default": DIAL_FMT_STOCK_DEFAULT,
    "stock": DIAL_FMT_STOCK_DEFAULT,
    "int": DIAL_FMT_INT,
    "dec1": DIAL_FMT_DEC1,
    "dec2": DIAL_FMT_DEC2,
    "signed_int": DIAL_FMT_SIGNED_INT,
    "map": DIAL_FMT_MAP,
    "none": DIAL_FMT_NONE,
    "speed": DIAL_FMT_SPEED,
    "gear": DIAL_FMT_GEAR,
}

DIAL_FMT_MULTIPLIER: dict[int, float] = {
    DIAL_FMT_STOCK_DEFAULT: 1.0,
    DIAL_FMT_INT: 1.0,
    DIAL_FMT_DEC1: 10.0,
    DIAL_FMT_DEC2: 100.0,
    DIAL_FMT_SIGNED_INT: 1.0,
    DIAL_FMT_MAP: 1.0,
    DIAL_FMT_NONE: 1.0,
    DIAL_FMT_SPEED: 1.0,
    DIAL_FMT_GEAR: 1.0,
}

# Verified X2J92044 APP.BIN RAM table base addresses and whitelisted write ranges.
UI_STRING_TABLE_VA = 0x09FE6A60
ACTIVE_SCALES_BASE_VA = 0x0A172DD0  # indexed by internal_id * 0x24 (9 x f32)
ACTIVE_RESOURCES_BASE_VA = 0x0A173274  # 10 entries x 0x30 (12 x u32)
VARIANT_SCALES_BASE_VA = 0x09F0147C  # 14 entries x 0x28 (10 x f32)
VARIANT_RESOURCES_BASE_VA = 0x09F016D4  # 14 entries x 0x34 (13 x u32)
BIG_PICKER_TABLE_VA = 0x0A17179C  # 13 entries x 0x14 + sentinel
SMALL_PICKER_TABLE_VA = 0x0A1718B4  # 19 entries x 0x14 + sentinel
SHORT_TITLE_TABLE_VA = 0x0A171A44  # 18 entries x 0x0c + sentinel
CUSTOM_PALETTES_RAM_VA = 0x0C821DFC  # 4 scenes x 7 u32

# Strictly whitelisted RAM ranges enforced by BOTH Python compiler and SH-4 runtime.
WHITELISTED_RAM_RANGES: tuple[tuple[int, int], ...] = (
    (0x09F0147C, 0x09F019AC),  # Variant scales (0x09f0147c) + variant resources (0x09f016d4)
    (0x0A1707E8, 0x0A1709E0),  # Scene footer titles (0x0a1707e8) + default 11-scene layouts (0x0a170880)
    (0x0A17179C, 0x0A171B20),  # Big/Small palette picker + short title tables
    (0x0A172DD0, 0x0A173454),  # Active scales (0x0a172dd0) + active resources (0x0a173274)
    (0x0A1736A0, 0x0A1766A0),  # Speed/Torque/Steering/G-force declarative canvas string IDs (Small + Big)
    (0x0C821DFC, 0x0C821F30),  # All 11 scene palettes RAM (11 x 7 u32)
)

# Stock CAN IDs already subscribed by APP.BIN (0 new Sub-CPU AFCAN0 RX mailboxes).
STOCK_SUBSCRIBED_CAN_IDS: frozenset[int] = frozenset(
    {0x002, 0x180, 0x280, 0x292, 0x2D5, 0x2DE, 0x354, 0x355, 0x551, 0x580, 0x59A, 0x5C5}
)

# 384 strictly unreferenced NULL string_id slots in X2J92044 (0x09fe6a60[sid] == 0,
# 0x09fff4b0[sid] == 0, and zero aligned u32 occurrences in stock APP.BIN).
FREE_STRING_ID_POOL: tuple[int, ...] = (
    0x4589, 0x458A, 0x458B, 0x458C, 0x458D, 0x458E, 0x458F, 0x4590,
    0x4591, 0x4592, 0x4593, 0x4594, 0x4595, 0x4596, 0x4597, 0x4598,
    0x4599, 0x459A, 0x459B, 0x459C, 0x459D, 0x459E, 0x459F, 0x45A0,
    0x45A1, 0x45A2, 0x45A3, 0x45A4, 0x45A5, 0x45A6, 0x45A7, 0x45A8,
    0x45A9, 0x45AA, 0x45AB, 0x45AC, 0x45AD, 0x45AE, 0x45AF, 0x45B0,
    0x45B1, 0x45B2, 0x45B4, 0x45B5, 0x45B7, 0x45B8, 0x45B9, 0x45BA,
    0x45BB, 0x45BC, 0x45BD, 0x45BE, 0x45BF, 0x45C1, 0x45C2, 0x45C3,
    0x45C4, 0x45C8, 0x45CA, 0x45CB, 0x45CC, 0x45CD, 0x45CE, 0x45D0,
    0x45D1, 0x45D3, 0x45D4, 0x45D5, 0x45D6, 0x45D7, 0x45D8, 0x45D9,
    0x45DA, 0x45DB, 0x45DC, 0x45DD, 0x45DE, 0x45E0, 0x45E2, 0x45E4,
    0x45E5, 0x45E6, 0x45E7, 0x45E9, 0x45EA, 0x45EB, 0x45EF, 0x45F0,
    0x45F1, 0x45F3, 0x45F5, 0x45F6, 0x45F7, 0x45F8, 0x45F9, 0x45FA,
    0x45FB, 0x45FC, 0x45FD, 0x45FE, 0x45FF, 0x4603, 0x4605, 0x4606,
    0x4607, 0x4608, 0x4609, 0x460B, 0x460C, 0x460D, 0x460F, 0x4610,
    0x4611, 0x4619, 0x463A, 0x4640, 0x4644, 0x4647, 0x464A, 0x464B,
    0x4651, 0x4655, 0x4656, 0x4657, 0x4658, 0x4659, 0x465A, 0x465B,
    0x465D, 0x465E, 0x4660, 0x4661, 0x4662, 0x4663, 0x4664, 0x4665,
    0x472E, 0x472F, 0x4730, 0x4731, 0x4735, 0x4737, 0x4738, 0x4739,
    0x473A, 0x473B, 0x473C, 0x473D, 0x473E, 0x473F, 0x4740, 0x4743,
    0x4744, 0x4746, 0x4747, 0x474A, 0x474B, 0x4751, 0x4754, 0x4755,
    0x4756, 0x4757, 0x4758, 0x4759, 0x475A, 0x475B, 0x475C, 0x475D,
    0x475E, 0x475F, 0x4760, 0x4761, 0x4764, 0x4765, 0x4766, 0x4767,
    0x4768, 0x4769, 0x476A, 0x476C, 0x476D, 0x476E, 0x476F, 0x4770,
    0x4771, 0x4772, 0x4773, 0x4776, 0x4777, 0x4778, 0x4779, 0x477A,
    0x477B, 0x477D, 0x4785, 0x4786, 0x4788, 0x4789, 0x478A, 0x478B,
    0x478C, 0x478E, 0x478F, 0x4790, 0x4791, 0x4792, 0x4794, 0x4796,
    0x4797, 0x4798, 0x4799, 0x479A, 0x479B, 0x479C, 0x479D, 0x479E,
    0x479F, 0x47A0, 0x47A1, 0x47A2, 0x47A3, 0x47A4, 0x47A5, 0x47A7,
    0x47A8, 0x47A9, 0x47AA, 0x47AB, 0x47AC, 0x47AD, 0x47AE, 0x47AF,
    0x47B0, 0x47B1, 0x47B2, 0x47B3, 0x47B4, 0x47B5, 0x47B6, 0x47B7,
    0x47B8, 0x47B9, 0x47BA, 0x47BB, 0x47BC, 0x47BD, 0x47BF, 0x47C0,
    0x47C2, 0x47C3, 0x47C4, 0x47C5, 0x47C6, 0x47C7, 0x47C8, 0x47C9,
    0x47CA, 0x47CC, 0x47CD, 0x47CE, 0x47CF, 0x47D0, 0x47D3, 0x4804,
    0x480C, 0x4814, 0x4815, 0x4816, 0x4817, 0x4819, 0x481A, 0x481B,
    0x481C, 0x481D, 0x481E, 0x481F, 0x4820, 0x4821, 0x4822, 0x4823,
    0x4824, 0x4825, 0x4826, 0x4827, 0x4828, 0x4829, 0x482A, 0x482B,
    0x482C, 0x482D, 0x482E, 0x4830, 0x4831, 0x4832, 0x4834, 0x4835,
    0x4837, 0x4838, 0x4839, 0x483A, 0x483B, 0x483C, 0x483D, 0x483E,
    0x483F, 0x4840, 0x4841, 0x4842, 0x4845, 0x4846, 0x4847, 0x4848,
    0x4849, 0x484B, 0x484C, 0x484D, 0x484E, 0x4857, 0x4858, 0x485A,
    0x485B, 0x485C, 0x485D, 0x485E, 0x485F, 0x4863, 0x4864, 0x4866,
    0x4867, 0x4869, 0x486A, 0x486B, 0x486C, 0x486F, 0x4870, 0x4871,
    0x4872, 0x4873, 0x4874, 0x4875, 0x4876, 0x4877, 0x4879, 0x487A,
    0x487B, 0x487D, 0x487E, 0x487F, 0x4880, 0x4882, 0x4884, 0x4885,
    0x4886, 0x4887, 0x4888, 0x4889, 0x488A, 0x488B, 0x488C, 0x488D,
    0x488E, 0x488F, 0x4890, 0x4891, 0x4892, 0x4893, 0x4894, 0x4895,
    0x4896, 0x4897, 0x4898, 0x4899, 0x489A, 0x489B, 0x489C, 0x489D,
    0x489F, 0x48A0, 0x48A1, 0x48A2, 0x48A3, 0x48A4, 0x48A5, 0x48A6,
)

# Active resource table (0x0a173274) row index per internal_id
ACTIVE_RESOURCE_INDEX_BY_INTERNAL: dict[int, int] = {
    2: 0,   # WATER TEMP
    3: 1,   # ENG OIL TEMP
    4: 2,   # ENG OIL PRES
    6: 3,   # TM OIL TEMP
    9: 4,   # ACCEL
    13: 5,  # FUEL FLOW
    22: 6,  # BRAKE
    7: 7,   # BOOST
    5: 8,   # TM OIL PRES
    11: 9,  # FUEL/RANGE
}

# Packed bitfield slots whose stock APP.BIN renderers unpack multi-field bitmasks
# (fuel_range and steering remain unsupported for plain scalar signals; gear accepts
# computed/packed R35 words via bit_or + lookup).
UNSUPPORTED_SCALAR_SLOTS: frozenset[str] = frozenset({"fuel_range", "steering"})

# Palette picker entry indices per internal_id
BIG_PICKER_INDEX_BY_INTERNAL: dict[int, int] = {
    2: 0, 3: 1, 4: 2, 6: 3, 5: 4, 7: 5, 11: 6, 13: 7, 14: 8, 18: 9, 19: 10, 15: 11,
}
SMALL_PICKER_INDEX_BY_INTERNAL: dict[int, int] = {
    2: 0, 3: 1, 4: 2, 6: 3, 5: 4, 7: 5, 8: 6, 11: 7, 13: 8, 14: 9,
    10: 10, 9: 11, 22: 12, 21: 13, 18: 14, 19: 15, 15: 16, 24: 17,
}
SHORT_TITLE_INDEX_BY_INTERNAL: dict[int, int] = dict(SMALL_PICKER_INDEX_BY_INTERNAL)

# Declarative canvas string_id addresses for special and graph widgets
SPECIAL_CANVAS_TITLE_VAS: dict[int, tuple[int, ...]] = {
    8: (0x0A173738, 0x0A173780),     # SPEED (small/big)
    10: (0x0A175B40,),               # FR.TORQUE
    21: (0x0A1736A8,),               # STEERING
    15: (0x0A1744A0, 0x0A174728),    # ABSOLUTE G (small/big)
    18: (0x0A173810, 0x0A173B04),    # CORNERING G (small/big)
    19: (0x0A175DF4, 0x0A1760E8),    # ACCEL/BRAKING G (small/big)
}

# Unit / label canvas string_id addresses for Speed & Torque
SPEED_UNIT_VA = 0x0A1737A4
TORQUE_LEFT_LABEL_VA = 0x0A175B64
TORQUE_RIGHT_LABEL_VA = 0x0A175B88

# Graph axis tick string_id addresses (verified by XGL (x, y) coords in X2J92044):
# - Small Unipolar (internal 15, ABSOLUTE G): 3 auto-range pairs (va_lo @ y=47, va_hi @ y=148)
# - Small Bipolar (internal 18 CORNERING G, 19 ACCEL/BRAKING G): 3 auto-range triplets
#   (va_mid, va_neg @ left/bottom, va_pos @ right/top)
UNIPOLAR_GRAPH_AXIS_VAS: dict[int, tuple[tuple[int, int], ...]] = {
    15: (
        (0x0A17450C, 0x0A174530),
        (0x0A17459C, 0x0A1745C0),
        (0x0A17462C, 0x0A174650),
    ),
}
BIPOLAR_GRAPH_AXIS_VAS: dict[int, tuple[tuple[int, int, int], ...]] = {
    18: (
        (0x0A17387C, 0x0A1738A0, 0x0A1738C4),
        (0x0A173930, 0x0A173954, 0x0A173978),
        (0x0A1739E4, 0x0A173A08, 0x0A173A2C),
    ),
    19: (
        (0x0A175E60, 0x0A175E84, 0x0A175EA8),
        (0x0A175F14, 0x0A175F38, 0x0A175F5C),
        (0x0A175FC8, 0x0A175FEC, 0x0A176010),
    ),
}
# - Big Graph axis tick string_id addresses across all 3 auto-zoom levels (0.5G, 1.0G, 1.5G):
#   each entry is (va, g_pos) where g_pos is in [0.0..1.5] (unipolar) or [-1.5..+1.5] (bipolar).
BIG_UNIPOLAR_GRAPH_AXIS_VAS: dict[int, tuple[tuple[int, float], ...]] = {
    15: (
        # 0.5G zoom (y=46, 283)
        (0x0A174B3C, 0.0), (0x0A174BCC, 0.5),
        # 1.0G zoom (y=46, 166, 283)
        (0x0A174C14, 0.0), (0x0A174C5C, 0.5), (0x0A174CA4, 1.0),
        # 1.5G zoom (y=46, 124, 203, 283)
        (0x0A174CEC, 0.0), (0x0A174D10, 0.5), (0x0A174D58, 1.0), (0x0A174D7C, 1.5),
    ),
}
BIG_BIPOLAR_GRAPH_AXIS_VAS: dict[int, tuple[tuple[int, float], ...]] = {
    18: (
        # 0.5G zoom (x=48, 259, 470)
        (0x0A173E40, -0.5), (0x0A173EAC, 0.0), (0x0A173F18, 0.5),
        # 1.0G zoom (x=48, 155, 259, 363, 470)
        (0x0A173F60, -1.0), (0x0A173F84, -0.5), (0x0A173FCC, 0.0),
        (0x0A174014, 0.5), (0x0A174038, 1.0),
        # 1.5G zoom (x=48, 120, 259, 399, 470)
        (0x0A174080, -1.5), (0x0A1740A4, -1.0), (0x0A1740EC, 0.0),
        (0x0A174134, 1.0), (0x0A174158, 1.5),
    ),
    19: (
        # 0.5G zoom (y=166, 46, 283)
        (0x0A176424, 0.0), (0x0A17646C, -0.5), (0x0A1764B4, 0.5),
        # 1.0G zoom (y=166, 46, 103, 223, 283)
        (0x0A1764FC, 0.0), (0x0A176520, -1.0), (0x0A176544, -0.5),
        (0x0A176568, 0.5), (0x0A17658C, 1.0),
        # 1.5G zoom (y=166, 46, 87, 245, 283)
        (0x0A1765D4, 0.0), (0x0A1765F8, -1.5), (0x0A17661C, -1.0),
        (0x0A176640, 1.0), (0x0A176664, 1.5),
    ),
}


@dataclass(frozen=True)
class SlotMetadata:
    name: str
    ext_id: int
    internal_id: int
    slot_kind: int
    is_dial: bool
    graph_bipolar: bool = False
    ring_idx: int = 0


SLOT_CATALOG: dict[str, SlotMetadata] = {
    "water_temp": SlotMetadata("water_temp", 3, 2, SLOT_KIND_SCALAR_INT32, True),
    "eng_oil_temp": SlotMetadata("eng_oil_temp", 4, 3, SLOT_KIND_SCALAR_INT32, True),
    "eng_oil_pres": SlotMetadata("eng_oil_pres", 5, 4, SLOT_KIND_SCALAR_INT32, True),
    "tm_oil_pres": SlotMetadata("tm_oil_pres", 6, 5, SLOT_KIND_SCALAR_INT32, True),
    "tm_oil_temp": SlotMetadata("tm_oil_temp", 7, 6, SLOT_KIND_SCALAR_INT32, True),
    "boost": SlotMetadata("boost", 8, 7, SLOT_KIND_SCALAR_INT32, True),
    "speed": SlotMetadata("speed", 9, 8, SLOT_KIND_PACKED_PAIR, False),
    "accel": SlotMetadata("accel", 10, 9, SLOT_KIND_SCALAR_INT32, True),
    "fr_torque": SlotMetadata("fr_torque", 11, 10, SLOT_KIND_SCALAR_INT32, False),
    "fuel_range": SlotMetadata("fuel_range", 12, 11, SLOT_KIND_PACKED_U32, True),
    "fuel_flow": SlotMetadata("fuel_flow", 14, 13, SLOT_KIND_SCALAR_INT32, True),
    "absolute_g": SlotMetadata("absolute_g", 16, 15, SLOT_KIND_GFORCE_RING_F32, False, False, 0),
    "accel_g": SlotMetadata("accel_g", 17, 16, SLOT_KIND_GFORCE_RING_F32, False, True, 1),
    "brake_g": SlotMetadata("brake_g", 18, 17, SLOT_KIND_GFORCE_RING_F32, False, True, 2),
    "cornering_g": SlotMetadata("cornering_g", 19, 18, SLOT_KIND_GFORCE_RING_F32, False, True, 3),
    "accel_braking_g": SlotMetadata("accel_braking_g", 20, 19, SLOT_KIND_GFORCE_RING_F32, False, True, 4),
    "gear": SlotMetadata("gear", 21, 20, SLOT_KIND_PACKED_PAIR, False),
    "steering": SlotMetadata("steering", 22, 21, SLOT_KIND_PACKED_U32, False),
    "brake": SlotMetadata("brake", 23, 22, SLOT_KIND_SCALAR_INT32, True),
}

SLOT_BY_EXT_ID: dict[int, SlotMetadata] = {m.ext_id: m for m in SLOT_CATALOG.values()}

# Tick count -> slot placement inside 0x0a173274's 7 tick words (indices 0..6)
TICK_INDEX_PATTERNS: dict[int, tuple[int, ...]] = {
    2: (0, 5),
    3: (0, 2, 4),
    4: (0, 1, 3, 4),
    5: (0, 1, 2, 3, 4),
    6: (0, 1, 2, 3, 4, 5),
    7: (0, 1, 2, 3, 4, 5, 6),
}


class MfdConfigError(ValueError):
    """Raised when an 08IT custom MFD TOML or binary config is invalid."""


def is_whitelisted_ram_va(va: int) -> bool:
    if va & 3:
        return False
    return any(lo <= va < hi for lo, hi in WHITELISTED_RAM_RANGES)


def encode_mfd_text(text: str) -> bytes:
    """Encode human text to 08IT EUC-JP/ASCII NUL-free bytes."""
    normalized = (
        text.replace("°C", "\u2103")
        .replace("degC", "\u2103")
        .replace("²", "2")
    )
    try:
        raw = normalized.encode("euc_jp")
    except UnicodeEncodeError as exc:
        raise MfdConfigError(f"Unsupported character in MFD string {text!r}: {exc}") from exc
    if b"\x00" in raw:
        raise MfdConfigError(f"Embedded NUL in MFD string {text!r}")
    return raw


def choose_fixed_point_scale(
    scale: float,
    raw_min: int,
    raw_max: int,
    offset_out: int = 0,
) -> tuple[int, int]:
    """Select (scale_fp, rshift) maximizing precision without overflowing s32 or s64."""
    if scale == 0.0:
        if abs(offset_out) > 0x7FFFFFFE:
            raise MfdConfigError(f"Offset {offset_out} overflows s32")
        return 0, 0
    max_raw = max(abs(raw_min), abs(raw_max), 1)
    for rshift in range(28, -1, -1):
        fp = int(round(scale * (1 << rshift)))
        if -0x7FFFFFFF <= fp <= 0x7FFFFFFF:
            # Ensure s64 intermediate product + rounding bias stays well within s64,
            # AND that the post-shift value + offset never wraps s32 for any possible raw value!
            bias = (1 << (rshift - 1)) if rshift > 0 else 0
            max_prod = abs(fp) * max_raw + bias
            if max_prod < (1 << 62):
                max_shifted = (max_prod >> rshift) + abs(offset_out)
                if max_shifted <= 0x7FFFFFFE:
                    return fp, rshift
    raise MfdConfigError(
        f"Scale {scale} (raw [{raw_min}, {raw_max}], offset {offset_out}) cannot fit safely in s32 fixed-point"
    )


def f32_to_u32(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(val)))[0]


def q16_to_f32_bits(q16_val: int) -> int:
    """Exact bit-for-bit integer Q16 -> IEEE-754 float32 conversion matching SH-4 asm."""
    if q16_val == 0:
        return 0
    sign = 0x80000000 if q16_val < 0 else 0
    mag = -q16_val if q16_val < 0 else q16_val
    if mag > 0x7FFFFFFF:
        mag = 0x7FFFFFFF
    msb = mag.bit_length() - 1
    exp = (127 - 16) + msb
    if msb > 23:
        mant = (mag >> (msb - 23)) & 0x7FFFFF
    else:
        mant = (mag << (23 - msb)) & 0x7FFFFF
    return sign | ((exp & 0xFF) << 23) | mant


def extract_signal_raw(
    payload: bytes,
    *,
    start_byte: int,
    start_bit: int,
    bit_length: int,
    is_signed: bool,
    big_endian: bool,
) -> int:
    """Extract raw integer matching the exact SH-4 runtime bit extractor."""
    if start_byte + ((start_bit + bit_length + 7) // 8) > len(payload):
        raise MfdConfigError("CAN payload shorter than descriptor bit field")
    byte_count = (start_bit + bit_length + 7) // 8
    raw = 0
    if big_endian:
        for i in range(byte_count):
            raw = (raw << 8) | payload[start_byte + i]
        shift = byte_count * 8 - start_bit - bit_length
        raw = (raw >> shift) & ((1 << bit_length) - 1)
    else:
        for i in range(byte_count):
            raw |= payload[start_byte + i] << (8 * i)
        raw = (raw >> start_bit) & ((1 << bit_length) - 1)
    if is_signed and bit_length < 32 and (raw & (1 << (bit_length - 1))):
        raw -= 1 << bit_length
    elif is_signed and bit_length == 32 and raw >= 0x80000000:
        raw -= 0x100000000
    return raw


@dataclass(frozen=True)
class SignalSpec:
    name: str
    can_id: int
    start_byte: int
    start_bit: int
    bit_length: int
    is_signed: bool
    big_endian: bool
    scale: float
    offset: float
    valid_min: float
    valid_max: float
    unit: str
    lookup: tuple[int, ...] = ()
    lookup_default: int = 0


@dataclass(frozen=True)
class ComputedSpec:
    name: str
    op: str
    op_code: int
    sources: tuple[str, ...]
    period_ms: int
    scale: float
    offset: float
    valid_min: float
    valid_max: float
    unit: str
    lookup: tuple[int, ...] = ()
    lookup_default: int = 0


@dataclass(frozen=True)
class CompiledDescriptor:
    can_id: int
    can_id_idx: int
    start_byte: int
    start_bit: int
    bit_length: int
    flags: int
    target_ext_id: int
    slot_kind: int
    rshift: int
    ring_idx: int
    timeout_ticks: int
    scale_fp: int
    offset_out: int
    valid_min: int
    valid_max: int
    clamp_min: int
    clamp_max: int
    reserved: int = 0


@dataclass(frozen=True)
class CompiledExtSlot:
    name: str
    content_id: int
    picker_str_id: int
    short_str_id: int
    slot_flags: int
    scale: tuple[float, ...]  # 9 floats
    res: tuple[int, ...]      # 12 u32s


@dataclass(frozen=True)
class CompiledViewMeta:
    name: str
    content_id: int
    fmt: int
    capabilities: int
    flags: int
    title_sid: int
    unit_sid: int
    min_val: int
    max_val: int
    warn_low: int
    warn_high: int
    picker_sid: int
    min_sid: int = 0
    mid_sid: int = 0
    max_sid: int = 0


@dataclass(frozen=True)
class CompiledPageDef:
    scene_id: int            # 1..11
    cids: tuple[int, ...]    # 7 content_ids (pal0..pal6)
    views: tuple[int, ...]   # 7 VIEW_* codes (pal0..pal6)
    layout_kind: int         # 0=big_2small, 1=6small


@dataclass(frozen=True)
class CompiledMfdConfig:
    flags: int
    can_ids: tuple[int, ...]
    descriptors: tuple[CompiledDescriptor, ...]
    str_binds: tuple[tuple[int, int], ...]
    ram_runs: tuple[tuple[int, tuple[int, ...]], ...]
    ram_patches: tuple[tuple[int, int], ...]
    ext_slots: tuple[CompiledExtSlot, ...]
    str_pool: bytes
    dial_fmt: bytes
    binary: bytes
    string_map: dict[int, bytes]
    new_subcpu_rx_count: int
    view_metas: tuple[CompiledViewMeta, ...] = ()
    page_defs: tuple[CompiledPageDef, ...] = ()
    ui_sids: tuple[int, ...] = ()


def _parse_signal_dict(name: str, data: dict[str, Any]) -> SignalSpec:
    can_id = int(data["can_id"])
    if not (0x001 <= can_id <= 0x7FF):
        raise MfdConfigError(f"Signal {name!r}: standard 11-bit can_id required, got {can_id:#x}")
    start_byte = int(data.get("start_byte", 0))
    start_bit = int(data.get("start_bit", 0))
    bit_length = int(data["bit_length"])
    if not (0 <= start_byte <= 7 and 0 <= start_bit <= 7 and 1 <= bit_length <= 32):
        raise MfdConfigError(f"Signal {name!r}: invalid bit geometry")
    if start_bit + bit_length > 32:
        raise MfdConfigError(
            f"Signal {name!r}: start_bit + bit_length ({start_bit + bit_length}) exceeds 32-bit extractor window"
        )
    if start_byte + ((start_bit + bit_length + 7) // 8) > 8:
        raise MfdConfigError(f"Signal {name!r}: exceeds 8-byte CAN frame")
    sig_type = str(data.get("type", "U08")).upper()
    if sig_type not in {"U08", "S08", "U16", "S16", "U32", "S32"}:
        raise MfdConfigError(f"Signal {name!r}: unsupported type {sig_type!r}")
    is_signed = sig_type.startswith("S")
    if (not is_signed) and bit_length == 32:
        raise MfdConfigError(
            f"Signal {name!r}: unsigned 32-bit signals are unsupported by signed SH-4 dmuls.l (use <= 31 bits or S32)"
        )
    byte_order = str(data.get("byte_order", "big")).lower()
    if byte_order not in {"big", "little"}:
        raise MfdConfigError(f"Signal {name!r}: unsupported byte_order {byte_order!r}")
    scale = float(data.get("scale", 1.0))
    offset = float(data.get("offset", 0.0))
    valid_min = float(data.get("valid_min", -1e6))
    valid_max = float(data.get("valid_max", 1e6))
    if valid_min > valid_max:
        raise MfdConfigError(f"Signal {name!r}: valid_min > valid_max")
    lookup_raw = data.get("lookup")
    lookup_tuple: tuple[int, ...] = ()
    lookup_default = int(data.get("lookup_default", 0))
    if lookup_raw is not None:
        if not isinstance(lookup_raw, list) or not (1 <= len(lookup_raw) <= 255):
            raise MfdConfigError(f"Signal {name!r}: lookup must be a list of 1..255 u8 values")
        vals = [int(v) for v in lookup_raw]
        if any(not (0 <= v <= 255) for v in vals) or not (0 <= lookup_default <= 255):
            raise MfdConfigError(f"Signal {name!r}: lookup entries and lookup_default must be 0..255")
        lookup_tuple = tuple(vals)
    return SignalSpec(
        name=name,
        can_id=can_id,
        start_byte=start_byte,
        start_bit=start_bit,
        bit_length=bit_length,
        is_signed=is_signed,
        big_endian=(byte_order == "big"),
        scale=scale,
        offset=offset,
        valid_min=valid_min,
        valid_max=valid_max,
        unit=str(data.get("unit", "")),
        lookup=lookup_tuple,
        lookup_default=lookup_default,
    )


def _parse_computed_dict(name: str, data: dict[str, Any]) -> ComputedSpec:
    op = str(data["op"]).lower()
    if op not in COMP_OP_BY_NAME:
        raise MfdConfigError(
            f"Computed {name!r}: unknown op {op!r}; valid: {sorted(COMP_OP_BY_NAME)}"
        )
    op_code = COMP_OP_BY_NAME[op]
    sources_raw = data.get("sources")
    if not isinstance(sources_raw, list):
        raise MfdConfigError(f"Computed {name!r}: 'sources' must be a list of signal names")
    sources = tuple(str(s) for s in sources_raw)
    if op_code == COMP_OP_DV_DT:
        if len(sources) != 1:
            raise MfdConfigError(f"Computed {name!r}: dv_dt expects exactly 1 source")
    else:
        if len(sources) != 2:
            raise MfdConfigError(f"Computed {name!r}: {op} expects exactly 2 sources")
    period_ms = int(data.get("period_ms", 100))
    if op_code == COMP_OP_DV_DT and not (10 <= period_ms <= 1000):
        raise MfdConfigError(f"Computed {name!r}: period_ms must be in 10..1000, got {period_ms}")
    scale = float(data.get("scale", 1.0))
    offset = float(data.get("offset", 0.0))
    valid_min = float(data.get("valid_min", -1e6))
    valid_max = float(data.get("valid_max", 1e6))
    if valid_min > valid_max:
        raise MfdConfigError(f"Computed {name!r}: valid_min > valid_max")
    lookup_raw = data.get("lookup")
    lookup_tuple: tuple[int, ...] = ()
    lookup_default = int(data.get("lookup_default", 0))
    if lookup_raw is not None:
        if not isinstance(lookup_raw, list) or not (1 <= len(lookup_raw) <= 255):
            raise MfdConfigError(f"Computed {name!r}: lookup must be a list of 1..255 u8 values")
        vals = [int(v) for v in lookup_raw]
        if any(not (0 <= v <= 255) for v in vals) or not (0 <= lookup_default <= 255):
            raise MfdConfigError(f"Computed {name!r}: lookup entries must be 0..255")
        lookup_tuple = tuple(vals)
    return ComputedSpec(
        name=name,
        op=op,
        op_code=op_code,
        sources=sources,
        period_ms=period_ms,
        scale=scale,
        offset=offset,
        valid_min=valid_min,
        valid_max=valid_max,
        unit=str(data.get("unit", "")),
        lookup=lookup_tuple,
        lookup_default=lookup_default,
    )


class _StringPoolAllocator:
    """Deduplicating allocator over verified strictly zero-ref string IDs and LUT blobs."""

    def __init__(self) -> None:
        self._by_bytes: dict[bytes, int] = {}
        self._lut_by_bytes: dict[bytes, int] = {}
        self._binds: list[tuple[int, int]] = []
        self._pool = bytearray()
        self._next_idx = 0
        self.string_map: dict[int, bytes] = {}

    def intern(self, text: str) -> int:
        raw = encode_mfd_text(text)
        if raw in self._by_bytes:
            return self._by_bytes[raw]
        return self._alloc_sid(raw, dedup=True)

    def alloc_unique(self, text: str) -> int:
        """Allocate a dedicated non-aliased string ID (safe to rebind at runtime)."""
        return self._alloc_sid(encode_mfd_text(text), dedup=False)

    def _alloc_sid(self, raw: bytes, *, dedup: bool) -> int:
        if self._next_idx >= len(FREE_STRING_ID_POOL):
            raise MfdConfigError(
                f"Exceeded free custom string ID capacity ({len(FREE_STRING_ID_POOL)})"
            )
        sid = FREE_STRING_ID_POOL[self._next_idx]
        self._next_idx += 1
        off = len(self._pool)
        self._pool.extend(raw)
        self._pool.append(0)
        if dedup:
            self._by_bytes[raw] = sid
        self._binds.append((sid, off))
        self.string_map[sid] = raw
        return sid

    def alloc_lut(self, table: tuple[int, ...], default_val: int) -> int:
        raw = bytes(table)
        if not (1 <= len(raw) <= 255):
            raise MfdConfigError(f"LUT length must be 1..255, got {len(raw)}")
        if raw in self._lut_by_bytes:
            off = self._lut_by_bytes[raw]
        else:
            off = len(self._pool)
            if off > 0xFFFF:
                raise MfdConfigError("LUT offset exceeds 16-bit str_pool range")
            self._pool.extend(raw)
            self._lut_by_bytes[raw] = off
        return (off & 0xFFFF) | ((len(raw) & 0xFF) << 16) | ((default_val & 0xFF) << 24)

    def build(self) -> tuple[tuple[tuple[int, int], ...], bytes]:
        if not self._pool or self._pool[-1] != 0:
            self._pool.append(0)
        pool = bytes(self._pool)
        if len(pool) % 4:
            pool += b"\x00" * (4 - (len(pool) % 4))
        return tuple(self._binds), pool


def _resolve_slot(
    slot_key: str,
    slot_cfg: dict[str, Any],
    used_custom_ids: set[int],
) -> SlotMetadata:
    if "target_content_id" in slot_cfg:
        ext_id = int(slot_cfg["target_content_id"])
        if ext_id in SLOT_BY_EXT_ID:
            return SLOT_BY_EXT_ID[ext_id]
        # Allow explicit Stage 2 target_content_id 35..64 (content_id = ext_id - 1 = 34..63)
        cid = ext_id - 1
        if EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID:
            used_custom_ids.add(cid)
            return SlotMetadata(
                name=slot_key,
                ext_id=ext_id,
                internal_id=cid,
                slot_kind=SLOT_KIND_SCALAR_INT32,
                is_dial=True,
            )
        raise MfdConfigError(f"Slot {slot_key!r}: unsupported target_content_id {ext_id}")
    if "content_id" in slot_cfg:
        cid = int(slot_cfg["content_id"])
        if not (EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID):
            raise MfdConfigError(
                f"Slot {slot_key!r}: custom content_id must be in {EXT_SLOT_MIN_ID}..{EXT_SLOT_MAX_ID}, got {cid}"
            )
        used_custom_ids.add(cid)
        return SlotMetadata(
            name=slot_key,
            ext_id=cid + 1,
            internal_id=cid,
            slot_kind=SLOT_KIND_SCALAR_INT32,
            is_dial=True,
        )
    if slot_key in SLOT_CATALOG:
        return SLOT_CATALOG[slot_key]
    if slot_key.startswith("ext_"):
        ext_id = int(slot_key[4:])
        if ext_id in SLOT_BY_EXT_ID:
            return SLOT_BY_EXT_ID[ext_id]
    # Stage 2: any custom [slot.<name>] outside stock catalog auto-assigns a free
    # extended dial content_id in 34..63 (up to 30 new dial slots beyond stock!).
    for cid in range(EXT_SLOT_MIN_ID, EXT_SLOT_MAX_ID + 1):
        if cid not in used_custom_ids:
            used_custom_ids.add(cid)
            return SlotMetadata(
                name=slot_key,
                ext_id=cid + 1,
                internal_id=cid,
                slot_kind=SLOT_KIND_SCALAR_INT32,
                is_dial=True,
            )
    raise MfdConfigError(
        f"Slot {slot_key!r}: exceeded maximum {MAX_EXT_SLOTS} Stage 2 custom dial slots (content_id {EXT_SLOT_MIN_ID}..{EXT_SLOT_MAX_ID})"
    )


def compile_mfd_config_toml(toml_path: Path) -> CompiledMfdConfig:
    """Compile an 08IT custom MFD TOML file into a verified `MFDC` binary."""
    raw_doc = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    mfd_sec = raw_doc.get("mfd", {})
    if int(mfd_sec.get("schema_version", 2)) != 2:
        raise MfdConfigError("Expected [mfd] schema_version = 2")

    default_timeout_ms = int(mfd_sec.get("default_timeout_ms", 2000))
    flags = 0
    if bool(mfd_sec.get("unlock_big_meter_picker", True)):
        flags |= FLAG_UNLOCK_BIG_PICKER
    if bool(mfd_sec.get("linear_ext6_needle", True)):
        flags |= FLAG_LINEAR_EXT6
    if bool(mfd_sec.get("linear_ext8_needle", True)):
        flags |= FLAG_LINEAR_EXT8
    if bool(mfd_sec.get("strip_fuel_economy", False)):
        flags |= FLAG_STRIP_FUEL_ECO
    if bool(mfd_sec.get("enable_universal_views", True)):
        flags |= FLAG_PHASE_B_VIEWS

    signals: dict[str, SignalSpec] = {}
    computeds: dict[str, ComputedSpec] = {}
    catalog_rel = mfd_sec.get("catalog")
    if catalog_rel:
        cat_path = (toml_path.parent / str(catalog_rel)).resolve()
        if not cat_path.is_file():
            raise MfdConfigError(f"Catalog file not found: {cat_path}")
        cat_doc = tomllib.loads(cat_path.read_text(encoding="utf-8"))
        for sig_name, sig_data in cat_doc.get("signal", {}).items():
            signals[sig_name] = _parse_signal_dict(sig_name, sig_data)
        for comp_name, comp_data in cat_doc.get("computed", {}).items():
            computeds[comp_name] = _parse_computed_dict(comp_name, comp_data)

    # Inline signals and computed definitions override or extend catalog entries
    for sig_name, sig_data in raw_doc.get("signal", {}).items():
        signals[sig_name] = _parse_signal_dict(sig_name, sig_data)
    for comp_name, comp_data in raw_doc.get("computed", {}).items():
        computeds[comp_name] = _parse_computed_dict(comp_name, comp_data)

    overlap = set(signals) & set(computeds)
    if overlap:
        raise MfdConfigError(f"Name(s) declared in both [signal] and [computed]: {sorted(overlap)}")

    slot_table = raw_doc.get("slot", {})
    if not isinstance(slot_table, dict) or not slot_table:
        raise MfdConfigError("Config must declare at least one [slot.<name>] mapping")

    # Gather CAN IDs (preload_can_ids union all used signals and transitive computed deps)
    can_id_set: set[int] = set()
    for cid in mfd_sec.get("preload_can_ids", []):
        cid_int = int(cid)
        if not (0x001 <= cid_int <= 0x7FF):
            raise MfdConfigError(f"Invalid preload CAN ID {cid_int:#x}")
        can_id_set.add(cid_int)

    def _collect_signal_can_ids(sig_name: str, visiting: set[str]) -> None:
        if sig_name in visiting:
            raise MfdConfigError(f"Cyclic [computed] dependency involving {sig_name!r}")
        if sig_name in signals:
            can_id_set.add(signals[sig_name].can_id)
            return
        if sig_name in computeds:
            visiting.add(sig_name)
            for dep in computeds[sig_name].sources:
                _collect_signal_can_ids(dep, visiting)
            visiting.remove(sig_name)
            return
        raise MfdConfigError(f"Unknown signal or computed parameter {sig_name!r}")

    # Pre-collect explicit Stage 2 content_ids so auto-assigned custom slots never collide
    used_custom_ids: set[int] = set()
    for slot_key, slot_cfg in slot_table.items():
        if "content_id" in slot_cfg:
            cid = int(slot_cfg["content_id"])
            if not (EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID):
                raise MfdConfigError(
                    f"Slot {slot_key!r}: custom content_id must be in {EXT_SLOT_MIN_ID}..{EXT_SLOT_MAX_ID}, got {cid}"
                )
            if cid in used_custom_ids:
                raise MfdConfigError(f"Duplicate custom content_id {cid}")
            used_custom_ids.add(cid)
        elif "target_content_id" in slot_cfg:
            ext_id = int(slot_cfg["target_content_id"])
            cid = ext_id - 1
            if EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID:
                if cid in used_custom_ids:
                    raise MfdConfigError(f"Duplicate custom content_id {cid}")
                used_custom_ids.add(cid)

    resolved_slots: list[tuple[SlotMetadata, dict[str, Any], SignalSpec | ComputedSpec]] = []
    seen_ext_ids: set[int] = set()
    custom_slot_ids_by_name: dict[str, int] = {}
    for slot_key, slot_cfg in slot_table.items():
        meta = _resolve_slot(slot_key, slot_cfg, used_custom_ids)
        if meta.ext_id in seen_ext_ids:
            raise MfdConfigError(f"Duplicate mapping for target_content_id {meta.ext_id}")
        seen_ext_ids.add(meta.ext_id)
        if meta.internal_id >= EXT_SLOT_MIN_ID:
            custom_slot_ids_by_name[slot_key] = meta.internal_id
        sig_name = str(slot_cfg["signal"])
        _collect_signal_can_ids(sig_name, set())
        spec: SignalSpec | ComputedSpec = (
            signals[sig_name] if sig_name in signals else computeds[sig_name]
        )
        resolved_slots.append((meta, slot_cfg, spec))

    sorted_can_ids = tuple(sorted(can_id_set))
    if len(sorted_can_ids) > MAX_CAN_IDS:
        raise MfdConfigError(
            f"Too many unique CAN IDs ({len(sorted_can_ids)} > {MAX_CAN_IDS})"
        )
    can_id_index = {cid: idx for idx, cid in enumerate(sorted_can_ids)}
    new_subcpu_rx = sum(1 for cid in sorted_can_ids if cid not in STOCK_SUBSCRIBED_CAN_IDS)
    base_max_rx = 12 if bool(mfd_sec.get("allow_hvac0_12_rx_slots", False)) else 10
    dead_r35_bonus = 4 if bool(mfd_sec.get("free_dead_r35_can_ids", False)) else 0
    max_new_rx = base_max_rx + dead_r35_bonus
    if new_subcpu_rx > max_new_rx:
        raise MfdConfigError(
            f"Config requires {new_subcpu_rx} new Sub-CPU AFCAN0 RX slots "
            f"(safe limit is {max_new_rx}; set free_dead_r35_can_ids=true when using Phase A APP.BIN)"
        )

    str_alloc = _StringPoolAllocator()
    ram_patches: dict[int, int] = {}
    dial_fmt = bytearray(64)
    descriptors: list[CompiledDescriptor] = []
    ext_slots: list[CompiledExtSlot] = []
    view_metas: list[CompiledViewMeta] = []
    intermediate_cache: dict[tuple[str, float], int] = {}

    def add_patch(va: int, val_u32: int) -> None:
        if not is_whitelisted_ram_va(va):
            raise MfdConfigError(f"Internal error: patch VA {va:#010x} outside whitelist")
        ram_patches[va] = val_u32 & 0xFFFFFFFF

    def _comp_input_mult(comp: ComputedSpec) -> float:
        if comp.op_code in (COMP_OP_BIT_OR, COMP_OP_FALLBACK_OR):
            return 1.0
        if comp.op_code == COMP_OP_DV_DT:
            return 100.0
        return 1000.0

    def _spec_eng_bounds(spec_name: str) -> tuple[float, float]:
        sp = signals[spec_name] if spec_name in signals else computeds[spec_name]
        return sp.valid_min, sp.valid_max

    def _emit_intermediate(spec_name: str, out_mult: float, timeout_ticks: int) -> int:
        key = (spec_name, out_mult)
        if key in intermediate_cache:
            return intermediate_cache[key]
        if spec_name in signals:
            s = signals[spec_name]
            dflags = DESC_FLAG_NO_PUBLISH | DESC_FLAG_TIMEOUT_DISABLE | DESC_FLAG_INVALID_HOLD
            if s.is_signed:
                dflags |= DESC_FLAG_SIGNED
            if s.big_endian:
                dflags |= DESC_FLAG_BIG_ENDIAN
            res_u32 = 0
            if s.lookup:
                dflags |= DESC_FLAG_LOOKUP_MAP
                res_u32 = str_alloc.alloc_lut(s.lookup, s.lookup_default)
                r_min = 0
                r_max = max(max(s.lookup), s.lookup_default, 1)
            else:
                r_min = -(1 << (s.bit_length - 1)) if s.is_signed else 0
                r_max = (1 << (s.bit_length - 1)) - 1 if s.is_signed else (1 << s.bit_length) - 1
            eff_scale = s.scale * out_mult
            eff_offset = s.offset * out_mult
            off_i = int(round(eff_offset))
            sc_fp, rsh = choose_fixed_point_scale(eff_scale, r_min, r_max, offset_out=off_i)
            v_lo = int(math.floor(min(s.valid_min, s.valid_max) * out_mult))
            v_hi = int(math.ceil(max(s.valid_min, s.valid_max) * out_mult))
            idx = len(descriptors)
            descriptors.append(
                CompiledDescriptor(
                    can_id=s.can_id,
                    can_id_idx=can_id_index[s.can_id],
                    start_byte=s.start_byte,
                    start_bit=s.start_bit,
                    bit_length=s.bit_length,
                    flags=dflags,
                    target_ext_id=0,
                    slot_kind=0,
                    rshift=rsh,
                    ring_idx=0,
                    timeout_ticks=timeout_ticks,
                    scale_fp=sc_fp,
                    offset_out=off_i,
                    valid_min=v_lo,
                    valid_max=v_hi,
                    clamp_min=v_lo,
                    clamp_max=v_hi,
                    reserved=res_u32,
                )
            )
            intermediate_cache[key] = idx
            return idx

        comp = computeds[spec_name]
        in_mult = _comp_input_mult(comp)
        src_indices = [_emit_intermediate(dep, in_mult, timeout_ticks) for dep in comp.sources]
        src_a = src_indices[0]
        src_b = src_indices[1] if len(src_indices) > 1 else 0
        period_ticks = (comp.period_ms + 9) // 10 if comp.op_code == COMP_OP_DV_DT else 0
        dflags = DESC_FLAG_COMPUTED | DESC_FLAG_NO_PUBLISH | DESC_FLAG_TIMEOUT_DISABLE
        res_u32 = 0
        if comp.lookup:
            dflags |= DESC_FLAG_LOOKUP_MAP
            res_u32 = str_alloc.alloc_lut(comp.lookup, comp.lookup_default)
            c_raw_min = 0
            c_raw_max = max(max(comp.lookup), comp.lookup_default, 1)
            eff_scale = comp.scale * out_mult
        elif comp.op_code == COMP_OP_DV_DT:
            period_s = period_ticks * 0.01
            eff_scale = (comp.scale / (period_s * in_mult)) * out_mult
            slo, shi = _spec_eng_bounds(comp.sources[0])
            span = max(abs(shi - slo), 1.0) * in_mult
            c_raw_max = min(int(math.ceil(span)), 10_000_000)
            c_raw_min = -c_raw_max
        else:
            eff_scale = (comp.scale / in_mult) * out_mult
            bounds = [_spec_eng_bounds(dep) for dep in comp.sources]
            max_abs = max(max(abs(lo), abs(hi)) for lo, hi in bounds) * in_mult * 2.0
            c_raw_max = max(min(int(math.ceil(max_abs)), 100_000_000), 1)
            c_raw_min = -c_raw_max
        off_i = int(round(comp.offset * out_mult))
        sc_fp, rsh = choose_fixed_point_scale(eff_scale, c_raw_min, c_raw_max, offset_out=off_i)
        v_lo = int(math.floor(min(comp.valid_min, comp.valid_max) * out_mult))
        v_hi = int(math.ceil(max(comp.valid_min, comp.valid_max) * out_mult))
        idx = len(descriptors)
        descriptors.append(
            CompiledDescriptor(
                can_id=0,
                can_id_idx=comp.op_code,
                start_byte=src_a,
                start_bit=src_b,
                bit_length=period_ticks,
                flags=dflags,
                target_ext_id=0,
                slot_kind=0,
                rshift=rsh,
                ring_idx=0,
                timeout_ticks=timeout_ticks,
                scale_fp=sc_fp,
                offset_out=off_i,
                valid_min=v_lo,
                valid_max=v_hi,
                clamp_min=v_lo,
                clamp_max=v_hi,
                reserved=res_u32,
            )
        )
        intermediate_cache[key] = idx
        return idx

    for meta, cfg, spec in resolved_slots:
        if meta.name in UNSUPPORTED_SCALAR_SLOTS or (
            meta.name == "gear"
            and not (
                isinstance(spec, ComputedSpec)
                and spec.op_code in (COMP_OP_BIT_OR, COMP_OP_FALLBACK_OR)
            )
        ):
            raise MfdConfigError(
                f"Slot {meta.name!r} (ext {meta.ext_id}) expects a multi-field packed bitmask "
                f"in stock APP.BIN and cannot accept a plain scalar signal directly"
            )
        timeout_ms = int(cfg.get("timeout_ms", default_timeout_ms))
        if timeout_ms < 10 or timeout_ms > 655350:
            raise MfdConfigError(
                f"Slot {meta.name}: timeout_ms must be in 10..655350 ms, got {timeout_ms}"
            )
        timeout_ticks = (timeout_ms + 9) // 10
        timeout_strategy = str(cfg.get("timeout_strategy", "disable_route"))
        if timeout_strategy not in ("disable_route", "hold_last"):
            raise MfdConfigError(
                f"Slot {meta.name}: unknown timeout_strategy {timeout_strategy!r} "
                f"(valid: 'disable_route', 'hold_last')"
            )
        invalid_strategy = str(cfg.get("invalid_strategy", "hold_last"))
        if invalid_strategy not in ("hold_last", "disable_route"):
            raise MfdConfigError(
                f"Slot {meta.name}: unknown invalid_strategy {invalid_strategy!r} "
                f"(valid: 'hold_last', 'disable_route')"
            )

        is_computed = isinstance(spec, ComputedSpec)
        dflags = 0
        reserved_u32 = 0
        if is_computed:
            dflags |= DESC_FLAG_COMPUTED
            in_mult = _comp_input_mult(spec)
            src_indices = [_emit_intermediate(dep, in_mult, timeout_ticks) for dep in spec.sources]
            desc_can_id = 0
            desc_can_id_idx = spec.op_code
            desc_start_byte = src_indices[0]
            desc_start_bit = src_indices[1] if len(src_indices) > 1 else 0
            desc_bit_length = (spec.period_ms + 9) // 10 if spec.op_code == COMP_OP_DV_DT else 0
            if spec.lookup:
                dflags |= DESC_FLAG_LOOKUP_MAP
                reserved_u32 = str_alloc.alloc_lut(spec.lookup, spec.lookup_default)
                raw_min = 0
                raw_max = max(max(spec.lookup), spec.lookup_default, 1)
                sig_scale = spec.scale
            elif spec.op_code == COMP_OP_DV_DT:
                period_s = desc_bit_length * 0.01
                sig_scale = spec.scale / (period_s * in_mult)
                slo, shi = _spec_eng_bounds(spec.sources[0])
                span = max(abs(shi - slo), 1.0) * in_mult
                raw_max = min(int(math.ceil(span)), 10_000_000)
                raw_min = -raw_max
            else:
                sig_scale = spec.scale / in_mult
                bounds = [_spec_eng_bounds(dep) for dep in spec.sources]
                max_abs = max(max(abs(lo), abs(hi)) for lo, hi in bounds) * in_mult * 2.0
                raw_max = max(min(int(math.ceil(max_abs)), 100_000_000), 1)
                raw_min = -raw_max
            sig_offset = spec.offset
            sig_valid_min = spec.valid_min
            sig_valid_max = spec.valid_max
            sig_unit = spec.unit
        else:
            if spec.is_signed:
                dflags |= DESC_FLAG_SIGNED
            if spec.big_endian:
                dflags |= DESC_FLAG_BIG_ENDIAN
            desc_can_id = spec.can_id
            desc_can_id_idx = can_id_index[spec.can_id]
            desc_start_byte = spec.start_byte
            desc_start_bit = spec.start_bit
            desc_bit_length = spec.bit_length
            if spec.lookup:
                dflags |= DESC_FLAG_LOOKUP_MAP
                reserved_u32 = str_alloc.alloc_lut(spec.lookup, spec.lookup_default)
                raw_min = 0
                raw_max = max(max(spec.lookup), spec.lookup_default, 1)
            else:
                raw_min = -(1 << (spec.bit_length - 1)) if spec.is_signed else 0
                raw_max = (1 << (spec.bit_length - 1)) - 1 if spec.is_signed else (1 << spec.bit_length) - 1
            sig_scale = spec.scale
            sig_offset = spec.offset
            sig_valid_min = spec.valid_min
            sig_valid_max = spec.valid_max
            sig_unit = spec.unit

        if timeout_strategy == "disable_route":
            dflags |= DESC_FLAG_TIMEOUT_DISABLE
        if invalid_strategy == "hold_last":
            dflags |= DESC_FLAG_INVALID_HOLD

        # Proxy namespace matching SignalSpec attributes used below
        sig = type(
            "_EffSig",
            (),
            {
                "scale": sig_scale,
                "offset": sig_offset,
                "valid_min": sig_valid_min,
                "valid_max": sig_valid_max,
                "unit": sig_unit,
            },
        )()

        # Custom title & picker descriptions
        title_str = cfg.get("title")
        title_sid: int | None = str_alloc.intern(str(title_str)) if title_str else None
        picker_desc = cfg.get("picker_desc")
        if picker_desc:
            desc_sid = str_alloc.intern(str(picker_desc))
        elif title_sid is not None:
            desc_sid = title_sid
        else:
            desc_sid = None

        if title_sid is not None and meta.internal_id in SHORT_TITLE_INDEX_BY_INTERNAL:
            st_idx = SHORT_TITLE_INDEX_BY_INTERNAL[meta.internal_id]
            add_patch(SHORT_TITLE_TABLE_VA + st_idx * 12 + 4, title_sid)
        if desc_sid is not None:
            if (not (flags & FLAG_UNLOCK_BIG_PICKER)) and meta.internal_id in BIG_PICKER_INDEX_BY_INTERNAL:
                bp_idx = BIG_PICKER_INDEX_BY_INTERNAL[meta.internal_id]
                add_patch(BIG_PICKER_TABLE_VA + bp_idx * 20 + 8, desc_sid)
            if meta.internal_id in SMALL_PICKER_INDEX_BY_INTERNAL:
                sp_idx = SMALL_PICKER_INDEX_BY_INTERNAL[meta.internal_id]
                add_patch(SMALL_PICKER_TABLE_VA + sp_idx * 20 + 8, desc_sid)

        if meta.slot_kind == SLOT_KIND_GFORCE_RING_F32:
            # Map [graph_min, graph_max] -> [0.0, 1.5] (unipolar) or [-1.5, +1.5] (bipolar) in Q16!
            g_min = float(cfg.get("graph_min", sig.valid_min))
            g_max = float(cfg.get("graph_max", sig.valid_max))
            if g_max <= g_min:
                raise MfdConfigError(f"Slot {meta.name}: graph_max must exceed graph_min")
            if meta.graph_bipolar:
                y_lo, y_hi = -1.5, 1.5
            else:
                y_lo, y_hi = 0.0, 1.5
            span_ratio = (y_hi - y_lo) / (g_max - g_min)
            # Output Q16 = ((raw * sig.scale + sig.offset - g_min) * span_ratio + y_lo) * 65536
            q16_scale = sig.scale * span_ratio * 65536.0
            q16_offset = ((sig.offset - g_min) * span_ratio + y_lo) * 65536.0
            offset_out = int(round(q16_offset))
            scale_fp, rshift = choose_fixed_point_scale(
                q16_scale, raw_min, raw_max, offset_out=offset_out
            )
            # Validity bounds in Q16 output domain
            v_lo_f = ((sig.valid_min - g_min) * span_ratio + y_lo) * 65536.0
            v_hi_f = ((sig.valid_max - g_min) * span_ratio + y_lo) * 65536.0
            valid_min_i = max(-0x7FFFFFFF, int(math.floor(min(v_lo_f, v_hi_f))))
            valid_max_i = min(0x7FFFFFFF, int(math.ceil(max(v_lo_f, v_hi_f))))
            clamp_min_i = int(round(y_lo * 65536.0))
            clamp_max_i = int(round(y_hi * 65536.0))

            if title_sid is not None and meta.internal_id in SPECIAL_CANVAS_TITLE_VAS:
                for va in SPECIAL_CANVAS_TITLE_VAS[meta.internal_id]:
                    add_patch(va, title_sid)

            gticks = cfg.get("graph_ticks")
            if gticks:
                def _fmt_axis(val: float) -> str:
                    r_int = round(val)
                    if abs(val - r_int) < 0.05:
                        return str(int(r_int))
                    return f"{val:.1f}"

                # 3 verified X2J92044 G-scale auto-zoom modes (FUN_091f5bcc / 091f6e04 / 091fe1a0):
                #   index 0 = 0.5G (1/3x), index 1 = 1.0G (2/3x), index 2 = 1.5G (1.0x full scale)
                g_zoom_factors = (0.5 / 1.5, 1.0 / 1.5, 1.0)
                if meta.internal_id in UNIPOLAR_GRAPH_AXIS_VAS:
                    if len(gticks) not in (2, 3):
                        raise MfdConfigError(f"Slot {meta.name}: unipolar graph_ticks expects 2 or 3 labels")
                    lo_sid = str_alloc.intern(str(gticks[0]))
                    hi_full_sid = str_alloc.intern(str(gticks[-1]))
                    span = g_max - g_min
                    for z_idx, (va_lo, va_hi) in enumerate(UNIPOLAR_GRAPH_AXIS_VAS[meta.internal_id]):
                        hi_sid = (
                            hi_full_sid
                            if z_idx == 2
                            else str_alloc.intern(_fmt_axis(g_min + span * g_zoom_factors[z_idx]))
                        )
                        add_patch(va_lo, lo_sid)
                        add_patch(va_hi, hi_sid)
                    for va_big, g_pos in BIG_UNIPOLAR_GRAPH_AXIS_VAS.get(meta.internal_id, ()):
                        if g_pos == 0.0:
                            add_patch(va_big, lo_sid)
                        elif g_pos == 1.5:
                            add_patch(va_big, hi_full_sid)
                        else:
                            add_patch(va_big, str_alloc.intern(_fmt_axis(g_min + span * (g_pos / 1.5))))
                elif meta.internal_id in BIPOLAR_GRAPH_AXIS_VAS:
                    if len(gticks) != 3:
                        raise MfdConfigError(f"Slot {meta.name}: bipolar graph_ticks expects 3 labels [low, mid, high]")
                    mid_val = 0.5 * (g_min + g_max)
                    half_span = 0.5 * (g_max - g_min)
                    lo_full_sid = str_alloc.intern(str(gticks[0]))
                    mid_sid = str_alloc.intern(str(gticks[1]))
                    hi_full_sid = str_alloc.intern(str(gticks[2]))
                    for z_idx, (va_mid, va_neg, va_pos) in enumerate(BIPOLAR_GRAPH_AXIS_VAS[meta.internal_id]):
                        if z_idx == 2:
                            lo_sid, hi_sid = lo_full_sid, hi_full_sid
                        else:
                            lo_sid = str_alloc.intern(_fmt_axis(mid_val - half_span * g_zoom_factors[z_idx]))
                            hi_sid = str_alloc.intern(_fmt_axis(mid_val + half_span * g_zoom_factors[z_idx]))
                        add_patch(va_mid, mid_sid)
                        add_patch(va_neg, lo_sid)
                        add_patch(va_pos, hi_sid)
                    for va_big, g_pos in BIG_BIPOLAR_GRAPH_AXIS_VAS.get(meta.internal_id, ()):
                        if g_pos == 0.0:
                            add_patch(va_big, mid_sid)
                        elif g_pos == -1.5:
                            add_patch(va_big, lo_full_sid)
                        elif g_pos == 1.5:
                            add_patch(va_big, hi_full_sid)
                        else:
                            add_patch(va_big, str_alloc.intern(_fmt_axis(mid_val + half_span * (g_pos / 1.5))))

        else:
            # Scalar / packed / dial slot
            fmt_name = str(cfg.get("digital_format", "default")).lower()
            if fmt_name not in DIAL_FMT_NAMES:
                raise MfdConfigError(
                    f"Slot {meta.name}: unknown digital_format {fmt_name!r}; "
                    f"valid: {sorted(DIAL_FMT_NAMES)}"
                )
            fmt_code = DIAL_FMT_NAMES[fmt_name]
            if meta.is_dial:
                dial_fmt[meta.internal_id] = (
                    DIAL_FMT_INT
                    if (meta.internal_id >= EXT_SLOT_MIN_ID and fmt_code == DIAL_FMT_STOCK_DEFAULT)
                    else fmt_code
                )
                mult = DIAL_FMT_MULTIPLIER[fmt_code]
            elif meta.ext_id == 9:
                # Speed renderer 0x091f591c unpacks unsigned 18-bit centi-units (/ 100)
                if sig.valid_min < 0.0:
                    raise MfdConfigError(
                        f"Slot {meta.name}: speed renderer requires non-negative valid_min, got {sig.valid_min}"
                    )
                mult = 100.0
            else:
                mult = 1.0

            if meta.ext_id == 11 and ("bar_min" in cfg or "bar_max" in cfg):
                # Map [bar_min, bar_max] -> [0, 50] stock Front Torque bar span
                bar_min = float(cfg.get("bar_min", sig.valid_min))
                bar_max = float(cfg.get("bar_max", sig.valid_max))
                if bar_max <= bar_min:
                    raise MfdConfigError(f"Slot {meta.name}: bar_max must exceed bar_min")
                bar_ratio = 50.0 / (bar_max - bar_min)
                eff_scale = sig.scale * bar_ratio
                eff_offset = (sig.offset - bar_min) * bar_ratio
                offset_out = int(round(eff_offset))
                scale_fp, rshift = choose_fixed_point_scale(
                    eff_scale, raw_min, raw_max, offset_out=offset_out
                )
                v_lo = (sig.valid_min - bar_min) * bar_ratio
                v_hi = (sig.valid_max - bar_min) * bar_ratio
                valid_min_i = int(math.floor(min(v_lo, v_hi)))
                valid_max_i = int(math.ceil(max(v_lo, v_hi)))
                clamp_min_i = 0
                clamp_max_i = 50
            else:
                eff_scale = sig.scale * mult
                eff_offset = sig.offset * mult
                offset_out = int(round(eff_offset))
                scale_fp, rshift = choose_fixed_point_scale(
                    eff_scale, raw_min, raw_max, offset_out=offset_out
                )
                v_lo = sig.valid_min * mult
                v_hi = sig.valid_max * mult
                valid_min_i = int(math.floor(min(v_lo, v_hi)))
                valid_max_i = int(math.ceil(max(v_lo, v_hi)))
                clamp_min_i = valid_min_i
                clamp_max_i = valid_max_i

            if meta.is_dial and meta.internal_id >= EXT_SLOT_MIN_ID:
                # Stage 2 extended custom dial slot (content_id 34..63)
                if fmt_code == DIAL_FMT_STOCK_DEFAULT:
                    dial_fmt[meta.internal_id] = DIAL_FMT_INT
                scale_min = float(cfg.get("scale_min", sig.valid_min)) * mult
                scale_max = float(cfg.get("scale_max", sig.valid_max)) * mult
                if scale_max <= scale_min:
                    raise MfdConfigError(
                        f"Slot {meta.name}: scale_max must exceed scale_min"
                    )
                warn_low = (
                    float(cfg["warn_low"]) * mult if "warn_low" in cfg else scale_min
                )
                warn_high = (
                    float(cfg["warn_high"]) * mult if "warn_high" in cfg else scale_max
                )
                clip_min = float(
                    math.floor(float(cfg.get("clip_min", sig.valid_min)) * mult)
                )
                clip_max = float(
                    math.ceil(float(cfg.get("clip_max", sig.valid_max)) * mult)
                )
                if clip_max < clip_min:
                    raise MfdConfigError(
                        f"Slot {meta.name}: clip_max must be >= clip_min"
                    )
                scale_tuple = (
                    float(meta.internal_id),
                    scale_min,
                    scale_max,
                    warn_low,
                    warn_high,
                    warn_low,
                    warn_high,
                    clip_min,
                    clip_max,
                )
                sub = int(cfg.get("layout_subtype", 0))
                if not (0 <= sub <= 5):
                    raise MfdConfigError(f"Slot {meta.name}: layout_subtype must be 0..5")
                ticks_raw = cfg.get("ticks")
                if ticks_raw is None:
                    # Auto-generate 5 clean evenly spaced ticks from scale_min..scale_max (unscaled)
                    lo_u = float(cfg.get("scale_min", sig.valid_min))
                    hi_u = float(cfg.get("scale_max", sig.valid_max))
                    ticks = [
                        f"{lo_u + (hi_u - lo_u) * k / 4.0:g}" for k in range(5)
                    ]
                else:
                    ticks = [str(t) for t in ticks_raw]
                if len(ticks) not in TICK_INDEX_PATTERNS:
                    raise MfdConfigError(
                        f"Slot {meta.name}: ticks must have 2..7 entries, got {len(ticks)}"
                    )
                tick_words = [0xFFFFFFFF] * 7
                for pos_idx, label in zip(TICK_INDEX_PATTERNS[len(ticks)], ticks):
                    tick_words[pos_idx] = str_alloc.intern(label)
                ext_title_sid = (
                    title_sid
                    if title_sid is not None
                    else str_alloc.intern(meta.name.upper()[:16])
                )
                unit_val = str(cfg.get("unit", sig.unit))
                unit_sid = str_alloc.intern(unit_val) if unit_val else 0xFFFFFFFF
                unit2_val = str(cfg.get("unit2", ""))
                unit2_sid = str_alloc.intern(unit2_val) if unit2_val else 0xFFFFFFFF
                picker_str = cfg.get("picker_title") or cfg.get("picker_desc")
                picker_sid = (
                    str_alloc.intern(str(picker_str))
                    if picker_str
                    else ext_title_sid
                )
                short_str = cfg.get("short_title")
                short_sid = (
                    str_alloc.intern(str(short_str))
                    if short_str
                    else picker_sid
                )
                sflags = 0
                if bool(cfg.get("show_in_big_picker", True)):
                    sflags |= EXT_SLOT_FLAG_BIG_PICKER
                if bool(cfg.get("show_in_small_picker", True)):
                    sflags |= EXT_SLOT_FLAG_SMALL_PICKER
                res_tuple = (
                    meta.internal_id,
                    sub,
                    *tick_words,
                    ext_title_sid,
                    unit_sid,
                    unit2_sid,
                )
                ext_slots.append(
                    CompiledExtSlot(
                        name=meta.name,
                        content_id=meta.internal_id,
                        picker_str_id=picker_sid,
                        short_str_id=short_sid,
                        slot_flags=sflags,
                        scale=scale_tuple,
                        res=res_tuple,
                    )
                )
            elif meta.is_dial:
                has_custom_scale = mult != 1.0 or any(
                    k in cfg
                    for k in (
                        "scale_min",
                        "scale_max",
                        "warn_low",
                        "warn_high",
                        "clip_min",
                        "clip_max",
                    )
                )
                if has_custom_scale:
                    scale_min = float(cfg.get("scale_min", sig.valid_min)) * mult
                    scale_max = float(cfg.get("scale_max", sig.valid_max)) * mult
                    if scale_max <= scale_min:
                        raise MfdConfigError(
                            f"Slot {meta.name}: scale_max must exceed scale_min"
                        )
                    warn_low = (
                        float(cfg["warn_low"]) * mult if "warn_low" in cfg else scale_min
                    )
                    warn_high = (
                        float(cfg["warn_high"]) * mult if "warn_high" in cfg else scale_max
                    )
                    clip_min = float(
                        math.floor(float(cfg.get("clip_min", sig.valid_min)) * mult)
                    )
                    clip_max = float(
                        math.ceil(float(cfg.get("clip_max", sig.valid_max)) * mult)
                    )
                    if clip_max < clip_min:
                        raise MfdConfigError(
                            f"Slot {meta.name}: clip_max must be >= clip_min"
                        )

                    scale_words = [
                        f32_to_u32(scale_min),
                        f32_to_u32(scale_max),
                        f32_to_u32(warn_low),
                        f32_to_u32(warn_high),
                        f32_to_u32(warn_low),
                        f32_to_u32(warn_high),
                        f32_to_u32(clip_min),
                        f32_to_u32(clip_max),
                    ]
                    # Word 0 in 0x0a172dd0 is already float(internal_id) in stock APP.BIN
                    active_scale_va = ACTIVE_SCALES_BASE_VA + meta.internal_id * 0x24 + 4
                    for wi, word in enumerate(scale_words):
                        add_patch(active_scale_va + wi * 4, word)

                # Active resource record in 0x0a173274 (12 x u32)
                if meta.internal_id in ACTIVE_RESOURCE_INDEX_BY_INTERNAL:
                    res_idx = ACTIVE_RESOURCE_INDEX_BY_INTERNAL[meta.internal_id]
                    res_va = ACTIVE_RESOURCES_BASE_VA + res_idx * 0x30
                    res_updates: dict[int, int] = {}
                    if "layout_subtype" in cfg:
                        sub = int(cfg["layout_subtype"])
                        if not (0 <= sub <= 5):
                            raise MfdConfigError(f"Slot {meta.name}: layout_subtype must be 0..5")
                        res_updates[1] = sub
                    if "ticks" in cfg:
                        ticks = [str(t) for t in cfg["ticks"]]
                        if len(ticks) not in TICK_INDEX_PATTERNS:
                            raise MfdConfigError(
                                f"Slot {meta.name}: ticks must have 2..7 entries, got {len(ticks)}"
                            )
                        tick_words = [0xFFFFFFFF] * 7
                        for pos_idx, label in zip(TICK_INDEX_PATTERNS[len(ticks)], ticks):
                            tick_words[pos_idx] = str_alloc.intern(label)
                        for ti, tw in enumerate(tick_words):
                            res_updates[2 + ti] = tw
                    if title_sid is not None:
                        res_updates[9] = title_sid
                    if "unit" in cfg:
                        unit_val = str(cfg["unit"])
                        res_updates[10] = (
                            str_alloc.intern(unit_val) if unit_val else 0xFFFFFFFF
                        )
                        res_updates[11] = 0xFFFFFFFF

                    for field_idx, word in res_updates.items():
                        add_patch(res_va + field_idx * 4, word)
            else:
                # Special non-dial widgets (Speed, Torque, Steering)
                if title_sid is not None and meta.internal_id in SPECIAL_CANVAS_TITLE_VAS:
                    for va in SPECIAL_CANVAS_TITLE_VAS[meta.internal_id]:
                        add_patch(va, title_sid)
                if meta.ext_id == 9 and "unit" in cfg:
                    add_patch(SPEED_UNIT_VA, str_alloc.intern(str(cfg["unit"])))
                if meta.ext_id == 11:
                    if "left_label" in cfg:
                        add_patch(TORQUE_LEFT_LABEL_VA, str_alloc.intern(str(cfg["left_label"])))
                    if "right_label" in cfg:
                        add_patch(TORQUE_RIGHT_LABEL_VA, str_alloc.intern(str(cfg["right_label"])))
                # Allow Speed (8) to also have native Dial scales/resources
                if meta.internal_id == 8 and ("scale_min" in cfg and "scale_max" in cfg):
                    s_min = float(cfg["scale_min"])
                    s_max = float(cfg["scale_max"])
                    w_lo = float(cfg["warn_low"]) if "warn_low" in cfg else s_min
                    w_hi = float(cfg["warn_high"]) if "warn_high" in cfg else s_max
                    scale_t = (
                        float(meta.internal_id),
                        s_min, s_max, w_lo, w_hi, w_lo, w_hi, s_min, s_max,
                    )
                    ticks_raw = cfg.get("ticks")
                    if ticks_raw is None:
                        lo_u, hi_u = float(cfg["scale_min"]), float(cfg["scale_max"])
                        ticks = [f"{lo_u + (hi_u - lo_u) * k / 4.0:g}" for k in range(5)]
                    else:
                        ticks = [str(t) for t in ticks_raw]
                    tick_words = [0xFFFFFFFF] * 7
                    for pos_idx, label in zip(TICK_INDEX_PATTERNS[len(ticks)], ticks):
                        tick_words[pos_idx] = str_alloc.intern(label)
                    d_title = str(cfg.get("title", meta.name.upper()))
                    d_unit = str(cfg.get("unit", sig.unit))
                    d_title_sid = str_alloc.intern(d_title)
                    d_unit_sid = str_alloc.intern(d_unit) if d_unit else 0xFFFFFFFF
                    ext_slots.append(
                        CompiledExtSlot(
                            name=meta.name,
                            content_id=meta.internal_id,
                            picker_str_id=d_title_sid,
                            short_str_id=d_title_sid,
                            slot_flags=0,  # Dial scale/res only; do not duplicate in legacy Stage 2 picker
                            scale=scale_t,
                            res=(
                                meta.internal_id,
                                int(cfg.get("layout_subtype", 0)),
                                *tick_words,
                                d_title_sid,
                                d_unit_sid,
                                0xFFFFFFFF,
                            ),
                        )
                    )

        # Build universal Phase B MfdViewMeta for every non-fuel-eco displayable slot
        if not ((flags & FLAG_STRIP_FUEL_ECO) and meta.internal_id in (11, 13, 14, 23)):
            vm_flags = 0
            vm_fmt = dial_fmt[meta.internal_id]
            if meta.slot_kind == SLOT_KIND_GFORCE_RING_F32:
                vm_flags |= VM_FLAG_GRAPH_F32_PTR
                vm_fmt = DIAL_FMT_DEC2
                vm_mult = 100.0
                lo_disp = float(cfg.get("graph_min", -1.5 if meta.graph_bipolar else 0.0))
                hi_disp = float(cfg.get("graph_max", 1.5))
                vm_min = int(round(lo_disp * vm_mult))
                vm_max = int(round(hi_disp * vm_mult))
                vm_caps = CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_SPECIAL | CAP_TORQUE_BAR
            elif meta.internal_id == 8:  # Speed (centi-km/h)
                vm_flags |= VM_FLAG_SPEED_CENTI
                vm_fmt = DIAL_FMT_SPEED
                dial_fmt[meta.internal_id] = DIAL_FMT_SPEED
                vm_mult = 1.0
                lo_disp = float(cfg.get("scale_min", 0.0))
                hi_disp = float(cfg.get("scale_max", 300.0))
                vm_min = int(round(lo_disp))
                vm_max = int(round(hi_disp))
                vm_caps = CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_SPECIAL | CAP_TORQUE_BAR
                if "scale_min" in cfg and "scale_max" in cfg:
                    vm_caps |= CAP_DIAL
            elif meta.internal_id == 20:  # Gear
                vm_fmt = DIAL_FMT_GEAR
                dial_fmt[meta.internal_id] = DIAL_FMT_GEAR
                vm_mult = 1.0
                lo_disp, hi_disp = 0.0, 9.0
                vm_min, vm_max = 0, 9
                vm_caps = CAP_NUMERIC | CAP_SPECIAL
            elif meta.internal_id == 21:  # Steering
                vm_fmt = DIAL_FMT_SIGNED_INT
                vm_mult = 1.0
                lo_disp = float(cfg.get("scale_min", -540.0))
                hi_disp = float(cfg.get("scale_max", 540.0))
                vm_min = int(round(lo_disp))
                vm_max = int(round(hi_disp))
                vm_caps = CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_SPECIAL | CAP_TORQUE_BAR
            elif meta.internal_id == 10:  # F-R Torque bar (INPUT[10] scaled to [0..50] for stock bar)
                vm_fmt = DIAL_FMT_INT
                vm_mult = 1.0
                lo_disp, hi_disp = 0.0, 50.0
                vm_min, vm_max = 0, 50
                vm_caps = CAP_SPECIAL
            else:
                if vm_fmt in (DIAL_FMT_STOCK_DEFAULT, DIAL_FMT_NONE):
                    vm_fmt = DIAL_FMT_INT
                vm_mult = DIAL_FMT_MULTIPLIER.get(vm_fmt, 1.0)
                lo_disp = float(cfg.get("scale_min", cfg.get("bar_min", sig.valid_min)))
                hi_disp = float(cfg.get("scale_max", cfg.get("bar_max", sig.valid_max)))
                vm_min = int(round(lo_disp * vm_mult))
                vm_max = int(round(hi_disp * vm_mult))
                vm_caps = CAP_DIAL | CAP_NUMERIC | CAP_ECO_BAR | CAP_GRAPH | CAP_TORQUE_BAR
            if vm_max <= vm_min:
                vm_max = vm_min + 1
            if "warn_low" in cfg:
                vm_flags |= VM_FLAG_WARN_LOW
                vm_wlo = int(round(float(cfg["warn_low"]) * vm_mult))
            else:
                vm_wlo = -0x7FFFFFFF
            if "warn_high" in cfg:
                vm_flags |= VM_FLAG_WARN_HIGH
                vm_whi = int(round(float(cfg["warn_high"]) * vm_mult))
            else:
                vm_whi = 0x7FFFFFFF
            vm_title = str(cfg.get("title", meta.name.replace("_", " ").upper()[:16]))
            vm_unit = str(cfg.get("unit", sig.unit))
            vm_picker = str(cfg.get("picker_title") or cfg.get("picker_desc") or vm_title)
            ticks_cfg = cfg.get("ticks")
            if isinstance(ticks_cfg, list) and len(ticks_cfg) >= 2:
                min_lbl = str(ticks_cfg[0])
                mid_lbl = str(ticks_cfg[len(ticks_cfg) // 2])
                max_lbl = str(ticks_cfg[-1])
            elif "left_label" in cfg or "right_label" in cfg:
                min_lbl = str(cfg.get("left_label", f"{lo_disp:g}"))
                mid_lbl = f"{(lo_disp + hi_disp) / 2.0:g}"
                max_lbl = str(cfg.get("right_label", f"{hi_disp:g}"))
            else:
                min_lbl = f"{lo_disp:g}"
                mid_lbl = f"{(lo_disp + hi_disp) / 2.0:g}"
                max_lbl = f"{hi_disp:g}"
            view_metas.append(
                CompiledViewMeta(
                    name=meta.name,
                    content_id=meta.internal_id,
                    fmt=vm_fmt,
                    capabilities=vm_caps,
                    flags=vm_flags,
                    title_sid=str_alloc.intern(vm_title),
                    unit_sid=str_alloc.intern(vm_unit) if vm_unit else 0,
                    min_val=vm_min,
                    max_val=vm_max,
                    warn_low=vm_wlo,
                    warn_high=vm_whi,
                    picker_sid=str_alloc.intern(vm_picker),
                    min_sid=str_alloc.intern(min_lbl),
                    mid_sid=str_alloc.intern(mid_lbl),
                    max_sid=str_alloc.intern(max_lbl),
                )
            )

        descriptors.append(
            CompiledDescriptor(
                can_id=desc_can_id,
                can_id_idx=desc_can_id_idx,
                start_byte=desc_start_byte,
                start_bit=desc_start_bit,
                bit_length=desc_bit_length,
                flags=dflags,
                target_ext_id=meta.ext_id,
                slot_kind=meta.slot_kind,
                rshift=rshift,
                ring_idx=meta.ring_idx,
                timeout_ticks=timeout_ticks,
                scale_fp=scale_fp,
                offset_out=offset_out,
                valid_min=valid_min_i,
                valid_max=valid_max_i,
                clamp_min=clamp_min_i,
                clamp_max=clamp_max_i,
                reserved=reserved_u32,
            )
        )

    # Ensure stock native widgets used on default pages (Accel Pedal cid=9, Steering cid=21)
    # remain re-selectable in the Phase B Picker even when not overridden in [slot.*].
    vm_cids_present = {vm.content_id for vm in view_metas}
    if 9 not in vm_cids_present:
        view_metas.append(
            CompiledViewMeta(
                name="accel",
                content_id=9,
                fmt=DIAL_FMT_INT,
                capabilities=CAP_DIAL,
                flags=0,
                title_sid=str_alloc.intern("ACCEL"),
                unit_sid=str_alloc.intern("%"),
                min_val=0,
                max_val=100,
                warn_low=-0x7FFFFFFF,
                warn_high=0x7FFFFFFF,
                picker_sid=str_alloc.intern("Accel Pedal"),
                min_sid=str_alloc.intern("0"),
                mid_sid=str_alloc.intern("50"),
                max_sid=str_alloc.intern("100"),
            )
        )
    if 21 not in vm_cids_present:
        view_metas.append(
            CompiledViewMeta(
                name="steering",
                content_id=21,
                fmt=DIAL_FMT_SIGNED_INT,
                capabilities=CAP_SPECIAL,
                flags=0,
                title_sid=str_alloc.intern("STEERING"),
                unit_sid=str_alloc.intern("deg"),
                min_val=-540,
                max_val=540,
                warn_low=-0x7FFFFFFF,
                warn_high=0x7FFFFFFF,
                picker_sid=str_alloc.intern("Steering"),
                min_sid=str_alloc.intern("-540"),
                mid_sid=str_alloc.intern("0"),
                max_sid=str_alloc.intern("540"),
            )
        )

    # Optional default Custom 1..4 scene layouts (4 x 7 internal_ids -> 0x0c821dfc)
    custom_scenes = raw_doc.get("custom_scenes")
    if isinstance(custom_scenes, dict):
        flags |= FLAG_APPLY_DEFAULT_SCENES
        for scene_num in range(1, 5):
            key = f"custom_{scene_num}"
            if key not in custom_scenes:
                continue
            entries = custom_scenes[key]
            if not isinstance(entries, list) or len(entries) != 7:
                raise MfdConfigError(f"custom_scenes.{key} must have exactly 7 slot names/IDs")
            for p_idx, item in enumerate(entries):
                if isinstance(item, int):
                    int_id = item
                elif str(item) in ("none", "empty"):
                    int_id = 1
                elif str(item) in SLOT_CATALOG:
                    int_id = SLOT_CATALOG[str(item)].internal_id
                elif str(item) in custom_slot_ids_by_name:
                    int_id = custom_slot_ids_by_name[str(item)]
                else:
                    raise MfdConfigError(f"Unknown slot {item!r} in custom_scenes.{key}")
                add_patch(CUSTOM_PALETTES_RAM_VA + ((scene_num - 1) * 7 + p_idx) * 4, int_id)

    # Optional Phase B [pages."1".."G"] default 11-page layouts & titles
    page_defs_by_scene: dict[int, CompiledPageDef] = {
        sc: CompiledPageDef(
            scene_id=sc,
            cids=cids,
            views=(VIEW_AUTO,) * 7,
            layout_kind=lkind,
        )
        for sc, (cids, lkind) in STOCK_DEFAULT_PAGES.items()
    }
    page_titles_by_scene: dict[int, str] = dict(STOCK_DEFAULT_PAGE_TITLES)
    pages_sec = raw_doc.get("pages")
    vm_by_cid: dict[int, CompiledViewMeta] = {vm.content_id: vm for vm in view_metas}
    view_cap_req: dict[int, int] = {
        VIEW_DIAL: CAP_DIAL,
        VIEW_NUMERIC: CAP_NUMERIC,
        VIEW_ECO_BAR: CAP_ECO_BAR,
        VIEW_GRAPH: CAP_GRAPH,
        VIEW_SPECIAL: CAP_SPECIAL,
        VIEW_TORQUE_BAR: CAP_TORQUE_BAR,
    }
    if isinstance(pages_sec, dict):
        for page_key, page_cfg in pages_sec.items():
            pk = str(page_key).upper()
            if pk not in SCENE_SPECS:
                raise MfdConfigError(f"Unknown page {page_key!r} in [pages]; valid: {sorted(SCENE_SPECS)}")
            if not isinstance(page_cfg, dict):
                raise MfdConfigError(f"[pages.{page_key}] must be a table")
            sc_id, def_row_idx, _title_va = SCENE_SPECS[pk]
            if "title" in page_cfg:
                page_titles_by_scene[sc_id] = str(page_cfg["title"])[:19]
            layout_str = str(page_cfg.get("layout", "big_2small")).lower()
            if layout_str in ("big_2small", "1+2", "big"):
                lkind = PAGE_LAYOUT_BIG_2SMALL
            elif layout_str in ("6small", "6", "small6"):
                lkind = PAGE_LAYOUT_6SMALL
            else:
                raise MfdConfigError(f"[pages.{page_key}]: unknown layout {layout_str!r}")
            slots_raw = page_cfg.get("slots")
            if slots_raw is not None:
                if not isinstance(slots_raw, list):
                    raise MfdConfigError(f"[pages.{page_key}].slots must be a list")
                if lkind == PAGE_LAYOUT_BIG_2SMALL and len(slots_raw) == 3:
                    positions = (0, 3, 6)
                elif lkind == PAGE_LAYOUT_6SMALL and len(slots_raw) == 6:
                    positions = (1, 2, 3, 4, 5, 6)
                elif len(slots_raw) == 7:
                    positions = (0, 1, 2, 3, 4, 5, 6)
                else:
                    raise MfdConfigError(
                        f"[pages.{page_key}]: layout {layout_str!r} expects "
                        f"{3 if lkind == PAGE_LAYOUT_BIG_2SMALL else 6} (or 7) slot entries"
                    )
                cids_arr = [0] * 7
                views_arr = [VIEW_AUTO] * 7
                for pos, raw_entry in zip(positions, slots_raw):
                    entry_s = str(raw_entry).strip()
                    if ":" in entry_s:
                        sname, vname = entry_s.split(":", 1)
                    else:
                        sname, vname = entry_s, "auto"
                    sname = sname.strip()
                    vname = vname.strip().lower()
                    if vname not in VIEW_MODE_BY_NAME:
                        raise MfdConfigError(
                            f"[pages.{page_key}]: unknown view {vname!r} in {raw_entry!r}"
                        )
                    vcode = VIEW_MODE_BY_NAME[vname]
                    if sname in ("none", "empty", ""):
                        cid_i = 1
                        vcode = VIEW_AUTO
                    elif sname in ("hidden", "0"):
                        cid_i = 0
                        vcode = VIEW_AUTO
                    elif sname in SLOT_CATALOG:
                        cid_i = SLOT_CATALOG[sname].internal_id
                    elif sname in custom_slot_ids_by_name:
                        cid_i = custom_slot_ids_by_name[sname]
                    elif sname in SPECIAL_SLOT_IDS:
                        cid_i = SPECIAL_SLOT_IDS[sname]
                    else:
                        raise MfdConfigError(
                            f"[pages.{page_key}]: unknown slot {sname!r} in {raw_entry!r}"
                        )
                    if cid_i >= 2 and vcode != VIEW_AUTO:
                        is_big = pos == 0
                        if vcode == VIEW_GRAPH and not is_big:
                            raise MfdConfigError(
                                f"[pages.{page_key}]: view 'graph' requires a Big slot (pos 0), "
                                f"got pos {pos} for {raw_entry!r}"
                            )
                        if vcode == VIEW_TORQUE_BAR and is_big:
                            raise MfdConfigError(
                                f"[pages.{page_key}]: view 'torque_bar' requires a Small slot, "
                                f"got Big slot pos 0 for {raw_entry!r}"
                            )
                        vm = vm_by_cid.get(cid_i)
                        if vm is not None:
                            req_cap = view_cap_req.get(vcode, 0)
                            if req_cap and not (vm.capabilities & req_cap):
                                raise MfdConfigError(
                                    f"[pages.{page_key}]: slot {sname!r} (cid={cid_i}) does not "
                                    f"support view {vname!r} (caps={vm.capabilities:#x})"
                                )
                        if vcode == VIEW_SPECIAL:
                            if cid_i in (8, 10, 21) and is_big:
                                raise MfdConfigError(
                                    f"[pages.{page_key}]: native special view for {sname!r} "
                                    f"(cid={cid_i}) is Small-only"
                                )
                            if cid_i in (16, 17, 25) and not is_big:
                                raise MfdConfigError(
                                    f"[pages.{page_key}]: native special view for {sname!r} "
                                    f"(cid={cid_i}) is Big-only"
                                )
                            if cid_i == 27 and is_big:
                                raise MfdConfigError(
                                    f"[pages.{page_key}]: native special view for {sname!r} "
                                    f"(cid={cid_i}) is Small-only"
                                )
                    cids_arr[pos] = cid_i
                    views_arr[pos] = vcode
                page_defs_by_scene[sc_id] = CompiledPageDef(
                    scene_id=sc_id,
                    cids=tuple(cids_arr),
                    views=tuple(views_arr),
                    layout_kind=lkind,
                )
                # Patch stock default table 0x0A170880 so Reset Page restores our configured preset!
                def_row_va = 0x0A170880 + def_row_idx * 32
                for p_i in range(7):
                    add_patch(def_row_va + 4 + p_i * 4, cids_arr[p_i])

    page_defs_sorted = tuple(page_defs_by_scene[sc] for sc in range(1, 12))
    # Allocate fixed 2-step Picker UI strings [0..16] + 11 dedicated page title SIDs [17..27]
    title_va_by_scene = {sc_id: t_va for sc_id, _row, t_va in SCENE_SPECS.values()}
    ui_sids_list = [str_alloc.intern(s) for s in PHASE_B_UI_STRINGS]
    # [17..27]: 11 dedicated per-page title SIDs bound into 0x0A1707EC..0x0A17083C
    for sc in range(1, 12):
        pt_sid = str_alloc.alloc_unique(page_titles_by_scene[sc])
        ui_sids_list.append(pt_sid)
        add_patch(title_va_by_scene[sc], pt_sid)
    ui_sids_tuple = tuple(ui_sids_list)

    str_binds, str_pool = str_alloc.build()
    sorted_patches = tuple(sorted(ram_patches.items()))
    # Coalesce contiguous 4-byte RAM writes into runs: (start_va, (w0, w1, ...))
    ram_runs_list: list[tuple[int, tuple[int, ...]]] = []
    if sorted_patches:
        run_va = sorted_patches[0][0]
        run_words = [sorted_patches[0][1]]
        for va, val in sorted_patches[1:]:
            if va == run_va + len(run_words) * 4:
                run_words.append(val)
            else:
                ram_runs_list.append((run_va, tuple(run_words)))
                run_va = va
                run_words = [val]
        ram_runs_list.append((run_va, tuple(run_words)))
    ram_runs = tuple(ram_runs_list)

    if len(descriptors) > MAX_DESCS:
        raise MfdConfigError(f"Too many descriptors ({len(descriptors)} > {MAX_DESCS})")
    if len(str_binds) > MAX_STR_BINDS:
        raise MfdConfigError(f"Too many custom strings ({len(str_binds)} > {MAX_STR_BINDS})")
    if len(ram_runs) > MAX_RAM_RUNS or len(sorted_patches) > MAX_RAM_PATCH_WORDS:
        raise MfdConfigError(
            f"Too many RAM patches ({len(ram_runs)} runs, {len(sorted_patches)} words)"
        )

    # Serialize sections
    can_ids_bytes = b"".join(struct.pack("<H", cid) for cid in sorted_can_ids)
    if len(can_ids_bytes) % 4:
        can_ids_bytes += b"\x00\x00"

    descs_bytes = b"".join(
        MFDC_DESC_STRUCT.pack(
            d.can_id_idx,
            d.start_byte,
            d.start_bit,
            d.bit_length,
            d.flags,
            d.target_ext_id,
            d.slot_kind,
            d.rshift,
            d.ring_idx,
            d.timeout_ticks,
            d.scale_fp,
            d.offset_out,
            d.valid_min,
            d.valid_max,
            d.clamp_min,
            d.clamp_max,
            d.reserved,
        )
        for d in descriptors
    )
    binds_bytes = b"".join(MFDC_STR_BIND_STRUCT.pack(sid, off) for sid, off in str_binds)
    patches_buf = bytearray()
    for r_va, r_words in ram_runs:
        if len(r_words) == 1:
            # Compact single-word run: bit 0 of start_va set -> 8 bytes total
            patches_buf.extend(struct.pack("<II", r_va | 1, r_words[0]))
        else:
            patches_buf.extend(MFDC_RAM_RUN_HEADER_STRUCT.pack(r_va, len(r_words)))
            for w in r_words:
                patches_buf.extend(struct.pack("<I", w))
    patches_bytes = bytes(patches_buf)

    ext_slots_sorted = tuple(sorted(ext_slots, key=lambda es: es.content_id))
    if len(ext_slots_sorted) > MAX_EXT_SLOTS:
        raise MfdConfigError(
            f"Too many Stage 2 custom slots ({len(ext_slots_sorted)} > {MAX_EXT_SLOTS})"
        )
    ext_slots_bytes = b"".join(
        MFDC_EXT_SLOT_STRUCT.pack(
            es.content_id,
            es.picker_str_id,
            es.short_str_id,
            es.slot_flags,
            *es.scale,
            *es.res,
        )
        for es in ext_slots_sorted
    )

    view_metas_sorted = tuple(sorted(view_metas, key=lambda vm: vm.content_id))
    view_metas_bytes = b"".join(
        MFDC_VIEW_META_STRUCT.pack(
            vm.content_id,
            vm.fmt,
            vm.capabilities,
            vm.flags,
            vm.title_sid,
            vm.unit_sid,
            vm.min_val,
            vm.max_val,
            vm.warn_low,
            vm.warn_high,
            vm.picker_sid,
            vm.min_sid,
            vm.mid_sid,
            vm.max_sid,
        )
        for vm in view_metas_sorted
    )
    page_defs_bytes = b"".join(
        MFDC_PAGE_DEF_STRUCT.pack(*pd.cids, *pd.views, pd.layout_kind, 0)
        for pd in page_defs_sorted
    )
    ui_sids_bytes = b"".join(struct.pack("<H", sid) for sid in ui_sids_tuple)
    if len(ui_sids_bytes) % 4:
        ui_sids_bytes += b"\x00\x00"

    can_ids_off = MFDC_HEADER_SIZE
    descs_off = can_ids_off + len(can_ids_bytes)
    str_binds_off = descs_off + len(descs_bytes)
    ram_patches_off = str_binds_off + len(binds_bytes)
    ext_slots_off = ram_patches_off + len(patches_bytes)
    view_meta_off = ext_slots_off + len(ext_slots_bytes)
    page_defs_off = view_meta_off + len(view_metas_bytes)
    ui_sids_off = page_defs_off + len(page_defs_bytes)
    str_pool_off = ui_sids_off + len(ui_sids_bytes)
    total_size = str_pool_off + len(str_pool)

    if total_size > MFDC_MAX_SIZE:
        raise MfdConfigError(f"Compiled MFDC binary exceeds {MFDC_MAX_SIZE} B ({total_size} B)")

    body_tail = (
        can_ids_bytes
        + descs_bytes
        + binds_bytes
        + patches_bytes
        + ext_slots_bytes
        + view_metas_bytes
        + page_defs_bytes
        + ui_sids_bytes
        + str_pool
    )
    header_no_crc = MFDC_HEADER_STRUCT.pack(
        MFDC_MAGIC,
        MFDC_VERSION,
        total_size,
        0,
        flags,
        len(sorted_can_ids),
        len(descriptors),
        len(str_binds),
        len(ram_runs),
        can_ids_off,
        descs_off,
        str_binds_off,
        ram_patches_off,
        str_pool_off,
        len(ext_slots_sorted),
        0,
        ext_slots_off,
        bytes(dial_fmt),
        view_meta_off,
        len(view_metas_sorted),
        len(ui_sids_tuple),
        page_defs_off,
        ui_sids_off,
    )
    crc = zlib.crc32(header_no_crc[0x10:] + body_tail) & 0xFFFFFFFF
    header = header_no_crc[:0x0C] + struct.pack("<I", crc) + header_no_crc[0x10:]
    binary = header + body_tail

    return CompiledMfdConfig(
        flags=flags,
        can_ids=sorted_can_ids,
        descriptors=tuple(descriptors),
        str_binds=str_binds,
        ram_runs=ram_runs,
        ram_patches=sorted_patches,
        ext_slots=ext_slots_sorted,
        str_pool=str_pool,
        dial_fmt=bytes(dial_fmt),
        binary=binary,
        string_map=dict(str_alloc.string_map),
        new_subcpu_rx_count=new_subcpu_rx,
        view_metas=view_metas_sorted,
        page_defs=page_defs_sorted,
        ui_sids=ui_sids_tuple,
    )


def parse_mfdc(blob: bytes) -> dict[str, Any]:
    """Validate and decode a `MFDC` v2 binary image."""
    if len(blob) < MFDC_HEADER_SIZE or len(blob) > MFDC_MAX_SIZE or (len(blob) & 3):
        raise MfdConfigError(f"Invalid MFDC size: {len(blob)}")
    fields = MFDC_HEADER_STRUCT.unpack_from(blob, 0)
    (
        magic,
        version,
        total_size,
        crc_expected,
        flags,
        can_id_count,
        desc_count,
        str_bind_count,
        ram_patch_count,
        can_ids_off,
        descs_off,
        str_binds_off,
        ram_patches_off,
        str_pool_off,
        ext_slot_count,
        _reserved_u16,
        ext_slots_off,
        dial_fmt,
        view_meta_off,
        view_meta_count,
        ui_sids_count,
        page_defs_off,
        ui_sids_off,
    ) = fields
    if magic != MFDC_MAGIC:
        raise MfdConfigError(f"Invalid MFDC magic: {magic!r}")
    if version != MFDC_VERSION:
        raise MfdConfigError(f"Unsupported MFDC version: {version}")
    if total_size != len(blob):
        raise MfdConfigError(f"MFDC total_size mismatch: header={total_size}, actual={len(blob)}")
    crc_actual = zlib.crc32(blob[0x10:]) & 0xFFFFFFFF
    if crc_actual != crc_expected:
        raise MfdConfigError(f"MFDC CRC-32 mismatch: expected={crc_expected:#010x}, actual={crc_actual:#010x}")
    if (
        can_id_count > MAX_CAN_IDS
        or desc_count > MAX_DESCS
        or str_bind_count > MAX_STR_BINDS
        or ram_patch_count > MAX_RAM_RUNS
        or ext_slot_count > MAX_EXT_SLOTS
        or view_meta_count > 64
        or ui_sids_count > MAX_UI_SIDS
    ):
        raise MfdConfigError("MFDC counts exceed runtime ceilings")
    for sec_name, sec_off in (
        ("can_ids_off", can_ids_off),
        ("descs_off", descs_off),
        ("str_binds_off", str_binds_off),
        ("ram_patches_off", ram_patches_off),
        ("ext_slots_off", ext_slots_off),
        ("view_meta_off", view_meta_off),
        ("page_defs_off", page_defs_off),
        ("ui_sids_off", ui_sids_off),
        ("str_pool_off", str_pool_off),
    ):
        if sec_off < MFDC_HEADER_SIZE or sec_off > total_size or (sec_off & 3):
            raise MfdConfigError(f"Invalid MFDC section offset {sec_name}={sec_off}")
    if (
        ram_patches_off > ext_slots_off
        or ext_slots_off + ext_slot_count * MFDC_EXT_SLOT_SIZE > view_meta_off
        or view_meta_off + view_meta_count * MFDC_VIEW_META_SIZE > page_defs_off
        or page_defs_off + 11 * MFDC_PAGE_DEF_SIZE > ui_sids_off
        or ui_sids_off + ui_sids_count * 2 > str_pool_off
        or str_pool_off >= total_size
    ):
        raise MfdConfigError("Invalid MFDC section layout")
    if blob[-1] != 0:
        raise MfdConfigError("MFDC str_pool is not NUL-terminated")

    can_ids = tuple(
        struct.unpack_from("<H", blob, can_ids_off + i * 2)[0]
        for i in range(can_id_count)
    )
    if list(can_ids) != sorted(set(can_ids)):
        raise MfdConfigError("MFDC CAN IDs must be strictly sorted and unique")

    descs: list[CompiledDescriptor] = []
    for i in range(desc_count):
        (
            can_id_idx,
            start_byte,
            start_bit,
            bit_length,
            dflags,
            target_ext_id,
            slot_kind,
            rshift,
            ring_idx,
            timeout_ticks,
            scale_fp,
            offset_out,
            valid_min,
            valid_max,
            clamp_min,
            clamp_max,
            _res,
        ) = MFDC_DESC_STRUCT.unpack_from(blob, descs_off + i * MFDC_DESC_SIZE)
        if dflags & DESC_FLAG_COMPUTED:
            if can_id_idx > COMP_OP_FALLBACK_OR:
                raise MfdConfigError(f"Computed descriptor {i} op_code {can_id_idx} out of range")
            desc_cid = 0
        else:
            if can_id_idx >= can_id_count:
                raise MfdConfigError(f"Descriptor {i} can_id_idx {can_id_idx} out of range")
            desc_cid = can_ids[can_id_idx]
        descs.append(
            CompiledDescriptor(
                can_id=desc_cid,
                can_id_idx=can_id_idx,
                start_byte=start_byte,
                start_bit=start_bit,
                bit_length=bit_length,
                flags=dflags,
                target_ext_id=target_ext_id,
                slot_kind=slot_kind,
                rshift=rshift,
                ring_idx=ring_idx,
                timeout_ticks=timeout_ticks,
                scale_fp=scale_fp,
                offset_out=offset_out,
                valid_min=valid_min,
                valid_max=valid_max,
                clamp_min=clamp_min,
                clamp_max=clamp_max,
                reserved=_res,
            )
        )

    str_binds = tuple(
        MFDC_STR_BIND_STRUCT.unpack_from(blob, str_binds_off + i * 4)
        for i in range(str_bind_count)
    )
    ram_runs: list[tuple[int, tuple[int, ...]]] = []
    ram_patches: list[tuple[int, int]] = []
    pos = ram_patches_off
    for _ in range(ram_patch_count):
        if pos + 8 > ext_slots_off:
            raise MfdConfigError("Truncated MFDC RAM patch run header")
        hdr_va = struct.unpack_from("<I", blob, pos)[0]
        if hdr_va & 1:
            run_va = hdr_va & ~1
            word_cnt = 1
            pos += 4
        else:
            run_va, word_cnt = MFDC_RAM_RUN_HEADER_STRUCT.unpack_from(blob, pos)
            pos += 8
        if word_cnt == 0 or word_cnt > MAX_RAM_PATCH_WORDS or pos + word_cnt * 4 > ext_slots_off:
            raise MfdConfigError("Invalid MFDC RAM patch run length")
        words: list[int] = []
        for wi in range(word_cnt):
            va = run_va + wi * 4
            if not is_whitelisted_ram_va(va):
                raise MfdConfigError(f"MFDC RAM patch VA {va:#010x} outside whitelist")
            val = struct.unpack_from("<I", blob, pos + wi * 4)[0]
            words.append(val)
            ram_patches.append((va, val))
        pos += word_cnt * 4
        ram_runs.append((run_va, tuple(words)))

    parsed_ext_slots: list[CompiledExtSlot] = []
    for ei in range(ext_slot_count):
        ef = MFDC_EXT_SLOT_STRUCT.unpack_from(
            blob, ext_slots_off + ei * MFDC_EXT_SLOT_SIZE
        )
        cid, picker_sid, short_sid, sflags = ef[0], ef[1], ef[2], ef[3]
        scale_t = tuple(ef[4:13])
        res_t = tuple(ef[13:25])
        if not ((EXT_SLOT_MIN_ID <= cid <= EXT_SLOT_MAX_ID) or (cid in (8, 10) and sflags == 0)):
            raise MfdConfigError(f"MFDC ext_slot[{ei}] invalid content_id {cid}")
        if res_t[0] != cid or res_t[1] > 5:
            raise MfdConfigError(f"MFDC ext_slot[{ei}] invalid resource header")
        if picker_sid > 0xC52A or short_sid > 0xC52A:
            raise MfdConfigError(f"MFDC ext_slot[{ei}] picker/short SID out of bounds")
        for r_idx in range(2, 12):
            rv = res_t[r_idx]
            if rv != 0xFFFFFFFF and rv > 0xC52A:
                raise MfdConfigError(f"MFDC ext_slot[{ei}].res[{r_idx}] SID {rv:#x} out of bounds")
        parsed_ext_slots.append(
            CompiledExtSlot(
                name=f"ext_slot_{cid}",
                content_id=cid,
                picker_str_id=picker_sid,
                short_str_id=short_sid,
                slot_flags=sflags,
                scale=scale_t,
                res=res_t,
            )
        )

    parsed_view_metas: list[CompiledViewMeta] = []
    for vi in range(view_meta_count):
        vf = MFDC_VIEW_META_STRUCT.unpack_from(blob, view_meta_off + vi * MFDC_VIEW_META_SIZE)
        parsed_view_metas.append(
            CompiledViewMeta(
                name=f"vm_{vf[0]}",
                content_id=vf[0],
                fmt=vf[1],
                capabilities=vf[2],
                flags=vf[3],
                title_sid=vf[4],
                unit_sid=vf[5],
                min_val=vf[6],
                max_val=vf[7],
                warn_low=vf[8],
                warn_high=vf[9],
                picker_sid=vf[10],
                min_sid=vf[11],
                mid_sid=vf[12],
                max_sid=vf[13],
            )
        )
    parsed_page_defs: list[CompiledPageDef] = []
    for pi in range(11):
        pf = MFDC_PAGE_DEF_STRUCT.unpack_from(blob, page_defs_off + pi * MFDC_PAGE_DEF_SIZE)
        parsed_page_defs.append(
            CompiledPageDef(
                scene_id=pi + 1,
                cids=tuple(pf[:7]),
                views=tuple(pf[7:14]),
                layout_kind=pf[14],
            )
        )
    parsed_ui_sids = tuple(
        struct.unpack_from("<H", blob, ui_sids_off + i * 2)[0]
        for i in range(ui_sids_count)
    )

    return {
        "flags": flags,
        "can_ids": can_ids,
        "descriptors": tuple(descs),
        "str_binds": str_binds,
        "ram_runs": tuple(ram_runs),
        "ram_patches": tuple(ram_patches),
        "ext_slots": tuple(parsed_ext_slots),
        "view_metas": tuple(parsed_view_metas),
        "page_defs": tuple(parsed_page_defs),
        "ui_sids": parsed_ui_sids,
        "str_pool": blob[str_pool_off:],
        "dial_fmt": dial_fmt,
        "crc32": crc_actual,
        "sha256": hashlib.sha256(blob).hexdigest(),
        "size_bytes": len(blob),
    }


def evaluate_descriptor_fixed_point(desc: CompiledDescriptor, payload: bytes) -> tuple[bool, int]:
    """Exact Python reference for SH-4 descriptor decoding & Q16/int32 math."""
    raw = extract_signal_raw(
        payload,
        start_byte=desc.start_byte,
        start_bit=desc.start_bit,
        bit_length=desc.bit_length,
        is_signed=bool(desc.flags & DESC_FLAG_SIGNED),
        big_endian=bool(desc.flags & DESC_FLAG_BIG_ENDIAN),
    )
    prod = raw * desc.scale_fp
    if desc.rshift > 0:
        bias = 1 << (desc.rshift - 1)
        val = ((prod + bias) >> desc.rshift) + desc.offset_out
    else:
        val = prod + desc.offset_out
    if val < desc.valid_min or val > desc.valid_max:
        return False, 0
    if val < desc.clamp_min:
        val = desc.clamp_min
    elif val > desc.clamp_max:
        val = desc.clamp_max
    if desc.slot_kind == SLOT_KIND_GFORCE_RING_F32:
        return True, q16_to_f32_bits(val)
    return True, val


def resolve_toml_tables(toml_path: Path) -> tuple[tuple[int, ...], ...]:
    """Resolve optional [tables] table_1..table_4 slot names to 4x6 internal content_id tuples."""
    raw = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    slot_map: dict[str, int] = {k: v.internal_id for k, v in SLOT_CATALOG.items()}
    for name, scfg in raw.get("slot", {}).items():
        if isinstance(scfg, dict) and "content_id" in scfg:
            slot_map[name] = int(scfg["content_id"])
    tables_cfg = raw.get("tables", {})
    out: list[tuple[int, ...]] = []
    for idx in range(1, 5):
        names = tables_cfg.get(f"table_{idx}", [])
        if len(names) > 6:
            raise ValueError(f"tables.table_{idx} exceeds 6 rows ({len(names)})")
        row_cids: list[int] = []
        for sname in names:
            if sname not in slot_map:
                raise ValueError(f"tables.table_{idx} references unknown slot {sname!r}")
            row_cids.append(slot_map[sname])
        while len(row_cids) < 6:
            row_cids.append(0)
        out.append(tuple(row_cids))
    return tuple(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile and inspect 08IT custom MFD TOML config.")
    parser.add_argument("toml_path", type=Path, help="Input custom MFD TOML path")
    parser.add_argument("--emit-bin", type=Path, default=None, help="Write compiled MFDC binary")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args(argv)

    compiled = compile_mfd_config_toml(args.toml_path)
    parsed = parse_mfdc(compiled.binary)
    if args.emit_bin is not None:
        args.emit_bin.parent.mkdir(parents=True, exist_ok=True)
        args.emit_bin.write_bytes(compiled.binary)

    summary = {
        "toml_path": str(args.toml_path),
        "size_bytes": len(compiled.binary),
        "sha256": parsed["sha256"],
        "crc32": f"0x{parsed['crc32']:08x}",
        "flags": f"0x{compiled.flags:02x}",
        "can_ids": [f"0x{c:03x}" for c in compiled.can_ids],
        "new_subcpu_rx_count": compiled.new_subcpu_rx_count,
        "descriptor_count": len(compiled.descriptors),
        "ext_slot_count": len(compiled.ext_slots),
        "custom_string_count": len(compiled.str_binds),
        "ram_patch_count": len(compiled.ram_patches),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"Compiled {args.toml_path.name}: {summary['size_bytes']} B | "
            f"SHA-256={summary['sha256'][:16]}... | CRC={summary['crc32']} | "
            f"CAN={len(compiled.can_ids)} ({compiled.new_subcpu_rx_count} new RX) | "
            f"descs={len(compiled.descriptors)} | ext_slots={len(compiled.ext_slots)} | "
            f"strings={len(compiled.str_binds)} | ram_patches={len(compiled.ram_patches)}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Binary format structs, limits, flags, and RAM whitelist constants for MFDC v3."""

from __future__ import annotations

import struct

MFDC_MAGIC = b"MFDC"
MFDC_VERSION = 3
MFDC_MAX_SIZE = 16384

MFDC_HEADER_STRUCT = struct.Struct("<4sIIIIHHHHIIIIIHHI64sIHHI I".replace(" ", ""))
MFDC_HEADER_SIZE = MFDC_HEADER_STRUCT.size  # 136 bytes (0x88)

MFDC_VIEW_META_STRUCT = struct.Struct("<BBBBHHiiiiHHHH")
MFDC_VIEW_META_SIZE = MFDC_VIEW_META_STRUCT.size  # 32 bytes

MFDC_PAGE_DEF_STRUCT = struct.Struct("<7B7BBB")
MFDC_PAGE_DEF_SIZE = MFDC_PAGE_DEF_STRUCT.size  # 16 bytes

MFDC_EXT_SLOT_STRUCT = struct.Struct("<IIII9f12I")
MFDC_EXT_SLOT_SIZE = MFDC_EXT_SLOT_STRUCT.size  # 100 bytes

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

PHASE_B_UI_STRINGS: tuple[str, ...] = (
    "Analog Dial",
    "Digital Numeric",
    "Segmented Bar",
    "20-Bar History",
    "20s Line Graph",
    "Gradient Bar",
    "Native / Special",
    "Empty (Clear Slot)",
    "Switch Layout to 6 Gauges",
    "Switch Layout to 1+2 Gauges",
    "Rename Page",
    "Reset Page to Default",
    "Step 1: Select Parameter",
    "Step 2: Select View Style",
    "sec.",
    "Time Logger",
    "Total Time",
)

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

# Computed descriptor opcodes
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

DEAD_R35_CAN_IDS: frozenset[int] = frozenset({0x292, 0x2D5, 0x2DE, 0x580, 0x59A})

# Slot kinds
SLOT_KIND_SCALAR_INT32 = 0
SLOT_KIND_PACKED_PAIR = 1
SLOT_KIND_PACKED_U32 = 2
SLOT_KIND_GFORCE_RING_F32 = 3

# Digital readout format codes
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
ACTIVE_SCALES_BASE_VA = 0x0A172DD0
ACTIVE_RESOURCES_BASE_VA = 0x0A173274
VARIANT_SCALES_BASE_VA = 0x09F0147C
VARIANT_RESOURCES_BASE_VA = 0x09F016D4
BIG_PICKER_TABLE_VA = 0x0A17179C
SMALL_PICKER_TABLE_VA = 0x0A1718B4
SHORT_TITLE_TABLE_VA = 0x0A171A44
CUSTOM_PALETTES_RAM_VA = 0x0C821DFC

WHITELISTED_RAM_RANGES: tuple[tuple[int, int], ...] = (
    (0x09F0147C, 0x09F019AC),
    (0x0A1707E8, 0x0A1709E0),
    (0x0A17179C, 0x0A171B20),
    (0x0A172DD0, 0x0A173454),
    (0x0A1736A0, 0x0A1766A0),
    (0x0C821DFC, 0x0C821F30),
)

STOCK_SUBSCRIBED_CAN_IDS: frozenset[int] = frozenset(
    {0x002, 0x180, 0x280, 0x292, 0x2D5, 0x2DE, 0x354, 0x355, 0x551, 0x580, 0x59A, 0x5C5}
)

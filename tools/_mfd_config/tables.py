"""X2J92044 slot catalog, picker/resource indices, and canvas address tables."""

from __future__ import annotations

from dataclasses import dataclass

from tools._mfd_config.constants import (
    SLOT_KIND_GFORCE_RING_F32,
    SLOT_KIND_PACKED_PAIR,
    SLOT_KIND_PACKED_U32,
    SLOT_KIND_SCALAR_INT32,
)

ACTIVE_RESOURCE_INDEX_BY_INTERNAL: dict[int, int] = {
    2: 0,  # WATER TEMP
    3: 1,  # ENG OIL TEMP
    4: 2,  # ENG OIL PRES
    6: 3,  # TM OIL TEMP
    9: 4,  # ACCEL
    13: 5,  # FUEL FLOW
    22: 6,  # BRAKE
    7: 7,  # BOOST
    5: 8,  # TM OIL PRES
    11: 9,  # FUEL/RANGE
}

UNSUPPORTED_SCALAR_SLOTS: frozenset[str] = frozenset({"fuel_range", "steering"})

BIG_PICKER_INDEX_BY_INTERNAL: dict[int, int] = {
    2: 0,
    3: 1,
    4: 2,
    6: 3,
    5: 4,
    7: 5,
    11: 6,
    13: 7,
    14: 8,
    18: 9,
    19: 10,
    15: 11,
}

SMALL_PICKER_INDEX_BY_INTERNAL: dict[int, int] = {
    2: 0,
    3: 1,
    4: 2,
    6: 3,
    5: 4,
    7: 5,
    8: 6,
    11: 7,
    13: 8,
    14: 9,
    10: 10,
    9: 11,
    22: 12,
    21: 13,
    18: 14,
    19: 15,
    15: 16,
    24: 17,
}

SHORT_TITLE_INDEX_BY_INTERNAL: dict[int, int] = dict(SMALL_PICKER_INDEX_BY_INTERNAL)

SPECIAL_CANVAS_TITLE_VAS: dict[int, tuple[int, ...]] = {
    8: (0x0A173738, 0x0A173780),  # SPEED (small/big)
    10: (0x0A175B40,),  # FR.TORQUE
    21: (0x0A1736A8,),  # STEERING
    15: (0x0A1744A0, 0x0A174728),  # ABSOLUTE G (small/big)
    18: (0x0A173810, 0x0A173B04),  # CORNERING G (small/big)
    19: (0x0A175DF4, 0x0A1760E8),  # ACCEL/BRAKING G (small/big)
}

SPEED_UNIT_VA = 0x0A1737A4
TORQUE_LEFT_LABEL_VA = 0x0A175B64
TORQUE_RIGHT_LABEL_VA = 0x0A175B88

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

BIG_UNIPOLAR_GRAPH_AXIS_VAS: dict[int, tuple[tuple[int, float], ...]] = {
    15: (
        (0x0A174B3C, 0.0),
        (0x0A174BCC, 0.5),
        (0x0A174C14, 0.0),
        (0x0A174C5C, 0.5),
        (0x0A174CA4, 1.0),
        (0x0A174CEC, 0.0),
        (0x0A174D10, 0.5),
        (0x0A174D58, 1.0),
        (0x0A174D7C, 1.5),
    ),
}

BIG_BIPOLAR_GRAPH_AXIS_VAS: dict[int, tuple[tuple[int, float], ...]] = {
    18: (
        (0x0A173E40, -0.5),
        (0x0A173EAC, 0.0),
        (0x0A173F18, 0.5),
        (0x0A173F60, -1.0),
        (0x0A173F84, -0.5),
        (0x0A173FCC, 0.0),
        (0x0A174014, 0.5),
        (0x0A174038, 1.0),
        (0x0A174080, -1.5),
        (0x0A1740A4, -1.0),
        (0x0A1740EC, 0.0),
        (0x0A174134, 1.0),
        (0x0A174158, 1.5),
    ),
    19: (
        (0x0A176424, 0.0),
        (0x0A17646C, -0.5),
        (0x0A1764B4, 0.5),
        (0x0A1764FC, 0.0),
        (0x0A176520, -1.0),
        (0x0A176544, -0.5),
        (0x0A176568, 0.5),
        (0x0A17658C, 1.0),
        (0x0A1765D4, 0.0),
        (0x0A1765F8, -1.5),
        (0x0A17661C, -1.0),
        (0x0A176640, 1.0),
        (0x0A176664, 1.5),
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
    "water_temp": SlotMetadata(
        "water_temp", 3, 2, SLOT_KIND_SCALAR_INT32, is_dial=True
    ),
    "eng_oil_temp": SlotMetadata(
        "eng_oil_temp", 4, 3, SLOT_KIND_SCALAR_INT32, is_dial=True
    ),
    "eng_oil_pres": SlotMetadata(
        "eng_oil_pres", 5, 4, SLOT_KIND_SCALAR_INT32, is_dial=True
    ),
    "tm_oil_pres": SlotMetadata(
        "tm_oil_pres", 6, 5, SLOT_KIND_SCALAR_INT32, is_dial=True
    ),
    "tm_oil_temp": SlotMetadata(
        "tm_oil_temp", 7, 6, SLOT_KIND_SCALAR_INT32, is_dial=True
    ),
    "boost": SlotMetadata("boost", 8, 7, SLOT_KIND_SCALAR_INT32, is_dial=True),
    "speed": SlotMetadata("speed", 9, 8, SLOT_KIND_PACKED_PAIR, is_dial=False),
    "accel": SlotMetadata("accel", 10, 9, SLOT_KIND_SCALAR_INT32, is_dial=True),
    "fr_torque": SlotMetadata(
        "fr_torque", 11, 10, SLOT_KIND_SCALAR_INT32, is_dial=False
    ),
    "fuel_range": SlotMetadata(
        "fuel_range", 12, 11, SLOT_KIND_PACKED_U32, is_dial=True
    ),
    "fuel_flow": SlotMetadata(
        "fuel_flow", 14, 13, SLOT_KIND_SCALAR_INT32, is_dial=True
    ),
    "absolute_g": SlotMetadata(
        "absolute_g",
        16,
        15,
        SLOT_KIND_GFORCE_RING_F32,
        is_dial=False,
        graph_bipolar=False,
        ring_idx=0,
    ),
    "accel_g": SlotMetadata(
        "accel_g",
        17,
        16,
        SLOT_KIND_GFORCE_RING_F32,
        is_dial=False,
        graph_bipolar=True,
        ring_idx=1,
    ),
    "brake_g": SlotMetadata(
        "brake_g",
        18,
        17,
        SLOT_KIND_GFORCE_RING_F32,
        is_dial=False,
        graph_bipolar=True,
        ring_idx=2,
    ),
    "cornering_g": SlotMetadata(
        "cornering_g",
        19,
        18,
        SLOT_KIND_GFORCE_RING_F32,
        is_dial=False,
        graph_bipolar=True,
        ring_idx=3,
    ),
    "accel_braking_g": SlotMetadata(
        "accel_braking_g",
        20,
        19,
        SLOT_KIND_GFORCE_RING_F32,
        is_dial=False,
        graph_bipolar=True,
        ring_idx=4,
    ),
    "gear": SlotMetadata("gear", 21, 20, SLOT_KIND_PACKED_PAIR, is_dial=False),
    "steering": SlotMetadata("steering", 22, 21, SLOT_KIND_PACKED_U32, is_dial=False),
    "brake": SlotMetadata("brake", 23, 22, SLOT_KIND_SCALAR_INT32, is_dial=True),
}

SLOT_BY_EXT_ID: dict[int, SlotMetadata] = {m.ext_id: m for m in SLOT_CATALOG.values()}

TICK_INDEX_PATTERNS: dict[int, tuple[int, ...]] = {
    2: (0, 5),
    3: (0, 2, 4),
    4: (0, 1, 3, 4),
    5: (0, 1, 2, 3, 4),
    6: (0, 1, 2, 3, 4, 5),
    7: (0, 1, 2, 3, 4, 5, 6),
}

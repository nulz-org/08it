"""Constants, table specs, and low-level helpers for CNFTBL selection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tools.app_image import AddressMap, AppImageError, hex32, read_u16
from tools.app_mfd_activation import signed_u16

SCHEMA_VERSION = 1
SELECTOR_FUNCTION = 0x08D7E99E
SYS_INFO_READ = 0x082CDBBC
SYS_CNF_AUTO_SELECT_READ = 0x082C5330
SYS_CNF_TABLE_LOAD = 0x082C5824
CONFIG_METADATA_BASE = 0x09624FB0
CONFIG_ITEM_COUNT = 38


@dataclass(frozen=True)
class CnfTableSpec:
    identifier: str
    logical_path: str
    relative_path_address: int
    pointer_slot: int
    header: bytes
    selector_condition: str


CNFTBL_SPECS = (
    CnfTableSpec(
        identifier="n2din",
        logical_path="X2J/CNFTBL/CONF08_N2DIN.BIN",
        relative_path_address=0x09C56124,
        pointer_slot=0x08D7EB58,
        header=b"CONF08_N2DIN11  ",
        selector_condition="(NaviType_Const & 0x07) == 0",
    ),
    CnfTableSpec(
        identifier="w2dinm",
        logical_path="X2J/CNFTBL/CONF08_W2DINM.BIN",
        relative_path_address=0x09C56140,
        pointer_slot=0x08D7EB5C,
        header=b"CONF08_W2DINM_6\x00",
        selector_condition=(
            "(NaviType_Const & 0x07) == 1 and (NaviType_Const & 0x18) == 0x10"
        ),
    ),
    CnfTableSpec(
        identifier="w2dind",
        logical_path="X2J/CNFTBL/CONF08_W2DIND.BIN",
        relative_path_address=0x09C5615C,
        pointer_slot=0x08D7EB60,
        header=b"CONF08_W2DIND14\x00",
        selector_condition=(
            "(NaviType_Const & 0x07) == 1 and (NaviType_Const & 0x18) != 0x10"
        ),
    ),
    CnfTableSpec(
        identifier="m3h",
        logical_path="X2J/CNFTBL/CONF08_M3H.BIN",
        relative_path_address=0x09C56178,
        pointer_slot=0x08D7EB64,
        header=b"CONF08_M3H_6\x00\x00\x00\x00",
        selector_condition="(NaviType_Const & 0x07) == 2",
    ),
    CnfTableSpec(
        identifier="premium",
        logical_path="X2J/CNFTBL/CONF08_PREMIUM.BIN",
        relative_path_address=0x09C56190,
        pointer_slot=0x08D7EB68,
        header=b"CONF08_PREIMUM_6",
        selector_condition="(NaviType_Const & 0x07) == 3",
    ),
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return int(mapping.address_to_offset(address, width))


def signed_u8(value: int) -> int:
    if value < 0 or value > 0xFF:
        raise AppImageError("byte displacement must fit in eight bits")
    return value - 0x100 if value & 0x80 else value


def byte_switch_targets(table_address: int, entries: bytes) -> list[int]:
    return [table_address + signed_u8(entry) for entry in entries]


def select_cnftbl_identifier(navi_type_const: int) -> str | None:
    family = navi_type_const & 0x07
    if family == 0:
        return "n2din"
    if family == 1:
        return "w2dinm" if (navi_type_const & 0x18) == 0x10 else "w2dind"
    if family == 2:
        return "m3h"
    if family == 3:
        return "premium"
    return None


def switch_case_target(
    data: bytes,
    mapping: AddressMap,
    table_address: int,
    case_number: int,
) -> dict[str, Any]:
    if case_number <= 0:
        raise AppImageError("configuration switch cases start at one")
    entry_address = table_address + (case_number - 1) * 2
    displacement = read_u16(
        data,
        address_offset(mapping, entry_address, 2),
    )
    return {
        "case": case_number,
        "entry_address": hex32(entry_address),
        "signed_displacement": signed_u16(displacement),
        "target": hex32(table_address + signed_u16(displacement)),
    }

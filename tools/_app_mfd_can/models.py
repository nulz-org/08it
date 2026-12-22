"""Data models and address constants for MFD CAN subscription verification."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 1
VCAN_INIT_ADDRESS = 0x09208148
VCAN_INIT_SIZE = 342
VCAN_REGISTER_ADDRESS = 0x092082F4
VCAN_REGISTER_SIZE = 134
FRAME_COPY_ADDRESS = 0x092073BC
FRAME_COPY_SIZE = 28
CURRENT_DATA_BASE = 0x0EC45CB4
CURRENT_STATUS_BASE = 0x0EC44B0C
CURRENT_UPDATE_ADDRESS = 0x09201DB8
CURRENT_UPDATE_SIZE = 2312
GETVAL_ADDRESS = 0x0920ED04
GETVAL_SIZE = 138
GETVAL_SWITCH_ADDRESS = 0x0920F8E0
GETVAL_SWITCH_SIZE = 0x670


@dataclass(frozen=True)
class BitSegment:
    byte_index: int
    mask: int
    source_lsb: int
    destination_lsb: int


@dataclass(frozen=True)
class CurrentBinding:
    field: str
    offset: int
    request_id: int | None = None
    role: str = "direct"


@dataclass(frozen=True)
class SignalSpec:
    identifier: str
    diagnostic_name: str
    raw_bits: int
    segments: tuple[BitSegment, ...]
    signed: bool = False
    scale_bits: int = 0x3F800000
    offset_bits: int = 0x00000000
    scale_text: str = "1"
    offset_text: str = "0"
    unit: str = "unresolved"
    unit_evidence: str = "unresolved"
    category: str = "numeric"
    current_bindings: tuple[CurrentBinding, ...] = ()


@dataclass(frozen=True)
class SemanticString:
    address: int
    text: str


@dataclass(frozen=True)
class FrameSpec:
    identifier: str
    diagnostic_name: str
    can_id: int
    registration_type: int
    buffer_address: int
    id_load_address: int
    buffer_load_address: int
    helper_load_address: int
    call_address: int
    type_load_address: int
    getter_address: int
    getter_size: int
    reader_address: int
    reader_size: int
    length_guard_minimum: int
    error_string: SemanticString
    semantic_strings: tuple[SemanticString, ...]
    signals: tuple[SignalSpec, ...]
    immediate_id: bool = False


def seg(
    byte_index: int,
    mask: int = 0xFF,
    source_lsb: int = 0,
    destination_lsb: int = 0,
) -> BitSegment:
    return BitSegment(byte_index, mask, source_lsb, destination_lsb)


def bind(
    field: str,
    offset: int,
    request_id: int | None = None,
    role: str = "direct",
) -> CurrentBinding:
    return CurrentBinding(field, offset, request_id, role)

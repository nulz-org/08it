"""Binary verification, signal decoding, and report analysis for MFD CAN frames."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_can.frames_core import CORE_FRAMES
from tools._app_mfd_can.frames_mfd import MFD_FRAMES
from tools._app_mfd_can.models import (
    CURRENT_DATA_BASE,
    CURRENT_STATUS_BASE,
    CURRENT_UPDATE_ADDRESS,
    CURRENT_UPDATE_SIZE,
    FRAME_COPY_ADDRESS,
    FRAME_COPY_SIZE,
    GETVAL_ADDRESS,
    GETVAL_SIZE,
    GETVAL_SWITCH_ADDRESS,
    GETVAL_SWITCH_SIZE,
    SCHEMA_VERSION,
    VCAN_INIT_ADDRESS,
    VCAN_INIT_SIZE,
    VCAN_REGISTER_ADDRESS,
    VCAN_REGISTER_SIZE,
    FrameSpec,
    SemanticString,
    SignalSpec,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    pc_relative_long_literal_address,
    pc_relative_word_literal_address,
    read_u16,
    read_u32,
    verify_input,
)

if TYPE_CHECKING:
    from pathlib import Path

FRAMES: tuple[FrameSpec, ...] = (*CORE_FRAMES, *MFD_FRAMES)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def code_record(
    data: bytes,
    mapping: AddressMap,
    address: int,
    size_bytes: int,
) -> dict[str, Any]:
    offset = address_offset(mapping, address, size_bytes)
    code = data[offset : offset + size_bytes]
    return {
        "address": hex32(address),
        "file_offset": hex_offset(offset),
        "size_bytes": size_bytes,
        "sha256": hashlib.sha256(code).hexdigest(),
    }


def expect_u16(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> int:
    value = read_u16(data, address_offset(mapping, address, 2))
    if value != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected 0x{expected:04x}, got 0x{value:04x}"
        )
    return value


def expect_u32(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> int:
    value = read_u32(data, address_offset(mapping, address, 4))
    if value != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected {hex32(expected)}, got {hex32(value)}"
        )
    return value


def expect_c_string(
    data: bytes,
    mapping: AddressMap,
    item: SemanticString,
) -> dict[str, Any]:
    encoded = item.text.encode("ascii") + b"\x00"
    offset = address_offset(mapping, item.address, len(encoded))
    if data[offset : offset + len(encoded)] != encoded:
        raise AppImageError(f"string mismatch at {hex32(item.address)}")
    return {
        "ascii": item.text,
        "address": hex32(item.address),
        "file_offset": hex_offset(offset),
    }


def resolve_pc_word_load(
    data: bytes,
    mapping: AddressMap,
    address: int,
    register: int,
) -> tuple[int, int, int]:
    opcode = read_u16(data, address_offset(mapping, address, 2))
    if opcode & 0xF000 != 0x9000 or (opcode >> 8) & 0xF != register:
        raise AppImageError(f"expected SH-4 mov.w at {hex32(address)}")
    literal_address = pc_relative_word_literal_address(address, opcode)
    value = read_u16(data, address_offset(mapping, literal_address, 2))
    return opcode, literal_address, value


def resolve_pc_long_load(
    data: bytes,
    mapping: AddressMap,
    address: int,
    register: int,
) -> tuple[int, int, int]:
    opcode = read_u16(data, address_offset(mapping, address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != register:
        raise AppImageError(f"expected SH-4 mov.l at {hex32(address)}")
    literal_address = pc_relative_long_literal_address(address, opcode)
    value = read_u32(data, address_offset(mapping, literal_address, 4))
    return opcode, literal_address, value


def verify_registration(
    data: bytes,
    mapping: AddressMap,
    frame: FrameSpec,
) -> dict[str, Any]:
    if frame.immediate_id:
        id_opcode = expect_u16(
            data,
            mapping,
            frame.id_load_address,
            0xE400 | frame.can_id,
            f"{frame.identifier} immediate CAN ID",
        )
        id_record: dict[str, Any] = {
            "instruction_address": hex32(frame.id_load_address),
            "opcode": f"0x{id_opcode:04x}",
            "source": "immediate",
            "value": f"0x{frame.can_id:03x}",
        }
    else:
        id_opcode, id_literal, can_id = resolve_pc_word_load(
            data,
            mapping,
            frame.id_load_address,
            9,
        )
        if can_id != frame.can_id:
            raise AppImageError(f"{frame.identifier} CAN ID mismatch")
        id_record = {
            "instruction_address": hex32(frame.id_load_address),
            "opcode": f"0x{id_opcode:04x}",
            "source": "word literal",
            "literal_address": hex32(id_literal),
            "value": f"0x{can_id:03x}",
        }

    buffer_opcode, buffer_literal, buffer_value = resolve_pc_long_load(
        data,
        mapping,
        frame.buffer_load_address,
        6,
    )
    if buffer_value != frame.buffer_address:
        raise AppImageError(f"{frame.identifier} subscription buffer mismatch")

    helper_opcode, helper_literal, helper_value = resolve_pc_long_load(
        data,
        mapping,
        frame.helper_load_address,
        1,
    )
    if helper_value != VCAN_REGISTER_ADDRESS:
        raise AppImageError(f"{frame.identifier} registration helper mismatch")

    expect_u16(
        data,
        mapping,
        frame.call_address,
        0x410B,
        f"{frame.identifier} registration call",
    )
    type_opcode = expect_u16(
        data,
        mapping,
        frame.type_load_address,
        0xE500 | frame.registration_type,
        f"{frame.identifier} registration type",
    )
    return {
        "can_id_load": id_record,
        "subscription_type": f"0x{frame.registration_type:02x}",
        "buffer_load": {
            "instruction_address": hex32(frame.buffer_load_address),
            "opcode": f"0x{buffer_opcode:04x}",
            "literal_address": hex32(buffer_literal),
            "value": hex32(buffer_value),
        },
        "helper_load": {
            "instruction_address": hex32(frame.helper_load_address),
            "opcode": f"0x{helper_opcode:04x}",
            "literal_address": hex32(helper_literal),
            "value": hex32(helper_value),
        },
        "call_address": hex32(frame.call_address),
        "type_opcode": f"0x{type_opcode:04x}",
    }


def float32(bits: int) -> float:
    return struct.unpack(">f", bits.to_bytes(4, "big"))[0]


def extract_raw(signal_spec: SignalSpec, payload: bytes) -> int:
    raw = 0
    for item in signal_spec.segments:
        if item.byte_index >= len(payload):
            raise AppImageError(
                f"payload is too short for {signal_spec.identifier}: "
                f"need byte {item.byte_index}"
            )
        component = (payload[item.byte_index] & item.mask) >> item.source_lsb
        raw |= component << item.destination_lsb
    if raw >= 1 << signal_spec.raw_bits:
        raise AppImageError(f"raw value exceeds {signal_spec.raw_bits} bits")
    if signal_spec.signed and raw & (1 << (signal_spec.raw_bits - 1)):
        raw -= 1 << signal_spec.raw_bits
    return raw


def decode_signal(signal_spec: SignalSpec, payload: bytes) -> tuple[int, float]:
    raw = extract_raw(signal_spec, payload)
    value = raw * float32(signal_spec.scale_bits) + float32(signal_spec.offset_bits)
    return raw, value


def maximum_referenced_byte(frame: FrameSpec) -> int:
    return max(
        item.byte_index
        for signal_spec in frame.signals
        for item in signal_spec.segments
    )


def signal_record(signal_spec: SignalSpec) -> dict[str, Any]:
    return {
        "id": signal_spec.identifier,
        "diagnostic_name": signal_spec.diagnostic_name,
        "category": signal_spec.category,
        "raw": {
            "bits": signal_spec.raw_bits,
            "signed": signal_spec.signed,
            "segments": [
                {
                    "byte_index": item.byte_index,
                    "mask": f"0x{item.mask:02x}",
                    "source_lsb": item.source_lsb,
                    "destination_lsb": item.destination_lsb,
                }
                for item in signal_spec.segments
            ],
        },
        "engineering_conversion": {
            "formula": f"raw * {signal_spec.scale_text} + {signal_spec.offset_text}",
            "scale_float32_hex": f"0x{signal_spec.scale_bits:08x}",
            "offset_float32_hex": f"0x{signal_spec.offset_bits:08x}",
            "unit": signal_spec.unit,
            "unit_evidence": signal_spec.unit_evidence,
        },
        "current_data_bindings": [
            {
                "field": item.field,
                "offset": f"0x{item.offset:02x}",
                "request_id": item.request_id,
                "role": item.role,
            }
            for item in signal_spec.current_bindings
        ],
    }


def frame_record(
    data: bytes,
    mapping: AddressMap,
    frame: FrameSpec,
) -> dict[str, Any]:
    max_byte = maximum_referenced_byte(frame)
    required_length = max_byte + 1
    return {
        "id": frame.identifier,
        "diagnostic_name": frame.diagnostic_name,
        "can_id": f"0x{frame.can_id:03x}",
        "registration": verify_registration(data, mapping, frame),
        "getter": code_record(data, mapping, frame.getter_address, frame.getter_size),
        "reader": code_record(
            data,
            mapping,
            frame.reader_address,
            frame.reader_size,
        ),
        "identified_by": expect_c_string(data, mapping, frame.error_string),
        "semantic_strings": [
            expect_c_string(data, mapping, item) for item in frame.semantic_strings
        ],
        "length_contract": {
            "accepted_minimum_bytes": frame.length_guard_minimum,
            "maximum_referenced_byte_index": max_byte,
            "required_bytes_for_all_references": required_length,
            "guard_covers_all_references": (
                frame.length_guard_minimum >= required_length
            ),
            "short_tail_behavior": (
                "The local eight-byte payload buffer is cleared before the reader "
                "copies exactly the received length. Missing accepted tail bytes "
                "therefore decode as zero."
            ),
        },
        "signals": [signal_record(item) for item in frame.signals],
    }


def validate_specs() -> None:
    ids = [frame.can_id for frame in FRAMES]
    if len(ids) != 12 or len(set(ids)) != len(ids):
        raise AppImageError("MFD CAN frame set must contain 12 unique IDs")
    for frame in FRAMES:
        signal_ids = [item.identifier for item in frame.signals]
        if len(signal_ids) != len(set(signal_ids)):
            raise AppImageError(f"duplicate signal ID in {frame.identifier}")
        for item in frame.signals:
            if item.raw_bits <= 0 or item.raw_bits > 32:
                raise AppImageError(f"invalid raw width for {item.identifier}")
            for part in item.segments:
                if part.mask < 1 or part.mask > 0xFF:
                    raise AppImageError(f"invalid mask for {item.identifier}")
                if part.source_lsb < 0 or part.destination_lsb < 0:
                    raise AppImageError(f"invalid shift for {item.identifier}")


def analyze_mfd_can(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    validate_specs()
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    expect_u32(
        data,
        mapping,
        0x092020EC,
        CURRENT_DATA_BASE,
        "current-data base literal",
    )
    expect_u32(
        data,
        mapping,
        0x092020F0,
        CURRENT_STATUS_BASE,
        "current-status base literal",
    )
    expect_u32(
        data,
        mapping,
        0x0920FAF4,
        CURRENT_DATA_BASE,
        "HDLMFD_Getval current-data base literal",
    )
    expect_u32(
        data,
        mapping,
        0x0920FAF8,
        CURRENT_STATUS_BASE,
        "HDLMFD_Getval current-status base literal",
    )
    frames = [frame_record(data, mapping, frame) for frame in FRAMES]
    incomplete_guards = [
        item["can_id"]
        for item in frames
        if not item["length_contract"]["guard_covers_all_references"]
    ]
    decoded_signals = [signal_spec for frame in FRAMES for signal_spec in frame.signals]
    bound_signals = [item for item in decoded_signals if item.current_bindings]
    direct_request_signals = [
        item
        for item in decoded_signals
        if any(binding.request_id is not None for binding in item.current_bindings)
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "vcan_initialization": {
            "function": code_record(data, mapping, VCAN_INIT_ADDRESS, VCAN_INIT_SIZE),
            "registration_helper": code_record(
                data,
                mapping,
                VCAN_REGISTER_ADDRESS,
                VCAN_REGISTER_SIZE,
            ),
            "registration_count": len(frames),
            "decoded_signal_count": len(decoded_signals),
        },
        "buffer_contract": {
            "frame_copy_function": code_record(
                data,
                mapping,
                FRAME_COPY_ADDRESS,
                FRAME_COPY_SIZE,
            ),
            "length_semantics": (
                "The reader returns a byte count and the shared copy function copies "
                "exactly that many bytes into a previously cleared eight-byte buffer."
            ),
            "getter_return_codes": {
                "0": "no unread ring record",
                "1": "frame decoded",
                "2": "received length below the getter guard",
                "3": "ring metadata status differs from 0x33",
                "4": "null output pointer",
            },
            "accepted_truncated_frame_ids": incomplete_guards,
            "truncation_effect": (
                "Accepted missing tail bytes are decoded as zero, not read beyond the "
                "cleared local buffer."
            ),
        },
        "frames": frames,
        "current_data_path": {
            "base_address": hex32(CURRENT_DATA_BASE),
            "status_base_address": hex32(CURRENT_STATUS_BASE),
            "update_function": code_record(
                data,
                mapping,
                CURRENT_UPDATE_ADDRESS,
                CURRENT_UPDATE_SIZE,
            ),
            "getval_dispatch": code_record(
                data,
                mapping,
                GETVAL_ADDRESS,
                GETVAL_SIZE,
            ),
            "getval_numeric_switch_region": code_record(
                data,
                mapping,
                GETVAL_SWITCH_ADDRESS,
                GETVAL_SWITCH_SIZE,
            ),
            "bound_signal_count": len(bound_signals),
            "direct_numeric_request_signal_count": len(direct_request_signals),
            "binding_scope": (
                "Bindings list direct writes performed by the 20 ms MFD update path. "
                "A null request ID means that no request in the verified numeric "
                "HDLMFD_Getval cases 1 through 31 directly selects that field."
            ),
        },
        "interpretation_limits": [
            "This report proves static behavior for one exact APP.BIN hash.",
            (
                "Diagnostic conversions prove the compiled arithmetic but do not by "
                "themselves prove physical units; inferred units are marked."
            ),
            (
                "NoticeType and manager behavior are reported separately by the CAN "
                "manager verifier. Physical SCPU bus mapping, source ECU topology, "
                "transmit periods, and timeout thresholds remain unresolved."
            ),
            (
                "The report does not prove that an R35 signal is present or compatible "
                "on the owned V36 bus."
            ),
            (
                "No CAN frame was transmitted and no firmware, configuration, storage "
                "medium, or target hardware was modified."
            ),
        ],
    }

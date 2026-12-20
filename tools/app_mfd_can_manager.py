#!/usr/bin/env python3
"""Verify the APP MFD registration ABI and lower VCAN receive path."""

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
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_c_string,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from .app_mfd_can import FRAMES, resolve_pc_long_load, validate_specs
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_c_string,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from app_mfd_can import FRAMES, resolve_pc_long_load, validate_specs


SCHEMA_VERSION = 1
MANAGER_TABLE_ADDRESS = 0x0C1D2498
MANAGER_COUNT_ADDRESS = 0x0A01EAD4
MANAGER_RECORD_SIZE = 0x20
MANAGER_RECORD_COUNT = 64
MANAGER_FIRST_OPERATIONAL_HANDLE = 1
MANAGER_LAST_OPERATIONAL_HANDLE = 63
VCAN_DISTINCT_RX_ID_CAPACITY = 64
VCAN_SUBSCRIBERS_PER_RX_ID = 10
VCAN_SERIALIZED_ID_BITS = 16

NOTICE_TYPES = {
    0x30: "every_frame",
    0x31: "difference",
    0x32: "cycle",
}


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class DebugStringSpec:
    identifier: str
    address: int
    required_fragment: str


REGIONS = (
    RegionSpec(
        "mgr_can_init",
        0x08B3E53C,
        58,
        "cbaf26b82be1d17dfccd458ef2bb6ef03ace60fc16e1a4e7ce9673553ff4ec20",
    ),
    RegionSpec(
        "mgr_can_default_request",
        0x08B3E5A0,
        88,
        "88f8238607c229db5be9c97e6d89b4fe394ae8d9a1e0897d3b05bbda5597d504",
    ),
    RegionSpec(
        "mgr_can_register",
        0x08B3E600,
        436,
        "d634126c8fe6afe960bc57043b0732810643b7341bb1bdf14ae7b7737347527a",
    ),
    RegionSpec(
        "mgr_can_start",
        0x08B3EA24,
        94,
        "cfcd4775fb91d8b4786099799fb856ec50b27f34ec2bd1ed99f2cee9e6ee8483",
    ),
    RegionSpec(
        "mgr_can_read",
        0x08B3EB90,
        132,
        "b4caab4b89c032509477ef278d5f2046dbc4ca2c2b962265f7d08a1f84e3ad8d",
    ),
    RegionSpec(
        "mgr_can_event_dispatch",
        0x08B3ECC4,
        274,
        "85b730ce6b88c610f9340a09d472a49e2d6d8a2bf3e3f015d36c2a04008721e4",
    ),
    RegionSpec(
        "mfd_vcan_registration_helper",
        0x092082F4,
        134,
        "93d4b9a56c4beb92ec307da8deb8c4f7b0edf53cc97b86a710465d553f8d5e13",
    ),
    RegionSpec(
        "mfd_vcan_callback",
        0x09207548,
        764,
        "c35355e259a29d34f68bb83e8703f16b0c1f7895d4142047b8f209c64eb9e347",
    ),
    RegionSpec(
        "can_generation_selector",
        0x082FE630,
        42,
        "4d94f5b7850faf8845566cd486029a2880a3efd32c2dfd4d2e9a6cd5b71baa7a",
    ),
    RegionSpec(
        "lower_vcan_default_dcb",
        0x082FE664,
        70,
        "52f562ae518a2d2347d1ace4bf4dd32aa2f1d3b55701230032f647fb28f72801",
    ),
    RegionSpec(
        "gdic_scpu_vcan_creator",
        0x08856F40,
        160,
        "b5f20445676aafb8a1e14826961a21e4719734973ad84c6e3e14d48848c3e52a",
    ),
    RegionSpec(
        "gdic_scpu_vcan_create_mb",
        0x08857894,
        704,
        "28f62d54c0cb0eb77c08c64d31124e75a4552ccbed0f038a9450c2d798238b43",
    ),
    RegionSpec(
        "gdic_scpu_vcan_normalize_dcb",
        0x08858FA4,
        100,
        "7f8e9469501147da17ee073f7b5df3a9845cd5b4afea99ba7f99e553d3b9d630",
    ),
    RegionSpec(
        "gdic_scpu_find_rx_id_group",
        0x08857BDC,
        42,
        "988dbe4396e4a349a8f4578e46c0acd68048b7d644abf38c972bc1d769ee1b0d",
    ),
    RegionSpec(
        "gdic_scpu_find_subscriber_slot",
        0x08857C08,
        50,
        "3df2139de48d84d7c535ba84ebe5a32a78184d19ccf4521af582737451df6fd0",
    ),
    RegionSpec(
        "gdic_scpu_find_free_rx_id_group",
        0x08857C3C,
        42,
        "e0b3b7da8823766d28a80cf16eea2cf87a93c067260b8e2c2f14635f7789532e",
    ),
    RegionSpec(
        "gdic_scpu_aggregate_rx_id_dcb",
        0x08858386,
        908,
        "eec7133ba4aa15c8aeb31b2649b8c1257e206be1f8757cabb5d450f6a9bda58f",
    ),
    RegionSpec(
        "gdic_scpu_serialize_rx_id_dcb",
        0x0885A560,
        230,
        "9b45de60118f4c8bfc35b8548aeec257fd8e3226b0d7e47bb7470a4d966aed5a",
    ),
)

DEBUG_STRINGS = (
    DebugStringSpec("dcb_rx_id", 0x09A94F08, "parameter 1 -> RX ID"),
    DebugStringSpec("dcb_notice_type", 0x09A94F30, "parameter 2 -> NoticeType"),
    DebugStringSpec("notice_every_frame", 0x09A94F60, "0:Eveytime"),
    DebugStringSpec("notice_difference", 0x09A94F90, "1:Difference"),
    DebugStringSpec("notice_cycle", 0x09A94FC0, "2:Cycle"),
    DebugStringSpec("dcb_tx_id", 0x09A94FEC, "parameter 3 -> TX ID"),
    DebugStringSpec("dcb_cycle_time", 0x09A95014, "parameter 4 -> Cycle Time"),
    DebugStringSpec("dcb_rx_diagnosis", 0x09A95044, "parameter 5 -> rxDiagnosis"),
    DebugStringSpec("rx_diagnosis_off", 0x09A95074, "0:MGR_CAN_DIAG_OFF"),
    DebugStringSpec("rx_diagnosis_on", 0x09A950AC, "1:MGR_CAN_DIAG_ON"),
    DebugStringSpec("manager_diagnosis", 0x09A950E4, "parameter 6 -> Mgr_CanDiag"),
)

REQUEST_LAYOUT = (
    (0x00, 4, "callback", "0x09207548"),
    (0x04, 4, "can_generation", 1),
    (0x08, 4, "receive_can_id", "per subscription"),
    (0x0C, 4, "receive_buffer_elements", 1),
    (0x10, 4, "transmit_can_id", -1),
    (0x14, 4, "notice_type", "0x30 or 0x31"),
    (0x18, 8, "difference_mask", "ffffffffffffffff"),
    (0x20, 4, "notice_cycle", 0),
    (0x24, 4, "manager_status_events", "0x31"),
)

LOWER_DCB_MAPPING = (
    (0x08, 0x00, "receive_can_id"),
    (0x0C, 0x08, "receive_buffer_elements"),
    (0x10, 0x0C, "transmit_can_id"),
    (0x14, 0x20, "notice_type"),
    (0x18, 0x24, "difference_mask"),
    (0x20, 0x2C, "notice_cycle"),
)

MANAGER_RECORD_LAYOUT = (
    (0x00, "callback"),
    (0x04, "driver_object"),
    (0x08, "file_descriptor"),
    (0x0C, "can_generation"),
    (0x10, "receive_can_id"),
    (0x14, "transmit_can_id"),
    (0x18, "manager_status_events"),
    (0x1C, "diagnostic_trace_enabled"),
)

EVENTS = {
    0x0100: "receive",
    0x0200: "send",
    0x0400: "status",
}

EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES = (
    0x08B3E59C,
    0x08B3E7E0,
    0x08B3E9EC,
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def verify_region(
    data: bytes,
    mapping: AddressMap,
    spec: RegionSpec,
) -> dict[str, Any]:
    offset = address_offset(mapping, spec.address, spec.size_bytes)
    region = data[offset : offset + spec.size_bytes]
    actual_sha256 = hashlib.sha256(region).hexdigest()
    if actual_sha256 != spec.sha256:
        raise AppImageError(
            f"{spec.identifier} hash mismatch at {hex32(spec.address)}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual_sha256,
    }


def verify_debug_string(
    data: bytes,
    mapping: AddressMap,
    spec: DebugStringSpec,
) -> dict[str, Any]:
    offset = address_offset(mapping, spec.address)
    text = read_c_string(data, offset, 128)
    if spec.required_fragment not in text:
        raise AppImageError(
            f"{spec.identifier} text mismatch at {hex32(spec.address)}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "ascii": text,
        "required_fragment": spec.required_fragment,
    }


def verify_pc_long_target(
    data: bytes,
    mapping: AddressMap,
    instruction_address: int,
    destination_register: int,
    expected_target: int,
    description: str,
) -> dict[str, str]:
    opcode, literal_address, target = resolve_pc_long_load(
        data,
        mapping,
        instruction_address,
        destination_register,
    )
    if target != expected_target:
        raise AppImageError(f"{description} target mismatch")
    return {
        "description": description,
        "instruction_address": hex32(instruction_address),
        "opcode": f"0x{opcode:04x}",
        "literal_address": hex32(literal_address),
        "target": hex32(target),
    }


def expect_u16(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> dict[str, str]:
    value = read_u16(data, address_offset(mapping, address, 2))
    if value != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected 0x{expected:04x}, got 0x{value:04x}"
        )
    return {
        "description": description,
        "address": hex32(address),
        "opcode": f"0x{value:04x}",
    }


def find_u32_literal_addresses(
    data: bytes,
    mapping: AddressMap,
    value: int,
) -> tuple[int, ...]:
    if value < 0 or value > 0xFFFFFFFF:
        raise AppImageError("32-bit literal value is out of range")
    needle = struct.pack("<I", value)
    result: list[int] = []
    start = 0
    while True:
        offset = data.find(needle, start)
        if offset < 0:
            break
        result.append(mapping.offset_to_address(offset, len(needle)))
        start = offset + 1
    return tuple(result)


def manager_handle_is_operational(handle: int) -> bool:
    return MANAGER_FIRST_OPERATIONAL_HANDLE <= handle <= MANAGER_LAST_OPERATIONAL_HANDLE


def classify_vcan_identifier(can_id: int) -> str:
    if can_id < 0 or can_id > 0x1FFFFFFF:
        raise AppImageError("CAN identifier must fit the 29-bit CAN range")
    if can_id <= 0x7FF:
        return "standard_11_bit_supported"
    if can_id <= 0xFFFF:
        return "serialized_16_bit_runtime_semantics_unverified"
    return "truncated_to_16_bits_unsupported"


def serialize_vcan_dcb_command(
    can_id: int,
    notice_type: int,
    *,
    rx_diagnosis: int = 0x31,
    transport_flag: int = 0,
    cycle: int = 0,
    difference_mask: bytes = b"\xff" * 8,
) -> bytes:
    if can_id < 0 or can_id > 0xFFFFFFFF:
        raise AppImageError("VCAN receive identifier must fit uint32")
    if notice_type not in NOTICE_TYPES:
        raise AppImageError("unsupported VCAN NoticeType")
    for name, value in (
        ("rx_diagnosis", rx_diagnosis),
        ("transport_flag", transport_flag),
        ("cycle", cycle),
    ):
        if value < 0 or value > 0xFF:
            raise AppImageError(f"{name} must fit uint8")
    if len(difference_mask) != 8:
        raise AppImageError("difference mask must contain exactly 8 bytes")

    packet = bytearray(15)
    packet[0] = 0x41
    packet[1] = notice_type
    packet[2] = rx_diagnosis
    packet[3] = transport_flag
    if notice_type == 0x32:
        packet[4] = cycle
    packet[5] = (can_id >> 8) & 0xFF
    packet[6] = can_id & 0xFF
    if notice_type == 0x31:
        packet[7:15] = difference_mask
        return bytes(packet)
    return bytes(packet[:7])


def instruction_checks(data: bytes, mapping: AddressMap) -> list[dict[str, str]]:
    return [
        verify_pc_long_target(
            data,
            mapping,
            0x09208318,
            1,
            0x09207548,
            "MFD helper callback",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x09208344,
            1,
            0x08B3E600,
            "MFD helper manager registration",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x09208358,
            1,
            0x08B3EA24,
            "MFD helper manager start",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x08B3E65C,
            1,
            0x082FE664,
            "manager lower DCB initializer",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x08B3E6B2,
            1,
            0x082FE630,
            "manager CAN generation selector",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x082FE63C,
            1,
            0x08856F40,
            "generation 1 VCAN creator",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x082FE64C,
            1,
            0x0834050C,
            "generation 0 HCAN2 creator",
        ),
        verify_pc_long_target(
            data,
            mapping,
            0x08856F80,
            1,
            0x08857894,
            "GDIC SCPU CreateMB",
        ),
        expect_u16(
            data,
            mapping,
            0x08B3E6A2,
            0xE13F,
            "manager highest record index constant",
        ),
        expect_u16(
            data,
            mapping,
            0x08857BE8,
            0xE33F,
            "VCAN highest RX ID group index constant",
        ),
        expect_u16(
            data,
            mapping,
            0x08857C18,
            0xE709,
            "VCAN highest subscriber index constant",
        ),
    ]


def request_layout_records() -> list[dict[str, Any]]:
    return [
        {
            "offset": f"0x{offset:02x}",
            "size_bytes": size,
            "field": field,
            "mfd_value": value,
        }
        for offset, size, field, value in REQUEST_LAYOUT
    ]


def lower_mapping_records() -> list[dict[str, Any]]:
    return [
        {
            "request_offset": f"0x{request_offset:02x}",
            "lower_dcb_offset": f"0x{lower_offset:02x}",
            "field": field,
        }
        for request_offset, lower_offset, field in LOWER_DCB_MAPPING
    ]


def manager_record_layout_records() -> list[dict[str, str]]:
    return [
        {"offset": f"0x{offset:02x}", "field": field}
        for offset, field in MANAGER_RECORD_LAYOUT
    ]


def mfd_registration_records() -> list[dict[str, Any]]:
    return [
        {
            "can_id": f"0x{frame.can_id:03x}",
            "notice_type": f"0x{frame.registration_type:02x}",
            "notice_semantics": NOTICE_TYPES[frame.registration_type],
            "ring_buffer": hex32(frame.buffer_address),
        }
        for frame in FRAMES
    ]


def analyze_mfd_can_manager(
    path: Path,
    record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    validate_specs()
    data, actual_sha256 = verify_input(path, record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    reviewed_regions = [verify_region(data, mapping, spec) for spec in REGIONS]
    debug_strings = [
        verify_debug_string(data, mapping, spec) for spec in DEBUG_STRINGS
    ]
    count_literals = find_u32_literal_addresses(data, mapping, MANAGER_COUNT_ADDRESS)
    if count_literals != EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES:
        raise AppImageError("MGR_CAN count literal inventory mismatch")

    registrations = mfd_registration_records()
    if [item["notice_type"] for item in registrations].count("0x30") != 2:
        raise AppImageError("unexpected MFD every-frame subscription count")
    if [item["notice_type"] for item in registrations].count("0x31") != 10:
        raise AppImageError("unexpected MFD difference subscription count")

    standard_example = serialize_vcan_dcb_command(0x59A, 0x31)
    every_frame_example = serialize_vcan_dcb_command(0x280, 0x30)
    extended_example_id = 0x01ABCDE
    extended_example = serialize_vcan_dcb_command(extended_example_id, 0x30)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
        },
        "mapping_base_address": hex32(mapping.base_address),
        "reviewed_code": reviewed_regions,
        "instruction_checks": instruction_checks(data, mapping),
        "diagnostic_help": debug_strings,
        "mfd_registration_request": {
            "size_bytes": 0x28,
            "fields": request_layout_records(),
            "subscriptions": registrations,
            "summary": {
                "every_frame_ids": ["0x280", "0x580"],
                "difference_ids": [
                    item["can_id"]
                    for item in registrations
                    if item["notice_semantics"] == "difference"
                ],
                "cycle_ids": [],
            },
            "existing_callback_constraint": (
                "The compiled MFD callback accepts exactly these 12 identifiers. "
                "Registering another identifier with the same callback is insufficient "
                "because its unknown-ID path returns before reading a payload."
            ),
        },
        "manager_abi": {
            "registration_function": hex32(0x08B3E600),
            "start_function": hex32(0x08B3EA24),
            "read_function": hex32(0x08B3EB90),
            "event_dispatch_function": hex32(0x08B3ECC4),
            "request_to_lower_dcb": lower_mapping_records(),
            "forced_lower_dcb_fields": [
                {
                    "offset": "0x30",
                    "value": "0x31",
                    "meaning": "receive diagnosis enabled",
                }
            ],
            "record_table": {
                "address": hex32(MANAGER_TABLE_ADDRESS),
                "record_size_bytes": MANAGER_RECORD_SIZE,
                "record_count": MANAGER_RECORD_COUNT,
                "operational_handle_min": MANAGER_FIRST_OPERATIONAL_HANDLE,
                "operational_handle_max": MANAGER_LAST_OPERATIONAL_HANDLE,
                "layout": manager_record_layout_records(),
            },
            "allocation_lifecycle": {
                "count_address": hex32(MANAGER_COUNT_ADDRESS),
                "count_literal_addresses": [hex32(item) for item in count_literals],
                "initial_count": 1,
                "reserved_record_index": 0,
                "behavior": (
                    "Initialization clears the 64-record table and sets the count to 1, "
                    "which reserves record index 0. Both verified registration variants "
                    "allocate the current count index and increment the count. Start, "
                    "read, and callback dispatch accept handles 1 through 63."
                ),
                "limit": (
                    "The verified direct count users contain no decrement. Indirect "
                    "cleanup and the live count for a selected vehicle configuration "
                    "remain unproven, so available runtime capacity must be measured."
                ),
            },
            "callback_contract": {
                "signature": [
                    "can_generation",
                    "can_id",
                    "event",
                    "status_or_driver_parameter",
                ],
                "events": {
                    f"0x{value:04x}": name for value, name in EVENTS.items()
                },
                "status_delivery_gate": "manager_status_events == 0x31",
                "receive_read_limit_bytes": 8,
                "execution_model": (
                    "MGR_CAN invokes the client callback synchronously from its driver "
                    "event dispatcher. The callback must copy data it needs before the "
                    "driver receive buffer is cleared."
                ),
            },
        },
        "vcan_backend": {
            "mfd_generation": 1,
            "generation_routes": {
                "0": "HCAN2 creator with physical channel argument fixed to 0",
                "1": "GDIC_Scpu virtual CAN creator",
            },
            "physical_bus_limit": (
                "The MFD request selects generation 1, not a physical CAN channel. "
                "The physical bus mapping behind the SCPU VCAN transport is not "
                "parameterized by this registration request."
            ),
            "notice_types": {
                f"0x{value:02x}": meaning for value, meaning in NOTICE_TYPES.items()
            },
            "capacity": {
                "distinct_receive_id_groups": VCAN_DISTINCT_RX_ID_CAPACITY,
                "subscribers_per_receive_id": VCAN_SUBSCRIBERS_PER_RX_ID,
                "receive_buffer_elements_min": 1,
                "receive_buffer_elements_max": 20,
                "invalid_receive_buffer_elements_default": 4,
            },
            "identifier_encoding": {
                "manager_field_bits": 32,
                "scpu_command_bits": VCAN_SERIALIZED_ID_BITS,
                "byte_order": "big",
                "standard_11_bit_ids": "supported",
                "values_0x800_through_0xffff": (
                    "serialized, but physical and virtual runtime semantics are unverified"
                ),
                "extended_29_bit_ids": (
                    "unsupported by this path because only the low 16 bits are serialized"
                ),
                "examples": [
                    {
                        "input_id": "0x59a",
                        "class": classify_vcan_identifier(0x59A),
                        "notice_type": "0x31",
                        "command_hex": standard_example.hex(),
                    },
                    {
                        "input_id": "0x280",
                        "class": classify_vcan_identifier(0x280),
                        "notice_type": "0x30",
                        "command_hex": every_frame_example.hex(),
                    },
                    {
                        "input_id": f"0x{extended_example_id:08x}",
                        "class": classify_vcan_identifier(extended_example_id),
                        "encoded_id": f"0x{extended_example_id & 0xffff:04x}",
                        "command_hex": extended_example.hex(),
                    },
                ],
            },
        },
        "mfd_callback_path": {
            "required_generation": 1,
            "accepted_can_ids": [item["can_id"] for item in registrations],
            "unknown_can_id_behavior": "log error and return without reading",
            "status_event": (
                "Store the supplied status for the selected ring and diagnose values "
                "other than 0x33."
            ),
            "receive_event": (
                "Read at most eight bytes through MGR_CAN, copy the payload, length, "
                "and timestamp into the selected hard-coded ring, then clear the "
                "manager receive buffer."
            ),
            "consumer": (
                "The callback does not run an MFD decoder. The existing 20 ms MFD "
                "update path drains the hard-coded rings and calls their getters."
            ),
        },
        "implementation_consequences": [
            (
                "A fixed rebind can reuse an existing registration, ring, decoder, and "
                "current-data field if the source payload is compatible."
            ),
            (
                "A new CAN ID cannot be added by appending a call to the existing MFD "
                "helper alone. The callback switch, ring state, and consumer path must "
                "also be extended, or the new registration must use a new callback."
            ),
            (
                "A descriptor producer should create one manager registration per "
                "unique standard CAN ID and decode all configured fields for that ID "
                "from one copied payload."
            ),
            (
                "NoticeType 0x30 is the conservative choice when timeout freshness "
                "depends on seeing repeated identical frames. NoticeType 0x31 suppresses "
                "unchanged payload notifications according to the compiled Difference "
                "contract."
            ),
            (
                "The live manager count must be checked before allocating new handles; "
                "the static maximum does not prove free capacity in a vehicle-specific "
                "startup configuration."
            ),
            (
                "The recovered APP path cannot subscribe to a 29-bit extended CAN ID."
            ),
        ],
        "interpretation_limits": [
            "This report proves static behavior for one exact APP.BIN hash.",
            (
                "Generation 1 proves routing through the GDIC_Scpu VCAN implementation, "
                "not the physical bus or gateway topology behind that implementation."
            ),
            (
                "The manager maximum and VCAN table dimensions do not prove the number "
                "of free entries at runtime."
            ),
            (
                "The callback call chain establishes synchronous data ownership but does "
                "not identify a named operating-system task for every driver event."
            ),
            (
                "No CAN frame was transmitted and no firmware, configuration, storage "
                "medium, or target hardware was modified."
            ),
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN size and SHA-256",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_mfd_can_manager(args.app, record, args.manifest_path)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

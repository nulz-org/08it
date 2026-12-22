"""Verification and report analysis for the APP MFD CAN manager path."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_can_manager.specs import (
    DEBUG_STRINGS,
    EVENTS,
    EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES,
    LOWER_DCB_MAPPING,
    MANAGER_COUNT_ADDRESS,
    MANAGER_FIRST_OPERATIONAL_HANDLE,
    MANAGER_LAST_OPERATIONAL_HANDLE,
    MANAGER_RECORD_COUNT,
    MANAGER_RECORD_LAYOUT,
    MANAGER_RECORD_SIZE,
    MANAGER_TABLE_ADDRESS,
    NOTICE_TYPES,
    PC_LONG_TARGET_CHECKS,
    REGIONS,
    REQUEST_LAYOUT,
    SCHEMA_VERSION,
    VCAN_DISTINCT_RX_ID_CAPACITY,
    VCAN_SERIALIZED_ID_BITS,
    VCAN_SUBSCRIBERS_PER_RX_ID,
    DebugStringSpec,
    PcLongTargetSpec,
    RegionSpec,
)
from tools.app_image import (
    DEFAULT_MANIFEST_PATH,
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    read_c_string,
    read_u16,
    read_u32,
    verify_input,
)
from tools.app_mfd_can import FRAMES, resolve_pc_long_load, validate_specs

if TYPE_CHECKING:
    from pathlib import Path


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
        raise AppImageError(f"{spec.identifier} hash mismatch at {hex32(spec.address)}")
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
        raise AppImageError(f"{spec.identifier} text mismatch at {hex32(spec.address)}")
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
    spec: PcLongTargetSpec,
) -> dict[str, str]:
    opcode, literal_address, target = resolve_pc_long_load(
        data,
        mapping,
        spec.instruction_address,
        spec.destination_register,
    )
    if target != spec.expected_target:
        raise AppImageError(f"{spec.description} target mismatch")
    return {
        "description": spec.description,
        "instruction_address": hex32(spec.instruction_address),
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


def serialize_vcan_dcb_command(  # noqa: PLR0913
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
    checks = [
        verify_pc_long_target(data, mapping, spec) for spec in PC_LONG_TARGET_CHECKS
    ]
    checks.extend(
        [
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
    )
    return checks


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
    debug_strings = [verify_debug_string(data, mapping, spec) for spec in DEBUG_STRINGS]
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
                "events": {f"0x{value:04x}": name for value, name in EVENTS.items()},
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
                        "encoded_id": f"0x{extended_example_id & 0xFFFF:04x}",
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
            "The recovered APP path cannot subscribe to a 29-bit extended CAN ID.",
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

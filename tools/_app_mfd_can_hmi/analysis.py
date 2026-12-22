"""Binary verification and report generation for APP-only MFD CAN HMI paths."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING, Any

from tools._app_mfd_can_hmi.models import field_contracts, gear_mapping_records
from tools._app_mfd_can_hmi.specs import (
    CATALOG_POINTERS,
    DISTANCE_KM_PER_MILE,
    DUMMY_TABLES,
    PRESSURE_HELP,
    PRESSURE_KGF_DIVISOR_KPA,
    PRESSURE_MODE_NAMES,
    PRESSURE_PSI_DIVISOR_KPA,
    PRESSURE_STATUS_STRINGS,
    REGIONS,
    SCHEMA_VERSION,
    RegionSpec,
)
from tools.app_image import (
    AddressMap,
    AppImageError,
    hex32,
    hex_offset,
    read_u16,
    read_u32,
    verify_input,
)
from tools.app_mfd_can import analyze_mfd_can
from tools.app_mfd_hmi_sources import analyze_app as analyze_hmi_sources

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
    digest = hashlib.sha256(region).hexdigest()
    if digest != spec.sha256:
        raise AppImageError(
            f"{spec.identifier} sha256 mismatch at {hex32(spec.address)}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": digest,
    }


def verify_getval_request_site(
    data: bytes,
    mapping: AddressMap,
    request: int,
    immediate_address: int,
    call_address: int,
) -> dict[str, Any]:
    expected_immediate = 0xE400 | request
    actual_immediate = read_u16(
        data,
        address_offset(mapping, immediate_address, 2),
    )
    if actual_immediate != expected_immediate:
        raise AppImageError(
            f"Getval request {request} immediate mismatch at {hex32(immediate_address)}"
        )
    actual_call = read_u16(data, address_offset(mapping, call_address, 2))
    if actual_call != 0x410B:
        raise AppImageError(f"Getval call mismatch at {hex32(call_address)}")
    return {
        "request": request,
        "immediate_address": hex32(immediate_address),
        "immediate_file_offset": hex_offset(
            address_offset(mapping, immediate_address, 2)
        ),
        "immediate_opcode": f"0x{actual_immediate:04x}",
        "call_address": hex32(call_address),
        "call_opcode": f"0x{actual_call:04x}",
    }


def verify_hmi_vcan_requests(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    for pointer_address in (0x091E4C7C, 0x091E50FC):
        actual = read_u32(data, address_offset(mapping, pointer_address, 4))
        if actual != 0x0920ED04:
            raise AppImageError(
                f"HDLMFD_Getval pointer mismatch at {hex32(pointer_address)}"
            )

    def sites(specs: tuple[tuple[int, int, int], ...]) -> list[dict[str, Any]]:
        return [
            verify_getval_request_site(data, mapping, request, immediate, call)
            for request, immediate, call in specs
        ]

    return {
        "dispatcher_address": hex32(0x0920ED04),
        "fuel_remainder": {
            "internal_source_mode": 0,
            "consumed_requests_in_call_order": sites(
                (
                    (25, 0x091E4ECA, 0x091E4F78),
                    (58, 0x091E4FA0, 0x091E4FA2),
                    (57, 0x091E4FD0, 0x091E4FD2),
                )
            ),
            "dummy_mode_requests_in_call_order": sites(
                (
                    (25, 0x091E4ECA, 0x091E4F3A),
                    (26, 0x091E4F44, 0x091E4F56),
                )
            ),
        },
        "gear_position": {
            "internal_source_mode": 0,
            "consumed_requests_in_call_order": sites(
                (
                    (12, 0x091E49E2, 0x091E4B44),
                    (51, 0x091E4B6E, 0x091E4B70),
                    (52, 0x091E4BD0, 0x091E4BD2),
                )
            ),
            "discarded_reads_in_call_order": sites(
                (
                    (13, 0x091E4B90, 0x091E4B92),
                    (2, 0x091E4B9E, 0x091E4BA0),
                    (20, 0x091E4BAC, 0x091E4BAE),
                )
            ),
            "discarded_read_limit": (
                "These calls write the common temporary output, but their values "
                "are overwritten or ignored before the packed gear result is returned."
            ),
        },
    }


def read_c_string_at_address(
    data: bytes,
    mapping: AddressMap,
    address: int,
    limit: int = 128,
) -> str:
    offset = address_offset(mapping, address)
    end = data.find(b"\x00", offset, min(offset + limit, len(data)))
    if end < 0:
        raise AppImageError(f"unterminated string at {hex32(address)}")
    try:
        return data[offset:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise AppImageError(f"non-ASCII string at {hex32(address)}") from error


def verify_string(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: str,
) -> dict[str, Any]:
    actual = read_c_string_at_address(data, mapping, address)
    if actual != expected:
        raise AppImageError(f"string mismatch at {hex32(address)}")
    return {
        "address": hex32(address),
        "file_offset": hex_offset(address_offset(mapping, address)),
        "text": actual,
    }


def verify_catalog(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    records = []
    for item in CATALOG_POINTERS:
        actual_pointer = read_u32(
            data,
            address_offset(mapping, item.pointer_address, 4),
        )
        if actual_pointer != item.string_address:
            raise AppImageError(
                f"catalog pointer mismatch at {hex32(item.pointer_address)}"
            )
        string = verify_string(data, mapping, item.string_address, item.text)
        records.append(
            {
                "id": item.identifier,
                "pointer_address": hex32(item.pointer_address),
                "pointer_file_offset": hex_offset(
                    address_offset(mapping, item.pointer_address, 4)
                ),
                "string": string,
            }
        )

    kgf_records = []
    expected_kgf = b"kgf/cm\xb2\x00"
    for address in (0x098D926C, 0x098D92C4):
        offset = address_offset(mapping, address, len(expected_kgf))
        actual = data[offset : offset + len(expected_kgf)]
        if actual != expected_kgf:
            raise AppImageError(f"kgf/cm^2 label mismatch at {hex32(address)}")
        kgf_records.append(
            {
                "address": hex32(address),
                "file_offset": hex_offset(offset),
                "raw_hex": actual.hex(),
                "ascii_safe_text": "kgf/cm^2",
            }
        )
    return {
        "catalog_entries": records,
        "kgf_per_square_centimeter_labels": kgf_records,
        "association_limit": (
            "The catalog co-locates MFD labels and units. It does not by itself "
            "prove the locale-selected string for every runtime widget."
        ),
    }


def verify_pressure_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    help_records = [
        verify_string(data, mapping, address, text) for address, text in PRESSURE_HELP
    ]
    status_records = [
        verify_string(data, mapping, address, text)
        for address, text in PRESSURE_STATUS_STRINGS
    ]

    constants = []
    for identifier, address, raw_hex, value in (
        ("psi_kpa_divisor", 0x091E8E78, "14ae47e17a941b40", PRESSURE_PSI_DIVISOR_KPA),
        ("kgf_kpa_divisor", 0x091E8E84, "c74b378941845840", PRESSURE_KGF_DIVISOR_KPA),
        ("km_per_mile", 0x091E8EF0, "a038807edfbff93f", DISTANCE_KM_PER_MILE),
    ):
        offset = address_offset(mapping, address, 8)
        raw = data[offset : offset + 8]
        if raw.hex() != raw_hex or struct.unpack("<d", raw)[0] != value:
            raise AppImageError(f"{identifier} constant mismatch")
        constants.append(
            {
                "id": identifier,
                "address": hex32(address),
                "file_offset": hex_offset(offset),
                "raw_hex": raw.hex(),
                "float64": value,
            }
        )

    override_address = 0x0A1707D8
    if read_u32(data, address_offset(mapping, override_address, 4)) != 99:
        raise AppImageError("initial pressure override is not sentinel 99")

    modes = []
    for mode, name in PRESSURE_MODE_NAMES.items():
        if mode == 0:
            oil_formula = "trunc(p * 1000 / 6.895)"
            boost_formula = "trunc((B0 - 101) * 100 / 6.895)"
        elif mode in (1, 2):
            oil_formula = "trunc(p * 1000)"
            boost_formula = "trunc((B0 - 101) * 100)"
        else:
            oil_formula = "trunc(p * 100000 / 98.0665)"
            boost_formula = "trunc((B0 - 101) * 10000 / 98.0665)"
        modes.append(
            {
                "console_p2": mode + 1,
                "internal_code": mode,
                "name": name,
                "engine_oil_pressure_result": oil_formula,
                "boost_pressure_result": boost_formula,
            }
        )

    return {
        "console_help": help_records,
        "status_strings": status_records,
        "runtime_override": {
            "setter_address": hex32(0x091E2054),
            "getter_address": hex32(0x091E2094),
            "storage_address": hex32(override_address),
            "initial_value": 99,
            "valid_console_values": [1, 2, 3, 4],
            "stored_transform": "internal code = console p2 - 1",
            "command_executed": False,
        },
        "modes": modes,
        "constants": constants,
        "shared_numeric_path": (
            "KPA and BAR use the same numeric conversion inside 0x091e8de8; "
            "their presentation distinction is downstream."
        ),
    }


def verify_dummy_tables(data: bytes, mapping: AddressMap) -> list[dict[str, Any]]:
    records = []
    for identifier, (address, expected_values) in DUMMY_TABLES.items():
        offset = address_offset(mapping, address, 2 + len(expected_values) * 2)
        count = read_u16(data, offset)
        if count != len(expected_values):
            raise AppImageError(f"dummy table count mismatch for {identifier}")
        values = struct.unpack_from(f"<{count}h", data, offset + 2)
        if values != expected_values:
            raise AppImageError(f"dummy table mismatch for {identifier}")
        records.append(
            {
                "id": identifier,
                "address": hex32(address),
                "file_offset": hex_offset(offset),
                "count": count,
                "minimum": min(values),
                "maximum": max(values),
                "sequence": list(values),
            }
        )
    return records


def selected_frame_records(can_report: dict[str, Any]) -> list[dict[str, Any]]:
    records = [
        item for item in can_report["frames"] if item["can_id"] in ("0x59a", "0x2d5")
    ]
    if [item["can_id"] for item in records] != ["0x59a", "0x2d5"]:
        raise AppImageError("selected APP-only frame records are missing")
    return records


def selected_hmi_records(hmi_report: dict[str, Any]) -> list[dict[str, Any]]:
    identifiers = {
        "engine_coolant_temperature",
        "engine_oil_temperature",
        "engine_oil_pressure",
        "transmission_oil_pressure",
        "transmission_oil_temperature",
        "boost_pressure",
        "vehicle_speed",
        "torque_distribution",
        "fuel_remainder",
        "gear_position",
    }
    records = [
        item
        for item in hmi_report["runtime_retrieval"]["reviewed_content_slots"]
        if item["id"] in identifiers
    ]
    if {item["id"] for item in records} != identifiers:
        raise AppImageError("selected HMI content records are missing")
    return records


def analyze_app(
    path: Path,
    manifest_record: dict[str, Any],
    logical_path: str,
) -> dict[str, Any]:
    can_report = analyze_mfd_can(path, manifest_record, logical_path)
    hmi_report = analyze_hmi_sources(path, manifest_record, logical_path)
    data, actual_sha256 = verify_input(path, manifest_record)
    mapping = AddressMap(read_u32(data, 0x10), len(data))

    regions = [verify_region(data, mapping, item) for item in REGIONS]
    pressure = verify_pressure_contract(data, mapping)
    catalog = verify_catalog(data, mapping)
    dummy_tables = verify_dummy_tables(data, mapping)
    hmi_vcan_requests = verify_hmi_vcan_requests(data, mapping)

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
        },
        "verified_regions": regions,
        "selected_can_frames": selected_frame_records(can_report),
        "selected_hmi_content": selected_hmi_records(hmi_report),
        "hmi_vcan_request_contracts": hmi_vcan_requests,
        "display_resource_catalog": catalog,
        "pressure_unit_contract": pressure,
        "field_contracts": field_contracts(),
        "gear_range_mapping": {
            "packer_address": hex32(0x091E5BE0),
            "records": gear_mapping_records(),
            "physical_label_limit": (
                "The compiled mapping proves code groups and result bits, but not "
                "the vehicle-side label assigned to every raw range code."
            ),
        },
        "fuel_remainder_composite": {
            "packer_address": hex32(0x091E5E34),
            "bits_0_15": "whole distance to empty from 0x2de",
            "bits_16_30": "truncated 0x2d5 fuel-gauge value",
            "bit_31": "0x5c5 low-fuel flag",
            "distance_modes": [
                {
                    "selector_code": "0x20",
                    "conversion": "trunc(raw_tenths / 10)",
                },
                {
                    "selector_code": "0x10",
                    "conversion": "trunc(trunc(raw_tenths / 1.609344) / 10)",
                },
            ],
        },
        "dummy_tables": dummy_tables,
        "findings": [
            (
                "Frames 0x59a and 0x2d5 feed ten named HMI content paths, "
                "including temperature, pressure, speed, boost, gear, torque, "
                "fuel, and coolant results."
            ),
            (
                "Engine oil pressure uses a four-mode PSI/KPA/BAR/KGF converter. "
                "KPA and BAR share one numeric conversion and are distinguished "
                "outside that helper."
            ),
            (
                "Boost subtracts 101 before the same pressure conversion, divides "
                "the result by 10, and rejects raw value 255."
            ),
            (
                "The gear path combines speed from 0x59a with range and refusal "
                "state from 0x2d5 in a packed HMI word."
            ),
            (
                "Fuel remainder is a three-frame composite: fuel from 0x2d5, "
                "distance to empty from 0x2de, and low-fuel state from 0x5c5."
            ),
        ],
        "interpretation_limits": [
            (
                "APP static analysis proves receiver extraction, validation, and "
                "HMI result encodings. It does not prove the native transmitter ECU, "
                "period, reserved values, or physical scale of every raw field."
            ),
            (
                "The packed HMI result is an input to downstream rendering, not a "
                "pixel-level proof of formatting or clamping."
            ),
            (
                "The x100kPa, MPa, km/h, percent, and kgf/cm^2 resources constrain "
                "interpretation, but locale and widget selection remain separate "
                "runtime questions."
            ),
            (
                "Exact physical labels for all ATCVT range-code groups require an "
                "existing capture artifact correlated with selector state or a "
                "traceable native source definition."
            ),
        ],
        "next_runtime_evidence": [
            (
                "Passively record the owned V36 bus to determine whether 0x59a and "
                "0x2d5 are present and establish the target baseline."
            ),
            (
                "Obtain a traceable native sender definition, compatible firmware, "
                "or existing timestamped capture artifact before assigning source "
                "ECU, period, physical scale, or range labels."
            ),
            (
                "Use the verified result encodings to build software-equivalent test "
                "vectors and a controlled source-override producer without requiring "
                "native R35 traffic."
            ),
        ],
        "safety": {
            "app_modified": False,
            "console_command_executed": False,
            "can_frame_transmitted": False,
            "configuration_modified": False,
            "storage_media_modified": False,
            "target_hardware_modified": False,
        },
    }

#!/usr/bin/env python3
"""Verify final HMI encodings for the APP-only MFD CAN frames."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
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
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from .app_mfd_can import analyze_mfd_can
    from .app_mfd_hmi_sources import analyze_app as analyze_hmi_sources
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from app_mfd_can import analyze_mfd_can
    from app_mfd_hmi_sources import analyze_app as analyze_hmi_sources


SCHEMA_VERSION = 1

PRESSURE_PSI_DIVISOR_KPA = 6.895
PRESSURE_KGF_DIVISOR_KPA = 98.0665
DISTANCE_KM_PER_MILE = 1.609344

PRESSURE_MODE_NAMES = {
    0: "PSI",
    1: "KPA",
    2: "BAR",
    3: "KGF",
}


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class CatalogPointer:
    identifier: str
    pointer_address: int
    string_address: int
    text: str


REGIONS = (
    RegionSpec(
        "pressure_override_setter",
        0x091E2054,
        56,
        "9876c3767c90e80e6f5b954a25d974a8c12711ae270c091fd400883b23c87110",
    ),
    RegionSpec(
        "pressure_override_getter",
        0x091E2094,
        22,
        "3667a18477cb9673f2db8a4a8cd8d83c1a027234cf54d1aa4bd033927ccb7348",
    ),
    RegionSpec(
        "pressure_selector",
        0x091E8CF8,
        90,
        "67632c143a1bbfece0c2b40b25f22b02f836d793e14a2872a88d399e8e53c991",
    ),
    RegionSpec(
        "distance_selector",
        0x091E8D64,
        76,
        "8f6b878d1ebae0b864a85e76d8d4f034c82a44476d67f3752d3c2403e9c364f1",
    ),
    RegionSpec(
        "pressure_converter",
        0x091E8DE8,
        126,
        "193dd3e5cc74e0f1c42d6b3fe4331c0e72722e826b55b99b513790a15bc50880",
    ),
    RegionSpec(
        "temperature_identity_converter",
        0x091E8E8C,
        18,
        "52ba9cc085e9b7e4655abd99a166d2a8db8638b42db98f1057fc7824ca2b2e72",
    ),
    RegionSpec(
        "distance_converter",
        0x091E8EA4,
        72,
        "9c12d9ba81de7a3ca281be190e7272a37225cfeb65c7ed6fc58d36ffc617c95d",
    ),
    RegionSpec(
        "speed_and_gear_packer",
        0x091E5BE0,
        242,
        "7cd2c43b11cab24378669987c147e47397697571e293224a771df23b9034e3ec",
    ),
    RegionSpec(
        "fuel_remainder_packer",
        0x091E5E34,
        88,
        "f9ed15f4a6bd28357a2a86a88107ec63c124d9727eeedd36a50d888718ccc08e",
    ),
    RegionSpec(
        "getval_numeric_switch",
        0x0920F8E0,
        0x670,
        "b6bdab9a2b7115a266121c70a72e8e626283aed18dede5a73b21ac2dd6946915",
    ),
    RegionSpec(
        "getval_enum_switch",
        0x0920FFD4,
        90,
        "b146cdce148a160f9b4234a2027efc842cc4061d356a7aaf57eddebc935511c8",
    ),
    RegionSpec(
        "hmi_metric_decision_region",
        0x091E4556,
        4500,
        "41ed63eb18780cbf983d4e618e5e2ae1ff525477b9a88c30070273e16e84a049",
    ),
    RegionSpec(
        "display_resource_pointer_catalog",
        0x09FEEB80,
        256,
        "b0e665241431ff6566d79faf51564b66501e63d96c7efdcbe667ca23e5aeaa6d",
    ),
)


CATALOG_POINTERS = (
    CatalogPointer("speed_unit", 0x09FEEB98, 0x098C2C14, "km/h"),
    CatalogPointer("engine_oil_temperature", 0x09FEEBA8, 0x098C2BD8, "ENG OIL TEMP"),
    CatalogPointer("engine_oil_pressure", 0x09FEEBAC, 0x098C2BC8, "ENG OIL PRES"),
    CatalogPointer("transmission_oil_temperature", 0x09FEEBB0, 0x098C2BBC, "TM OIL TEMP"),
    CatalogPointer("transmission_oil_pressure", 0x09FEEBB4, 0x098C2BB0, "TM OIL PRES"),
    CatalogPointer("boost", 0x09FEEBE0, 0x098C2B84, "BOOST"),
    CatalogPointer("speed", 0x09FEEBE4, 0x098C2B7C, "SPEED"),
    CatalogPointer("fuel_range", 0x09FEEBE8, 0x098C2B70, "FUEL/RANGE"),
    CatalogPointer("front_torque", 0x09FEEBF4, 0x098C2B50, "FR.TORQUE"),
    CatalogPointer("boost_unit", 0x09FEEC14, 0x098C2B3C, "x100kPa"),
    CatalogPointer("fuel", 0x09FEEC30, 0x098C2B30, "FUEL"),
    CatalogPointer("percent", 0x09FEEC38, 0x098C2B20, "%"),
    CatalogPointer("pressure_unit", 0x09FEEC48, 0x098C2B14, "MPa"),
)


PRESSURE_HELP = (
    (0x09EFB28C, " p1=28  : UNIT TYPE(PRESS). p2=TYPE\n"),
    (0x09EFB2B4, "          p2 = 1     ( PSI )\n"),
    (0x09EFB2D4, "          p2 = 2     ( KPA )\n"),
    (0x09EFB2F4, "          p2 = 3     ( BAR )\n"),
    (0x09EFB314, "          p2 = 4     ( KGF )\n"),
)


PRESSURE_STATUS_STRINGS = (
    (0x09EFC5F4, "------Unit Type(Press) = PSI------\n"),
    (0x09EFC618, "------Unit Type(Press) = KPA------\n"),
    (0x09EFC63C, "------Unit Type(Press) = BAR------\n"),
    (0x09EFC660, "------Unit Type(Press) = KGF------\n"),
)


DUMMY_TABLES = {
    "engine_coolant_temperature": (
        0x0A170CFC,
        tuple(range(50, 131, 5)) + tuple(range(125, 49, -5)),
    ),
    "boost_pressure": (
        0x0A170D40,
        tuple(range(-100, 151, 10)) + tuple(range(140, -101, -10)),
    ),
    "engine_oil_temperature": (
        0x0A170F12,
        tuple(range(70, 151, 5)) + tuple(range(145, 69, -5)),
    ),
    "engine_oil_pressure": (
        0x0A170F56,
        tuple(range(0, 801, 20)) + tuple(range(780, -1, -20)),
    ),
    "shared_pressure_or_ratio": (
        0x0A170FFA,
        tuple(range(0, 101, 5)) + tuple(range(95, -1, -5)),
    ),
}


GETVAL_VALID_MAXIMUM = {
    "engine_coolant_temperature": 0xFE,
    "engine_oil_temperature": 0xFF,
    "engine_oil_pressure": 0xFF,
    "transmission_oil_pressure": 0x3F,
    "transmission_oil_temperature": 0xFF,
    "boost_pressure": 0xFE,
    "display_speed": 0xFFFE,
    "torque_distribution": 0xC8,
    "fuel_gauge": 0x02F8,
    "range_indication": 0x1D,
    "gear_shift_refused": 1,
}


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def require_range(identifier: str, raw: int) -> None:
    maximum = GETVAL_VALID_MAXIMUM[identifier]
    if not 0 <= raw <= maximum:
        raise AppImageError(
            f"{identifier} raw value must be between 0 and {maximum}"
        )


def pressure_convert(value: float, mode: int) -> float:
    if mode not in PRESSURE_MODE_NAMES:
        raise AppImageError("pressure mode must be between 0 and 3")
    if mode == 0:
        return value * 1000.0 / PRESSURE_PSI_DIVISOR_KPA
    if mode in (1, 2):
        return value * 1000.0
    return value * 100000.0 / PRESSURE_KGF_DIVISOR_KPA


def engine_oil_pressure_result(raw: int, mode: int) -> int:
    require_range("engine_oil_pressure", raw)
    pressure = raw * 0.003847 - 0.098
    return math.trunc(pressure_convert(pressure, mode))


def boost_pressure_result(raw: int, mode: int) -> int:
    require_range("boost_pressure", raw)
    return math.trunc(pressure_convert(float(raw) - 101.0, mode) / 10.0)


def temperature_result(raw: int, offset: int, identifier: str) -> int:
    require_range(identifier, raw)
    return math.trunc(float(raw + offset))


def transmission_oil_pressure_result(raw: int) -> int:
    require_range("transmission_oil_pressure", raw)
    value = raw * 0.1 * 1000.0
    if value < 0:
        return math.ceil(value - 0.5)
    return math.floor(value + 0.5)


def display_speed_result(raw: int) -> int:
    require_range("display_speed", raw)
    return math.trunc(raw * 0.01 * 100.0)


def torque_distribution_result(raw: int) -> int:
    require_range("torque_distribution", raw)
    return math.trunc(raw * 0.5)


def fuel_gauge_result(raw: int) -> int:
    require_range("fuel_gauge", raw)
    return math.trunc(raw * 0.1)


def distance_tenths_result(raw: int, distance_mode: int) -> int:
    if raw < 0 or raw > 0xFFFE:
        raise AppImageError("distance raw value must be between 0 and 65534")
    converted = raw
    if distance_mode == 0x10 and raw > 0:
        converted = math.trunc(raw / DISTANCE_KM_PER_MILE)
    elif distance_mode != 0x20:
        raise AppImageError("distance mode must be 0x10 or 0x20")
    return math.trunc(converted / 10)


def fuel_remainder_result(
    distance_whole_units: int,
    fuel_whole_units: int,
    low_fuel: int,
) -> int:
    if not 0 <= distance_whole_units <= 0xFFFF:
        raise AppImageError("distance result must fit in 16 bits")
    if not 0 <= fuel_whole_units <= 0x7FFF:
        raise AppImageError("fuel result must fit in 15 bits")
    if low_fuel not in (0, 1):
        raise AppImageError("low-fuel flag must be zero or one")
    return (
        distance_whole_units
        | (fuel_whole_units << 16)
        | (low_fuel << 31)
    )


def gear_display_code(range_code: int) -> tuple[int | None, bool]:
    if range_code in (14, 15, 30, 31) or not 0 <= range_code <= 31:
        raise AppImageError("range code is rejected by HDLMFD_Getval")
    code_map = {
        1: 7,
        2: 8,
        3: 9,
        8: 1,
        9: 2,
        10: 3,
        11: 4,
        12: 5,
        13: 6,
        16: 1,
        17: 2,
        18: 3,
        19: 4,
        20: 5,
        21: 6,
        24: 1,
        25: 2,
        26: 3,
        27: 4,
        28: 5,
        29: 6,
    }
    return code_map.get(range_code), 24 <= range_code <= 29


def gear_result_fields(
    speed_centi_units: int,
    range_code: int,
    shift_refused: int,
) -> dict[str, int | bool | None]:
    if not 0 <= speed_centi_units <= 0x3FFFF:
        raise AppImageError("speed result must fit in 18 bits")
    if shift_refused not in (0, 1):
        raise AppImageError("shift-refused flag must be zero or one")
    display_code, range_group_flag = gear_display_code(range_code)
    return {
        "speed_bits_0_17": speed_centi_units,
        "display_code_bits_22_27": display_code,
        "range_group_flag_bit_28": range_group_flag,
        "shift_refused_bit_29": bool(shift_refused),
    }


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
            f"Getval request {request} immediate mismatch at "
            f"{hex32(immediate_address)}"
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
        verify_string(data, mapping, address, text)
        for address, text in PRESSURE_HELP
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


def field_contracts() -> list[dict[str, Any]]:
    return [
        {
            "can_id": "0x59a",
            "signal": "engine_oil_temperature",
            "raw": "B0",
            "getval_request": 4,
            "accepted_raw_range": [0, 255],
            "getval_value": "B0 - 50",
            "hmi_content_id": 4,
            "hmi_result": "trunc(B0 - 50)",
            "result_range": [-50, 205],
            "unit_interpretation": "degrees Celsius",
            "unit_evidence": "decoder offset, temperature identity path, and display catalog",
        },
        {
            "can_id": "0x59a",
            "signal": "engine_oil_pressure",
            "raw": "B1",
            "getval_request": 5,
            "accepted_raw_range": [0, 255],
            "getval_value": "p = B1 * 0.003847 - 0.098",
            "hmi_content_id": 5,
            "hmi_result": "pressure-mode conversion of p, then truncation",
            "unit_interpretation": "p as MPa is the leading interpretation",
            "unit_evidence": "compiled conversion constants and MPa display resource; sender proof absent",
        },
        {
            "can_id": "0x59a",
            "signal": "transmission_oil_pressure",
            "raw": "B2[7:2]",
            "getval_request": 8,
            "accepted_raw_range": [0, 63],
            "getval_value": "raw * 0.1",
            "hmi_content_id": 6,
            "hmi_result": "round_half_away_from_zero(raw * 0.1 * 1000)",
            "result_range": [0, 6300],
            "unit_interpretation": "0.1 MPa per raw step is the leading interpretation",
            "unit_evidence": "compiled scale, MPa display resource, and plausible range; sender proof absent",
        },
        {
            "can_id": "0x59a",
            "signal": "transmission_oil_temperature",
            "raw": "B3",
            "getval_request": 7,
            "accepted_raw_range": [0, 255],
            "getval_value": "B3 - 40",
            "hmi_content_id": 7,
            "hmi_result": "trunc(B3 - 40)",
            "result_range": [-40, 215],
            "unit_interpretation": "degrees Celsius",
            "unit_evidence": "decoder offset, temperature identity path, and display catalog",
        },
        {
            "can_id": "0x59a",
            "signal": "display_speed",
            "raw": "(B5 << 8) | B6",
            "getval_request": 12,
            "accepted_raw_range": [0, 65534],
            "rejected_raw_values": [65535],
            "getval_value": "raw * 0.01",
            "hmi_content_id": 9,
            "hmi_result": "trunc(raw * 0.01 * 100), stored in packed bits 0..17",
            "unit_interpretation": "0.01 km/h per raw step",
            "unit_evidence": "compiled scale and km/h display resource; sender proof absent",
        },
        {
            "can_id": "0x2d5",
            "signal": "boost_pressure",
            "raw": "B0",
            "getval_request": 6,
            "accepted_raw_range": [0, 254],
            "rejected_raw_values": [255],
            "getval_value": "B0",
            "hmi_content_id": 8,
            "hmi_result": "pressure-mode conversion of B0 - 101, divide by 10, then truncation",
            "zero_raw_value": 101,
            "unit_interpretation": "B0 as absolute pressure with a 101 atmospheric offset is the leading interpretation",
            "unit_evidence": "compiled offset and x100kPa display resource; native-sender scale remains external to APP proof",
        },
        {
            "can_id": "0x2d5",
            "signal": "range_indication",
            "raw": "B2[5:1]",
            "getval_request": 51,
            "accepted_raw_values": list(range(0, 14)) + list(range(16, 30)),
            "rejected_raw_values": [14, 15, 30, 31],
            "hmi_content_id": 21,
            "hmi_result": "mapped display code in bits 22..27 plus group flag in bit 28",
            "unit_interpretation": "range-code groups are exact; P/R/N and drive-mode labels remain unproven",
        },
        {
            "can_id": "0x2d5",
            "signal": "gear_shift_refused",
            "raw": "B2[0]",
            "getval_request": 52,
            "accepted_raw_range": [0, 1],
            "hmi_content_id": 21,
            "hmi_result": "stored as packed bit 29",
            "unit_interpretation": "boolean shift-refused state from compiled diagnostic name",
        },
        {
            "can_id": "0x2d5",
            "signal": "torque_distribution_ratio",
            "raw": "B3",
            "getval_request": 14,
            "accepted_raw_range": [0, 200],
            "rejected_raw_range": [201, 255],
            "getval_value": "B3 * 0.5",
            "hmi_content_id": 11,
            "hmi_result": "trunc(B3 * 0.5)",
            "result_range": [0, 100],
            "unit_interpretation": "front torque distribution percent",
            "unit_evidence": "diagnostic name, FR.TORQUE label, percent resource, and bounded conversion",
        },
        {
            "can_id": "0x2d5",
            "signal": "fuel_gauge",
            "raw": "((B4 & 0x03) << 8) | B5",
            "getval_request": 25,
            "accepted_raw_range": [0, 760],
            "rejected_raw_range": [761, 1023],
            "getval_value": "raw * 0.1",
            "hmi_content_id": 12,
            "hmi_result": "trunc(raw * 0.1), stored in packed bits 16..30",
            "result_range": [0, 76],
            "unit_interpretation": "0.1 liter per raw step is plausible but not sender-proven",
            "composite_dependencies": {
                "bits_0_15": "0x2de distance to empty, converted to whole km or miles",
                "bits_16_30": "0x2d5 fuel gauge",
                "bit_31": "0x5c5 low-fuel flag",
            },
        },
        {
            "can_id": "0x2d5",
            "signal": "engine_coolant_temperature",
            "raw": "B6",
            "getval_request": 3,
            "accepted_raw_range": [0, 254],
            "rejected_raw_values": [255],
            "getval_value": "B6 - 40",
            "hmi_content_id": 3,
            "hmi_result": "trunc(B6 - 40)",
            "result_range": [-40, 214],
            "unit_interpretation": "degrees Celsius",
            "unit_evidence": "decoder offset, temperature identity path, and display catalog",
        },
    ]


def gear_mapping_records() -> list[dict[str, Any]]:
    records = []
    for raw in range(32):
        if raw in (14, 15, 30, 31):
            records.append(
                {
                    "range_code": raw,
                    "getval_status": "rejected",
                    "display_code": None,
                    "range_group_flag_bit_28": None,
                }
            )
            continue
        display_code, flag = gear_display_code(raw)
        records.append(
            {
                "range_code": raw,
                "getval_status": "accepted",
                "display_code": display_code,
                "range_group_flag_bit_28": flag,
            }
        )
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
                    "conversion": (
                        "trunc(trunc(raw_tenths / 1.609344) / 10)"
                    ),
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
        report = analyze_app(args.app, record, args.manifest_path)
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

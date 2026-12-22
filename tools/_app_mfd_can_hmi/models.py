"""Pure conversion models and field contracts for APP-only MFD CAN HMI values."""

from __future__ import annotations

import math
from typing import Any

from tools._app_mfd_can_hmi.specs import (
    DISTANCE_KM_PER_MILE,
    GETVAL_VALID_MAXIMUM,
    PRESSURE_KGF_DIVISOR_KPA,
    PRESSURE_MODE_NAMES,
    PRESSURE_PSI_DIVISOR_KPA,
)
from tools.app_image import AppImageError


def require_range(identifier: str, raw: int) -> None:
    maximum = GETVAL_VALID_MAXIMUM[identifier]
    if not 0 <= raw <= maximum:
        raise AppImageError(f"{identifier} raw value must be between 0 and {maximum}")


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
    return distance_whole_units | (fuel_whole_units << 16) | (low_fuel << 31)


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
            "accepted_raw_values": list(range(14)) + list(range(16, 30)),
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

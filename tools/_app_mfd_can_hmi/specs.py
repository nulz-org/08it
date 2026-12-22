"""Specifications and lookup constants for APP-only MFD CAN HMI encodings."""

from __future__ import annotations

from dataclasses import dataclass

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
    CatalogPointer(
        "transmission_oil_temperature", 0x09FEEBB0, 0x098C2BBC, "TM OIL TEMP"
    ),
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

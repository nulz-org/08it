"""Constants, specs, pure behavioral models, and dynamic-path records for VehicleType."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tools.app_image import AppImageError

SCHEMA_VERSION = 1
CODE_SCAN_END_ADDRESS = 0x09800000
SYS_CNF_AUTO_SELECT_READ = 0x082C5330
SYS_INFO_READ = 0x082CDBBC
GTR_NON_HEV_PREDICATE = 0x08A841F0
GTR_ELIGIBILITY_FLAG = 0x0A01CADC
SENSOR_PULSE_FILTER_FLAG = 0x09F7CD0A
VEHICLE_CAN_GENERATION_PREDICATE = 0x08C6C704
VEHICLE_TYPE_SERIALIZER = 0x08D7C3DC
PRB_CONDITIONAL_READER = 0x08C3B214

EXPECTED_AUTO_SELECT_LOAD_COUNT = 115
EXPECTED_AUTO_SELECT_STRUCTURAL_CALL_COUNT = 114
EXPECTED_AUTO_SELECT_INVENTORY_SHA256 = (
    "be7574de027fa8a34c7e647fdc86f43c9d1b4f4386955e07740983aa8212bcde"
)
KNOWN_LITERAL_POOL_FALSE_POSITIVE = 0x08A83F54


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class FixedReadSpec:
    identifier: str
    subsystem: str
    function_address: int
    target_load_address: int
    target_register: int
    target_literal_address: int
    data_id_load_address: int
    call_address: int
    width_load_address: int
    role: str
    effect_for_0x5245: str
    classification: str


REGIONS = (
    RegionSpec(
        "root_get_vehicle_type",
        0x08211578,
        64,
        "4a1ff89dcc7cdbfeb4140709aa46b2a2ba2548abaa267bd9d350509cdbd2e4e4",
    ),
    RegionSpec(
        "sensor_pulse_filter_init",
        0x08361584,
        256,
        "2574c55a205e6bb167d5b075d133371c184f5e66cca50791b75d9c74538d4f6a",
    ),
    RegionSpec(
        "sensor_pulse_filter_apply",
        0x0836171C,
        158,
        "4334064925da6cd9c18b9c6d0a830a45c455adaf18c24c7cc4e78e7197cc4522",
    ),
    RegionSpec(
        "sensor_pulse_filter_timer",
        0x08361840,
        70,
        "b6b25506a1042eabe8a269cd3a36b128994e7777eaa84c300a61cfb8fe1558b8",
    ),
    RegionSpec(
        "audio_vehicle_type_read_and_first_exception",
        0x08815FF4,
        224,
        "e1078c5090ae2a2f324514f91a2d847c967368864bb68938740492870a50212c",
    ),
    RegionSpec(
        "audio_second_model_exception",
        0x0881646C,
        88,
        "7c162b77de6881835dbe395775999283f3464aa3837430fd67ea37f1464a1d1d",
    ),
    RegionSpec(
        "gtr_non_hev_predicate",
        GTR_NON_HEV_PREDICATE,
        84,
        "71836d49d8e925e78ffda4f4610ae314956c221ababb3acc5ede1deaab041866",
    ),
    RegionSpec(
        "gtr_predicate_initialization",
        0x08B01986,
        24,
        "2b3ab6b260d39488483ac761b3d4e1e75d35a0066ee672d97533a7bd96c14627",
    ),
    RegionSpec(
        "gtr_resource_selection",
        0x08B01FBC,
        362,
        "e0df869d1beab8c9f5a65b5ecded261f74552638670b9273f9d9bfd496674d42",
    ),
    RegionSpec(
        "gtr_kind7_filter",
        0x08EE4946,
        26,
        "e25f4caedba396490b408ea16cbec7dda882988c518a32b3082d8349db400067",
    ),
    RegionSpec(
        "prb_conditional_vehicle_type",
        PRB_CONDITIONAL_READER,
        188,
        "054cdc0ab5fdbbaecc57d8a3051917593e1fcf1f16c4a5e1e3a519861edf31d8",
    ),
    RegionSpec(
        "vehicle_can_generation_predicate",
        VEHICLE_CAN_GENERATION_PREDICATE,
        62,
        "8dd304d69268a315f55b730586bb3a5bdda8a1c7269cfd9da0238b58a8c4961b",
    ),
    RegionSpec(
        "can_generation_evaluator_case",
        0x08C6C58E,
        24,
        "cea0964eacd1d5ea212cb8f8c7de1da7f562aae8ba31e8080b86dcc00a5150c9",
    ),
    RegionSpec(
        "configuration_diagnostic_dump",
        0x08C7FD40,
        106,
        "f76f3cb6c6b97846903b777a4b04bacf61582e5915a4d3296470cfe93b551ee6",
    ),
    RegionSpec(
        "vehicle_type_serializer",
        VEHICLE_TYPE_SERIALIZER,
        88,
        "e8cec956253e9bd225e43c703ab545b29d696b4ee1a3c9c14900b50071fa4b9d",
    ),
    RegionSpec(
        "dsss_configuration_check",
        0x0923E10C,
        392,
        "ccd238f5427cd8ad76f4de4e9ec39e75dd1d4a9b04aca7524403cc7c164099dc",
    ),
    RegionSpec(
        "isa_configuration_check",
        0x092533AC,
        358,
        "ce6e35181ae213e193fc9441319978080ac1214ff1d4ceac1fd3d56429344c2d",
    ),
)

FIXED_READS = (
    FixedReadSpec(
        "root_get_vehicle_type",
        "APP secondary-entry configuration",
        0x08211578,
        0x08211580,
        1,
        0x082115AC,
        0x08211582,
        0x08211586,
        0x08211588,
        "Returns the effective VehicleType used by the secondary APP entry.",
        (
            "The four already verified startup comparisons enable HDLMFD task, "
            "file, and root initialization; HevType 0 also enables EMS_mgr."
        ),
        "primary_activation",
    ),
    FixedReadSpec(
        "sensor_pulse_filter_init",
        "IOM sensor pulse filter",
        0x08361584,
        0x083615C6,
        8,
        0x08361698,
        0x083615E0,
        0x083615E2,
        0x083615E4,
        (
            "Combines DopType, HevType, VehicleType, and NaviType_Const into "
            "the IOM sensor pulse-filter enable flag."
        ),
        (
            "For NaviType_Const family 3 and HevType other than 1, 0x5245 "
            "clears the filter flag, bypassing pulse filtering and its timer."
        ),
        "activation_side_effect",
    ),
    FixedReadSpec(
        "audio_availability_decoder",
        "audio availability",
        0x08815FF4,
        0x08816038,
        8,
        0x088161D4,
        0x08816026,
        0x0881603C,
        0x0881603E,
        (
            "Combines VehicleType and output-information data ID 31 while "
            "deriving compiled audio feature availability."
        ),
        (
            "0x5245 follows the ordinary path because the two reviewed model "
            "exceptions compare against 0x5344 with output information 2."
        ),
        "other_model_exception",
    ),
    FixedReadSpec(
        "gtr_non_hev_predicate",
        "navigation UI eligibility",
        GTR_NON_HEV_PREDICATE,
        0x08A84200,
        9,
        0x08A84248,
        0x08A8421A,
        0x08A8421E,
        0x08A84220,
        (
            "Returns true only when HevType is 0, VehicleType is 0x5245, and "
            "both configuration reads satisfy the compiled success checks."
        ),
        (
            "Sets the reusable GT-R eligibility result consumed by navigation "
            "text-input and route-selection variants and permits INFO records "
            "of kind 7."
        ),
        "gtr_feature_eligibility",
    ),
    FixedReadSpec(
        "vehicle_can_generation_predicate",
        "vehicle and CAN-generation compatibility",
        VEHICLE_CAN_GENERATION_PREDICATE,
        0x08C6C710,
        1,
        0x08C6C744,
        0x08C6C712,
        0x08C6C716,
        0x08C6C718,
        (
            "Rejects VehicleType 0x6142 and otherwise evaluates availability "
            "case 14, which is true only for CAN generation 0."
        ),
        (
            "0x5245 is not the rejected 0x6142 model and therefore leaves the "
            "result dependent on CAN generation."
        ),
        "other_model_can_generation_gate",
    ),
    FixedReadSpec(
        "configuration_diagnostic_dump",
        "configuration diagnostics",
        0x08C7FCF0,
        0x08C7FD44,
        10,
        0x08C7FF20,
        0x08C7FD9A,
        0x08C7FD9E,
        0x08C7FDA0,
        "Prints VehicleType with five other configuration values.",
        "0x5245 is displayed but does not control this path.",
        "diagnostic_only",
    ),
    FixedReadSpec(
        "vehicle_type_serializer",
        "HMI self-check and consult serialization",
        VEHICLE_TYPE_SERIALIZER,
        0x08D7C3F2,
        1,
        0x08D7C434,
        0x08D7C3F4,
        0x08D7C3F8,
        0x08D7C3FA,
        (
            "Writes a successful two-byte VehicleType as high byte followed "
            "by low byte; a read failure produces two zero bytes."
        ),
        "0x5245 serializes as bytes 0x52, 0x45.",
        "serialization_only",
    ),
    FixedReadSpec(
        "its_dsss_configuration_check",
        "ITS Dsss car-information configuration",
        0x0923E10C,
        0x0923E222,
        1,
        0x0923E2A8,
        0x0923E224,
        0x0923E228,
        0x0923E22A,
        (
            "Selects Dsss car-information CAN-generation mode 1 only for "
            "VehicleType 0x1143; all other successful values select mode 0."
        ),
        "0x5245 selects the ordinary mode 0 path, not the 0x1143 exception.",
        "its_other_model_exception",
    ),
    FixedReadSpec(
        "its_isa_configuration_check",
        "ITS Isa car-information configuration",
        0x092533AC,
        0x092534BA,
        1,
        0x09253524,
        0x092534BC,
        0x092534C0,
        0x092534C2,
        (
            "Selects Isa car-information CAN-generation mode 1 only for "
            "VehicleType 0x1143; all other successful values select mode 0."
        ),
        "0x5245 selects the ordinary mode 0 path, not the 0x1143 exception.",
        "its_other_model_exception",
    ),
)

REFERENCE_TARGETS = (
    SYS_CNF_AUTO_SELECT_READ,
    GTR_NON_HEV_PREDICATE,
    GTR_ELIGIBILITY_FLAG,
    SENSOR_PULSE_FILTER_FLAG,
    VEHICLE_CAN_GENERATION_PREDICATE,
    VEHICLE_TYPE_SERIALIZER,
    PRB_CONDITIONAL_READER,
)

EXPECTED_REFERENCE_ADDRESSES = {
    GTR_NON_HEV_PREDICATE: (0x08B01990, 0x08EE4950),
    GTR_ELIGIBILITY_FLAG: (
        0x08B01996,
        0x08B01FC8,
        0x08B021BE,
        0x08B0250C,
        0x08B0257C,
    ),
    SENSOR_PULSE_FILTER_FLAG: (
        0x083615BC,
        0x08361646,
        0x0836166C,
        0x08361738,
        0x08361844,
    ),
    VEHICLE_CAN_GENERATION_PREDICATE: (0x08C72D9C, 0x08C75156),
    VEHICLE_TYPE_SERIALIZER: (0x08D7A5C6, 0x08D7A73E, 0x08D7AA3A),
    PRB_CONDITIONAL_READER: (0x08C37050,),
}


def sensor_pulse_filter_enabled(
    navi_family: int,
    dop_type: int,
    hev_type: int,
    vehicle_type: int,
) -> bool:
    """Return the compiled filter flag for successfully read inputs."""
    if navi_family in (1, 2):
        return dop_type != 0
    if navi_family == 3:
        return hev_type != 1 and vehicle_type not in (0x5245, 0x5231, 0x5232)
    return False


def gtr_non_hev_predicate(
    hev_type: int,
    vehicle_type: int,
    *,
    hev_read_ok: bool = True,
    vehicle_read_ok: bool = True,
) -> bool:
    return hev_read_ok and vehicle_read_ok and hev_type == 0 and vehicle_type == 0x5245


def vehicle_can_generation_predicate(
    vehicle_type: int,
    can_generation: int,
    *,
    vehicle_read_ok: bool = True,
    can_generation_read_ok: bool = True,
) -> bool:
    if not vehicle_read_ok:
        return True
    if vehicle_type == 0x6142:
        return False
    return can_generation_read_ok and can_generation == 0


def serialize_vehicle_type(vehicle_type: int, *, read_ok: bool = True) -> bytes:
    if not 0 <= vehicle_type <= 0xFFFF:
        raise AppImageError("VehicleType must fit in 16 bits")
    if not read_ok:
        return b"\x00\x00"
    return bytes((vehicle_type >> 8, vehicle_type & 0xFF))


def its_special_can_mode(
    vehicle_type: int,
    *,
    read_ok: bool = True,
) -> int | None:
    if not read_ok:
        return None
    return int(vehicle_type == 0x1143)


def generic_or_dynamic_paths() -> list[dict[str, Any]]:
    return [
        {
            "id": "configuration_console",
            "call_addresses": [
                "0x082c6a0a",
                "0x082c6a50",
                "0x082c6a98",
                "0x082c6ae6",
                "0x082c6b30",
                "0x082c6b82",
            ],
            "data_id_source": "parsed console arguments or iteration state",
            "classification": "generic_may_read_data_id_1",
        },
        {
            "id": "configuration_descriptor_wrappers",
            "function_addresses": ["0x0831f640", "0x0831f6c4"],
            "data_id_source": "descriptor field loaded through r9",
            "classification": "generic_may_read_data_id_1",
        },
        {
            "id": "generic_auto_select_thunk",
            "function_address": "0x08c6c474",
            "data_id_source": "unchanged caller argument",
            "classification": "generic_may_read_data_id_1",
        },
        {
            "id": "record_driven_configuration_reads",
            "call_addresses": ["0x08c7dec2", "0x08c7e50e"],
            "data_id_source": "record state loaded before the call",
            "classification": "dynamic_unresolved_for_data_id_1",
        },
        {
            "id": "non_vehicle_reused_target",
            "target_load_address": "0x08d80248",
            "verified_fixed_data_ids": [35, 3, 31, 4, 5, 32, 33],
            "classification": "reviewed_no_data_id_1_call",
        },
    ]

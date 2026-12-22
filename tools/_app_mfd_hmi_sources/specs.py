"""Constants, region hashes, and help tables for MFD HMI source override verification."""

from __future__ import annotations

from dataclasses import dataclass

SCHEMA_VERSION = 2
CONSOLE_RECORD_ADDRESS = 0x09F50580
CONSOLE_NAME_ADDRESS = 0x09F506E8
CONSOLE_HANDLER_ADDRESS = 0x091E1028
SOURCE_HANDLER_BLOCK_ADDRESS = 0x091E1312
PALETTE_HELP_BLOCK_ADDRESS = 0x091E15DA
PALETTE_HANDLER_ADDRESS = 0x091E1580
SOURCE_SETTER_ADDRESS = 0x091E58D8
SOURCE_SETTER_POINTER_SLOT = 0x091E157C
PALETTE_SETTER_ADDRESS = 0x091E5904
PALETTE_SETTER_POINTER_SLOT = 0x091E1910
SOURCE_TABLE_BASE = 0x0A1709E0
SOURCE_SLOT_COUNT = 33
SOURCE_SLOT_SIZE = 12
SOURCE_MODE_OFFSET = 0
SOURCE_VALUE0_OFFSET = 4
SOURCE_VALUE1_OFFSET = 8
SOURCE_SETTER_LITERAL_SLOTS = (SOURCE_SETTER_POINTER_SLOT,)
SOURCE_TABLE_LITERAL_SLOTS = (
    0x091E464C,
    0x091E47E8,
    0x091E4A54,
    0x091E4C78,
    0x091E4EE4,
    0x091E5110,
    0x091E5364,
    0x091E5580,
    0x091E5700,
    0x091E5900,
)
RETRIEVAL_ADDRESS = 0x091E44B8
DISPATCH_TABLE_ADDRESS = 0x091E4518
DISPATCH_INDEX_MINIMUM = 2
DISPATCH_INDEX_MAXIMUM = 32
LAYOUT_TABLE_ADDRESS = 0x0A170880
RUNTIME_LAYOUT_TABLE_ADDRESS = 0x0C821DFC
LAYOUT_RECORD_COUNT = 11
LAYOUT_RECORD_SIZE = 32


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class HelpEntry:
    printed_id: int
    name: str
    pointer_slot: int


@dataclass(frozen=True)
class PaletteHelpEntry:
    external_id: int
    name: str
    pointer_slot: int
    load_address: int


@dataclass(frozen=True)
class ContentSlot:
    internal_index: int
    identifier: str
    dispatch_address: int
    input_behavior: str
    semantic_evidence: str
    getval_requests: tuple[int, ...] = ()
    renderer_value_class: str = ""

    @property
    def external_id(self) -> int:
        return self.internal_index + 1

    @property
    def safe_for_scalar_u32(self) -> bool:
        return self.renderer_value_class in ("scalar_int32", "packed_u32_value0")


@dataclass(frozen=True)
class PcLongLoadSpec:
    instruction_address: int
    destination_register: int
    expected_literal_address: int
    expected_value: int
    description: str


REGIONS = (
    RegionSpec(
        "mfd_p1_5_source_handler",
        SOURCE_HANDLER_BLOCK_ADDRESS,
        244,
        "a665440a00376fc9be980cc131beb6d06e4250c2186488bafe093ffa2d13cf8f",
    ),
    RegionSpec(
        "palette_help_runtime_ids",
        PALETTE_HELP_BLOCK_ADDRESS,
        114,
        "54347d23ec7d93cee6d4edb5032da1419d1d062717234767f54285d5748c1a87",
    ),
    RegionSpec(
        "mfd_p1_6_palette_handler",
        PALETTE_HANDLER_ADDRESS,
        228,
        "8074ad71ec45a4a1c18e9276585517a8fae0d0e1b7f248dd1bffa99b3d1f8592",
    ),
    RegionSpec(
        "source_setter",
        SOURCE_SETTER_ADDRESS,
        40,
        "c0af1bee73c34d105fa79f7787d6b09c88607969fa427f8fd35a5e0b38479d23",
    ),
    RegionSpec(
        "palette_setter",
        PALETTE_SETTER_ADDRESS,
        334,
        "5f33a6d64252db3bbdde6b4dfc635142816a15d6c6bb3c548ddbb3f05dfa26c8",
    ),
    RegionSpec(
        "retrieval_dispatcher",
        RETRIEVAL_ADDRESS,
        96,
        "7dfedebf7203df4efc22c1c2788a2255347a46fcd0c7935986c4816613abe42d",
    ),
    RegionSpec(
        "retrieval_jump_table",
        DISPATCH_TABLE_ADDRESS,
        62,
        "dafeabc9f6849fdb23b3f178075926e810d5fe24aa382a306f99520ded13e577",
    ),
    RegionSpec(
        "input_value_scalar_path",
        0x091E503C,
        10,
        "dd1e3721d66b549d74552e81acdc9ebb9078026532ee35c3b7771830f8d35a41",
    ),
    RegionSpec(
        "input_value_packed_pair_path",
        0x091E4B22,
        32,
        "92dfff9f37cd1c7f02cbbd4e97c8f0cf6c4b8644bf0290b1ff21a0c7ce31a9d9",
    ),
    RegionSpec(
        "retrieval_result_path",
        0x091E56C2,
        40,
        "3e55f5e3dbbbd70a152019068b31fa6ed22a34ca4955a144b7a94bfe020a8800",
    ),
    RegionSpec(
        "retrieval_decision_region",
        0x091E4556,
        4500,
        "41ed63eb18780cbf983d4e618e5e2ae1ff525477b9a88c30070273e16e84a049",
    ),
    RegionSpec(
        "compiled_layout_table",
        LAYOUT_TABLE_ADDRESS,
        LAYOUT_RECORD_COUNT * LAYOUT_RECORD_SIZE,
        "390cd611c9bde643a4e9e13dd26ecc0cc7d2c700d481fa918bdfd8e7d7fc99ee",
    ),
    RegionSpec(
        "initial_source_table",
        SOURCE_TABLE_BASE,
        SOURCE_SLOT_COUNT * SOURCE_SLOT_SIZE,
        "58553b15fb3888e443e29fff5663675b8f70e37f0ea6c54076489d6ff04c1032",
    ),
)

SOURCE_HELP_NAMES = (
    "HMI_MFD_ID_EG_COOLANT_TEMP",
    "HMI_MFD_ID_EG_OIL_TEMP",
    "HMI_MFD_ID_EG_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_TEMP",
    "HMI_MFD_ID_BOOST_PRESSURE",
    "HMI_MFD_ID_VEHICLE_SPEED",
    "HMI_MFD_ID_AP_OSF_GAUGE",
    "HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO",
    "HMI_MFD_ID_FUEL_REMAINDER",
    "HMI_MFD_ID_FUEL_DISTANCE_TO_EMPTY",
    "HMI_MFD_ID_FUEL_CONSUMPTION",
    "HMI_MFD_ID_FUEL_EFFICIENCY",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL",
    "HMI_MFD_ID_VEHICLE_GRAVITY_BRAKE",
    "HMI_MFD_ID_VEHICLE_GRAVITY_LATERAL",
    "HMI_MFD_ID_GEAR_POSITION",
    "HMI_MFD_ID_STEERING_ANGLE",
    "HMI_MFD_ID_BRAKE_FLUID_PRESSURE",
    "HMI_MFD_ID_SMART_GRAPH",
    "HMI_MFD_ID_GPS_CLOCK",
)
SOURCE_HELP = tuple(
    HelpEntry(printed_id, name, 0x091E1510 + index * 4)
    for index, (printed_id, name) in enumerate(
        zip(range(3, 25), SOURCE_HELP_NAMES, strict=True)
    )
)

PALETTE_HELP_IDS = (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 17, 12, 14, 15, 21, 22, 33)
PALETTE_HELP_NAMES = (
    "HMI_MFD_ID_INVISIBLE",
    "HMI_MFD_ID_NONE",
    "HMI_MFD_ID_EG_COOLANT_TEMP",
    "HMI_MFD_ID_EG_OIL_TEMP",
    "HMI_MFD_ID_EG_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_PRESSURE",
    "HMI_MFD_ID_TM_OIL_TEMP",
    "HMI_MFD_ID_BOOST_PRESSURE",
    "HMI_MFD_ID_VEHICLE_SPEED",
    "HMI_MFD_ID_AP_OSF_GAUGE",
    "HMI_MFD_ID_TORQUE_DISTRIBUTION_RATIO",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ABSOLUTE",
    "HMI_MFD_ID_VEHICLE_GRAVITY_ACCEL",
    "HMI_MFD_ID_FUEL_REMAINDER",
    "HMI_MFD_ID_FUEL_CONSUMPTION",
    "HMI_MFD_ID_FUEL_EFFICIENCY",
    "HMI_MFD_ID_GEAR_POSITION",
    "HMI_MFD_ID_STEERING_ANGLE",
    "HMI_MFD_ID_CIRCUIT_MODE",
)
PALETTE_HELP = tuple(
    PaletteHelpEntry(
        external_id,
        name,
        0x091E18C4 + index * 4,
        0x091E15DA + index * 6,
    )
    for index, (external_id, name) in enumerate(
        zip(PALETTE_HELP_IDS, PALETTE_HELP_NAMES, strict=True)
    )
)

EXPECTED_DISPATCH_TARGETS = (
    0x091E4556,
    0x091E4CC6,
    0x091E4CEE,
    0x091E4DB6,
    0x091E4E10,
    0x091E4582,
    0x091E48B4,
    0x091E4E48,
    0x091E4FF8,
    0x091E4EBC,
    0x091E56A4,
    0x091E4E7E,
    0x091E4D1C,
    0x091E476E,
    0x091E45D4,
    0x091E45D4,
    0x091E46E2,
    0x091E45D4,
    0x091E49AC,
    0x091E4C0E,
    0x091E4E9E,
    0x091E505E,
    0x091E56A4,
    0x091E51C8,
    0x091E56A4,
    0x091E53B0,
    0x091E5472,
    0x091E5614,
    0x091E56A4,
    0x091E56A4,
    0x091E569E,
)

EXPECTED_LAYOUT_RECORDS = (
    (1, 7, 0, 0, 3, 0, 0, 4),
    (2, 0, 2, 3, 4, 10, 6, 5),
    (5, 16, 0, 0, 7, 0, 0, 9),
    (6, 17, 0, 0, 8, 0, 0, 22),
    (7, 18, 0, 0, 8, 0, 0, 21),
    (8, 20, 0, 0, 8, 0, 0, 20),
    (9, 23, 0, 0, 14, 0, 0, 23),
    (10, 25, 0, 0, 8, 0, 0, 27),
    (11, 28, 0, 0, 11, 0, 0, 29),
    (3, 1, 0, 0, 1, 0, 0, 1),
    (4, 0, 1, 1, 1, 1, 1, 1),
)

INPUT_BEHAVIOR_DESCRIPTIONS = {
    "scalar_u32": "result = value0 & 0xffffffff; value1 is not consumed",
    "packed_u16_pair": "result = ((value0 & 0xffff) << 16) | (value1 & 0xffff)",
    "mode2_zero": (
        "mode 2 returns the initialized zero result and does not consume "
        "value0 or value1"
    ),
    "hardwired_dummy_history": (
        "dispatch bypasses the source table and uses the compiled dummy/history path"
    ),
    "source_table_bypassed_global": (
        "dispatch bypasses the source table and returns a compiled global value"
    ),
}

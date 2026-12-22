"""Specifications and layout constants for MFD CAN manager verification."""

from __future__ import annotations

from dataclasses import dataclass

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


@dataclass(frozen=True)
class PcLongTargetSpec:
    instruction_address: int
    destination_register: int
    expected_target: int
    description: str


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

PC_LONG_TARGET_CHECKS = (
    PcLongTargetSpec(0x09208318, 1, 0x09207548, "MFD helper callback"),
    PcLongTargetSpec(0x09208344, 1, 0x08B3E600, "MFD helper manager registration"),
    PcLongTargetSpec(0x09208358, 1, 0x08B3EA24, "MFD helper manager start"),
    PcLongTargetSpec(0x08B3E65C, 1, 0x082FE664, "manager lower DCB initializer"),
    PcLongTargetSpec(0x08B3E6B2, 1, 0x082FE630, "manager CAN generation selector"),
    PcLongTargetSpec(0x082FE63C, 1, 0x08856F40, "generation 1 VCAN creator"),
    PcLongTargetSpec(0x082FE64C, 1, 0x0834050C, "generation 0 HCAN2 creator"),
    PcLongTargetSpec(0x08856F80, 1, 0x08857894, "GDIC SCPU CreateMB"),
)

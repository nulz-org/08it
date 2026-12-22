"""Specifications, hashes, and mappings for V36/Z34 CAN platform cross-checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

SCHEMA_VERSION = 1

V36_ECM_SHA256 = "ab60f18793fb121e4f55f626246117a6c69d9a900c0307ab1f4fc5f6ac718b23"
V36_ECM_SIZE = 1_048_576
V36_MAILBOX_TABLE_OFFSET = 0x975A
V36_MAILBOX_RECORD_SIZE = 4

V36_SIGNAL_MATRIX_SHA256 = (
    "4abe5fb6427af163fa5e431a356e8a408156667d53c6ef9b23e529db1eb9b063"
)
V36_CAN_SPEC_SHA256 = "09c70b90dd3bbecb081a450638603beb46dcb669a00f16ff09c9123d510829f4"
Z34_FRAMES_SHA256 = "a2e934b3b92f9e093139e253daaac4912052eeec8de5f1083d6e1341b80f229e"
Z34_BINDINGS_SHA256 = "bc40e4c55bd137db653ab1296e63cb1b8c8f9fb792af3c66d75616f7ed23e71e"


@dataclass(frozen=True)
class MailboxSpec:
    physical_mailbox: int
    firmware_type: int
    dlc: int
    can_id: int | None


@dataclass(frozen=True)
class PlatformEvidencePaths:
    v36_ecm_path: Path
    v36_can_spec_path: Path
    v36_signal_matrix_path: Path
    z34_frames_path: Path
    z34_bindings_path: Path


EXPECTED_V36_MAILBOXES = (
    MailboxSpec(1, 3, 5, 0x239),
    MailboxSpec(2, 1, 8, 0x2B0),
    MailboxSpec(3, 3, 3, 0x6E2),
    MailboxSpec(4, 3, 8, 0x551),
    MailboxSpec(5, 3, 8, 0x1F9),
    MailboxSpec(6, 3, 3, 0x580),
    MailboxSpec(7, 3, 7, 0x182),
    MailboxSpec(8, 3, 8, 0x180),
    MailboxSpec(9, 3, 7, 0x160),
    MailboxSpec(10, 1, 3, 0x560),
    MailboxSpec(11, 1, 6, 0x177),
    MailboxSpec(12, 1, 8, 0x174),
    MailboxSpec(13, 1, 7, 0x176),
    MailboxSpec(14, 1, 8, 0x284),
    MailboxSpec(15, 1, 8, 0x354),
    MailboxSpec(16, 1, 8, 0x245),
    MailboxSpec(17, 1, 5, 0x1A5),
    MailboxSpec(18, 1, 8, 0x5C5),
    MailboxSpec(19, 3, 4, 0x512),
    MailboxSpec(20, 1, 4, 0x342),
    MailboxSpec(21, 1, 8, 0x54C),
    MailboxSpec(22, 1, 8, 0x35D),
    MailboxSpec(23, 1, 8, 0x358),
    MailboxSpec(24, 1, 6, 0x215),
    MailboxSpec(25, 1, 6, 0x625),
    MailboxSpec(26, 5, 0, None),
    MailboxSpec(27, 1, 8, 0x280),
    MailboxSpec(28, 4, 0, None),
    MailboxSpec(29, 2, 0, None),
    MailboxSpec(30, 2, 0, None),
)

FIRMWARE_TYPE_DIRECTION = {
    1: "RX",
    2: "RX",
    3: "TX",
    4: "TX",
    5: "inactive",
}

OFFICIAL_V36_SIGNAL_NAMES = (
    "Accelerator pedal position signal",
    "Engine coolant temperature signal",
    "Engine speed signal",
    "Fuel consumption monitor signal",
    "Current gear position signal",
    "Shift position signal",
    "ABS operation signal",
    "Brake pressure control signal",
    "Distance to empty signal",
    "Fuel level low warning signal",
    "Fuel level sensor signal",
    "Side G sensor signal",
    "Steering angle sensor signal",
    "VDC operation signal",
    "Vehicle speed signal",
)

OFFICIAL_SIGNAL_ASSOCIATIONS = {
    (0x180, "engine_rpm"): ("Engine speed signal",),
    (0x180, "raw_sensor"): ("Accelerator pedal position signal",),
    (0x2DE, "distance_to_empty"): ("Distance to empty signal",),
    (0x280, "fuel_gauge_cluster"): ("Fuel level sensor signal",),
    (0x280, "vehicle_speed_cluster_copy"): ("Vehicle speed signal",),
    (0x292, "trans_acc_02"): ("Side G sensor signal",),
    (0x292, "pss_02"): ("Brake pressure control signal",),
    (0x551, "engine_coolant_temp_ecm"): ("Engine coolant temperature signal",),
    (0x580, "fuel_consumption_fine"): ("Fuel consumption monitor signal",),
    (0x002, "steering_angle"): ("Steering angle sensor signal",),
    (0x2D5, "range_indication"): (
        "Current gear position signal",
        "Shift position signal",
    ),
    (0x2D5, "fuel_gauge_mfd"): ("Fuel level sensor signal",),
    (0x2D5, "engine_coolant_temp_cluster"): ("Engine coolant temperature signal",),
    (0x354, "esp_state_lamp"): ("VDC operation signal",),
    (0x354, "abs_in_regulation"): ("ABS operation signal",),
    (0x5C5, "fuel_low_84"): ("Fuel level low warning signal",),
}

EXPECTED_Z34_OBSERVED_DLC = {
    0x002: 5,
    0x180: 8,
    0x280: 8,
    0x292: 8,
    0x2DE: 8,
    0x354: 8,
    0x355: 7,
    0x551: 8,
    0x580: 8,
    0x5C5: 8,
}

Z34_BINDING_COMPARISONS = (
    (0x180, "engine_rpm", "Engine speed", "same_geometry_and_conversion"),
    (
        0x180,
        "raw_sensor",
        "Throttle pedal position",
        "overlapping_byte_but_different_width_and_conversion",
    ),
    (
        0x280,
        "vehicle_speed_cluster_copy",
        "Vehicle speed",
        "same_geometry_and_conversion",
    ),
    (
        0x002,
        "steering_angle",
        "Steering angle",
        "same_geometry_conversion_and_signedness",
    ),
    (
        0x551,
        "engine_coolant_temp_ecm",
        "Engine coolant temperature",
        "same_geometry_and_conversion",
    ),
    (
        0x551,
        "requested_speed",
        "Cruise control set point",
        "same_geometry_and_conversion",
    ),
)

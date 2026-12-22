from __future__ import annotations

from typing import TYPE_CHECKING
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_hmi_sources import (
    CONTENT_SLOTS,
    EXPECTED_DISPATCH_TARGETS,
    PALETTE_HELP,
    SOURCE_HELP,
    SOURCE_TABLE_BASE,
    find_u32_occurrence_addresses,
    input_mode_result,
    signed_u16,
    source_slot_address,
    validate_specs,
)

if TYPE_CHECKING:
    from tools.app_mfd_hmi_sources import ContentSlot


def content(identifier: str) -> ContentSlot:
    return next(item for item in CONTENT_SLOTS if item.identifier == identifier)


class AppMfdHmiSourcesTests(unittest.TestCase):
    def test_declares_exact_reviewed_dispatch_range(self) -> None:
        validate_specs()

        self.assertEqual(len(EXPECTED_DISPATCH_TARGETS), 31)
        self.assertEqual(
            [item.internal_index for item in CONTENT_SLOTS],
            list(range(2, 33)),
        )
        self.assertEqual(content("gear_position").dispatch_address, 0x091E49AC)
        self.assertEqual(content("steering_angle").dispatch_address, 0x091E4C0E)
        self.assertEqual(
            content("brake_fluid_pressure").dispatch_address,
            0x091E4E9E,
        )

    def test_identifies_stale_source_help_ids(self) -> None:
        source_ids = {item.name: item.printed_id for item in SOURCE_HELP}
        palette_ids = {item.name: item.external_id for item in PALETTE_HELP}

        self.assertEqual(source_ids["HMI_MFD_ID_GEAR_POSITION"], 20)
        self.assertEqual(palette_ids["HMI_MFD_ID_GEAR_POSITION"], 21)
        self.assertEqual(source_ids["HMI_MFD_ID_STEERING_ANGLE"], 21)
        self.assertEqual(palette_ids["HMI_MFD_ID_STEERING_ANGLE"], 22)

    def test_maps_external_ids_to_twelve_byte_slots(self) -> None:
        gear = content("gear_position")

        self.assertEqual(gear.external_id, 21)
        self.assertEqual(source_slot_address(gear.internal_index), 0x0A170AD0)
        self.assertEqual(source_slot_address(gear.internal_index, 4), 0x0A170AD4)
        self.assertEqual(source_slot_address(gear.internal_index, 8), 0x0A170AD8)
        self.assertEqual(source_slot_address(0), SOURCE_TABLE_BASE)

    def test_models_scalar_and_packed_input_results(self) -> None:
        self.assertEqual(
            input_mode_result(
                content("engine_coolant_temperature"),
                0x12345678,
                0xFFFFFFFF,
            ),
            0x12345678,
        )
        self.assertEqual(
            input_mode_result(content("vehicle_speed"), 0x1234, 0x5678),
            0x12345678,
        )
        self.assertEqual(
            input_mode_result(content("gear_position"), 0xAAAA1234, 0xBBBB5678),
            0x12345678,
        )

    def test_models_ignored_input_modes(self) -> None:
        self.assertEqual(
            input_mode_result(content("fuel_efficiency"), 123, 456),
            0,
        )
        self.assertEqual(input_mode_result(content("smart_graph"), 123, 456), 0)
        self.assertIsNone(
            input_mode_result(content("fuel_distance_to_empty"), 123, 456)
        )
        for identifier in (
            "runtime_content_26",
            "runtime_content_28",
            "runtime_content_29",
            "runtime_content_30",
        ):
            self.assertEqual(input_mode_result(content(identifier), 123, 456), 0)
        for identifier in (
            "runtime_content_27",
            "runtime_content_31",
            "runtime_content_32",
            "circuit_mode",
        ):
            self.assertIsNone(input_mode_result(content(identifier), 123, 456))

    def test_limits_verified_input_consumers_to_nineteen_slots(self) -> None:
        consumers = [
            item
            for item in CONTENT_SLOTS
            if item.input_behavior in ("scalar_u32", "packed_u16_pair")
        ]

        self.assertEqual(len(consumers), 19)
        self.assertEqual(
            [
                item.external_id
                for item in consumers
                if item.input_behavior == "packed_u16_pair"
            ],
            [9, 21],
        )
        self.assertEqual(
            [item.external_id for item in CONTENT_SLOTS if item.safe_for_scalar_u32],
            [3, 4, 5, 6, 7, 8, 10, 11, 12, 14, 22, 23],
        )
        self.assertEqual(
            [
                item.external_id
                for item in CONTENT_SLOTS
                if item.renderer_value_class == "pointer_float32_array_unsafe_for_int"
            ],
            [16, 17, 18, 19, 20],
        )
        self.assertFalse(any(item.external_id > 25 for item in consumers))

    def test_finds_exact_little_endian_u32_occurrences(self) -> None:
        mapping = AddressMap(0x1000, 16)
        data = bytes.fromhex("78563412007856341200000000000000")

        self.assertEqual(
            find_u32_occurrence_addresses(data, mapping, 0x12345678),
            (0x1000, 0x1005),
        )

    def test_rejects_invalid_source_slot_coordinates(self) -> None:
        with self.assertRaisesRegex(AppImageError, "between 0 and 32"):
            source_slot_address(33)
        with self.assertRaisesRegex(AppImageError, "0, 4, or 8"):
            source_slot_address(0, 2)

    def test_sign_extends_dispatch_words(self) -> None:
        self.assertEqual(signed_u16(0x003E), 0x003E)
        self.assertEqual(signed_u16(0xFFFC), -4)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_can_hmi import (
    PRESSURE_MODE_NAMES,
    boost_pressure_result,
    display_speed_result,
    distance_tenths_result,
    engine_oil_pressure_result,
    fuel_gauge_result,
    fuel_remainder_result,
    gear_display_code,
    gear_result_fields,
    pressure_convert,
    temperature_result,
    torque_distribution_result,
    transmission_oil_pressure_result,
    verify_getval_request_site,
)


class AppMfdCanHmiTests(unittest.TestCase):
    def test_models_all_pressure_modes(self) -> None:
        self.assertEqual(
            PRESSURE_MODE_NAMES,
            {0: "PSI", 1: "KPA", 2: "BAR", 3: "KGF"},
        )
        self.assertAlmostEqual(pressure_convert(1.0, 0), 1000.0 / 6.895)
        self.assertEqual(pressure_convert(1.0, 1), 1000.0)
        self.assertEqual(pressure_convert(1.0, 2), 1000.0)
        self.assertAlmostEqual(pressure_convert(1.0, 3), 100000.0 / 98.0665)

    def test_models_engine_oil_pressure_pipeline(self) -> None:
        self.assertEqual(engine_oil_pressure_result(0, 0), -14)
        self.assertEqual(engine_oil_pressure_result(0, 1), -98)
        self.assertEqual(engine_oil_pressure_result(255, 1), 882)
        self.assertEqual(engine_oil_pressure_result(255, 2), 882)
        self.assertEqual(engine_oil_pressure_result(255, 3), 900)

    def test_models_boost_offset_and_rejected_sentinel(self) -> None:
        for mode in PRESSURE_MODE_NAMES:
            self.assertEqual(boost_pressure_result(101, mode), 0)
        self.assertEqual(boost_pressure_result(102, 1), 100)
        self.assertEqual(boost_pressure_result(100, 1), -100)
        with self.assertRaisesRegex(AppImageError, "between 0 and 254"):
            boost_pressure_result(255, 1)

    def test_models_temperature_and_transmission_pressure_results(self) -> None:
        self.assertEqual(
            temperature_result(0, -50, "engine_oil_temperature"),
            -50,
        )
        self.assertEqual(
            temperature_result(255, -40, "transmission_oil_temperature"),
            215,
        )
        self.assertEqual(transmission_oil_pressure_result(0), 0)
        self.assertEqual(transmission_oil_pressure_result(63), 6300)

    def test_models_speed_torque_and_fuel_bounds(self) -> None:
        self.assertEqual(display_speed_result(0), 0)
        self.assertEqual(display_speed_result(65534), 65534)
        self.assertEqual(torque_distribution_result(199), 99)
        self.assertEqual(torque_distribution_result(200), 100)
        self.assertEqual(fuel_gauge_result(759), 75)
        self.assertEqual(fuel_gauge_result(760), 76)
        with self.assertRaisesRegex(AppImageError, "between 0 and 760"):
            fuel_gauge_result(761)

    def test_models_metric_and_imperial_distance_order(self) -> None:
        self.assertEqual(distance_tenths_result(1000, 0x20), 100)
        self.assertEqual(distance_tenths_result(1000, 0x10), 62)
        self.assertEqual(distance_tenths_result(1, 0x10), 0)
        with self.assertRaisesRegex(AppImageError, "0x10 or 0x20"):
            distance_tenths_result(1000, 0x30)

    def test_packs_three_frame_fuel_remainder(self) -> None:
        packed = fuel_remainder_result(0x1234, 76, 1)
        self.assertEqual(packed & 0xFFFF, 0x1234)
        self.assertEqual((packed >> 16) & 0x7FFF, 76)
        self.assertEqual((packed >> 31) & 1, 1)

    def test_maps_all_compiled_gear_code_groups(self) -> None:
        self.assertEqual(gear_display_code(1), (7, False))
        self.assertEqual(gear_display_code(2), (8, False))
        self.assertEqual(gear_display_code(3), (9, False))
        self.assertEqual(gear_display_code(8), (1, False))
        self.assertEqual(gear_display_code(13), (6, False))
        self.assertEqual(gear_display_code(16), (1, False))
        self.assertEqual(gear_display_code(21), (6, False))
        self.assertEqual(gear_display_code(24), (1, True))
        self.assertEqual(gear_display_code(29), (6, True))
        self.assertEqual(gear_display_code(0), (None, False))
        self.assertEqual(gear_display_code(22), (None, False))
        with self.assertRaisesRegex(AppImageError, "rejected"):
            gear_display_code(14)

    def test_describes_packed_gear_fields(self) -> None:
        self.assertEqual(
            gear_result_fields(12345, 27, 1),
            {
                "speed_bits_0_17": 12345,
                "display_code_bits_22_27": 4,
                "range_group_flag_bit_28": True,
                "shift_refused_bit_29": True,
            },
        )

    def test_verifies_getval_request_instruction_pair(self) -> None:
        data = bytes.fromhex("19e400000b41")
        record = verify_getval_request_site(
            data,
            AddressMap(0x1000, len(data)),
            request=25,
            immediate_address=0x1000,
            call_address=0x1004,
        )
        self.assertEqual(record["immediate_opcode"], "0xe419")
        self.assertEqual(record["call_opcode"], "0x410b")

        with self.assertRaisesRegex(AppImageError, "call mismatch"):
            verify_getval_request_site(
                bytes.fromhex("19e400000900"),
                AddressMap(0x1000, len(data)),
                request=25,
                immediate_address=0x1000,
                call_address=0x1004,
            )


if __name__ == "__main__":
    unittest.main()

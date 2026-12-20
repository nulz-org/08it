from __future__ import annotations

import hashlib
import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_vehicle_type_consumers import (
    RegionSpec,
    following_same_register_jsrs,
    gtr_non_hev_predicate,
    its_special_can_mode,
    load_inventory_digest,
    scan_pc_long_targets,
    sensor_pulse_filter_enabled,
    serialize_vehicle_type,
    vehicle_can_generation_predicate,
    verify_region,
)


class AppVehicleTypeConsumerTests(unittest.TestCase):
    def test_sensor_filter_truth_table(self) -> None:
        self.assertFalse(sensor_pulse_filter_enabled(0, 1, 0, 0))
        self.assertFalse(sensor_pulse_filter_enabled(1, 0, 0, 0))
        self.assertTrue(sensor_pulse_filter_enabled(1, 1, 0, 0))
        self.assertTrue(sensor_pulse_filter_enabled(2, 2, 1, 0x5245))
        self.assertFalse(sensor_pulse_filter_enabled(3, 1, 1, 0))
        self.assertFalse(sensor_pulse_filter_enabled(3, 1, 0, 0x5245))
        self.assertFalse(sensor_pulse_filter_enabled(3, 1, 0, 0x5231))
        self.assertFalse(sensor_pulse_filter_enabled(3, 1, 0, 0x5232))
        self.assertTrue(sensor_pulse_filter_enabled(3, 0, 0, 0x4244))
        self.assertFalse(sensor_pulse_filter_enabled(4, 1, 0, 0))

    def test_gtr_non_hev_predicate(self) -> None:
        self.assertTrue(gtr_non_hev_predicate(0, 0x5245))
        self.assertFalse(gtr_non_hev_predicate(1, 0x5245))
        self.assertFalse(gtr_non_hev_predicate(0, 0x4244))
        self.assertFalse(
            gtr_non_hev_predicate(0, 0x5245, hev_read_ok=False)
        )
        self.assertFalse(
            gtr_non_hev_predicate(0, 0x5245, vehicle_read_ok=False)
        )

    def test_vehicle_can_generation_predicate(self) -> None:
        self.assertTrue(vehicle_can_generation_predicate(0x5245, 0))
        self.assertFalse(vehicle_can_generation_predicate(0x5245, 1))
        self.assertFalse(vehicle_can_generation_predicate(0x6142, 0))
        self.assertTrue(
            vehicle_can_generation_predicate(
                0x6142,
                1,
                vehicle_read_ok=False,
            )
        )
        self.assertFalse(
            vehicle_can_generation_predicate(
                0x5245,
                0,
                can_generation_read_ok=False,
            )
        )

    def test_vehicle_type_serialization(self) -> None:
        self.assertEqual(serialize_vehicle_type(0x5245), b"\x52\x45")
        self.assertEqual(
            serialize_vehicle_type(0x5245, read_ok=False),
            b"\x00\x00",
        )
        with self.assertRaisesRegex(AppImageError, "16 bits"):
            serialize_vehicle_type(0x10000)

    def test_its_special_mode(self) -> None:
        self.assertEqual(its_special_can_mode(0x1143), 1)
        self.assertEqual(its_special_can_mode(0x5245), 0)
        self.assertIsNone(its_special_can_mode(0x1143, read_ok=False))

    def test_scans_pc_relative_load_and_finds_matching_jsr(self) -> None:
        data = bytearray(b"\x00" * 32)
        mapping = AddressMap(0x1000, len(data))
        struct.pack_into("<H", data, 0, 0xD202)
        struct.pack_into("<H", data, 4, 0x420B)
        struct.pack_into("<I", data, 12, 0x12345678)

        records = scan_pc_long_targets(
            bytes(data),
            mapping,
            (0x12345678,),
            mapping.end_address_exclusive,
        )[0x12345678]

        self.assertEqual(
            records,
            [
                {
                    "instruction_address": 0x1000,
                    "register": 2,
                    "literal_address": 0x100C,
                }
            ],
        )
        self.assertEqual(
            following_same_register_jsrs(
                bytes(data),
                mapping,
                0x1000,
                2,
            ),
            [0x1004],
        )
        self.assertEqual(
            following_same_register_jsrs(
                bytes(data),
                mapping,
                0x1000,
                1,
            ),
            [],
        )
        with self.assertRaisesRegex(AppImageError, "positive"):
            following_same_register_jsrs(
                bytes(data),
                mapping,
                0x1000,
                2,
                0,
            )

    def test_inventory_digest_is_order_sensitive(self) -> None:
        records = [
            {
                "instruction_address": 0x1000,
                "register": 2,
                "literal_address": 0x100C,
            },
            {
                "instruction_address": 0x1010,
                "register": 3,
                "literal_address": 0x1020,
            },
        ]
        expected = hashlib.sha256(
            b"0x00001000,r2,0x0000100c\n"
            b"0x00001010,r3,0x00001020\n"
        ).hexdigest()
        self.assertEqual(load_inventory_digest(records), expected)
        self.assertNotEqual(
            load_inventory_digest(records),
            load_inventory_digest(reversed(records)),
        )

    def test_region_hash_rejects_mutation(self) -> None:
        data = b"vehicle-type"
        mapping = AddressMap(0x2000, len(data))
        spec = RegionSpec(
            "synthetic",
            0x2000,
            len(data),
            hashlib.sha256(data).hexdigest(),
        )
        self.assertEqual(verify_region(data, mapping, spec)["id"], "synthetic")
        with self.assertRaisesRegex(AppImageError, "hash mismatch"):
            verify_region(b"Vehicle-type", mapping, spec)


if __name__ == "__main__":
    unittest.main()

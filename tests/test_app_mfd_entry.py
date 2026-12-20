from __future__ import annotations

import hashlib
import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_entry import (
    RegionSpec,
    decode_callback_records,
    decode_i32_matrix,
    decode_signed_word_jump_table,
    decode_unsigned_byte_jump_table,
    sh_bra_target,
    signed_u16,
    signed_u32,
    verify_region,
)


class AppMfdEntryTests(unittest.TestCase):
    def test_signed_values(self) -> None:
        self.assertEqual(signed_u16(0x0000), 0)
        self.assertEqual(signed_u16(0x7FFF), 0x7FFF)
        self.assertEqual(signed_u16(0x8000), -0x8000)
        self.assertEqual(signed_u16(0xFFFF), -1)
        self.assertEqual(signed_u32(0x7FFFFFFF), 0x7FFFFFFF)
        self.assertEqual(signed_u32(0x80000000), -0x80000000)
        self.assertEqual(signed_u32(0xFFFFFFFF), -1)

    def test_sh_bra_target(self) -> None:
        self.assertEqual(sh_bra_target(0x08A8D78A, 0xA2AF), 0x08A8DCEC)
        self.assertEqual(sh_bra_target(0x1000, 0xAFFF), 0x1002)
        with self.assertRaises(AppImageError):
            sh_bra_target(0x1000, 0x8B00)

    def test_decode_signed_word_jump_table(self) -> None:
        data = struct.pack("<HHH", 0x000E, 0xFFF0, 0x0100)
        mapping = AddressMap(0x2000, len(data))
        records = decode_signed_word_jump_table(data, mapping, 0x2000, 3, 0x2100)
        self.assertEqual(
            [record["signed_displacement"] for record in records],
            [14, -16, 256],
        )
        self.assertEqual(
            [record["target"] for record in records],
            ["0x0000210e", "0x000020f0", "0x00002200"],
        )

    def test_decode_unsigned_byte_jump_table(self) -> None:
        data = bytes((0x0A, 0x2C, 0xBA))
        mapping = AddressMap(0x3000, len(data))
        records = decode_unsigned_byte_jump_table(data, mapping, 0x3000, 3, 0x3100)
        self.assertEqual(
            [record["target"] for record in records],
            ["0x0000310a", "0x0000312c", "0x000031ba"],
        )

    def test_decode_i32_matrix(self) -> None:
        data = struct.pack("<iiiiii", -1, 0, 1, 2, -3, 4)
        mapping = AddressMap(0x4000, len(data))
        self.assertEqual(
            decode_i32_matrix(data, mapping, 0x4000, 2, 3),
            ((-1, 0, 1), (2, -3, 4)),
        )

    def test_decode_callback_records(self) -> None:
        data = struct.pack("<IIIIII", 1, 4, 0x1000, 2, 8, 0x2000)
        mapping = AddressMap(0x5000, len(data))
        self.assertEqual(
            decode_callback_records(data, mapping, 0x5000, 2),
            ((1, 4, 0x1000), (2, 8, 0x2000)),
        )

    def test_verify_region_rejects_mutation(self) -> None:
        data = b"region evidence"
        mapping = AddressMap(0x6000, len(data))
        spec = RegionSpec(
            "sample",
            0x6000,
            len(data),
            hashlib.sha256(data).hexdigest(),
        )
        report = verify_region(data, mapping, spec)
        self.assertEqual(report["sha256"], spec.sha256)
        with self.assertRaises(AppImageError):
            verify_region(data[:-1] + b"X", mapping, spec)


if __name__ == "__main__":
    unittest.main()

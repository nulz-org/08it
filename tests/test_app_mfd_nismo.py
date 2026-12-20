from __future__ import annotations

import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_nismo import (
    NISMO_SHEET_GLOBAL,
    CallbackSpec,
    expect_bytes,
    relative_byte_targets,
    scan_pc_long_loads,
    signed_u8,
    verify_callback_table,
    verify_reference_scan,
)


class AppMfdNismoTests(unittest.TestCase):
    def test_sign_extends_byte_displacements(self) -> None:
        self.assertEqual(signed_u8(0x00), 0)
        self.assertEqual(signed_u8(0x7F), 127)
        self.assertEqual(signed_u8(0x80), -128)
        self.assertEqual(signed_u8(0xFF), -1)
        with self.assertRaisesRegex(AppImageError, "outside"):
            signed_u8(0x100)

    def test_decodes_special_event_dispatch_targets(self) -> None:
        table = bytes.fromhex("0a16222e3a4652")

        self.assertEqual(
            relative_byte_targets(0x128A, table),
            [0x1294, 0x12A0, 0x12AC, 0x12B8, 0x12C4, 0x12D0, 0x12DC],
        )

    def test_scans_pc_relative_long_loads(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        struct.pack_into("<H", data, 0x10, 0xD104)
        struct.pack_into("<I", data, 0x24, 0x12345678)

        records = scan_pc_long_loads(
            bytes(data),
            mapping,
            0x12345678,
            end_address=0x1100,
        )

        self.assertEqual(
            records,
            [
                {
                    "instruction_address": "0x00001010",
                    "destination_register": "r1",
                    "literal_address": "0x00001024",
                }
            ],
        )

    def test_requires_exact_reference_set(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        struct.pack_into("<H", data, 0x10, 0xD104)
        struct.pack_into("<I", data, 0x24, 0x12345678)

        record = verify_reference_scan(
            bytes(data),
            mapping,
            0x12345678,
            (0x1010,),
            "test target",
        )
        self.assertEqual(len(record["loads"]), 1)

        with self.assertRaisesRegex(AppImageError, "load set mismatch"):
            verify_reference_scan(
                bytes(data),
                mapping,
                0x12345678,
                (),
                "test target",
            )

    def test_verifies_callback_table_records(self) -> None:
        base = 0x09990000
        table_address = 0x09991000
        data = bytearray(b"\x00" * 0x2000)
        mapping = AddressMap(base, len(data))
        spec = CallbackSpec(NISMO_SHEET_GLOBAL, 4, 0x091EF374)
        struct.pack_into(
            "<III",
            data,
            table_address - base,
            spec.object_global,
            spec.event,
            spec.handler,
        )

        records = verify_callback_table(
            bytes(data),
            mapping,
            table_address,
            (spec,),
            "test callbacks",
        )
        self.assertEqual(records[0]["event"], "0x00000004")

        struct.pack_into("<I", data, table_address - base + 8, 0)
        with self.assertRaisesRegex(AppImageError, "handler"):
            verify_callback_table(
                bytes(data),
                mapping,
                table_address,
                (spec,),
                "test callbacks",
            )

    def test_rejects_changed_region_bytes(self) -> None:
        mapping = AddressMap(0x1000, 4)
        with self.assertRaisesRegex(AppImageError, "region mismatch"):
            expect_bytes(b"\x00\x00\x00\x00", mapping, 0x1000, b"\x01", "region")


if __name__ == "__main__":
    unittest.main()

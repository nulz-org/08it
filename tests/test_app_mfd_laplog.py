from __future__ import annotations

import hashlib
import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_laplog import (
    CatalogSpec,
    MessageSpec,
    RegionSpec,
    catalog_index,
    decode_dispatch_table,
    expect_c_string,
    verify_catalog,
    verify_region,
)


class AppMfdLaplogTests(unittest.TestCase):
    def test_decodes_dispatch_records(self) -> None:
        base = 0x1000
        data = struct.pack(
            "<IIII",
            0x1195,
            0x09212670,
            0x1196,
            0x092128E0,
        )
        mapping = AddressMap(base, len(data))

        self.assertEqual(
            decode_dispatch_table(data, mapping, base, 2),
            [(0x1195, 0x09212670), (0x1196, 0x092128E0)],
        )

    def test_dispatch_decode_exposes_mutated_handler(self) -> None:
        base = 0x1000
        data = bytearray(struct.pack("<II", 0x1195, 0x09212670))
        struct.pack_into("<I", data, 4, 0x09212674)
        mapping = AddressMap(base, len(data))

        self.assertEqual(
            decode_dispatch_table(bytes(data), mapping, base, 1),
            [(0x1195, 0x09212674)],
        )

    def test_verifies_sequential_resource_catalog(self) -> None:
        base = 0x2000
        identifiers = ("RESOURCE_A", "RESOURCE_B")
        encoded = b"RESOURCE_A\x00RESOURCE_B\x00"
        data = bytearray(b"\x00" * 0x80)
        data[0 : len(encoded)] = encoded
        struct.pack_into("<II", data, 0x40, 0x01702711, 0x01702712)
        mapping = AddressMap(base, len(data))
        spec = CatalogSpec(
            "test",
            base,
            base + 0x40,
            0x01702700,
            identifiers,
        )

        records = verify_catalog(bytes(data), mapping, spec)

        self.assertEqual(records[1]["identifier"], "RESOURCE_B")
        self.assertEqual(records[1]["resource_id"], "0x01702712")
        self.assertEqual(catalog_index(records, "RESOURCE_A")["index"], 0)

    def test_rejects_catalog_id_mutation(self) -> None:
        base = 0x2000
        data = bytearray(b"\x00" * 0x80)
        data[0:11] = b"RESOURCE_A\x00"
        struct.pack_into("<I", data, 0x40, 0x01702712)
        mapping = AddressMap(base, len(data))
        spec = CatalogSpec(
            "test",
            base,
            base + 0x40,
            0x01702700,
            ("RESOURCE_A",),
        )

        with self.assertRaisesRegex(AppImageError, "resource ID"):
            verify_catalog(bytes(data), mapping, spec)

    def test_requires_exact_c_string_address(self) -> None:
        mapping = AddressMap(0x3000, 8)
        data = b"VALUE\x00xx"

        self.assertEqual(
            expect_c_string(data, mapping, 0x3000, "VALUE", "test")["ascii"],
            "VALUE",
        )
        with self.assertRaisesRegex(AppImageError, "mismatch"):
            expect_c_string(data, mapping, 0x3001, "VALUE", "test")

    def test_rejects_changed_region_bytes(self) -> None:
        data = b"verified bytes"
        mapping = AddressMap(0x4000, len(data))
        spec = RegionSpec(
            "test_region",
            0x4000,
            len(data),
            hashlib.sha256(data).hexdigest(),
        )

        self.assertEqual(verify_region(data, mapping, spec)["id"], "test_region")
        with self.assertRaisesRegex(AppImageError, "hash mismatch"):
            verify_region(b"changed  bytes", mapping, spec)

    def test_message_spec_keeps_protocol_values_together(self) -> None:
        spec = MessageSpec(0x1195, "LAP_START", 0x09212670, 0x00530001, 0, "")

        self.assertEqual(
            (spec.request_id, spec.name, spec.answer_code),
            (0x1195, "LAP_START", 0x00530001),
        )


if __name__ == "__main__":
    unittest.main()

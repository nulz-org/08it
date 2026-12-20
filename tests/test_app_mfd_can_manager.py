from __future__ import annotations

import hashlib
import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_can_manager import (
    EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES,
    MANAGER_FIRST_OPERATIONAL_HANDLE,
    MANAGER_LAST_OPERATIONAL_HANDLE,
    MANAGER_RECORD_COUNT,
    NOTICE_TYPES,
    REQUEST_LAYOUT,
    VCAN_DISTINCT_RX_ID_CAPACITY,
    VCAN_SUBSCRIBERS_PER_RX_ID,
    RegionSpec,
    classify_vcan_identifier,
    find_u32_literal_addresses,
    manager_handle_is_operational,
    serialize_vcan_dcb_command,
    verify_region,
)


class AppMfdCanManagerTests(unittest.TestCase):
    def test_declares_notice_type_semantics_and_capacities(self) -> None:
        self.assertEqual(
            NOTICE_TYPES,
            {
                0x30: "every_frame",
                0x31: "difference",
                0x32: "cycle",
            },
        )
        self.assertEqual(MANAGER_RECORD_COUNT, 64)
        self.assertEqual(MANAGER_FIRST_OPERATIONAL_HANDLE, 1)
        self.assertEqual(MANAGER_LAST_OPERATIONAL_HANDLE, 63)
        self.assertEqual(VCAN_DISTINCT_RX_ID_CAPACITY, 64)
        self.assertEqual(VCAN_SUBSCRIBERS_PER_RX_ID, 10)

    def test_declares_complete_40_byte_request(self) -> None:
        self.assertEqual(REQUEST_LAYOUT[0], (0x00, 4, "callback", "0x09207548"))
        self.assertEqual(
            REQUEST_LAYOUT[-1],
            (0x24, 4, "manager_status_events", "0x31"),
        )
        self.assertEqual(
            max(offset + size for offset, size, _field, _value in REQUEST_LAYOUT),
            0x28,
        )

    def test_operational_manager_handle_range_reserves_zero(self) -> None:
        self.assertFalse(manager_handle_is_operational(0))
        self.assertTrue(manager_handle_is_operational(1))
        self.assertTrue(manager_handle_is_operational(63))
        self.assertFalse(manager_handle_is_operational(64))

    def test_classifies_identifier_width_boundary(self) -> None:
        self.assertEqual(
            classify_vcan_identifier(0x7FF),
            "standard_11_bit_supported",
        )
        self.assertEqual(
            classify_vcan_identifier(0x800),
            "serialized_16_bit_runtime_semantics_unverified",
        )
        self.assertEqual(
            classify_vcan_identifier(0xFFFF),
            "serialized_16_bit_runtime_semantics_unverified",
        )
        self.assertEqual(
            classify_vcan_identifier(0x10000),
            "truncated_to_16_bits_unsupported",
        )
        with self.assertRaisesRegex(AppImageError, "29-bit CAN range"):
            classify_vcan_identifier(0x20000000)

    def test_serializes_every_frame_difference_and_cycle_commands(self) -> None:
        self.assertEqual(
            serialize_vcan_dcb_command(0x280, 0x30).hex(),
            "41303100000280",
        )
        self.assertEqual(
            serialize_vcan_dcb_command(0x59A, 0x31).hex(),
            "4131310000059affffffffffffffff",
        )
        self.assertEqual(
            serialize_vcan_dcb_command(0x123, 0x32, cycle=0x2A).hex(),
            "413231002a0123",
        )

    def test_serializer_exposes_extended_identifier_truncation(self) -> None:
        self.assertEqual(
            serialize_vcan_dcb_command(0x001ABCDE, 0x30).hex(),
            "4130310000bcde",
        )

    def test_serializer_rejects_invalid_dcb_fields(self) -> None:
        with self.assertRaisesRegex(AppImageError, "unsupported VCAN NoticeType"):
            serialize_vcan_dcb_command(0x123, 0x33)
        with self.assertRaisesRegex(AppImageError, "exactly 8 bytes"):
            serialize_vcan_dcb_command(0x123, 0x31, difference_mask=b"\xff" * 7)
        with self.assertRaisesRegex(AppImageError, "cycle must fit uint8"):
            serialize_vcan_dcb_command(0x123, 0x32, cycle=0x100)

    def test_finds_all_manager_count_literals(self) -> None:
        base_address = 0x08002000
        value = 0x0A01EAD4
        offsets = (3, 19, 41)
        data = bytearray(64)
        for offset in offsets:
            data[offset : offset + 4] = struct.pack("<I", value)

        actual = find_u32_literal_addresses(
            bytes(data),
            AddressMap(base_address, len(data)),
            value,
        )

        self.assertEqual(actual, tuple(base_address + offset for offset in offsets))
        self.assertEqual(len(EXPECTED_MANAGER_COUNT_LITERAL_ADDRESSES), 3)

    def test_region_hash_rejects_mutation(self) -> None:
        data = bytes.fromhex("0011223344556677")
        spec = RegionSpec(
            "synthetic",
            0x1002,
            4,
            hashlib.sha256(data[2:6]).hexdigest(),
        )
        mapping = AddressMap(0x1000, len(data))

        result = verify_region(data, mapping, spec)
        self.assertEqual(result["file_offset"], "0x00000002")

        mutated = bytearray(data)
        mutated[4] ^= 0xFF
        with self.assertRaisesRegex(AppImageError, "synthetic hash mismatch"):
            verify_region(bytes(mutated), mapping, spec)


if __name__ == "__main__":
    unittest.main()

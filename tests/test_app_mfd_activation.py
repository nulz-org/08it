from __future__ import annotations

import struct
import unittest

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_activation import (
    MfdTaskSpec,
    expect_bytes,
    low_order_write_bytes,
    scan_pc_word_loads,
    signed_u16,
    verify_mfd_task,
    verify_pc_long_load,
    verify_pc_word_load,
)


class AppMfdActivationTests(unittest.TestCase):
    def test_resolves_verified_pc_relative_literals(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        struct.pack_into("<H", data, 0x10, 0xD104)
        struct.pack_into("<I", data, 0x24, 0x12345678)
        struct.pack_into("<H", data, 0x30, 0x9208)
        struct.pack_into("<H", data, 0x44, 0x5245)

        long_record = verify_pc_long_load(
            bytes(data), mapping, 0x1010, 1, 0x1024, 0x12345678, "long"
        )
        word_record = verify_pc_word_load(
            bytes(data), mapping, 0x1030, 2, 0x1044, 0x5245, "word"
        )

        self.assertEqual(long_record["value"], "0x12345678")
        self.assertEqual(word_record["value"], "0x5245")

    def test_rejects_changed_opcode_and_code_bytes(self) -> None:
        data = bytes(b"\x00" * 0x40)
        mapping = AddressMap(0x1000, len(data))

        with self.assertRaisesRegex(AppImageError, "expected SH-4 mov.l"):
            verify_pc_long_load(data, mapping, 0x1010, 1, 0x1020, 0, "load")
        with self.assertRaisesRegex(AppImageError, "code mismatch"):
            expect_bytes(data, mapping, 0x1000, b"\x01", "code")

    def test_reports_task_contract_from_pointer_slots(self) -> None:
        data = bytearray(b"\x00" * 0x200)
        mapping = AddressMap(0x1000, len(data))
        spec = MfdTaskSpec(
            identifier="test_task",
            name="HDLMFD_Test",
            entry_pointer_slot=0x1020,
            entry_address=0x1080,
            name_pointer_slot=0x1024,
            stack_size_slot=0x1028,
            stack_size=0x2710,
            priority=0x33,
            result_pointer_slot=0x102C,
            result_address=0x20000000,
            final_argument=0x20,
            code_size_bytes=8,
        )
        struct.pack_into("<I", data, 0x20, 0x1080)
        struct.pack_into("<I", data, 0x24, 0x10A0)
        struct.pack_into("<H", data, 0x28, 0x2710)
        struct.pack_into("<I", data, 0x2C, 0x20000000)
        data[0x80:0x88] = bytes(range(8))
        data[0xA0:0xAC] = b"HDLMFD_Test\x00"

        record = verify_mfd_task(bytes(data), mapping, spec)

        self.assertEqual(record["name"]["ascii"], "HDLMFD_Test")
        self.assertEqual(record["entry"]["address"], "0x00001080")
        self.assertEqual(record["caller_priority"], 0x33)
        self.assertEqual(record["stack_size_argument"], 10000)
        self.assertEqual(record["final_stack_argument"], 32)
        self.assertEqual(record["result_storage_address"], "0x20000000")

        struct.pack_into("<I", data, 0x20, 0x1084)
        with self.assertRaisesRegex(AppImageError, "entry pointer mismatch"):
            verify_mfd_task(bytes(data), mapping, spec)

    def test_preserves_low_order_little_endian_write_bytes(self) -> None:
        self.assertEqual(low_order_write_bytes(0x5245, 2), b"\x45\x52")
        self.assertEqual(low_order_write_bytes(0x12345678, 4), b"\x78\x56\x34\x12")
        with self.assertRaisesRegex(AppImageError, "between 1 and 4"):
            low_order_write_bytes(0x5245, 5)
        with self.assertRaisesRegex(AppImageError, "unsigned 32-bit"):
            low_order_write_bytes(-1, 2)

    def test_sign_extends_switch_displacements(self) -> None:
        self.assertEqual(signed_u16(0x0884), 0x0884)
        self.assertEqual(signed_u16(0xFFFC), -4)

    def test_scans_bounded_pc_relative_word_loads(self) -> None:
        data = bytearray(b"\x00" * 0x80)
        mapping = AddressMap(0x1000, len(data))
        struct.pack_into("<H", data, 0x10, 0x9108)
        struct.pack_into("<H", data, 0x24, 0x5245)
        struct.pack_into("<H", data, 0x30, 0x9208)
        struct.pack_into("<H", data, 0x44, 0x1234)

        records = scan_pc_word_loads(
            bytes(data),
            mapping,
            0x1010,
            0x1050,
            0x5245,
        )

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["instruction_address"], "0x00001010")
        self.assertEqual(records[0]["literal_address"], "0x00001024")

        with self.assertRaisesRegex(AppImageError, "aligned"):
            scan_pc_word_loads(bytes(data), mapping, 0x1011, 0x1050, 0x5245)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import hashlib
import struct
import unittest

from tools.app_console_evidence import (
    CALL_TARGET_ARGUMENT_LOCATIONS,
    CodeRegionSpec,
    CommandSpec,
    CommandTableSpec,
    LiteralSpec,
    TokenSpec,
    VehicleLabelTraceSpec,
    ascii_token_offsets,
    pc_relative_word_literal_address,
    sh_bra_target,
    terminated_ascii_offsets,
    u32_value_offsets,
    verify_code_regions,
    verify_command,
    verify_command_table,
    verify_literals,
    verify_mfd_can_getters,
    verify_tokens,
    verify_vehicle_label_trace,
)
from tools.app_image import AddressMap, AppImageError


class AppConsoleEvidenceTests(unittest.TestCase):
    def test_call_target_argument_locations_follow_sh4_abi(self) -> None:
        self.assertEqual(
            CALL_TARGET_ARGUMENT_LOCATIONS,
            (
                "r4",
                "r5",
                "r6",
                "r7",
                "stack+0x00",
                "stack+0x04",
                "stack+0x08",
                "stack+0x0c",
                "stack+0x10",
                "stack+0x14",
            ),
        )

    def test_finds_only_nul_terminated_ascii_occurrences(self) -> None:
        data = b"mfd\x00prefix-mfd\x00mfd!\x00mfd\x00"

        self.assertEqual(terminated_ascii_offsets(data, "mfd"), (0, 20))

    def test_verifies_embedded_ascii_token_occurrences(self) -> None:
        data = b"x TOKEN y TOKEN"
        mapping = AddressMap(0x1000, len(data))

        self.assertEqual(ascii_token_offsets(data, "TOKEN"), (2, 10))
        records = verify_tokens(data, mapping, (TokenSpec("TOKEN", (2, 10)),))
        self.assertEqual(records[0]["occurrences"][1]["address"], "0x0000100a")
        with self.assertRaisesRegex(AppImageError, "unexpected offsets"):
            verify_tokens(data, mapping, (TokenSpec("TOKEN", (2,)),))

    def test_finds_unaligned_little_endian_u32_occurrences(self) -> None:
        value = 0x12345678
        data = (
            b"x"
            + value.to_bytes(4, "little")
            + b"y"
            + value.to_bytes(4, "little")
        )

        self.assertEqual(u32_value_offsets(data, value), (1, 6))

    def test_verifies_hash_bound_code_region(self) -> None:
        data = bytes(range(32))
        mapping = AddressMap(0x1000, len(data))
        region = data[8:20]
        spec = CodeRegionSpec(
            "test_region",
            0x1008,
            len(region),
            hashlib.sha256(region).hexdigest(),
        )

        records = verify_code_regions(data, mapping, (spec,))

        self.assertEqual(records[0]["file_offset"], "0x00000008")
        with self.assertRaisesRegex(AppImageError, "SHA-256 mismatch"):
            verify_code_regions(
                data,
                mapping,
                (CodeRegionSpec("changed", 0x1008, len(region), "0" * 64),),
            )

    def test_verifies_exact_u32_literal(self) -> None:
        data = bytearray(b"\x00" * 16)
        mapping = AddressMap(0x1000, len(data))
        struct.pack_into("<I", data, 4, 0x12345678)

        records = verify_literals(
            bytes(data), mapping, (LiteralSpec("target", 4, 0x12345678),)
        )

        self.assertEqual(records[0]["literal_address"], "0x00001004")
        with self.assertRaisesRegex(AppImageError, "literal target mismatch"):
            verify_literals(
                bytes(data), mapping, (LiteralSpec("target", 4, 0x12345679),)
            )

    def test_verifies_mfd_can_getter_contexts(self) -> None:
        token = "VcanInfoGet_Test"
        first = f"{token} ERROR[HDLMFD_VCANINFO_ELSE]\n\x00".encode("ascii")
        second = f"{token} ERROR[HDLMFD_VCANINFO_LOSS]\n\x00".encode("ascii")
        data = first + second
        mapping = AddressMap(0x1000, len(data))
        spec = TokenSpec(token, (0, len(first)))

        records = verify_mfd_can_getters(data, mapping, (spec,))

        self.assertEqual(
            records[0]["contexts"],
            ["HDLMFD_VCANINFO_ELSE", "HDLMFD_VCANINFO_LOSS"],
        )

    def test_verifies_command_registry_pair_and_handler(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        name_offset = 0x80
        entry_offset = 0x20
        handler_offset = 0x50
        data[name_offset : name_offset + 4] = b"mfd\x00"
        struct.pack_into("<I", data, entry_offset, mapping.offset_to_address(name_offset))
        struct.pack_into(
            "<I", data, entry_offset + 4, mapping.offset_to_address(handler_offset)
        )
        data[handler_offset : handler_offset + 16] = bytes(range(16))
        spec = CommandSpec("mfd", name_offset, entry_offset, 0x1050)

        record = verify_command(bytes(data), mapping, spec)

        self.assertEqual(record["name_address"], "0x00001080")
        self.assertEqual(record["handler_address"], "0x00001050")
        self.assertEqual(record["handler_prefix_hex"], bytes(range(16)).hex())

    def test_rejects_changed_command_handler(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        data[0x80:0x84] = b"mfd\x00"
        struct.pack_into("<I", data, 0x20, 0x1080)
        struct.pack_into("<I", data, 0x24, 0x1060)

        with self.assertRaisesRegex(AppImageError, "registry handler mismatch"):
            verify_command(bytes(data), mapping, CommandSpec("mfd", 0x80, 0x20, 0x1050))

    def test_verifies_complete_command_table_and_terminator(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        data[0x80:0x82] = b"m\x00"
        data[0x88:0x8D] = b"call\x00"
        data[0x90:0x94] = b"btm\x00"
        struct.pack_into("<II", data, 0x20, 0x1080, 0x10C0)
        struct.pack_into("<II", data, 0x28, 0x1088, 0x10D0)
        struct.pack_into("<II", data, 0x30, 0x1090, 0)
        table_sha256 = hashlib.sha256(data[0x20:0x38]).hexdigest()
        spec = CommandTableSpec(0x20, 2, "btm", table_sha256)

        record = verify_command_table(bytes(data), mapping, spec)

        self.assertEqual(record["command_count"], 2)
        self.assertEqual(
            [entry["name"] for entry in record["commands"]], ["m", "call"]
        )
        self.assertEqual(record["terminator"]["registry_entry_file_offset"], "0x00000030")

    def test_rejects_changed_complete_command_table(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        data[0x80:0x82] = b"m\x00"
        data[0x88:0x8C] = b"btm\x00"
        struct.pack_into("<II", data, 0x20, 0x1080, 0x10C0)
        struct.pack_into("<II", data, 0x28, 0x1088, 0)
        expected = hashlib.sha256(data[0x20:0x30]).hexdigest()
        data[0x24] ^= 1

        with self.assertRaisesRegex(AppImageError, "command table SHA-256 mismatch"):
            verify_command_table(
                bytes(data),
                mapping,
                CommandTableSpec(0x20, 1, "btm", expected),
            )

    def test_resolves_sh_pc_relative_and_branch_targets(self) -> None:
        self.assertEqual(pc_relative_word_literal_address(0x1010, 0x9108), 0x1024)
        self.assertEqual(sh_bra_target(0x1018, 0xA012), 0x1040)
        self.assertEqual(sh_bra_target(0x1040, 0xAFFE), 0x1040)

    def test_verifies_4244_equal_path_to_label(self) -> None:
        data = bytearray(b"\x00" * 0x100)
        mapping = AddressMap(0x1000, len(data))
        spec = VehicleLabelTraceSpec(
            comparison_load_offset=0x10,
            equal_branch_offset=0x18,
            equal_target_offset=0x40,
            label_load_offset=0x42,
            value=0x4244,
            label="P42D,E42D",
        )

        struct.pack_into("<H", data, 0x10, 0x9108)
        struct.pack_into("<H", data, 0x12, 0x3910)
        struct.pack_into("<H", data, 0x14, 0x8F02)
        struct.pack_into("<H", data, 0x16, 0x3917)
        struct.pack_into("<H", data, 0x18, 0xA012)
        struct.pack_into("<H", data, 0x1A, 0x0009)
        struct.pack_into("<H", data, 0x24, 0x4244)
        struct.pack_into("<H", data, 0x40, 0xD100)
        struct.pack_into("<H", data, 0x42, 0xD404)
        struct.pack_into("<H", data, 0x44, 0x410B)
        struct.pack_into("<H", data, 0x46, 0x0009)
        struct.pack_into("<I", data, 0x54, 0x1080)
        data[0x80:0x8B] = b"P42D,E42D\x00"

        record = verify_vehicle_label_trace(bytes(data), mapping, spec)

        self.assertEqual(record["compared_value"], "0x4244")
        self.assertEqual(record["equal_path_target_address"], "0x00001040")
        self.assertEqual(record["label"], "P42D,E42D")


if __name__ == "__main__":
    unittest.main()

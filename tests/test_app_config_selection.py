from __future__ import annotations

import struct
import unittest

from tools.app_config_selection import (
    byte_switch_targets,
    select_cnftbl_identifier,
    signed_u8,
    switch_case_target,
)
from tools.app_image import AddressMap, AppImageError


class AppConfigSelectionTests(unittest.TestCase):
    def test_selects_all_normal_cnftbl_variants(self) -> None:
        self.assertEqual(select_cnftbl_identifier(0), "n2din")
        self.assertEqual(select_cnftbl_identifier(1), "w2dind")
        self.assertEqual(select_cnftbl_identifier(0x11), "w2dinm")
        self.assertEqual(select_cnftbl_identifier(2), "m3h")
        self.assertEqual(select_cnftbl_identifier(3), "premium")

    def test_rejects_unsupported_cnftbl_families(self) -> None:
        self.assertIsNone(select_cnftbl_identifier(4))
        self.assertIsNone(select_cnftbl_identifier(7))

    def test_decodes_signed_byte_switch_displacements(self) -> None:
        self.assertEqual(signed_u8(0x7F), 127)
        self.assertEqual(signed_u8(0x80), -128)
        self.assertEqual(
            byte_switch_targets(0x1000, bytes((0x04, 0xFE))),
            [0x1004, 0x0FFE],
        )
        with self.assertRaisesRegex(AppImageError, "eight bits"):
            signed_u8(0x100)

    def test_decodes_signed_word_command_switch_entry(self) -> None:
        data = bytearray(b"\x00" * 8)
        struct.pack_into("<HH", data, 0, 0x0006, 0xFFFC)
        mapping = AddressMap(0x2000, len(data))

        positive = switch_case_target(bytes(data), mapping, 0x2000, 1)
        negative = switch_case_target(bytes(data), mapping, 0x2000, 2)

        self.assertEqual(positive["target"], "0x00002006")
        self.assertEqual(negative["target"], "0x00001ffc")
        with self.assertRaisesRegex(AppImageError, "start at one"):
            switch_case_target(bytes(data), mapping, 0x2000, 0)


if __name__ == "__main__":
    unittest.main()

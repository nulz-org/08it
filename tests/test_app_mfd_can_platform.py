from __future__ import annotations

import unittest

from tools.app_image import AppImageError
from tools.app_mfd_can_platform import (
    EXPECTED_V36_MAILBOXES,
    EXPECTED_Z34_OBSERVED_DLC,
    V36_MAILBOX_TABLE_OFFSET,
    compare_z34_binding,
    classify_frame,
    decode_and_verify_mailboxes,
    decode_mailbox_record,
    read_verified_file,
    sha256_bytes,
)
from tools.app_mfd_can import FRAMES


def synthetic_rom() -> bytes:
    data = bytearray(V36_MAILBOX_TABLE_OFFSET + len(EXPECTED_V36_MAILBOXES) * 4)
    for spec in EXPECTED_V36_MAILBOXES:
        offset = V36_MAILBOX_TABLE_OFFSET + (spec.physical_mailbox - 1) * 4
        encoded_id = 0 if spec.can_id is None else spec.can_id << 5
        data[offset : offset + 4] = bytes(
            (
                spec.firmware_type,
                spec.dlc,
                (encoded_id >> 8) & 0xFF,
                encoded_id & 0xFF,
            )
        )
    return bytes(data)


class AppMfdCanPlatformTests(unittest.TestCase):
    def test_derives_exact_and_overlapping_z34_comparisons(self) -> None:
        frame = next(item for item in FRAMES if item.can_id == 0x180)
        engine = next(item for item in frame.signals if item.identifier == "engine_rpm")
        raw_sensor = next(
            item for item in frame.signals if item.identifier == "raw_sensor"
        )
        base = {
            "byte_offset": "0",
            "byte_length": "2",
            "bit_offset": "0",
            "bit_length": "16",
            "byte_order": "big",
            "signed": "false",
            "factor": "0.125",
            "addend": "0",
            "signal_name": "Engine speed",
        }
        self.assertEqual(
            compare_z34_binding(engine, base),
            "same_geometry_and_conversion",
        )

        throttle = dict(base)
        throttle.update(
            {
                "byte_offset": "5",
                "byte_length": "1",
                "bit_length": "8",
                "factor": "0.39215686274509803",
                "signal_name": "Throttle pedal position",
            }
        )
        self.assertEqual(
            compare_z34_binding(raw_sensor, throttle),
            "overlapping_byte_but_different_width_and_conversion",
        )

    def test_decodes_and_verifies_exact_mailbox_contract(self) -> None:
        records = decode_and_verify_mailboxes(synthetic_rom())

        self.assertEqual(records, EXPECTED_V36_MAILBOXES)
        self.assertEqual(records[3].can_id, 0x551)
        self.assertEqual(records[26].can_id, 0x280)
        self.assertIsNone(records[27].can_id)

    def test_rejects_nonzero_reserved_identifier_bits(self) -> None:
        data = bytearray(synthetic_rom())
        data[V36_MAILBOX_TABLE_OFFSET + 3] |= 1

        with self.assertRaisesRegex(AppImageError, "reserved ID bits"):
            decode_mailbox_record(bytes(data), 1)

    def test_classifies_exact_homologous_and_app_only_frames(self) -> None:
        mailboxes = EXPECTED_V36_MAILBOXES
        z34 = {can_id: {} for can_id in EXPECTED_Z34_OBSERVED_DLC}

        self.assertEqual(
            classify_frame(0x180, mailboxes, z34),
            "exact_v36_ecm_transmit_configuration",
        )
        self.assertEqual(
            classify_frame(0x280, mailboxes, z34),
            "exact_v36_ecm_receive_configuration",
        )
        self.assertEqual(
            classify_frame(0x292, mailboxes, z34),
            "homologous_z34_observation",
        )
        self.assertEqual(classify_frame(0x59A, mailboxes, z34), "app_static_only")

    def test_verified_file_rejects_hash_mismatch(self) -> None:
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            path = Path(directory) / "input.bin"
            path.write_bytes(b"input")
            with self.assertRaisesRegex(AppImageError, "SHA-256 mismatch"):
                read_verified_file(path, sha256_bytes(b"other"), "test input")


if __name__ == "__main__":
    unittest.main()

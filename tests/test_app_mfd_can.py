from __future__ import annotations

from typing import TYPE_CHECKING
import unittest

from tools.app_image import AppImageError
from tools.app_mfd_can import (
    FRAMES,
    decode_signal,
    extract_raw,
    maximum_referenced_byte,
    validate_specs,
)

if TYPE_CHECKING:
    from tools.app_mfd_can import FrameSpec, SignalSpec


def frame(can_id: int) -> FrameSpec:
    return next(item for item in FRAMES if item.can_id == can_id)


def signal(can_id: int, identifier: str) -> SignalSpec:
    return next(item for item in frame(can_id).signals if item.identifier == identifier)


class AppMfdCanTests(unittest.TestCase):
    def test_declares_exact_unique_registration_set(self) -> None:
        validate_specs()

        self.assertEqual(
            [
                (item.can_id, item.registration_type, item.buffer_address)
                for item in FRAMES
            ],
            [
                (0x180, 0x31, 0x0C9D075C),
                (0x2DE, 0x31, 0x0C9D13EC),
                (0x280, 0x30, 0x0C9D1A3C),
                (0x292, 0x31, 0x0C9D208C),
                (0x355, 0x31, 0x0C9D23BC),
                (0x551, 0x31, 0x0C9D250C),
                (0x580, 0x30, 0x0C9D265C),
                (0x59A, 0x31, 0x0C9D27AC),
                (0x002, 0x31, 0x0C9D343C),
                (0x2D5, 0x31, 0x0C9D3A8C),
                (0x354, 0x31, 0x0C9D3DBC),
                (0x5C5, 0x31, 0x0C9D3F0C),
            ],
        )
        decoded_signals = [item for frame_spec in FRAMES for item in frame_spec.signals]
        self.assertEqual(len(decoded_signals), 44)
        self.assertEqual(
            sum(bool(item.current_bindings) for item in decoded_signals), 29
        )
        self.assertEqual(
            sum(
                any(binding.request_id is not None for binding in item.current_bindings)
                for item in decoded_signals
            ),
            20,
        )

    def test_decodes_engine_speed_torque_and_raw_sensor(self) -> None:
        payload = bytes((0x1F, 0x40, 0x32, 0x00, 0x00, 0x80, 0x00))

        self.assertEqual(
            decode_signal(signal(0x180, "engine_rpm"), payload),
            (8000, 1000.0),
        )
        self.assertEqual(
            decode_signal(signal(0x180, "mean_effective_torque"), payload),
            (800, 0.0),
        )
        self.assertEqual(
            decode_signal(signal(0x180, "raw_sensor"), payload),
            (512, 64.0),
        )

    def test_decodes_signed_little_endian_steering_angle(self) -> None:
        raw, value = decode_signal(
            signal(0x002, "steering_angle"),
            bytes((0xF6, 0xFF)),
        )

        self.assertEqual(raw, -10)
        self.assertAlmostEqual(value, -1.0, places=6)

    def test_decodes_meter_multifunction_scaling(self) -> None:
        payload = bytes((100, 100, 0xFC, 100, 0, 0x12, 0x34))

        self.assertEqual(
            decode_signal(signal(0x59A, "engine_oil_temp"), payload),
            (100, 50.0),
        )
        pressure_raw, pressure = decode_signal(
            signal(0x59A, "engine_oil_pressure"), payload
        )
        self.assertEqual(pressure_raw, 100)
        self.assertAlmostEqual(pressure, 0.2867, places=4)
        trans_raw, trans_pressure = decode_signal(
            signal(0x59A, "trans_oil_pressure"), payload
        )
        self.assertEqual(trans_raw, 63)
        self.assertAlmostEqual(trans_pressure, 6.3, places=6)
        speed_raw, display_speed = decode_signal(
            signal(0x59A, "display_speed"), payload
        )
        self.assertEqual(speed_raw, 0x1234)
        self.assertAlmostEqual(display_speed, 46.6, places=5)

    def test_identifies_guards_that_accept_missing_tail_bytes(self) -> None:
        incomplete = [
            item.can_id
            for item in FRAMES
            if item.length_guard_minimum < maximum_referenced_byte(item) + 1
        ]

        self.assertEqual(incomplete, [0x580, 0x002, 0x5C5])

    def test_rejects_payload_shorter_than_referenced_signal_byte(self) -> None:
        with self.assertRaisesRegex(AppImageError, "payload is too short"):
            extract_raw(signal(0x2DE, "distance_to_empty"), bytes(7))


if __name__ == "__main__":
    unittest.main()

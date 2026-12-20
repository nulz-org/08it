from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path

from tools.app_image import AddressMap, AppImageError
from tools.app_mfd_parameter_hooks import (
    HOOK_POINTS,
    MFD_TIMER_MESSAGE_ID,
    MFD_UPDATE_PERIOD_MS,
    REGIONS,
    TARGET_APP_SHA256,
    TARGET_TICK_MS,
    LongLoadSpec,
    RegionSpec,
    validate_specs,
    verify_long_load,
    verify_region,
)


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "app-mfd-parameter-hooks-evidence.json"


class AppMfdParameterHooksTests(unittest.TestCase):
    def test_declares_exact_literal_hook_candidates(self) -> None:
        validate_specs()

        self.assertEqual(TARGET_TICK_MS, 10)
        self.assertEqual(MFD_UPDATE_PERIOD_MS, 20)
        self.assertEqual(MFD_TIMER_MESSAGE_ID, 0x00A0)
        self.assertEqual(
            [
                (
                    item.literal_address,
                    item.original_target,
                    item.wrapper_address,
                )
                for item in HOOK_POINTS
            ],
            [
                (0x09200FF0, 0x09208148, 0x082D9680),
                (0x09201198, 0x09201DA0, 0x082D9700),
            ],
        )
        self.assertGreaterEqual(len(REGIONS), 18)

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

        damaged = bytearray(data)
        damaged[4] ^= 0xFF
        with self.assertRaisesRegex(AppImageError, "synthetic hash mismatch"):
            verify_region(bytes(damaged), mapping, spec)

    def test_long_load_binds_instruction_literal_and_target(self) -> None:
        data = bytearray(16)
        struct.pack_into("<H", data, 0, 0xD101)
        struct.pack_into("<I", data, 8, 0x12345678)
        mapping = AddressMap(0x1000, len(data))
        spec = LongLoadSpec("synthetic", 0x1000, 1, 0x1008, 0x12345678)

        result = verify_long_load(bytes(data), mapping, spec)
        self.assertEqual(result["literal_address"], "0x00001008")
        self.assertEqual(result["target"], "0x12345678")

        data[8] ^= 1
        with self.assertRaisesRegex(AppImageError, "synthetic target mismatch"):
            verify_long_load(bytes(data), mapping, spec)

    def test_checked_evidence_records_current_contract(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(report["input"]["sha256"], TARGET_APP_SHA256)
        self.assertEqual(report["schema_version"], 6)
        self.assertEqual(
            [item["expected_original_bytes"] for item in report["hook_candidates"]],
            ["48812009", "a01d2009"],
        )
        self.assertEqual(
            report["worker_lifecycle"]["twenty_ms_call_chain"],
            [
                "0x092010b4",
                "0x09201178",
                "0x09201da0",
                "0x092016a0",
                "0x09201db8",
            ],
        )
        self.assertEqual(report["timebase"]["raw_tick_ms"], 10)
        self.assertEqual(
            [item["wrapper_address"] for item in report["hook_candidates"]],
            ["0x082d9680", "0x082d9700"],
        )
        self.assertEqual(
            len(report["hmi_scalar_publication"]["scalar_external_ids"]),
            17,
        )
        self.assertEqual(
            report["fixed_runtime_storage"],
            {
                "base_address": "0x0eccd510",
                "descriptor_slot_addresses": [
                    "0x0eccd610",
                    "0x0eccd8d8",
                ],
                "descriptor_slot_size_bytes": 712,
                "end_address_exclusive": "0x0ecce510",
                "evidence": "refs/app-mfd-ram-layout-evidence.json",
                "mailbox_address": "0x0eccdba0",
                "mailbox_count": 17,
                "mailbox_size_bytes": 40,
                "ownership": (
                    "The fixed interval is removed from the kernel memory-pool boundary; "
                    "the USB loader, descriptor callback, and MFD worker exclusively own "
                    "their declared subranges."
                ),
                "registration_handle_count": 17,
                "registration_handles_address": "0x0eccdf14",
                "reservation_fixture_sha256": (
                    "7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40"
                ),
                "shadow_state_address": "0x0eccde48",
                "shadow_state_count": 17,
                "shadow_state_size_bytes": 12,
                "size_bytes": 4096,
                "stage1_core_address": "0x0eccdf90",
                "stage1_core_capacity_bytes": 1408,
                "stage1_maximum_file_bytes": 1407,
            },
        )
        self.assertEqual(
            report["selected_stage0_relation"]["worker_wrapper"],
            "0x082d96a8",
        )
        self.assertEqual(
            report["selected_stage0_relation"]["usb_before_mfd_initialization"],
            "reject without file input",
        )
        self.assertTrue(
            report["selected_stage0_relation"][
                "first_stage1_call_before_publication"
            ]
        )
        self.assertEqual(
            report["selected_stage0_relation"]["candidate_output_sha256"],
            "3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d",
        )
        self.assertFalse(report["implementation_boundary"]["app_modified"])


if __name__ == "__main__":
    unittest.main()

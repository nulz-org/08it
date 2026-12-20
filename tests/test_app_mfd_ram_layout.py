from __future__ import annotations

import json
import unittest
from pathlib import Path

from tools.app_image import AppImageError
from tools.app_mfd_ram_layout import (
    DESCRIPTOR_SLOT_SIZE,
    INTERRUPT_STACK_SIZE,
    MAX_DESCRIPTOR_BLOB_SIZE,
    NOMINAL_PARTITION_END,
    ORIGINAL_POOL_BOUNDARY,
    RESERVATION_SIZE,
    RESERVED_END_EXCLUSIVE,
    StorageRegion,
    derive_memory_contract,
    end_around_word_sum,
    storage_regions,
    validate_storage_layout,
)


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "app-mfd-ram-layout-evidence.json"


class AppMfdRamLayoutTests(unittest.TestCase):
    def test_checked_evidence_binds_kernel_contract(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(report["schema_version"], 2)
        self.assertFalse(report["implementation_boundary"]["deployable"])
        self.assertEqual(
            [item["value"] for item in report["kernel_memory_contract"]["arguments"]],
            [
                "0x092a4ec0",
                "0x00001f40",
                "0x0eccd510",
                "0x14f7c000",
                "0x00001f40",
                "0x0000000d",
            ],
        )
        self.assertEqual(
            report["kernel_memory_contract"]["partition_size_reduction_bytes"],
            RESERVATION_SIZE,
        )
        self.assertEqual(
            report["kernel_memory_contract"]["handoff"]["system_partition_control"],
            "0x0cb5ccd4",
        )

    def test_reservation_is_inside_stock_interrupt_stack(self) -> None:
        stock = derive_memory_contract(ORIGINAL_POOL_BOUNDARY)
        reserved = derive_memory_contract(RESERVED_END_EXCLUSIVE)

        self.assertEqual(
            stock["interrupt_stack_end"] - stock["kernel_pool_start"],
            INTERRUPT_STACK_SIZE,
        )
        self.assertLessEqual(RESERVED_END_EXCLUSIVE, stock["interrupt_stack_end"])
        self.assertEqual(
            stock["nominal_partition_size"] - reserved["nominal_partition_size"],
            RESERVATION_SIZE,
        )
        self.assertEqual(stock["nominal_partition_size"], 0x062AAC70)
        self.assertEqual(reserved["nominal_partition_size"], 0x062A9C70)

    def test_memory_contract_rejects_invalid_boundaries(self) -> None:
        with self.assertRaisesRegex(AppImageError, "word aligned"):
            derive_memory_contract(ORIGINAL_POOL_BOUNDARY + 1)
        with self.assertRaisesRegex(AppImageError, "crosses"):
            derive_memory_contract(NOMINAL_PARTITION_END - INTERRUPT_STACK_SIZE + 4)

    def test_storage_layout_is_complete_aligned_and_nonoverlapping(self) -> None:
        regions = validate_storage_layout()
        cursor = 0
        for region in regions:
            self.assertEqual(region.offset, cursor)
            self.assertEqual(region.offset % 4, 0)
            self.assertEqual(region.size_bytes % 4, 0)
            cursor += region.size_bytes
        self.assertEqual(cursor, RESERVATION_SIZE)
        self.assertEqual(
            [item.identifier for item in regions[:3]],
            ["control", "descriptor_slot_0", "descriptor_slot_1"],
        )
        self.assertGreaterEqual(
            DESCRIPTOR_SLOT_SIZE,
            MAX_DESCRIPTOR_BLOB_SIZE + 1,
        )

    def test_storage_layout_rejects_a_gap(self) -> None:
        regions = list(storage_regions())
        item = regions[1]
        regions[1] = StorageRegion(
            item.identifier,
            item.offset + 4,
            item.size_bytes,
            item.purpose,
        )
        with self.assertRaisesRegex(AppImageError, "gap or overlap"):
            validate_storage_layout(tuple(regions))

    def test_checked_storage_addresses_cover_exact_reservation(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        layout = report["storage_layout"]

        self.assertEqual(layout["base_address"], "0x0eccd510")
        self.assertEqual(layout["end_address_exclusive"], "0x0ecce510")
        self.assertEqual(layout["size_bytes"], RESERVATION_SIZE)
        self.assertEqual(
            layout["regions"][-1]["end_address_exclusive"],
            layout["end_address_exclusive"],
        )
        self.assertEqual(
            {item["id"]: item["size_bytes"] for item in layout["regions"]},
            {
                "control": 256,
                "descriptor_slot_0": 712,
                "descriptor_slot_1": 712,
                "frame_mailboxes": 680,
                "descriptor_shadow_state": 204,
                "registration_handles": 68,
                "registration_request": 40,
                "callback_snapshot": 16,
                "stage1_core_slot": 1408,
            },
        )
        self.assertEqual(layout["stage1_container_maximum_size"], 1407)

    def test_reservation_fixture_is_exact_and_checksum_valid(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        fixture = report["reservation_fixture"]

        self.assertEqual(
            fixture["sha256"],
            "7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40",
        )
        self.assertEqual(fixture["changed_byte_count"], 4)
        self.assertEqual(
            [item["address"] for item in fixture["patches"]],
            ["0x08002024", "0x080022d8", "0x09f65148", "0x0a1cf3d0"],
        )
        self.assertEqual(
            [item["modified_bytes"] for item in fixture["patches"][:3]],
            ["10e5cc0e"] * 3,
        )
        self.assertEqual(
            fixture["trailing_checksum"]["validation_value"],
            "0x00000000",
        )

    def test_end_around_sum_contract(self) -> None:
        self.assertEqual(end_around_word_sum(bytes.fromhex("ffffffff01000000")), 1)
        with self.assertRaisesRegex(AppImageError, "divisible by four"):
            end_around_word_sum(b"abc")


if __name__ == "__main__":
    unittest.main()

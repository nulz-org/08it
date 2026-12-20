from __future__ import annotations

import json
import unittest
from pathlib import Path

from tools.app_image import AppImageError
from tools.app_mfd_ram_module import (
    CODE_CAVE_ADDRESS,
    CODE_CAVE_END_EXCLUSIVE,
    MINIMUM_USEFUL_NOP_RUN,
    NOP_PATTERN,
    STAGE0_BLOB_SHA256,
    STAGE0_SOURCE_SHA256,
    STAGE0_USED_BYTES,
    STAGE1_HEADER_SIZE,
    STAGE1_MAX_FILE_SIZE,
    STAGE1_MIN_FILE_SIZE,
    STAGE1_PATH,
    build_stage1_container,
    find_aligned_pattern_runs,
    parse_stage1_container,
)


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "app-mfd-ram-module-evidence.json"


class AppMfdRamModuleTests(unittest.TestCase):
    def test_checked_evidence_binds_only_long_nop_run(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        placement = report["executable_placement"]

        self.assertEqual(report["schema_version"], 3)
        self.assertFalse(report["implementation_boundary"]["deployable"])
        self.assertEqual(placement["pattern"], NOP_PATTERN.hex())
        self.assertEqual(
            placement["minimum_run_size_bytes"],
            MINIMUM_USEFUL_NOP_RUN,
        )
        self.assertEqual(
            placement["runs"],
            [
                {
                    "address": f"0x{CODE_CAVE_ADDRESS:08x}",
                    "end_address_exclusive": f"0x{CODE_CAVE_END_EXCLUSIVE:08x}",
                    "file_offset": "0x002d7680",
                    "size_bytes": 384,
                    "sha256": (
                        "774f7e75bc8756b2e95d4ccaed7e6c7d5f54696fe113cad3ed8a4a6248342905"
                    ),
                }
            ],
        )

    def test_checked_cache_contract_has_stock_write_precedent(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        cache = report["stock_primitives"]["cache_maintenance"]
        instructions = {
            item["id"]: item for item in report["reviewed_instructions"]
        }

        self.assertEqual(cache["combined_sync"], "0x092e2e40")
        self.assertEqual(cache["combined_sync_slot_offset"], "0x0000001c")
        self.assertEqual(
            cache["call_order"],
            [
                "dispatch +0x10 with selector 1, address, and length",
                "on success, dispatch +0x14 with selector 0, address, and length",
            ],
        )
        self.assertEqual(instructions["dynamic_writer_store"]["opcode"], "0x28c2")
        self.assertEqual(
            instructions["dynamic_writer_load_combined_slot"]["opcode"],
            "0x51c7",
        )
        self.assertEqual(
            instructions["dynamic_writer_combined_call"]["opcode"],
            "0x410b",
        )

    def test_checked_allocator_and_delay_abis(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        primitives = report["stock_primitives"]

        self.assertEqual(primitives["allocation"]["malloc"], "0x08209608")
        self.assertEqual(primitives["allocation"]["free"], "0x082096bc")
        self.assertEqual(
            primitives["bounded_wait"]["function"],
            "0x08209d50",
        )
        self.assertEqual(
            primitives["file_input"]["path"],
            STAGE1_PATH,
        )

    def test_checked_stage0_fixture_and_candidate_identity(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        fixture = report["stage0_fixture"]
        candidate = report["candidate_output"]

        self.assertEqual(fixture["source_sha256"], STAGE0_SOURCE_SHA256)
        self.assertEqual(fixture["blob_sha256"], STAGE0_BLOB_SHA256)
        self.assertEqual(fixture["used_bytes"], STAGE0_USED_BYTES)
        self.assertEqual(fixture["remaining_nop_bytes"], 2)
        guard = fixture["startup_order_guard"]
        self.assertEqual(guard["ready_offset"], "0x00000008")
        self.assertEqual(guard["ready_value"], 1)
        self.assertEqual(
            guard["usb_before_init"],
            "reject without opening the stage-1 file",
        )
        self.assertEqual(
            [item["id"] for item in guard["instructions"]],
            [
                "usb_ready_flag_load",
                "usb_ready_flag_test",
                "usb_ready_flag_reject",
                "stage1_usb_call",
                "stage1_entry_publish",
                "init_ready_clear",
                "init_abi_clear",
                "init_entry_clear",
                "init_ready_value",
                "init_ready_publish",
            ],
        )
        self.assertEqual(
            [item["wrapper_address"] for item in fixture["hook_literals"]],
            ["0x082d97ac", "0x082d9680", "0x082d96a8"],
        )
        self.assertEqual(
            candidate["sha256"],
            "3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d",
        )
        self.assertEqual(candidate["changed_byte_count"], 369)
        self.assertEqual(
            candidate["trailing_checksum"]["validation_value"],
            "0x00000000",
        )

    def test_stage1_container_round_trip_and_limits(self) -> None:
        payload = bytes.fromhex("0b000900")
        container = build_stage1_container(payload)

        self.assertEqual(len(container), STAGE1_HEADER_SIZE + len(payload))
        self.assertEqual(parse_stage1_container(container), payload)
        self.assertEqual(STAGE1_MIN_FILE_SIZE, 14)
        self.assertEqual(STAGE1_MAX_FILE_SIZE, 1407)

        maximum_payload = b"\x09\x00" + bytes(
            STAGE1_MAX_FILE_SIZE - STAGE1_HEADER_SIZE - 2
        )
        self.assertEqual(
            len(build_stage1_container(maximum_payload)),
            STAGE1_MAX_FILE_SIZE,
        )
        with self.assertRaisesRegex(AppImageError, "at least one SH-4 instruction"):
            build_stage1_container(b"\x09")
        with self.assertRaisesRegex(AppImageError, "exceeds"):
            build_stage1_container(maximum_payload + b"\0")

    def test_stage1_container_rejects_header_and_crc_changes(self) -> None:
        container = bytearray(build_stage1_container(bytes.fromhex("0b000900")))

        changed_magic = bytearray(container)
        changed_magic[0] ^= 1
        with self.assertRaisesRegex(AppImageError, "magic"):
            parse_stage1_container(bytes(changed_magic))

        changed_size = bytearray(container)
        changed_size[4] ^= 1
        with self.assertRaisesRegex(AppImageError, "declared size"):
            parse_stage1_container(bytes(changed_size))

        container[-1] ^= 1
        with self.assertRaisesRegex(AppImageError, "CRC-32"):
            parse_stage1_container(bytes(container))

    def test_pattern_inventory_returns_maximal_aligned_runs(self) -> None:
        data = bytes.fromhex("0000" + "0900" * 64 + "ffff" + "0900" * 65)

        self.assertEqual(
            find_aligned_pattern_runs(data, NOP_PATTERN, 128),
            [(2, 130), (132, 262)],
        )

    def test_pattern_inventory_rejects_invalid_contracts(self) -> None:
        with self.assertRaisesRegex(AppImageError, "must not be empty"):
            find_aligned_pattern_runs(b"", b"", 2)
        with self.assertRaisesRegex(AppImageError, "positive pattern multiple"):
            find_aligned_pattern_runs(b"\x09\x00", NOP_PATTERN, 3)
        with self.assertRaisesRegex(AppImageError, "pattern size must be aligned"):
            find_aligned_pattern_runs(b"\x09", b"\x09", 1, alignment=2)


if __name__ == "__main__":
    unittest.main()

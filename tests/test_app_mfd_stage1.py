from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import unittest
import zlib

from tools.app_mfd_stage1 import (
    CALLBACK_SNAPSHOT_ADDRESS,
    CONTROL_ABI_VERSION,
    CONTROL_BLOCK_ADDRESS,
    CONTROL_BLOCK_SIZE,
    CONTROL_FIELDS,
    CONTROL_REGISTERED_IDS_OFFSET,
    CONTROL_SERVICE_TABLE_OFFSET,
    DYNAMIC_MODULE_HEADER_SIZE,
    DYNAMIC_MODULE_MAX_FILE_SIZE,
    MAX_CAN_IDS,
    MODULE_EVENT_ACTIVATE,
    MODULE_EVENT_DEACTIVATE,
    MODULE_EVENT_PREPARE,
    MODULE_EVENT_WORKER,
    SERVICE_ABI_CRC32,
    SERVICE_ENTRIES,
    SERVICE_TABLE_SIZE,
    STAGE1_BLOB_SHA256,
    STAGE1_CALLBACK_ADDRESS,
    STAGE1_CONTAINER_SHA256,
    STAGE1_CONTAINER_SIZE,
    STAGE1_PAYLOAD_SIZE,
    STAGE1_SOURCE_SHA256,
    Stage1AbiError,
    Stage1RuntimeModel,
    build_dynamic_module,
    build_report,
    build_stage1_container,
    parse_dynamic_module,
    validate_abi_layout,
)

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_PATH = ROOT / "refs" / "app-mfd-stage1-evidence.json"
STAGE1_SOURCE_PATH = ROOT / "patches" / "app-mfd-stage1.s"
NOP_RTS = bytes.fromhex("09000b00")


def module(build_id: int, can_ids: tuple[int, ...] = (0x123, 0x456)) -> bytes:
    return build_dynamic_module(
        NOP_RTS,
        can_ids,
        event_entry_in_code=0,
        callback_entry_in_code=2 if can_ids else None,
        build_id=build_id,
    )


class AppMfdStage1Tests(unittest.TestCase):
    def test_control_and_service_layouts_are_exact(self) -> None:
        validate_abi_layout()

        self.assertEqual(CONTROL_ABI_VERSION, 0x00010000)
        self.assertEqual(CONTROL_FIELDS[0].offset, 0)
        self.assertEqual(
            CONTROL_FIELDS[-1].offset + CONTROL_FIELDS[-1].size_bytes,
            CONTROL_BLOCK_SIZE,
        )
        self.assertEqual(CONTROL_SERVICE_TABLE_OFFSET, 0x50)
        self.assertEqual(CONTROL_REGISTERED_IDS_OFFSET, 0xB0)
        self.assertEqual(len(SERVICE_ENTRIES) * 4, SERVICE_TABLE_SIZE)
        self.assertEqual(SERVICE_ENTRIES[-2].value, CALLBACK_SNAPSHOT_ADDRESS)
        self.assertEqual(SERVICE_ENTRIES[-1].value, STAGE1_CALLBACK_ADDRESS)
        self.assertEqual(SERVICE_ABI_CRC32, 0x67425613)

    def test_exact_stage1_source_payload_and_container(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        fixture = report["stage1_fixture"]
        source_sha256 = hashlib.sha256(STAGE1_SOURCE_PATH.read_bytes()).hexdigest()
        synthetic_container = build_stage1_container(NOP_RTS)

        self.assertEqual(source_sha256, STAGE1_SOURCE_SHA256)
        self.assertEqual(fixture["source_sha256"], source_sha256)
        self.assertEqual(fixture["payload_sha256"], STAGE1_BLOB_SHA256)
        self.assertEqual(fixture["payload_size_bytes"], STAGE1_PAYLOAD_SIZE)
        self.assertEqual(fixture["container_size_bytes"], STAGE1_CONTAINER_SIZE)
        self.assertEqual(fixture["container_sha256"], STAGE1_CONTAINER_SHA256)
        self.assertEqual(fixture["callback"], f"0x{STAGE1_CALLBACK_ADDRESS:08x}")
        self.assertEqual(len(synthetic_container), 12 + len(NOP_RTS))

    def test_dynamic_module_round_trip_binds_entries_and_can_set(self) -> None:
        blob = module(0x11223344)
        image = parse_dynamic_module(blob)

        self.assertEqual(image.can_ids, (0x123, 0x456))
        self.assertEqual(image.code_offset, 68)
        self.assertEqual(image.event_entry_offset, 68)
        self.assertEqual(image.callback_entry_offset, 70)
        self.assertEqual(image.build_id, 0x11223344)
        self.assertEqual(image.raw, blob)

    def test_module_without_can_omits_callback(self) -> None:
        blob = build_dynamic_module(NOP_RTS, build_id=7)
        image = parse_dynamic_module(blob)

        self.assertEqual(image.can_ids, ())
        self.assertEqual(image.callback_entry_offset, 0)
        with self.assertRaisesRegex(Stage1AbiError, "must omit callback"):
            build_dynamic_module(NOP_RTS, callback_entry_in_code=2)

    def test_builder_rejects_noncanonical_can_and_entry_contracts(self) -> None:
        with self.assertRaisesRegex(Stage1AbiError, "strictly increasing"):
            build_dynamic_module(NOP_RTS, (0x200, 0x100), callback_entry_in_code=2)
        with self.assertRaisesRegex(Stage1AbiError, "standard 11-bit"):
            build_dynamic_module(NOP_RTS, (0x800,), callback_entry_in_code=2)
        with self.assertRaisesRegex(Stage1AbiError, "require a callback"):
            build_dynamic_module(NOP_RTS, (0x100,))
        with self.assertRaisesRegex(Stage1AbiError, "aligned instruction"):
            build_dynamic_module(
                NOP_RTS,
                (0x100,),
                callback_entry_in_code=1,
            )
        with self.assertRaisesRegex(Stage1AbiError, "whole SH-4 instructions"):
            build_dynamic_module(b"\x09")
        with self.assertRaisesRegex(Stage1AbiError, f"exceeds {MAX_CAN_IDS}"):
            build_dynamic_module(
                NOP_RTS,
                range(MAX_CAN_IDS + 1),
                callback_entry_in_code=2,
            )

    def test_parser_rejects_header_payload_and_abi_mutations(self) -> None:
        original = module(3)

        changed_magic = bytearray(original)
        changed_magic[0] ^= 1
        with self.assertRaisesRegex(Stage1AbiError, "magic"):
            parse_dynamic_module(bytes(changed_magic))

        changed_size = bytearray(original)
        struct.pack_into("<I", changed_size, 0x08, len(original) + 1)
        with self.assertRaisesRegex(Stage1AbiError, "declared size"):
            parse_dynamic_module(bytes(changed_size))

        changed_abi = bytearray(original)
        changed_abi[0x14] ^= 1
        with self.assertRaisesRegex(Stage1AbiError, "service ABI"):
            parse_dynamic_module(bytes(changed_abi))

        changed_reserved = bytearray(original)
        changed_reserved[0x34] = 1
        with self.assertRaisesRegex(Stage1AbiError, "reserved"):
            parse_dynamic_module(bytes(changed_reserved))

        changed_payload = bytearray(original)
        changed_payload[-1] ^= 1
        with self.assertRaisesRegex(Stage1AbiError, "payload CRC-32"):
            parse_dynamic_module(bytes(changed_payload))

    def test_parser_rejects_can_crc_order_and_padding(self) -> None:
        original = bytearray(module(4, (0x123,)))

        changed_can_crc = bytearray(original)
        changed_can_crc[0x28] ^= 1
        with self.assertRaisesRegex(Stage1AbiError, "CAN table CRC-32"):
            parse_dynamic_module(bytes(changed_can_crc))

        duplicate = bytearray(module(4, (0x123, 0x456)))
        struct.pack_into("<H", duplicate, DYNAMIC_MODULE_HEADER_SIZE + 2, 0x123)
        can_data = duplicate[
            DYNAMIC_MODULE_HEADER_SIZE : DYNAMIC_MODULE_HEADER_SIZE + 4
        ]
        struct.pack_into("<I", duplicate, 0x28, zlib.crc32(can_data) & 0xFFFFFFFF)
        payload = duplicate[DYNAMIC_MODULE_HEADER_SIZE:]
        struct.pack_into("<I", duplicate, 0x0C, zlib.crc32(payload) & 0xFFFFFFFF)
        with self.assertRaisesRegex(Stage1AbiError, "strictly increasing"):
            parse_dynamic_module(bytes(duplicate))

        padding = bytearray(module(4, (0x123,)))
        padding[DYNAMIC_MODULE_HEADER_SIZE + 2] = 1
        payload = padding[DYNAMIC_MODULE_HEADER_SIZE:]
        struct.pack_into("<I", padding, 0x0C, zlib.crc32(payload) & 0xFFFFFFFF)
        with self.assertRaisesRegex(Stage1AbiError, "padding"):
            parse_dynamic_module(bytes(padding))

    def test_bounded_module_size_reserves_one_oversize_byte(self) -> None:
        maximum_even_code = bytes(
            DYNAMIC_MODULE_MAX_FILE_SIZE - DYNAMIC_MODULE_HEADER_SIZE - 1
        )
        blob = build_dynamic_module(maximum_even_code)

        self.assertEqual(len(blob), DYNAMIC_MODULE_MAX_FILE_SIZE - 1)
        self.assertEqual(parse_dynamic_module(blob).total_size, len(blob))
        with self.assertRaisesRegex(Stage1AbiError, "exceeds"):
            build_dynamic_module(maximum_even_code + b"\0\0")

    def test_initial_activation_locks_ids_registers_and_runs_worker(self) -> None:
        runtime = Stage1RuntimeModel()

        self.assertEqual(runtime.usb_load(module(1)), "staged")
        self.assertEqual(runtime.worker_tick(), "activated")

        self.assertEqual(runtime.registered_ids, (0x123, 0x456))
        self.assertTrue(runtime.registration_set_locked)
        self.assertEqual(runtime.handles[:2], [1, 2])
        self.assertEqual(runtime.started_count, 2)
        assert runtime.active is not None
        self.assertEqual(runtime.active.image.build_id, 1)
        self.assertEqual(runtime.active_generation, 1)
        self.assertEqual(runtime.swap_count, 1)
        self.assertEqual(
            runtime.event_log,
            [
                (1, MODULE_EVENT_PREPARE),
                (1, MODULE_EVENT_ACTIVATE),
                (1, MODULE_EVENT_WORKER),
            ],
        )
        self.assertEqual(runtime.dispatch_callback(0x123), "dispatched")
        self.assertEqual(runtime.callback_inflight, 0)

    def test_hot_reload_requires_same_ids_and_frees_old_after_transition(self) -> None:
        runtime = Stage1RuntimeModel()
        runtime.usb_load(module(1))
        runtime.worker_tick()
        old = runtime.active
        assert old is not None

        self.assertEqual(runtime.usb_load(module(2)), "staged")
        self.assertEqual(runtime.worker_tick(), "activated")

        self.assertTrue(old.freed)
        assert runtime.active is not None
        self.assertEqual(runtime.active.image.build_id, 2)
        self.assertEqual(runtime.active_generation, 2)
        self.assertIn((1, MODULE_EVENT_DEACTIVATE), runtime.event_log)
        self.assertLess(
            runtime.operation_log.index("publish_active_base_last"),
            runtime.operation_log.index(f"free:{old.pointer:08x}"),
        )

        self.assertEqual(
            runtime.usb_load(module(3, (0x123, 0x555))),
            "can_set_changed",
        )
        self.assertIsNone(runtime.pending)

    def test_inflight_callback_blocks_transition_and_old_free(self) -> None:
        runtime = Stage1RuntimeModel()
        runtime.usb_load(module(1))
        runtime.worker_tick()
        old = runtime.active
        assert old is not None
        lease = runtime.begin_callback(0x123)
        assert lease is not None
        runtime.usb_load(module(2))

        self.assertEqual(runtime.worker_tick(), "deferred_inflight")
        self.assertTrue(runtime.callback_blocked)
        self.assertFalse(old.freed)
        self.assertEqual(runtime.dispatch_callback(0x456), "drained_or_rejected")
        self.assertEqual(runtime.callback_drop_count, 1)

        runtime.finish_callback(lease)
        self.assertEqual(runtime.worker_tick(), "activated")
        self.assertTrue(old.freed)
        self.assertFalse(runtime.callback_blocked)

    def test_callback_rechecks_block_after_inflight_increment(self) -> None:
        runtime = Stage1RuntimeModel()
        runtime.usb_load(module(1))
        runtime.worker_tick()

        def block() -> None:
            runtime.callback_blocked = True

        lease = runtime.begin_callback(0x123, after_increment=block)

        self.assertIsNone(lease)
        self.assertEqual(runtime.callback_inflight, 0)
        self.assertEqual(runtime.callback_drop_count, 1)

    def test_registration_failure_retries_without_changing_can_set(self) -> None:
        runtime = Stage1RuntimeModel(registration_failures={1: 1})
        runtime.usb_load(module(1))

        self.assertEqual(runtime.worker_tick(), "deferred_registration")
        self.assertEqual(runtime.handles[:2], [1, 0])
        self.assertEqual(runtime.started_count, 1)
        self.assertTrue(runtime.callback_blocked)
        self.assertEqual(runtime.registered_ids, (0x123, 0x456))
        self.assertEqual(runtime.dispatch_callback(0x123), "drained_or_rejected")

        self.assertEqual(runtime.worker_tick(), "activated")
        self.assertEqual(runtime.handles[:2], [1, 2])
        self.assertEqual(runtime.started_count, 2)
        self.assertFalse(runtime.callback_blocked)

    def test_start_failure_retains_handle_and_retries_without_registration(
        self,
    ) -> None:
        runtime = Stage1RuntimeModel(start_failures={1: 1})
        runtime.usb_load(module(1))

        self.assertEqual(runtime.worker_tick(), "deferred_registration")
        self.assertEqual(runtime.handles[:2], [1, 2])
        self.assertEqual(runtime.started_count, 1)
        next_handle = runtime.next_handle

        self.assertEqual(runtime.worker_tick(), "activated")
        self.assertEqual(runtime.handles[:2], [1, 2])
        self.assertEqual(runtime.started_count, 2)
        self.assertEqual(runtime.next_handle, next_handle)
        self.assertEqual(runtime.operation_log.count("register_can:1"), 1)

    def test_prepare_activate_and_deactivate_failures_are_fail_closed(self) -> None:
        prepare = Stage1RuntimeModel(event_results={(1, MODULE_EVENT_PREPARE): -1})
        self.assertEqual(prepare.usb_load(module(1)), "prepare_failed")
        self.assertIsNone(prepare.pending)
        self.assertTrue(next(iter(prepare.allocations.values())).freed)

        activate = Stage1RuntimeModel(event_results={(1, MODULE_EVENT_ACTIVATE): -1})
        activate.usb_load(module(1))
        self.assertEqual(activate.worker_tick(), "activate_failed")
        self.assertIsNone(activate.active)
        self.assertFalse(activate.callback_blocked)

        deactivate = Stage1RuntimeModel()
        deactivate.usb_load(module(1))
        deactivate.worker_tick()
        old = deactivate.active
        assert old is not None
        deactivate.event_results[(1, MODULE_EVENT_DEACTIVATE)] = -1
        deactivate.usb_load(module(2))
        self.assertEqual(deactivate.worker_tick(), "deactivate_failed")
        self.assertIs(deactivate.active, old)
        self.assertFalse(old.freed)
        self.assertFalse(deactivate.callback_blocked)

    def test_pending_busy_and_invalid_candidate_preserve_active(self) -> None:
        runtime = Stage1RuntimeModel()
        runtime.usb_load(module(1))
        self.assertEqual(runtime.usb_load(module(2)), "pending_busy")
        runtime.worker_tick()
        active = runtime.active

        self.assertEqual(runtime.usb_load(b"invalid"), "invalid_module")
        self.assertIs(runtime.active, active)
        self.assertIsNone(runtime.pending)

    def test_checked_evidence_records_current_abi(self) -> None:
        report = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))

        self.assertEqual(report["schema_version"], 2)
        self.assertFalse(report["implementation_boundary"]["deployable"])
        self.assertEqual(
            report["control_block"]["address"], f"0x{CONTROL_BLOCK_ADDRESS:08x}"
        )
        self.assertEqual(report["control_block"]["size_bytes"], 256)
        self.assertEqual(report["service_table"]["abi_crc32"], "0x67425613")
        self.assertEqual(report["dynamic_module"]["path"], "/x/MFDM")
        self.assertEqual(report["dynamic_module"]["maximum_file_size_bytes"], 65535)
        self.assertEqual(report["dynamic_module"]["maximum_can_ids"], 17)

    def test_unbound_report_does_not_claim_assembled_target_bytes(self) -> None:
        report = build_report()

        status = report["status"]
        boundary = report["implementation_boundary"]
        assert isinstance(status, str)
        assert isinstance(boundary, dict)
        self.assertIn("without bound bytes", status)
        self.assertIsNone(report["stage1_fixture"])
        self.assertNotIn(
            "1394-byte Ghidra-assembled SH-4 stage-1 payload",
            boundary["established"],
        )


if __name__ == "__main__":
    unittest.main()

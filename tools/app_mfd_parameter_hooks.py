#!/usr/bin/env python3
"""Verify APP lifecycle seams for the descriptor-driven MFD producer."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

if __package__:
    from .app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from .app_mfd_hmi_sources import (
        CONTENT_SLOTS,
        SOURCE_MODE_OFFSET,
        SOURCE_SLOT_SIZE,
        SOURCE_TABLE_BASE,
        SOURCE_VALUE0_OFFSET,
        validate_specs as validate_hmi_specs,
    )
else:
    from app_image import (
        DEFAULT_MANIFEST_PATH,
        AddressMap,
        AppImageError,
        hex32,
        hex_offset,
        load_manifest_record,
        pc_relative_long_literal_address,
        pc_relative_word_literal_address,
        read_u16,
        read_u32,
        verify_input,
        write_report,
    )
    from app_mfd_hmi_sources import (
        CONTENT_SLOTS,
        SOURCE_MODE_OFFSET,
        SOURCE_SLOT_SIZE,
        SOURCE_TABLE_BASE,
        SOURCE_VALUE0_OFFSET,
        validate_specs as validate_hmi_specs,
    )


SCHEMA_VERSION = 6
TARGET_APP_SHA256 = (
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)
TARGET_TICK_MS = 10
MFD_UPDATE_PERIOD_MS = 20
MFD_TIMER_MESSAGE_ID = 0x00A0
MFD_TIMER_MESSAGE_SUBTYPE = 1


@dataclass(frozen=True)
class RegionSpec:
    identifier: str
    address: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class LongLoadSpec:
    identifier: str
    instruction_address: int
    destination_register: int
    literal_address: int
    expected_target: int


@dataclass(frozen=True)
class HookPoint:
    identifier: str
    instruction_address: int
    literal_address: int
    original_target: int
    wrapper_address: int
    wrapper_contract: str


REGIONS = (
    RegionSpec(
        "hdl_mfd_task",
        0x09200C1C,
        58,
        "5a3e155462a7990dc0d06ea94ba6d8543ad572631f7aab82fe1b5538d2831b8f",
    ),
    RegionSpec(
        "hdl_mfd_init",
        0x09200F58,
        132,
        "54ff1f42c9f03a0f76b5f67989bc2f5e5e65b5514f46b4eee0ac6a3dca97fadf",
    ),
    RegionSpec(
        "mfd_timer_setup",
        0x09201040,
        50,
        "18d35e79e7a7438d7d08a73ebb52cdc09246f945e5095689c44321e97d388a81",
    ),
    RegionSpec(
        "hdl_mfd_task_dispatcher",
        0x09200C70,
        410,
        "ee7a6d0ec9146744227497f40b43cebbf8bdae622ac0dc7b567f6cf83c80fd47",
    ),
    RegionSpec(
        "mfd_timer_message_handler",
        0x092010B4,
        160,
        "ff910485795127b78e525ec6ae11e2cdce3834ddb20e61b03d1dcdf57b3af3d0",
    ),
    RegionSpec(
        "mfd_twenty_ms_fanout",
        0x09201178,
        30,
        "d5cb73d872985d1b9fd84bde1ef40dd6a0e6dc180f41841ea6968dcea1b7a1d7",
    ),
    RegionSpec(
        "native_update_wrapper",
        0x09201DA0,
        20,
        "7ff65ec1eda61e2f354af99a78247753b353ea2e4f21d8dce094ef3e149d6deb",
    ),
    RegionSpec(
        "native_update_entry",
        0x092016A0,
        20,
        "7ff65ec1eda61e2f354af99a78247753b353ea2e4f21d8dce094ef3e149d6deb",
    ),
    RegionSpec(
        "native_current_data_update",
        0x09201DB8,
        2312,
        "351767b977d100da526af981d4f45b2eba2cf841367a169310970ad37a91b74f",
    ),
    RegionSpec(
        "sys_timer_set_msg",
        0x082C39BC,
        386,
        "90ea073c5da2680e2b1a2ec0ce684285f7b6ddc118988c2eb0cbd6c801e4e8ed",
    ),
    RegionSpec(
        "raw_tick_getter",
        0x09370340,
        14,
        "393f8047053513a0a55dd29e4eb0f4a5461026644a9ac521823c095334d8e913",
    ),
    RegionSpec(
        "mfd_can_callback",
        0x09207548,
        764,
        "c35355e259a29d34f68bb83e8703f16b0c1f7895d4142047b8f209c64eb9e347",
    ),
    RegionSpec(
        "mgr_can_read",
        0x08B3EB90,
        132,
        "b4caab4b89c032509477ef278d5f2046dbc4ca2c2b962265f7d08a1f84e3ad8d",
    ),
    RegionSpec(
        "hmi_source_setter",
        0x091E58D8,
        40,
        "c0af1bee73c34d105fa79f7787d6b09c88607969fa427f8fd35a5e0b38479d23",
    ),
    RegionSpec(
        "hmi_scalar_input_path",
        0x091E503C,
        10,
        "dd1e3721d66b549d74552e81acdc9ebb9078026532ee35c3b7771830f8d35a41",
    ),
    RegionSpec(
        "hmi_reader_call_site_1",
        0x091E33F8,
        20,
        "03301af0c3f092cba85ade04dd44ae4d0e46c277585a6de61541c25b4d934bc6",
    ),
    RegionSpec(
        "hmi_reader_call_site_2",
        0x091E3A5E,
        16,
        "6725f08b050b18bb7dfd9b604faaf18982f5b9774e138a90d1f37a971c79ec6b",
    ),
    RegionSpec(
        "hmi_reader_call_site_3",
        0x091E4036,
        16,
        "3bcfdcadcab7eb568483224365d7211ccbc6fc64cbe488178bbed7de65fe3215",
    ),
)


LONG_LOADS = (
    LongLoadSpec("task_init_wrapper", 0x09200C26, 1, 0x09200C58, 0x09200F28),
    LongLoadSpec("task_queue_receive", 0x09200C3E, 9, 0x09200C68, 0x08209E4C),
    LongLoadSpec("task_dispatcher", 0x09200C40, 8, 0x09200C6C, 0x09200C70),
    LongLoadSpec("init_entry", 0x09200F2E, 1, 0x09200F3C, 0x09200F58),
    LongLoadSpec("init_hook_candidate", 0x09200F88, 1, 0x09200FF0, 0x09208148),
    LongLoadSpec("timer_setup_from_init", 0x09200FBE, 1, 0x09201014, 0x09201040),
    LongLoadSpec("timer_task_handle", 0x0920104A, 1, 0x09201078, 0x0CBFED44),
    LongLoadSpec("sys_timer_set_msg", 0x0920104E, 1, 0x0920107C, 0x082C39BC),
    LongLoadSpec("timer_subtype_fanout", 0x092010F8, 1, 0x09201160, 0x09201178),
    LongLoadSpec("worker_hook_candidate", 0x0920117C, 1, 0x09201198, 0x09201DA0),
    LongLoadSpec("native_update_wrapper", 0x09201DA4, 1, 0x09201DB4, 0x092016A0),
    LongLoadSpec("native_update_entry", 0x092016A4, 1, 0x092016B4, 0x09201DB8),
    LongLoadSpec("timer_raw_tick", 0x082C3A2C, 1, 0x082C3B88, 0x09370340),
    LongLoadSpec("raw_tick_global", 0x09370340, 1, 0x09370350, 0x0ECCD0E0),
    LongLoadSpec("callback_mgr_can_read", 0x092077F0, 1, 0x092078DC, 0x08B3EB90),
    LongLoadSpec("callback_payload_copy", 0x0920786C, 1, 0x092078EC, 0x092073BC),
    LongLoadSpec("callback_raw_tick", 0x09207884, 1, 0x092078F0, 0x09370340),
    LongLoadSpec("callback_clear_receive", 0x09207898, 1, 0x092078E8, 0x092078F4),
    LongLoadSpec("hmi_source_table", 0x091E58DC, 3, 0x091E5900, SOURCE_TABLE_BASE),
    LongLoadSpec(
        "hmi_scalar_value_table",
        0x091E5040,
        1,
        0x091E5124,
        SOURCE_TABLE_BASE + SOURCE_VALUE0_OFFSET,
    ),
    LongLoadSpec("hmi_reader_caller_1", 0x091E3404, 1, 0x091E3574, 0x091E44B8),
    LongLoadSpec("hmi_reader_caller_2", 0x091E3A64, 1, 0x091E3C04, 0x091E44B8),
    LongLoadSpec("hmi_reader_caller_3", 0x091E403C, 1, 0x091E41E0, 0x091E44B8),
)


HOOK_POINTS = (
    HookPoint(
        "descriptor_initialization",
        0x09200F88,
        0x09200FF0,
        0x09208148,
        0x082D9680,
        (
            "A replacement literal may target a wrapper that calls the original "
            "HDLMFD_VcanInit first and then validates the descriptor table and "
            "registers its separate callbacks."
        ),
    ),
    HookPoint(
        "descriptor_worker",
        0x0920117C,
        0x09201198,
        0x09201DA0,
        0x082D9700,
        (
            "A replacement literal may target a wrapper that calls the original "
            "native update first and then consumes descriptor mailboxes, applies "
            "timeouts, and publishes scalar HMI values."
        ),
    ),
)


def address_offset(mapping: AddressMap, address: int, width: int = 1) -> int:
    return mapping.address_to_offset(address, width)


def verify_region(
    data: bytes,
    mapping: AddressMap,
    spec: RegionSpec,
) -> dict[str, Any]:
    offset = address_offset(mapping, spec.address, spec.size_bytes)
    region = data[offset : offset + spec.size_bytes]
    actual_sha256 = hashlib.sha256(region).hexdigest()
    if actual_sha256 != spec.sha256:
        raise AppImageError(
            f"{spec.identifier} hash mismatch at {hex32(spec.address)}"
        )
    return {
        "id": spec.identifier,
        "address": hex32(spec.address),
        "file_offset": hex_offset(offset),
        "size_bytes": spec.size_bytes,
        "sha256": actual_sha256,
    }


def verify_long_load(
    data: bytes,
    mapping: AddressMap,
    spec: LongLoadSpec,
) -> dict[str, str]:
    opcode = read_u16(data, address_offset(mapping, spec.instruction_address, 2))
    if opcode & 0xF000 != 0xD000 or (opcode >> 8) & 0xF != spec.destination_register:
        raise AppImageError(f"{spec.identifier} is not the expected SH-4 long load")
    literal_address = pc_relative_long_literal_address(spec.instruction_address, opcode)
    if literal_address != spec.literal_address:
        raise AppImageError(f"{spec.identifier} literal address mismatch")
    target = read_u32(data, address_offset(mapping, literal_address, 4))
    if target != spec.expected_target:
        raise AppImageError(f"{spec.identifier} target mismatch")
    return {
        "id": spec.identifier,
        "instruction_address": hex32(spec.instruction_address),
        "opcode": f"0x{opcode:04x}",
        "literal_address": hex32(literal_address),
        "target": hex32(target),
    }


def expect_u16(
    data: bytes,
    mapping: AddressMap,
    address: int,
    expected: int,
    description: str,
) -> dict[str, str]:
    actual = read_u16(data, address_offset(mapping, address, 2))
    if actual != expected:
        raise AppImageError(
            f"{description} mismatch at {hex32(address)}: "
            f"expected 0x{expected:04x}, got 0x{actual:04x}"
        )
    return {
        "description": description,
        "address": hex32(address),
        "opcode": f"0x{actual:04x}",
    }


def verify_word_literal(
    data: bytes,
    mapping: AddressMap,
    instruction_address: int,
    expected_literal_address: int,
    expected_value: int,
    description: str,
) -> dict[str, str]:
    opcode = read_u16(data, address_offset(mapping, instruction_address, 2))
    literal_address = pc_relative_word_literal_address(instruction_address, opcode)
    if literal_address != expected_literal_address:
        raise AppImageError(f"{description} literal address mismatch")
    value = read_u16(data, address_offset(mapping, literal_address, 2))
    if value != expected_value:
        raise AppImageError(f"{description} literal value mismatch")
    return {
        "description": description,
        "instruction_address": hex32(instruction_address),
        "opcode": f"0x{opcode:04x}",
        "literal_address": hex32(literal_address),
        "value": f"0x{value:04x}",
    }


def verify_timer_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    opcode_checks = [
        expect_u16(data, mapping, 0x09201050, 0xE414, "timer interval 20 ms"),
        expect_u16(data, mapping, 0x09201052, 0xE502, "timer message type 2"),
        expect_u16(data, mapping, 0x09201056, 0xE701, "timer message subtype 1"),
        expect_u16(data, mapping, 0x092010C0, 0x740A, "message subtype offset 0x0a"),
        expect_u16(data, mapping, 0x082C3A66, 0x3C05, "timer unsigned multiply"),
        expect_u16(data, mapping, 0x082C3A68, 0x010A, "timer high-product read"),
        expect_u16(data, mapping, 0x082C3A6A, 0x4109, "timer quotient shift by two"),
        expect_u16(data, mapping, 0x082C3A6C, 0x4101, "timer quotient shift by one"),
    ]
    task_record_address = 0x09F03A68
    message_id = read_u16(data, address_offset(mapping, task_record_address, 2))
    handler = read_u32(data, address_offset(mapping, task_record_address + 4, 4))
    if message_id != MFD_TIMER_MESSAGE_ID or handler != 0x092010B4:
        raise AppImageError("HDLMFD timer-message dispatch record mismatch")

    magic_pointer_load = LongLoadSpec(
        "timer_divide_by_ten_magic_pointer",
        0x082C3A62,
        0,
        0x082C3B94,
        0x09624DCC,
    )
    magic_load = verify_long_load(data, mapping, magic_pointer_load)
    magic_value = read_u32(data, address_offset(mapping, 0x09624DCC, 4))
    if magic_value != 0xCCCCCCCD:
        raise AppImageError("timer divide-by-ten magic value mismatch")

    return {
        "setup_call": {
            "equivalent_arguments": [
                MFD_UPDATE_PERIOD_MS,
                2,
                "*0x0cbfed44 (HDLMFD task handle)",
                MFD_TIMER_MESSAGE_SUBTYPE,
            ],
            "timer_function": hex32(0x082C39BC),
        },
        "dispatch_record": {
            "address": hex32(task_record_address),
            "message_id": f"0x{message_id:04x}",
            "handler": hex32(handler),
            "subtype_offset": "0x0a",
            "periodic_subtype": MFD_TIMER_MESSAGE_SUBTYPE,
        },
        "tick_conversion": {
            "input_unit": "milliseconds",
            "raw_tick_ms": TARGET_TICK_MS,
            "operation": "floor(milliseconds / 10)",
            "twenty_ms_ticks": MFD_UPDATE_PERIOD_MS // TARGET_TICK_MS,
            "magic_pointer_load": magic_load,
            "magic_value_address": hex32(0x09624DCC),
            "magic_value": f"0x{magic_value:08x}",
        },
        "opcode_checks": opcode_checks,
    }


def verify_callback_contract(data: bytes, mapping: AddressMap) -> dict[str, Any]:
    status_event = verify_word_literal(
        data,
        mapping,
        0x092077D0,
        0x092078BA,
        0x0400,
        "MFD callback status event",
    )
    receive_event = verify_word_literal(
        data,
        mapping,
        0x092077E8,
        0x092078BC,
        0x0100,
        "MFD callback receive event",
    )
    ordering = [
        ("MGR_CAN read", 0x092077F2),
        ("payload copy", 0x09207872),
        ("DLC store", 0x09207882),
        ("raw tick read", 0x09207886),
        ("timestamp store", 0x09207894),
        ("writer-index commit", 0x09207896),
        ("manager receive clear", 0x0920789C),
    ]
    if [address for _name, address in ordering] != sorted(
        address for _name, address in ordering
    ):
        raise AppImageError("MFD callback operation order declaration is invalid")
    return {
        "event_checks": [status_event, receive_event],
        "native_commit_order": [
            {"operation": name, "address": hex32(address)}
            for name, address in ordering
        ],
        "observed_contract": (
            "The native callback copies payload and DLC, stores the same raw tick used "
            "by SYS_Timer_setMsg, commits the writer index last, and clears the manager "
            "receive state only after the ring entry is complete."
        ),
    }


def hook_records(data: bytes, mapping: AddressMap) -> list[dict[str, Any]]:
    records = []
    for hook in HOOK_POINTS:
        original = data[
            address_offset(mapping, hook.literal_address, 4) :
            address_offset(mapping, hook.literal_address, 4) + 4
        ]
        if read_u32(original, 0) != hook.original_target:
            raise AppImageError(f"{hook.identifier} original literal mismatch")
        records.append(
            {
                "id": hook.identifier,
                "instruction_address": hex32(hook.instruction_address),
                "literal_address": hex32(hook.literal_address),
                "original_target": hex32(hook.original_target),
                "expected_original_bytes": original.hex(),
                "patch_width_bytes": 4,
                "wrapper_address": hex32(hook.wrapper_address),
                "wrapper_source": "patches/app-mfd-bootstrap-wrappers.s",
                "wrapper_contract": hook.wrapper_contract,
                "status": (
                    "hash-bound behavior-preserving wrapper fixture; extension is a no-op"
                ),
            }
        )
    return records


def validate_specs() -> None:
    validate_hmi_specs()
    region_ids = [item.identifier for item in REGIONS]
    if len(region_ids) != len(set(region_ids)):
        raise AppImageError("reviewed region identifiers must be unique")
    load_ids = [item.identifier for item in LONG_LOADS]
    if len(load_ids) != len(set(load_ids)):
        raise AppImageError("long-load identifiers must be unique")
    if MFD_UPDATE_PERIOD_MS % TARGET_TICK_MS:
        raise AppImageError("MFD update period must contain a whole number of ticks")


def analyze_app(
    path: Path,
    manifest_record: dict[str, Any],
    logical_path: str = DEFAULT_MANIFEST_PATH,
) -> dict[str, Any]:
    validate_specs()
    data, actual_sha256 = verify_input(path, manifest_record)
    if actual_sha256 != TARGET_APP_SHA256:
        raise AppImageError("APP.BIN is not the supported parameter-hook target")
    mapping = AddressMap(read_u32(data, 0x10), len(data))
    regions = [verify_region(data, mapping, spec) for spec in REGIONS]
    long_loads = [verify_long_load(data, mapping, spec) for spec in LONG_LOADS]
    timer = verify_timer_contract(data, mapping)
    callback = verify_callback_contract(data, mapping)
    hooks = hook_records(data, mapping)

    tick_global = read_u32(data, address_offset(mapping, 0x09370350, 4))
    if tick_global != 0x0ECCD0E0:
        raise AppImageError("raw tick getter global address mismatch")

    scalar_ids = [
        item.external_id for item in CONTENT_SLOTS if item.input_behavior == "scalar_u32"
    ]
    if len(scalar_ids) != 17:
        raise AppImageError("unexpected scalar Input Value consumer count")
    aligned_fields = all(
        (SOURCE_TABLE_BASE + index * SOURCE_SLOT_SIZE + field_offset) % 4 == 0
        for index in range(33)
        for field_offset in (SOURCE_MODE_OFFSET, SOURCE_VALUE0_OFFSET)
    )
    if not aligned_fields:
        raise AppImageError("HMI scalar publication fields are not 32-bit aligned")

    return {
        "schema_version": SCHEMA_VERSION,
        "input": {
            "path": logical_path,
            "size_bytes": len(data),
            "sha256": actual_sha256,
            "mapping_base_address": hex32(mapping.base_address),
        },
        "reviewed_regions": regions,
        "verified_long_loads": long_loads,
        "hook_candidates": hooks,
        "worker_lifecycle": {
            "task_entry": hex32(0x09200C1C),
            "task_queue_receive": hex32(0x08209E4C),
            "timer": timer,
            "twenty_ms_call_chain": [
                hex32(address)
                for address in (
                    0x092010B4,
                    0x09201178,
                    0x09201DA0,
                    0x092016A0,
                    0x09201DB8,
                )
            ],
            "execution_context": (
                "The candidate worker wrapper runs in HDLMFD_Task after dequeueing the "
                "periodic 0x00a0/subtype-1 message, not in the CAN callback."
            ),
        },
        "timebase": {
            "getter": hex32(0x09370340),
            "counter_global": hex32(tick_global),
            "raw_tick_ms": TARGET_TICK_MS,
            "native_callback_timestamp_load": hex32(0x09207884),
            "timeout_conversion": "ceil(timeout_ms / 10) prevents early expiry",
            "wrap_contract": "unsigned 32-bit subtraction with intervals below 2^31 ticks",
        },
        "callback_boundary": {
            **callback,
            "descriptor_callback_requirement": (
                "Use a separate manager callback because the native callback recognizes "
                "only the twelve compiled identifiers. The descriptor callback copies a "
                "complete frame and raw tick but performs no decode."
            ),
            "mailbox_design": {
                "type": "single-producer single-consumer double buffer per CAN ID",
                "callback_commit": (
                    "Write payload, DLC, and tick to generation&1, then publish the "
                    "unsigned 32-bit generation last."
                ),
                "worker_acceptance": (
                    "Read generation, copy generation&1, reread generation, and accept "
                    "only when both generation reads match."
                ),
                "overrun": "latest complete frame wins; unconsumed replacement is counted",
            },
        },
        "hmi_scalar_publication": {
            "table_base": hex32(SOURCE_TABLE_BASE),
            "record_size_bytes": SOURCE_SLOT_SIZE,
            "mode_offset": SOURCE_MODE_OFFSET,
            "value0_offset": SOURCE_VALUE0_OFFSET,
            "scalar_external_ids": scalar_ids,
            "field_alignment_bytes": 4,
            "all_mode_and_value0_fields_aligned": aligned_fields,
            "reader_call_sites": [hex32(0x091E3404), hex32(0x091E3A64), hex32(0x091E403C)],
            "reader_context": (
                "HMI retrieval has direct callers outside HDLMFD_Task, so task context "
                "alone does not serialize source-table access."
            ),
            "unsafe_compiled_setter": (
                "The compiled setter stores mode first and stores values only after mode "
                "2 is visible. It is not used by the recurring descriptor publisher."
            ),
            "scalar_protocol": {
                "enable_or_update": "store aligned value0 first, then store mode 2 last",
                "disable": "store mode 0; retain the last complete value0 word",
                "reader_outcomes": (
                    "Under atomic aligned 32-bit loads and stores, a reader observes the "
                    "previous route, the previous complete word, or the new complete word."
                ),
                "ownership": (
                    "Configured scalar slots are exclusively owned by the descriptor "
                    "publisher while it is active."
                ),
            },
            "excluded": (
                "Packed speed and gear pairs are excluded because independent value0 and "
                "value1 stores can expose a mixed pair."
            ),
        },
        "fixed_runtime_storage": {
            "base_address": hex32(0x0ECCD510),
            "end_address_exclusive": hex32(0x0ECCE510),
            "size_bytes": 4096,
            "descriptor_slot_addresses": [
                hex32(0x0ECCD610),
                hex32(0x0ECCD8D8),
            ],
            "descriptor_slot_size_bytes": 712,
            "mailbox_address": hex32(0x0ECCDBA0),
            "mailbox_count": 17,
            "mailbox_size_bytes": 40,
            "shadow_state_address": hex32(0x0ECCDE48),
            "shadow_state_count": 17,
            "shadow_state_size_bytes": 12,
            "registration_handles_address": hex32(0x0ECCDF14),
            "registration_handle_count": 17,
            "stage1_core_address": hex32(0x0ECCDF90),
            "stage1_core_capacity_bytes": 1408,
            "stage1_maximum_file_bytes": 1407,
            "evidence": "refs/app-mfd-ram-layout-evidence.json",
            "reservation_fixture_sha256": (
                "7eeba586335c402d6969698a77292cc346a5ba21c0963d01a981476bed630f40"
            ),
            "ownership": (
                "The fixed interval is removed from the kernel memory-pool boundary; "
                "the USB loader, descriptor callback, and MFD worker exclusively own "
                "their declared subranges."
            ),
        },
        "selected_stage0_relation": {
            "evidence": "refs/app-mfd-ram-module-evidence.json",
            "initialization_wrapper": hex32(0x082D97AC),
            "worker_wrapper": hex32(0x082D96A8),
            "usb_wrapper": hex32(0x082D9680),
            "stage1_path": "/x/MFD1",
            "mfd_initialization_ready_offset": hex32(0x08),
            "usb_before_mfd_initialization": "reject without file input",
            "candidate_output_sha256": (
                "3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d"
            ),
            "first_stage1_call_before_publication": True,
            "stage1_evidence": "refs/app-mfd-stage1-evidence.json",
            "stage1_payload_sha256": (
                "b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7"
            ),
            "boundary": (
                "This report independently verifies the original lifecycle seams and "
                "no-op baseline. The referenced report binds the selected stage-0 bytes."
            ),
        },
        "implementation_boundary": {
            "established": [
                "initialization literal candidate and original bytes",
                "20 ms worker literal candidate and original bytes",
                "exact wrapper addresses in the audited 384-byte NOP region",
                "stock-call and return-preserving no-op wrapper fixture",
                "HDLMFD_Task queue context",
                "10 ms raw tick source shared with the native CAN callback",
                "SPSC mailbox protocol",
                "scalar-only HMI publication protocol",
                "hash-bound fixed stage-1 control and service ABI",
                "stable callback and worker-owned dynamic-module transition",
                "separately hash-bound MFDP parameter module and p-code report",
            ],
            "unresolved": [
                "live worst-case system-partition headroom after the 4096-byte reservation",
                "live manager and lower-driver occupancy",
                "target compiler ordering and aligned 32-bit atomicity validation",
                "execution-time budget for the maximum descriptor table",
                "independent SH-4 and hardware-equivalent tests for installed instructions",
            ],
            "app_modified": False,
        },
        "interpretation_limits": [
            (
                "The two hook records target the assembled no-op baseline. The selected "
                "stage-0 wrappers dispatch the separately bound stage 1 and its "
                "separately checked dynamic MFDP parameter module. Target execution "
                "of the complete chain remains unverified."
            ),
            (
                "Static task and callback control flow does not prove live scheduling "
                "latency, manager capacity, or physical CAN routing."
            ),
            (
                "The lock-free protocols require a single callback producer, a single "
                "task consumer, compiler ordering, and atomic aligned 32-bit target access."
            ),
            (
                "The generation check assumes fewer than 2^32 publications during one "
                "worker copy; a complete generation wrap in that interval is ambiguous."
            ),
            "No firmware, storage medium, CAN bus, or target hardware was modified.",
        ],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path, help="exact APP.BIN input")
    parser.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="HDD1 manifest containing the expected APP.BIN size and SHA-256",
    )
    parser.add_argument(
        "--manifest-path",
        default=DEFAULT_MANIFEST_PATH,
        help=f"logical manifest path (default: {DEFAULT_MANIFEST_PATH})",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        record = load_manifest_record(args.manifest, args.manifest_path)
        report = analyze_app(args.app, record, args.manifest_path)
        if args.output:
            write_report(args.output, report)
        else:
            json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
            sys.stdout.write("\n")
    except AppImageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

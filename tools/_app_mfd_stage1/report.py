"""JSON report builders for the persistent APP MFD stage-1 ABI."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from tools._app_mfd_stage1.constants import (
    CONTROL_ABI_VERSION,
    CONTROL_BLOCK_ADDRESS,
    CONTROL_BLOCK_SIZE,
    CONTROL_FIELDS,
    CONTROL_SERVICE_TABLE_OFFSET,
    DYNAMIC_MODULE_ALLOCATION_SIZE,
    DYNAMIC_MODULE_FORMAT_VERSION,
    DYNAMIC_MODULE_HEADER_SIZE,
    DYNAMIC_MODULE_MAGIC,
    DYNAMIC_MODULE_MAX_FILE_SIZE,
    DYNAMIC_MODULE_PATH,
    MAX_CAN_IDS,
    SCHEMA_VERSION,
    SERVICE_ABI_CRC32,
    SERVICE_ABI_DESCRIPTOR,
    SERVICE_ENTRIES,
    SERVICE_TABLE_SIZE,
    SERVICE_TABLE_VERSION,
    STAGE0_BLOB_SHA256,
    STAGE0_CANDIDATE_SHA256,
    STAGE0_SOURCE_SHA256,
    STAGE1_BLOB_SHA256,
    STAGE1_BUFFER_ADDRESS,
    STAGE1_CALLBACK_ADDRESS,
    STAGE1_CONTAINER_MAX_FILE_SIZE,
    STAGE1_ENTRY_ADDRESS,
    STAGE1_SOURCE_SHA256,
    TARGET_APP_SHA256,
)
from tools._app_mfd_stage1.format import validate_abi_layout

if TYPE_CHECKING:
    from pathlib import Path


def _field_records() -> list[dict[str, object]]:
    return [
        {
            "id": field_spec.identifier,
            "offset": f"0x{field_spec.offset:02x}",
            "address": f"0x{CONTROL_BLOCK_ADDRESS + field_spec.offset:08x}",
            "size_bytes": field_spec.size_bytes,
            "purpose": field_spec.purpose,
        }
        for field_spec in CONTROL_FIELDS
    ]


def _service_records() -> list[dict[str, object]]:
    return [
        {
            "id": entry.identifier,
            "offset": f"0x{entry.offset:02x}",
            "address": (
                f"0x{CONTROL_BLOCK_ADDRESS + CONTROL_SERVICE_TABLE_OFFSET + entry.offset:08x}"
            ),
            "value": None if entry.value is None else f"0x{entry.value:08x}",
            "abi": entry.abi,
        }
        for entry in SERVICE_ENTRIES
    ]


def build_report(
    stage1_fixture: dict[str, object] | None = None,
) -> dict[str, object]:
    validate_abi_layout()
    established = [
        "complete non-overlapping 256-byte control layout",
        "versioned 96-byte stock-service table",
        "canonical 64-byte dynamic-module header and parser",
        "immutable boot CAN-ID set with retained manager handles",
        "worker-owned transition and callback-lease host model",
        "old allocation freed only after callback quiescence",
    ]
    if stage1_fixture is not None:
        established.extend(
            [
                "1394-byte Ghidra-assembled SH-4 stage-1 payload",
                "stable callback and manager request-by-value target implementation",
                "stage-0 publication after the first stage-1 initialization call",
                "complete Ghidra p-code instruction and conditional-outcome coverage",
            ]
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "assembled fixed-RAM SH-4 stage-1 fixture, software-equivalent "
            "reload model, and complete Ghidra p-code coverage; no target "
            "execution proof; not deployable"
            if stage1_fixture is not None
            else "stage-1 ABI and software-equivalent reload model without bound bytes"
        ),
        "target": {
            "app_sha256": TARGET_APP_SHA256,
            "stage0_source_sha256": STAGE0_SOURCE_SHA256,
            "stage0_blob_sha256": STAGE0_BLOB_SHA256,
            "stage0_candidate_sha256": STAGE0_CANDIDATE_SHA256,
            "stage1_buffer": f"0x{STAGE1_BUFFER_ADDRESS:08x}",
            "stage1_entry": f"0x{STAGE1_ENTRY_ADDRESS:08x}",
            "stage1_callback": f"0x{STAGE1_CALLBACK_ADDRESS:08x}",
            "stage1_source_sha256": STAGE1_SOURCE_SHA256,
            "stage1_payload_sha256": STAGE1_BLOB_SHA256,
            "stage1_container_maximum_file_bytes": STAGE1_CONTAINER_MAX_FILE_SIZE,
        },
        "stage1_fixture": stage1_fixture,
        "control_block": {
            "address": f"0x{CONTROL_BLOCK_ADDRESS:08x}",
            "size_bytes": CONTROL_BLOCK_SIZE,
            "abi_version": f"0x{CONTROL_ABI_VERSION:08x}",
            "fields": _field_records(),
            "publication_words": {
                "stage0_mfd_ready": "control +0x08, written last by MFD init",
                "stage0_stage1_entry": (
                    "control +0x0c, written after MFD1 validation and the first "
                    "stage-1 initialization call"
                ),
                "pending_module": "control +0x1c, written last by USB context",
                "active_module": "control +0x10, written last while callbacks are blocked",
            },
        },
        "service_table": {
            "offset": f"0x{CONTROL_SERVICE_TABLE_OFFSET:02x}",
            "address": f"0x{CONTROL_BLOCK_ADDRESS + CONTROL_SERVICE_TABLE_OFFSET:08x}",
            "size_bytes": SERVICE_TABLE_SIZE,
            "magic": "MFS1",
            "version": f"0x{SERVICE_TABLE_VERSION:08x}",
            "abi_descriptor": SERVICE_ABI_DESCRIPTOR.decode("ascii"),
            "abi_crc32": f"0x{SERVICE_ABI_CRC32:08x}",
            "entries": _service_records(),
        },
        "dynamic_module": {
            "path": DYNAMIC_MODULE_PATH,
            "magic": DYNAMIC_MODULE_MAGIC.decode("ascii"),
            "format_version": DYNAMIC_MODULE_FORMAT_VERSION,
            "header_size_bytes": DYNAMIC_MODULE_HEADER_SIZE,
            "allocation_size_bytes": DYNAMIC_MODULE_ALLOCATION_SIZE,
            "maximum_file_size_bytes": DYNAMIC_MODULE_MAX_FILE_SIZE,
            "maximum_can_ids": MAX_CAN_IDS,
            "can_set_lifecycle": (
                "The first prepared candidate adopted by the worker locks a sorted "
                "standard-ID set for the boot. Later candidates must contain the "
                "exact same IDs."
            ),
            "entry_abi": {
                "event": "r4=event, r5=module base, r6=service table, r7=control",
                "callback": (
                    "r0=module base, r1=service table, r2=control; manager ABI "
                    "r4=CAN generation, r5=CAN ID, r6=event, r7=status"
                ),
                "events": {
                    "0": "prepare in USB context",
                    "1": "activate in worker context with callbacks blocked",
                    "2": "20 ms worker tick",
                    "3": "deactivate in worker context with callbacks blocked",
                },
            },
            "header": [
                {"offset": "0x00", "size_bytes": 4, "field": "magic"},
                {"offset": "0x04", "size_bytes": 2, "field": "format_version"},
                {"offset": "0x06", "size_bytes": 2, "field": "header_size"},
                {"offset": "0x08", "size_bytes": 4, "field": "total_size"},
                {"offset": "0x0c", "size_bytes": 4, "field": "payload_crc32"},
                {"offset": "0x10", "size_bytes": 4, "field": "service_version"},
                {"offset": "0x14", "size_bytes": 4, "field": "service_abi_crc32"},
                {"offset": "0x18", "size_bytes": 4, "field": "flags_zero"},
                {"offset": "0x1c", "size_bytes": 4, "field": "event_entry_offset"},
                {"offset": "0x20", "size_bytes": 4, "field": "callback_entry_offset"},
                {"offset": "0x24", "size_bytes": 4, "field": "can_table_offset"},
                {"offset": "0x28", "size_bytes": 4, "field": "can_table_crc32"},
                {"offset": "0x2c", "size_bytes": 2, "field": "can_count"},
                {"offset": "0x2e", "size_bytes": 2, "field": "reserved_zero"},
                {"offset": "0x30", "size_bytes": 4, "field": "build_id"},
                {"offset": "0x34", "size_bytes": 12, "field": "reserved_zero"},
            ],
        },
        "reload_protocol": {
            "usb_owner": [
                "reject when another candidate is pending",
                "allocate one 65536-byte buffer",
                "read at most 65535 file bytes with one oversize sentinel",
                "close and recheck native USB eligibility",
                "validate header, ABI, CRC-32, CAN set, and entry offsets",
                "call prepare and publish pending base last",
            ],
            "worker_owner": [
                "block new module callbacks",
                "defer while an old callback lease is in flight",
                "register the immutable CAN set once and retain every handle",
                "retain a registered handle when CAN start must be retried",
                "activate the candidate and deactivate the old module",
                "publish active metadata and active base last",
                "unblock callbacks and free the old allocation",
            ],
            "blocked_callback": (
                "Map the CAN ID through the fixed registered-ID table, read and clear "
                "receive state through the retained handle, and do not enter module code."
            ),
        },
        "implementation_boundary": {
            "established": established,
            "unresolved": [
                "target fixed-RAM execution proof",
                "live CAN-manager capacity and partial-registration behavior",
                "target atomicity and ordering of shared aligned words",
                "stack, callback, worker, heap-headroom, and reload budgets",
                "independent target execution of the separately checked MFDP module",
            ],
            "deployable": False,
            "physical_media_modified": False,
        },
    }


def write_report(path: Path, report: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

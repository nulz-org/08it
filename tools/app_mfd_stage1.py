"""Define and exercise the persistent APP MFD stage-1 module ABI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools._app_mfd_stage1.constants import (
    CALLBACK_SNAPSHOT_ADDRESS,
    CAN_GENERATION,
    CAN_MANAGER_STATUS_GATE,
    CAN_NOTICE_EVERY_FRAME,
    CAN_RECEIVE_EVENT,
    CONTROL_ABI_VERSION,
    CONTROL_BLOCK_ADDRESS,
    CONTROL_BLOCK_SIZE,
    CONTROL_FIELDS,
    CONTROL_MARKER,
    CONTROL_MFD_READY_OFFSET,
    CONTROL_REGISTERED_IDS_OFFSET,
    CONTROL_REGISTERED_IDS_SIZE,
    CONTROL_SERVICE_TABLE_OFFSET,
    CONTROL_STAGE1_ENTRY_OFFSET,
    DEFAULT_STAGE1_MFD1,
    DESCRIPTOR_SLOT_0_ADDRESS,
    DESCRIPTOR_SLOT_1_ADDRESS,
    DYNAMIC_MODULE_ALLOCATION_SIZE,
    DYNAMIC_MODULE_CAN_TABLE_OFFSET,
    DYNAMIC_MODULE_FLAGS,
    DYNAMIC_MODULE_FORMAT_VERSION,
    DYNAMIC_MODULE_HEADER,
    DYNAMIC_MODULE_HEADER_SIZE,
    DYNAMIC_MODULE_MAGIC,
    DYNAMIC_MODULE_MAX_FILE_SIZE,
    DYNAMIC_MODULE_PATH,
    FRAME_MAILBOXES_ADDRESS,
    HMI_SOURCE_TABLE_ADDRESS,
    MAX_CAN_IDS,
    MAX_STANDARD_CAN_ID,
    MODULE_EVENT_ACTIVATE,
    MODULE_EVENT_DEACTIVATE,
    MODULE_EVENT_PREPARE,
    MODULE_EVENT_WORKER,
    REGISTRATION_HANDLES_ADDRESS,
    REGISTRATION_REQUEST_ADDRESS,
    SCHEMA_VERSION,
    SERVICE_ABI_CRC32,
    SERVICE_ABI_DESCRIPTOR,
    SERVICE_ENTRIES,
    SERVICE_TABLE_MAGIC,
    SERVICE_TABLE_SIZE,
    SERVICE_TABLE_VERSION,
    SHADOW_STATE_ADDRESS,
    STAGE0_BLOB_SHA256,
    STAGE0_CANDIDATE_SHA256,
    STAGE0_SOURCE_SHA256,
    STAGE1_BLOB_SHA256,
    STAGE1_BUFFER_ADDRESS,
    STAGE1_CALLBACK_ADDRESS,
    STAGE1_CONTAINER_MAX_FILE_SIZE,
    STAGE1_CONTAINER_SHA256,
    STAGE1_CONTAINER_SIZE,
    STAGE1_ENTRY_ADDRESS,
    STAGE1_MODULE_PATH_ADDRESS,
    STAGE1_PAYLOAD_CRC32,
    STAGE1_PAYLOAD_END_EXCLUSIVE,
    STAGE1_PAYLOAD_SIZE,
    STAGE1_SERVICE_TEMPLATE_ADDRESS,
    STAGE1_SOURCE_LOGICAL_PATH,
    STAGE1_SOURCE_SHA256,
    TARGET_APP_SHA256,
    UINT32_MASK,
    CallbackLease,
    DynamicModuleImage,
    FieldSpec,
    ModuleAllocation,
    ServiceEntry,
    Stage1AbiError,
)
from tools._app_mfd_stage1.format import (
    align_up,
    build_dynamic_module,
    build_stage1_container,
    parse_dynamic_module,
    validate_abi_layout,
    verify_stage1_fixture,
)
from tools._app_mfd_stage1.report import build_report, write_report
from tools._app_mfd_stage1.runtime import Stage1RuntimeModel

__all__ = [
    "CALLBACK_SNAPSHOT_ADDRESS",
    "CAN_GENERATION",
    "CAN_MANAGER_STATUS_GATE",
    "CAN_NOTICE_EVERY_FRAME",
    "CAN_RECEIVE_EVENT",
    "CONTROL_ABI_VERSION",
    "CONTROL_BLOCK_ADDRESS",
    "CONTROL_BLOCK_SIZE",
    "CONTROL_FIELDS",
    "CONTROL_MARKER",
    "CONTROL_MFD_READY_OFFSET",
    "CONTROL_REGISTERED_IDS_OFFSET",
    "CONTROL_REGISTERED_IDS_SIZE",
    "CONTROL_SERVICE_TABLE_OFFSET",
    "CONTROL_STAGE1_ENTRY_OFFSET",
    "DEFAULT_STAGE1_MFD1",
    "DESCRIPTOR_SLOT_0_ADDRESS",
    "DESCRIPTOR_SLOT_1_ADDRESS",
    "DYNAMIC_MODULE_ALLOCATION_SIZE",
    "DYNAMIC_MODULE_CAN_TABLE_OFFSET",
    "DYNAMIC_MODULE_FLAGS",
    "DYNAMIC_MODULE_FORMAT_VERSION",
    "DYNAMIC_MODULE_HEADER",
    "DYNAMIC_MODULE_HEADER_SIZE",
    "DYNAMIC_MODULE_MAGIC",
    "DYNAMIC_MODULE_MAX_FILE_SIZE",
    "DYNAMIC_MODULE_PATH",
    "FRAME_MAILBOXES_ADDRESS",
    "HMI_SOURCE_TABLE_ADDRESS",
    "MAX_CAN_IDS",
    "MAX_STANDARD_CAN_ID",
    "MODULE_EVENT_ACTIVATE",
    "MODULE_EVENT_DEACTIVATE",
    "MODULE_EVENT_PREPARE",
    "MODULE_EVENT_WORKER",
    "REGISTRATION_HANDLES_ADDRESS",
    "REGISTRATION_REQUEST_ADDRESS",
    "SCHEMA_VERSION",
    "SERVICE_ABI_CRC32",
    "SERVICE_ABI_DESCRIPTOR",
    "SERVICE_ENTRIES",
    "SERVICE_TABLE_MAGIC",
    "SERVICE_TABLE_SIZE",
    "SERVICE_TABLE_VERSION",
    "SHADOW_STATE_ADDRESS",
    "STAGE0_BLOB_SHA256",
    "STAGE0_CANDIDATE_SHA256",
    "STAGE0_SOURCE_SHA256",
    "STAGE1_BLOB_SHA256",
    "STAGE1_BUFFER_ADDRESS",
    "STAGE1_CALLBACK_ADDRESS",
    "STAGE1_CONTAINER_MAX_FILE_SIZE",
    "STAGE1_CONTAINER_SHA256",
    "STAGE1_CONTAINER_SIZE",
    "STAGE1_ENTRY_ADDRESS",
    "STAGE1_MODULE_PATH_ADDRESS",
    "STAGE1_PAYLOAD_CRC32",
    "STAGE1_PAYLOAD_END_EXCLUSIVE",
    "STAGE1_PAYLOAD_SIZE",
    "STAGE1_SERVICE_TEMPLATE_ADDRESS",
    "STAGE1_SOURCE_LOGICAL_PATH",
    "STAGE1_SOURCE_SHA256",
    "TARGET_APP_SHA256",
    "UINT32_MASK",
    "CallbackLease",
    "DynamicModuleImage",
    "FieldSpec",
    "ModuleAllocation",
    "ServiceEntry",
    "Stage1AbiError",
    "Stage1RuntimeModel",
    "align_up",
    "build_dynamic_module",
    "build_report",
    "build_stage1_container",
    "main",
    "parse_args",
    "parse_dynamic_module",
    "validate_abi_layout",
    "verify_stage1_fixture",
    "write_report",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage1-source", type=Path, help="reviewed SH-4 source")
    parser.add_argument("--stage1-blob", type=Path, help="Ghidra-assembled payload")
    parser.add_argument(
        "--stage1-container-output",
        type=Path,
        help="optional generated MFD1 container path",
    )
    parser.add_argument("--output", type=Path, help="JSON report path; omit for stdout")
    return parser.parse_args(argv)


def _execute_cli(args: argparse.Namespace) -> dict[str, object]:
    if (args.stage1_source is None) != (args.stage1_blob is None):
        raise Stage1AbiError("stage-1 source and blob must be supplied together")
    fixture = (
        verify_stage1_fixture(args.stage1_source, args.stage1_blob)
        if args.stage1_source is not None
        else None
    )
    if args.stage1_container_output is not None:
        if args.stage1_blob is None:
            raise Stage1AbiError(
                "stage-1 container output requires a verified source and blob"
            )
        container = build_stage1_container(args.stage1_blob.read_bytes())
        args.stage1_container_output.parent.mkdir(parents=True, exist_ok=True)
        args.stage1_container_output.write_bytes(container)
    return build_report(fixture)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        report = _execute_cli(args)
    except (OSError, Stage1AbiError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.output:
        write_report(args.output, report)
    else:
        json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

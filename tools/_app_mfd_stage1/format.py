"""Stage-1 MFD1 container and MFM1 dynamic-module builders, parsers, and verifiers."""

from __future__ import annotations

import hashlib
import struct
from typing import TYPE_CHECKING
import zlib

from tools._app_mfd_stage1.constants import (
    CONTROL_BLOCK_SIZE,
    CONTROL_FIELDS,
    CONTROL_MFD_READY_OFFSET,
    CONTROL_REGISTERED_IDS_OFFSET,
    CONTROL_REGISTERED_IDS_SIZE,
    CONTROL_SERVICE_TABLE_OFFSET,
    CONTROL_STAGE1_ENTRY_OFFSET,
    DYNAMIC_MODULE_CAN_TABLE_OFFSET,
    DYNAMIC_MODULE_FLAGS,
    DYNAMIC_MODULE_FORMAT_VERSION,
    DYNAMIC_MODULE_HEADER,
    DYNAMIC_MODULE_HEADER_SIZE,
    DYNAMIC_MODULE_MAGIC,
    DYNAMIC_MODULE_MAX_FILE_SIZE,
    DYNAMIC_MODULE_PATH,
    MAX_CAN_IDS,
    MAX_STANDARD_CAN_ID,
    SERVICE_ABI_CRC32,
    SERVICE_ENTRIES,
    SERVICE_TABLE_SIZE,
    SERVICE_TABLE_VERSION,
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
    UINT32_MASK,
    DynamicModuleImage,
    Stage1AbiError,
)

if TYPE_CHECKING:
    from collections.abc import Iterable
    from pathlib import Path


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        raise Stage1AbiError("alignment must be a positive power of two")
    return (value + alignment - 1) & -alignment


def _validate_control_layout() -> None:
    cursor = 0
    for field_spec in CONTROL_FIELDS:
        if field_spec.offset != cursor:
            raise Stage1AbiError(
                f"control layout gap or overlap before {field_spec.identifier}"
            )
        cursor += field_spec.size_bytes
    if cursor != CONTROL_BLOCK_SIZE:
        raise Stage1AbiError("control layout does not occupy exactly 256 bytes")
    if CONTROL_FIELDS[2].offset != CONTROL_MFD_READY_OFFSET:
        raise Stage1AbiError("MFD-ready offset diverges from stage 0")
    if CONTROL_FIELDS[3].offset != CONTROL_STAGE1_ENTRY_OFFSET:
        raise Stage1AbiError("stage-1 entry offset diverges from stage 0")


def validate_abi_layout() -> None:
    _validate_control_layout()
    if DYNAMIC_MODULE_HEADER.size != DYNAMIC_MODULE_HEADER_SIZE:
        raise Stage1AbiError("dynamic-module header is not 64 bytes")
    service_cursor = 0
    for entry in SERVICE_ENTRIES:
        if entry.offset != service_cursor:
            raise Stage1AbiError(f"service-table gap before {entry.identifier}")
        service_cursor += 4
    if service_cursor != SERVICE_TABLE_SIZE:
        raise Stage1AbiError("service table does not occupy exactly 96 bytes")
    if (
        CONTROL_SERVICE_TABLE_OFFSET + SERVICE_TABLE_SIZE
        != CONTROL_REGISTERED_IDS_OFFSET
    ):
        raise Stage1AbiError("service table overlaps registered CAN IDs")
    if CONTROL_REGISTERED_IDS_SIZE != MAX_CAN_IDS * 2:
        raise Stage1AbiError("registered CAN ID table size mismatch")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _service_template_bytes() -> bytes:
    values: list[int] = []
    for entry in SERVICE_ENTRIES:
        if entry.value is None:
            raise Stage1AbiError(f"service entry {entry.identifier} has no value")
        values.append(entry.value)
    return b"".join(struct.pack("<I", value) for value in values)


def build_stage1_container(payload: bytes) -> bytes:
    """Build the MFD1 container consumed by the committed stage-0 fixture."""

    if len(payload) < 2 or len(payload) & 1:
        raise Stage1AbiError("stage-1 payload must contain whole SH-4 instructions")
    total_size = 12 + len(payload)
    if total_size > STAGE1_CONTAINER_MAX_FILE_SIZE:
        raise Stage1AbiError("stage-1 container exceeds the stage-0 file bound")
    return (
        b"MFD1"
        + struct.pack(
            "<II",
            total_size,
            zlib.crc32(payload) & UINT32_MASK,
        )
        + payload
    )


def _check_stage1_payload_contents(payload: bytes) -> None:
    service_offset = STAGE1_SERVICE_TEMPLATE_ADDRESS - STAGE1_ENTRY_ADDRESS
    expected_services = _service_template_bytes()
    if (
        payload[service_offset : service_offset + SERVICE_TABLE_SIZE]
        != expected_services
    ):
        raise Stage1AbiError("stage-1 embedded service table mismatch")
    module_path_offset = STAGE1_MODULE_PATH_ADDRESS - STAGE1_ENTRY_ADDRESS
    expected_path = DYNAMIC_MODULE_PATH.encode("ascii") + b"\0"
    if (
        payload[module_path_offset : module_path_offset + len(expected_path)]
        != expected_path
    ):
        raise Stage1AbiError("stage-1 dynamic-module path mismatch")
    if payload.count(struct.pack("<I", SERVICE_ABI_CRC32)) != 1:
        raise Stage1AbiError("stage-1 service ABI CRC literal is not unique")
    if payload.count(bytes.fromhex("1b40")) != 1:
        raise Stage1AbiError("stage-1 atomic TAS instruction is not unique")


def verify_stage1_fixture(source_path: Path, blob_path: Path) -> dict[str, object]:
    """Bind the reviewed SH-4 source, payload, service table, and MFD1 image."""

    source = source_path.read_bytes()
    source_sha256 = _sha256(source)
    if source_sha256 != STAGE1_SOURCE_SHA256:
        raise Stage1AbiError("stage-1 source SHA-256 mismatch")
    payload = blob_path.read_bytes()
    payload_sha256 = _sha256(payload)
    if len(payload) != STAGE1_PAYLOAD_SIZE:
        raise Stage1AbiError("stage-1 payload size mismatch")
    if payload_sha256 != STAGE1_BLOB_SHA256:
        raise Stage1AbiError("stage-1 payload SHA-256 mismatch")
    if STAGE1_PAYLOAD_END_EXCLUSIVE > STAGE1_BUFFER_ADDRESS + 0x580:
        raise Stage1AbiError("stage-1 payload exceeds the fixed RAM slot")

    _check_stage1_payload_contents(payload)

    container = build_stage1_container(payload)
    if len(container) != STAGE1_CONTAINER_SIZE:
        raise Stage1AbiError("stage-1 MFD1 container size mismatch")
    if _sha256(container) != STAGE1_CONTAINER_SHA256:
        raise Stage1AbiError("stage-1 MFD1 container SHA-256 mismatch")
    if zlib.crc32(payload) & UINT32_MASK != STAGE1_PAYLOAD_CRC32:
        raise Stage1AbiError("stage-1 payload CRC-32 mismatch")

    return {
        "source_path": STAGE1_SOURCE_LOGICAL_PATH,
        "source_sha256": source_sha256,
        "payload_size_bytes": len(payload),
        "payload_sha256": payload_sha256,
        "payload_crc32": f"0x{STAGE1_PAYLOAD_CRC32:08x}",
        "payload_end_exclusive": f"0x{STAGE1_PAYLOAD_END_EXCLUSIVE:08x}",
        "container_size_bytes": len(container),
        "container_sha256": _sha256(container),
        "entry": f"0x{STAGE1_ENTRY_ADDRESS:08x}",
        "callback": f"0x{STAGE1_CALLBACK_ADDRESS:08x}",
        "service_template": f"0x{STAGE1_SERVICE_TEMPLATE_ADDRESS:08x}",
        "module_path_address": f"0x{STAGE1_MODULE_PATH_ADDRESS:08x}",
        "assembler": {
            "tool": "Ghidra 12.1.2 AssemblyBuffer",
            "language": "SuperH4:LE:32:default",
            "round_trip_decode": True,
            "instruction_count": 601,
            "data_bytes": 182,
            "used_bytes": 1384,
            "fill_pattern": "0900",
        },
    }


def _validate_can_ids(can_ids: Iterable[int]) -> tuple[int, ...]:
    result = tuple(can_ids)
    if len(result) > MAX_CAN_IDS:
        raise Stage1AbiError(f"dynamic module exceeds {MAX_CAN_IDS} CAN IDs")
    if result != tuple(sorted(set(result))):
        raise Stage1AbiError("CAN IDs must be unique and strictly increasing")
    if any(not 0 <= can_id <= MAX_STANDARD_CAN_ID for can_id in result):
        raise Stage1AbiError("dynamic module CAN ID is not standard 11-bit")
    return result


def _validate_entry_offset(
    offset: int,
    code_offset: int,
    total_size: int,
    identifier: str,
) -> None:
    if offset < code_offset or offset & 1 or offset + 2 > total_size:
        raise Stage1AbiError(f"{identifier} is not an aligned instruction in code")


def _resolve_callback_offset(
    ids: tuple[int, ...],
    callback_entry_in_code: int | None,
    code_offset: int,
    total_size: int,
) -> int:
    if ids:
        if callback_entry_in_code is None:
            raise Stage1AbiError("CAN modules require a callback entry")
        callback_offset = code_offset + callback_entry_in_code
        _validate_entry_offset(
            callback_offset,
            code_offset,
            total_size,
            "callback entry",
        )
        return callback_offset
    if callback_entry_in_code is not None:
        raise Stage1AbiError("module without CAN IDs must omit callback entry")
    return 0


def build_dynamic_module(  # noqa: PLR0913
    code: bytes,
    can_ids: Iterable[int] = (),
    *,
    event_entry_in_code: int = 0,
    callback_entry_in_code: int | None = None,
    build_id: int = 0,
    min_can_slots: int = 0,
) -> bytes:
    """Build one canonical MFM1 module image from code and a sorted CAN set."""

    ids = _validate_can_ids(can_ids)
    if min_can_slots < 0 or min_can_slots > MAX_CAN_IDS:
        raise Stage1AbiError(f"min_can_slots must be in 0..{MAX_CAN_IDS}")
    if len(code) < 2 or len(code) & 1:
        raise Stage1AbiError("dynamic module code must contain whole SH-4 instructions")
    if not 0 <= build_id <= UINT32_MASK:
        raise Stage1AbiError("dynamic module build_id is outside uint32")
    can_data = b"".join(struct.pack("<H", can_id) for can_id in ids)
    reserved_can_bytes = max(len(can_data), min_can_slots * 2)
    code_offset = align_up(DYNAMIC_MODULE_HEADER_SIZE + reserved_can_bytes, 4)
    padding = bytes(code_offset - DYNAMIC_MODULE_HEADER_SIZE - len(can_data))
    total_size = code_offset + len(code)
    if total_size > DYNAMIC_MODULE_MAX_FILE_SIZE:
        raise Stage1AbiError("dynamic module exceeds the bounded file size")
    event_offset = code_offset + event_entry_in_code
    _validate_entry_offset(event_offset, code_offset, total_size, "event entry")
    callback_offset = _resolve_callback_offset(
        ids, callback_entry_in_code, code_offset, total_size
    )
    payload = can_data + padding + code
    header = DYNAMIC_MODULE_HEADER.pack(
        DYNAMIC_MODULE_MAGIC,
        DYNAMIC_MODULE_FORMAT_VERSION,
        DYNAMIC_MODULE_HEADER_SIZE,
        total_size,
        zlib.crc32(payload) & UINT32_MASK,
        SERVICE_TABLE_VERSION,
        SERVICE_ABI_CRC32,
        DYNAMIC_MODULE_FLAGS,
        event_offset,
        callback_offset,
        DYNAMIC_MODULE_CAN_TABLE_OFFSET,
        zlib.crc32(can_data) & UINT32_MASK,
        len(ids),
        0,
        build_id,
        0,
        0,
        0,
    )
    return header + payload


def _validate_header_fields(
    data: bytes,
    fields: tuple[
        bytes,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
        int,
    ],
) -> None:
    (
        magic,
        version,
        header_size,
        total_size,
        payload_crc32,
        service_version,
        service_crc32,
        flags,
        _event_offset,
        _callback_offset,
        can_table_offset,
        _can_table_crc32,
        can_count,
        reserved16,
        _build_id,
        reserved0,
        reserved1,
        reserved2,
    ) = fields
    checks = (
        (magic != DYNAMIC_MODULE_MAGIC, "dynamic module magic mismatch"),
        (
            version != DYNAMIC_MODULE_FORMAT_VERSION,
            "dynamic module format version mismatch",
        ),
        (
            header_size != DYNAMIC_MODULE_HEADER_SIZE,
            "dynamic module header size mismatch",
        ),
        (total_size != len(data), "dynamic module declared size mismatch"),
        (
            service_version != SERVICE_TABLE_VERSION
            or service_crc32 != SERVICE_ABI_CRC32,
            "dynamic module service ABI mismatch",
        ),
        (
            flags != DYNAMIC_MODULE_FLAGS,
            "dynamic module flags are not canonical zero",
        ),
        (
            bool(reserved16 or reserved0 or reserved1 or reserved2),
            "dynamic module reserved fields are not zero",
        ),
        (
            can_table_offset != DYNAMIC_MODULE_CAN_TABLE_OFFSET,
            "dynamic module CAN table offset is not canonical",
        ),
        (can_count > MAX_CAN_IDS, f"dynamic module exceeds {MAX_CAN_IDS} CAN IDs"),
    )
    for failed, message in checks:
        if failed:
            raise Stage1AbiError(message)
    payload = data[DYNAMIC_MODULE_HEADER_SIZE:]
    if zlib.crc32(payload) & UINT32_MASK != payload_crc32:
        raise Stage1AbiError("dynamic module payload CRC-32 mismatch")


def parse_dynamic_module(data: bytes) -> DynamicModuleImage:
    """Parse and fully validate one canonical MFM1 module image."""

    if len(data) < DYNAMIC_MODULE_HEADER_SIZE + 2:
        raise Stage1AbiError("dynamic module is shorter than header plus code")
    if len(data) > DYNAMIC_MODULE_MAX_FILE_SIZE:
        raise Stage1AbiError("dynamic module exceeds the bounded file size")
    fields = DYNAMIC_MODULE_HEADER.unpack_from(data)
    _validate_header_fields(data, fields)

    event_offset = fields[8]
    callback_offset = fields[9]
    can_table_offset = fields[10]
    can_table_crc32 = fields[11]
    can_count = fields[12]
    build_id = fields[14]

    can_end = can_table_offset + can_count * 2
    if can_end > len(data):
        raise Stage1AbiError("dynamic module CAN table exceeds file")
    can_data = data[can_table_offset:can_end]
    if zlib.crc32(can_data) & UINT32_MASK != can_table_crc32:
        raise Stage1AbiError("dynamic module CAN table CRC-32 mismatch")
    can_ids = _validate_can_ids(
        struct.unpack_from("<H", can_data, index)[0]
        for index in range(0, len(can_data), 2)
    )
    code_offset = align_up(can_end, 4)
    if any(data[can_end:code_offset]):
        raise Stage1AbiError("dynamic module alignment padding is not zero")
    _validate_entry_offset(event_offset, code_offset, len(data), "event entry")
    if can_ids:
        _validate_entry_offset(
            callback_offset,
            code_offset,
            len(data),
            "callback entry",
        )
    elif callback_offset:
        raise Stage1AbiError("module without CAN IDs has a callback entry")
    return DynamicModuleImage(
        raw=bytes(data),
        can_ids=can_ids,
        code_offset=code_offset,
        event_entry_offset=event_offset,
        callback_entry_offset=callback_offset,
        build_id=build_id,
    )

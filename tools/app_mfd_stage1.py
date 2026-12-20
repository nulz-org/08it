#!/usr/bin/env python3
"""Define and exercise the persistent APP MFD stage-1 module ABI."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


SCHEMA_VERSION = 2
UINT32_MASK = 0xFFFFFFFF
TARGET_APP_SHA256 = (
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)
STAGE0_SOURCE_SHA256 = (
    "0324c98f38df6bcb1e3d5ec06019d2f90cf9dfbd83fd03ba202c5716681c9de3"
)
STAGE0_BLOB_SHA256 = (
    "49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c"
)
STAGE0_CANDIDATE_SHA256 = (
    "3f087087e173c9beaeada267e126a15c2b2553a20191a262af9b617d70691d9d"
)

CONTROL_BLOCK_ADDRESS = 0x0ECCD510
CONTROL_BLOCK_SIZE = 0x100
CONTROL_MARKER = int.from_bytes(b"MFD1", "little")
CONTROL_ABI_VERSION = 0x00010000
CONTROL_MFD_READY_OFFSET = 0x08
CONTROL_STAGE1_ENTRY_OFFSET = 0x0C
CONTROL_SERVICE_TABLE_OFFSET = 0x50
CONTROL_REGISTERED_IDS_OFFSET = 0xB0
CONTROL_REGISTERED_IDS_SIZE = 34

STAGE1_BUFFER_ADDRESS = 0x0ECCDF90
STAGE1_ENTRY_ADDRESS = 0x0ECCDF9C
DEFAULT_STAGE1_MFD1 = Path("work/app-mfd-stage1/MFD1")
STAGE1_CONTAINER_MAX_FILE_SIZE = 1407
STAGE1_PAYLOAD_SIZE = 1394
STAGE1_PAYLOAD_END_EXCLUSIVE = STAGE1_ENTRY_ADDRESS + STAGE1_PAYLOAD_SIZE
STAGE1_SOURCE_LOGICAL_PATH = "patches/app-mfd-stage1.s"
STAGE1_SOURCE_SHA256 = (
    "7d8bf71b0743729dcf99f0c4f76c4664a43ee0bd30784128ccf536094fdd2338"
)
STAGE1_BLOB_SHA256 = (
    "b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7"
)
STAGE1_CONTAINER_SHA256 = (
    "0f95ef0331c4acefd0737d125ab8204b2a472dd651ec64685254b0a7b1b9aace"
)
STAGE1_CONTAINER_SIZE = 1406
STAGE1_PAYLOAD_CRC32 = 0xE609C636
STAGE1_SERVICE_TEMPLATE_ADDRESS = 0x0ECCE030
STAGE1_MODULE_PATH_ADDRESS = 0x0ECCE090

DESCRIPTOR_SLOT_0_ADDRESS = 0x0ECCD610
DESCRIPTOR_SLOT_1_ADDRESS = 0x0ECCD8D8
FRAME_MAILBOXES_ADDRESS = 0x0ECCDBA0
SHADOW_STATE_ADDRESS = 0x0ECCDE48
REGISTRATION_HANDLES_ADDRESS = 0x0ECCDF14
REGISTRATION_REQUEST_ADDRESS = 0x0ECCDF58
CALLBACK_SNAPSHOT_ADDRESS = 0x0ECCDF80
HMI_SOURCE_TABLE_ADDRESS = 0x0A1709E0

MAX_CAN_IDS = 17
MAX_STANDARD_CAN_ID = 0x7FF
CAN_GENERATION = 1
CAN_RECEIVE_EVENT = 0x0100
CAN_NOTICE_EVERY_FRAME = 0x30
CAN_MANAGER_STATUS_GATE = 0x31

SERVICE_TABLE_MAGIC = int.from_bytes(b"MFS1", "little")
SERVICE_TABLE_VERSION = 0x00010000
SERVICE_TABLE_SIZE = 0x60
SERVICE_ABI_DESCRIPTOR = (
    b"v36mfd-stage1-service-v1;control=ptr;malloc=u32->ptr;free=ptr->void;"
    b"open=path,flags,mode->i32;read=fd,ptr,u32->i32;close=fd->i32;"
    b"crc32=seed,ptr,u32->u32;cache=ptr,u32->i32;usb=void->i32-zero-ready;"
    b"can-reg=request40-by-value->u32;can-start=u32->i32;"
    b"can-read=u32,ptr->i32;can-clear=u32,u32->void;tick=void->u32;"
    b"hmi=ptr;handles=ptr;mailboxes=ptr;shadow=ptr;request=ptr;snapshot=ptr;"
    b"callback=ptr;r0=module,r1=services,r2=control,r4-r7=manager"
)
SERVICE_ABI_CRC32 = zlib.crc32(SERVICE_ABI_DESCRIPTOR) & UINT32_MASK

STAGE1_CALLBACK_ADDRESS = 0x0ECCE440

DYNAMIC_MODULE_PATH = "/x/MFDM"
DYNAMIC_MODULE_MAGIC = b"MFM1"
DYNAMIC_MODULE_FORMAT_VERSION = 1
DYNAMIC_MODULE_HEADER_SIZE = 0x40
DYNAMIC_MODULE_ALLOCATION_SIZE = 0x10000
DYNAMIC_MODULE_MAX_FILE_SIZE = DYNAMIC_MODULE_ALLOCATION_SIZE - 1
DYNAMIC_MODULE_FLAGS = 0
DYNAMIC_MODULE_HEADER = struct.Struct("<4sHHIIIIIIIIIHHIIII")
DYNAMIC_MODULE_CAN_TABLE_OFFSET = DYNAMIC_MODULE_HEADER_SIZE

MODULE_EVENT_PREPARE = 0
MODULE_EVENT_ACTIVATE = 1
MODULE_EVENT_WORKER = 2
MODULE_EVENT_DEACTIVATE = 3


class Stage1AbiError(ValueError):
    """Raised when a stage-1 ABI or dynamic-module contract is invalid."""


@dataclass(frozen=True)
class FieldSpec:
    identifier: str
    offset: int
    size_bytes: int
    purpose: str


@dataclass(frozen=True)
class ServiceEntry:
    identifier: str
    offset: int
    value: int | None
    abi: str


@dataclass(frozen=True)
class DynamicModuleImage:
    raw: bytes
    can_ids: tuple[int, ...]
    code_offset: int
    event_entry_offset: int
    callback_entry_offset: int
    build_id: int

    @property
    def total_size(self) -> int:
        return len(self.raw)


@dataclass
class ModuleAllocation:
    pointer: int
    image: DynamicModuleImage
    freed: bool = False


@dataclass(frozen=True)
class CallbackLease:
    token: int
    pointer: int
    can_id: int


CONTROL_FIELDS = (
    FieldSpec("marker", 0x00, 4, "stage-0 MFD1 control marker"),
    FieldSpec("stage1_abi", 0x04, 4, "stage-1 control ABI version"),
    FieldSpec("mfd_ready", 0x08, 4, "stage-0 MFD initialization commit"),
    FieldSpec("stage1_entry", 0x0C, 4, "stage-0 published fixed entry"),
    FieldSpec("active_base", 0x10, 4, "active module publication word"),
    FieldSpec("active_event", 0x14, 4, "active module event entry"),
    FieldSpec("active_callback", 0x18, 4, "active module callback entry"),
    FieldSpec("pending_base", 0x1C, 4, "pending module commit word"),
    FieldSpec("pending_event", 0x20, 4, "pending module event entry"),
    FieldSpec("pending_callback", 0x24, 4, "pending callback entry"),
    FieldSpec("active_size", 0x28, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("pending_size", 0x2C, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("callback_inflight", 0x30, 4, "active callback lease count"),
    FieldSpec("callback_blocked", 0x34, 4, "new module callbacks disabled"),
    FieldSpec("active_generation", 0x38, 4, "committed active generation"),
    FieldSpec("pending_generation", 0x3C, 4, "candidate generation"),
    FieldSpec("last_error", 0x40, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("load_count", 0x44, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("swap_count", 0x48, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("registered_count", 0x4C, 4, "immutable boot CAN ID count"),
    FieldSpec("service_table", 0x50, 0x60, "versioned module service table"),
    FieldSpec("registered_ids", 0xB0, 0x22, "17 little-endian standard IDs"),
    FieldSpec("registered_ids_padding", 0xD2, 2, "word-alignment padding"),
    FieldSpec("registration_set_locked", 0xD4, 4, "CAN set immutable for boot"),
    FieldSpec("registration_started_count", 0xD8, 4, "started manager handles"),
    FieldSpec("reload_state", 0xDC, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("callback_drop_count", 0xE0, 4, "host-model drain counter, zero in target v1"),
    FieldSpec("active_build_id", 0xE4, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("pending_build_id", 0xE8, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("reject_count", 0xEC, 4, "host-model reject counter, zero in target v1"),
    FieldSpec("last_file_size", 0xF0, 4, "reserved diagnostic word, zero in target v1"),
    FieldSpec("reserved_f4", 0xF4, 4, "reserved zero"),
    FieldSpec("reserved_f8", 0xF8, 4, "reserved zero"),
    FieldSpec("reserved_fc", 0xFC, 4, "reserved zero"),
)


SERVICE_ENTRIES = (
    ServiceEntry("magic", 0x00, SERVICE_TABLE_MAGIC, "ASCII MFS1"),
    ServiceEntry("version", 0x04, SERVICE_TABLE_VERSION, "major.minor 1.0"),
    ServiceEntry("size", 0x08, SERVICE_TABLE_SIZE, "table bytes"),
    ServiceEntry("control", 0x0C, CONTROL_BLOCK_ADDRESS, "control pointer"),
    ServiceEntry("malloc", 0x10, 0x08209608, "void *fn(uint32_t)"),
    ServiceEntry("free", 0x14, 0x082096BC, "void fn(void *)"),
    ServiceEntry("open", 0x18, 0x0933F560, "int fn(path,flags,mode)"),
    ServiceEntry("read", 0x1C, 0x0933FA40, "int fn(fd,buffer,count)"),
    ServiceEntry("close", 0x20, 0x0933F940, "int fn(fd)"),
    ServiceEntry("crc32", 0x24, 0x0905D4E0, "u32 fn(crc,buffer,length)"),
    ServiceEntry("cache_sync", 0x28, 0x092E2E40, "int fn(address,length)"),
    ServiceEntry("usb_eligible", 0x2C, 0x08F42CBC, "int fn(void), zero is ready"),
    ServiceEntry(
        "can_register",
        0x30,
        0x08B3E600,
        "handle fn(40-byte request by value on caller stack)",
    ),
    ServiceEntry("can_start", 0x34, 0x08B3EA24, "int fn(handle)"),
    ServiceEntry("can_read", 0x38, 0x08B3EB90, "int fn(handle,buffer)"),
    ServiceEntry("can_clear", 0x3C, 0x092078F4, "void fn(handle,can_id)"),
    ServiceEntry("raw_tick", 0x40, 0x09370340, "u32 fn(void)"),
    ServiceEntry("hmi_sources", 0x44, HMI_SOURCE_TABLE_ADDRESS, "33 x 12 bytes"),
    ServiceEntry("handles", 0x48, REGISTRATION_HANDLES_ADDRESS, "17 u32 handles"),
    ServiceEntry("mailboxes", 0x4C, FRAME_MAILBOXES_ADDRESS, "17 x 40 bytes"),
    ServiceEntry("shadow", 0x50, SHADOW_STATE_ADDRESS, "17 x 12 bytes"),
    ServiceEntry("request", 0x54, REGISTRATION_REQUEST_ADDRESS, "40 bytes"),
    ServiceEntry("snapshot", 0x58, CALLBACK_SNAPSHOT_ADDRESS, "16 bytes"),
    ServiceEntry(
        "callback",
        0x5C,
        STAGE1_CALLBACK_ADDRESS,
        "stable stage-1 callback entry",
    ),
)


def align_up(value: int, alignment: int) -> int:
    if alignment <= 0 or alignment & (alignment - 1):
        raise Stage1AbiError("alignment must be a positive power of two")
    return (value + alignment - 1) & -alignment


def validate_abi_layout() -> None:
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
    if DYNAMIC_MODULE_HEADER.size != DYNAMIC_MODULE_HEADER_SIZE:
        raise Stage1AbiError("dynamic-module header is not 64 bytes")
    service_cursor = 0
    for entry in SERVICE_ENTRIES:
        if entry.offset != service_cursor:
            raise Stage1AbiError(f"service-table gap before {entry.identifier}")
        service_cursor += 4
    if service_cursor != SERVICE_TABLE_SIZE:
        raise Stage1AbiError("service table does not occupy exactly 96 bytes")
    if CONTROL_SERVICE_TABLE_OFFSET + SERVICE_TABLE_SIZE != CONTROL_REGISTERED_IDS_OFFSET:
        raise Stage1AbiError("service table overlaps registered CAN IDs")
    if CONTROL_REGISTERED_IDS_SIZE != MAX_CAN_IDS * 2:
        raise Stage1AbiError("registered CAN ID table size mismatch")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _service_template_bytes() -> bytes:
    values = []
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
    return b"MFD1" + struct.pack(
        "<II",
        total_size,
        zlib.crc32(payload) & UINT32_MASK,
    ) + payload


def verify_stage1_fixture(source_path: Path, blob_path: Path) -> dict[str, Any]:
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

    service_offset = STAGE1_SERVICE_TEMPLATE_ADDRESS - STAGE1_ENTRY_ADDRESS
    expected_services = _service_template_bytes()
    if payload[service_offset : service_offset + SERVICE_TABLE_SIZE] != expected_services:
        raise Stage1AbiError("stage-1 embedded service table mismatch")
    module_path_offset = STAGE1_MODULE_PATH_ADDRESS - STAGE1_ENTRY_ADDRESS
    expected_path = DYNAMIC_MODULE_PATH.encode("ascii") + b"\0"
    if payload[module_path_offset : module_path_offset + len(expected_path)] != expected_path:
        raise Stage1AbiError("stage-1 dynamic-module path mismatch")
    if payload.count(struct.pack("<I", SERVICE_ABI_CRC32)) != 1:
        raise Stage1AbiError("stage-1 service ABI CRC literal is not unique")
    if payload.count(bytes.fromhex("1b40")) != 1:
        raise Stage1AbiError("stage-1 atomic TAS instruction is not unique")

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


def build_dynamic_module(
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
    else:
        if callback_entry_in_code is not None:
            raise Stage1AbiError("module without CAN IDs must omit callback entry")
        callback_offset = 0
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


def parse_dynamic_module(data: bytes) -> DynamicModuleImage:
    """Parse and fully validate one canonical MFM1 module image."""

    if len(data) < DYNAMIC_MODULE_HEADER_SIZE + 2:
        raise Stage1AbiError("dynamic module is shorter than header plus code")
    if len(data) > DYNAMIC_MODULE_MAX_FILE_SIZE:
        raise Stage1AbiError("dynamic module exceeds the bounded file size")
    (
        magic,
        version,
        header_size,
        total_size,
        payload_crc32,
        service_version,
        service_crc32,
        flags,
        event_offset,
        callback_offset,
        can_table_offset,
        can_table_crc32,
        can_count,
        reserved16,
        build_id,
        reserved0,
        reserved1,
        reserved2,
    ) = DYNAMIC_MODULE_HEADER.unpack_from(data)
    if magic != DYNAMIC_MODULE_MAGIC:
        raise Stage1AbiError("dynamic module magic mismatch")
    if version != DYNAMIC_MODULE_FORMAT_VERSION:
        raise Stage1AbiError("dynamic module format version mismatch")
    if header_size != DYNAMIC_MODULE_HEADER_SIZE:
        raise Stage1AbiError("dynamic module header size mismatch")
    if total_size != len(data):
        raise Stage1AbiError("dynamic module declared size mismatch")
    if service_version != SERVICE_TABLE_VERSION or service_crc32 != SERVICE_ABI_CRC32:
        raise Stage1AbiError("dynamic module service ABI mismatch")
    if flags != DYNAMIC_MODULE_FLAGS:
        raise Stage1AbiError("dynamic module flags are not canonical zero")
    if reserved16 or reserved0 or reserved1 or reserved2:
        raise Stage1AbiError("dynamic module reserved fields are not zero")
    payload = data[DYNAMIC_MODULE_HEADER_SIZE:]
    if zlib.crc32(payload) & UINT32_MASK != payload_crc32:
        raise Stage1AbiError("dynamic module payload CRC-32 mismatch")
    if can_table_offset != DYNAMIC_MODULE_CAN_TABLE_OFFSET:
        raise Stage1AbiError("dynamic module CAN table offset is not canonical")
    if can_count > MAX_CAN_IDS:
        raise Stage1AbiError(f"dynamic module exceeds {MAX_CAN_IDS} CAN IDs")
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


@dataclass
class Stage1RuntimeModel:
    """Software-equivalent loader, transition, and callback lifetime model."""

    active: ModuleAllocation | None = None
    pending: ModuleAllocation | None = None
    registered_ids: tuple[int, ...] = ()
    registration_set_locked: bool = False
    handles: list[int] = field(default_factory=lambda: [0] * MAX_CAN_IDS)
    started_count: int = 0
    callback_blocked: bool = False
    callback_inflight: int = 0
    active_generation: int = 0
    pending_generation: int = 0
    load_count: int = 0
    swap_count: int = 0
    reject_count: int = 0
    callback_drop_count: int = 0
    last_error: str | None = None
    next_pointer: int = 0x10000000
    next_handle: int = 1
    next_lease: int = 1
    registration_failures: dict[int, int] = field(default_factory=dict)
    start_failures: dict[int, int] = field(default_factory=dict)
    event_results: dict[tuple[int, int], int] = field(default_factory=dict)
    event_observer: Callable[[ModuleAllocation, int], None] | None = None
    allocations: dict[int, ModuleAllocation] = field(default_factory=dict)
    leases: dict[int, CallbackLease] = field(default_factory=dict)
    event_log: list[tuple[int, int]] = field(default_factory=list)
    operation_log: list[str] = field(default_factory=list)

    def _allocate(self, image: DynamicModuleImage) -> ModuleAllocation:
        pointer = self.next_pointer
        self.next_pointer += DYNAMIC_MODULE_ALLOCATION_SIZE
        allocation = ModuleAllocation(pointer=pointer, image=image)
        self.allocations[pointer] = allocation
        self.operation_log.append(f"allocate:{pointer:08x}")
        return allocation

    def _free(self, allocation: ModuleAllocation) -> None:
        if allocation.freed:
            raise Stage1AbiError("dynamic module allocation freed twice")
        if any(lease.pointer == allocation.pointer for lease in self.leases.values()):
            raise Stage1AbiError("dynamic module freed while callback is in flight")
        allocation.freed = True
        self.operation_log.append(f"free:{allocation.pointer:08x}")

    def _event(self, allocation: ModuleAllocation, event: int) -> int:
        self.event_log.append((allocation.image.build_id, event))
        if self.event_observer is not None:
            self.event_observer(allocation, event)
        return self.event_results.get((allocation.image.build_id, event), 0)

    def usb_load(self, data: bytes, *, eligible: bool = True) -> str:
        """Validate and publish one pending candidate from USB context."""

        if not eligible:
            self.last_error = "usb_ineligible"
            return "usb_ineligible"
        if self.pending is not None:
            self.last_error = "pending_busy"
            return "pending_busy"
        try:
            image = parse_dynamic_module(data)
        except Stage1AbiError:
            self.reject_count += 1
            self.last_error = "invalid_module"
            return "invalid_module"
        allocation = self._allocate(image)
        if self.registration_set_locked and image.can_ids != self.registered_ids:
            self.reject_count += 1
            self.last_error = "can_set_changed"
            self._free(allocation)
            return "can_set_changed"
        if self._event(allocation, MODULE_EVENT_PREPARE) != 0:
            self.reject_count += 1
            self.last_error = "prepare_failed"
            self._free(allocation)
            return "prepare_failed"
        self.pending_generation = (self.active_generation + 1) & UINT32_MASK
        self.pending = allocation
        self.load_count += 1
        self.last_error = None
        self.operation_log.append("publish_pending_base_last")
        return "staged"

    def _ensure_registrations(self, image: DynamicModuleImage) -> bool:
        if not self.registration_set_locked:
            self.registered_ids = image.can_ids
            self.registration_set_locked = True
            self.operation_log.append("lock_can_set")
        if image.can_ids != self.registered_ids:
            raise Stage1AbiError("pending module bypassed immutable CAN set check")
        for index in range(self.started_count, len(self.registered_ids)):
            if not self.handles[index]:
                remaining = self.registration_failures.get(index, 0)
                if remaining:
                    self.registration_failures[index] = remaining - 1
                    self.last_error = f"registration_failed_{index}"
                    return False
                if self.next_handle > 63:
                    self.last_error = "manager_capacity"
                    return False
                self.handles[index] = self.next_handle
                self.next_handle += 1
                self.operation_log.append(f"register_can:{index}")
            remaining = self.start_failures.get(index, 0)
            if remaining:
                self.start_failures[index] = remaining - 1
                self.last_error = f"start_failed_{index}"
                return False
            self.started_count = index + 1
            self.operation_log.append(f"start_can:{index}")
        return True

    def worker_tick(self) -> str:
        """Run one worker-owned transition and then the active worker event."""

        transition = "idle"
        if self.pending is not None:
            self.callback_blocked = True
            self.operation_log.append("block_callbacks")
            if self.callback_inflight:
                self.last_error = "callback_inflight"
                return "deferred_inflight"
            candidate = self.pending
            if not self._ensure_registrations(candidate.image):
                return "deferred_registration"
            if self._event(candidate, MODULE_EVENT_ACTIVATE) != 0:
                self.pending = None
                self.callback_blocked = False
                self.reject_count += 1
                self.last_error = "activate_failed"
                self._free(candidate)
                transition = "activate_failed"
            else:
                previous = self.active
                if previous is not None and self._event(
                    previous,
                    MODULE_EVENT_DEACTIVATE,
                ) != 0:
                    self._event(candidate, MODULE_EVENT_DEACTIVATE)
                    self.pending = None
                    self.callback_blocked = False
                    self.reject_count += 1
                    self.last_error = "deactivate_failed"
                    self._free(candidate)
                    transition = "deactivate_failed"
                else:
                    self.operation_log.extend(
                        [
                            "publish_active_metadata",
                            "publish_active_base_last",
                            "clear_pending_base",
                        ]
                    )
                    self.active = candidate
                    self.pending = None
                    self.active_generation = self.pending_generation
                    self.swap_count += 1
                    self.callback_blocked = False
                    self.last_error = None
                    transition = "activated"
                    if previous is not None:
                        self._free(previous)
        if self.active is not None:
            self._event(self.active, MODULE_EVENT_WORKER)
        return transition

    def _registered_index(self, can_id: int) -> int | None:
        try:
            return self.registered_ids.index(can_id)
        except ValueError:
            return None

    def begin_callback(
        self,
        can_id: int,
        *,
        event: int = CAN_RECEIVE_EVENT,
        after_increment: Callable[[], None] | None = None,
    ) -> CallbackLease | None:
        """Acquire one active-module lease or drain a blocked receive event."""

        index = self._registered_index(can_id)
        if index is None or not self.handles[index]:
            self.last_error = "unknown_can_id"
            return None
        if self.callback_blocked or self.active is None:
            if event == CAN_RECEIVE_EVENT:
                self.callback_drop_count += 1
                self.operation_log.append(f"drain_receive:{can_id:03x}")
            return None
        self.callback_inflight += 1
        if after_increment is not None:
            after_increment()
        if self.callback_blocked:
            self.callback_inflight -= 1
            if event == CAN_RECEIVE_EVENT:
                self.callback_drop_count += 1
                self.operation_log.append(f"drain_receive:{can_id:03x}")
            return None
        active = self.active
        if active is None:
            self.callback_inflight -= 1
            raise Stage1AbiError("active module disappeared without callback block")
        token = self.next_lease
        self.next_lease += 1
        lease = CallbackLease(token=token, pointer=active.pointer, can_id=can_id)
        self.leases[token] = lease
        self.operation_log.append(f"module_callback:{active.image.build_id}:{can_id:03x}")
        return lease

    def finish_callback(self, lease: CallbackLease) -> None:
        actual = self.leases.pop(lease.token, None)
        if actual != lease:
            raise Stage1AbiError("callback lease is not active")
        self.callback_inflight -= 1
        if self.callback_inflight < 0:
            raise Stage1AbiError("callback in-flight count underflow")

    def dispatch_callback(self, can_id: int) -> str:
        lease = self.begin_callback(can_id)
        if lease is None:
            return "drained_or_rejected"
        self.finish_callback(lease)
        return "dispatched"


def _field_records() -> list[dict[str, Any]]:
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


def _service_records() -> list[dict[str, Any]]:
    return [
        {
            "id": entry.identifier,
            "offset": f"0x{entry.offset:02x}",
            "address": f"0x{CONTROL_BLOCK_ADDRESS + CONTROL_SERVICE_TABLE_OFFSET + entry.offset:08x}",
            "value": None if entry.value is None else f"0x{entry.value:08x}",
            "abi": entry.abi,
        }
        for entry in SERVICE_ENTRIES
    ]


def build_report(stage1_fixture: dict[str, Any] | None = None) -> dict[str, Any]:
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


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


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


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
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
        report = build_report(fixture)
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

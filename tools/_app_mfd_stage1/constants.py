"""Constants, layout tables, and core data types for the stage-1 MFD ABI."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import struct
import zlib

SCHEMA_VERSION = 2
UINT32_MASK = 0xFFFFFFFF
TARGET_APP_SHA256 = "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
STAGE0_SOURCE_SHA256 = (
    "0324c98f38df6bcb1e3d5ec06019d2f90cf9dfbd83fd03ba202c5716681c9de3"
)
STAGE0_BLOB_SHA256 = "49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c"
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
STAGE1_BLOB_SHA256 = "b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7"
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
    FieldSpec(
        "callback_drop_count", 0xE0, 4, "host-model drain counter, zero in target v1"
    ),
    FieldSpec(
        "active_build_id", 0xE4, 4, "reserved diagnostic word, zero in target v1"
    ),
    FieldSpec(
        "pending_build_id", 0xE8, 4, "reserved diagnostic word, zero in target v1"
    ),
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

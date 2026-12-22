"""Stage-1 fixture builders and initial/validation scenario case matrices."""

from __future__ import annotations

from dataclasses import dataclass
import zlib

from tools._qemu_sh4_execution.constants import (
    MODULE_BASE,
    STAGE1_ABI_VERSION,
    STAGE1_ALLOCATION_SIZE,
    STAGE1_SERVICE_ABI_CRC,
)
from tools._qemu_sh4_execution.coverage import QemuExecutionError


def build_stage1_fixture_module(can_count: int = 2) -> bytes:
    if can_count < 0 or can_count > 17:
        raise QemuExecutionError(f"invalid synthetic MFM1 CAN count {can_count}")
    if can_count == 0:
        can_ids: list[int] = []
    elif can_count == 1:
        can_ids = [0x123]
    elif can_count == 2:
        can_ids = [0x123, 0x456]
    else:
        can_ids = [0x100 + index for index in range(can_count)]

    code_offset = (0x40 + len(can_ids) * 2 + 3) & ~3
    module_code = bytes.fromhex("0b0009000b000900")
    result = bytearray(code_offset + len(module_code))
    result[0:4] = b"MFM1"
    result[0x04:0x06] = (1).to_bytes(2, "little")
    result[0x06:0x08] = (0x40).to_bytes(2, "little")
    result[0x08:0x0C] = len(result).to_bytes(4, "little")
    result[0x10:0x14] = STAGE1_ABI_VERSION.to_bytes(4, "little")
    result[0x14:0x18] = STAGE1_SERVICE_ABI_CRC.to_bytes(4, "little")
    result[0x1C:0x20] = code_offset.to_bytes(4, "little")
    callback_offset = 0 if not can_ids else code_offset + 4
    result[0x20:0x24] = callback_offset.to_bytes(4, "little")
    result[0x24:0x28] = (0x40).to_bytes(4, "little")
    result[0x2C:0x2E] = len(can_ids).to_bytes(2, "little")
    result[0x30:0x34] = (0x11223344).to_bytes(4, "little")
    for index, can_id in enumerate(can_ids):
        offset = 0x40 + index * 2
        result[offset : offset + 2] = can_id.to_bytes(2, "little")
    result[code_offset:] = module_code
    can_table = result[0x40 : 0x40 + len(can_ids) * 2]
    result[0x28:0x2C] = (zlib.crc32(can_table) & 0xFFFFFFFF).to_bytes(4, "little")
    result[0x0C:0x10] = (zlib.crc32(result[0x40:]) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(result)


def changed_stage1_fixture_u16(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    result[offset : offset + 2] = value.to_bytes(2, "little")
    return bytes(result)


def changed_stage1_fixture_u32(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    result[offset : offset + 4] = value.to_bytes(4, "little")
    return bytes(result)


def refresh_stage1_fixture_payload_crc(module: bytearray) -> None:
    module[0x0C:0x10] = (zlib.crc32(module[0x40:]) & 0xFFFFFFFF).to_bytes(4, "little")


def refresh_stage1_fixture_crcs(module: bytearray) -> None:
    can_count = int.from_bytes(module[0x2C:0x2E], "little")
    can_end = 0x40 + can_count * 2
    if can_end <= len(module):
        module[0x28:0x2C] = (zlib.crc32(module[0x40:can_end]) & 0xFFFFFFFF).to_bytes(
            4, "little"
        )
    refresh_stage1_fixture_payload_crc(module)


@dataclass(frozen=True)
class Stage1ValidationCase:
    scenario_id: str
    file_data: bytes
    contract: str
    expected_crc_calls: int = 0
    registered_count: int = 0
    registered_ids: tuple[int, ...] = ()
    registration_locked: int = 0


def build_stage1_validation_cases() -> list[Stage1ValidationCase]:
    valid_two = build_stage1_fixture_module(2)

    count_reserved = changed_stage1_fixture_u16(valid_two, 0x2E, 1)
    count_limit = changed_stage1_fixture_u16(valid_two, 0x2C, 18)
    code_area = changed_stage1_fixture_u16(valid_two, 0x2C, 17)

    payload_crc = bytearray(valid_two)
    payload_crc[0x0C] ^= 1
    can_crc = bytearray(valid_two)
    can_crc[0x28] ^= 1

    standard_id = bytearray(valid_two)
    standard_id[0x40:0x42] = (0x800).to_bytes(2, "little")
    refresh_stage1_fixture_crcs(standard_id)

    id_order = bytearray(valid_two)
    id_order[0x42:0x44] = id_order[0x40:0x42]
    refresh_stage1_fixture_crcs(id_order)

    padding = bytearray(build_stage1_fixture_module(1))
    padding[0x42] = 1
    refresh_stage1_fixture_payload_crc(padding)

    return [
        Stage1ValidationCase(
            "validate-short",
            bytes(65),
            "a 65-byte candidate is below the strict module minimum",
        ),
        Stage1ValidationCase(
            "validate-magic",
            changed_stage1_fixture_u32(valid_two, 0x00, 0),
            "a changed MFM1 magic value is rejected",
        ),
        Stage1ValidationCase(
            "validate-version-header",
            changed_stage1_fixture_u32(valid_two, 0x04, 0),
            "a changed format-version and header-size word is rejected",
        ),
        Stage1ValidationCase(
            "validate-total-size",
            changed_stage1_fixture_u32(valid_two, 0x08, 1),
            "a declared total size different from the bounded read is rejected",
        ),
        Stage1ValidationCase(
            "validate-service-version",
            changed_stage1_fixture_u32(valid_two, 0x10, 0),
            "a module requiring another service ABI version is rejected",
        ),
        Stage1ValidationCase(
            "validate-service-crc",
            changed_stage1_fixture_u32(valid_two, 0x14, 0),
            "a module requiring another service-table CRC is rejected",
        ),
        Stage1ValidationCase(
            "validate-flags",
            changed_stage1_fixture_u32(valid_two, 0x18, 1),
            "unsupported module flags are rejected",
        ),
        Stage1ValidationCase(
            "validate-can-offset",
            changed_stage1_fixture_u32(valid_two, 0x24, 0),
            "a CAN table outside the fixed 0x40 header boundary is rejected",
        ),
        Stage1ValidationCase(
            "validate-reserved",
            changed_stage1_fixture_u32(valid_two, 0x34, 1),
            "a nonzero reserved header word is rejected",
        ),
        Stage1ValidationCase(
            "validate-count-reserved",
            count_reserved,
            "a nonzero reserved high half of the CAN count is rejected",
        ),
        Stage1ValidationCase(
            "validate-count-limit",
            count_limit,
            "a CAN count above 17 is rejected",
        ),
        Stage1ValidationCase(
            "validate-code-area",
            code_area,
            "a CAN table that leaves no complete code entry is rejected",
        ),
        Stage1ValidationCase(
            "validate-payload-crc",
            bytes(payload_crc),
            "a payload CRC mismatch is rejected after exactly one CRC call",
            expected_crc_calls=1,
        ),
        Stage1ValidationCase(
            "validate-can-crc",
            bytes(can_crc),
            "a CAN table CRC mismatch is rejected after both CRC calls",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-locked-count",
            valid_two,
            "a locked registration set rejects a different CAN count",
            expected_crc_calls=2,
            registered_count=1,
            registered_ids=(0x123,),
            registration_locked=1,
        ),
        Stage1ValidationCase(
            "validate-standard-id",
            bytes(standard_id),
            "a CAN ID above the standard 11-bit range is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-id-order",
            bytes(id_order),
            "duplicate or unsorted CAN IDs are rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-locked-id",
            valid_two,
            "a locked registration set rejects a changed CAN ID",
            expected_crc_calls=2,
            registered_count=2,
            registered_ids=(0x123, 0x555),
            registration_locked=1,
        ),
        Stage1ValidationCase(
            "validate-padding",
            bytes(padding),
            "nonzero alignment padding between the CAN table and code is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-event-odd",
            changed_stage1_fixture_u32(valid_two, 0x1C, 0x45),
            "an odd event entry offset is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-event-before-code",
            changed_stage1_fixture_u32(valid_two, 0x1C, 0x40),
            "an event entry before the computed code area is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-event-beyond-code",
            changed_stage1_fixture_u32(valid_two, 0x1C, 0x4C),
            "an event entry without a complete instruction pair is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-missing",
            changed_stage1_fixture_u32(valid_two, 0x20, 0),
            "a module with CAN IDs but no callback entry is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-odd",
            changed_stage1_fixture_u32(valid_two, 0x20, 0x49),
            "an odd callback entry offset is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-before-code",
            changed_stage1_fixture_u32(valid_two, 0x20, 0x40),
            "a callback entry before the computed code area is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-beyond-code",
            changed_stage1_fixture_u32(valid_two, 0x20, 0x4C),
            "a callback entry without a complete instruction pair is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-no-id-callback",
            changed_stage1_fixture_u32(build_stage1_fixture_module(0), 0x20, 0x44),
            "a callback entry without any registered CAN ID is rejected",
            expected_crc_calls=2,
        ),
    ]


@dataclass(frozen=True)
class Stage1InitialCase:
    scenario_id: str
    event: int
    contract: str
    initial_abi: int = STAGE1_ABI_VERSION
    copy_service_table: bool = True
    seed_runtime_nonzero: bool = False
    observer_publishes: bool = False
    pending_module: bytes | None = None
    file_data: bytes | None = None
    read_results: tuple[int, ...] = ()
    eligibility_results: tuple[int, ...] = ()
    malloc_result: int = MODULE_BASE
    open_result: int = 7
    close_result: int = 0
    allow_read_beyond_request: bool = False
    expected_calls: tuple[str, ...] = ()
    expected_free: bool = False


def build_stage1_initial_cases() -> list[Stage1InitialCase]:
    valid_module = build_stage1_fixture_module(2)
    usb = ("usb_eligible",)
    allocated = (*usb, "malloc")
    opened = (*allocated, "open")
    one_read = (*opened, "read")
    complete_read = (*opened, "read", "read", "close")
    return [
        Stage1InitialCase(
            "initialize-winner-and-invalid-event",
            2,
            "the TAS winner clears runtime state and publishes MFS1 and ABI last",
            initial_abi=0,
            copy_service_table=False,
            seed_runtime_nonzero=True,
        ),
        Stage1InitialCase(
            "initialize-observer-busy",
            2,
            "an observer returns while the low ABI byte remains locked",
            initial_abi=0x80,
            copy_service_table=False,
        ),
        Stage1InitialCase(
            "initialize-observer-completed",
            2,
            "an observer accepts an ABI publication made before its second load",
            initial_abi=0x80,
            copy_service_table=False,
            observer_publishes=True,
        ),
        Stage1InitialCase(
            "ready-invalid-event",
            2,
            "an initialized core rejects an event other than worker or USB",
        ),
        Stage1InitialCase(
            "worker-idle",
            0,
            "a worker tick with no pending or active module returns without services",
        ),
        Stage1InitialCase(
            "usb-pending-busy",
            1,
            "a published pending module blocks a second USB candidate",
            pending_module=valid_module,
        ),
        Stage1InitialCase(
            "usb-ineligible-before-allocation",
            1,
            "USB ineligibility returns before allocation and file access",
            file_data=valid_module,
            eligibility_results=(1,),
            expected_calls=usb,
        ),
        Stage1InitialCase(
            "usb-allocation-failure",
            1,
            "a zero allocation result returns before file access",
            file_data=valid_module,
            eligibility_results=(0,),
            malloc_result=0,
            expected_calls=allocated,
        ),
        Stage1InitialCase(
            "usb-open-failure",
            1,
            "a negative open result frees the candidate allocation",
            file_data=valid_module,
            eligibility_results=(0,),
            open_result=-1,
            expected_calls=(*opened, "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-negative-read",
            1,
            "a negative read closes and frees the candidate allocation",
            file_data=valid_module,
            eligibility_results=(0,),
            read_results=(-1,),
            expected_calls=(*one_read, "close", "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-read-exceeds-request",
            1,
            "a read result larger than the requested count closes and frees",
            file_data=valid_module,
            eligibility_results=(0,),
            read_results=(STAGE1_ALLOCATION_SIZE + 1,),
            allow_read_beyond_request=True,
            expected_calls=(*one_read, "close", "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-oversize-sentinel",
            1,
            "a file that fills the allocation is rejected as oversized",
            file_data=bytes(STAGE1_ALLOCATION_SIZE),
            eligibility_results=(0,),
            read_results=(STAGE1_ALLOCATION_SIZE,),
            expected_calls=(*one_read, "close", "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-close-failure",
            1,
            "a nonzero close result frees an otherwise complete candidate",
            file_data=valid_module,
            eligibility_results=(0,),
            read_results=(len(valid_module), 0),
            close_result=1,
            expected_calls=(*complete_read, "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-ineligible-after-read",
            1,
            "USB removal after close frees the candidate before validation",
            file_data=valid_module,
            eligibility_results=(0, 1),
            read_results=(len(valid_module), 0),
            expected_calls=(*complete_read, "usb_eligible", "free"),
            expected_free=True,
        ),
    ]

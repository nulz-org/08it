"""MFM1 scenario dataclasses, MFDP builders, and case constructors."""

from __future__ import annotations

from dataclasses import dataclass
import struct
import zlib

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    MFM1_CALLBACK_ENTRY,
    MFM1_CALLBACK_OFFSET,
    MFM1_CAN_RECEIVE_EVENT,
    MFM1_DESCRIPTOR_SLOT_0,
    MFM1_DESCRIPTOR_SLOT_1,
    MFM1_EVENT_ENTRY,
    MFM1_EVENT_OFFSET,
    MFM1_MAX_FRAMES,
    MFM1_TARGET_APP_SHA256,
    MODULE_BASE,
    OLD_MODULE_BASE,
    STAGE1_ABI_VERSION,
    STAGE1_SERVICE_ABI_CRC,
    STAGE1_SERVICE_TABLE,
)
from tools._qemu_sh4_execution.coverage import QemuExecutionError, u32


@dataclass(frozen=True)
class MfdDescriptor:
    target: int
    start_byte: int
    start_bit: int
    bit_length: int
    flags: int
    minimum_dlc: int
    timeout_ms: int
    scale: float
    offset: float
    valid_minimum: float
    valid_maximum: float


@dataclass(frozen=True)
class MfdFrame:
    can_id: int
    descriptors: tuple[MfdDescriptor, ...]


@dataclass
class Mfm1Case:
    scenario_id: str
    contract: str
    entry: int = MFM1_EVENT_ENTRY
    event: int = 0
    active_generation: int = 0
    prepared: bool = False
    activated: bool = False
    initialized: bool = False
    active_module: bool = True
    active_event_matches: bool = True
    stage1_pending: bool = False
    event_service: int = STAGE1_SERVICE_TABLE
    event_control: int = CONTROL_BASE
    event_arg5: int = 0xA5A5A5A5
    event_arg6: int = 0x5A5A5A5A
    descriptor_address: int = MFM1_DESCRIPTOR_SLOT_0
    replacement_address: int = MFM1_DESCRIPTOR_SLOT_1
    replacement_descriptor: bytes | None = None
    staging_address: int = 0
    pending_address: int = 0
    descriptor_generation: int = 0
    descriptor: bytes = b""
    file_data: bytes = b""
    open_result: int = 7
    read_results: tuple[int, ...] = ()
    allow_read_beyond_request: bool = False
    close_result: int = 0
    eligibility_results: tuple[int, ...] = ()
    tick: int = 100
    callback_generation: int = 1
    callback_can_id: int = 0x666
    callback_event: int = MFM1_CAN_RECEIVE_EVENT
    callback_arg7: int = 0x55667788
    can_read_result: int = 8
    can_payload: bytes = bytes((0, 70, 100, 0, 0, 0, 0, 0))
    handles: tuple[int, ...] = (11,)
    module_can_ids: tuple[int, ...] = (0x666,)
    seed_mailbox: bool = False
    mailbox_generation: int = 1
    mailbox_consumed: int = 0
    mailbox_tick: int = 90
    mailbox_dlc: int = 8
    mailbox_payload: bytes = bytes((0, 70, 100, 0, 0, 0, 0, 0))
    seed_hmi: bool = False
    shadow_flags: int = 0
    force_initialize_failure: bool = False
    force_disable_routes_failure: bool = False
    force_validation_maximum: bool = False
    force_console_validation_minimum: bool = False
    force_console_validation_maximum: bool = False
    force_console_validation_layout: bool = False
    mutate_mailbox_during_copy: bool = False
    console_candidate: int = 0
    malloc_result: int = OLD_MODULE_BASE
    cache_sync_result: int = 0
    candidate_prepare_result: int = 0
    candidate_module: bytes | None = None
    direct_candidate_prepare: bool = False
    direct_state_magic: bool = True
    direct_active_frame_count: int | None = None
    direct_active_descriptor_count: int | None = None
    callback_inflight: int = 0
    callback_blocked: bool = False
    mutate_active_after_candidate_prepare: bool = False
    mutate_active_event_after_candidate_prepare: bool = False
    mutate_stage1_pending_after_candidate_prepare: bool = False
    mutate_descriptor_pending_after_candidate_prepare: bool = False
    mutate_candidate_owner_after_candidate_prepare: bool = False
    mutate_callback_blocked_after_candidate_prepare: bool = False
    expected_return: int | None = None
    expected_state: tuple[tuple[int, int], ...] = ()
    expected_control: tuple[tuple[int, int], ...] = ()
    expected_candidate_state: tuple[tuple[int, int], ...] = ()
    expected_hmi: tuple[tuple[int, int, int], ...] = ()
    expected_calls: tuple[str, ...] | None = None
    expected_free_addresses: tuple[int, ...] | None = None
    expected_malloc_calls: int | None = None
    expected_cache_calls: int | None = None
    expected_candidate_prepare_calls: int | None = None
    expected_crc_calls: int | None = None
    expected_prepare_success: bool | None = None
    expected_mailbox_generation: int | None = None
    expected_mailbox_slot: int | None = None


def write_u16(target: bytearray, offset: int, value: int) -> None:
    target[offset : offset + 2] = (value & 0xFFFF).to_bytes(2, "little")


def write_u32(target: bytearray, offset: int, value: int) -> None:
    target[offset : offset + 4] = u32(value).to_bytes(4, "little")


def float32_bits(value: float) -> int:
    return int.from_bytes(struct.pack("<f", value), "little")


def build_mfdp(*frames: MfdFrame) -> bytes:
    descriptor_count = sum(len(frame.descriptors) for frame in frames)
    descriptor_offset = 0x60 + len(frames) * 8
    result = bytearray(descriptor_offset + descriptor_count * 28)
    result[0:4] = b"MFDP"
    write_u16(result, 0x04, 1)
    write_u16(result, 0x06, 0x60)
    write_u32(result, 0x08, len(result))
    write_u16(result, 0x0C, len(frames))
    write_u16(result, 0x0E, descriptor_count)
    write_u32(result, 0x10, 0x60)
    write_u32(result, 0x14, descriptor_offset)
    result[0x20:0x40] = bytes(range(0x80, 0xA0))
    result[0x40:0x60] = MFM1_TARGET_APP_SHA256

    first_descriptor = 0
    output_descriptor = descriptor_offset
    for frame_index, frame in enumerate(frames):
        frame_offset = 0x60 + frame_index * 8
        write_u16(result, frame_offset, frame.can_id)
        write_u16(result, frame_offset + 2, first_descriptor)
        write_u16(result, frame_offset + 4, len(frame.descriptors))
        minimum_dlc = min(descriptor.minimum_dlc for descriptor in frame.descriptors)
        maximum_dlc = max(descriptor.minimum_dlc for descriptor in frame.descriptors)
        result[frame_offset + 6] = minimum_dlc
        result[frame_offset + 7] = maximum_dlc
        for descriptor in frame.descriptors:
            result[output_descriptor] = descriptor.target
            result[output_descriptor + 1] = descriptor.start_byte
            result[output_descriptor + 2] = descriptor.start_bit
            result[output_descriptor + 3] = descriptor.bit_length
            write_u16(result, output_descriptor + 4, descriptor.flags)
            write_u16(result, output_descriptor + 6, descriptor.minimum_dlc)
            write_u32(result, output_descriptor + 8, descriptor.timeout_ms)
            write_u32(result, output_descriptor + 0x0C, float32_bits(descriptor.scale))
            write_u32(result, output_descriptor + 0x10, float32_bits(descriptor.offset))
            write_u32(
                result,
                output_descriptor + 0x14,
                float32_bits(descriptor.valid_minimum),
            )
            write_u32(
                result,
                output_descriptor + 0x18,
                float32_bits(descriptor.valid_maximum),
            )
            output_descriptor += 28
        first_descriptor += len(frame.descriptors)
    refresh_mfdp_crc(result)
    return bytes(result)


def default_mfdp() -> bytes:
    coolant = MfdDescriptor(3, 1, 0, 8, 0x8C, 2, 500, 1.0, -50.0, -50.0, 205.0)
    torque = MfdDescriptor(11, 2, 0, 8, 0x5C, 3, 500, 0.5, 0.0, 0.0, 100.0)
    return build_mfdp(MfdFrame(0x666, (coolant, torque)))


def target_mfdp(source: bytes) -> bytes:
    result = bytearray(source)
    frame_count = int.from_bytes(result[0x0C:0x0E], "little")
    descriptor_count = int.from_bytes(result[0x0E:0x10], "little")
    descriptor_offset = 0x60 + frame_count * 8
    for index in range(descriptor_count):
        offset = descriptor_offset + index * 28 + 8
        timeout = int.from_bytes(result[offset : offset + 4], "little")
        write_u32(result, offset, (timeout + 9) // 10)
    return bytes(result)


def refresh_mfdp_crc(target: bytearray) -> None:
    write_u32(target, 0x18, zlib.crc32(target[0x60:]) & 0xFFFFFFFF)


def changed_mfdp_u16(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u16(result, offset, value)
    return bytes(result)


def changed_mfdp_u32(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u32(result, offset, value)
    return bytes(result)


def mfdp_can_ids(source: bytes) -> tuple[int, ...]:
    frame_count = int.from_bytes(source[0x0C:0x0E], "little")
    return tuple(
        int.from_bytes(source[0x60 + index * 8 : 0x62 + index * 8], "little")
        for index in range(frame_count)
    )


def build_mfm1_direct_image(module: bytes, can_ids: tuple[int, ...]) -> bytes:
    if len(can_ids) < 1 or len(can_ids) > 2:
        raise QemuExecutionError(
            "the exact MFM1 code offset 0x44 supports one or two fixture CAN IDs"
        )
    result = bytearray(module)
    result[:MFM1_EVENT_OFFSET] = bytes(MFM1_EVENT_OFFSET)
    result[0:4] = b"MFM1"
    write_u16(result, 0x04, 1)
    write_u16(result, 0x06, 0x40)
    write_u32(result, 0x1C, MFM1_EVENT_OFFSET)
    write_u32(result, 0x20, MFM1_CALLBACK_OFFSET)
    write_u32(result, 0x24, 0x40)
    write_u16(result, 0x2C, len(can_ids))
    for index, can_id in enumerate(can_ids):
        write_u16(result, 0x40 + index * 2, can_id)
    return bytes(result)


def build_mfm1_candidate(code: bytes, can_ids: tuple[int, ...]) -> bytes:
    if not can_ids or len(can_ids) > MFM1_MAX_FRAMES:
        raise QemuExecutionError(f"invalid candidate MFM1 CAN count {len(can_ids)}")
    code_offset = (0x40 + len(can_ids) * 2 + 3) & ~3
    result = bytearray(code_offset + len(code))
    result[0:4] = b"MFM1"
    write_u16(result, 0x04, 1)
    write_u16(result, 0x06, 0x40)
    write_u32(result, 0x08, len(result))
    write_u32(result, 0x10, STAGE1_ABI_VERSION)
    write_u32(result, 0x14, STAGE1_SERVICE_ABI_CRC)
    write_u32(result, 0x1C, code_offset)
    write_u32(result, 0x20, code_offset + 0x1B4)
    write_u32(result, 0x24, 0x40)
    write_u16(result, 0x2C, len(can_ids))
    write_u32(result, 0x30, 0x12345678)
    for index, can_id in enumerate(can_ids):
        write_u16(result, 0x40 + index * 2, can_id)
    result[code_offset:] = code
    refresh_mfm1_candidate_crcs(result)
    return bytes(result)


def refresh_mfm1_candidate_crcs(module: bytearray) -> None:
    can_count = int.from_bytes(module[0x2C:0x2E], "little")
    can_end = 0x40 + can_count * 2
    write_u32(module, 0x28, zlib.crc32(module[0x40:can_end]) & 0xFFFFFFFF)
    write_u32(module, 0x0C, zlib.crc32(module[0x40:]) & 0xFFFFFFFF)


def prepared_mfm1_case(scenario_id: str, contract: str) -> Mfm1Case:
    return Mfm1Case(
        scenario_id,
        contract,
        prepared=True,
        descriptor=target_mfdp(default_mfdp()),
    )


def prepare_mfm1_case(
    scenario_id: str,
    data: bytes,
    contract: str,
    *,
    success: bool = False,
    expected_crc_calls: int | None = None,
) -> Mfm1Case:
    return Mfm1Case(
        scenario_id,
        contract,
        event=0,
        file_data=data,
        eligibility_results=(0, 0),
        module_can_ids=(0x666,),
        expected_return=0 if success else -1,
        expected_prepare_success=success,
        expected_crc_calls=expected_crc_calls,
    )


def callback_mfm1_case(scenario_id: str, contract: str) -> Mfm1Case:
    case = prepared_mfm1_case(scenario_id, contract)
    case.entry = MFM1_CALLBACK_ENTRY
    case.activated = True
    case.initialized = True
    return case


def worker_mfm1_case(scenario_id: str, descriptor: bytes, contract: str) -> Mfm1Case:
    case = prepared_mfm1_case(scenario_id, contract)
    case.event = 2
    case.activated = True
    case.initialized = True
    case.descriptor = target_mfdp(descriptor)
    case.expected_return = 0
    return case


def console_mfm1_case(scenario_id: str, event: int, contract: str) -> Mfm1Case:
    case = prepared_mfm1_case(scenario_id, contract)
    case.event = event
    case.activated = True
    case.initialized = True
    return case


def replacement_mfm1_case(
    scenario_id: str,
    event: int,
    active_address: int,
    replacement_address: int,
    contract: str,
) -> Mfm1Case:
    case = console_mfm1_case(scenario_id, event, contract)
    case.descriptor_address = active_address
    case.replacement_address = replacement_address
    case.replacement_descriptor = (
        default_mfdp() if event == 5 else target_mfdp(default_mfdp())
    )
    return case


def console_module_adopt_case(
    scenario_id: str,
    code: bytes,
    contract: str,
    *,
    can_ids: tuple[int, ...] = (0x666,),
) -> Mfm1Case:
    case = console_mfm1_case(scenario_id, 7, contract)
    case.module_can_ids = can_ids
    case.console_candidate = OLD_MODULE_BASE
    case.candidate_module = build_mfm1_candidate(code, can_ids)
    case.event_arg5 = len(case.candidate_module)
    return case


def direct_candidate_prepare_case(scenario_id: str, contract: str) -> Mfm1Case:
    case = Mfm1Case(
        scenario_id,
        contract,
        event=9,
        activated=True,
        initialized=True,
        console_candidate=MODULE_BASE,
        descriptor=target_mfdp(default_mfdp()),
        descriptor_address=MFM1_DESCRIPTOR_SLOT_0,
        event_arg5=MFM1_DESCRIPTOR_SLOT_0,
        direct_candidate_prepare=True,
    )
    case.event_arg6 = len(case.descriptor)
    return case


def changed_mfm1_candidate_u16(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u16(result, offset, value)
    return bytes(result)


def changed_mfm1_candidate_u32(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u32(result, offset, value)
    return bytes(result)

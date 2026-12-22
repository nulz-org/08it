"""MFM1 memory/state seeding and QEMU scenario executor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    MFM1_CALLBACK_ENTRY,
    MFM1_CALLBACK_SCENARIOS,
    MFM1_CONSOLE_VALIDATE_LAYOUT_COMPARE,
    MFM1_CONSOLE_VALIDATE_MAXIMUM_COMPARE,
    MFM1_CONSOLE_VALIDATE_MINIMUM_COMPARE,
    MFM1_DESCRIPTOR_PATH,
    MFM1_DESCRIPTOR_SLOT_1,
    MFM1_DISABLE_ROUTES_RESULT_TEST,
    MFM1_EVENT_OFFSET,
    MFM1_EVENT_SCENARIOS,
    MFM1_HANDLES,
    MFM1_HMI,
    MFM1_INITIALIZE_RESULT_TEST,
    MFM1_MAILBOX_SECOND_GENERATION_LOAD,
    MFM1_MAILBOXES,
    MFM1_PREPARE_TRANSPORT_SCENARIOS,
    MFM1_PREPARE_VALIDATION_SCENARIOS,
    MFM1_SHADOW,
    MFM1_SPECIAL_SEEDS,
    MFM1_STATE,
    MFM1_STATE_MAGIC,
    MFM1_VALIDATE_MAXIMUM_COMPARE,
    MODULE_BASE,
    MODULE_STATE_IN_CODE,
    MODULE_STATE_SIZE,
    OLD_MODULE_BASE,
    STACK_TOP,
    STAGE1_ENTRY,
    STAGE1_RUNTIME_END,
    STAGE1_SERVICE_TABLE,
    STAGE1_SERVICE_TEMPLATE,
)
from tools._qemu_sh4_execution.coverage import (
    QemuExecutionError,
    decode_u32_words,
    hex32,
    sha256_bytes,
    u32,
)
from tools._qemu_sh4_execution.gdb_remote import (
    require_registers_preserved,
    scenario_result,
    seed_registers,
)
from tools._qemu_sh4_execution.hooks import (
    AbiHooks,
    run_with_hooks,
    run_with_temporary_hooks,
)
from tools._qemu_sh4_execution.mfm1_models import (
    Mfm1Case,
    build_mfm1_direct_image,
    write_u32,
)
from tools._qemu_sh4_execution.mfm1_runtime_cases import build_mfm1_cases

if TYPE_CHECKING:
    from tools._qemu_sh4_execution.gdb_remote import GdbRemote


@dataclass(frozen=True)
class Mfm1StateSeed:
    address: int
    descriptor_address: int
    candidate_address: int
    include_pending: bool


def seed_mfm1_state(
    remote: GdbRemote,
    case: Mfm1Case,
    seed: Mfm1StateSeed,
) -> None:
    pending_size = (
        len(case.replacement_descriptor)
        if seed.include_pending
        and case.pending_address
        and case.replacement_descriptor is not None
        else 0
    )
    pending_frames = (
        int.from_bytes(case.replacement_descriptor[0x0C:0x0E], "little")
        if pending_size and case.replacement_descriptor is not None
        else 0
    )
    pending_descriptors = (
        int.from_bytes(case.replacement_descriptor[0x0E:0x10], "little")
        if pending_size and case.replacement_descriptor is not None
        else 0
    )
    frame_count = (
        case.direct_active_frame_count
        if case.direct_active_frame_count is not None
        else int.from_bytes(case.descriptor[0x0C:0x0E], "little")
    )
    descriptor_count = (
        case.direct_active_descriptor_count
        if case.direct_active_descriptor_count is not None
        else int.from_bytes(case.descriptor[0x0E:0x10], "little")
    )
    state_words = (
        MFM1_STATE_MAGIC if case.direct_state_magic else 0,
        seed.descriptor_address,
        len(case.descriptor),
        frame_count,
        descriptor_count,
        0,
        1 if case.activated else 0,
        1 if case.initialized else 0,
        case.pending_address if seed.include_pending else 0,
        pending_size,
        pending_frames,
        pending_descriptors,
        case.staging_address if seed.include_pending else 0,
        case.descriptor_generation if seed.include_pending else 0,
        seed.candidate_address,
    )
    remote.write_memory(
        seed.address,
        b"".join(u32(value).to_bytes(4, "little") for value in state_words),
    )


def _seed_mfm1_control_and_handles(
    remote: GdbRemote,
    stage1: bytes,
    module: bytes,
    case: Mfm1Case,
) -> None:
    remote.write_memory(CONTROL_BASE, bytes(STAGE1_RUNTIME_END - CONTROL_BASE))
    template_offset = STAGE1_SERVICE_TEMPLATE - STAGE1_ENTRY
    service_table = stage1[template_offset : template_offset + 0x60]
    if len(service_table) != 0x60:
        raise QemuExecutionError("exact stage-1 service template is truncated")
    remote.write_memory(STAGE1_SERVICE_TABLE, service_table)
    remote.write_memory(MFM1_HMI, bytes(23 * 12))
    remote.write_memory(STACK_TOP - 0x300, bytes((0xA5,)) * 0x600)

    remote.write_memory(
        CONTROL_BASE + 0x38,
        u32(case.active_generation).to_bytes(4, "little"),
    )
    active_base = OLD_MODULE_BASE if case.direct_candidate_prepare else MODULE_BASE
    active_event = active_base + MFM1_EVENT_OFFSET
    if case.direct_candidate_prepare:
        remote.write_memory(
            OLD_MODULE_BASE,
            build_mfm1_direct_image(module, case.module_can_ids),
        )
    if case.active_module:
        remote.write_memory(CONTROL_BASE + 0x10, active_base.to_bytes(4, "little"))
    if case.active_event_matches:
        remote.write_memory(CONTROL_BASE + 0x14, active_event.to_bytes(4, "little"))
    if case.stage1_pending:
        remote.write_memory(CONTROL_BASE + 0x1C, OLD_MODULE_BASE.to_bytes(4, "little"))
    remote.write_memory(
        CONTROL_BASE + 0x30,
        u32(case.callback_inflight).to_bytes(4, "little"),
    )
    remote.write_memory(
        CONTROL_BASE + 0x34,
        (1 if case.callback_blocked else 0).to_bytes(4, "little"),
    )
    for index, handle in enumerate(case.handles):
        remote.write_memory(MFM1_HANDLES + index * 4, u32(handle).to_bytes(4, "little"))


def seed_mfm1_case(
    remote: GdbRemote,
    stage1: bytes,
    module: bytes,
    case: Mfm1Case,
) -> None:
    remote.write_memory(MODULE_BASE, bytes(0x10000))
    remote.write_memory(OLD_MODULE_BASE, bytes(0x10000))
    remote.write_memory(
        MODULE_BASE, build_mfm1_direct_image(module, case.module_can_ids)
    )
    if case.candidate_module is not None:
        remote.write_memory(OLD_MODULE_BASE, case.candidate_module)
    _seed_mfm1_control_and_handles(remote, stage1, module, case)

    if case.prepared:
        if not case.descriptor:
            raise QemuExecutionError(
                f"{case.scenario_id}: prepared descriptor is empty"
            )
        remote.write_memory(case.descriptor_address, case.descriptor)
        if case.replacement_descriptor is not None:
            remote.write_memory(case.replacement_address, case.replacement_descriptor)
        seed_mfm1_state(
            remote,
            case,
            Mfm1StateSeed(
                address=MFM1_STATE,
                descriptor_address=case.descriptor_address,
                candidate_address=case.console_candidate,
                include_pending=True,
            ),
        )
    if case.direct_candidate_prepare:
        remote.write_memory(case.descriptor_address, case.descriptor)
        seed_mfm1_state(
            remote,
            case,
            Mfm1StateSeed(
                address=OLD_MODULE_BASE + MFM1_EVENT_OFFSET + MODULE_STATE_IN_CODE,
                descriptor_address=case.descriptor_address,
                candidate_address=case.console_candidate,
                include_pending=False,
            ),
        )
    if case.seed_mailbox:
        slot = case.mailbox_generation & 1
        address = MFM1_MAILBOXES + slot * 16
        payload = case.mailbox_payload[:8].ljust(8, b"\x00")
        remote.write_memory(address, payload)
        remote.write_memory(address + 8, u32(case.mailbox_tick).to_bytes(4, "little"))
        remote.write_memory(
            address + 12, u32(case.mailbox_dlc & 0xFF).to_bytes(4, "little")
        )
        remote.write_memory(
            MFM1_MAILBOXES + 0x20, u32(case.mailbox_generation).to_bytes(4, "little")
        )
        remote.write_memory(
            MFM1_MAILBOXES + 0x24, u32(case.mailbox_consumed).to_bytes(4, "little")
        )
    if case.seed_hmi:
        for target in (3, 11):
            address = MFM1_HMI + (target - 1) * 12
            remote.write_memory(
                address,
                (2).to_bytes(4, "little")
                + (0x12345678).to_bytes(4, "little")
                + bytes(4),
            )
    remote.write_memory(MFM1_SHADOW + 8, u32(case.shadow_flags).to_bytes(4, "little"))
    if case.entry != MFM1_CALLBACK_ENTRY:
        remote.write_memory(
            STACK_TOP,
            u32(case.event_arg5).to_bytes(4, "little")
            + u32(case.event_arg6).to_bytes(4, "little"),
        )


def _apply_candidate_prepare_mutations(
    callback_remote: GdbRemote, case: Mfm1Case
) -> None:
    if case.mutate_active_after_candidate_prepare:
        callback_remote.write_memory(CONTROL_BASE + 0x10, bytes(4))
    if case.mutate_active_event_after_candidate_prepare:
        callback_remote.write_memory(CONTROL_BASE + 0x14, bytes(4))
    if case.mutate_stage1_pending_after_candidate_prepare:
        callback_remote.write_memory(
            CONTROL_BASE + 0x1C, OLD_MODULE_BASE.to_bytes(4, "little")
        )
    if case.mutate_descriptor_pending_after_candidate_prepare:
        callback_remote.write_memory(
            MFM1_STATE + 0x20, MFM1_DESCRIPTOR_SLOT_1.to_bytes(4, "little")
        )
    if case.mutate_candidate_owner_after_candidate_prepare:
        callback_remote.write_memory(MFM1_STATE + 0x38, bytes(4))
    if case.mutate_callback_blocked_after_candidate_prepare:
        callback_remote.write_memory(CONTROL_BASE + 0x34, (1).to_bytes(4, "little"))


def _build_mfm1_hooks(case: Mfm1Case) -> tuple[AbiHooks, dict[int, tuple[str, int]]]:
    service_results: dict[str, int | list[int]] = {
        "raw_tick": case.tick,
        "can_read": case.can_read_result,
        "malloc": case.malloc_result,
        "cache_sync": case.cache_sync_result,
    }
    if case.eligibility_results:
        service_results["usb_eligible"] = list(case.eligibility_results)
    if case.open_result != 7:
        service_results["open"] = case.open_result
    if case.close_result != 0:
        service_results["close"] = case.close_result

    dynamic_event_entries: dict[int, tuple[str, int]] = {}
    dynamic_event_callbacks: dict[int, Any] = {}
    if case.candidate_module is not None:
        candidate_event_offset = int.from_bytes(
            case.candidate_module[0x1C:0x20], "little"
        )
        candidate_entry = OLD_MODULE_BASE + candidate_event_offset
        dynamic_event_entries[candidate_entry] = ("candidate", OLD_MODULE_BASE)
        service_results["candidate:9"] = case.candidate_prepare_result

        def candidate_prepare_callback(
            callback_remote: GdbRemote,
            registers: list[int],
            result: int,
        ) -> None:
            if registers[4] != 9:
                raise QemuExecutionError(
                    f"{case.scenario_id}: candidate event is {registers[4]}, expected 9"
                )
            stack_arguments = decode_u32_words(
                callback_remote.read_memory(registers[15], 8)
            )
            expected_stack = [case.descriptor_address, len(case.descriptor)]
            if stack_arguments != expected_stack:
                raise QemuExecutionError(
                    f"{case.scenario_id}: candidate stack arguments "
                    f"{stack_arguments!r} differ from {expected_stack!r}"
                )
            if result == 0:
                seed_mfm1_state(
                    callback_remote,
                    case,
                    Mfm1StateSeed(
                        address=(
                            OLD_MODULE_BASE
                            + candidate_event_offset
                            + MODULE_STATE_IN_CODE
                        ),
                        descriptor_address=case.descriptor_address,
                        candidate_address=0,
                        include_pending=False,
                    ),
                )
            _apply_candidate_prepare_mutations(callback_remote, case)

        dynamic_event_callbacks[candidate_entry] = candidate_prepare_callback

    read_results = (
        {MFM1_DESCRIPTOR_PATH: list(case.read_results)} if case.read_results else None
    )
    hooks = AbiHooks(
        {MFM1_DESCRIPTOR_PATH: case.file_data},
        can_payload=case.can_payload,
        service_results=service_results,
        read_results=read_results,
        allow_read_beyond_request=(
            {MFM1_DESCRIPTOR_PATH} if case.allow_read_beyond_request else None
        ),
        read_chunk_limits={MFM1_DESCRIPTOR_PATH: 128},
        can_copy_limit=8,
        dynamic_event_entries=dynamic_event_entries,
        dynamic_event_callbacks=dynamic_event_callbacks,
    )
    return hooks, dynamic_event_entries


def _build_mfm1_mutations(
    case: Mfm1Case,
) -> tuple[dict[int, tuple[int, int]], dict[int, tuple[int, int]]]:
    memory_mutations: dict[int, tuple[int, int]] = {}
    register_mutations: dict[int, tuple[int, int]] = {}
    if case.mutate_mailbox_during_copy:
        memory_mutations[MFM1_MAILBOX_SECOND_GENERATION_LOAD] = (
            MFM1_MAILBOXES + 0x20,
            2,
        )
    if case.force_initialize_failure:
        register_mutations[MFM1_INITIALIZE_RESULT_TEST] = (0, 1)
    if case.force_disable_routes_failure:
        register_mutations[MFM1_DISABLE_ROUTES_RESULT_TEST] = (0, 1)
    if case.force_validation_maximum:
        register_mutations[MFM1_VALIDATE_MAXIMUM_COMPARE] = (9, 709)
    if case.force_console_validation_minimum:
        register_mutations[MFM1_CONSOLE_VALIDATE_MINIMUM_COMPARE] = (9, 0x41)
    if case.force_console_validation_maximum:
        register_mutations[MFM1_CONSOLE_VALIDATE_MAXIMUM_COMPARE] = (9, 0x10000)
    if case.force_console_validation_layout:
        register_mutations[MFM1_CONSOLE_VALIDATE_LAYOUT_COMPARE] = (1, 0)
    return memory_mutations, register_mutations


def _verify_mfm1_state_and_hmi(
    remote: GdbRemote, case: Mfm1Case
) -> tuple[list[int], dict[str, str]]:
    state_words = decode_u32_words(remote.read_memory(MFM1_STATE, MODULE_STATE_SIZE))
    for offset, expected in case.expected_state:
        actual = state_words[offset // 4]
        if actual != u32(expected):
            raise QemuExecutionError(
                f"{case.scenario_id}: state +{offset:#x} is {actual:#x}, "
                f"expected {u32(expected):#x}"
            )
    for offset, expected in case.expected_control:
        actual = int.from_bytes(remote.read_memory(CONTROL_BASE + offset, 4), "little")
        if actual != u32(expected):
            raise QemuExecutionError(
                f"{case.scenario_id}: control +{offset:#x} is {actual:#x}, "
                f"expected {u32(expected):#x}"
            )
    if case.expected_prepare_success is not None:
        expected_magic = MFM1_STATE_MAGIC if case.expected_prepare_success else 0
        if state_words[0] != expected_magic:
            raise QemuExecutionError(
                f"{case.scenario_id}: prepared magic {state_words[0]:#x} "
                f"does not match {expected_magic:#x}"
            )

    hmi_observations: dict[str, str] = {}
    for target, offset, expected in case.expected_hmi:
        address = MFM1_HMI + (target - 1) * 12 + offset
        actual = int.from_bytes(remote.read_memory(address, 4), "little")
        if actual != u32(expected):
            raise QemuExecutionError(
                f"{case.scenario_id}: HMI target {target} +{offset:#x} is "
                f"{actual:#x}, expected {u32(expected):#x}"
            )
        hmi_observations[f"target_{target}_offset_{offset:#x}"] = hex32(actual)
    return state_words, hmi_observations


def _verify_mfm1_calls(
    case: Mfm1Case, hooks: AbiHooks
) -> tuple[list[str], int, tuple[int, ...]]:
    call_sequence = [str(call["service"]) for call in hooks.calls]
    if case.expected_calls is not None and call_sequence != list(case.expected_calls):
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not "
            f"match {case.expected_calls!r}"
        )
    crc_calls = sum(1 for call in call_sequence if call == "crc32")
    if case.expected_crc_calls is not None and crc_calls != case.expected_crc_calls:
        raise QemuExecutionError(
            f"{case.scenario_id}: CRC call count {crc_calls} does not match "
            f"{case.expected_crc_calls}"
        )
    free_addresses = tuple(
        int(call["address"], 16) for call in hooks.calls if call["service"] == "free"
    )
    if (
        case.expected_free_addresses is not None
        and free_addresses != case.expected_free_addresses
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: freed addresses {free_addresses!r} do not "
            f"match {case.expected_free_addresses!r}"
        )
    malloc_calls = sum(call == "malloc" for call in call_sequence)
    if (
        case.expected_malloc_calls is not None
        and malloc_calls != case.expected_malloc_calls
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: malloc call count {malloc_calls} does not "
            f"match {case.expected_malloc_calls}"
        )
    cache_calls = sum(call == "cache_sync" for call in call_sequence)
    if (
        case.expected_cache_calls is not None
        and cache_calls != case.expected_cache_calls
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: cache call count {cache_calls} does not "
            f"match {case.expected_cache_calls}"
        )
    candidate_prepare_calls = hooks.dynamic_events.count("candidate:9")
    if (
        case.expected_candidate_prepare_calls is not None
        and candidate_prepare_calls != case.expected_candidate_prepare_calls
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: candidate prepare count "
            f"{candidate_prepare_calls} does not match "
            f"{case.expected_candidate_prepare_calls}"
        )
    return call_sequence, crc_calls, free_addresses


def _verify_mfm1_mailbox(remote: GdbRemote, case: Mfm1Case) -> dict[str, Any] | None:
    if case.expected_mailbox_generation is None:
        return None
    generation = int.from_bytes(remote.read_memory(MFM1_MAILBOXES + 0x20, 4), "little")
    if generation != case.expected_mailbox_generation:
        raise QemuExecutionError(
            f"{case.scenario_id}: mailbox generation {generation} does not "
            f"match {case.expected_mailbox_generation}"
        )
    mailbox: dict[str, Any] = {"generation": generation}
    if case.expected_mailbox_slot is not None:
        slot = case.expected_mailbox_slot
        slot_data = remote.read_memory(MFM1_MAILBOXES + slot * 16, 16)
        dlc = int.from_bytes(slot_data[12:16], "little") & 0xFF
        if dlc != case.can_read_result:
            raise QemuExecutionError(
                f"{case.scenario_id}: mailbox DLC {dlc} does not match "
                f"{case.can_read_result}"
            )
        if slot_data[:dlc] != case.can_payload[:dlc]:
            raise QemuExecutionError(f"{case.scenario_id}: mailbox payload differs")
        tick = int.from_bytes(slot_data[8:12], "little")
        if tick != u32(case.tick):
            raise QemuExecutionError(
                f"{case.scenario_id}: mailbox tick {tick:#x} does not "
                f"match {u32(case.tick):#x}"
            )
        mailbox.update(
            {
                "slot": slot,
                "payload": slot_data[:dlc].hex(),
                "dlc": dlc,
                "tick": hex32(tick),
            }
        )
    return mailbox


def _mfm1_scenario_group(scenario_id: str) -> str:
    if scenario_id in MFM1_EVENT_SCENARIOS:
        return "event"
    if scenario_id in MFM1_PREPARE_TRANSPORT_SCENARIOS:
        return "prepare_transport"
    if scenario_id in MFM1_PREPARE_VALIDATION_SCENARIOS:
        return "prepare_validation"
    if scenario_id in MFM1_CALLBACK_SCENARIOS:
        return "callback"
    return "worker"


def _execute_mfm1_case(
    remote: GdbRemote,
    stage1: bytes,
    module: bytes,
    case: Mfm1Case,
    code_state_offset: int,
) -> dict[str, Any]:
    seed_mfm1_case(remote, stage1, module, case)
    hooks, dynamic_event_entries = _build_mfm1_hooks(case)

    if case.entry == MFM1_CALLBACK_ENTRY:
        seed_registers(
            remote,
            pc=case.entry,
            arguments={
                1: STAGE1_SERVICE_TABLE,
                2: CONTROL_BASE,
                4: case.callback_generation,
                5: case.callback_can_id,
                6: case.callback_event,
                7: case.callback_arg7,
            },
            r0=MODULE_BASE,
            special_seeds=MFM1_SPECIAL_SEEDS,
        )
    else:
        seed_registers(
            remote,
            pc=case.entry,
            arguments={
                4: case.event,
                5: MODULE_BASE,
                6: case.event_service,
                7: case.event_control,
            },
            special_seeds=MFM1_SPECIAL_SEEDS,
        )

    memory_mutations, register_mutations = _build_mfm1_mutations(case)
    if memory_mutations or register_mutations or dynamic_event_entries:
        stop, registers, mutations = run_with_temporary_hooks(
            remote,
            hooks,
            case.scenario_id,
            memory_mutations=memory_mutations,
            register_mutations=register_mutations,
        )
    else:
        stop, registers = run_with_hooks(remote, hooks, case.scenario_id)
        mutations = []

    require_registers_preserved(
        registers,
        special=True,
        scenario=case.scenario_id,
        special_seeds=MFM1_SPECIAL_SEEDS,
    )
    if case.expected_return is not None and registers[0] != u32(case.expected_return):
        raise QemuExecutionError(
            f"{case.scenario_id}: return {registers[0]:#x} does not match "
            f"{u32(case.expected_return):#x}"
        )

    state_words, hmi_observations = _verify_mfm1_state_and_hmi(remote, case)
    call_sequence, crc_calls, free_addresses = _verify_mfm1_calls(case, hooks)
    mailbox = _verify_mfm1_mailbox(remote, case)

    executed_module = remote.read_memory(MODULE_BASE, len(module))
    if (
        executed_module[MFM1_EVENT_OFFSET:code_state_offset]
        != module[MFM1_EVENT_OFFSET:code_state_offset]
        or executed_module[code_state_offset + MODULE_STATE_SIZE :]
        != module[code_state_offset + MODULE_STATE_SIZE :]
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: exact MFM1 code or immutable data changed"
        )
    lower_guard = remote.read_memory(STACK_TOP - 0x300, 0x200)
    upper_guard = remote.read_memory(STACK_TOP, 0x300)
    expected_upper_guard = bytearray(bytes((0xA5,)) * 0x300)
    if case.entry != MFM1_CALLBACK_ENTRY:
        write_u32(expected_upper_guard, 0, case.event_arg5)
        write_u32(expected_upper_guard, 4, case.event_arg6)
    if lower_guard != bytes((0xA5,)) * 0x200 or upper_guard != bytes(
        expected_upper_guard
    ):
        raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

    details: dict[str, Any] = {
        "ghidra_scenario": case.scenario_id,
        "group": _mfm1_scenario_group(case.scenario_id),
        "call_sequence": call_sequence,
        "crc_call_count": crc_calls,
        "state_words": [hex32(value) for value in state_words],
        "module_can_ids": [f"0x{can_id:03x}" for can_id in case.module_can_ids],
        "mutations": [hex32(address) for address in mutations],
        "dynamic_events": hooks.dynamic_events,
        "freed_addresses": [hex32(address) for address in free_addresses],
    }
    if case.file_data:
        details["descriptor_fixture"] = {
            "size_bytes": len(case.file_data),
            "sha256": sha256_bytes(case.file_data),
        }
    if hmi_observations:
        details["hmi"] = hmi_observations
    if mailbox is not None:
        details["mailbox"] = mailbox
    return scenario_result(
        f"mfm1:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "the exact 5120-byte position-independent MFM1 code executes in QEMU",
            "APP service hooks preserve their reviewed ABI and clobber caller-saved registers",
            "callee-saved and special registers, SP, PR, and stack guards are preserved",
        ],
        **details,
    )


def execute_mfm1_cases(
    remote: GdbRemote,
    stage1: bytes,
    module: bytes,
) -> list[dict[str, Any]]:
    cases = build_mfm1_cases(module[MFM1_EVENT_OFFSET:])
    code_state_offset = MFM1_STATE - MODULE_BASE
    return [
        _execute_mfm1_case(remote, stage1, module, case, code_state_offset)
        for case in cases
    ]

"""Stage-1 runtime seeding and initial/validation/USB-commit QEMU executors."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    MODULE_BASE,
    REGISTER_PC,
    RETURN_SENTINEL,
    STACK_TOP,
    STAGE1_ABI_VERSION,
    STAGE1_ALLOCATION_SIZE,
    STAGE1_ENTRY,
    STAGE1_HANDLES,
    STAGE1_INITIAL_TRANSPORT_SCENARIOS,
    STAGE1_INITIALIZE_OBSERVER,
    STAGE1_RUNTIME_END,
    STAGE1_SERVICE_TEMPLATE,
    STAGE1_USB_COMMIT_SCENARIOS,
    STAGE1_VALIDATION_SCENARIOS,
)
from tools._qemu_sh4_execution.coverage import (
    QemuExecutionError,
    decode_u32_words,
    hex32,
    sha256_bytes,
)
from tools._qemu_sh4_execution.gdb_remote import (
    require_registers_preserved,
    scenario_result,
    seed_registers,
)
from tools._qemu_sh4_execution.hooks import AbiHooks, run_with_temporary_hooks
from tools._qemu_sh4_execution.stage1_lifecycle_cases import (
    Stage1DynamicModule,
    Stage1UsbCommitCase,
    build_stage1_usb_commit_cases,
)
from tools._qemu_sh4_execution.stage1_validation_cases import (
    Stage1InitialCase,
    Stage1ValidationCase,
    build_stage1_initial_cases,
    build_stage1_validation_cases,
)

if TYPE_CHECKING:
    from tools._qemu_sh4_execution.gdb_remote import GdbRemote


@dataclass(frozen=True)
class Stage1RuntimeSeed:
    registered_count: int = 0
    registered_ids: tuple[int, ...] = ()
    registration_locked: int = 0
    registration_started: int = 0
    handles: tuple[int, ...] = ()
    callback_inflight: int = 0
    callback_blocked: int = 0
    active_generation: int = 0
    pending_generation: int = 0
    active_dynamic: Stage1DynamicModule | None = None
    pending_dynamic: Stage1DynamicModule | None = None


def seed_stage1_runtime(
    remote: GdbRemote,
    stage1: bytes,
    case: Stage1InitialCase,
    seed: Stage1RuntimeSeed | None = None,
) -> None:
    state = Stage1RuntimeSeed() if seed is None else seed
    fill = 0xA5 if case.seed_runtime_nonzero else 0
    runtime = bytearray([fill]) * (STAGE1_RUNTIME_END - CONTROL_BASE)
    runtime[0x00:0x04] = (0x3144464D).to_bytes(4, "little")
    runtime[0x04:0x08] = case.initial_abi.to_bytes(4, "little")
    runtime[0x08:0x0C] = (1).to_bytes(4, "little")
    runtime[0x0C:0x10] = STAGE1_ENTRY.to_bytes(4, "little")
    if case.copy_service_table:
        template_offset = STAGE1_SERVICE_TEMPLATE - STAGE1_ENTRY
        runtime[0x50:0xB0] = stage1[template_offset : template_offset + 0x60]
    if state.active_dynamic is not None:
        runtime[0x10:0x14] = state.active_dynamic.base.to_bytes(4, "little")
        runtime[0x14:0x18] = state.active_dynamic.event_entry.to_bytes(4, "little")
        runtime[0x18:0x1C] = state.active_dynamic.callback_entry.to_bytes(4, "little")
    if state.pending_dynamic is not None:
        runtime[0x1C:0x20] = state.pending_dynamic.base.to_bytes(4, "little")
        runtime[0x20:0x24] = state.pending_dynamic.event_entry.to_bytes(4, "little")
        runtime[0x24:0x28] = state.pending_dynamic.callback_entry.to_bytes(4, "little")
    elif case.pending_module is not None:
        event_offset = int.from_bytes(case.pending_module[0x1C:0x20], "little")
        callback_offset = int.from_bytes(case.pending_module[0x20:0x24], "little")
        runtime[0x1C:0x20] = MODULE_BASE.to_bytes(4, "little")
        runtime[0x20:0x24] = (MODULE_BASE + event_offset).to_bytes(4, "little")
        pending_callback = 0 if callback_offset == 0 else MODULE_BASE + callback_offset
        runtime[0x24:0x28] = pending_callback.to_bytes(4, "little")
    runtime[0x30:0x34] = state.callback_inflight.to_bytes(4, "little")
    runtime[0x34:0x38] = state.callback_blocked.to_bytes(4, "little")
    runtime[0x38:0x3C] = state.active_generation.to_bytes(4, "little")
    runtime[0x3C:0x40] = state.pending_generation.to_bytes(4, "little")
    runtime[0x4C:0x50] = state.registered_count.to_bytes(4, "little")
    for index, can_id in enumerate(state.registered_ids):
        offset = 0xB0 + index * 2
        runtime[offset : offset + 2] = can_id.to_bytes(2, "little")
    runtime[0xD4:0xD8] = state.registration_locked.to_bytes(4, "little")
    runtime[0xD8:0xDC] = state.registration_started.to_bytes(4, "little")
    handles_offset = STAGE1_HANDLES - CONTROL_BASE
    for index, handle in enumerate(state.handles):
        offset = handles_offset + index * 4
        runtime[offset : offset + 4] = handle.to_bytes(4, "little")
    remote.write_memory(CONTROL_BASE, bytes(runtime))


def check_stage1_stack_guards(remote: GdbRemote, scenario_id: str) -> None:
    lower_guard = remote.read_memory(STACK_TOP - 0x100, 0xA0)
    upper_guard = remote.read_memory(STACK_TOP, 0x80)
    if lower_guard != bytes([0xA5]) * 0xA0 or upper_guard != bytes([0xA5]) * 0x80:
        raise QemuExecutionError(f"{scenario_id}: stack guard changed")


def _run_stage1_initial_loop(
    remote: GdbRemote,
    case: Stage1InitialCase,
    hooks: AbiHooks,
) -> tuple[str, list[int]]:
    observer_breakpoint = False
    if case.observer_publishes:
        remote.insert_breakpoint(STAGE1_INITIALIZE_OBSERVER)
        observer_breakpoint = True
    try:
        for _ in range(10000):
            stop = remote.continue_execution()
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                return stop, registers
            if pc == STAGE1_INITIALIZE_OBSERVER and observer_breakpoint:
                remote.write_memory(
                    CONTROL_BASE + 4,
                    STAGE1_ABI_VERSION.to_bytes(4, "little"),
                )
                remote.remove_breakpoint(pc)
                observer_breakpoint = False
                continue
            hooks.dispatch(remote, registers)
        raise QemuExecutionError(f"{case.scenario_id}: hook limit exceeded")
    finally:
        if observer_breakpoint:
            remote.remove_breakpoint(STAGE1_INITIALIZE_OBSERVER)


def _verify_stage1_winner_runtime(
    remote: GdbRemote,
    stage1: bytes,
    scenario_id: str,
    control_words: list[int],
) -> None:
    if control_words[1] != STAGE1_ABI_VERSION:
        raise QemuExecutionError(f"{scenario_id}: ABI was not published")
    runtime = remote.read_memory(
        CONTROL_BASE + 0x10,
        STAGE1_RUNTIME_END - CONTROL_BASE - 0x10,
    )
    expected_runtime = bytearray(len(runtime))
    template_offset = STAGE1_SERVICE_TEMPLATE - STAGE1_ENTRY
    expected_runtime[0x40:0xA0] = stage1[template_offset : template_offset + 0x60]
    if runtime != expected_runtime:
        raise QemuExecutionError(
            f"{scenario_id}: runtime clear or service copy differs"
        )


def _verify_stage1_initial_control(
    remote: GdbRemote,
    stage1: bytes,
    case: Stage1InitialCase,
    registers: list[int],
    control_words: list[int],
) -> None:
    if case.scenario_id == "initialize-winner-and-invalid-event":
        _verify_stage1_winner_runtime(remote, stage1, case.scenario_id, control_words)
    elif case.scenario_id == "initialize-observer-busy":
        if control_words[1] != 0x80 or registers[0] != 0xFFFFFFFF:
            raise QemuExecutionError(f"{case.scenario_id}: observer did not fail busy")
    elif case.scenario_id == "initialize-observer-completed":
        if control_words[1] != STAGE1_ABI_VERSION:
            raise QemuExecutionError(
                f"{case.scenario_id}: observer did not see publication"
            )
    elif case.scenario_id == "usb-pending-busy":
        if control_words[7] != MODULE_BASE:
            raise QemuExecutionError(f"{case.scenario_id}: pending module changed")
    elif control_words[7] != 0:
        raise QemuExecutionError(
            f"{case.scenario_id}: unexpected pending base {control_words[7]:#x}"
        )


def _build_stage1_initial_hooks(case: Stage1InitialCase) -> AbiHooks:
    files = {} if case.file_data is None else {"/x/MFDM": case.file_data}
    service_results: dict[str, int | list[int]] = {}
    if case.eligibility_results:
        service_results["usb_eligible"] = list(case.eligibility_results)
    if case.malloc_result != MODULE_BASE:
        service_results["malloc"] = case.malloc_result
    if case.open_result != 7:
        service_results["open"] = case.open_result
    if case.close_result:
        service_results["close"] = case.close_result
    return AbiHooks(
        files,
        service_results=service_results,
        read_results=(
            {"/x/MFDM": list(case.read_results)} if case.read_results else None
        ),
        allow_read_beyond_request=(
            {"/x/MFDM"} if case.allow_read_beyond_request else None
        ),
    )


def _execute_stage1_initial_case(
    remote: GdbRemote, stage1: bytes, case: Stage1InitialCase
) -> dict[str, Any]:
    remote.write_memory(STAGE1_ENTRY, stage1)
    seed_stage1_runtime(remote, stage1, case)
    remote.write_memory(MODULE_BASE, bytes(STAGE1_ALLOCATION_SIZE))
    if case.pending_module is not None:
        remote.write_memory(MODULE_BASE, case.pending_module)
    remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

    hooks = _build_stage1_initial_hooks(case)
    seed_registers(
        remote,
        pc=STAGE1_ENTRY,
        arguments={4: case.event, 5: CONTROL_BASE},
    )

    stop, registers = _run_stage1_initial_loop(remote, case, hooks)
    hooks.require_scripts_consumed(case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)
    call_sequence = [call["service"] for call in hooks.calls]
    if call_sequence != list(case.expected_calls):
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not match "
            f"{case.expected_calls!r}"
        )

    control_words = decode_u32_words(remote.read_memory(CONTROL_BASE, 0x50))
    _verify_stage1_initial_control(remote, stage1, case, registers, control_words)

    free_calls = [call for call in hooks.calls if call["service"] == "free"]
    if case.expected_free:
        if len(free_calls) != 1 or free_calls[0]["address"] != hex32(MODULE_BASE):
            raise QemuExecutionError(
                f"{case.scenario_id}: candidate allocation was not freed once"
            )
    elif free_calls:
        raise QemuExecutionError(f"{case.scenario_id}: unexpected free call")

    check_stage1_stack_guards(remote, case.scenario_id)

    details: dict[str, Any] = {
        "ghidra_scenario": case.scenario_id,
        "call_sequence": call_sequence,
        "control": {
            "abi": hex32(control_words[1]),
            "active_base": hex32(control_words[4]),
            "pending_base": hex32(control_words[7]),
        },
    }
    if case.file_data is not None:
        details["file"] = {
            "size_bytes": len(case.file_data),
            "sha256": sha256_bytes(case.file_data),
        }
    if case.observer_publishes:
        details["fixture_injection"] = (
            "publish ABI 0x00010000 at the observer's second-load boundary"
        )
    return scenario_result(
        f"stage1:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "the exact stage-1 bytes preserve callee-saved registers and stack guards",
            "caller-saved registers are clobbered at every exercised APP service",
            "the control state and exact ABI call sequence match the contract",
        ],
        **details,
    )


def execute_stage1_initial_cases(
    remote: GdbRemote, stage1: bytes
) -> list[dict[str, Any]]:
    cases = build_stage1_initial_cases()
    if tuple(case.scenario_id for case in cases) != STAGE1_INITIAL_TRANSPORT_SCENARIOS:
        raise QemuExecutionError(
            "initial stage-1 scenario inventory differs from Ghidra"
        )
    return [_execute_stage1_initial_case(remote, stage1, case) for case in cases]


def _execute_stage1_validation_case(
    remote: GdbRemote,
    stage1: bytes,
    seed_case: Stage1InitialCase,
    case: Stage1ValidationCase,
) -> dict[str, Any]:
    transport_calls = (
        "usb_eligible",
        "malloc",
        "open",
        "read",
        "read",
        "close",
        "usb_eligible",
    )
    remote.write_memory(STAGE1_ENTRY, stage1)
    seed_stage1_runtime(
        remote,
        stage1,
        seed_case,
        Stage1RuntimeSeed(
            registered_count=case.registered_count,
            registered_ids=case.registered_ids,
            registration_locked=case.registration_locked,
        ),
    )
    remote.write_memory(MODULE_BASE, bytes(STAGE1_ALLOCATION_SIZE))
    remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

    hooks = AbiHooks(
        {"/x/MFDM": case.file_data},
        service_results={"usb_eligible": [0, 0]},
        read_results={"/x/MFDM": [len(case.file_data), 0]},
    )
    seed_registers(
        remote,
        pc=STAGE1_ENTRY,
        arguments={4: 1, 5: CONTROL_BASE},
    )

    event_offset = int.from_bytes(case.file_data[0x1C:0x20], "little")
    candidate_entry: int | None = None
    if (
        event_offset != 0
        and event_offset & 1 == 0
        and event_offset + 2 <= STAGE1_ALLOCATION_SIZE
    ):
        candidate_entry = MODULE_BASE + event_offset
        remote.insert_breakpoint(candidate_entry)
    try:
        for _ in range(10000):
            stop = remote.continue_execution()
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                break
            if candidate_entry is not None and pc == candidate_entry:
                raise QemuExecutionError(
                    f"{case.scenario_id}: invalid module entered dynamic code"
                )
            hooks.dispatch(remote, registers)
        else:
            raise QemuExecutionError(f"{case.scenario_id}: hook limit exceeded")
    finally:
        if candidate_entry is not None:
            remote.remove_breakpoint(candidate_entry)

    hooks.require_scripts_consumed(case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)
    call_sequence = [call["service"] for call in hooks.calls]
    expected_calls = [
        *transport_calls,
        *("crc32" for _ in range(case.expected_crc_calls)),
        "free",
    ]
    if call_sequence != expected_calls:
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not "
            f"match {expected_calls!r}"
        )

    control_words = decode_u32_words(remote.read_memory(CONTROL_BASE, 0x50))
    if control_words[4:10] != [0, 0, 0, 0, 0, 0]:
        raise QemuExecutionError(
            f"{case.scenario_id}: rejected candidate changed module state "
            f"{control_words[4:10]!r}"
        )
    observed_count = control_words[19]
    observed_lock = int.from_bytes(remote.read_memory(CONTROL_BASE + 0xD4, 4), "little")
    observed_ids = tuple(
        int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xB0 + index * 2, 2),
            "little",
        )
        for index in range(len(case.registered_ids))
    )
    if (
        observed_count != case.registered_count
        or observed_lock != case.registration_locked
        or observed_ids != case.registered_ids
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: registration state changed from "
            f"count={case.registered_count}, lock={case.registration_locked}, "
            f"ids={case.registered_ids!r} to count={observed_count}, "
            f"lock={observed_lock}, ids={observed_ids!r}"
        )

    free_calls = [call for call in hooks.calls if call["service"] == "free"]
    if len(free_calls) != 1 or free_calls[0]["address"] != hex32(MODULE_BASE):
        raise QemuExecutionError(
            f"{case.scenario_id}: candidate allocation was not freed once"
        )
    check_stage1_stack_guards(remote, case.scenario_id)

    return scenario_result(
        f"stage1:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "the invalid candidate is freed exactly once and is not published",
            "the candidate event entry is never executed",
            "the locked registration state remains unchanged",
            "the exact stage-1 bytes preserve callee-saved registers and stack guards",
            "caller-saved registers are clobbered at every exercised APP service",
            "the exact ABI call sequence and CRC boundary match the contract",
        ],
        ghidra_scenario=case.scenario_id,
        file={
            "size_bytes": len(case.file_data),
            "sha256": sha256_bytes(case.file_data),
        },
        call_sequence=call_sequence,
        crc_call_count=case.expected_crc_calls,
        control={
            "active_base": hex32(control_words[4]),
            "pending_base": hex32(control_words[7]),
            "registered_count": observed_count,
            "registration_locked": observed_lock,
            "registered_ids": [f"0x{can_id:03x}" for can_id in observed_ids],
        },
    )


def execute_stage1_validation_cases(
    remote: GdbRemote, stage1: bytes
) -> list[dict[str, Any]]:
    cases = build_stage1_validation_cases()
    if tuple(case.scenario_id for case in cases) != STAGE1_VALIDATION_SCENARIOS:
        raise QemuExecutionError(
            "validation stage-1 scenario inventory differs from Ghidra"
        )
    seed_case = Stage1InitialCase(
        "validation-seed",
        1,
        "seed the initialized stage-1 runtime for validation scenarios",
    )
    return [
        _execute_stage1_validation_case(remote, stage1, seed_case, case)
        for case in cases
    ]


def _verify_stage1_usb_commit_state(
    remote: GdbRemote,
    case: Stage1UsbCommitCase,
    hooks: AbiHooks,
    control_words: list[int],
) -> tuple[dict[str, int], dict[str, Any]]:
    pending = {
        "base": control_words[7],
        "event": control_words[8],
        "callback": control_words[9],
        "generation": control_words[15],
    }
    expected_pending = (
        {
            "base": case.module.base,
            "event": case.module.event_entry,
            "callback": case.module.callback_entry,
            "generation": 1,
        }
        if case.expected_publish
        else {"base": 0, "event": 0, "callback": 0, "generation": 0}
    )
    if pending != expected_pending:
        raise QemuExecutionError(
            f"{case.scenario_id}: pending state {pending!r} does not match "
            f"{expected_pending!r}"
        )

    registration_count = control_words[19]
    registration_lock = int.from_bytes(
        remote.read_memory(CONTROL_BASE + 0xD4, 4), "little"
    )
    registration_ids = tuple(
        int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xB0 + index * 2, 2),
            "little",
        )
        for index in range(len(case.registered_ids))
    )
    if (
        registration_count != case.registered_count
        or registration_lock != case.registration_locked
        or registration_ids != case.registered_ids
    ):
        raise QemuExecutionError(
            f"{case.scenario_id}: locked registration state changed"
        )

    free_calls = [call for call in hooks.calls if call["service"] == "free"]
    expected_free_addresses = [hex32(MODULE_BASE)] if case.expected_free else []
    if [call["address"] for call in free_calls] != expected_free_addresses:
        raise QemuExecutionError(f"{case.scenario_id}: free calls differ from contract")
    cache_calls = [call for call in hooks.calls if call["service"] == "cache_sync"]
    if len(cache_calls) != 1 or cache_calls[0] != {
        "service": "cache_sync",
        "address": hex32(MODULE_BASE),
        "size": len(case.module.image),
    }:
        raise QemuExecutionError(
            f"{case.scenario_id}: cache arguments differ from candidate"
        )
    loaded = remote.read_memory(MODULE_BASE, len(case.module.image))
    if loaded != case.module.image:
        raise QemuExecutionError(f"{case.scenario_id}: loaded candidate bytes changed")
    return pending, {
        "count": registration_count,
        "locked": registration_lock,
        "ids": [f"0x{can_id:03x}" for can_id in registration_ids],
    }


def _execute_stage1_usb_commit_case(
    remote: GdbRemote,
    stage1: bytes,
    seed_case: Stage1InitialCase,
    case: Stage1UsbCommitCase,
) -> dict[str, Any]:
    remote.write_memory(STAGE1_ENTRY, stage1)
    seed_stage1_runtime(
        remote,
        stage1,
        seed_case,
        Stage1RuntimeSeed(
            registered_count=case.registered_count,
            registered_ids=case.registered_ids,
            registration_locked=case.registration_locked,
        ),
    )
    remote.write_memory(MODULE_BASE, bytes(STAGE1_ALLOCATION_SIZE))
    remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

    read_results = case.read_results or (len(case.module.image), 0)
    service_results: dict[str, int | list[int]] = {"usb_eligible": [0, 0]}
    if case.cache_result:
        service_results["cache_sync"] = case.cache_result
    if case.prepare_result:
        service_results["candidate:0"] = case.prepare_result
    callback_entries = {}
    if case.module.callback_entry:
        callback_entries[case.module.callback_entry] = (
            case.module.name,
            case.module.base,
        )
    hooks = AbiHooks(
        {"/x/MFDM": case.module.image},
        service_results=service_results,
        read_results={"/x/MFDM": list(read_results)},
        dynamic_event_entries={
            case.module.event_entry: (case.module.name, case.module.base)
        },
        dynamic_callback_entries=callback_entries,
    )
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 1, 5: CONTROL_BASE})
    stop, registers, mutations = run_with_temporary_hooks(
        remote, hooks, case.scenario_id
    )
    if mutations:
        raise QemuExecutionError(f"{case.scenario_id}: unexpected scheduled mutation")
    hooks.require_scripts_consumed(case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)

    call_sequence = [call["service"] for call in hooks.calls]
    expected_calls = [
        "usb_eligible",
        "malloc",
        "open",
        *("read" for _ in read_results),
        "close",
        "usb_eligible",
        "crc32",
        "crc32",
        "cache_sync",
    ]
    if case.cache_result:
        expected_calls.append("free")
    else:
        expected_calls.append("candidate:0")
        if case.prepare_result:
            expected_calls.append("free")
    if call_sequence != expected_calls:
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not "
            f"match {expected_calls!r}"
        )

    control_words = decode_u32_words(remote.read_memory(CONTROL_BASE, 0x50))
    pending, registration = _verify_stage1_usb_commit_state(
        remote, case, hooks, control_words
    )
    check_stage1_stack_guards(remote, case.scenario_id)

    return scenario_result(
        f"stage1:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "the exact USB, CRC, cache, and prepare call sequence matches",
            "candidate prepare uses the dynamic-module event ABI",
            "pending publication and generation match the complete candidate",
            "the locked registration set remains unchanged",
            "rejected allocations are freed exactly once",
            "callee-saved registers and stack guards are preserved",
        ],
        ghidra_scenario=case.scenario_id,
        file={
            "size_bytes": len(case.module.image),
            "sha256": sha256_bytes(case.module.image),
        },
        call_sequence=call_sequence,
        dynamic_events=hooks.dynamic_events,
        pending={key: hex32(value) for key, value in pending.items()},
        registration=registration,
    )


def execute_stage1_usb_commit_cases(
    remote: GdbRemote, stage1: bytes
) -> list[dict[str, Any]]:
    cases = build_stage1_usb_commit_cases()
    if tuple(case.scenario_id for case in cases) != STAGE1_USB_COMMIT_SCENARIOS:
        raise QemuExecutionError(
            "USB commit stage-1 scenario inventory differs from Ghidra"
        )
    seed_case = Stage1InitialCase(
        "usb-commit-seed",
        1,
        "seed the initialized stage-1 runtime for USB commit scenarios",
    )
    return [
        _execute_stage1_usb_commit_case(remote, stage1, seed_case, case)
        for case in cases
    ]

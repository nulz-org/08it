"""Stage-1 worker, callback, and integration-init QEMU executors."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    STACK_TOP,
    STAGE1_ALLOCATION_SIZE,
    STAGE1_CALLBACK,
    STAGE1_CALLBACK_SCENARIOS,
    STAGE1_CALLBACK_SECOND_BLOCK_LOAD,
    STAGE1_ENTRY,
    STAGE1_HANDLES,
    STAGE1_SNAPSHOT,
    STAGE1_WORKER_SCENARIOS,
)
from tools._qemu_sh4_execution.coverage import QemuExecutionError, hex32
from tools._qemu_sh4_execution.gdb_remote import (
    require_registers_preserved,
    run_to_sentinel,
    scenario_result,
    seed_registers,
)
from tools._qemu_sh4_execution.hooks import AbiHooks, run_with_temporary_hooks
from tools._qemu_sh4_execution.stage1_exec_transport import (
    Stage1RuntimeSeed,
    check_stage1_stack_guards,
    seed_stage1_runtime,
)
from tools._qemu_sh4_execution.stage1_lifecycle_cases import (
    Stage1CallbackCase,
    Stage1WorkerCase,
    build_stage1_callback_cases,
    build_stage1_worker_cases,
)
from tools._qemu_sh4_execution.stage1_validation_cases import Stage1InitialCase

if TYPE_CHECKING:
    from tools._qemu_sh4_execution.gdb_remote import GdbRemote


def _verify_stage1_worker_can_calls(
    case: Stage1WorkerCase, hooks: AbiHooks
) -> tuple[list[dict[str, Any]], tuple[int, ...]]:
    registration_calls = [
        call for call in hooks.calls if call["service"] == "can_register"
    ]
    registration_ids = tuple(
        int(call["request_words"][2], 16) for call in registration_calls
    )
    if registration_ids != case.expected_register_ids:
        raise QemuExecutionError(
            f"{case.scenario_id}: registration requests used "
            f"{registration_ids!r} instead of {case.expected_register_ids!r}"
        )
    for call in registration_calls:
        request = [int(word, 16) for word in call["request_words"]]
        if request[:2] != [STAGE1_CALLBACK, 1] or request[3:] != [
            1,
            0xFFFFFFFF,
            0x30,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0,
            0x31,
        ]:
            raise QemuExecutionError(
                f"{case.scenario_id}: CAN request ABI changed {request!r}"
            )
    start_calls = [call for call in hooks.calls if call["service"] == "can_start"]
    start_handles = tuple(call["handle"] for call in start_calls)
    if start_handles != case.expected_start_handles:
        raise QemuExecutionError(
            f"{case.scenario_id}: start handles {start_handles!r} do not "
            f"match {case.expected_start_handles!r}"
        )

    free_calls = [call for call in hooks.calls if call["service"] == "free"]
    free_addresses = tuple(int(call["address"], 16) for call in free_calls)
    if free_addresses != case.expected_free_addresses:
        raise QemuExecutionError(
            f"{case.scenario_id}: free addresses {free_addresses!r} do not "
            f"match {case.expected_free_addresses!r}"
        )
    return registration_calls, free_addresses


def _execute_stage1_worker_case(
    remote: GdbRemote,
    stage1: bytes,
    seed_case: Stage1InitialCase,
    case: Stage1WorkerCase,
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
            registration_started=case.registration_started,
            handles=case.handles,
            callback_inflight=case.callback_inflight,
            callback_blocked=case.callback_blocked,
            active_generation=case.active_generation,
            pending_generation=case.pending_generation,
            active_dynamic=case.active,
            pending_dynamic=case.pending,
        ),
    )
    modules = [module for module in (case.pending, case.active) if module is not None]
    for module in modules:
        remote.write_memory(module.base, bytes(STAGE1_ALLOCATION_SIZE))
        remote.write_memory(module.base, module.image)
    remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

    service_results: dict[str, int | list[int]] = dict(case.dynamic_results)
    if case.can_register_results:
        service_results["can_register"] = list(case.can_register_results)
    if case.can_start_results:
        service_results["can_start"] = list(case.can_start_results)
    hooks = AbiHooks(
        {},
        service_results=service_results,
        dynamic_event_entries={
            module.event_entry: (module.name, module.base) for module in modules
        },
        dynamic_callback_entries={
            module.callback_entry: (module.name, module.base)
            for module in modules
            if module.callback_entry
        },
    )
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    stop, registers, mutations = run_with_temporary_hooks(
        remote, hooks, case.scenario_id
    )
    if mutations:
        raise QemuExecutionError(f"{case.scenario_id}: unexpected scheduled mutation")
    hooks.require_scripts_consumed(case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)

    call_sequence = [call["service"] for call in hooks.calls]
    if call_sequence != list(case.expected_calls):
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not "
            f"match {case.expected_calls!r}"
        )
    expected_dynamic = [name for name in case.expected_calls if ":" in name]
    if hooks.dynamic_events != expected_dynamic:
        raise QemuExecutionError(
            f"{case.scenario_id}: dynamic events {hooks.dynamic_events!r} "
            f"do not match {expected_dynamic!r}"
        )

    observed_words = {
        offset: int.from_bytes(remote.read_memory(CONTROL_BASE + offset, 4), "little")
        for offset, _ in case.expected_words
    }
    expected_words = dict(case.expected_words)
    if observed_words != expected_words:
        raise QemuExecutionError(
            f"{case.scenario_id}: control words {observed_words!r} do not "
            f"match {expected_words!r}"
        )

    registered_ids = tuple(
        int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xB0 + index * 2, 2),
            "little",
        )
        for index in range(len(case.expected_registered_ids))
    )
    if registered_ids != case.expected_registered_ids:
        raise QemuExecutionError(
            f"{case.scenario_id}: registered IDs {registered_ids!r} do not "
            f"match {case.expected_registered_ids!r}"
        )
    observed_handles = tuple(
        int.from_bytes(remote.read_memory(STAGE1_HANDLES + index * 4, 4), "little")
        for index in range(len(case.expected_handles))
    )
    if observed_handles != case.expected_handles:
        raise QemuExecutionError(
            f"{case.scenario_id}: handles {observed_handles!r} do not match "
            f"{case.expected_handles!r}"
        )

    registration_calls, free_addresses = _verify_stage1_worker_can_calls(case, hooks)
    check_stage1_stack_guards(remote, case.scenario_id)

    return scenario_result(
        f"stage1:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "dynamic event calls use the exact module, service, and control ABI",
            "CAN requests, returned handles, and start retries match the contract",
            "active and pending publication, callback blocking, and generations match",
            "old and rejected allocations are freed only at the required point",
            "callee-saved registers and stack guards are preserved",
        ],
        ghidra_scenario=case.scenario_id,
        call_sequence=call_sequence,
        dynamic_events=hooks.dynamic_events,
        control={
            f"+0x{offset:02x}": hex32(value) for offset, value in observed_words.items()
        },
        registered_ids=[f"0x{can_id:03x}" for can_id in registered_ids],
        handles=[hex32(handle) for handle in observed_handles],
        registration_requests=[call["request_words"] for call in registration_calls],
        free_addresses=[hex32(address) for address in free_addresses],
    )


def execute_stage1_worker_cases(
    remote: GdbRemote, stage1: bytes
) -> list[dict[str, Any]]:
    cases = build_stage1_worker_cases()
    if tuple(case.scenario_id for case in cases) != STAGE1_WORKER_SCENARIOS:
        raise QemuExecutionError(
            "worker stage-1 scenario inventory differs from Ghidra"
        )
    seed_case = Stage1InitialCase(
        "worker-seed",
        0,
        "seed the initialized stage-1 runtime for worker scenarios",
    )
    return [
        _execute_stage1_worker_case(remote, stage1, seed_case, case) for case in cases
    ]


def _verify_stage1_callback_drain_and_dispatch(
    remote: GdbRemote, case: Stage1CallbackCase, hooks: AbiHooks
) -> None:
    can_reads = [call for call in hooks.calls if call["service"] == "can_read"]
    can_clears = [call for call in hooks.calls if call["service"] == "can_clear"]
    if case.expected_drain:
        if (
            len(can_reads) != 1
            or can_reads[0]["handle"] != 11
            or can_reads[0]["buffer"] != hex32(STAGE1_SNAPSHOT)
            or can_reads[0]["returned"] != 0
            or len(can_clears) != 1
            or can_clears[0]["handle"] != 11
            or can_clears[0]["can_id"] != hex32(case.callback_can_id)
        ):
            raise QemuExecutionError(f"{case.scenario_id}: CAN drain arguments differ")
        if remote.read_memory(STAGE1_SNAPSHOT, 16) != bytes([0x5A]) * 16:
            raise QemuExecutionError(f"{case.scenario_id}: CAN snapshot was not copied")
    elif can_reads or can_clears:
        raise QemuExecutionError(f"{case.scenario_id}: unexpected CAN drain")

    dynamic_callbacks = [
        call for call in hooks.calls if call["service"] == "old:callback"
    ]
    for call in dynamic_callbacks:
        expected_arguments = [
            hex32(0x11223344),
            hex32(case.callback_can_id),
            hex32(case.callback_event),
            hex32(0x55667788),
        ]
        if call["arguments"] != expected_arguments:
            raise QemuExecutionError(
                f"{case.scenario_id}: dynamic callback arguments differ"
            )


def _build_stage1_callback_hooks(case: Stage1CallbackCase) -> AbiHooks:
    dynamic_event_entries = {}
    dynamic_callback_entries = {}
    if case.active is not None:
        dynamic_event_entries[case.active.event_entry] = (
            case.active.name,
            case.active.base,
        )
        if case.active.callback_entry:
            dynamic_callback_entries[case.active.callback_entry] = (
                case.active.name,
                case.active.base,
            )
    service_results: dict[str, int | list[int]] = {}
    if case.expected_drain:
        service_results["can_read"] = 0
    return AbiHooks(
        {},
        can_payload=bytes([0x5A]) * 16,
        service_results=service_results,
        dynamic_event_entries=dynamic_event_entries,
        dynamic_callback_entries=dynamic_callback_entries,
        write_can_payload_on_zero=case.expected_drain,
    )


def _execute_stage1_callback_case(
    remote: GdbRemote,
    stage1: bytes,
    seed_case: Stage1InitialCase,
    case: Stage1CallbackCase,
) -> dict[str, Any]:
    remote.write_memory(STAGE1_ENTRY, stage1)
    seed_stage1_runtime(
        remote,
        stage1,
        seed_case,
        Stage1RuntimeSeed(
            registered_count=case.registered_count,
            registered_ids=case.registered_ids,
            handles=case.handles,
            callback_blocked=case.callback_blocked,
            active_dynamic=case.active,
        ),
    )
    if case.active is not None:
        remote.write_memory(case.active.base, bytes(STAGE1_ALLOCATION_SIZE))
        remote.write_memory(case.active.base, case.active.image)
    remote.write_memory(STAGE1_SNAPSHOT, bytes(16))
    remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

    hooks = _build_stage1_callback_hooks(case)
    seed_registers(
        remote,
        pc=STAGE1_CALLBACK,
        arguments={
            4: 0x11223344,
            5: case.callback_can_id,
            6: case.callback_event,
            7: 0x55667788,
        },
    )
    mutation_plan = {}
    if case.mutation_pc is not None:
        mutation_plan[case.mutation_pc] = (
            CONTROL_BASE + case.mutation_offset,
            1 if case.mutation_pc == STAGE1_CALLBACK_SECOND_BLOCK_LOAD else 0,
        )
    stop, registers, mutations = run_with_temporary_hooks(
        remote,
        hooks,
        case.scenario_id,
        memory_mutations=mutation_plan,
    )
    expected_mutations = [] if case.mutation_pc is None else [case.mutation_pc]
    if mutations != expected_mutations:
        raise QemuExecutionError(
            f"{case.scenario_id}: applied mutations {mutations!r} do not "
            f"match {expected_mutations!r}"
        )
    hooks.require_scripts_consumed(case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)

    call_sequence = [call["service"] for call in hooks.calls]
    if call_sequence != list(case.expected_calls):
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not "
            f"match {case.expected_calls!r}"
        )
    expected_dynamic = [name for name in case.expected_calls if ":" in name]
    if hooks.dynamic_events != expected_dynamic:
        raise QemuExecutionError(
            f"{case.scenario_id}: dynamic callbacks differ from contract"
        )

    observed_words = {
        offset: int.from_bytes(remote.read_memory(CONTROL_BASE + offset, 4), "little")
        for offset, _ in case.expected_words
    }
    if observed_words != dict(case.expected_words):
        raise QemuExecutionError(
            f"{case.scenario_id}: control words {observed_words!r} do not "
            f"match {dict(case.expected_words)!r}"
        )

    registered_ids = tuple(
        int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xB0 + index * 2, 2),
            "little",
        )
        for index in range(len(case.registered_ids))
    )
    observed_handles = tuple(
        int.from_bytes(remote.read_memory(STAGE1_HANDLES + index * 4, 4), "little")
        for index in range(len(case.handles))
    )
    if registered_ids != case.registered_ids or observed_handles != case.handles:
        raise QemuExecutionError(
            f"{case.scenario_id}: registered ID or handle state changed"
        )

    _verify_stage1_callback_drain_and_dispatch(remote, case, hooks)
    check_stage1_stack_guards(remote, case.scenario_id)

    return scenario_result(
        f"stage1:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "registered-ID lookup and retained-handle selection match",
            "the callback lease returns to zero on every acquired path",
            "blocked and raced receives drain and clear the exact handle",
            "dynamic dispatch preserves the original manager arguments",
            "scheduled lifecycle mutations occur at exact instruction boundaries",
            "callee-saved registers and stack guards are preserved",
        ],
        ghidra_scenario=case.scenario_id,
        call_sequence=call_sequence,
        dynamic_events=hooks.dynamic_events,
        mutations=[hex32(address) for address in mutations],
        control={
            f"+0x{offset:02x}": hex32(value) for offset, value in observed_words.items()
        },
        registered_ids=[f"0x{can_id:03x}" for can_id in registered_ids],
        handles=[hex32(handle) for handle in observed_handles],
        snapshot=(
            remote.read_memory(STAGE1_SNAPSHOT, 16).hex()
            if case.expected_drain
            else None
        ),
    )


def execute_stage1_callback_cases(
    remote: GdbRemote, stage1: bytes
) -> list[dict[str, Any]]:
    cases = build_stage1_callback_cases()
    if tuple(case.scenario_id for case in cases) != STAGE1_CALLBACK_SCENARIOS:
        raise QemuExecutionError(
            "callback stage-1 scenario inventory differs from Ghidra"
        )
    seed_case = Stage1InitialCase(
        "callback-seed",
        2,
        "seed the initialized stage-1 runtime for callback scenarios",
    )
    return [
        _execute_stage1_callback_case(remote, stage1, seed_case, case) for case in cases
    ]


def initialize_stage1_for_integration(remote: GdbRemote, stage1: bytes) -> None:
    case = Stage1InitialCase(
        "integration-initialize",
        2,
        "initialize exact stage 1 for the integrated selected paths",
        initial_abi=0,
        copy_service_table=False,
    )
    remote.write_memory(STAGE1_ENTRY, stage1)
    seed_stage1_runtime(remote, stage1, case)
    seed_registers(
        remote,
        pc=STAGE1_ENTRY,
        arguments={4: 2, 5: CONTROL_BASE},
    )
    stop, registers = run_to_sentinel(remote, case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)
    if not stop.startswith("T05") or registers[0] != 1:
        raise QemuExecutionError("integration stage-1 initialization failed")

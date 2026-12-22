"""Integrated exact-artifact QEMU execution scenarios."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    MODULE_BASE,
    MODULE_STATE_IN_CODE,
    MODULE_STATE_SIZE,
    STAGE1_CALLBACK,
    STAGE1_ENTRY,
)
from tools._qemu_sh4_execution.coverage import (
    QemuExecutionError,
    decode_u32_words,
    hex32,
)
from tools._qemu_sh4_execution.gdb_remote import (
    require_registers_preserved,
    run_to_sentinel,
    scenario_result,
    seed_registers,
)
from tools._qemu_sh4_execution.hooks import AbiHooks, run_with_hooks

if TYPE_CHECKING:
    from tools._qemu_sh4_execution.gdb_remote import GdbRemote


def run_integration_prepare(
    remote: GdbRemote,
    module: bytes,
    mfdp: bytes,
    entries: tuple[int, int],
) -> dict[str, Any]:
    event_offset, callback_offset = entries
    remote.write_memory(MODULE_BASE, bytes(0x10000))
    prepare_hooks = AbiHooks(
        {
            "/x/MFDM": module,
            "/x/V36MFD/mfd-parameters.app.bin": mfdp,
        }
    )
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 1, 5: CONTROL_BASE})
    stop, registers = run_with_hooks(
        remote, prepare_hooks, "stage1_prepare_exact_module"
    )
    require_registers_preserved(
        registers, special=False, scenario="stage1_prepare_exact_module"
    )
    pending_words = {
        "active_base": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x10, 4), "little"
        ),
        "pending_base": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x1C, 4), "little"
        ),
        "pending_event": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x20, 4), "little"
        ),
        "pending_callback": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x24, 4), "little"
        ),
        "pending_generation": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x3C, 4), "little"
        ),
    }
    expected_pending = {
        "active_base": 0,
        "pending_base": MODULE_BASE,
        "pending_event": MODULE_BASE + event_offset,
        "pending_callback": MODULE_BASE + callback_offset,
        "pending_generation": 1,
    }
    if pending_words != expected_pending:
        raise QemuExecutionError(
            f"stage1_prepare_exact_module: pending state mismatch {pending_words!r}"
        )
    module_state = MODULE_BASE + event_offset + MODULE_STATE_IN_CODE
    module_state_offset = event_offset + MODULE_STATE_IN_CODE
    prepared_module = remote.read_memory(MODULE_BASE, len(module))
    if (
        prepared_module[:module_state_offset] != module[:module_state_offset]
        or prepared_module[module_state_offset + MODULE_STATE_SIZE :]
        != module[module_state_offset + MODULE_STATE_SIZE :]
    ):
        raise QemuExecutionError(
            "stage1_prepare_exact_module: immutable MFM1 bytes changed"
        )
    prepared_state = decode_u32_words(
        remote.read_memory(module_state, MODULE_STATE_SIZE)
    )
    if (
        prepared_state[0] != 0x5044464D
        or prepared_state[2] != len(mfdp)
        or prepared_state[3] != 1
        or prepared_state[4] != 2
        or prepared_state[5:] != [0] * 10
    ):
        raise QemuExecutionError(
            f"stage1_prepare_exact_module: module state mismatch {prepared_state!r}"
        )
    descriptor_slot = prepared_state[1]
    expected_prepared_mfdp = bytearray(mfdp)
    for timeout_offset in (0x70, 0x8C):
        expected_prepared_mfdp[timeout_offset : timeout_offset + 4] = (50).to_bytes(
            4, "little"
        )
    if remote.read_memory(descriptor_slot, len(mfdp)) != expected_prepared_mfdp:
        raise QemuExecutionError(
            "stage1_prepare_exact_module: prepared MFDP bytes changed"
        )
    prepare_call_sequence = [call["service"] for call in prepare_hooks.calls]
    if prepare_call_sequence.count("open") != 2:
        raise QemuExecutionError(
            "stage1_prepare_exact_module: expected MFM1 and MFDP opens"
        )
    return scenario_result(
        "stage1_prepare_exact_module",
        stop,
        registers,
        [
            "exact MFM1 accumulated through partial reads and EOF",
            "stage-1 validated the MFM1 header, CRC, CAN set, and entries",
            "exact MFM1 prepare loaded and validated the exact MFDP",
            "both 500 ms timeouts converted in place to 50 target ticks",
            "prepared-state magic and descriptor metadata published last",
            "stage-1 published a pending generation without changing active base",
            "callee-saved registers, SP, and PR preserved",
        ],
        pending={key: hex32(value) for key, value in pending_words.items()},
        module_state=[hex32(value) for value in prepared_state],
        descriptor_slot=hex32(descriptor_slot),
        call_sequence=prepare_call_sequence,
    )


def run_integration_activate(
    remote: GdbRemote,
    entries: tuple[int, int],
) -> dict[str, Any]:
    event_offset, callback_offset = entries
    module_state = MODULE_BASE + event_offset + MODULE_STATE_IN_CODE
    hmi_base = 0x0A1709E0
    remote.write_memory(hmi_base, bytes(33 * 12))
    activation_hooks = AbiHooks({})
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    stop, registers = run_with_hooks(
        remote, activation_hooks, "stage1_activate_exact_module"
    )
    require_registers_preserved(
        registers, special=False, scenario="stage1_activate_exact_module"
    )
    active_words = {
        "active_base": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x10, 4), "little"
        ),
        "active_event": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x14, 4), "little"
        ),
        "active_callback": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x18, 4), "little"
        ),
        "pending_base": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x1C, 4), "little"
        ),
        "callback_inflight": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x30, 4), "little"
        ),
        "callback_blocked": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x34, 4), "little"
        ),
        "active_generation": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x38, 4), "little"
        ),
        "registered_count": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x4C, 4), "little"
        ),
        "registration_locked": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xD4, 4), "little"
        ),
        "registration_started": int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xD8, 4), "little"
        ),
        "first_handle": int.from_bytes(remote.read_memory(0x0ECCDF14, 4), "little"),
    }
    expected_active = {
        "active_base": MODULE_BASE,
        "active_event": MODULE_BASE + event_offset,
        "active_callback": MODULE_BASE + callback_offset,
        "pending_base": 0,
        "callback_inflight": 0,
        "callback_blocked": 0,
        "active_generation": 1,
        "registered_count": 1,
        "registration_locked": 1,
        "registration_started": 1,
        "first_handle": 1,
    }
    if active_words != expected_active:
        raise QemuExecutionError(
            f"stage1_activate_exact_module: active state mismatch {active_words!r}"
        )
    active_state = decode_u32_words(remote.read_memory(module_state, MODULE_STATE_SIZE))
    if active_state[6:8] != [1, 1] or active_state[8:] != [0] * 7:
        raise QemuExecutionError(
            f"stage1_activate_exact_module: runtime state mismatch {active_state!r}"
        )
    registration_calls = [
        call for call in activation_hooks.calls if call["service"] == "can_register"
    ]
    expected_request = [
        hex32(STAGE1_CALLBACK),
        "0x00000001",
        "0x00000666",
        "0x00000001",
        "0xffffffff",
        "0x00000030",
        "0xffffffff",
        "0xffffffff",
        "0x00000000",
        "0x00000031",
    ]
    if (
        len(registration_calls) != 1
        or registration_calls[0]["request_words"] != expected_request
    ):
        raise QemuExecutionError(
            "stage1_activate_exact_module: CAN registration request mismatch"
        )
    hmi_target3 = decode_u32_words(remote.read_memory(hmi_base + 2 * 12, 12))
    hmi_target11 = decode_u32_words(remote.read_memory(hmi_base + 10 * 12, 12))
    if hmi_target3[0] != 0 or hmi_target11[0] != 0:
        raise QemuExecutionError(
            "stage1_activate_exact_module: configured HMI routes were not disabled"
        )
    return scenario_result(
        "stage1_activate_exact_module",
        stop,
        registers,
        [
            "one exact 40-byte CAN request registered standard ID 0x666",
            "returned handle persisted before successful CAN start",
            "prepared MFM1 activated while callbacks were blocked",
            "active module published and pending base cleared",
            "first module worker initialized mailboxes, shadow, and HMI routes",
            "callee-saved registers, SP, and PR preserved",
        ],
        active={key: hex32(value) for key, value in active_words.items()},
        registration_request=expected_request,
        module_state=[hex32(value) for value in active_state],
        call_sequence=[call["service"] for call in activation_hooks.calls],
    )


def run_integration_pipeline(remote: GdbRemote) -> dict[str, Any]:
    hmi_base = 0x0A1709E0
    frame_payload = bytes.fromhex("006478")
    frame_hooks = AbiHooks({}, can_payload=frame_payload)
    seed_registers(
        remote,
        pc=STAGE1_CALLBACK,
        arguments={4: 1, 5: 0x666, 6: 0x100, 7: 0},
    )
    callback_stop, callback_registers = run_with_hooks(
        remote, frame_hooks, "parameter_frame_callback"
    )
    require_registers_preserved(
        callback_registers, special=False, scenario="parameter_frame_callback"
    )
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    stop, registers = run_with_hooks(remote, frame_hooks, "parameter_frame_worker")
    require_registers_preserved(
        registers, special=False, scenario="parameter_frame_worker"
    )
    hmi_target3 = decode_u32_words(remote.read_memory(hmi_base + 2 * 12, 12))
    hmi_target11 = decode_u32_words(remote.read_memory(hmi_base + 10 * 12, 12))
    if hmi_target3[:2] != [2, 50] or hmi_target11[:2] != [2, 60]:
        raise QemuExecutionError(
            "parameter_frame_pipeline: HMI values do not match decoded frame: "
            f"target3={hmi_target3!r}, target11={hmi_target11!r}"
        )
    inflight = int.from_bytes(remote.read_memory(CONTROL_BASE + 0x30, 4), "little")
    if inflight != 0:
        raise QemuExecutionError(
            f"parameter_frame_pipeline: callback lease remained {inflight}"
        )
    frame_call_sequence = [call["service"] for call in frame_hooks.calls]
    if "can_read" not in frame_call_sequence or "can_clear" not in frame_call_sequence:
        raise QemuExecutionError(
            f"parameter_frame_pipeline: incomplete CAN calls {frame_call_sequence!r}"
        )
    return scenario_result(
        "parameter_frame_pipeline",
        stop,
        registers,
        [
            "stable stage-1 callback dispatched the active MFM1 callback",
            "CAN read copied one complete three-byte 0x666 frame",
            "callback cleared manager state and published the mailbox generation",
            "20 ms worker decoded coolant raw 100 to 50",
            "20 ms worker decoded torque raw 120 to 60",
            "HMI value0 preceded Input Value mode 2 for both scalar targets",
            "callback in-flight count returned to zero",
        ],
        callback_stop_reply=callback_stop,
        frame={"can_id": "0x666", "payload": frame_payload.hex(), "dlc": 3},
        hmi={
            "content_3": [hex32(value) for value in hmi_target3],
            "content_11": [hex32(value) for value in hmi_target11],
        },
        call_sequence=frame_call_sequence,
    )


def run_integration_direct_module_checks(
    remote: GdbRemote,
    module: bytes,
    entries: tuple[int, int],
) -> list[dict[str, Any]]:
    event_offset, callback_offset = entries
    scenarios: list[dict[str, Any]] = []

    remote.write_memory(MODULE_BASE, module)
    seed_registers(
        remote,
        pc=MODULE_BASE + event_offset,
        arguments={
            4: 4,
            5: MODULE_BASE,
            6: CONTROL_BASE + 0x50,
            7: CONTROL_BASE,
        },
    )
    stop, registers = run_to_sentinel(remote, "module_unknown_event")
    if registers[0] != 0xFFFFFFFF:
        raise QemuExecutionError(
            f"module_unknown_event: expected -1, got {registers[0]:#x}"
        )
    require_registers_preserved(
        registers, special=True, scenario="module_unknown_event"
    )
    scenarios.append(
        scenario_result(
            "module_unknown_event",
            stop,
            registers,
            [
                "position-independent MFM1 event entry executed at container offset",
                "unknown event failed closed with -1",
                "callee-saved and declared special registers, SP, and PR preserved",
            ],
            entry=hex32(MODULE_BASE + event_offset),
        )
    )

    seed_registers(
        remote,
        pc=MODULE_BASE + callback_offset,
        arguments={4: 0, 5: 0x666, 6: 0x100, 7: 0},
        r0=MODULE_BASE,
    )
    remote.write_register(1, CONTROL_BASE + 0x50)
    remote.write_register(2, CONTROL_BASE)
    stop, registers = run_to_sentinel(remote, "module_callback_generation_filter")
    require_registers_preserved(
        registers, special=False, scenario="module_callback_generation_filter"
    )
    scenarios.append(
        scenario_result(
            "module_callback_generation_filter",
            stop,
            registers,
            [
                "position-independent MFM1 callback entry executed",
                "noncanonical CAN generation returned before manager access",
                "callee-saved registers, SP, and PR preserved",
            ],
            entry=hex32(MODULE_BASE + callback_offset),
        )
    )

    module_state = MODULE_BASE + event_offset + MODULE_STATE_IN_CODE
    remote.write_memory(module_state, (0x5044464D).to_bytes(4, "little") + bytes(56))
    seed_registers(
        remote,
        pc=MODULE_BASE + event_offset,
        arguments={
            4: 1,
            5: MODULE_BASE,
            6: CONTROL_BASE + 0x50,
            7: CONTROL_BASE,
        },
    )
    stop, registers = run_to_sentinel(remote, "module_activate_prepared")
    require_registers_preserved(
        registers, special=True, scenario="module_activate_prepared"
    )
    state_words = decode_u32_words(remote.read_memory(module_state, MODULE_STATE_SIZE))
    if registers[0] != 0 or state_words[6:8] != [1, 0] or state_words[8:] != [0] * 7:
        raise QemuExecutionError(
            "module_activate_prepared: activation state or return value mismatch"
        )
    scenarios.append(
        scenario_result(
            "module_activate_prepared",
            stop,
            registers,
            [
                "prepared-state magic accepted",
                "activated flag written and runtime-initialized flag cleared",
                "callee-saved and declared special registers, SP, and PR preserved",
            ],
            fixture_injection="prepared-state magic only; prepare is covered separately by Ghidra",
            state_address=hex32(module_state),
            state_words=[hex32(value) for value in state_words],
        )
    )
    return scenarios

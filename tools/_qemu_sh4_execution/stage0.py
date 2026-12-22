"""Stage-0 Ghidra-parity scenario cases and QEMU executor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    REGISTER_PC,
    RETURN_42_STUB,
    RETURN_SENTINEL,
    STACK_TOP,
    STAGE0_BASE,
    STAGE0_GHIDRA_SCENARIOS,
    STAGE0_INIT_ENTRY,
    STAGE0_STOCK_INIT,
    STAGE0_USB_ENTRY,
    STAGE0_WORKER_ENTRY,
    STAGE1_BUFFER,
    STAGE1_CAPACITY,
    STAGE1_ENTRY,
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
from tools._qemu_sh4_execution.hooks import AbiHooks

if TYPE_CHECKING:
    from tools._qemu_sh4_execution.gdb_remote import GdbRemote


@dataclass(frozen=True)
class Stage0Case:
    scenario_id: str
    entry: int
    contract: str
    selector: int = 3
    initial_control: tuple[int, int, int, int] = (0x3144464D, 0, 1, 0)
    expected_control: tuple[int, int, int, int] = (0x3144464D, 0, 1, 0)
    file_data: bytes | None = None
    read_results: tuple[int, ...] = ()
    service_results: tuple[tuple[str, int], ...] = ()
    expected_calls: tuple[str, ...] = ()
    preload_container: bool = False
    expect_loaded_file: bool = False
    stage1_event: int | None = None
    expected_entry_at_stage1: int | None = None
    observe_stock_init: bool = False


def build_stage0_cases(valid_container: bytes) -> list[Stage0Case]:
    bad_magic = bytearray(valid_container)
    bad_magic[0] ^= 1
    bad_size = bytearray(valid_container)
    bad_size[4:8] = (len(bad_size) + 2).to_bytes(4, "little")
    bad_crc = bytearray(valid_container)
    bad_crc[8] ^= 1

    warning = ("stock_warning",)
    read_complete = (*warning, "open", "read", "read", "close")
    return [
        Stage0Case(
            "descriptor-init-publishes-ready-last",
            STAGE0_INIT_ENTRY,
            "the stock initializer observes the complete ready descriptor",
            initial_control=(0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD),
            observe_stock_init=True,
        ),
        Stage0Case(
            "usb-non-selector",
            STAGE0_USB_ENTRY,
            "a selector other than 3 returns after the stock warning writer",
            selector=2,
            expected_calls=warning,
        ),
        Stage0Case(
            "usb-invalid-marker",
            STAGE0_USB_ENTRY,
            "a changed control marker blocks file access",
            initial_control=(0x10203040, 0, 1, 0),
            expected_control=(0x10203040, 0, 1, 0),
            expected_calls=warning,
        ),
        Stage0Case(
            "usb-before-mfd-init",
            STAGE0_USB_ENTRY,
            "a descriptor with ready value 0 blocks file access",
            initial_control=(0x3144464D, 0, 0, 0),
            expected_control=(0x3144464D, 0, 0, 0),
            expected_calls=warning,
        ),
        Stage0Case(
            "usb-open-failure",
            STAGE0_USB_ENTRY,
            "a negative open result preserves the unpublished entry",
            file_data=valid_container,
            service_results=(("open", -1),),
            expected_calls=(*warning, "open"),
        ),
        Stage0Case(
            "usb-negative-read",
            STAGE0_USB_ENTRY,
            "a negative read closes the descriptor and fails closed",
            file_data=valid_container,
            read_results=(-1,),
            expected_calls=(*warning, "open", "read", "close"),
        ),
        Stage0Case(
            "usb-oversize-sentinel",
            STAGE0_USB_ENTRY,
            "a file that fills the complete capacity is rejected as oversized",
            file_data=bytes(STAGE1_CAPACITY),
            read_results=(STAGE1_CAPACITY,),
            expected_calls=(*warning, "open", "read", "close"),
        ),
        Stage0Case(
            "usb-close-failure",
            STAGE0_USB_ENTRY,
            "a nonzero close result rejects an otherwise complete file",
            file_data=valid_container,
            read_results=(len(valid_container), 0),
            service_results=(("close", 1),),
            expected_calls=read_complete,
        ),
        Stage0Case(
            "usb-short-file",
            STAGE0_USB_ENTRY,
            "a 13-byte file is below the minimum complete container size",
            file_data=bytes(13),
            read_results=(13, 0),
            expected_calls=read_complete,
        ),
        Stage0Case(
            "usb-bad-magic",
            STAGE0_USB_ENTRY,
            "a changed MFD1 magic is rejected before CRC evaluation",
            file_data=bytes(bad_magic),
            read_results=(len(bad_magic), 0),
            expected_calls=read_complete,
        ),
        Stage0Case(
            "usb-declared-size-mismatch",
            STAGE0_USB_ENTRY,
            "a declared size different from the accumulated size is rejected",
            file_data=bytes(bad_size),
            read_results=(len(bad_size), 0),
            expected_calls=read_complete,
        ),
        Stage0Case(
            "usb-crc-mismatch",
            STAGE0_USB_ENTRY,
            "a changed stored CRC is rejected after exact payload calculation",
            file_data=bytes(bad_crc),
            read_results=(len(bad_crc), 0),
            expected_calls=(*read_complete, "crc32"),
        ),
        Stage0Case(
            "usb-ineligible-after-read",
            STAGE0_USB_ENTRY,
            "USB removal after validation blocks cache synchronization",
            file_data=valid_container,
            read_results=(len(valid_container), 0),
            service_results=(("usb_eligible", 1),),
            expected_calls=(*read_complete, "crc32", "usb_eligible"),
        ),
        Stage0Case(
            "usb-cache-failure",
            STAGE0_USB_ENTRY,
            "a nonzero cache result blocks stage-1 execution and publication",
            file_data=valid_container,
            read_results=(len(valid_container), 0),
            service_results=(("cache_sync", 1),),
            expected_calls=(*read_complete, "crc32", "usb_eligible", "cache_sync"),
        ),
        Stage0Case(
            "usb-success-partial-reads",
            STAGE0_USB_ENTRY,
            "partial reads assemble, validate, execute, and publish one MFD1 file",
            file_data=valid_container,
            read_results=(5, 7, 6, 0),
            expected_control=(0x3144464D, 0, 1, STAGE1_ENTRY),
            expected_calls=(
                *read_complete[:2],
                "read",
                "read",
                "read",
                "read",
                "close",
                "crc32",
                "usb_eligible",
                "cache_sync",
                "stage1",
            ),
            expect_loaded_file=True,
            stage1_event=1,
            expected_entry_at_stage1=0,
        ),
        Stage0Case(
            "usb-existing-stage1",
            STAGE0_USB_ENTRY,
            "an existing exact entry is called without reopening the file",
            initial_control=(0x3144464D, 0, 1, STAGE1_ENTRY),
            expected_control=(0x3144464D, 0, 1, STAGE1_ENTRY),
            expected_calls=(*warning, "stage1"),
            preload_container=True,
            stage1_event=1,
            expected_entry_at_stage1=STAGE1_ENTRY,
        ),
        Stage0Case(
            "worker-invalid-marker",
            STAGE0_WORKER_ENTRY,
            "the native worker result returns without a valid control marker",
            initial_control=(0, 0, 1, STAGE1_ENTRY),
            expected_control=(0, 0, 1, STAGE1_ENTRY),
            expected_calls=("stock_worker",),
        ),
        Stage0Case(
            "worker-invalid-entry",
            STAGE0_WORKER_ENTRY,
            "the worker requires the exact fixed stage-1 entry",
            initial_control=(0x3144464D, 0, 1, STAGE1_ENTRY + 2),
            expected_control=(0x3144464D, 0, 1, STAGE1_ENTRY + 2),
            expected_calls=("stock_worker",),
        ),
        Stage0Case(
            "worker-success",
            STAGE0_WORKER_ENTRY,
            "the native worker calls the published stage-1 entry with event 0",
            initial_control=(0x3144464D, 0, 1, STAGE1_ENTRY),
            expected_control=(0x3144464D, 0, 1, STAGE1_ENTRY),
            expected_calls=("stock_worker", "stage1"),
            preload_container=True,
            stage1_event=0,
            expected_entry_at_stage1=STAGE1_ENTRY,
        ),
    ]


def _run_stage0_loop(
    remote: GdbRemote,
    case: Stage0Case,
    hooks: AbiHooks,
) -> tuple[str, list[int], list[int] | None, dict[str, int] | None]:
    temporary_breakpoints: set[int] = set()
    if case.observe_stock_init:
        remote.insert_breakpoint(STAGE0_STOCK_INIT)
        temporary_breakpoints.add(STAGE0_STOCK_INIT)
    if case.stage1_event is not None:
        remote.insert_breakpoint(STAGE1_ENTRY)
        temporary_breakpoints.add(STAGE1_ENTRY)

    stage1_observation: dict[str, int] | None = None
    stock_init_control: list[int] | None = None
    try:
        for _ in range(10000):
            stop = remote.continue_execution()
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                return stop, registers, stock_init_control, stage1_observation
            if pc == STAGE0_STOCK_INIT:
                stock_init_control = decode_u32_words(
                    remote.read_memory(CONTROL_BASE, 16)
                )
                remote.remove_breakpoint(pc)
                temporary_breakpoints.remove(pc)
                continue
            if pc == STAGE1_ENTRY:
                stage1_observation = {
                    "event": registers[4],
                    "control": registers[5],
                    "entry_before_call": int.from_bytes(
                        remote.read_memory(CONTROL_BASE + 12, 4), "little"
                    ),
                }
                remote.remove_breakpoint(pc)
                temporary_breakpoints.remove(pc)
                continue
            hooks.dispatch(remote, registers)
        raise QemuExecutionError(f"{case.scenario_id}: hook limit exceeded")
    finally:
        for address in sorted(temporary_breakpoints):
            remote.remove_breakpoint(address)


def _verify_stage0_observations(
    remote: GdbRemote,
    case: Stage0Case,
    valid_container: bytes,
    stock_init_control: list[int] | None,
    stage1_observation: dict[str, int] | None,
) -> None:
    if case.observe_stock_init:
        if stock_init_control != list(case.expected_control):
            raise QemuExecutionError(
                f"{case.scenario_id}: stock init observed {stock_init_control!r}"
            )
    elif stock_init_control is not None:
        raise QemuExecutionError(
            f"{case.scenario_id}: unexpected stock init observation"
        )

    if case.stage1_event is None:
        if stage1_observation is not None:
            raise QemuExecutionError(
                f"{case.scenario_id}: unexpected stage-1 execution"
            )
    else:
        expected_observation = {
            "event": case.stage1_event,
            "control": CONTROL_BASE,
            "entry_before_call": case.expected_entry_at_stage1,
        }
        if stage1_observation != expected_observation:
            raise QemuExecutionError(
                f"{case.scenario_id}: stage-1 observation "
                f"{stage1_observation!r} does not match {expected_observation!r}"
            )
    if case.expect_loaded_file:
        loaded = remote.read_memory(STAGE1_BUFFER, len(valid_container))
        if loaded != valid_container:
            raise QemuExecutionError(f"{case.scenario_id}: loaded MFD1 bytes changed")


def _execute_stage0_case(
    remote: GdbRemote,
    stage0: bytes,
    valid_container: bytes,
    case: Stage0Case,
) -> dict[str, Any]:
    remote.write_memory(STAGE0_BASE, stage0)
    remote.write_memory(STAGE0_STOCK_INIT, RETURN_42_STUB)
    remote.write_memory(
        CONTROL_BASE,
        b"".join(value.to_bytes(4, "little") for value in case.initial_control),
    )
    remote.write_memory(STAGE1_BUFFER, bytes(STAGE1_CAPACITY))
    if case.preload_container:
        remote.write_memory(STAGE1_BUFFER, valid_container)

    guard = bytes([0xA5]) * 0x100
    remote.write_memory(STACK_TOP - 0x80, guard)
    files = {} if case.file_data is None else {"/x/MFD1": case.file_data}
    hooks = AbiHooks(
        files,
        service_results=dict(case.service_results),
        read_results=(
            {"/x/MFD1": list(case.read_results)} if case.read_results else None
        ),
    )
    seed_registers(
        remote,
        pc=case.entry,
        arguments={4: case.selector, 5: 0x55555555, 6: 0x66666666, 7: 0x77777777},
    )

    stop, registers, stock_init_control, stage1_observation = _run_stage0_loop(
        remote, case, hooks
    )
    hooks.require_scripts_consumed(case.scenario_id)
    require_registers_preserved(registers, special=True, scenario=case.scenario_id)
    if registers[0] != 42:
        raise QemuExecutionError(
            f"{case.scenario_id}: stock result changed to {registers[0]:#x}"
        )

    control_words = decode_u32_words(remote.read_memory(CONTROL_BASE, 16))
    if control_words != list(case.expected_control):
        raise QemuExecutionError(
            f"{case.scenario_id}: control words {control_words!r} do not match "
            f"{case.expected_control!r}"
        )
    call_sequence = [call["service"] for call in hooks.calls]
    if stage1_observation is not None:
        call_sequence.append("stage1")
    if call_sequence != list(case.expected_calls):
        raise QemuExecutionError(
            f"{case.scenario_id}: call sequence {call_sequence!r} does not match "
            f"{case.expected_calls!r}"
        )
    _verify_stage0_observations(
        remote, case, valid_container, stock_init_control, stage1_observation
    )

    lower_guard = remote.read_memory(STACK_TOP - 0x80, 0x50)
    upper_guard = remote.read_memory(STACK_TOP, 0x80)
    if lower_guard != bytes([0xA5]) * 0x50 or upper_guard != bytes([0xA5]) * 0x80:
        raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

    details: dict[str, Any] = {
        "ghidra_scenario": case.scenario_id,
        "control_words": [hex32(value) for value in control_words],
        "call_sequence": call_sequence,
    }
    if stock_init_control is not None:
        details["stock_init_control"] = [hex32(value) for value in stock_init_control]
    if stage1_observation is not None:
        details["stage1_observation"] = {
            key: hex32(value) for key, value in stage1_observation.items()
        }
    if case.file_data is not None:
        details["file"] = {
            "size_bytes": len(case.file_data),
            "sha256": sha256_bytes(case.file_data),
        }
    return scenario_result(
        f"stage0:{case.scenario_id}",
        stop,
        registers,
        [
            case.contract,
            "the stock result and callee-saved registers are preserved",
            "the stack returns to its guarded boundary",
            "the control block and exact ABI call sequence match the contract",
        ],
        **details,
    )


def execute_stage0_cases(
    remote: GdbRemote, stage0: bytes, valid_container: bytes
) -> list[dict[str, Any]]:
    cases = build_stage0_cases(valid_container)
    if tuple(case.scenario_id for case in cases) != STAGE0_GHIDRA_SCENARIOS:
        raise QemuExecutionError("stage-0 scenario inventory differs from Ghidra")
    return [
        _execute_stage0_case(remote, stage0, valid_container, case) for case in cases
    ]

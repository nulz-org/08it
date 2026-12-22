"""Stage-1 USB-commit, worker, and callback scenario case matrices."""

from __future__ import annotations

from dataclasses import dataclass

from tools._qemu_sh4_execution.constants import (
    MODULE_BASE,
    OLD_MODULE_BASE,
    STAGE1_CALLBACK_ACTIVE_RELOAD,
    STAGE1_CALLBACK_ENTRY_RELOAD,
    STAGE1_CALLBACK_SECOND_BLOCK_LOAD,
)
from tools._qemu_sh4_execution.stage1_validation_cases import (
    build_stage1_fixture_module,
)


@dataclass(frozen=True)
class Stage1DynamicModule:
    name: str
    base: int
    image: bytes

    @property
    def event_offset(self) -> int:
        return int.from_bytes(self.image[0x1C:0x20], "little")

    @property
    def callback_offset(self) -> int:
        return int.from_bytes(self.image[0x20:0x24], "little")

    @property
    def event_entry(self) -> int:
        return self.base + self.event_offset

    @property
    def callback_entry(self) -> int:
        if self.callback_offset == 0:
            return 0
        return self.base + self.callback_offset

    @property
    def can_count(self) -> int:
        return int.from_bytes(self.image[0x2C:0x2E], "little")

    @property
    def can_ids(self) -> tuple[int, ...]:
        return tuple(
            int.from_bytes(self.image[0x40 + index * 2 : 0x42 + index * 2], "little")
            for index in range(self.can_count)
        )


def build_stage1_dynamic_module(
    name: str, base: int, can_count: int
) -> Stage1DynamicModule:
    return Stage1DynamicModule(name, base, build_stage1_fixture_module(can_count))


@dataclass(frozen=True)
class Stage1UsbCommitCase:
    scenario_id: str
    module: Stage1DynamicModule
    contract: str
    read_results: tuple[int, ...] = ()
    cache_result: int = 0
    prepare_result: int = 0
    registered_count: int = 0
    registered_ids: tuple[int, ...] = ()
    registration_locked: int = 0
    expected_publish: bool = False
    expected_free: bool = False


def build_stage1_usb_commit_cases() -> list[Stage1UsbCommitCase]:
    candidate_two = build_stage1_dynamic_module("candidate", MODULE_BASE, 2)
    candidate_zero = build_stage1_dynamic_module("candidate", MODULE_BASE, 0)
    candidate_one = build_stage1_dynamic_module("candidate", MODULE_BASE, 1)
    return [
        Stage1UsbCommitCase(
            "usb-cache-failure",
            candidate_two,
            "a nonzero cache result rejects and frees a validated candidate",
            cache_result=1,
            expected_free=True,
        ),
        Stage1UsbCommitCase(
            "usb-prepare-failure",
            candidate_two,
            "a nonzero candidate prepare result rejects and frees the module",
            prepare_result=1,
            expected_free=True,
        ),
        Stage1UsbCommitCase(
            "usb-publish-candidate",
            candidate_two,
            "partial reads publish a prepared two-ID candidate and generation",
            read_results=(17, 23, len(candidate_two.image) - 40, 0),
            expected_publish=True,
        ),
        Stage1UsbCommitCase(
            "usb-publish-no-can-candidate",
            candidate_zero,
            "a zero-ID candidate publishes no callback entry",
            expected_publish=True,
        ),
        Stage1UsbCommitCase(
            "usb-publish-one-can-candidate",
            candidate_one,
            "a one-ID candidate validates its aligned padding and publishes",
            expected_publish=True,
        ),
        Stage1UsbCommitCase(
            "usb-locked-can-set",
            candidate_two,
            "a candidate matching the locked CAN set publishes successfully",
            registered_count=2,
            registered_ids=(0x123, 0x456),
            registration_locked=1,
            expected_publish=True,
        ),
    ]


@dataclass(frozen=True)
class Stage1WorkerCase:
    scenario_id: str
    contract: str
    pending: Stage1DynamicModule | None = None
    active: Stage1DynamicModule | None = None
    callback_inflight: int = 0
    callback_blocked: int = 0
    active_generation: int = 0
    pending_generation: int = 0
    registered_count: int = 0
    registered_ids: tuple[int, ...] = ()
    registration_locked: int = 0
    registration_started: int = 0
    handles: tuple[int, ...] = ()
    can_register_results: tuple[int, ...] = ()
    can_start_results: tuple[int, ...] = ()
    dynamic_results: tuple[tuple[str, int], ...] = ()
    expected_calls: tuple[str, ...] = ()
    expected_words: tuple[tuple[int, int], ...] = ()
    expected_registered_ids: tuple[int, ...] = ()
    expected_handles: tuple[int, ...] = ()
    expected_register_ids: tuple[int, ...] = ()
    expected_start_handles: tuple[int, ...] = ()
    expected_free_addresses: tuple[int, ...] = ()


def build_stage1_worker_cases() -> list[Stage1WorkerCase]:
    candidate_two = build_stage1_dynamic_module("candidate", MODULE_BASE, 2)
    candidate_one = build_stage1_dynamic_module("candidate", MODULE_BASE, 1)
    candidate_zero = build_stage1_dynamic_module("candidate", MODULE_BASE, 0)
    old_zero = build_stage1_dynamic_module("old", OLD_MODULE_BASE, 0)
    return [
        Stage1WorkerCase(
            "worker-defers-inflight",
            "an in-flight callback retains the pending module and callback block",
            pending=candidate_two,
            callback_inflight=1,
            expected_words=((0x1C, MODULE_BASE), (0x30, 1), (0x34, 1)),
        ),
        Stage1WorkerCase(
            "worker-initial-registration-and-activation",
            "two CAN IDs register and start before candidate activation and work",
            pending=candidate_two,
            can_register_results=(11, 12),
            can_start_results=(0, 0),
            expected_calls=(
                "can_register",
                "can_start",
                "can_register",
                "can_start",
                "candidate:1",
                "candidate:2",
            ),
            expected_words=(
                (0x10, MODULE_BASE),
                (0x1C, 0),
                (0x34, 0),
                (0x4C, 2),
                (0xD4, 1),
                (0xD8, 2),
            ),
            expected_registered_ids=(0x123, 0x456),
            expected_handles=(11, 12),
            expected_register_ids=(0x123, 0x456),
            expected_start_handles=(11, 12),
        ),
        Stage1WorkerCase(
            "worker-zero-id-activation",
            "a zero-ID candidate locks an empty set and activates without CAN calls",
            pending=candidate_zero,
            expected_calls=("candidate:1", "candidate:2"),
            expected_words=(
                (0x10, MODULE_BASE),
                (0x1C, 0),
                (0x4C, 0),
                (0xD4, 1),
                (0xD8, 0),
            ),
        ),
        Stage1WorkerCase(
            "worker-existing-complete-registration",
            "a completed locked registration activates without duplicate CAN calls",
            pending=candidate_two,
            registered_count=2,
            registered_ids=(0x123, 0x456),
            registration_locked=1,
            registration_started=2,
            handles=(11, 12),
            expected_calls=("candidate:1", "candidate:2"),
            expected_words=(
                (0x10, MODULE_BASE),
                (0x1C, 0),
                (0x4C, 2),
                (0xD4, 1),
                (0xD8, 2),
            ),
            expected_registered_ids=(0x123, 0x456),
            expected_handles=(11, 12),
        ),
        Stage1WorkerCase(
            "worker-register-failure",
            "a zero registration handle retains the pending module for retry",
            pending=candidate_one,
            can_register_results=(0,),
            expected_calls=("can_register",),
            expected_words=(
                (0x10, 0),
                (0x1C, MODULE_BASE),
                (0x34, 1),
                (0x4C, 1),
                (0xD4, 1),
                (0xD8, 0),
            ),
            expected_registered_ids=(0x123,),
            expected_handles=(0,),
            expected_register_ids=(0x123,),
        ),
        Stage1WorkerCase(
            "worker-start-failure-retains-handle",
            "a start failure retains its new handle without advancing the count",
            pending=candidate_one,
            can_register_results=(21,),
            can_start_results=(1,),
            expected_calls=("can_register", "can_start"),
            expected_words=(
                (0x1C, MODULE_BASE),
                (0x34, 1),
                (0x4C, 1),
                (0xD4, 1),
                (0xD8, 0),
            ),
            expected_registered_ids=(0x123,),
            expected_handles=(21,),
            expected_register_ids=(0x123,),
            expected_start_handles=(21,),
        ),
        Stage1WorkerCase(
            "worker-start-retry-with-retained-handle",
            "a retained handle retries start without another registration",
            pending=candidate_one,
            registered_count=1,
            registered_ids=(0x123,),
            registration_locked=1,
            handles=(21,),
            can_start_results=(0,),
            expected_calls=("can_start", "candidate:1", "candidate:2"),
            expected_words=(
                (0x10, MODULE_BASE),
                (0x1C, 0),
                (0x34, 0),
                (0x4C, 1),
                (0xD4, 1),
                (0xD8, 1),
            ),
            expected_registered_ids=(0x123,),
            expected_handles=(21,),
            expected_start_handles=(21,),
        ),
        Stage1WorkerCase(
            "worker-activation-failure",
            "a failed candidate activation clears, unblocks, and frees the pending module",
            pending=candidate_zero,
            dynamic_results=(("candidate:1", 1),),
            expected_calls=("candidate:1", "free"),
            expected_words=(
                (0x10, 0),
                (0x1C, 0),
                (0x34, 0),
                (0x4C, 0),
                (0xD4, 1),
            ),
            expected_free_addresses=(MODULE_BASE,),
        ),
        Stage1WorkerCase(
            "worker-replacement-success",
            "a prepared candidate replaces the old module and retires it after publication",
            pending=candidate_zero,
            active=old_zero,
            active_generation=7,
            pending_generation=8,
            registration_locked=1,
            expected_calls=(
                "candidate:1",
                "old:3",
                "free",
                "candidate:2",
            ),
            expected_words=(
                (0x10, MODULE_BASE),
                (0x1C, 0),
                (0x34, 0),
                (0x38, 8),
                (0x3C, 8),
                (0xD4, 1),
            ),
            expected_free_addresses=(OLD_MODULE_BASE,),
        ),
        Stage1WorkerCase(
            "worker-deactivation-failure",
            "an old-module deactivation failure restores old work and rejects the candidate",
            pending=candidate_zero,
            active=old_zero,
            registration_locked=1,
            dynamic_results=(("old:3", 1),),
            expected_calls=(
                "candidate:1",
                "old:3",
                "candidate:3",
                "free",
                "old:2",
            ),
            expected_words=(
                (0x10, OLD_MODULE_BASE),
                (0x1C, 0),
                (0x34, 0),
                (0xD4, 1),
            ),
            expected_free_addresses=(MODULE_BASE,),
        ),
        Stage1WorkerCase(
            "worker-active-only",
            "an active module without a pending candidate receives one worker event",
            active=old_zero,
            expected_calls=("old:2",),
            expected_words=((0x10, OLD_MODULE_BASE), (0x1C, 0)),
        ),
    ]


@dataclass(frozen=True)
class Stage1CallbackCase:
    scenario_id: str
    contract: str
    active: Stage1DynamicModule | None = None
    registered_count: int = 0
    registered_ids: tuple[int, ...] = ()
    handles: tuple[int, ...] = ()
    callback_blocked: int = 0
    callback_can_id: int = 0x123
    callback_event: int = 0x0100
    mutation_pc: int | None = None
    mutation_offset: int = 0
    expected_calls: tuple[str, ...] = ()
    expected_words: tuple[tuple[int, int], ...] = ((0x30, 0),)
    expected_drain: bool = False


def build_stage1_callback_cases() -> list[Stage1CallbackCase]:
    old_one = build_stage1_dynamic_module("old", OLD_MODULE_BASE, 1)
    drain_calls = ("can_read", "can_clear")
    return [
        Stage1CallbackCase(
            "callback-empty-set",
            "an empty registered set returns before handle and module access",
        ),
        Stage1CallbackCase(
            "callback-id-not-found",
            "an unknown CAN ID returns without manager or module calls",
            registered_count=2,
            registered_ids=(0x123, 0x456),
            handles=(11, 12),
            callback_can_id=0x555,
        ),
        Stage1CallbackCase(
            "callback-missing-handle",
            "a registered ID with a zero handle returns before dispatch",
            registered_count=1,
            registered_ids=(0x123,),
            handles=(0,),
        ),
        Stage1CallbackCase(
            "callback-blocked-non-receive",
            "a blocked non-receive event returns without draining manager state",
            active=old_one,
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            callback_blocked=1,
            callback_event=0x0200,
            expected_words=((0x30, 0), (0x34, 1)),
        ),
        Stage1CallbackCase(
            "callback-blocked-receive-drain",
            "a blocked receive event drains and clears its retained handle",
            active=old_one,
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            callback_blocked=1,
            expected_calls=drain_calls,
            expected_words=((0x30, 0), (0x34, 1)),
            expected_drain=True,
        ),
        Stage1CallbackCase(
            "callback-no-active-drain",
            "a receive event without an active module drains manager state",
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            expected_calls=drain_calls,
            expected_words=((0x10, 0), (0x30, 0)),
            expected_drain=True,
        ),
        Stage1CallbackCase(
            "callback-dynamic-dispatch",
            "a stable active snapshot dispatches the dynamic callback under one lease",
            active=old_one,
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            expected_calls=("old:callback",),
            expected_words=(
                (0x10, OLD_MODULE_BASE),
                (0x18, old_one.callback_entry),
                (0x30, 0),
                (0x34, 0),
            ),
        ),
        Stage1CallbackCase(
            "callback-block-race-drain",
            "a callback block published after lease acquisition releases and drains",
            active=old_one,
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            mutation_pc=STAGE1_CALLBACK_SECOND_BLOCK_LOAD,
            mutation_offset=0x34,
            expected_calls=drain_calls,
            expected_words=((0x30, 0), (0x34, 1)),
            expected_drain=True,
        ),
        Stage1CallbackCase(
            "callback-active-disappears",
            "an active base cleared after lease acquisition releases and drains",
            active=old_one,
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            mutation_pc=STAGE1_CALLBACK_ACTIVE_RELOAD,
            mutation_offset=0x10,
            expected_calls=drain_calls,
            expected_words=((0x10, 0), (0x30, 0)),
            expected_drain=True,
        ),
        Stage1CallbackCase(
            "callback-entry-disappears",
            "a callback entry cleared after lease acquisition releases and drains",
            active=old_one,
            registered_count=1,
            registered_ids=(0x123,),
            handles=(11,),
            mutation_pc=STAGE1_CALLBACK_ENTRY_RELOAD,
            mutation_offset=0x18,
            expected_calls=drain_calls,
            expected_words=(
                (0x10, OLD_MODULE_BASE),
                (0x18, 0),
                (0x30, 0),
            ),
            expected_drain=True,
        ),
    ]

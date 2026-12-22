"""MFM1 console-module allocation, cancellation, and adoption scenario cases."""

from __future__ import annotations

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    MFM1_DESCRIPTOR_SLOT_0,
    MFM1_DESCRIPTOR_SLOT_1,
    MFM1_STATE_MAGIC,
    OLD_MODULE_BASE,
)
from tools._qemu_sh4_execution.mfm1_models import (
    Mfm1Case,
    console_mfm1_case,
    console_module_adopt_case,
    direct_candidate_prepare_case,
)


def _build_console_alloc_cases() -> list[Mfm1Case]:
    allocate = console_mfm1_case(
        "console-module-allocate",
        6,
        "event 6 owns one exact aligned 65536-byte candidate allocation",
    )
    allocate.expected_return = OLD_MODULE_BASE
    allocate.expected_state = ((0x38, OLD_MODULE_BASE),)
    allocate.expected_malloc_calls = 1
    allocate.expected_free_addresses = ()

    allocate_identity = console_mfm1_case(
        "console-module-allocate-identity-mismatch",
        6,
        "allocation requires the exact active control and service identity",
    )
    allocate_identity.event_control = CONTROL_BASE + 4
    allocate_identity.expected_return = -1
    allocate_identity.expected_malloc_calls = 0

    allocate_descriptor_pending = console_mfm1_case(
        "console-module-allocate-descriptor-pending",
        6,
        "allocation rejects a pending descriptor generation",
    )
    allocate_descriptor_pending.pending_address = MFM1_DESCRIPTOR_SLOT_1
    allocate_descriptor_pending.expected_return = -1
    allocate_descriptor_pending.expected_malloc_calls = 0

    allocate_existing = console_mfm1_case(
        "console-module-allocate-existing",
        6,
        "allocation rejects a second module-owned candidate",
    )
    allocate_existing.console_candidate = OLD_MODULE_BASE
    allocate_existing.expected_return = -1
    allocate_existing.expected_malloc_calls = 0

    allocate_blocked = console_mfm1_case(
        "console-module-allocate-callback-blocked",
        6,
        "allocation rejects an existing callback block",
    )
    allocate_blocked.callback_blocked = True
    allocate_blocked.expected_return = -1
    allocate_blocked.expected_malloc_calls = 0

    allocate_inflight = console_mfm1_case(
        "console-module-allocate-callback-inflight",
        6,
        "allocation requires no callback or active-code lease in flight",
    )
    allocate_inflight.callback_inflight = 1
    allocate_inflight.expected_return = -1
    allocate_inflight.expected_malloc_calls = 0

    allocate_zero = console_mfm1_case(
        "console-module-allocate-zero",
        6,
        "a zero allocator result is rejected without ownership publication",
    )
    allocate_zero.malloc_result = 0
    allocate_zero.expected_return = -1
    allocate_zero.expected_malloc_calls = 1
    allocate_zero.expected_free_addresses = ()

    allocate_misaligned = console_mfm1_case(
        "console-module-allocate-misaligned",
        6,
        "a misaligned allocation is freed before rejection",
    )
    allocate_misaligned.malloc_result = OLD_MODULE_BASE + 2
    allocate_misaligned.expected_return = -1
    allocate_misaligned.expected_malloc_calls = 1
    allocate_misaligned.expected_free_addresses = (OLD_MODULE_BASE + 2,)

    allocate_wrapped = console_mfm1_case(
        "console-module-allocate-wrapped",
        6,
        "an allocation whose 65536-byte interval wraps is freed before rejection",
    )
    allocate_wrapped.malloc_result = 0xFFFF0000
    allocate_wrapped.expected_return = -1
    allocate_wrapped.expected_malloc_calls = 1
    allocate_wrapped.expected_free_addresses = (0xFFFF0000,)

    return [
        allocate,
        allocate_identity,
        allocate_descriptor_pending,
        allocate_existing,
        allocate_blocked,
        allocate_inflight,
        allocate_zero,
        allocate_misaligned,
        allocate_wrapped,
    ]


def _build_console_cancel_cases() -> list[Mfm1Case]:
    cancel_missing = console_mfm1_case(
        "console-module-cancel-missing",
        8,
        "event 8 rejects cancellation when no candidate is owned",
    )
    cancel_missing.expected_return = -1
    cancel_missing.expected_free_addresses = ()

    cancel_identity = console_mfm1_case(
        "console-module-cancel-identity-mismatch",
        8,
        "cancellation repeats the exact active identity gate",
    )
    cancel_identity.event_control = CONTROL_BASE + 4
    cancel_identity.console_candidate = OLD_MODULE_BASE
    cancel_identity.expected_return = -1
    cancel_identity.expected_free_addresses = ()

    cancel = console_mfm1_case(
        "console-module-cancel",
        8,
        "event 8 clears ownership before freeing the exact candidate",
    )
    cancel.console_candidate = OLD_MODULE_BASE
    cancel.expected_return = 0
    cancel.expected_state = ((0x38, 0),)
    cancel.expected_free_addresses = (OLD_MODULE_BASE,)

    deactivate_candidate = console_mfm1_case(
        "console-module-deactivate-cleans-candidate",
        3,
        "event 3 clears and frees an untransferred owned candidate",
    )
    deactivate_candidate.console_candidate = OLD_MODULE_BASE
    deactivate_candidate.expected_return = 0
    deactivate_candidate.expected_state = ((0x38, 0),)
    deactivate_candidate.expected_free_addresses = (OLD_MODULE_BASE,)

    return [
        cancel_missing,
        cancel_identity,
        cancel,
        deactivate_candidate,
    ]


def build_console_alloc_and_cancel_cases() -> list[Mfm1Case]:
    return [*_build_console_alloc_cases(), *_build_console_cancel_cases()]


def build_console_adopt_cases(code: bytes) -> list[Mfm1Case]:
    direct_prepare = direct_candidate_prepare_case(
        "console-module-prepare-from-active",
        "event 9 authenticates and inherits the active runtime descriptor state",
    )
    direct_prepare.expected_return = 0
    direct_prepare.expected_state = (
        (0x00, MFM1_STATE_MAGIC),
        (0x04, MFM1_DESCRIPTOR_SLOT_0),
        (0x38, 0),
    )

    direct_prepare_slot_one = direct_candidate_prepare_case(
        "console-module-prepare-from-active-slot-one",
        "event 9 accepts the second exact fixed descriptor slot",
    )
    direct_prepare_slot_one.descriptor_address = MFM1_DESCRIPTOR_SLOT_1
    direct_prepare_slot_one.event_arg5 = MFM1_DESCRIPTOR_SLOT_1
    direct_prepare_slot_one.expected_return = 0
    direct_prepare_slot_one.expected_state = ((0x04, MFM1_DESCRIPTOR_SLOT_1),)

    direct_prepare_control = direct_candidate_prepare_case(
        "console-module-prepare-control-mismatch",
        "event 9 rejects a control argument outside the exact fixed block",
    )
    direct_prepare_control.event_control = CONTROL_BASE + 4
    direct_prepare_control.expected_return = -1

    adopt_cache = console_module_adopt_case(
        "console-module-adopt-cache-failure",
        code,
        "event 7 frees the candidate when cache synchronization fails",
    )
    adopt_cache.cache_sync_result = -1
    adopt_cache.expected_return = -1
    adopt_cache.expected_free_addresses = (OLD_MODULE_BASE,)
    adopt_cache.expected_cache_calls = 1

    adopt_identity = console_module_adopt_case(
        "console-module-adopt-identity-mismatch",
        code,
        "event 7 repeats exact active identity checks before transfer",
    )
    adopt_identity.event_control = CONTROL_BASE + 4
    adopt_identity.expected_return = -1
    adopt_identity.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_descriptor_pending = console_module_adopt_case(
        "console-module-adopt-descriptor-pending",
        code,
        "event 7 rejects transfer while an MFDP replacement is pending",
    )
    adopt_descriptor_pending.pending_address = MFM1_DESCRIPTOR_SLOT_1
    adopt_descriptor_pending.expected_return = -1
    adopt_descriptor_pending.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_blocked = console_module_adopt_case(
        "console-module-adopt-already-blocked",
        code,
        "event 7 rejects an already blocked callback path",
    )
    adopt_blocked.callback_blocked = True
    adopt_blocked.expected_return = -1
    adopt_blocked.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_missing = console_mfm1_case(
        "console-module-adopt-missing-candidate",
        7,
        "event 7 rejects adoption without an owned allocation",
    )
    adopt_missing.event_arg5 = 0x44
    adopt_missing.expected_return = -1
    adopt_missing.expected_free_addresses = ()

    adopt_prepare_failure = console_module_adopt_case(
        "console-module-adopt-prepare-failure",
        code,
        "a candidate event-9 failure frees the allocation before publication",
    )
    adopt_prepare_failure.candidate_prepare_result = -1
    adopt_prepare_failure.expected_return = -1
    adopt_prepare_failure.expected_free_addresses = (OLD_MODULE_BASE,)
    adopt_prepare_failure.expected_candidate_prepare_calls = 1

    adopt_inflight = console_module_adopt_case(
        "console-module-adopt-callback-inflight",
        code,
        "a nonzero in-flight callback releases the block and rejects transfer",
    )
    adopt_inflight.callback_inflight = 1
    adopt_inflight.expected_return = -1
    adopt_inflight.expected_control = ((0x34, 0),)
    adopt_inflight.expected_free_addresses = (OLD_MODULE_BASE,)

    return [
        direct_prepare,
        direct_prepare_slot_one,
        direct_prepare_control,
        adopt_cache,
        adopt_identity,
        adopt_descriptor_pending,
        adopt_blocked,
        adopt_missing,
        adopt_prepare_failure,
        adopt_inflight,
    ]


def build_console_adopt_race_and_commit_cases(code: bytes) -> list[Mfm1Case]:
    adopt_active_race = console_module_adopt_case(
        "console-module-adopt-active-race",
        code,
        "an active-base change after candidate preparation aborts transfer",
    )
    adopt_active_race.mutate_active_after_candidate_prepare = True
    adopt_active_race.expected_return = -1
    adopt_active_race.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_event_race = console_module_adopt_case(
        "console-module-adopt-active-event-race",
        code,
        "an active-event change after candidate preparation aborts transfer",
    )
    adopt_event_race.mutate_active_event_after_candidate_prepare = True
    adopt_event_race.expected_return = -1
    adopt_event_race.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_stage1_race = console_module_adopt_case(
        "console-module-adopt-stage1-pending-race",
        code,
        "a stage-1 pending publication race aborts transfer",
    )
    adopt_stage1_race.mutate_stage1_pending_after_candidate_prepare = True
    adopt_stage1_race.expected_return = -1
    adopt_stage1_race.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_descriptor_race = console_module_adopt_case(
        "console-module-adopt-descriptor-pending-race",
        code,
        "an MFDP pending publication race aborts transfer",
    )
    adopt_descriptor_race.mutate_descriptor_pending_after_candidate_prepare = True
    adopt_descriptor_race.expected_return = -1
    adopt_descriptor_race.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_owner_race = console_module_adopt_case(
        "console-module-adopt-candidate-owner-race",
        code,
        "a candidate ownership change after preparation aborts transfer",
    )
    adopt_owner_race.mutate_candidate_owner_after_candidate_prepare = True
    adopt_owner_race.expected_return = -1
    adopt_owner_race.expected_free_addresses = ()

    adopt_callback_blocked_race = console_module_adopt_case(
        "console-module-adopt-callback-blocked-race",
        code,
        "a concurrent stage1_worker callback block after preparation aborts without clearing the lock",
    )
    adopt_callback_blocked_race.mutate_callback_blocked_after_candidate_prepare = True
    adopt_callback_blocked_race.expected_return = -1
    adopt_callback_blocked_race.expected_free_addresses = (OLD_MODULE_BASE,)
    adopt_callback_blocked_race.expected_control = ((0x34, 0x81),)

    adopt_size_low = console_module_adopt_case(
        "console-module-adopt-size-low",
        code,
        "event 7 rejects a candidate size below the complete header and code bound",
    )
    adopt_size_low.event_arg5 = 0x41
    adopt_size_low.expected_return = -1
    adopt_size_low.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_size_high = console_module_adopt_case(
        "console-module-adopt-size-high",
        code,
        "event 7 rejects the 65536-byte allocation sentinel as a module size",
    )
    adopt_size_high.event_arg5 = 0x10000
    adopt_size_high.expected_return = -1
    adopt_size_high.expected_free_addresses = (OLD_MODULE_BASE,)

    adopt_success = console_module_adopt_case(
        "console-module-adopt-success",
        code,
        "event 7 publishes the prepared candidate through the stage-1 pending protocol",
    )
    adopt_success.expected_return = 0
    adopt_success.expected_state = ((0x38, 0),)
    adopt_success.expected_control = (
        (0x1C, OLD_MODULE_BASE),
        (0x20, OLD_MODULE_BASE + 0x44),
        (0x24, OLD_MODULE_BASE + 0x1F8),
        (0x30, 0),
        (0x34, 1),
        (0x3C, 1),
    )
    adopt_success.expected_free_addresses = ()
    adopt_success.expected_cache_calls = 1
    adopt_success.expected_candidate_prepare_calls = 1

    return [
        adopt_active_race,
        adopt_event_race,
        adopt_stage1_race,
        adopt_descriptor_race,
        adopt_owner_race,
        adopt_callback_blocked_race,
        adopt_size_low,
        adopt_size_high,
        adopt_success,
    ]

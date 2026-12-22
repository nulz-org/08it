"""MFM1 event-lifecycle and MFDP transport scenario case matrices."""

from __future__ import annotations

from tools._qemu_sh4_execution.constants import (
    CONTROL_BASE,
    EXPECTED_MODULE_CODE_SIZE,
    MFM1_DESCRIPTOR_SLOT_0,
    MFM1_DESCRIPTOR_SLOT_1,
    MFM1_STATE_MAGIC,
    STAGE1_SERVICE_TABLE,
)
from tools._qemu_sh4_execution.mfm1_console_validate_cases import (
    build_mfm1_console_module_cases,
)
from tools._qemu_sh4_execution.mfm1_models import (
    Mfm1Case,
    console_mfm1_case,
    default_mfdp,
    prepare_mfm1_case,
    prepared_mfm1_case,
    replacement_mfm1_case,
    target_mfdp,
)


def _build_mfm1_lifecycle_event_cases() -> list[Mfm1Case]:
    invalid = Mfm1Case(
        "event-invalid",
        "an event outside prepare, activate, worker, deactivate, query, and adopt fails closed",
        event=10,
        expected_return=-1,
        expected_calls=(),
    )
    activate_missing = Mfm1Case(
        "activate-unprepared",
        "activation requires the prepared-state publication magic",
        event=1,
        expected_return=-1,
        expected_calls=(),
    )
    activate = prepared_mfm1_case(
        "activate-prepared",
        "a prepared module marks itself active and clears runtime initialization",
    )
    activate.event = 1
    activate.expected_return = 0
    activate.expected_state = ((0x18, 1), (0x1C, 0))
    activate.expected_calls = ()

    worker_inactive = prepared_mfm1_case(
        "worker-inactive",
        "the worker rejects a module that has not been activated",
    )
    worker_inactive.event = 2
    worker_inactive.expected_return = -1
    worker_inactive.expected_calls = ()

    worker_wrong_base = prepared_mfm1_case(
        "worker-wrong-active-base",
        "the worker rejects a module that is not the manager's active base",
    )
    worker_wrong_base.event = 2
    worker_wrong_base.activated = True
    worker_wrong_base.active_module = False
    worker_wrong_base.expected_return = -1
    worker_wrong_base.expected_calls = ()

    initialize_failure = prepared_mfm1_case(
        "worker-initialize-failure-injection",
        "an injected runtime-initialization failure prevents worker execution",
    )
    initialize_failure.event = 2
    initialize_failure.activated = True
    initialize_failure.force_initialize_failure = True
    initialize_failure.expected_return = -1

    deactivate_idle = prepared_mfm1_case(
        "deactivate-idle",
        "deactivation of an uninitialized module succeeds without route writes",
    )
    deactivate_idle.event = 3
    deactivate_idle.expected_return = 0
    deactivate_idle.expected_state = ((0x18, 0), (0x1C, 0))
    deactivate_idle.expected_calls = ()

    deactivate_wrong = prepared_mfm1_case(
        "deactivate-wrong-base",
        "deactivation clears local state without changing routes owned by another module",
    )
    deactivate_wrong.event = 3
    deactivate_wrong.activated = True
    deactivate_wrong.initialized = True
    deactivate_wrong.active_module = False
    deactivate_wrong.expected_return = 0
    deactivate_wrong.expected_state = ((0x18, 0), (0x1C, 0))
    deactivate_wrong.expected_calls = ()

    deactivate = prepared_mfm1_case(
        "deactivate-disables-routes",
        "deactivation clears active scalar HMI routes owned by the module",
    )
    deactivate.event = 3
    deactivate.activated = True
    deactivate.initialized = True
    deactivate.replacement_descriptor = target_mfdp(default_mfdp())
    deactivate.pending_address = MFM1_DESCRIPTOR_SLOT_1
    deactivate.staging_address = MFM1_DESCRIPTOR_SLOT_1
    deactivate.seed_hmi = True
    deactivate.expected_return = 0
    deactivate.expected_state = (
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0),
        (0x30, 0),
    )
    deactivate.expected_hmi = ((3, 0, 0), (11, 0, 0))
    deactivate.expected_calls = ()

    return [
        invalid,
        activate_missing,
        activate,
        worker_inactive,
        worker_wrong_base,
        initialize_failure,
        deactivate_idle,
        deactivate_wrong,
        deactivate,
    ]


def _build_mfm1_console_query_cases() -> list[Mfm1Case]:
    query_slot_one = console_mfm1_case(
        "console-query-slot-one",
        4,
        "query returns and records the inactive fixed descriptor slot",
    )
    query_slot_one.expected_return = MFM1_DESCRIPTOR_SLOT_1
    query_slot_one.expected_state = ((0x30, MFM1_DESCRIPTOR_SLOT_1),)

    query_slot_zero = console_mfm1_case(
        "console-query-slot-zero",
        4,
        "query selects slot zero when slot one is active",
    )
    query_slot_zero.descriptor_address = MFM1_DESCRIPTOR_SLOT_1
    query_slot_zero.expected_return = MFM1_DESCRIPTOR_SLOT_0
    query_slot_zero.expected_state = ((0x30, MFM1_DESCRIPTOR_SLOT_0),)

    query_control = console_mfm1_case(
        "console-query-control-mismatch",
        4,
        "query rejects a control argument outside the exact active control block",
    )
    query_control.event_control = CONTROL_BASE + 4
    query_control.expected_return = -1

    query_service = console_mfm1_case(
        "console-query-service-mismatch",
        4,
        "query rejects a service argument outside the exact active table",
    )
    query_service.event_service = STAGE1_SERVICE_TABLE + 4
    query_service.expected_return = -1

    query_unprepared = Mfm1Case(
        "console-query-unprepared",
        "query requires the prepared-state publication magic",
        event=4,
        activated=True,
        initialized=True,
        expected_return=-1,
    )
    query_inactive = console_mfm1_case(
        "console-query-inactive", 4, "query requires module activation"
    )
    query_inactive.activated = False
    query_inactive.expected_return = -1
    query_uninitialized = console_mfm1_case(
        "console-query-uninitialized",
        4,
        "query requires an initialized runtime",
    )
    query_uninitialized.initialized = False
    query_uninitialized.expected_return = -1
    query_wrong_base = console_mfm1_case(
        "console-query-active-base-mismatch",
        4,
        "query requires the manager's exact active module base",
    )
    query_wrong_base.active_module = False
    query_wrong_base.expected_return = -1
    query_wrong_event = console_mfm1_case(
        "console-query-active-event-mismatch",
        4,
        "query binds the active event entry to the module header",
    )
    query_wrong_event.active_event_matches = False
    query_wrong_event.expected_return = -1
    query_stage1_pending = console_mfm1_case(
        "console-query-mfm1-pending",
        4,
        "query rejects a concurrent MFM1 replacement",
    )
    query_stage1_pending.stage1_pending = True
    query_stage1_pending.expected_return = -1
    query_descriptor_pending = console_mfm1_case(
        "console-query-mfdp-pending",
        4,
        "query rejects a second pending MFDP replacement",
    )
    query_descriptor_pending.replacement_descriptor = target_mfdp(default_mfdp())
    query_descriptor_pending.pending_address = MFM1_DESCRIPTOR_SLOT_1
    query_descriptor_pending.expected_return = -1
    query_invalid_active = console_mfm1_case(
        "console-query-invalid-active-slot",
        4,
        "query rejects an active descriptor outside the two fixed slots",
    )
    query_invalid_active.descriptor_address = MFM1_DESCRIPTOR_SLOT_0 + 4
    query_invalid_active.expected_return = -1

    return [
        query_slot_one,
        query_slot_zero,
        query_control,
        query_service,
        query_unprepared,
        query_inactive,
        query_uninitialized,
        query_wrong_base,
        query_wrong_event,
        query_stage1_pending,
        query_descriptor_pending,
        query_invalid_active,
    ]


def _build_mfm1_console_descriptor_adopt_cases() -> list[Mfm1Case]:
    adopt_without_query = console_mfm1_case(
        "console-adopt-without-query",
        5,
        "adopt requires a slot returned by query",
    )
    adopt_without_query.event_arg5 = len(default_mfdp())
    adopt_without_query.expected_return = -1
    adopt_control = console_mfm1_case(
        "console-adopt-control-mismatch",
        5,
        "adopt repeats the exact active identity checks",
    )
    adopt_control.event_control = CONTROL_BASE + 4
    adopt_control.event_arg5 = len(default_mfdp())
    adopt_control.expected_return = -1
    adopt_pending = replacement_mfm1_case(
        "console-adopt-mfdp-pending",
        5,
        MFM1_DESCRIPTOR_SLOT_0,
        MFM1_DESCRIPTOR_SLOT_1,
        "adopt rejects an existing pending descriptor",
    )
    adopt_pending.pending_address = MFM1_DESCRIPTOR_SLOT_1
    adopt_pending.staging_address = MFM1_DESCRIPTOR_SLOT_1
    adopt_pending.event_arg5 = len(adopt_pending.replacement_descriptor or b"")
    adopt_pending.expected_return = -1
    adopt_active = console_mfm1_case(
        "console-adopt-active-slot",
        5,
        "adopt rejects the active descriptor slot",
    )
    adopt_active.staging_address = MFM1_DESCRIPTOR_SLOT_0
    adopt_active.event_arg5 = len(default_mfdp())
    adopt_active.expected_return = -1
    adopt_invalid_slot = console_mfm1_case(
        "console-adopt-invalid-slot",
        5,
        "adopt rejects a staging address outside the two fixed slots",
    )
    adopt_invalid_slot.staging_address = MFM1_DESCRIPTOR_SLOT_0 + 4
    adopt_invalid_slot.event_arg5 = len(default_mfdp())
    adopt_invalid_slot.expected_return = -1
    adopt_invalid_size = replacement_mfm1_case(
        "console-adopt-invalid-size",
        5,
        MFM1_DESCRIPTOR_SLOT_0,
        MFM1_DESCRIPTOR_SLOT_1,
        "adopt rejects the exact stack size outside the MFDP bounds",
    )
    adopt_invalid_size.staging_address = MFM1_DESCRIPTOR_SLOT_1
    adopt_invalid_size.event_arg5 = 0
    adopt_invalid_size.expected_return = -1
    adopt_slot_one = replacement_mfm1_case(
        "console-adopt-slot-one",
        5,
        MFM1_DESCRIPTOR_SLOT_0,
        MFM1_DESCRIPTOR_SLOT_1,
        "adopt validates slot one and publishes pending metadata before its pointer",
    )
    adopt_slot_one.staging_address = MFM1_DESCRIPTOR_SLOT_1
    adopt_slot_one.event_arg5 = len(adopt_slot_one.replacement_descriptor or b"")
    adopt_slot_one.expected_return = 0
    adopt_slot_one.expected_state = (
        (0x20, MFM1_DESCRIPTOR_SLOT_1),
        (0x24, len(adopt_slot_one.replacement_descriptor or b"")),
        (0x30, 0),
    )
    adopt_slot_zero = replacement_mfm1_case(
        "console-adopt-slot-zero",
        5,
        MFM1_DESCRIPTOR_SLOT_1,
        MFM1_DESCRIPTOR_SLOT_0,
        "adopt validates and publishes slot zero when slot one is active",
    )
    adopt_slot_zero.staging_address = MFM1_DESCRIPTOR_SLOT_0
    adopt_slot_zero.event_arg5 = len(adopt_slot_zero.replacement_descriptor or b"")
    adopt_slot_zero.expected_return = 0
    adopt_slot_zero.expected_state = ((0x20, MFM1_DESCRIPTOR_SLOT_0),)

    return [
        adopt_without_query,
        adopt_control,
        adopt_pending,
        adopt_active,
        adopt_invalid_slot,
        adopt_invalid_size,
        adopt_slot_one,
        adopt_slot_zero,
    ]


def _build_mfm1_pending_descriptor_cases() -> list[Mfm1Case]:
    pending_worker = replacement_mfm1_case(
        "worker-adopts-pending-descriptor",
        2,
        MFM1_DESCRIPTOR_SLOT_0,
        MFM1_DESCRIPTOR_SLOT_1,
        "the worker disables old routes and commits the pending descriptor",
    )
    pending_worker.pending_address = MFM1_DESCRIPTOR_SLOT_1
    pending_worker.descriptor_generation = 7
    pending_worker.seed_hmi = True
    pending_worker.expected_return = 0
    pending_worker.expected_state = (
        (0x04, MFM1_DESCRIPTOR_SLOT_1),
        (0x1C, 1),
        (0x20, 0),
        (0x34, 8),
    )
    pending_before_init = replacement_mfm1_case(
        "worker-adopts-pending-before-initialization",
        2,
        MFM1_DESCRIPTOR_SLOT_0,
        MFM1_DESCRIPTOR_SLOT_1,
        "the worker can commit a pending descriptor before first initialization",
    )
    pending_before_init.initialized = False
    pending_before_init.pending_address = MFM1_DESCRIPTOR_SLOT_1
    pending_before_init.expected_return = 0
    pending_before_init.expected_state = ((0x04, MFM1_DESCRIPTOR_SLOT_1),)
    pending_disable_failure = replacement_mfm1_case(
        "worker-pending-disable-failure-injection",
        2,
        MFM1_DESCRIPTOR_SLOT_0,
        MFM1_DESCRIPTOR_SLOT_1,
        "an injected route-disable failure preserves pending metadata",
    )
    pending_disable_failure.pending_address = MFM1_DESCRIPTOR_SLOT_1
    pending_disable_failure.force_disable_routes_failure = True
    pending_disable_failure.expected_return = -1
    pending_disable_failure.expected_state = (
        (0x1C, 0),
        (0x20, MFM1_DESCRIPTOR_SLOT_1),
    )
    return [pending_worker, pending_before_init, pending_disable_failure]


def build_mfm1_event_cases(module_code: bytes | None = None) -> list[Mfm1Case]:
    candidate_code = (
        module_code if module_code is not None else bytes(EXPECTED_MODULE_CODE_SIZE)
    )
    return [
        *_build_mfm1_lifecycle_event_cases(),
        *_build_mfm1_console_query_cases(),
        *_build_mfm1_console_descriptor_adopt_cases(),
        *build_mfm1_console_module_cases(candidate_code),
        *_build_mfm1_pending_descriptor_cases(),
    ]


def build_mfm1_prepare_transport_cases() -> list[Mfm1Case]:
    valid = default_mfdp()
    state_busy = prepared_mfm1_case(
        "prepare-state-busy",
        "a prepared state rejects another descriptor preparation",
    )
    state_busy.expected_return = -1
    state_busy.expected_state = ((0x00, MFM1_STATE_MAGIC),)
    state_busy.expected_calls = ()

    usb_before = prepare_mfm1_case(
        "prepare-usb-ineligible-before",
        valid,
        "USB ineligibility rejects preparation before opening the descriptor",
    )
    usb_before.eligibility_results = (1,)
    usb_before.expected_calls = ("usb_eligible",)

    open_failure = prepare_mfm1_case(
        "prepare-open-failure",
        valid,
        "a descriptor open failure leaves the module unprepared",
    )
    open_failure.open_result = -1
    open_failure.expected_calls = ("usb_eligible", "open")

    read_failure = prepare_mfm1_case(
        "prepare-read-failure",
        valid,
        "a negative descriptor read closes the file and leaves state unpublished",
    )
    read_failure.read_results = (-1,)
    read_failure.expected_calls = ("usb_eligible", "open", "read", "close")

    read_excess = prepare_mfm1_case(
        "prepare-read-exceeds-request",
        valid,
        "a read result larger than its request is rejected",
    )
    read_excess.read_results = (129,)
    read_excess.allow_read_beyond_request = True
    read_excess.expected_calls = ("usb_eligible", "open", "read", "close")

    oversize = prepare_mfm1_case(
        "prepare-oversize-sentinel",
        bytes(709),
        "the 709-byte sentinel boundary rejects an oversized descriptor",
    )
    oversize.read_results = (128, 128, 128, 128, 128, 69)
    oversize.expected_calls = (
        "usb_eligible",
        "open",
        "read",
        "read",
        "read",
        "read",
        "read",
        "read",
        "close",
    )

    close_failure = prepare_mfm1_case(
        "prepare-close-failure",
        valid,
        "a nonzero close result rejects an otherwise complete descriptor",
    )
    close_failure.close_result = 1
    close_failure.expected_calls = (
        "usb_eligible",
        "open",
        "read",
        "read",
        "read",
        "close",
    )

    usb_after = prepare_mfm1_case(
        "prepare-usb-ineligible-after",
        valid,
        "USB removal after close rejects the descriptor before validation",
    )
    usb_after.eligibility_results = (0, 1)
    usb_after.expected_calls = (
        "usb_eligible",
        "open",
        "read",
        "read",
        "read",
        "close",
        "usb_eligible",
    )

    partial = prepare_mfm1_case(
        "prepare-success-partial",
        valid,
        "partial reads validate and publish the descriptor state last",
        success=True,
        expected_crc_calls=1,
    )
    partial.read_results = (17, 23, 41, 79, 0)
    partial.expected_state = (
        (0x00, MFM1_STATE_MAGIC),
        (0x0C, 1),
        (0x10, 2),
    )
    partial.expected_calls = (
        "usb_eligible",
        "open",
        "read",
        "read",
        "read",
        "read",
        "read",
        "close",
        "usb_eligible",
        "crc32",
    )

    slot_zero = prepare_mfm1_case(
        "prepare-success-slot-zero",
        valid,
        "active generation one selects descriptor slot zero for preparation",
        success=True,
        expected_crc_calls=1,
    )
    slot_zero.active_generation = 1
    slot_zero.expected_state = (
        (0x00, MFM1_STATE_MAGIC),
        (0x04, MFM1_DESCRIPTOR_SLOT_0),
    )

    maximum = prepare_mfm1_case(
        "validate-maximum-size-injection",
        valid,
        "an injected validator size above 708 bytes follows the maximum rejection",
        expected_crc_calls=0,
    )
    maximum.force_validation_maximum = True

    return [
        state_busy,
        usb_before,
        open_failure,
        read_failure,
        read_excess,
        oversize,
        close_failure,
        usb_after,
        partial,
        slot_zero,
        maximum,
    ]

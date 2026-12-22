"""MFM1 console-module candidate validation and direct-prepare scenario cases."""

from __future__ import annotations

from tools._qemu_sh4_execution.constants import (
    MFM1_DESCRIPTOR_SLOT_0,
    MFM1_DESCRIPTOR_SLOT_1,
    MODULE_BASE,
    OLD_MODULE_BASE,
    STAGE1_SERVICE_TABLE,
)
from tools._qemu_sh4_execution.mfm1_console_alloc_cases import (
    build_console_adopt_cases,
    build_console_adopt_race_and_commit_cases,
    build_console_alloc_and_cancel_cases,
)
from tools._qemu_sh4_execution.mfm1_models import (
    Mfm1Case,
    build_mfm1_candidate,
    changed_mfdp_u32,
    changed_mfm1_candidate_u32,
    console_module_adopt_case,
    direct_candidate_prepare_case,
    refresh_mfm1_candidate_crcs,
    write_u16,
)


def _build_console_validator_cases(code: bytes) -> list[Mfm1Case]:
    valid = build_mfm1_candidate(code, (0x666,))

    def candidate_reject(
        scenario_id: str,
        candidate: bytes,
        contract: str,
        *,
        active_can_ids: tuple[int, ...] = (0x666,),
    ) -> Mfm1Case:
        case = console_module_adopt_case(
            scenario_id, code, contract, can_ids=active_can_ids
        )
        case.candidate_module = candidate
        case.event_arg5 = len(candidate)
        case.expected_return = -1
        case.expected_control = ((0x1C, 0),)
        case.expected_free_addresses = (OLD_MODULE_BASE,)
        return case

    minimum_injection = console_module_adopt_case(
        "console-module-validate-minimum-size-injection",
        code,
        "a forced inner-validator minimum-size failure rejects the real candidate",
    )
    minimum_injection.force_console_validation_minimum = True
    minimum_injection.expected_return = -1
    minimum_injection.expected_free_addresses = (OLD_MODULE_BASE,)

    maximum_injection = console_module_adopt_case(
        "console-module-validate-maximum-size-injection",
        code,
        "a forced inner-validator maximum-size failure rejects the real candidate",
    )
    maximum_injection.force_console_validation_maximum = True
    maximum_injection.expected_return = -1
    maximum_injection.expected_free_addresses = (OLD_MODULE_BASE,)

    layout_injection = console_module_adopt_case(
        "console-module-validate-layout-size-injection",
        code,
        "a forced canonical-layout mismatch rejects the real candidate",
    )
    layout_injection.force_console_validation_layout = True
    layout_injection.expected_return = -1
    layout_injection.expected_free_addresses = (OLD_MODULE_BASE,)

    validator_cases = [
        candidate_reject(
            "console-module-validate-magic",
            changed_mfm1_candidate_u32(valid, 0x00, 0),
            "the complete validator rejects a changed MFM1 magic",
        ),
        candidate_reject(
            "console-module-validate-version",
            changed_mfm1_candidate_u32(valid, 0x04, 0),
            "the complete validator rejects a changed version/header word",
        ),
        candidate_reject(
            "console-module-validate-total-size",
            changed_mfm1_candidate_u32(valid, 0x08, len(valid) + 1),
            "the complete validator binds the declared total size",
        ),
        candidate_reject(
            "console-module-validate-service-version",
            changed_mfm1_candidate_u32(valid, 0x10, 0),
            "the complete validator binds the service ABI version",
        ),
        candidate_reject(
            "console-module-validate-service-crc",
            changed_mfm1_candidate_u32(valid, 0x14, 0),
            "the complete validator binds the service ABI CRC",
        ),
        candidate_reject(
            "console-module-validate-flags",
            changed_mfm1_candidate_u32(valid, 0x18, 1),
            "the complete validator rejects unsupported flags",
        ),
        candidate_reject(
            "console-module-validate-table-offset",
            changed_mfm1_candidate_u32(valid, 0x24, 0),
            "the complete validator binds the CAN table offset",
        ),
        candidate_reject(
            "console-module-validate-reserved",
            changed_mfm1_candidate_u32(valid, 0x34, 1),
            "the complete validator rejects nonzero reserved words",
        ),
        candidate_reject(
            "console-module-validate-count-high",
            changed_mfm1_candidate_u32(valid, 0x2C, 0x00010001),
            "the complete validator rejects nonzero count-reserved bits",
        ),
        candidate_reject(
            "console-module-validate-count-zero",
            changed_mfm1_candidate_u32(valid, 0x2C, 0),
            "the complete validator rejects a zero CAN count",
        ),
        candidate_reject(
            "console-module-validate-count-high-bound",
            changed_mfm1_candidate_u32(valid, 0x2C, 18),
            "the complete validator enforces the 17-ID bound",
        ),
        candidate_reject(
            "console-module-validate-count-mismatch",
            changed_mfm1_candidate_u32(valid, 0x2C, 2),
            "the complete validator requires exact active CAN-count equality",
        ),
        candidate_reject(
            "console-module-validate-payload-crc",
            changed_mfm1_candidate_u32(valid, 0x0C, 0),
            "the complete validator binds the payload CRC",
        ),
        candidate_reject(
            "console-module-validate-table-crc",
            changed_mfm1_candidate_u32(valid, 0x28, 0),
            "the complete validator binds the CAN-table CRC",
        ),
    ]

    id_maximum = bytearray(valid)
    write_u16(id_maximum, 0x40, 0x800)
    refresh_mfm1_candidate_crcs(id_maximum)
    validator_cases.append(
        candidate_reject(
            "console-module-validate-id-maximum",
            bytes(id_maximum),
            "the complete validator rejects a CAN ID above 0x7ff",
        )
    )

    id_mismatch = bytearray(valid)
    write_u16(id_mismatch, 0x40, 0x665)
    refresh_mfm1_candidate_crcs(id_mismatch)
    validator_cases.append(
        candidate_reject(
            "console-module-validate-id-mismatch",
            bytes(id_mismatch),
            "the complete validator requires exact active CAN-ID equality",
        )
    )

    two_ids = (0x665, 0x666)
    two_success = console_module_adopt_case(
        "console-module-validate-two-ids-success",
        code,
        "the complete validator accepts two ordered IDs equal to the active set",
        can_ids=two_ids,
    )
    two_success.expected_return = 0
    two_success.expected_control = ((0x1C, OLD_MODULE_BASE),)
    two_success.expected_free_addresses = ()

    id_order = bytearray(build_mfm1_candidate(code, two_ids))
    write_u16(id_order, 0x40, 0x666)
    write_u16(id_order, 0x42, 0x665)
    refresh_mfm1_candidate_crcs(id_order)
    validator_cases.append(
        candidate_reject(
            "console-module-validate-id-order",
            bytes(id_order),
            "the complete validator rejects noncanonical matching CAN order",
            active_can_ids=(0x666, 0x665),
        )
    )

    padding = bytearray(valid)
    write_u16(padding, 0x42, 1)
    refresh_mfm1_candidate_crcs(padding)
    validator_cases.append(
        candidate_reject(
            "console-module-validate-padding",
            bytes(padding),
            "the complete validator requires zero canonical table padding",
        )
    )

    validator_cases.extend(
        [
            candidate_reject(
                "console-module-validate-event-alignment",
                changed_mfm1_candidate_u32(valid, 0x1C, 0x45),
                "the event entry must be aligned",
            ),
            candidate_reject(
                "console-module-validate-event-low",
                changed_mfm1_candidate_u32(valid, 0x1C, 0x40),
                "the event entry must start inside the code area",
            ),
            candidate_reject(
                "console-module-validate-event-high",
                changed_mfm1_candidate_u32(valid, 0x1C, len(valid)),
                "the event entry must remain below total size",
            ),
            candidate_reject(
                "console-module-validate-callback-zero",
                changed_mfm1_candidate_u32(valid, 0x20, 0),
                "a nonempty CAN set requires a callback entry",
            ),
            candidate_reject(
                "console-module-validate-callback-alignment",
                changed_mfm1_candidate_u32(valid, 0x20, 0x45),
                "the callback entry must be aligned",
            ),
            candidate_reject(
                "console-module-validate-callback-low",
                changed_mfm1_candidate_u32(valid, 0x20, 0x40),
                "the callback entry must start inside the code area",
            ),
            candidate_reject(
                "console-module-validate-callback-high",
                changed_mfm1_candidate_u32(valid, 0x20, len(valid)),
                "the callback entry must remain below total size",
            ),
        ]
    )

    return [
        minimum_injection,
        maximum_injection,
        layout_injection,
        *validator_cases[:16],
        two_success,
        *validator_cases[16:],
    ]


def _build_console_direct_prepare_identity_cases() -> list[Mfm1Case]:
    prepare_service = direct_candidate_prepare_case(
        "console-module-prepare-service-mismatch",
        "event 9 requires the exact service table",
    )
    prepare_service.event_service = STAGE1_SERVICE_TABLE + 4
    prepare_service.expected_return = -1

    prepare_pending = direct_candidate_prepare_case(
        "console-module-prepare-pending",
        "event 9 rejects an existing stage-1 pending module",
    )
    prepare_pending.stage1_pending = True
    prepare_pending.expected_return = -1

    prepare_active_missing = direct_candidate_prepare_case(
        "console-module-prepare-active-missing",
        "event 9 requires a nonzero active module",
    )
    prepare_active_missing.active_module = False
    prepare_active_missing.expected_return = -1

    prepare_event_mismatch = direct_candidate_prepare_case(
        "console-module-prepare-event-mismatch",
        "event 9 binds the active event entry to its module header",
    )
    prepare_event_mismatch.active_event_matches = False
    prepare_event_mismatch.expected_return = -1

    prepare_state_magic = direct_candidate_prepare_case(
        "console-module-prepare-state-magic",
        "event 9 requires the active prepared-state magic",
    )
    prepare_state_magic.direct_state_magic = False
    prepare_state_magic.expected_return = -1

    prepare_inactive = direct_candidate_prepare_case(
        "console-module-prepare-inactive",
        "event 9 requires active runtime state",
    )
    prepare_inactive.activated = False
    prepare_inactive.expected_return = -1

    prepare_uninitialized = direct_candidate_prepare_case(
        "console-module-prepare-uninitialized",
        "event 9 requires initialized runtime state",
    )
    prepare_uninitialized.initialized = False
    prepare_uninitialized.expected_return = -1

    prepare_owner = direct_candidate_prepare_case(
        "console-module-prepare-owner-mismatch",
        "event 9 requires the active module to own the exact candidate base",
    )
    prepare_owner.console_candidate = MODULE_BASE + 4
    prepare_owner.expected_return = -1

    return [
        prepare_service,
        prepare_pending,
        prepare_active_missing,
        prepare_event_mismatch,
        prepare_state_magic,
        prepare_inactive,
        prepare_uninitialized,
        prepare_owner,
    ]


def _build_console_direct_prepare_descriptor_cases() -> list[Mfm1Case]:
    prepare_address = direct_candidate_prepare_case(
        "console-module-prepare-address-mismatch",
        "event 9 binds the stack descriptor address to active runtime state",
    )
    prepare_address.event_arg5 = MFM1_DESCRIPTOR_SLOT_1
    prepare_address.expected_return = -1

    prepare_size = direct_candidate_prepare_case(
        "console-module-prepare-size-mismatch",
        "event 9 binds the stack descriptor size to active runtime state",
    )
    prepare_size.event_arg6 += 1
    prepare_size.expected_return = -1

    prepare_slot = direct_candidate_prepare_case(
        "console-module-prepare-invalid-slot",
        "event 9 accepts only the two fixed descriptor slots",
    )
    prepare_slot.descriptor_address = MFM1_DESCRIPTOR_SLOT_0 + 4
    prepare_slot.event_arg5 = prepare_slot.descriptor_address
    prepare_slot.expected_return = -1

    prepare_magic = direct_candidate_prepare_case(
        "console-module-prepare-descriptor-magic",
        "event 9 authenticates the runtime MFDP magic",
    )
    prepare_magic.descriptor = changed_mfdp_u32(prepare_magic.descriptor, 0, 0)
    prepare_magic.event_arg6 = len(prepare_magic.descriptor)
    prepare_magic.expected_return = -1

    prepare_version = direct_candidate_prepare_case(
        "console-module-prepare-descriptor-version",
        "event 9 authenticates the runtime MFDP version/header word",
    )
    prepare_version.descriptor = changed_mfdp_u32(prepare_version.descriptor, 0x04, 0)
    prepare_version.event_arg6 = len(prepare_version.descriptor)
    prepare_version.expected_return = -1

    prepare_descriptor_size = direct_candidate_prepare_case(
        "console-module-prepare-descriptor-size",
        "event 9 authenticates the runtime MFDP total size",
    )
    prepare_descriptor_size.descriptor = changed_mfdp_u32(
        prepare_descriptor_size.descriptor,
        0x08,
        len(prepare_descriptor_size.descriptor) + 1,
    )
    prepare_descriptor_size.event_arg6 = len(prepare_descriptor_size.descriptor)
    prepare_descriptor_size.expected_return = -1

    prepare_frame_count = direct_candidate_prepare_case(
        "console-module-prepare-frame-count-mismatch",
        "event 9 binds runtime frame count to authenticated active state",
    )
    prepare_frame_count.direct_active_frame_count = 2
    prepare_frame_count.expected_return = -1

    prepare_descriptor_count = direct_candidate_prepare_case(
        "console-module-prepare-descriptor-count-mismatch",
        "event 9 binds runtime descriptor count to authenticated active state",
    )
    prepare_descriptor_count.direct_active_descriptor_count = 3
    prepare_descriptor_count.expected_return = -1

    return [
        prepare_address,
        prepare_size,
        prepare_slot,
        prepare_magic,
        prepare_version,
        prepare_descriptor_size,
        prepare_frame_count,
        prepare_descriptor_count,
    ]


def _build_console_direct_prepare_cases() -> list[Mfm1Case]:
    return [
        *_build_console_direct_prepare_identity_cases(),
        *_build_console_direct_prepare_descriptor_cases(),
    ]


def build_mfm1_console_module_cases(code: bytes) -> list[Mfm1Case]:
    return [
        *build_console_alloc_and_cancel_cases(),
        *build_console_adopt_cases(code),
        *build_console_adopt_race_and_commit_cases(code),
        *_build_console_validator_cases(code),
        *_build_console_direct_prepare_cases(),
    ]

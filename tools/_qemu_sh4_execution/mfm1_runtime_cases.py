"""MFM1 callback, worker, and aggregate scenario case matrices."""

from __future__ import annotations

import struct

from tools._qemu_sh4_execution.constants import MFM1_QEMU_SCENARIOS
from tools._qemu_sh4_execution.coverage import QemuExecutionError
from tools._qemu_sh4_execution.mfm1_event_cases import (
    build_mfm1_event_cases,
    build_mfm1_prepare_transport_cases,
)
from tools._qemu_sh4_execution.mfm1_models import (
    MfdDescriptor,
    MfdFrame,
    Mfm1Case,
    build_mfdp,
    callback_mfm1_case,
    default_mfdp,
    prepared_mfm1_case,
    worker_mfm1_case,
)
from tools._qemu_sh4_execution.mfm1_validation_cases import build_mfm1_validation_cases


def build_mfm1_callback_cases() -> list[Mfm1Case]:
    wrong_generation = callback_mfm1_case(
        "callback-wrong-generation",
        "a noncanonical generation returns before frame lookup",
    )
    wrong_generation.callback_generation = 2
    wrong_generation.expected_calls = ()

    wrong_event = callback_mfm1_case(
        "callback-wrong-event",
        "a manager event other than CAN receive returns before frame lookup",
    )
    wrong_event.callback_event = 0
    wrong_event.expected_calls = ()

    unknown = callback_mfm1_case(
        "callback-unknown-id",
        "an unknown initialized frame ID returns without manager access",
    )
    unknown.callback_can_id = 0x667
    unknown.expected_calls = ()

    drain_unknown = callback_mfm1_case(
        "callback-drain-unknown-id",
        "an unknown uninitialized frame ID returns without a usable handle",
    )
    drain_unknown.initialized = False
    drain_unknown.callback_can_id = 0x667
    drain_unknown.expected_calls = ()

    no_handle = callback_mfm1_case(
        "callback-no-handle",
        "an initialized frame with no retained handle returns before CAN access",
    )
    no_handle.handles = (0,)
    no_handle.expected_calls = ()

    drain_no_handle = callback_mfm1_case(
        "callback-drain-no-handle",
        "an uninitialized frame with no retained handle cannot drain manager state",
    )
    drain_no_handle.initialized = False
    drain_no_handle.handles = (0,)
    drain_no_handle.expected_calls = ()

    drain = callback_mfm1_case(
        "callback-drain-before-init",
        "an uninitialized module drains and clears the retained manager handle",
    )
    drain.initialized = False
    drain.expected_calls = ("can_read", "can_clear")

    read_negative = callback_mfm1_case(
        "callback-read-negative",
        "a negative CAN read is cleared without mailbox publication",
    )
    read_negative.can_read_result = -1
    read_negative.expected_calls = ("can_read", "can_clear")
    read_negative.expected_mailbox_generation = 0

    read_long = callback_mfm1_case(
        "callback-read-too-long",
        "a CAN read longer than eight bytes is cleared without publication",
    )
    read_long.can_read_result = 9
    read_long.expected_calls = ("can_read", "can_clear")
    read_long.expected_mailbox_generation = 0

    copied = callback_mfm1_case(
        "callback-publishes-mailbox",
        "a valid short frame publishes payload, tick, DLC, and generation last",
    )
    copied.tick = 0x11223344
    copied.can_read_result = 3
    copied.can_payload = bytes((1, 2, 3))
    copied.expected_calls = ("can_read", "raw_tick", "can_clear")
    copied.expected_mailbox_generation = 1
    copied.expected_mailbox_slot = 1

    alternate = callback_mfm1_case(
        "callback-publishes-alternate-slot",
        "a second publication selects the alternate mailbox slot",
    )
    alternate.seed_mailbox = True
    alternate.mailbox_generation = 1
    alternate.can_read_result = 8
    alternate.expected_calls = ("can_read", "raw_tick", "can_clear")
    alternate.expected_mailbox_generation = 2
    alternate.expected_mailbox_slot = 0

    return [
        wrong_generation,
        wrong_event,
        unknown,
        drain_unknown,
        no_handle,
        drain_no_handle,
        drain,
        read_negative,
        read_long,
        copied,
        alternate,
    ]


def _worker_value_case(
    scenario_id: str,
    descriptor: MfdDescriptor,
    sample: tuple[bytes, int, int],
    contract: str,
) -> Mfm1Case:
    payload, dlc, expected_value = sample
    case = worker_mfm1_case(
        scenario_id,
        build_mfdp(MfdFrame(0x666, (descriptor,))),
        contract,
    )
    case.seed_mailbox = True
    case.mailbox_payload = payload
    case.mailbox_dlc = dlc
    case.mailbox_tick = 5
    case.tick = 6
    case.expected_hmi = ((descriptor.target, 4, expected_value),)
    return case


def _build_worker_decode_and_policy_cases() -> tuple[list[Mfm1Case], MfdDescriptor]:
    float_max = struct.unpack("<f", bytes.fromhex("ffff7f7f"))[0]
    invalid_hold = MfdDescriptor(3, 0, 0, 8, 0x0C, 1, 500, 1.0, 0.0, 10.0, 20.0)
    invalid_zero = MfdDescriptor(3, 0, 0, 8, 0x1C, 1, 500, 1.0, 0.0, 10.0, 20.0)
    runtime_equal_upper = MfdDescriptor(3, 0, 0, 32, 0, 4, 500, 1.0, 0.0, 0.0, 0.0)

    specs = (
        (
            "worker-subbyte",
            MfdDescriptor(3, 0, 2, 3, 0, 1, 500, 2.0, 1.0, 0.0, 0.0),
            (bytes((0x1C,)), 1, 15),
            "sub-byte extraction applies the configured scale and offset",
        ),
        (
            "worker-signed-8",
            MfdDescriptor(3, 0, 0, 8, 1, 1, 500, 1.0, 0.0, 0.0, 0.0),
            (bytes((0xFE,)), 1, -2),
            "signed 8-bit input is sign-extended before conversion",
        ),
        (
            "worker-little-16",
            MfdDescriptor(3, 0, 0, 16, 0, 2, 500, 1.0, 0.0, 0.0, 0.0),
            (bytes((0x34, 0x12)), 2, 0x1234),
            "little-endian 16-bit input decodes in byte order",
        ),
        (
            "worker-big-16",
            MfdDescriptor(3, 0, 0, 16, 2, 2, 500, 1.0, 0.0, 0.0, 0.0),
            (bytes((0x12, 0x34)), 2, 0x1234),
            "big-endian 16-bit input decodes in network byte order",
        ),
        (
            "worker-signed-32",
            MfdDescriptor(3, 0, 0, 32, 1, 4, 500, 1.0, 0.0, 0.0, 0.0),
            (bytes((0x00, 0x00, 0x00, 0x80)), 4, -0x80000000),
            "signed 32-bit minimum is published without unsigned reinterpretation",
        ),
        (
            "worker-unsigned-32",
            MfdDescriptor(3, 0, 0, 32, 0, 4, 500, 1.0, 0.0, 0.0, 0.0),
            (bytes((0x00, 0xFF, 0xFF, 0xFF)), 4, 0xFFFFFF00),
            "an exactly representable large unsigned value follows SH-4 float conversion",
        ),
        (
            "worker-invalid-hold",
            invalid_hold,
            (bytes((5,)), 1, 0),
            "invalid-value hold policy leaves the prior scalar value unchanged",
        ),
        (
            "worker-invalid-zero",
            invalid_zero,
            (bytes((5,)), 1, 0),
            "invalid-value zero policy publishes zero",
        ),
        (
            "worker-invalid-drop",
            MfdDescriptor(3, 0, 0, 8, 0x2C, 1, 500, 1.0, 0.0, 10.0, 20.0),
            (bytes((5,)), 1, 0),
            "invalid-value disable policy disables the scalar route",
        ),
        (
            "worker-invalid-maximum",
            invalid_hold,
            (bytes((25,)), 1, 0),
            "values above the configured maximum follow the invalid policy",
        ),
        (
            "worker-runtime-non-finite",
            MfdDescriptor(3, 0, 0, 8, 0, 1, 500, float_max, float_max, 0.0, 0.0),
            (bytes((0xFF,)), 1, 0),
            "a nonfinite runtime conversion is not published",
        ),
        (
            "worker-runtime-below-lower-bound",
            MfdDescriptor(3, 0, 0, 32, 1, 4, 500, 2.0, 0.0, 0.0, 0.0),
            (bytes((0x00, 0x00, 0x00, 0x80)), 4, 0),
            "runtime values below int32 minimum are rejected",
        ),
        (
            "worker-runtime-above-upper-bound",
            MfdDescriptor(3, 0, 0, 32, 0, 4, 500, 2.0, 0.0, 0.0, 0.0),
            (bytes((0xFF, 0xFF, 0xFF, 0xFF)), 4, 0),
            "runtime values above int32 maximum are rejected",
        ),
        (
            "worker-runtime-equal-upper-bound",
            runtime_equal_upper,
            (bytes((0xFF, 0xFF, 0xFF, 0xFF)), 4, 0),
            "the exclusive binary32 upper int32 threshold is rejected at runtime",
        ),
        (
            "worker-runtime-exact-signed-threshold",
            runtime_equal_upper,
            (bytes((0x00, 0x00, 0x00, 0x80)), 4, -0x80000000),
            "the exact signed lower threshold remains publishable",
        ),
    )
    return [
        _worker_value_case(scenario_id, descriptor, sample, contract)
        for scenario_id, descriptor, sample, contract in specs
    ], invalid_zero


def _build_worker_timeout_cases(invalid_zero: MfdDescriptor) -> list[Mfm1Case]:
    invalid_after_timeout = worker_mfm1_case(
        "worker-invalid-after-timeout",
        build_mfdp(MfdFrame(0x666, (invalid_zero,))),
        "an invalid frame after a timeout follows the invalid policy again",
    )
    invalid_after_timeout.seed_mailbox = True
    invalid_after_timeout.mailbox_payload = bytes((5,))
    invalid_after_timeout.mailbox_dlc = 1
    invalid_after_timeout.shadow_flags = 4

    def timeout_case(
        scenario_id: str, descriptor: MfdDescriptor, tick: int, contract: str
    ) -> Mfm1Case:
        case = worker_mfm1_case(
            scenario_id,
            build_mfdp(MfdFrame(0x666, (descriptor,))),
            contract,
        )
        case.tick = tick
        case.seed_hmi = True
        return case

    timeout_hold = MfdDescriptor(3, 0, 0, 8, 0x00, 1, 100, 1.0, 0.0, 0.0, 0.0)
    timeout_zero = MfdDescriptor(3, 0, 0, 8, 0x40, 1, 100, 1.0, 0.0, 0.0, 0.0)
    timeout_disable = MfdDescriptor(3, 0, 0, 8, 0x80, 1, 100, 1.0, 0.0, 0.0, 0.0)

    before_timeout = worker_mfm1_case(
        "worker-before-timeout",
        build_mfdp(MfdFrame(0x666, (timeout_zero,))),
        "elapsed time below the timeout threshold does not apply a policy",
    )
    before_timeout.tick = 9

    ambiguous = worker_mfm1_case(
        "worker-ambiguous-timeout-wrap",
        build_mfdp(MfdFrame(0x666, (timeout_zero,))),
        "an elapsed tick delta with the high bit set is treated as ambiguous wrap",
    )
    ambiguous.tick = 0x80000000

    already_timed_out = worker_mfm1_case(
        "worker-timeout-already-applied",
        build_mfdp(MfdFrame(0x666, (timeout_zero,))),
        "a latched timeout policy is not republished on every worker tick",
    )
    already_timed_out.shadow_flags = 4
    already_timed_out.tick = 20

    return [
        invalid_after_timeout,
        timeout_case(
            "worker-timeout-hold",
            timeout_hold,
            20,
            "timeout hold policy preserves the active scalar value",
        ),
        timeout_case(
            "worker-timeout-zero",
            timeout_zero,
            20,
            "timeout zero policy publishes zero",
        ),
        timeout_case(
            "worker-timeout-disable",
            timeout_disable,
            20,
            "timeout disable policy removes the scalar route",
        ),
        before_timeout,
        ambiguous,
        already_timed_out,
    ]


def build_mfm1_worker_cases() -> list[Mfm1Case]:
    initialize = prepared_mfm1_case(
        "worker-initializes-runtime",
        "the first worker call initializes mailboxes, shadow state, and routes",
    )
    initialize.event = 2
    initialize.activated = True
    initialize.initialized = False
    initialize.tick = 10
    initialize.seed_hmi = True
    initialize.expected_return = 0
    initialize.expected_state = ((0x1C, 1), (0x14, 10))
    initialize.expected_hmi = ((3, 0, 0), (11, 0, 0))

    idle = worker_mfm1_case(
        "worker-mailbox-idle",
        default_mfdp(),
        "a worker with no new mailbox generation follows only timeout processing",
    )

    valid = worker_mfm1_case(
        "worker-valid-scalars",
        default_mfdp(),
        "one stable mailbox snapshot publishes both configured scalar values",
    )
    valid.seed_mailbox = True
    valid.mailbox_payload = bytes((0, 70, 200, 0, 0, 0, 0, 0))
    valid.mailbox_dlc = 3
    valid.mailbox_tick = 90
    valid.tick = 100
    valid.expected_hmi = ((3, 4, 20), (3, 0, 2), (11, 4, 100))

    short_dlc = worker_mfm1_case(
        "worker-short-dlc-zero-policy",
        default_mfdp(),
        "a short DLC applies the configured zero invalid-value policy",
    )
    short_dlc.seed_mailbox = True
    short_dlc.mailbox_payload = bytes((0, 70))
    short_dlc.mailbox_dlc = 2
    short_dlc.expected_hmi = ((11, 4, 0),)

    mailbox_race = worker_mfm1_case(
        "worker-mailbox-generation-race",
        default_mfdp(),
        "a generation change during snapshot copy rejects the unstable frame",
    )
    mailbox_race.seed_mailbox = True
    mailbox_race.mutate_mailbox_during_copy = True

    decode_cases, invalid_zero = _build_worker_decode_and_policy_cases()
    timeout_cases = _build_worker_timeout_cases(invalid_zero)
    return [
        initialize,
        idle,
        valid,
        short_dlc,
        mailbox_race,
        *decode_cases,
        *timeout_cases,
    ]


def build_mfm1_cases(module_code: bytes | None = None) -> list[Mfm1Case]:
    cases = [
        *build_mfm1_event_cases(module_code),
        *build_mfm1_prepare_transport_cases(),
        *build_mfm1_validation_cases(),
        *build_mfm1_callback_cases(),
        *build_mfm1_worker_cases(),
    ]
    if tuple(case.scenario_id for case in cases) != MFM1_QEMU_SCENARIOS:
        raise QemuExecutionError("MFM1 scenario inventory differs from Ghidra")
    return cases

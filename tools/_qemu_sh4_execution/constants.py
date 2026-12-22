"""Addresses, artifact hashes, register seeds, and scenario inventories."""

from __future__ import annotations

import re

EXPECTED_STAGE0_SIZE = 384
EXPECTED_STAGE0_SHA256 = (
    "49b5e08f983bb7a191b53411f8d533da00b9b0ea5566ade3e971d5bb88d8818c"
)
EXPECTED_STAGE1_SIZE = 1394
EXPECTED_STAGE1_SHA256 = (
    "b2c68d2d77b2d5ada6e8ffe51381e0debd3bf921d97eae48ba08a666a1fb8ed7"
)
EXPECTED_MODULE_SIZE = 5188
EXPECTED_MODULE_SHA256 = (
    "0bf602c63214afa3baa0c2cffc629010a4ba76095fe5fa530e3cb162014ad504"
)
EXPECTED_MODULE_CODE_SIZE = 5120
EXPECTED_MODULE_CODE_SHA256 = (
    "956f15d3a1d97a7ead27b04aa0884ca1bbebae6ff1bf4952fddc7f3cb686f5a9"
)
EXPECTED_MFDP_SIZE = 160
EXPECTED_MFDP_SHA256 = (
    "2ce286c15da6c9994923ac110e7d8227cfded0f57ff708eb169b6e2380236382"
)
EXPECTED_STAGE0_LISTING_SIZE = 10439
EXPECTED_STAGE0_LISTING_LINES = 174
EXPECTED_STAGE0_LISTING_SHA256 = (
    "74c49ddddc7dfb2cd0787db8deeb743bdef47f8163f72180f1117d958fc86096"
)
EXPECTED_STAGE1_LISTING_SIZE = 39039
EXPECTED_STAGE1_LISTING_LINES = 646
EXPECTED_STAGE1_LISTING_SHA256 = (
    "bad51dcda1ecfd130bb4931bcf7ccb8220a092fa048480e5aa6e96c9523995ae"
)
EXPECTED_MODULE_LISTING_SIZE = 130554
EXPECTED_MODULE_LISTING_LINES = 2122
EXPECTED_MODULE_LISTING_SHA256 = (
    "f03fb85001ebfdd701cb702bc150f68703e7065274af34f47b15316bdfaa1fac"
)

STAGE0_BASE = 0x082D9680
STAGE0_INIT_ENTRY = 0x082D97AC
STAGE0_USB_ENTRY = 0x082D9680
STAGE0_WORKER_ENTRY = 0x082D96A8
STAGE0_STOCK_INIT = 0x09208148
STAGE0_STOCK_WARNING = 0x089D9E34
STAGE0_STOCK_WORKER = 0x09201DA0
CONTROL_BASE = 0x0ECCD510
STAGE1_BUFFER = 0x0ECCDF90
STAGE1_ENTRY = 0x0ECCDF9C
STAGE1_CAPACITY = 0x580
STAGE1_CALLBACK = 0x0ECCE440
STAGE1_INITIALIZE_OBSERVER = 0x0ECCE016
STAGE1_SERVICE_TEMPLATE = 0x0ECCE030
STAGE1_SERVICE_TABLE = CONTROL_BASE + 0x50
STAGE1_RUNTIME_END = 0x0ECCDF90
STAGE1_HANDLES = 0x0ECCDF14
STAGE1_REQUEST = 0x0ECCDF58
STAGE1_SNAPSHOT = 0x0ECCDF80
STAGE1_ABI_VERSION = 0x00010000
STAGE1_SERVICE_ABI_CRC = 0x67425613
STAGE1_ALLOCATION_SIZE = 0x10000
MODULE_BASE = 0x10000000
OLD_MODULE_BASE = 0x10020000
MODULE_STATE_IN_CODE = 0x02D8
MODULE_STATE_SIZE = 60
RETURN_SENTINEL = 0x0C000100
CORE_SMOKE_ADDRESS = 0x0C000000
STACK_TOP = 0x0D100000

STAGE1_CALLBACK_SECOND_BLOCK_LOAD = 0x0ECCE4A2
STAGE1_CALLBACK_ACTIVE_RELOAD = 0x0ECCE4A8
STAGE1_CALLBACK_ENTRY_RELOAD = 0x0ECCE4AA

MFM1_EVENT_OFFSET = 0x44
MFM1_CALLBACK_OFFSET = 0x1F8
MFM1_EVENT_ENTRY = MODULE_BASE + MFM1_EVENT_OFFSET
MFM1_CALLBACK_ENTRY = MODULE_BASE + MFM1_CALLBACK_OFFSET
MFM1_STATE = MFM1_EVENT_ENTRY + MODULE_STATE_IN_CODE
MFM1_DESCRIPTOR_SLOT_0 = CONTROL_BASE + 0x100
MFM1_DESCRIPTOR_SLOT_SIZE = 0x2C8
MFM1_DESCRIPTOR_SLOT_1 = MFM1_DESCRIPTOR_SLOT_0 + MFM1_DESCRIPTOR_SLOT_SIZE
MFM1_MAILBOXES = CONTROL_BASE + 0x690
MFM1_SHADOW = CONTROL_BASE + 0x938
MFM1_HANDLES = STAGE1_HANDLES
MFM1_SNAPSHOT = STAGE1_SNAPSHOT
MFM1_HMI = 0x0A1709E0
MFM1_MAX_FRAMES = 17
MFM1_STATE_MAGIC = 0x5044464D
MFM1_DESCRIPTOR_PATH = "/x/V36MFD/mfd-parameters.app.bin"
MFM1_CAN_RECEIVE_EVENT = 0x0100
MFM1_INITIALIZE_RESULT_TEST = MFM1_EVENT_ENTRY + 0x8E
MFM1_DISABLE_ROUTES_RESULT_TEST = MFM1_EVENT_ENTRY + 0x9D2
MFM1_VALIDATE_MAXIMUM_COMPARE = MFM1_EVENT_ENTRY + 0x448
MFM1_MAILBOX_SECOND_GENERATION_LOAD = MFM1_EVENT_ENTRY + 0xA62
MFM1_CONSOLE_VALIDATE_MINIMUM_COMPARE = MFM1_EVENT_ENTRY + 0xFB2
MFM1_CONSOLE_VALIDATE_MAXIMUM_COMPARE = MFM1_EVENT_ENTRY + 0xFBA
MFM1_CONSOLE_VALIDATE_LAYOUT_COMPARE = MFM1_EVENT_ENTRY + 0x1030
MFM1_TARGET_APP_SHA256 = bytes.fromhex(
    "b5c3613aa2a06a81a447097b11d0b39af3c20291c1b471f34e9c23b9732504a6"
)

LISTING_LINE = re.compile(r"^([0-9a-fA-F]{8})  ([0-9a-fA-F]+)  (.+)$")

REGISTER_PC = 16
REGISTER_PR = 17
REGISTER_GBR = 18
REGISTER_MACH = 20
REGISTER_MACL = 21
REGISTER_SR = 22
REGISTER_FPSCR = 24

PROTECTED_GENERAL = {
    8: 0x18181818,
    9: 0x19191919,
    10: 0x1A1A1A1A,
    11: 0x1B1B1B1B,
    12: 0x1C1C1C1C,
    13: 0x1D1D1D1D,
    14: 0x1E1E1E1E,
}
SPECIAL_SEEDS = {
    REGISTER_GBR: 0x47425231,
    REGISTER_MACH: 0x4D414348,
    REGISTER_MACL: 0x4D41434C,
    REGISTER_SR: 0x700000F0,
    REGISTER_FPSCR: 0x00040001,
}
MFM1_SPECIAL_SEEDS = {
    REGISTER_GBR: 0x55667788,
    REGISTER_MACH: 0x66778899,
    REGISTER_MACL: 0x778899AA,
    # QEMU requires the privileged MD/RB/BL state used by the existing bare
    # machine harness; the Ghidra p-code harness does not model that boundary.
    REGISTER_SR: 0x700000F0,
    REGISTER_FPSCR: 0,
}

# mov #42,r0; rts; nop
RETURN_42_STUB = bytes.fromhex("2ae00b000900")
RETURN_ZERO_STUB = bytes.fromhex("00e00b000900")

HOOK_ADDRESSES = {
    0x08209608: "malloc",
    0x082096BC: "free",
    0x08209D50: "delay",
    STAGE0_STOCK_WARNING: "stock_warning",
    STAGE0_STOCK_WORKER: "stock_worker",
    0x0933F560: "open",
    0x0933FA40: "read",
    0x0933F940: "close",
    0x0905D4E0: "crc32",
    0x092E2E40: "cache_sync",
    0x08F42CBC: "usb_eligible",
    0x08B3E600: "can_register",
    0x08B3EA24: "can_start",
    0x08B3EB90: "can_read",
    0x092078F4: "can_clear",
    0x09370340: "raw_tick",
}

STAGE0_GHIDRA_SCENARIOS = (
    "descriptor-init-publishes-ready-last",
    "usb-non-selector",
    "usb-invalid-marker",
    "usb-before-mfd-init",
    "usb-open-failure",
    "usb-negative-read",
    "usb-oversize-sentinel",
    "usb-close-failure",
    "usb-short-file",
    "usb-bad-magic",
    "usb-declared-size-mismatch",
    "usb-crc-mismatch",
    "usb-ineligible-after-read",
    "usb-cache-failure",
    "usb-success-partial-reads",
    "usb-existing-stage1",
    "worker-invalid-marker",
    "worker-invalid-entry",
    "worker-success",
)

STAGE1_INITIAL_TRANSPORT_SCENARIOS = (
    "initialize-winner-and-invalid-event",
    "initialize-observer-busy",
    "initialize-observer-completed",
    "ready-invalid-event",
    "worker-idle",
    "usb-pending-busy",
    "usb-ineligible-before-allocation",
    "usb-allocation-failure",
    "usb-open-failure",
    "usb-negative-read",
    "usb-read-exceeds-request",
    "usb-oversize-sentinel",
    "usb-close-failure",
    "usb-ineligible-after-read",
)

STAGE1_VALIDATION_SCENARIOS = (
    "validate-short",
    "validate-magic",
    "validate-version-header",
    "validate-total-size",
    "validate-service-version",
    "validate-service-crc",
    "validate-flags",
    "validate-can-offset",
    "validate-reserved",
    "validate-count-reserved",
    "validate-count-limit",
    "validate-code-area",
    "validate-payload-crc",
    "validate-can-crc",
    "validate-locked-count",
    "validate-standard-id",
    "validate-id-order",
    "validate-locked-id",
    "validate-padding",
    "validate-event-odd",
    "validate-event-before-code",
    "validate-event-beyond-code",
    "validate-callback-missing",
    "validate-callback-odd",
    "validate-callback-before-code",
    "validate-callback-beyond-code",
    "validate-no-id-callback",
)

STAGE1_USB_COMMIT_SCENARIOS = (
    "usb-cache-failure",
    "usb-prepare-failure",
    "usb-publish-candidate",
    "usb-publish-no-can-candidate",
    "usb-publish-one-can-candidate",
    "usb-locked-can-set",
)

STAGE1_WORKER_SCENARIOS = (
    "worker-defers-inflight",
    "worker-initial-registration-and-activation",
    "worker-zero-id-activation",
    "worker-existing-complete-registration",
    "worker-register-failure",
    "worker-start-failure-retains-handle",
    "worker-start-retry-with-retained-handle",
    "worker-activation-failure",
    "worker-replacement-success",
    "worker-deactivation-failure",
    "worker-active-only",
)

STAGE1_CALLBACK_SCENARIOS = (
    "callback-empty-set",
    "callback-id-not-found",
    "callback-missing-handle",
    "callback-blocked-non-receive",
    "callback-blocked-receive-drain",
    "callback-no-active-drain",
    "callback-dynamic-dispatch",
    "callback-block-race-drain",
    "callback-active-disappears",
    "callback-entry-disappears",
)

STAGE1_QEMU_SCENARIOS = (
    *STAGE1_INITIAL_TRANSPORT_SCENARIOS,
    *STAGE1_VALIDATION_SCENARIOS,
    *STAGE1_USB_COMMIT_SCENARIOS,
    *STAGE1_WORKER_SCENARIOS,
    *STAGE1_CALLBACK_SCENARIOS,
)

MFM1_CONSOLE_MODULE_SCENARIOS = (
    "console-module-allocate",
    "console-module-allocate-identity-mismatch",
    "console-module-allocate-descriptor-pending",
    "console-module-allocate-existing",
    "console-module-allocate-callback-blocked",
    "console-module-allocate-callback-inflight",
    "console-module-allocate-zero",
    "console-module-allocate-misaligned",
    "console-module-allocate-wrapped",
    "console-module-cancel-missing",
    "console-module-cancel-identity-mismatch",
    "console-module-cancel",
    "console-module-deactivate-cleans-candidate",
    "console-module-prepare-from-active",
    "console-module-prepare-from-active-slot-one",
    "console-module-prepare-control-mismatch",
    "console-module-adopt-cache-failure",
    "console-module-adopt-identity-mismatch",
    "console-module-adopt-descriptor-pending",
    "console-module-adopt-already-blocked",
    "console-module-adopt-missing-candidate",
    "console-module-adopt-prepare-failure",
    "console-module-adopt-callback-inflight",
    "console-module-adopt-active-race",
    "console-module-adopt-active-event-race",
    "console-module-adopt-stage1-pending-race",
    "console-module-adopt-descriptor-pending-race",
    "console-module-adopt-candidate-owner-race",
    "console-module-adopt-callback-blocked-race",
    "console-module-adopt-size-low",
    "console-module-adopt-size-high",
    "console-module-adopt-success",
    "console-module-validate-minimum-size-injection",
    "console-module-validate-maximum-size-injection",
    "console-module-validate-layout-size-injection",
    "console-module-validate-magic",
    "console-module-validate-version",
    "console-module-validate-total-size",
    "console-module-validate-service-version",
    "console-module-validate-service-crc",
    "console-module-validate-flags",
    "console-module-validate-table-offset",
    "console-module-validate-reserved",
    "console-module-validate-count-high",
    "console-module-validate-count-zero",
    "console-module-validate-count-high-bound",
    "console-module-validate-count-mismatch",
    "console-module-validate-payload-crc",
    "console-module-validate-table-crc",
    "console-module-validate-id-maximum",
    "console-module-validate-id-mismatch",
    "console-module-validate-two-ids-success",
    "console-module-validate-id-order",
    "console-module-validate-padding",
    "console-module-validate-event-alignment",
    "console-module-validate-event-low",
    "console-module-validate-event-high",
    "console-module-validate-callback-zero",
    "console-module-validate-callback-alignment",
    "console-module-validate-callback-low",
    "console-module-validate-callback-high",
    "console-module-prepare-service-mismatch",
    "console-module-prepare-pending",
    "console-module-prepare-active-missing",
    "console-module-prepare-event-mismatch",
    "console-module-prepare-state-magic",
    "console-module-prepare-inactive",
    "console-module-prepare-uninitialized",
    "console-module-prepare-owner-mismatch",
    "console-module-prepare-address-mismatch",
    "console-module-prepare-size-mismatch",
    "console-module-prepare-invalid-slot",
    "console-module-prepare-descriptor-magic",
    "console-module-prepare-descriptor-version",
    "console-module-prepare-descriptor-size",
    "console-module-prepare-frame-count-mismatch",
    "console-module-prepare-descriptor-count-mismatch",
)

MFM1_EVENT_SCENARIOS = (
    "event-invalid",
    "activate-unprepared",
    "activate-prepared",
    "worker-inactive",
    "worker-wrong-active-base",
    "worker-initialize-failure-injection",
    "deactivate-idle",
    "deactivate-wrong-base",
    "deactivate-disables-routes",
    "console-query-slot-one",
    "console-query-slot-zero",
    "console-query-control-mismatch",
    "console-query-service-mismatch",
    "console-query-unprepared",
    "console-query-inactive",
    "console-query-uninitialized",
    "console-query-active-base-mismatch",
    "console-query-active-event-mismatch",
    "console-query-mfm1-pending",
    "console-query-mfdp-pending",
    "console-query-invalid-active-slot",
    "console-adopt-without-query",
    "console-adopt-control-mismatch",
    "console-adopt-mfdp-pending",
    "console-adopt-active-slot",
    "console-adopt-invalid-slot",
    "console-adopt-invalid-size",
    "console-adopt-slot-one",
    "console-adopt-slot-zero",
    *MFM1_CONSOLE_MODULE_SCENARIOS,
    "worker-adopts-pending-descriptor",
    "worker-adopts-pending-before-initialization",
    "worker-pending-disable-failure-injection",
)

MFM1_PREPARE_TRANSPORT_SCENARIOS = (
    "prepare-state-busy",
    "prepare-usb-ineligible-before",
    "prepare-open-failure",
    "prepare-read-failure",
    "prepare-read-exceeds-request",
    "prepare-oversize-sentinel",
    "prepare-close-failure",
    "prepare-usb-ineligible-after",
    "prepare-success-partial",
    "prepare-success-slot-zero",
    "validate-maximum-size-injection",
)

MFM1_PREPARE_VALIDATION_SCENARIOS = (
    "validate-short",
    "validate-too-large",
    "validate-magic",
    "validate-version-header",
    "validate-total-size",
    "validate-no-frames",
    "validate-no-descriptors",
    "validate-frame-count",
    "validate-descriptor-count",
    "validate-frame-offset",
    "validate-descriptor-offset",
    "validate-record-size",
    "validate-reserved-flags",
    "validate-table-crc",
    "validate-target-hash",
    "validate-mfm1-can-count",
    "validate-mfm1-can-id",
    "validate-frame-first-descriptor",
    "validate-frame-empty-span",
    "validate-frame-span-limit",
    "validate-target-low",
    "validate-target-high",
    "validate-target-excluded-9",
    "validate-target-excluded-13",
    "validate-target-excluded-15",
    "validate-target-excluded-16",
    "validate-target-excluded-17",
    "validate-target-excluded-18",
    "validate-target-excluded-19",
    "validate-target-excluded-20",
    "validate-target-excluded-21",
    "validate-target-order",
    "validate-target-duplicate",
    "validate-frame-minimum-dlc",
    "validate-frame-maximum-dlc",
    "validate-start-byte",
    "validate-start-bit",
    "validate-zero-length",
    "validate-long-length",
    "validate-subbyte-crossing",
    "validate-multibyte-start-bit",
    "validate-multibyte-width",
    "validate-multibyte-end",
    "validate-descriptor-dlc",
    "validate-reserved-descriptor-flags",
    "validate-invalid-policy",
    "validate-timeout-policy",
    "validate-timeout-zero",
    "validate-timeout-high",
    "validate-non-finite-12",
    "validate-non-finite-16",
    "validate-non-finite-20",
    "validate-non-finite-24",
    "validate-absent-minimum",
    "validate-absent-maximum",
    "validate-reversed-range",
    "validate-signed-32-domain",
    "validate-unsigned-32-domain",
    "validate-negative-scale-domain",
    "validate-clipped-domain",
    "validate-empty-numeric-domain",
    "validate-numeric-low-bound",
    "validate-numeric-high-bound",
    "validate-numeric-overflow",
    "validate-numeric-first-endpoint-overflow",
    "validate-numeric-equal-upper-bound",
    "validate-two-frames",
    "validate-frame-id-order",
    "validate-frame-span-contiguity",
    "validate-final-descriptor-coverage",
    "validate-target-duplicate-across-frames",
    "validate-later-lower-dlc",
)

MFM1_CALLBACK_SCENARIOS = (
    "callback-wrong-generation",
    "callback-wrong-event",
    "callback-unknown-id",
    "callback-drain-unknown-id",
    "callback-no-handle",
    "callback-drain-no-handle",
    "callback-drain-before-init",
    "callback-read-negative",
    "callback-read-too-long",
    "callback-publishes-mailbox",
    "callback-publishes-alternate-slot",
)

MFM1_WORKER_SCENARIOS = (
    "worker-initializes-runtime",
    "worker-mailbox-idle",
    "worker-valid-scalars",
    "worker-short-dlc-zero-policy",
    "worker-mailbox-generation-race",
    "worker-subbyte",
    "worker-signed-8",
    "worker-little-16",
    "worker-big-16",
    "worker-signed-32",
    "worker-unsigned-32",
    "worker-invalid-hold",
    "worker-invalid-zero",
    "worker-invalid-drop",
    "worker-invalid-maximum",
    "worker-runtime-non-finite",
    "worker-runtime-below-lower-bound",
    "worker-runtime-above-upper-bound",
    "worker-runtime-equal-upper-bound",
    "worker-runtime-exact-signed-threshold",
    "worker-invalid-after-timeout",
    "worker-timeout-hold",
    "worker-timeout-zero",
    "worker-timeout-disable",
    "worker-before-timeout",
    "worker-ambiguous-timeout-wrap",
    "worker-timeout-already-applied",
)

MFM1_QEMU_SCENARIOS = (
    *MFM1_EVENT_SCENARIOS,
    *MFM1_PREPARE_TRANSPORT_SCENARIOS,
    *MFM1_PREPARE_VALIDATION_SCENARIOS,
    *MFM1_CALLBACK_SCENARIOS,
    *MFM1_WORKER_SCENARIOS,
)

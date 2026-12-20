#!/usr/bin/env python3
"""Execute exact MFD bootstrap artifacts in an independent QEMU SH-4 core."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any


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


class QemuExecutionError(RuntimeError):
    """Raised when QEMU or its GDB remote endpoint violates the runner ABI."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_path(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def u32(value: int) -> int:
    return value & 0xFFFFFFFF


def hex32(value: int) -> str:
    return f"0x{u32(value):08x}"


def le32(value: int) -> str:
    return u32(value).to_bytes(4, "little").hex()


def decode_u32_words(data: bytes) -> list[int]:
    if len(data) % 4:
        raise QemuExecutionError("word input is not four-byte aligned")
    return [
        int.from_bytes(data[offset : offset + 4], "little")
        for offset in range(0, len(data), 4)
    ]


def is_conditional_branch(opcode: int) -> bool:
    return opcode & 0xFF00 in (0x8900, 0x8B00, 0x8D00, 0x8F00)


def conditional_branch_has_delay_slot(opcode: int) -> bool:
    return opcode & 0xFF00 in (0x8D00, 0x8F00)


def conditional_branch_target(address: int, opcode: int) -> int:
    displacement = opcode & 0xFF
    if displacement & 0x80:
        displacement -= 0x100
    return u32(address + 4 + displacement * 2)


def address_set_sha256(addresses: set[int]) -> str:
    canonical = "".join(f"{address:08x}\n" for address in sorted(addresses))
    return sha256_bytes(canonical.encode("ascii"))


@dataclass(frozen=True)
class CoverageTarget:
    name: str
    base_address: int
    code: bytes
    instructions: frozenset[int]
    branches: frozenset[int]
    listing_path: str
    listing_size_bytes: int
    listing_lines: int
    listing_sha256: str

    def contains(self, address: int) -> bool:
        return self.base_address <= address < self.base_address + len(self.code)

    def opcode(self, address: int) -> int:
        offset = address - self.base_address
        if offset < 0 or offset + 2 > len(self.code):
            raise QemuExecutionError(
                f"{self.name}: instruction address {address:#x} is outside code"
            )
        return int.from_bytes(self.code[offset : offset + 2], "little")


def require_listing_target(
    path: Path,
    *,
    name: str,
    code: bytes,
    base_address: int,
    nominal_base_address: int,
    expected_size: int,
    expected_lines: int,
    expected_sha256: str,
    expected_instructions: int,
    expected_branches: int,
) -> CoverageTarget:
    listing = path.read_bytes()
    actual_sha256 = sha256_bytes(listing)
    if len(listing) != expected_size:
        raise QemuExecutionError(
            f"{name} listing size mismatch: expected {expected_size}, got {len(listing)}"
        )
    if actual_sha256 != expected_sha256:
        raise QemuExecutionError(
            f"{name} listing SHA-256 mismatch: expected {expected_sha256}, "
            f"got {actual_sha256}"
        )
    try:
        lines = listing.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise QemuExecutionError(f"{name} listing is not UTF-8") from error
    if len(lines) != expected_lines:
        raise QemuExecutionError(
            f"{name} listing line count mismatch: expected {expected_lines}, "
            f"got {len(lines)}"
        )

    relocation = base_address - nominal_base_address
    instructions: set[int] = set()
    for line_number, line in enumerate(lines, 1):
        match = LISTING_LINE.fullmatch(line)
        if match is None:
            raise QemuExecutionError(
                f"{name} listing line {line_number} has an invalid format"
            )
        decoded = match.group(3).strip()
        if decoded.startswith("."):
            continue
        encoded = match.group(2)
        if len(encoded) != 4:
            raise QemuExecutionError(
                f"{name} listing instruction on line {line_number} is not 2 bytes"
            )
        address = int(match.group(1), 16) + relocation
        if address in instructions:
            raise QemuExecutionError(
                f"{name} listing repeats instruction address {address:#x}"
            )
        offset = address - base_address
        if offset < 0 or offset + 2 > len(code):
            raise QemuExecutionError(
                f"{name} listing instruction {address:#x} is outside exact code"
            )
        listed_bytes = bytes.fromhex(encoded)
        actual_bytes = code[offset : offset + 2]
        if listed_bytes != actual_bytes:
            raise QemuExecutionError(
                f"{name} listing bytes at {address:#x} are {listed_bytes.hex()}, "
                f"exact code contains {actual_bytes.hex()}"
            )
        instructions.add(address)

    if len(instructions) != expected_instructions:
        raise QemuExecutionError(
            f"{name} listing contains {len(instructions)} instructions, "
            f"expected {expected_instructions}"
        )
    target = CoverageTarget(
        name=name,
        base_address=base_address,
        code=code,
        instructions=frozenset(instructions),
        branches=frozenset(
            address
            for address in instructions
            if is_conditional_branch(
                int.from_bytes(
                    code[address - base_address : address - base_address + 2],
                    "little",
                )
            )
        ),
        listing_path=str(path),
        listing_size_bytes=len(listing),
        listing_lines=len(lines),
        listing_sha256=actual_sha256,
    )
    if len(target.branches) != expected_branches:
        raise QemuExecutionError(
            f"{name} listing contains {len(target.branches)} conditional branches, "
            f"expected {expected_branches}"
        )
    return target


class InstructionCoverageTrace:
    """Aggregate exact-PC and conditional-control-flow trace from QEMU steps."""

    def __init__(self, targets: list[CoverageTarget]):
        self.targets = {target.name: target for target in targets}
        if len(self.targets) != len(targets):
            raise QemuExecutionError("coverage target names are not unique")
        self.active_name: str | None = None
        self.visited = {name: set() for name in self.targets}
        self.branch_outcomes = {name: {} for name in self.targets}
        self.instruction_steps = {name: 0 for name in self.targets}
        self.pending_delayed_branch: tuple[str, int, int, int] | None = None

    def activate(self, name: str | None) -> None:
        if self.pending_delayed_branch is not None:
            raise QemuExecutionError(
                "coverage scope changed while a delayed branch was pending"
            )
        if name is not None and name not in self.targets:
            raise QemuExecutionError(f"unknown coverage target {name!r}")
        self.active_name = name

    def record_step(self, address: int, next_address: int) -> None:
        name = self.active_name
        if name is None:
            return
        target = self.targets[name]

        pending = self.pending_delayed_branch
        if pending is not None:
            pending_name, branch_address, branch_target, fallthrough = pending
            if pending_name != name or address != branch_address + 2:
                raise QemuExecutionError(
                    f"{name}: delayed branch at {branch_address:#x} did not execute "
                    f"its slot at {branch_address + 2:#x}"
                )
            if next_address not in (branch_target, fallthrough):
                raise QemuExecutionError(
                    f"{name}: delayed conditional branch at {branch_address:#x} "
                    f"continued at unexpected address {next_address:#x}"
                )
            self.branch_outcomes[name].setdefault(branch_address, set()).add(
                next_address != fallthrough
            )
            self.pending_delayed_branch = None

        if not target.contains(address):
            return
        if address not in target.instructions:
            raise QemuExecutionError(
                f"{name}: QEMU executed non-instruction listing address {address:#x}"
            )
        self.visited[name].add(address)
        self.instruction_steps[name] += 1

        if address not in target.branches:
            return
        opcode = target.opcode(address)
        branch_target = conditional_branch_target(address, opcode)
        fallthrough = address + (4 if conditional_branch_has_delay_slot(opcode) else 2)
        if conditional_branch_has_delay_slot(opcode):
            if next_address != address + 2:
                raise QemuExecutionError(
                    f"{name}: delayed conditional branch at {address:#x} skipped "
                    f"its slot and stopped at {next_address:#x}"
                )
            self.pending_delayed_branch = (
                name,
                address,
                branch_target,
                fallthrough,
            )
            return
        if next_address not in (branch_target, fallthrough):
            raise QemuExecutionError(
                f"{name}: conditional branch at {address:#x} continued at "
                f"unexpected address {next_address:#x}"
            )
        self.branch_outcomes[name].setdefault(address, set()).add(
            next_address != fallthrough
        )

    def verify_complete(self) -> None:
        if self.pending_delayed_branch is not None:
            raise QemuExecutionError("coverage ended with a delayed branch pending")
        failures: list[str] = []
        for name, target in self.targets.items():
            missing_instructions = set(target.instructions) - self.visited[name]
            unexpected_instructions = self.visited[name] - set(target.instructions)
            incomplete_branches = {
                address: self.branch_outcomes[name].get(address, set())
                for address in target.branches
                if self.branch_outcomes[name].get(address, set()) != {False, True}
            }
            if missing_instructions:
                preview = ", ".join(
                    hex32(address) for address in sorted(missing_instructions)[:12]
                )
                failures.append(
                    f"{name} missing {len(missing_instructions)} instructions: {preview}"
                )
            if unexpected_instructions:
                preview = ", ".join(
                    hex32(address) for address in sorted(unexpected_instructions)[:12]
                )
                failures.append(
                    f"{name} visited {len(unexpected_instructions)} unexpected "
                    f"instructions: {preview}"
                )
            if incomplete_branches:
                preview = ", ".join(
                    f"{hex32(address)}={sorted(outcomes)}"
                    for address, outcomes in sorted(incomplete_branches.items())[:12]
                )
                failures.append(
                    f"{name} has {len(incomplete_branches)} incomplete branches: {preview}"
                )
        if failures:
            raise QemuExecutionError("; ".join(failures))

    def report(self) -> dict[str, Any]:
        targets: dict[str, Any] = {}
        for name, target in self.targets.items():
            visited = self.visited[name]
            outcomes = self.branch_outcomes[name]
            targets[name] = {
                "status": "PASS",
                "code_base_address": hex32(target.base_address),
                "code_size_bytes": len(target.code),
                "listing": {
                    "path": target.listing_path,
                    "size_bytes": target.listing_size_bytes,
                    "lines": target.listing_lines,
                    "sha256": target.listing_sha256,
                    "instruction_bytes_match_exact_code": True,
                },
                "instruction_steps": self.instruction_steps[name],
                "instruction_addresses_expected": len(target.instructions),
                "instruction_addresses_visited": len(visited),
                "instruction_address_set_sha256": address_set_sha256(visited),
                "instruction_addresses": [
                    hex32(address) for address in sorted(visited)
                ],
                "conditional_branches_expected": len(target.branches),
                "conditional_branches_visited": len(outcomes),
                "conditional_outcomes_expected": len(target.branches) * 2,
                "conditional_outcomes_visited": sum(
                    len(values) for values in outcomes.values()
                ),
                "conditional_branches": [
                    {
                        "address": hex32(address),
                        "opcode": f"0x{target.opcode(address):04x}",
                        "target": hex32(
                            conditional_branch_target(
                                address, target.opcode(address)
                            )
                        ),
                        "fallthrough": hex32(
                            address
                            + (
                                4
                                if conditional_branch_has_delay_slot(
                                    target.opcode(address)
                                )
                                else 2
                            )
                        ),
                        "delay_slot": conditional_branch_has_delay_slot(
                            target.opcode(address)
                        ),
                        "outcomes": [
                            "not-taken" if not value else "taken"
                            for value in sorted(outcomes.get(address, set()))
                        ],
                    }
                    for address in sorted(target.branches)
                ],
            }
        return {
            "method": (
                "QEMU GDB remote single-step; each exact instruction PC is "
                "recorded before execution and delayed conditional outcomes "
                "are resolved after the delay slot"
            ),
            "address_set_sha256_encoding": (
                "ascending lowercase eight-digit hexadecimal address plus LF"
            ),
            "targets": targets,
        }


class GdbRemote:
    """Minimal acknowledged-mode GDB remote client for QEMU's SH-4 stub."""

    def __init__(self, connection: socket.socket):
        self.connection = connection
        self.breakpoint_counts: dict[int, int] = {}
        self.coverage_trace: InstructionCoverageTrace | None = None

    @staticmethod
    def frame(payload: bytes) -> bytes:
        checksum = sum(payload) & 0xFF
        return b"$" + payload + b"#" + f"{checksum:02x}".encode("ascii")

    @staticmethod
    def unescape(payload: bytes) -> bytes:
        result = bytearray()
        escaped = False
        for byte in payload:
            if escaped:
                result.append(byte ^ 0x20)
                escaped = False
            elif byte == 0x7D:
                escaped = True
            else:
                result.append(byte)
        if escaped:
            raise QemuExecutionError("truncated GDB escape sequence")
        return bytes(result)

    def receive_packet(self) -> bytes:
        while True:
            marker = self.connection.recv(1)
            if not marker:
                raise QemuExecutionError("QEMU closed the GDB connection")
            if marker == b"$":
                break
            if marker == b"-":
                raise QemuExecutionError("QEMU rejected a GDB packet checksum")

        encoded = bytearray()
        while True:
            byte = self.connection.recv(1)
            if not byte:
                raise QemuExecutionError("QEMU closed a partial GDB packet")
            if byte == b"#":
                break
            encoded.extend(byte)

        checksum_bytes = self.connection.recv(2)
        if len(checksum_bytes) != 2:
            raise QemuExecutionError("QEMU omitted a GDB packet checksum")
        expected = int(checksum_bytes, 16)
        actual = sum(encoded) & 0xFF
        if actual != expected:
            self.connection.sendall(b"-")
            raise QemuExecutionError(
                f"GDB packet checksum mismatch: expected {expected:02x}, got {actual:02x}"
            )
        self.connection.sendall(b"+")
        return self.unescape(bytes(encoded))

    def request(self, payload: str) -> bytes:
        self.connection.sendall(self.frame(payload.encode("ascii")))
        return self.receive_packet()

    def require_ok(self, payload: str) -> None:
        reply = self.request(payload)
        if reply != b"OK":
            raise QemuExecutionError(
                f"GDB request {payload.split(':', 1)[0]!r} returned {reply!r}"
            )

    def write_memory(self, address: int, data: bytes) -> None:
        chunk_size = 16384
        for off in range(0, len(data), chunk_size):
            chunk = data[off : off + chunk_size]
            self.require_ok(f"M{address + off:x},{len(chunk):x}:{chunk.hex()}")

    def read_memory(self, address: int, size: int) -> bytes:
        reply = self.request(f"m{address:x},{size:x}")
        if reply.startswith(b"E"):
            raise QemuExecutionError(
                f"GDB memory read at {address:#x} returned {reply.decode()}"
            )
        try:
            data = bytes.fromhex(reply.decode("ascii"))
        except ValueError as error:
            raise QemuExecutionError("invalid hexadecimal GDB memory response") from error
        if len(data) != size:
            raise QemuExecutionError(
                f"GDB returned {len(data)} bytes instead of {size} at {address:#x}"
            )
        return data

    def write_register(self, index: int, value: int) -> None:
        self.require_ok(f"P{index:x}={le32(value)}")

    def read_registers(self) -> list[int]:
        reply = self.request("g")
        try:
            data = bytes.fromhex(reply.decode("ascii"))
        except ValueError as error:
            raise QemuExecutionError("invalid hexadecimal GDB register response") from error
        if len(data) != 236:
            raise QemuExecutionError(
                f"unexpected SH-4 register packet size {len(data)}, expected 236"
            )
        return decode_u32_words(data)

    def insert_breakpoint(self, address: int) -> None:
        count = self.breakpoint_counts.get(address, 0)
        if count == 0:
            self.require_ok(f"Z0,{address:x},2")
        self.breakpoint_counts[address] = count + 1

    def remove_breakpoint(self, address: int) -> None:
        count = self.breakpoint_counts.get(address, 0)
        if count == 0:
            raise QemuExecutionError(
                f"attempted to remove absent breakpoint at {address:#x}"
            )
        if count == 1:
            self.require_ok(f"z0,{address:x},2")
            del self.breakpoint_counts[address]
        else:
            self.breakpoint_counts[address] = count - 1

    def set_coverage_trace(self, trace: InstructionCoverageTrace) -> None:
        if self.coverage_trace is not None:
            raise QemuExecutionError("QEMU coverage trace is already configured")
        self.coverage_trace = trace

    def set_coverage_scope(self, name: str | None) -> None:
        if self.coverage_trace is None:
            if name is not None:
                raise QemuExecutionError("QEMU coverage trace is not configured")
            return
        self.coverage_trace.activate(name)

    def single_step_execution(self) -> str:
        reply = self.request("s").decode("ascii")
        if not (reply.startswith("T05") or reply.startswith("S05")):
            raise QemuExecutionError(f"unexpected QEMU step reply {reply!r}")
        return reply

    def continue_with_trace(self) -> str:
        if self.coverage_trace is None or self.coverage_trace.active_name is None:
            raise QemuExecutionError("QEMU coverage scope is not active")
        registers = self.read_registers()
        address = registers[REGISTER_PC]
        for _ in range(1000000):
            stop = self.single_step_execution()
            next_registers = self.read_registers()
            next_address = next_registers[REGISTER_PC]
            self.coverage_trace.record_step(address, next_address)
            if next_address in self.breakpoint_counts:
                return stop
            address = next_address
        raise QemuExecutionError("QEMU single-step continuation limit exceeded")

    def continue_execution(self) -> str:
        if self.coverage_trace is not None and self.coverage_trace.active_name is not None:
            return self.continue_with_trace()
        reply = self.request("c").decode("ascii")
        if not (reply.startswith("T05") or reply.startswith("S05")):
            raise QemuExecutionError(f"unexpected QEMU stop reply {reply!r}")
        return reply


def build_mfd1(payload: bytes) -> bytes:
    total_size = 12 + len(payload)
    return (
        b"MFD1"
        + total_size.to_bytes(4, "little")
        + (zlib.crc32(payload) & 0xFFFFFFFF).to_bytes(4, "little")
        + payload
    )


class AbiHooks:
    """Deterministic APP service boundary executed between QEMU stops."""

    def __init__(
        self,
        files: dict[str, bytes],
        can_payload: bytes | None = None,
        *,
        service_results: dict[str, int | list[int]] | None = None,
        read_results: dict[str, list[int]] | None = None,
        allow_read_beyond_request: set[str] | None = None,
        dynamic_event_entries: dict[int, tuple[str, int]] | None = None,
        dynamic_event_callbacks: dict[int, Any] | None = None,
        dynamic_callback_entries: dict[int, tuple[str, int]] | None = None,
        write_can_payload_on_zero: bool = False,
        read_chunk_limits: dict[str, int] | None = None,
        can_copy_limit: int | None = None,
    ):
        self.files = files
        self.can_payload = can_payload
        self.service_results = {
            name: list(value) if isinstance(value, list) else value
            for name, value in (service_results or {}).items()
        }
        self.service_result_indices: dict[str, int] = {}
        self.read_results = {
            path: list(values) for path, values in (read_results or {}).items()
        }
        self.read_result_indices: dict[str, int] = {}
        self.allow_read_beyond_request = set(allow_read_beyond_request or ())
        self.dynamic_event_entries = dict(dynamic_event_entries or {})
        self.dynamic_event_callbacks = dict(dynamic_event_callbacks or {})
        self.dynamic_callback_entries = dict(dynamic_callback_entries or {})
        self.write_can_payload_on_zero = write_can_payload_on_zero
        self.read_chunk_limits = dict(read_chunk_limits or {})
        self.can_copy_limit = can_copy_limit
        self.open_files: dict[int, dict[str, Any]] = {}
        self.next_fd = 7
        self.calls: list[dict[str, Any]] = []
        self.tick = 0x100
        self.next_can_handle = 1
        self.caller_clobber_sequence = 0
        self.dynamic_events: list[str] = []

    def configured_result(self, name: str, default: int) -> int:
        configured = self.service_results.get(name)
        if configured is None:
            return default
        if isinstance(configured, int):
            return configured
        index = self.service_result_indices.get(name, 0)
        if index >= len(configured):
            raise QemuExecutionError(f"no scripted result remains for {name}")
        self.service_result_indices[name] = index + 1
        return configured[index]

    def configured_read_result(self, path: str, default: int) -> int:
        configured = self.read_results.get(path)
        if configured is None:
            return default
        index = self.read_result_indices.get(path, 0)
        if index >= len(configured):
            raise QemuExecutionError(f"no scripted read result remains for {path}")
        self.read_result_indices[path] = index + 1
        return configured[index]

    def require_scripts_consumed(self, scenario: str) -> None:
        for name, configured in self.service_results.items():
            if isinstance(configured, list):
                consumed = self.service_result_indices.get(name, 0)
                if consumed != len(configured):
                    raise QemuExecutionError(
                        f"{scenario}: consumed {consumed} of {len(configured)} "
                        f"scripted {name} results"
                    )
        for path, configured in self.read_results.items():
            consumed = self.read_result_indices.get(path, 0)
            if consumed != len(configured):
                raise QemuExecutionError(
                    f"{scenario}: consumed {consumed} of {len(configured)} "
                    f"scripted reads for {path}"
                )

    @staticmethod
    def read_c_string(remote: GdbRemote, address: int, maximum: int = 128) -> str:
        data = remote.read_memory(address, maximum)
        terminator = data.find(b"\x00")
        if terminator < 0:
            raise QemuExecutionError(f"unterminated string at {address:#x}")
        return data[:terminator].decode("ascii")

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        address = registers[REGISTER_PC]
        dynamic_event = self.dynamic_event_entries.get(address)
        if dynamic_event is not None:
            module_name, module_base = dynamic_event
            r4, r5, r6, r7 = registers[4:8]
            if r5 != module_base or r6 != STAGE1_SERVICE_TABLE or r7 != CONTROL_BASE:
                raise QemuExecutionError(
                    f"{module_name} event ABI differs: event={r4:#x}, "
                    f"base={r5:#x}, services={r6:#x}, control={r7:#x}"
                )
            event_name = f"{module_name}:{r4}"
            self.dynamic_events.append(event_name)
            result = self.configured_result(event_name, 0)
            callback = self.dynamic_event_callbacks.get(address)
            if callback is not None:
                callback(remote, registers, result)
            self.finish_dispatch(
                remote,
                registers,
                result,
                {
                    "service": event_name,
                    "module_base": hex32(module_base),
                    "event": r4,
                },
            )
            return

        dynamic_callback = self.dynamic_callback_entries.get(address)
        if dynamic_callback is not None:
            module_name, module_base = dynamic_callback
            if (
                registers[0] != module_base
                or registers[1] != STAGE1_SERVICE_TABLE
                or registers[2] != CONTROL_BASE
            ):
                raise QemuExecutionError(
                    f"{module_name} callback ABI differs: base={registers[0]:#x}, "
                    f"services={registers[1]:#x}, control={registers[2]:#x}"
                )
            event_name = f"{module_name}:callback"
            self.dynamic_events.append(event_name)
            self.finish_dispatch(
                remote,
                registers,
                self.configured_result(event_name, 0),
                {
                    "service": event_name,
                    "module_base": hex32(module_base),
                    "arguments": [hex32(value) for value in registers[4:8]],
                },
            )
            return

        name = HOOK_ADDRESSES.get(address)
        if name is None:
            raise QemuExecutionError(f"no ABI hook for stop at {address:#x}")
        r4, r5, r6, r7 = registers[4:8]
        result = 0
        detail: dict[str, Any] = {"service": name}

        if name == "stock_warning":
            result = self.configured_result(name, 42)
            detail["selector"] = r4
        elif name == "stock_worker":
            result = self.configured_result(name, 42)
        elif name == "malloc":
            if r4 != 0x10000:
                raise QemuExecutionError(f"malloc requested unexpected size {r4:#x}")
            result = self.configured_result(name, MODULE_BASE)
            detail["size"] = r4
        elif name == "free":
            result = self.configured_result(name, 0)
            detail["address"] = hex32(r4)
        elif name == "delay":
            result = self.configured_result(name, 0)
            detail["milliseconds"] = r4
        elif name == "usb_eligible":
            result = self.configured_result(name, 0)
        elif name == "open":
            path = self.read_c_string(remote, r4)
            if r5 != 0 or r6 != 0:
                raise QemuExecutionError(
                    f"open for {path!r} used flags={r5:#x}, mode={r6:#x}"
                )
            default = -1 if path not in self.files else self.next_fd
            result = self.configured_result(name, default)
            if result >= 0:
                if path not in self.files:
                    raise QemuExecutionError(
                        f"open returned descriptor {result} for absent {path!r}"
                    )
                self.next_fd = max(self.next_fd, result + 1)
                self.open_files[result] = {"path": path, "offset": 0}
            detail.update({"path": path, "fd": u32(result)})
        elif name == "read":
            state = self.open_files.get(r4)
            if state is None:
                raise QemuExecutionError(f"read used unknown fd {r4}")
            path = str(state["path"])
            offset = int(state["offset"])
            payload = self.files[path]
            limits = {
                "/x/MFD1": 5,
                "/x/MFDM": 257,
                "/x/V36MFD/mfd-parameters.app.bin": 61,
            }
            limits.update(self.read_chunk_limits)
            default = min(r6, limits.get(path, r6), len(payload) - offset)
            result = self.configured_read_result(path, default)
            if result > 0:
                if result > r6:
                    if path not in self.allow_read_beyond_request:
                        raise QemuExecutionError(
                            f"scripted read {result} exceeds request {r6} "
                            f"for {path!r}"
                        )
                elif offset + result > len(payload):
                    raise QemuExecutionError(
                        f"scripted read exceeds available bytes for {path!r}"
                    )
                else:
                    remote.write_memory(r5, payload[offset : offset + result])
                    state["offset"] = offset + result
            detail.update(
                {
                    "path": path,
                    "requested": r6,
                    "offset": offset,
                    "returned": u32(result),
                }
            )
        elif name == "close":
            state = self.open_files.pop(r4, None)
            if state is None:
                raise QemuExecutionError(f"close used unknown fd {r4}")
            result = self.configured_result(name, 0)
            detail["path"] = state["path"]
        elif name == "crc32":
            payload = remote.read_memory(r5, r6)
            default = zlib.crc32(payload, r4) & 0xFFFFFFFF
            result = self.configured_result(name, default)
            detail.update(
                {
                    "seed": hex32(r4),
                    "address": hex32(r5),
                    "size": r6,
                    "result": hex32(result),
                }
            )
        elif name == "cache_sync":
            result = self.configured_result(name, 0)
            detail.update({"address": hex32(r4), "size": r5})
        elif name == "raw_tick":
            result = self.configured_result(name, self.tick)
            self.tick = u32(self.tick + 1)
            detail["result"] = hex32(result)
        elif name == "can_register":
            result = self.configured_result(name, self.next_can_handle)
            if result >= 0:
                self.next_can_handle = max(self.next_can_handle, result + 1)
            request = remote.read_memory(registers[15], 40)
            detail.update(
                {
                    "handle": result,
                    "request_words": [hex32(value) for value in decode_u32_words(request)],
                }
            )
        elif name == "can_start":
            result = self.configured_result(name, 0)
            detail["handle"] = r4
        elif name == "can_read":
            if self.can_payload is None:
                default = -1
            else:
                default = len(self.can_payload)
            result = self.configured_result(name, default)
            if result > 0 or (
                result == 0
                and self.write_can_payload_on_zero
                and self.can_payload is not None
            ):
                write_size = result if result > 0 else len(self.can_payload)
                if self.can_copy_limit is not None:
                    write_size = min(write_size, self.can_copy_limit)
                if self.can_payload is None or write_size > len(self.can_payload):
                    raise QemuExecutionError(
                        f"CAN read returned unavailable payload length {write_size}"
                    )
                remote.write_memory(r5, self.can_payload[:write_size])
            detail.update({"handle": r4, "buffer": hex32(r5)})
            detail["returned"] = u32(result)
        elif name == "can_clear":
            result = self.configured_result(name, 0)
            detail.update({"handle": r4, "can_id": hex32(r5)})
        else:
            raise QemuExecutionError(f"unimplemented ABI hook {name}")

        self.finish_dispatch(remote, registers, result, detail)

    def finish_dispatch(
        self,
        remote: GdbRemote,
        registers: list[int],
        result: int,
        detail: dict[str, Any],
    ) -> None:
        self.calls.append(detail)
        self.caller_clobber_sequence += 1
        for index in range(1, 8):
            poison = 0xA0000000 | (self.caller_clobber_sequence << 8) | index
            remote.write_register(index, poison)
        remote.write_register(0, result)
        remote.write_register(REGISTER_PC, registers[REGISTER_PR])


def install_hooks(remote: GdbRemote) -> None:
    for address in sorted(HOOK_ADDRESSES):
        remote.insert_breakpoint(address)


def run_with_hooks(
    remote: GdbRemote, hooks: AbiHooks, scenario: str
) -> tuple[str, list[int]]:
    for _ in range(10000):
        try:
            stop = remote.continue_execution()
        except TimeoutError as error:
            raise QemuExecutionError(
                f"{scenario}: QEMU did not reach a service or return breakpoint"
            ) from error
        registers = remote.read_registers()
        if registers[REGISTER_PC] == RETURN_SENTINEL:
            return stop, registers
        hooks.dispatch(remote, registers)
    raise QemuExecutionError(f"{scenario}: hook limit exceeded")


def run_with_temporary_hooks(
    remote: GdbRemote,
    hooks: AbiHooks,
    scenario: str,
    *,
    memory_mutations: dict[int, tuple[int, int]] | None = None,
    register_mutations: dict[int, tuple[int, int]] | None = None,
) -> tuple[str, list[int], list[int]]:
    mutations = dict(memory_mutations or {})
    register_changes = dict(register_mutations or {})
    dynamic_addresses = {
        *hooks.dynamic_event_entries,
        *hooks.dynamic_callback_entries,
    }
    active_breakpoints = dynamic_addresses | set(mutations) | set(register_changes)
    for address in sorted(active_breakpoints):
        remote.insert_breakpoint(address)

    applied_mutations: list[int] = []
    try:
        for _ in range(10000):
            try:
                stop = remote.continue_execution()
            except TimeoutError as error:
                raise QemuExecutionError(
                    f"{scenario}: QEMU did not reach a service, mutation, or return breakpoint"
                ) from error
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                return stop, registers, applied_mutations
            mutation = mutations.get(pc)
            if mutation is not None:
                target, value = mutation
                remote.write_memory(target, value.to_bytes(4, "little"))
                remote.remove_breakpoint(pc)
                active_breakpoints.remove(pc)
                applied_mutations.append(pc)
                continue
            register_change = register_changes.get(pc)
            if register_change is not None:
                register_index, value = register_change
                remote.write_register(register_index, value)
                remote.remove_breakpoint(pc)
                active_breakpoints.remove(pc)
                applied_mutations.append(pc)
                continue
            hooks.dispatch(remote, registers)
    finally:
        for address in sorted(active_breakpoints):
            remote.remove_breakpoint(address)
    raise QemuExecutionError(f"{scenario}: hook limit exceeded")


class QemuProcess:
    def __init__(self, executable: str):
        resolved = shutil.which(executable)
        if resolved is None:
            raise QemuExecutionError(f"QEMU executable not found: {executable}")
        self.executable = resolved
        self.temp_directory: tempfile.TemporaryDirectory[str] | None = None
        self.process: subprocess.Popen[bytes] | None = None
        self.connection: socket.socket | None = None

    def version(self) -> str:
        completed = subprocess.run(
            [self.executable, "--version"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        return completed.stdout.splitlines()[0]

    def __enter__(self) -> tuple[GdbRemote, str]:
        self.temp_directory = tempfile.TemporaryDirectory(prefix="v36mfd-qemu-")
        socket_path = str(Path(self.temp_directory.name) / "gdb.sock")
        command = [
            self.executable,
            "-M",
            "none",
            "-cpu",
            "sh7751r",
            "-m",
            "512M",
            "-S",
            "-display",
            "none",
            "-serial",
            "none",
            "-monitor",
            "none",
            "-gdb",
            f"unix:{socket_path},server=on,wait=off",
        ]
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        deadline = time.monotonic() + 10.0
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(10.0)
        while True:
            try:
                connection.connect(socket_path)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if self.process.poll() is not None:
                    stderr = self.process.stderr.read().decode("utf-8", "replace")
                    raise QemuExecutionError(
                        f"QEMU exited before GDB connection: {stderr.strip()}"
                    )
                if time.monotonic() >= deadline:
                    raise QemuExecutionError("timed out waiting for QEMU GDB socket")
                time.sleep(0.01)

        # QEMU's acknowledged SH-4 stub expects the initial client ACK before
        # the first request. Without it, the first reply remains pending.
        connection.sendall(b"+")
        self.connection = connection
        remote = GdbRemote(connection)
        supported = remote.request("qSupported:multiprocess+").decode("ascii")
        if "PacketSize=" not in supported:
            connection.close()
            raise QemuExecutionError(f"unexpected qSupported response {supported!r}")
        return remote, supported

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        if self.connection is not None:
            self.connection.close()
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5.0)
        if self.temp_directory is not None:
            self.temp_directory.cleanup()


def require_artifact(path: Path, size: int, expected_sha256: str, label: str) -> bytes:
    data = path.read_bytes()
    actual_sha256 = sha256_bytes(data)
    if len(data) != size:
        raise QemuExecutionError(
            f"{label} size mismatch: expected {size}, got {len(data)}"
        )
    if actual_sha256 != expected_sha256:
        raise QemuExecutionError(
            f"{label} SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        )
    return data


def seed_registers(
    remote: GdbRemote,
    *,
    pc: int,
    arguments: dict[int, int] | None = None,
    r0: int = 0,
    special_seeds: dict[int, int] | None = None,
) -> None:
    values = {index: 0 for index in range(16)}
    values[0] = r0
    values.update(PROTECTED_GENERAL)
    values[15] = STACK_TOP
    if arguments:
        values.update(arguments)
    values.update(SPECIAL_SEEDS if special_seeds is None else special_seeds)
    values[REGISTER_PC] = pc
    values[REGISTER_PR] = RETURN_SENTINEL
    for index, value in values.items():
        remote.write_register(index, value)


def require_registers_preserved(
    registers: list[int],
    *,
    special: bool,
    scenario: str,
    special_seeds: dict[int, int] | None = None,
) -> None:
    for index, expected in PROTECTED_GENERAL.items():
        if registers[index] != expected:
            raise QemuExecutionError(
                f"{scenario}: r{index} changed from {expected:#x} to {registers[index]:#x}"
            )
    if registers[15] != STACK_TOP:
        raise QemuExecutionError(
            f"{scenario}: stack changed from {STACK_TOP:#x} to {registers[15]:#x}"
        )
    if registers[REGISTER_PC] != RETURN_SENTINEL:
        raise QemuExecutionError(
            f"{scenario}: returned to {registers[REGISTER_PC]:#x} instead of sentinel"
        )
    if registers[REGISTER_PR] != RETURN_SENTINEL:
        raise QemuExecutionError(
            f"{scenario}: PR changed to {registers[REGISTER_PR]:#x}"
        )
    if special:
        expected_special = SPECIAL_SEEDS if special_seeds is None else special_seeds
        for index in (REGISTER_GBR, REGISTER_MACH, REGISTER_MACL, REGISTER_FPSCR):
            expected = expected_special[index]
            if registers[index] != expected:
                raise QemuExecutionError(
                    f"{scenario}: special register {index} changed from "
                    f"{expected:#x} to {registers[index]:#x}"
                )


def run_to_sentinel(remote: GdbRemote, scenario: str) -> tuple[str, list[int]]:
    stop = remote.continue_execution()
    registers = remote.read_registers()
    if registers[REGISTER_PC] != RETURN_SENTINEL:
        raise QemuExecutionError(
            f"{scenario}: breakpoint stopped at {registers[REGISTER_PC]:#x}"
        )
    return stop, registers


def scenario_result(
    scenario_id: str,
    stop: str,
    registers: list[int],
    checks: list[str],
    **details: Any,
) -> dict[str, Any]:
    return {
        "id": scenario_id,
        "status": "PASS",
        "stop_reply": stop,
        "return": {
            "r0": hex32(registers[0]),
            "sp": hex32(registers[15]),
            "pc": hex32(registers[REGISTER_PC]),
            "pr": hex32(registers[REGISTER_PR]),
        },
        "checks": checks,
        **details,
    }


@dataclass(frozen=True)
class MfdDescriptor:
    target: int
    start_byte: int
    start_bit: int
    bit_length: int
    flags: int
    minimum_dlc: int
    timeout_ms: int
    scale: float
    offset: float
    valid_minimum: float
    valid_maximum: float


@dataclass(frozen=True)
class MfdFrame:
    can_id: int
    descriptors: tuple[MfdDescriptor, ...]


@dataclass
class Mfm1Case:
    scenario_id: str
    contract: str
    entry: int = MFM1_EVENT_ENTRY
    event: int = 0
    active_generation: int = 0
    prepared: bool = False
    activated: bool = False
    initialized: bool = False
    active_module: bool = True
    active_event_matches: bool = True
    stage1_pending: bool = False
    event_service: int = STAGE1_SERVICE_TABLE
    event_control: int = CONTROL_BASE
    event_arg5: int = 0xA5A5A5A5
    event_arg6: int = 0x5A5A5A5A
    descriptor_address: int = MFM1_DESCRIPTOR_SLOT_0
    replacement_address: int = MFM1_DESCRIPTOR_SLOT_1
    replacement_descriptor: bytes | None = None
    staging_address: int = 0
    pending_address: int = 0
    descriptor_generation: int = 0
    descriptor: bytes = b""
    file_data: bytes = b""
    open_result: int = 7
    read_results: tuple[int, ...] = ()
    allow_read_beyond_request: bool = False
    close_result: int = 0
    eligibility_results: tuple[int, ...] = ()
    tick: int = 100
    callback_generation: int = 1
    callback_can_id: int = 0x666
    callback_event: int = MFM1_CAN_RECEIVE_EVENT
    callback_arg7: int = 0x55667788
    can_read_result: int = 8
    can_payload: bytes = bytes((0, 70, 100, 0, 0, 0, 0, 0))
    handles: tuple[int, ...] = (11,)
    module_can_ids: tuple[int, ...] = (0x666,)
    seed_mailbox: bool = False
    mailbox_generation: int = 1
    mailbox_consumed: int = 0
    mailbox_tick: int = 90
    mailbox_dlc: int = 8
    mailbox_payload: bytes = bytes((0, 70, 100, 0, 0, 0, 0, 0))
    seed_hmi: bool = False
    shadow_flags: int = 0
    force_initialize_failure: bool = False
    force_disable_routes_failure: bool = False
    force_validation_maximum: bool = False
    force_console_validation_minimum: bool = False
    force_console_validation_maximum: bool = False
    force_console_validation_layout: bool = False
    mutate_mailbox_during_copy: bool = False
    console_candidate: int = 0
    malloc_result: int = OLD_MODULE_BASE
    cache_sync_result: int = 0
    candidate_prepare_result: int = 0
    candidate_module: bytes | None = None
    direct_candidate_prepare: bool = False
    direct_state_magic: bool = True
    direct_active_frame_count: int | None = None
    direct_active_descriptor_count: int | None = None
    callback_inflight: int = 0
    callback_blocked: bool = False
    mutate_active_after_candidate_prepare: bool = False
    mutate_active_event_after_candidate_prepare: bool = False
    mutate_stage1_pending_after_candidate_prepare: bool = False
    mutate_descriptor_pending_after_candidate_prepare: bool = False
    mutate_candidate_owner_after_candidate_prepare: bool = False
    mutate_callback_blocked_after_candidate_prepare: bool = False
    expected_return: int | None = None
    expected_state: tuple[tuple[int, int], ...] = ()
    expected_control: tuple[tuple[int, int], ...] = ()
    expected_candidate_state: tuple[tuple[int, int], ...] = ()
    expected_hmi: tuple[tuple[int, int, int], ...] = ()
    expected_calls: tuple[str, ...] | None = None
    expected_free_addresses: tuple[int, ...] | None = None
    expected_malloc_calls: int | None = None
    expected_cache_calls: int | None = None
    expected_candidate_prepare_calls: int | None = None
    expected_crc_calls: int | None = None
    expected_prepare_success: bool | None = None
    expected_mailbox_generation: int | None = None
    expected_mailbox_slot: int | None = None


def write_u16(target: bytearray, offset: int, value: int) -> None:
    target[offset : offset + 2] = (value & 0xFFFF).to_bytes(2, "little")


def write_u32(target: bytearray, offset: int, value: int) -> None:
    target[offset : offset + 4] = u32(value).to_bytes(4, "little")


def float32_bits(value: float) -> int:
    return int.from_bytes(struct.pack("<f", value), "little")


def build_mfdp(*frames: MfdFrame) -> bytes:
    descriptor_count = sum(len(frame.descriptors) for frame in frames)
    descriptor_offset = 0x60 + len(frames) * 8
    result = bytearray(descriptor_offset + descriptor_count * 28)
    result[0:4] = b"MFDP"
    write_u16(result, 0x04, 1)
    write_u16(result, 0x06, 0x60)
    write_u32(result, 0x08, len(result))
    write_u16(result, 0x0C, len(frames))
    write_u16(result, 0x0E, descriptor_count)
    write_u32(result, 0x10, 0x60)
    write_u32(result, 0x14, descriptor_offset)
    result[0x20:0x40] = bytes(range(0x80, 0xA0))
    result[0x40:0x60] = MFM1_TARGET_APP_SHA256

    first_descriptor = 0
    output_descriptor = descriptor_offset
    for frame_index, frame in enumerate(frames):
        frame_offset = 0x60 + frame_index * 8
        write_u16(result, frame_offset, frame.can_id)
        write_u16(result, frame_offset + 2, first_descriptor)
        write_u16(result, frame_offset + 4, len(frame.descriptors))
        minimum_dlc = min(
            descriptor.minimum_dlc for descriptor in frame.descriptors
        )
        maximum_dlc = max(
            descriptor.minimum_dlc for descriptor in frame.descriptors
        )
        result[frame_offset + 6] = minimum_dlc
        result[frame_offset + 7] = maximum_dlc
        for descriptor in frame.descriptors:
            result[output_descriptor] = descriptor.target
            result[output_descriptor + 1] = descriptor.start_byte
            result[output_descriptor + 2] = descriptor.start_bit
            result[output_descriptor + 3] = descriptor.bit_length
            write_u16(result, output_descriptor + 4, descriptor.flags)
            write_u16(result, output_descriptor + 6, descriptor.minimum_dlc)
            write_u32(result, output_descriptor + 8, descriptor.timeout_ms)
            write_u32(result, output_descriptor + 0x0C, float32_bits(descriptor.scale))
            write_u32(result, output_descriptor + 0x10, float32_bits(descriptor.offset))
            write_u32(
                result,
                output_descriptor + 0x14,
                float32_bits(descriptor.valid_minimum),
            )
            write_u32(
                result,
                output_descriptor + 0x18,
                float32_bits(descriptor.valid_maximum),
            )
            output_descriptor += 28
        first_descriptor += len(frame.descriptors)
    refresh_mfdp_crc(result)
    return bytes(result)


def default_mfdp() -> bytes:
    coolant = MfdDescriptor(
        3, 1, 0, 8, 0x8C, 2, 500, 1.0, -50.0, -50.0, 205.0
    )
    torque = MfdDescriptor(
        11, 2, 0, 8, 0x5C, 3, 500, 0.5, 0.0, 0.0, 100.0
    )
    return build_mfdp(MfdFrame(0x666, (coolant, torque)))


def target_mfdp(source: bytes) -> bytes:
    result = bytearray(source)
    frame_count = int.from_bytes(result[0x0C:0x0E], "little")
    descriptor_count = int.from_bytes(result[0x0E:0x10], "little")
    descriptor_offset = 0x60 + frame_count * 8
    for index in range(descriptor_count):
        offset = descriptor_offset + index * 28 + 8
        timeout = int.from_bytes(result[offset : offset + 4], "little")
        write_u32(result, offset, (timeout + 9) // 10)
    return bytes(result)


def refresh_mfdp_crc(target: bytearray) -> None:
    write_u32(target, 0x18, zlib.crc32(target[0x60:]) & 0xFFFFFFFF)


def changed_mfdp_u16(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u16(result, offset, value)
    return bytes(result)


def changed_mfdp_u32(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u32(result, offset, value)
    return bytes(result)


def mfdp_can_ids(source: bytes) -> tuple[int, ...]:
    frame_count = int.from_bytes(source[0x0C:0x0E], "little")
    return tuple(
        int.from_bytes(source[0x60 + index * 8 : 0x62 + index * 8], "little")
        for index in range(frame_count)
    )


def build_mfm1_direct_image(module: bytes, can_ids: tuple[int, ...]) -> bytes:
    if len(can_ids) < 1 or len(can_ids) > 2:
        raise QemuExecutionError(
            "the exact MFM1 code offset 0x44 supports one or two fixture CAN IDs"
        )
    result = bytearray(module)
    result[:MFM1_EVENT_OFFSET] = bytes(MFM1_EVENT_OFFSET)
    result[0:4] = b"MFM1"
    write_u16(result, 0x04, 1)
    write_u16(result, 0x06, 0x40)
    write_u32(result, 0x1C, MFM1_EVENT_OFFSET)
    write_u32(result, 0x20, MFM1_CALLBACK_OFFSET)
    write_u32(result, 0x24, 0x40)
    write_u16(result, 0x2C, len(can_ids))
    for index, can_id in enumerate(can_ids):
        write_u16(result, 0x40 + index * 2, can_id)
    return bytes(result)


def build_mfm1_candidate(code: bytes, can_ids: tuple[int, ...]) -> bytes:
    if not can_ids or len(can_ids) > MFM1_MAX_FRAMES:
        raise QemuExecutionError(
            f"invalid candidate MFM1 CAN count {len(can_ids)}"
        )
    code_offset = (0x40 + len(can_ids) * 2 + 3) & ~3
    result = bytearray(code_offset + len(code))
    result[0:4] = b"MFM1"
    write_u16(result, 0x04, 1)
    write_u16(result, 0x06, 0x40)
    write_u32(result, 0x08, len(result))
    write_u32(result, 0x10, STAGE1_ABI_VERSION)
    write_u32(result, 0x14, STAGE1_SERVICE_ABI_CRC)
    write_u32(result, 0x1C, code_offset)
    write_u32(result, 0x20, code_offset + 0x1B4)
    write_u32(result, 0x24, 0x40)
    write_u16(result, 0x2C, len(can_ids))
    write_u32(result, 0x30, 0x12345678)
    for index, can_id in enumerate(can_ids):
        write_u16(result, 0x40 + index * 2, can_id)
    result[code_offset:] = code
    refresh_mfm1_candidate_crcs(result)
    return bytes(result)


def refresh_mfm1_candidate_crcs(module: bytearray) -> None:
    can_count = int.from_bytes(module[0x2C:0x2E], "little")
    can_end = 0x40 + can_count * 2
    write_u32(module, 0x28, zlib.crc32(module[0x40:can_end]) & 0xFFFFFFFF)
    write_u32(module, 0x0C, zlib.crc32(module[0x40:]) & 0xFFFFFFFF)


def prepared_mfm1_case(scenario_id: str, contract: str) -> Mfm1Case:
    return Mfm1Case(
        scenario_id,
        contract,
        prepared=True,
        descriptor=target_mfdp(default_mfdp()),
    )


def prepare_mfm1_case(
    scenario_id: str,
    data: bytes,
    contract: str,
    *,
    success: bool = False,
    module_can_ids: tuple[int, ...] = (0x666,),
    expected_crc_calls: int | None = None,
) -> Mfm1Case:
    return Mfm1Case(
        scenario_id,
        contract,
        event=0,
        file_data=data,
        eligibility_results=(0, 0),
        module_can_ids=module_can_ids,
        expected_return=0 if success else -1,
        expected_prepare_success=success,
        expected_crc_calls=expected_crc_calls,
    )


def callback_mfm1_case(scenario_id: str, contract: str) -> Mfm1Case:
    case = prepared_mfm1_case(scenario_id, contract)
    case.entry = MFM1_CALLBACK_ENTRY
    case.activated = True
    case.initialized = True
    return case


def worker_mfm1_case(
    scenario_id: str, descriptor: bytes, contract: str
) -> Mfm1Case:
    case = prepared_mfm1_case(scenario_id, contract)
    case.event = 2
    case.activated = True
    case.initialized = True
    case.descriptor = target_mfdp(descriptor)
    case.expected_return = 0
    return case


def console_mfm1_case(scenario_id: str, event: int, contract: str) -> Mfm1Case:
    case = prepared_mfm1_case(scenario_id, contract)
    case.event = event
    case.activated = True
    case.initialized = True
    return case


def replacement_mfm1_case(
    scenario_id: str,
    event: int,
    active_address: int,
    replacement_address: int,
    contract: str,
) -> Mfm1Case:
    case = console_mfm1_case(scenario_id, event, contract)
    case.descriptor_address = active_address
    case.replacement_address = replacement_address
    case.replacement_descriptor = (
        default_mfdp() if event == 5 else target_mfdp(default_mfdp())
    )
    return case


def console_module_adopt_case(
    scenario_id: str,
    code: bytes,
    contract: str,
    *,
    can_ids: tuple[int, ...] = (0x666,),
) -> Mfm1Case:
    case = console_mfm1_case(scenario_id, 7, contract)
    case.module_can_ids = can_ids
    case.console_candidate = OLD_MODULE_BASE
    case.candidate_module = build_mfm1_candidate(code, can_ids)
    case.event_arg5 = len(case.candidate_module)
    return case


def direct_candidate_prepare_case(scenario_id: str, contract: str) -> Mfm1Case:
    case = Mfm1Case(
        scenario_id,
        contract,
        event=9,
        activated=True,
        initialized=True,
        console_candidate=MODULE_BASE,
        descriptor=target_mfdp(default_mfdp()),
        descriptor_address=MFM1_DESCRIPTOR_SLOT_0,
        event_arg5=MFM1_DESCRIPTOR_SLOT_0,
        direct_candidate_prepare=True,
    )
    case.event_arg6 = len(case.descriptor)
    return case


def changed_mfm1_candidate_u16(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u16(result, offset, value)
    return bytes(result)


def changed_mfm1_candidate_u32(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    write_u32(result, offset, value)
    return bytes(result)


def build_mfm1_console_module_cases(code: bytes) -> list[Mfm1Case]:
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
    prepare_version.descriptor = changed_mfdp_u32(
        prepare_version.descriptor, 0x04, 0
    )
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
        allocate,
        allocate_identity,
        allocate_descriptor_pending,
        allocate_existing,
        allocate_blocked,
        allocate_inflight,
        allocate_zero,
        allocate_misaligned,
        allocate_wrapped,
        cancel_missing,
        cancel_identity,
        cancel,
        deactivate_candidate,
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
        adopt_active_race,
        adopt_event_race,
        adopt_stage1_race,
        adopt_descriptor_race,
        adopt_owner_race,
        adopt_callback_blocked_race,
        adopt_size_low,
        adopt_size_high,
        adopt_success,
        minimum_injection,
        maximum_injection,
        layout_injection,
        *validator_cases[:16],
        two_success,
        *validator_cases[16:],
        prepare_service,
        prepare_pending,
        prepare_active_missing,
        prepare_event_mismatch,
        prepare_state_magic,
        prepare_inactive,
        prepare_uninitialized,
        prepare_owner,
        prepare_address,
        prepare_size,
        prepare_slot,
        prepare_magic,
        prepare_version,
        prepare_descriptor_size,
        prepare_frame_count,
        prepare_descriptor_count,
    ]


def build_mfm1_event_cases(module_code: bytes | None = None) -> list[Mfm1Case]:
    candidate_code = (
        module_code
        if module_code is not None
        else bytes(EXPECTED_MODULE_CODE_SIZE)
    )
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
        adopt_without_query,
        adopt_control,
        adopt_pending,
        adopt_active,
        adopt_invalid_slot,
        adopt_invalid_size,
        adopt_slot_one,
        adopt_slot_zero,
        *build_mfm1_console_module_cases(candidate_code),
        pending_worker,
        pending_before_init,
        pending_disable_failure,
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


def build_mfm1_validation_cases() -> list[Mfm1Case]:
    valid = default_mfdp()
    cases: list[Mfm1Case] = []

    def add(
        scenario_id: str,
        data: bytes,
        contract: str,
        *,
        success: bool = False,
        can_ids: tuple[int, ...] = (0x666,),
        crc_calls: int = 0,
    ) -> None:
        cases.append(
            prepare_mfm1_case(
                scenario_id,
                data,
                contract,
                success=success,
                module_can_ids=can_ids,
                expected_crc_calls=crc_calls,
            )
        )

    add("validate-short", valid[:131], "an MFDP shorter than 132 bytes is rejected")
    add(
        "validate-too-large",
        bytes(709),
        "an MFDP reaching the loader sentinel is rejected",
    )
    add("validate-magic", changed_mfdp_u32(valid, 0x00, 0), "MFDP magic is exact")
    add(
        "validate-version-header",
        changed_mfdp_u32(valid, 0x04, 0),
        "format version and fixed header size are exact",
    )
    add(
        "validate-total-size",
        changed_mfdp_u32(valid, 0x08, len(valid) + 1),
        "the declared MFDP size must match the bounded read",
    )

    no_frames = bytearray(valid)
    write_u16(no_frames, 0x0C, 0)
    add("validate-no-frames", bytes(no_frames), "at least one frame is required")
    no_descriptors = bytearray(valid)
    write_u16(no_descriptors, 0x0E, 0)
    add(
        "validate-no-descriptors",
        bytes(no_descriptors),
        "at least one scalar descriptor is required",
    )
    too_many_frames = bytearray(valid)
    write_u16(too_many_frames, 0x0C, 18)
    add(
        "validate-frame-count",
        bytes(too_many_frames),
        "the frame count cannot exceed 17",
    )
    too_many_descriptors = bytearray(valid)
    write_u16(too_many_descriptors, 0x0E, 18)
    add(
        "validate-descriptor-count",
        bytes(too_many_descriptors),
        "the descriptor count cannot exceed 17",
    )
    add(
        "validate-frame-offset",
        changed_mfdp_u32(valid, 0x10, 0),
        "the frame table starts at fixed offset 0x60",
    )
    add(
        "validate-descriptor-offset",
        changed_mfdp_u32(valid, 0x14, 0),
        "the descriptor table follows the complete frame table",
    )
    inconsistent_size = bytearray(valid)
    write_u16(inconsistent_size, 0x0E, 1)
    add(
        "validate-record-size",
        bytes(inconsistent_size),
        "frame and descriptor record counts must account for the total size",
    )
    add(
        "validate-reserved-flags",
        changed_mfdp_u32(valid, 0x1C, 1),
        "reserved MFDP header flags must be zero",
    )
    add(
        "validate-table-crc",
        changed_mfdp_u32(valid, 0x18, 0),
        "the complete frame and descriptor table CRC must match",
        crc_calls=1,
    )

    target_hash = bytearray(valid)
    target_hash[0x40] ^= 1
    add(
        "validate-target-hash",
        bytes(target_hash),
        "the descriptor target APP hash must match the exact X2J92044 APP",
        crc_calls=1,
    )

    count_first = MfdDescriptor(3, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    count_second = MfdDescriptor(11, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    two_counts = build_mfdp(
        MfdFrame(0x100, (count_first,)),
        MfdFrame(0x200, (count_second,)),
    )
    add(
        "validate-mfm1-can-count",
        two_counts,
        "the MFDP frame count must equal the immutable MFM1 CAN count",
        crc_calls=1,
    )

    can_id = bytearray(valid)
    write_u16(can_id, 0x60, 0x667)
    refresh_mfdp_crc(can_id)
    add(
        "validate-mfm1-can-id",
        bytes(can_id),
        "each MFDP frame ID must equal its immutable MFM1 CAN ID",
        crc_calls=1,
    )

    first_descriptor = bytearray(valid)
    write_u16(first_descriptor, 0x62, 1)
    refresh_mfdp_crc(first_descriptor)
    add(
        "validate-frame-first-descriptor",
        bytes(first_descriptor),
        "frame descriptor spans begin at the accumulated descriptor count",
        crc_calls=1,
    )
    empty_span = bytearray(valid)
    write_u16(empty_span, 0x64, 0)
    refresh_mfdp_crc(empty_span)
    add(
        "validate-frame-empty-span",
        bytes(empty_span),
        "every frame owns at least one descriptor",
        crc_calls=1,
    )
    span_too_long = bytearray(valid)
    write_u16(span_too_long, 0x64, 3)
    refresh_mfdp_crc(span_too_long)
    add(
        "validate-frame-span-limit",
        bytes(span_too_long),
        "a frame span cannot exceed the descriptor table",
        crc_calls=1,
    )

    target_low = bytearray(valid)
    target_low[0x68] = 2
    refresh_mfdp_crc(target_low)
    add(
        "validate-target-low",
        bytes(target_low),
        "scalar target IDs start at content slot 3",
        crc_calls=1,
    )
    target_high = bytearray(valid)
    target_high[0x68] = 24
    refresh_mfdp_crc(target_high)
    add(
        "validate-target-high",
        bytes(target_high),
        "scalar target IDs end at content slot 23",
        crc_calls=1,
    )
    for excluded in (9, 13, 15, 16, 17, 18, 19, 20, 21):
        target_excluded = bytearray(valid)
        target_excluded[0x68] = excluded
        refresh_mfdp_crc(target_excluded)
        add(
            f"validate-target-excluded-{excluded}",
            bytes(target_excluded),
            f"content slot {excluded} is not a safe single-word Input Value target",
            crc_calls=1,
        )

    target_order = bytearray(valid)
    target_order[0x84] = 3
    refresh_mfdp_crc(target_order)
    add(
        "validate-target-order",
        bytes(target_order),
        "targets within a frame must be strictly increasing",
        crc_calls=1,
    )
    target_duplicate = bytearray(valid)
    target_duplicate[0x84] = 3
    refresh_mfdp_crc(target_duplicate)
    add(
        "validate-target-duplicate",
        bytes(target_duplicate),
        "a scalar target can be owned only once",
        crc_calls=1,
    )

    frame_minimum = bytearray(valid)
    frame_minimum[0x66] = 1
    refresh_mfdp_crc(frame_minimum)
    add(
        "validate-frame-minimum-dlc",
        bytes(frame_minimum),
        "the frame minimum DLC summarizes its descriptors",
        crc_calls=1,
    )
    frame_maximum = bytearray(valid)
    frame_maximum[0x67] = 2
    refresh_mfdp_crc(frame_maximum)
    add(
        "validate-frame-maximum-dlc",
        bytes(frame_maximum),
        "the frame maximum DLC summarizes its descriptors",
        crc_calls=1,
    )

    descriptor_offset = 0x68

    def descriptor_byte_case(scenario_id: str, relative: int, value: int, contract: str) -> None:
        changed = bytearray(valid)
        changed[descriptor_offset + relative] = value
        refresh_mfdp_crc(changed)
        add(scenario_id, bytes(changed), contract, crc_calls=1)

    descriptor_byte_case(
        "validate-start-byte", 1, 8, "a descriptor byte offset must be within the CAN payload"
    )
    descriptor_byte_case(
        "validate-start-bit", 2, 8, "a descriptor bit offset must be within one byte"
    )
    descriptor_byte_case(
        "validate-zero-length", 3, 0, "a scalar bit length cannot be zero"
    )
    descriptor_byte_case(
        "validate-long-length", 3, 33, "a scalar bit length cannot exceed 32"
    )

    crossing = bytearray(valid)
    crossing[descriptor_offset + 2] = 7
    crossing[descriptor_offset + 3] = 2
    crossing[descriptor_offset + 6] = 2
    refresh_mfdp_crc(crossing)
    add(
        "validate-subbyte-crossing",
        bytes(crossing),
        "a sub-byte scalar cannot cross a byte boundary",
        crc_calls=1,
    )
    unaligned_multi = bytearray(valid)
    unaligned_multi[descriptor_offset + 2] = 1
    unaligned_multi[descriptor_offset + 3] = 16
    unaligned_multi[descriptor_offset + 6] = 3
    refresh_mfdp_crc(unaligned_multi)
    add(
        "validate-multibyte-start-bit",
        bytes(unaligned_multi),
        "a multi-byte scalar must start at bit zero",
        crc_calls=1,
    )
    unsupported_multi = bytearray(valid)
    unsupported_multi[descriptor_offset + 3] = 24
    unsupported_multi[descriptor_offset + 6] = 4
    refresh_mfdp_crc(unsupported_multi)
    add(
        "validate-multibyte-width",
        bytes(unsupported_multi),
        "multi-byte scalars are limited to 16 or 32 bits",
        crc_calls=1,
    )
    multi_past_end = bytearray(valid)
    multi_past_end[descriptor_offset + 1] = 7
    multi_past_end[descriptor_offset + 3] = 16
    multi_past_end[descriptor_offset + 6] = 9
    refresh_mfdp_crc(multi_past_end)
    add(
        "validate-multibyte-end",
        bytes(multi_past_end),
        "a multi-byte scalar cannot extend beyond eight CAN bytes",
        crc_calls=1,
    )
    descriptor_dlc = bytearray(valid)
    write_u16(descriptor_dlc, descriptor_offset + 6, 1)
    refresh_mfdp_crc(descriptor_dlc)
    add(
        "validate-descriptor-dlc",
        bytes(descriptor_dlc),
        "descriptor minimum DLC must cover its complete scalar",
        crc_calls=1,
    )
    descriptor_flags = bytearray(valid)
    write_u16(descriptor_flags, descriptor_offset + 4, 0x100)
    refresh_mfdp_crc(descriptor_flags)
    add(
        "validate-reserved-descriptor-flags",
        bytes(descriptor_flags),
        "descriptor flags are limited to the defined low byte",
        crc_calls=1,
    )
    invalid_policy = bytearray(valid)
    write_u16(invalid_policy, descriptor_offset + 4, 0x30)
    refresh_mfdp_crc(invalid_policy)
    add(
        "validate-invalid-policy",
        bytes(invalid_policy),
        "invalid-value policy value three is reserved",
        crc_calls=1,
    )
    timeout_policy = bytearray(valid)
    write_u16(timeout_policy, descriptor_offset + 4, 0xC0)
    refresh_mfdp_crc(timeout_policy)
    add(
        "validate-timeout-policy",
        bytes(timeout_policy),
        "timeout policy value three is reserved",
        crc_calls=1,
    )
    timeout_zero = bytearray(valid)
    write_u32(timeout_zero, descriptor_offset + 8, 0)
    refresh_mfdp_crc(timeout_zero)
    add(
        "validate-timeout-zero",
        bytes(timeout_zero),
        "a descriptor timeout must be nonzero",
        crc_calls=1,
    )
    timeout_high = bytearray(valid)
    write_u32(timeout_high, descriptor_offset + 8, 600001)
    refresh_mfdp_crc(timeout_high)
    add(
        "validate-timeout-high",
        bytes(timeout_high),
        "a descriptor timeout cannot exceed 600000 milliseconds",
        crc_calls=1,
    )
    for relative in (0x0C, 0x10, 0x14, 0x18):
        non_finite = bytearray(valid)
        write_u32(non_finite, descriptor_offset + relative, 0x7F800000)
        refresh_mfdp_crc(non_finite)
        add(
            f"validate-non-finite-{relative}",
            bytes(non_finite),
            "scale, offset, and validity limits must be finite binary32 values",
            crc_calls=1,
        )
    absent_minimum = bytearray(valid)
    write_u16(absent_minimum, descriptor_offset + 4, 0x88)
    write_u32(absent_minimum, descriptor_offset + 0x14, 1)
    refresh_mfdp_crc(absent_minimum)
    add(
        "validate-absent-minimum",
        bytes(absent_minimum),
        "an absent validity minimum must have zero storage",
        crc_calls=1,
    )
    absent_maximum = bytearray(valid)
    write_u16(absent_maximum, descriptor_offset + 4, 0x84)
    write_u32(absent_maximum, descriptor_offset + 0x18, 1)
    refresh_mfdp_crc(absent_maximum)
    add(
        "validate-absent-maximum",
        bytes(absent_maximum),
        "an absent validity maximum must have zero storage",
        crc_calls=1,
    )
    reversed_range = bytearray(valid)
    write_u32(reversed_range, descriptor_offset + 0x14, float32_bits(100.0))
    write_u32(reversed_range, descriptor_offset + 0x18, float32_bits(10.0))
    refresh_mfdp_crc(reversed_range)
    add(
        "validate-reversed-range",
        bytes(reversed_range),
        "the validity minimum cannot exceed the maximum",
        crc_calls=1,
    )

    signed32 = MfdDescriptor(3, 0, 0, 32, 0x01, 4, 500, 1.0, 0.0, 0.0, 0.0)
    add(
        "validate-signed-32-domain",
        build_mfdp(MfdFrame(0x666, (signed32,))),
        "the complete signed 32-bit unit-scale domain is representable",
        success=True,
        crc_calls=1,
    )
    unsigned32 = MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, 0.5, 0.0, 0.0, 0.0)
    add(
        "validate-unsigned-32-domain",
        build_mfdp(MfdFrame(0x666, (unsigned32,))),
        "a scaled unsigned 32-bit domain within signed publication bounds is valid",
        success=True,
        crc_calls=1,
    )
    signed8_negative_scale = MfdDescriptor(
        3, 0, 0, 8, 0x01, 1, 500, -1.0, 0.0, 0.0, 0.0
    )
    add(
        "validate-negative-scale-domain",
        build_mfdp(MfdFrame(0x666, (signed8_negative_scale,))),
        "negative scale validates both reversed raw-domain endpoints",
        success=True,
        crc_calls=1,
    )
    clipped = MfdDescriptor(3, 0, 0, 8, 0x0C, 1, 500, 1.0, 0.0, 10.0, 20.0)
    add(
        "validate-clipped-domain",
        build_mfdp(MfdFrame(0x666, (clipped,))),
        "a nonempty validity intersection is accepted",
        success=True,
        crc_calls=1,
    )
    empty = MfdDescriptor(3, 0, 0, 8, 0x0C, 1, 500, 1.0, 0.0, 300.0, 400.0)
    add(
        "validate-empty-numeric-domain",
        build_mfdp(MfdFrame(0x666, (empty,))),
        "an empty validity intersection is rejected",
        crc_calls=1,
    )
    numeric_low = MfdDescriptor(3, 0, 0, 32, 0x01, 4, 500, 2.0, 0.0, 0.0, 0.0)
    add(
        "validate-numeric-low-bound",
        build_mfdp(MfdFrame(0x666, (numeric_low,))),
        "the converted signed-domain lower endpoint must fit int32",
        crc_calls=1,
    )
    numeric_high = MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, 2.0, 0.0, 0.0, 0.0)
    add(
        "validate-numeric-high-bound",
        build_mfdp(MfdFrame(0x666, (numeric_high,))),
        "the converted unsigned-domain upper endpoint must fit int32",
        crc_calls=1,
    )
    float_max = struct.unpack("<f", bytes.fromhex("ffff7f7f"))[0]
    numeric_overflow = MfdDescriptor(
        3, 0, 0, 32, 0x00, 4, 500, float_max, float_max, 0.0, 0.0
    )
    add(
        "validate-numeric-overflow",
        build_mfdp(MfdFrame(0x666, (numeric_overflow,))),
        "nonfinite converted endpoints are rejected",
        crc_calls=1,
    )
    first_overflow = MfdDescriptor(
        3, 0, 0, 32, 0x01, 4, 500, float_max, 0.0, 0.0, 0.0
    )
    add(
        "validate-numeric-first-endpoint-overflow",
        build_mfdp(MfdFrame(0x666, (first_overflow,))),
        "nonfinite first-domain endpoint conversion is rejected",
        crc_calls=1,
    )
    equal_upper = MfdDescriptor(3, 0, 0, 32, 0x00, 4, 500, 1.0, 0.0, 0.0, 0.0)
    add(
        "validate-numeric-equal-upper-bound",
        build_mfdp(MfdFrame(0x666, (equal_upper,))),
        "the exclusive binary32 upper publication threshold is rejected",
        crc_calls=1,
    )

    first = MfdDescriptor(3, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    second = MfdDescriptor(11, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    two_frames = build_mfdp(
        MfdFrame(0x100, (first,)),
        MfdFrame(0x200, (second,)),
    )
    add(
        "validate-two-frames",
        two_frames,
        "two ordered frame spans with distinct targets validate",
        success=True,
        can_ids=(0x100, 0x200),
        crc_calls=1,
    )
    frame_order = bytearray(two_frames)
    write_u16(frame_order, 0x68, 0x080)
    refresh_mfdp_crc(frame_order)
    add(
        "validate-frame-id-order",
        bytes(frame_order),
        "frame IDs must be strictly increasing",
        can_ids=(0x100, 0x200),
        crc_calls=1,
    )
    span_contiguity = bytearray(two_frames)
    write_u16(span_contiguity, 0x6A, 0)
    refresh_mfdp_crc(span_contiguity)
    add(
        "validate-frame-span-contiguity",
        bytes(span_contiguity),
        "successive frame descriptor spans must be contiguous",
        can_ids=(0x100, 0x200),
        crc_calls=1,
    )
    final_coverage = bytearray(valid)
    write_u16(final_coverage, 0x64, 1)
    final_coverage[0x67] = 2
    refresh_mfdp_crc(final_coverage)
    add(
        "validate-final-descriptor-coverage",
        bytes(final_coverage),
        "frame spans must cover the final descriptor",
        crc_calls=1,
    )
    duplicate_across = build_mfdp(
        MfdFrame(0x100, (first,)),
        MfdFrame(
            0x200,
            (MfdDescriptor(3, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0),),
        ),
    )
    add(
        "validate-target-duplicate-across-frames",
        duplicate_across,
        "target ownership remains unique across all frame spans",
        can_ids=(0x100, 0x200),
        crc_calls=1,
    )
    high_dlc = MfdDescriptor(3, 2, 0, 8, 0, 3, 500, 1.0, 0.0, 0.0, 0.0)
    low_dlc = MfdDescriptor(11, 0, 0, 8, 0, 1, 500, 1.0, 0.0, 0.0, 0.0)
    add(
        "validate-later-lower-dlc",
        build_mfdp(MfdFrame(0x666, (high_dlc, low_dlc))),
        "frame DLC summaries accept a later descriptor with a lower requirement",
        success=True,
        crc_calls=1,
    )

    return cases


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


def build_mfm1_worker_cases() -> list[Mfm1Case]:
    cases: list[Mfm1Case] = []
    float_max = struct.unpack("<f", bytes.fromhex("ffff7f7f"))[0]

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
    cases.append(initialize)

    idle = worker_mfm1_case(
        "worker-mailbox-idle",
        default_mfdp(),
        "a worker with no new mailbox generation follows only timeout processing",
    )
    cases.append(idle)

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
    cases.append(valid)

    short_dlc = worker_mfm1_case(
        "worker-short-dlc-zero-policy",
        default_mfdp(),
        "a short DLC applies the configured zero invalid-value policy",
    )
    short_dlc.seed_mailbox = True
    short_dlc.mailbox_payload = bytes((0, 70))
    short_dlc.mailbox_dlc = 2
    short_dlc.expected_hmi = ((11, 4, 0),)
    cases.append(short_dlc)

    mailbox_race = worker_mfm1_case(
        "worker-mailbox-generation-race",
        default_mfdp(),
        "a generation change during snapshot copy rejects the unstable frame",
    )
    mailbox_race.seed_mailbox = True
    mailbox_race.mutate_mailbox_during_copy = True
    cases.append(mailbox_race)

    def add_value(
        scenario_id: str,
        descriptor: MfdDescriptor,
        payload: bytes,
        dlc: int,
        expected_value: int,
        contract: str,
    ) -> None:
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
        cases.append(case)

    subbyte = MfdDescriptor(3, 0, 2, 3, 0, 1, 500, 2.0, 1.0, 0.0, 0.0)
    add_value(
        "worker-subbyte",
        subbyte,
        bytes((0x1C,)),
        1,
        15,
        "sub-byte extraction applies the configured scale and offset",
    )
    signed8 = MfdDescriptor(3, 0, 0, 8, 1, 1, 500, 1.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-signed-8",
        signed8,
        bytes((0xFE,)),
        1,
        -2,
        "signed 8-bit input is sign-extended before conversion",
    )
    little16 = MfdDescriptor(3, 0, 0, 16, 0, 2, 500, 1.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-little-16",
        little16,
        bytes((0x34, 0x12)),
        2,
        0x1234,
        "little-endian 16-bit input decodes in byte order",
    )
    big16 = MfdDescriptor(3, 0, 0, 16, 2, 2, 500, 1.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-big-16",
        big16,
        bytes((0x12, 0x34)),
        2,
        0x1234,
        "big-endian 16-bit input decodes in network byte order",
    )
    signed32 = MfdDescriptor(3, 0, 0, 32, 1, 4, 500, 1.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-signed-32",
        signed32,
        bytes((0x00, 0x00, 0x00, 0x80)),
        4,
        -0x80000000,
        "signed 32-bit minimum is published without unsigned reinterpretation",
    )
    unsigned32 = MfdDescriptor(3, 0, 0, 32, 0, 4, 500, 1.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-unsigned-32",
        unsigned32,
        bytes((0x00, 0xFF, 0xFF, 0xFF)),
        4,
        0xFFFFFF00,
        "an exactly representable large unsigned value follows SH-4 float conversion",
    )

    invalid_hold = MfdDescriptor(
        3, 0, 0, 8, 0x0C, 1, 500, 1.0, 0.0, 10.0, 20.0
    )
    add_value(
        "worker-invalid-hold",
        invalid_hold,
        bytes((5,)),
        1,
        0,
        "invalid-value hold policy leaves the prior scalar value unchanged",
    )
    invalid_zero = MfdDescriptor(
        3, 0, 0, 8, 0x1C, 1, 500, 1.0, 0.0, 10.0, 20.0
    )
    add_value(
        "worker-invalid-zero",
        invalid_zero,
        bytes((5,)),
        1,
        0,
        "invalid-value zero policy publishes zero",
    )
    invalid_drop = MfdDescriptor(
        3, 0, 0, 8, 0x2C, 1, 500, 1.0, 0.0, 10.0, 20.0
    )
    add_value(
        "worker-invalid-drop",
        invalid_drop,
        bytes((5,)),
        1,
        0,
        "invalid-value disable policy disables the scalar route",
    )
    add_value(
        "worker-invalid-maximum",
        invalid_hold,
        bytes((25,)),
        1,
        0,
        "values above the configured maximum follow the invalid policy",
    )
    runtime_infinity = MfdDescriptor(
        3, 0, 0, 8, 0, 1, 500, float_max, float_max, 0.0, 0.0
    )
    add_value(
        "worker-runtime-non-finite",
        runtime_infinity,
        bytes((0xFF,)),
        1,
        0,
        "a nonfinite runtime conversion is not published",
    )
    runtime_low = MfdDescriptor(3, 0, 0, 32, 1, 4, 500, 2.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-runtime-below-lower-bound",
        runtime_low,
        bytes((0x00, 0x00, 0x00, 0x80)),
        4,
        0,
        "runtime values below int32 minimum are rejected",
    )
    runtime_high = MfdDescriptor(3, 0, 0, 32, 0, 4, 500, 2.0, 0.0, 0.0, 0.0)
    add_value(
        "worker-runtime-above-upper-bound",
        runtime_high,
        bytes((0xFF, 0xFF, 0xFF, 0xFF)),
        4,
        0,
        "runtime values above int32 maximum are rejected",
    )
    runtime_equal_upper = MfdDescriptor(
        3, 0, 0, 32, 0, 4, 500, 1.0, 0.0, 0.0, 0.0
    )
    add_value(
        "worker-runtime-equal-upper-bound",
        runtime_equal_upper,
        bytes((0xFF, 0xFF, 0xFF, 0xFF)),
        4,
        0,
        "the exclusive binary32 upper int32 threshold is rejected at runtime",
    )
    add_value(
        "worker-runtime-exact-signed-threshold",
        runtime_equal_upper,
        bytes((0x00, 0x00, 0x00, 0x80)),
        4,
        -0x80000000,
        "the exact signed lower threshold remains publishable",
    )

    invalid_after_timeout = worker_mfm1_case(
        "worker-invalid-after-timeout",
        build_mfdp(MfdFrame(0x666, (invalid_zero,))),
        "an invalid frame after a timeout follows the invalid policy again",
    )
    invalid_after_timeout.seed_mailbox = True
    invalid_after_timeout.mailbox_payload = bytes((5,))
    invalid_after_timeout.mailbox_dlc = 1
    invalid_after_timeout.shadow_flags = 4
    cases.append(invalid_after_timeout)

    def add_timeout(
        scenario_id: str,
        descriptor: MfdDescriptor,
        tick: int,
        contract: str,
    ) -> None:
        case = worker_mfm1_case(
            scenario_id,
            build_mfdp(MfdFrame(0x666, (descriptor,))),
            contract,
        )
        case.tick = tick
        case.seed_hmi = True
        cases.append(case)

    timeout_hold = MfdDescriptor(3, 0, 0, 8, 0x00, 1, 100, 1.0, 0.0, 0.0, 0.0)
    add_timeout(
        "worker-timeout-hold",
        timeout_hold,
        20,
        "timeout hold policy preserves the active scalar value",
    )
    timeout_zero = MfdDescriptor(3, 0, 0, 8, 0x40, 1, 100, 1.0, 0.0, 0.0, 0.0)
    add_timeout(
        "worker-timeout-zero",
        timeout_zero,
        20,
        "timeout zero policy publishes zero",
    )
    timeout_disable = MfdDescriptor(3, 0, 0, 8, 0x80, 1, 100, 1.0, 0.0, 0.0, 0.0)
    add_timeout(
        "worker-timeout-disable",
        timeout_disable,
        20,
        "timeout disable policy removes the scalar route",
    )

    before_timeout = worker_mfm1_case(
        "worker-before-timeout",
        build_mfdp(MfdFrame(0x666, (timeout_zero,))),
        "elapsed time below the timeout threshold does not apply a policy",
    )
    before_timeout.tick = 9
    cases.append(before_timeout)

    ambiguous = worker_mfm1_case(
        "worker-ambiguous-timeout-wrap",
        build_mfdp(MfdFrame(0x666, (timeout_zero,))),
        "an elapsed tick delta with the high bit set is treated as ambiguous wrap",
    )
    ambiguous.tick = 0x80000000
    cases.append(ambiguous)

    already_timed_out = worker_mfm1_case(
        "worker-timeout-already-applied",
        build_mfdp(MfdFrame(0x666, (timeout_zero,))),
        "a latched timeout policy is not republished on every worker tick",
    )
    already_timed_out.shadow_flags = 4
    already_timed_out.tick = 20
    cases.append(already_timed_out)

    return cases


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
    read_complete = warning + ("open", "read", "read", "close")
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
            expected_calls=warning + ("open",),
        ),
        Stage0Case(
            "usb-negative-read",
            STAGE0_USB_ENTRY,
            "a negative read closes the descriptor and fails closed",
            file_data=valid_container,
            read_results=(-1,),
            expected_calls=warning + ("open", "read", "close"),
        ),
        Stage0Case(
            "usb-oversize-sentinel",
            STAGE0_USB_ENTRY,
            "a file that fills the complete capacity is rejected as oversized",
            file_data=bytes(STAGE1_CAPACITY),
            read_results=(STAGE1_CAPACITY,),
            expected_calls=warning + ("open", "read", "close"),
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
            expected_calls=read_complete + ("crc32",),
        ),
        Stage0Case(
            "usb-ineligible-after-read",
            STAGE0_USB_ENTRY,
            "USB removal after validation blocks cache synchronization",
            file_data=valid_container,
            read_results=(len(valid_container), 0),
            service_results=(("usb_eligible", 1),),
            expected_calls=read_complete + ("crc32", "usb_eligible"),
        ),
        Stage0Case(
            "usb-cache-failure",
            STAGE0_USB_ENTRY,
            "a nonzero cache result blocks stage-1 execution and publication",
            file_data=valid_container,
            read_results=(len(valid_container), 0),
            service_results=(("cache_sync", 1),),
            expected_calls=read_complete
            + ("crc32", "usb_eligible", "cache_sync"),
        ),
        Stage0Case(
            "usb-success-partial-reads",
            STAGE0_USB_ENTRY,
            "partial reads assemble, validate, execute, and publish one MFD1 file",
            file_data=valid_container,
            read_results=(5, 7, 6, 0),
            expected_control=(0x3144464D, 0, 1, STAGE1_ENTRY),
            expected_calls=read_complete[:2]
            + ("read", "read", "read", "read", "close")
            + ("crc32", "usb_eligible", "cache_sync", "stage1"),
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
            expected_calls=warning + ("stage1",),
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


def execute_stage0_cases(
    remote: GdbRemote, stage0: bytes, valid_container: bytes
) -> list[dict[str, Any]]:
    cases = build_stage0_cases(valid_container)
    if tuple(case.scenario_id for case in cases) != STAGE0_GHIDRA_SCENARIOS:
        raise QemuExecutionError("stage-0 scenario inventory differs from Ghidra")

    results: list[dict[str, Any]] = []
    for case in cases:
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
                {"/x/MFD1": list(case.read_results)}
                if case.read_results
                else None
            ),
        )
        seed_registers(
            remote,
            pc=case.entry,
            arguments={4: case.selector, 5: 0x55555555, 6: 0x66666666, 7: 0x77777777},
        )

        temporary_breakpoints: set[int] = set()
        if case.observe_stock_init:
            remote.insert_breakpoint(STAGE0_STOCK_INIT)
            temporary_breakpoints.add(STAGE0_STOCK_INIT)
        if case.stage1_event is not None:
            remote.insert_breakpoint(STAGE1_ENTRY)
            temporary_breakpoints.add(STAGE1_ENTRY)

        stage1_observation: dict[str, Any] | None = None
        stock_init_control: list[int] | None = None
        for _ in range(10000):
            stop = remote.continue_execution()
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                break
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
        else:
            raise QemuExecutionError(f"{case.scenario_id}: hook limit exceeded")

        for address in sorted(temporary_breakpoints):
            remote.remove_breakpoint(address)
        hooks.require_scripts_consumed(case.scenario_id)
        require_registers_preserved(
            registers, special=True, scenario=case.scenario_id
        )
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
                raise QemuExecutionError(
                    f"{case.scenario_id}: loaded MFD1 bytes changed"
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
            details["stock_init_control"] = [
                hex32(value) for value in stock_init_control
            ]
        if stage1_observation is not None:
            details["stage1_observation"] = {
                key: hex32(value) for key, value in stage1_observation.items()
            }
        if case.file_data is not None:
            details["file"] = {
                "size_bytes": len(case.file_data),
                "sha256": sha256_bytes(case.file_data),
            }
        results.append(
            scenario_result(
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
        )
    return results


def build_stage1_fixture_module(can_count: int = 2) -> bytes:
    if can_count < 0 or can_count > 17:
        raise QemuExecutionError(f"invalid synthetic MFM1 CAN count {can_count}")
    if can_count == 0:
        can_ids: list[int] = []
    elif can_count == 1:
        can_ids = [0x123]
    elif can_count == 2:
        can_ids = [0x123, 0x456]
    else:
        can_ids = [0x100 + index for index in range(can_count)]

    code_offset = (0x40 + len(can_ids) * 2 + 3) & ~3
    module_code = bytes.fromhex("0b0009000b000900")
    result = bytearray(code_offset + len(module_code))
    result[0:4] = b"MFM1"
    result[0x04:0x06] = (1).to_bytes(2, "little")
    result[0x06:0x08] = (0x40).to_bytes(2, "little")
    result[0x08:0x0C] = len(result).to_bytes(4, "little")
    result[0x10:0x14] = STAGE1_ABI_VERSION.to_bytes(4, "little")
    result[0x14:0x18] = STAGE1_SERVICE_ABI_CRC.to_bytes(4, "little")
    result[0x1C:0x20] = code_offset.to_bytes(4, "little")
    callback_offset = 0 if not can_ids else code_offset + 4
    result[0x20:0x24] = callback_offset.to_bytes(4, "little")
    result[0x24:0x28] = (0x40).to_bytes(4, "little")
    result[0x2C:0x2E] = len(can_ids).to_bytes(2, "little")
    result[0x30:0x34] = (0x11223344).to_bytes(4, "little")
    for index, can_id in enumerate(can_ids):
        offset = 0x40 + index * 2
        result[offset : offset + 2] = can_id.to_bytes(2, "little")
    result[code_offset:] = module_code
    can_table = result[0x40 : 0x40 + len(can_ids) * 2]
    result[0x28:0x2C] = (zlib.crc32(can_table) & 0xFFFFFFFF).to_bytes(
        4, "little"
    )
    result[0x0C:0x10] = (zlib.crc32(result[0x40:]) & 0xFFFFFFFF).to_bytes(
        4, "little"
    )
    return bytes(result)


def changed_stage1_fixture_u16(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    result[offset : offset + 2] = value.to_bytes(2, "little")
    return bytes(result)


def changed_stage1_fixture_u32(source: bytes, offset: int, value: int) -> bytes:
    result = bytearray(source)
    result[offset : offset + 4] = value.to_bytes(4, "little")
    return bytes(result)


def refresh_stage1_fixture_payload_crc(module: bytearray) -> None:
    module[0x0C:0x10] = (
        zlib.crc32(module[0x40:]) & 0xFFFFFFFF
    ).to_bytes(4, "little")


def refresh_stage1_fixture_crcs(module: bytearray) -> None:
    can_count = int.from_bytes(module[0x2C:0x2E], "little")
    can_end = 0x40 + can_count * 2
    if can_end <= len(module):
        module[0x28:0x2C] = (
            zlib.crc32(module[0x40:can_end]) & 0xFFFFFFFF
        ).to_bytes(4, "little")
    refresh_stage1_fixture_payload_crc(module)


@dataclass(frozen=True)
class Stage1ValidationCase:
    scenario_id: str
    file_data: bytes
    contract: str
    expected_crc_calls: int = 0
    registered_count: int = 0
    registered_ids: tuple[int, ...] = ()
    registration_locked: int = 0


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


def build_stage1_validation_cases() -> list[Stage1ValidationCase]:
    valid_two = build_stage1_fixture_module(2)

    count_reserved = changed_stage1_fixture_u16(valid_two, 0x2E, 1)
    count_limit = changed_stage1_fixture_u16(valid_two, 0x2C, 18)
    code_area = changed_stage1_fixture_u16(valid_two, 0x2C, 17)

    payload_crc = bytearray(valid_two)
    payload_crc[0x0C] ^= 1
    can_crc = bytearray(valid_two)
    can_crc[0x28] ^= 1

    standard_id = bytearray(valid_two)
    standard_id[0x40:0x42] = (0x800).to_bytes(2, "little")
    refresh_stage1_fixture_crcs(standard_id)

    id_order = bytearray(valid_two)
    id_order[0x42:0x44] = id_order[0x40:0x42]
    refresh_stage1_fixture_crcs(id_order)

    padding = bytearray(build_stage1_fixture_module(1))
    padding[0x42] = 1
    refresh_stage1_fixture_payload_crc(padding)

    return [
        Stage1ValidationCase(
            "validate-short",
            bytes(65),
            "a 65-byte candidate is below the strict module minimum",
        ),
        Stage1ValidationCase(
            "validate-magic",
            changed_stage1_fixture_u32(valid_two, 0x00, 0),
            "a changed MFM1 magic value is rejected",
        ),
        Stage1ValidationCase(
            "validate-version-header",
            changed_stage1_fixture_u32(valid_two, 0x04, 0),
            "a changed format-version and header-size word is rejected",
        ),
        Stage1ValidationCase(
            "validate-total-size",
            changed_stage1_fixture_u32(valid_two, 0x08, 1),
            "a declared total size different from the bounded read is rejected",
        ),
        Stage1ValidationCase(
            "validate-service-version",
            changed_stage1_fixture_u32(valid_two, 0x10, 0),
            "a module requiring another service ABI version is rejected",
        ),
        Stage1ValidationCase(
            "validate-service-crc",
            changed_stage1_fixture_u32(valid_two, 0x14, 0),
            "a module requiring another service-table CRC is rejected",
        ),
        Stage1ValidationCase(
            "validate-flags",
            changed_stage1_fixture_u32(valid_two, 0x18, 1),
            "unsupported module flags are rejected",
        ),
        Stage1ValidationCase(
            "validate-can-offset",
            changed_stage1_fixture_u32(valid_two, 0x24, 0),
            "a CAN table outside the fixed 0x40 header boundary is rejected",
        ),
        Stage1ValidationCase(
            "validate-reserved",
            changed_stage1_fixture_u32(valid_two, 0x34, 1),
            "a nonzero reserved header word is rejected",
        ),
        Stage1ValidationCase(
            "validate-count-reserved",
            count_reserved,
            "a nonzero reserved high half of the CAN count is rejected",
        ),
        Stage1ValidationCase(
            "validate-count-limit",
            count_limit,
            "a CAN count above 17 is rejected",
        ),
        Stage1ValidationCase(
            "validate-code-area",
            code_area,
            "a CAN table that leaves no complete code entry is rejected",
        ),
        Stage1ValidationCase(
            "validate-payload-crc",
            bytes(payload_crc),
            "a payload CRC mismatch is rejected after exactly one CRC call",
            expected_crc_calls=1,
        ),
        Stage1ValidationCase(
            "validate-can-crc",
            bytes(can_crc),
            "a CAN table CRC mismatch is rejected after both CRC calls",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-locked-count",
            valid_two,
            "a locked registration set rejects a different CAN count",
            expected_crc_calls=2,
            registered_count=1,
            registered_ids=(0x123,),
            registration_locked=1,
        ),
        Stage1ValidationCase(
            "validate-standard-id",
            bytes(standard_id),
            "a CAN ID above the standard 11-bit range is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-id-order",
            bytes(id_order),
            "duplicate or unsorted CAN IDs are rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-locked-id",
            valid_two,
            "a locked registration set rejects a changed CAN ID",
            expected_crc_calls=2,
            registered_count=2,
            registered_ids=(0x123, 0x555),
            registration_locked=1,
        ),
        Stage1ValidationCase(
            "validate-padding",
            bytes(padding),
            "nonzero alignment padding between the CAN table and code is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-event-odd",
            changed_stage1_fixture_u32(valid_two, 0x1C, 0x45),
            "an odd event entry offset is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-event-before-code",
            changed_stage1_fixture_u32(valid_two, 0x1C, 0x40),
            "an event entry before the computed code area is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-event-beyond-code",
            changed_stage1_fixture_u32(valid_two, 0x1C, 0x4C),
            "an event entry without a complete instruction pair is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-missing",
            changed_stage1_fixture_u32(valid_two, 0x20, 0),
            "a module with CAN IDs but no callback entry is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-odd",
            changed_stage1_fixture_u32(valid_two, 0x20, 0x49),
            "an odd callback entry offset is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-before-code",
            changed_stage1_fixture_u32(valid_two, 0x20, 0x40),
            "a callback entry before the computed code area is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-callback-beyond-code",
            changed_stage1_fixture_u32(valid_two, 0x20, 0x4C),
            "a callback entry without a complete instruction pair is rejected",
            expected_crc_calls=2,
        ),
        Stage1ValidationCase(
            "validate-no-id-callback",
            changed_stage1_fixture_u32(
                build_stage1_fixture_module(0), 0x20, 0x44
            ),
            "a callback entry without any registered CAN ID is rejected",
            expected_crc_calls=2,
        ),
    ]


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
    active_fields = {
        "active": old_one,
        "registered_count": 1,
        "registered_ids": (0x123,),
        "handles": (11,),
    }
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
            **active_fields,
            callback_blocked=1,
            callback_event=0x0200,
            expected_words=((0x30, 0), (0x34, 1)),
        ),
        Stage1CallbackCase(
            "callback-blocked-receive-drain",
            "a blocked receive event drains and clears its retained handle",
            **active_fields,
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
            **active_fields,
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
            **active_fields,
            mutation_pc=STAGE1_CALLBACK_SECOND_BLOCK_LOAD,
            mutation_offset=0x34,
            expected_calls=drain_calls,
            expected_words=((0x30, 0), (0x34, 1)),
            expected_drain=True,
        ),
        Stage1CallbackCase(
            "callback-active-disappears",
            "an active base cleared after lease acquisition releases and drains",
            **active_fields,
            mutation_pc=STAGE1_CALLBACK_ACTIVE_RELOAD,
            mutation_offset=0x10,
            expected_calls=drain_calls,
            expected_words=((0x10, 0), (0x30, 0)),
            expected_drain=True,
        ),
        Stage1CallbackCase(
            "callback-entry-disappears",
            "a callback entry cleared after lease acquisition releases and drains",
            **active_fields,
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


@dataclass(frozen=True)
class Stage1InitialCase:
    scenario_id: str
    event: int
    contract: str
    initial_abi: int = STAGE1_ABI_VERSION
    copy_service_table: bool = True
    seed_runtime_nonzero: bool = False
    observer_publishes: bool = False
    pending_module: bytes | None = None
    file_data: bytes | None = None
    read_results: tuple[int, ...] = ()
    eligibility_results: tuple[int, ...] = ()
    malloc_result: int = MODULE_BASE
    open_result: int = 7
    close_result: int = 0
    allow_read_beyond_request: bool = False
    expected_calls: tuple[str, ...] = ()
    expected_free: bool = False


def build_stage1_initial_cases() -> list[Stage1InitialCase]:
    valid_module = build_stage1_fixture_module(2)
    usb = ("usb_eligible",)
    allocated = usb + ("malloc",)
    opened = allocated + ("open",)
    one_read = opened + ("read",)
    complete_read = opened + ("read", "read", "close")
    return [
        Stage1InitialCase(
            "initialize-winner-and-invalid-event",
            2,
            "the TAS winner clears runtime state and publishes MFS1 and ABI last",
            initial_abi=0,
            copy_service_table=False,
            seed_runtime_nonzero=True,
        ),
        Stage1InitialCase(
            "initialize-observer-busy",
            2,
            "an observer returns while the low ABI byte remains locked",
            initial_abi=0x80,
            copy_service_table=False,
        ),
        Stage1InitialCase(
            "initialize-observer-completed",
            2,
            "an observer accepts an ABI publication made before its second load",
            initial_abi=0x80,
            copy_service_table=False,
            observer_publishes=True,
        ),
        Stage1InitialCase(
            "ready-invalid-event",
            2,
            "an initialized core rejects an event other than worker or USB",
        ),
        Stage1InitialCase(
            "worker-idle",
            0,
            "a worker tick with no pending or active module returns without services",
        ),
        Stage1InitialCase(
            "usb-pending-busy",
            1,
            "a published pending module blocks a second USB candidate",
            pending_module=valid_module,
        ),
        Stage1InitialCase(
            "usb-ineligible-before-allocation",
            1,
            "USB ineligibility returns before allocation and file access",
            file_data=valid_module,
            eligibility_results=(1,),
            expected_calls=usb,
        ),
        Stage1InitialCase(
            "usb-allocation-failure",
            1,
            "a zero allocation result returns before file access",
            file_data=valid_module,
            eligibility_results=(0,),
            malloc_result=0,
            expected_calls=allocated,
        ),
        Stage1InitialCase(
            "usb-open-failure",
            1,
            "a negative open result frees the candidate allocation",
            file_data=valid_module,
            eligibility_results=(0,),
            open_result=-1,
            expected_calls=opened + ("free",),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-negative-read",
            1,
            "a negative read closes and frees the candidate allocation",
            file_data=valid_module,
            eligibility_results=(0,),
            read_results=(-1,),
            expected_calls=one_read + ("close", "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-read-exceeds-request",
            1,
            "a read result larger than the requested count closes and frees",
            file_data=valid_module,
            eligibility_results=(0,),
            read_results=(STAGE1_ALLOCATION_SIZE + 1,),
            allow_read_beyond_request=True,
            expected_calls=one_read + ("close", "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-oversize-sentinel",
            1,
            "a file that fills the allocation is rejected as oversized",
            file_data=bytes(STAGE1_ALLOCATION_SIZE),
            eligibility_results=(0,),
            read_results=(STAGE1_ALLOCATION_SIZE,),
            expected_calls=one_read + ("close", "free"),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-close-failure",
            1,
            "a nonzero close result frees an otherwise complete candidate",
            file_data=valid_module,
            eligibility_results=(0,),
            read_results=(len(valid_module), 0),
            close_result=1,
            expected_calls=complete_read + ("free",),
            expected_free=True,
        ),
        Stage1InitialCase(
            "usb-ineligible-after-read",
            1,
            "USB removal after close frees the candidate before validation",
            file_data=valid_module,
            eligibility_results=(0, 1),
            read_results=(len(valid_module), 0),
            expected_calls=complete_read + ("usb_eligible", "free"),
            expected_free=True,
        ),
    ]


def seed_stage1_runtime(
    remote: GdbRemote,
    stage1: bytes,
    case: Stage1InitialCase,
    *,
    registered_count: int = 0,
    registered_ids: tuple[int, ...] = (),
    registration_locked: int = 0,
    registration_started: int = 0,
    handles: tuple[int, ...] = (),
    callback_inflight: int = 0,
    callback_blocked: int = 0,
    active_generation: int = 0,
    pending_generation: int = 0,
    active_dynamic: Stage1DynamicModule | None = None,
    pending_dynamic: Stage1DynamicModule | None = None,
) -> None:
    fill = 0xA5 if case.seed_runtime_nonzero else 0
    runtime = bytearray([fill]) * (STAGE1_RUNTIME_END - CONTROL_BASE)
    runtime[0x00:0x04] = (0x3144464D).to_bytes(4, "little")
    runtime[0x04:0x08] = case.initial_abi.to_bytes(4, "little")
    runtime[0x08:0x0C] = (1).to_bytes(4, "little")
    runtime[0x0C:0x10] = STAGE1_ENTRY.to_bytes(4, "little")
    if case.copy_service_table:
        template_offset = STAGE1_SERVICE_TEMPLATE - STAGE1_ENTRY
        runtime[0x50:0xB0] = stage1[template_offset : template_offset + 0x60]
    if active_dynamic is not None:
        runtime[0x10:0x14] = active_dynamic.base.to_bytes(4, "little")
        runtime[0x14:0x18] = active_dynamic.event_entry.to_bytes(4, "little")
        runtime[0x18:0x1C] = active_dynamic.callback_entry.to_bytes(4, "little")
    if pending_dynamic is not None:
        runtime[0x1C:0x20] = pending_dynamic.base.to_bytes(4, "little")
        runtime[0x20:0x24] = pending_dynamic.event_entry.to_bytes(4, "little")
        runtime[0x24:0x28] = pending_dynamic.callback_entry.to_bytes(4, "little")
    elif case.pending_module is not None:
        event_offset = int.from_bytes(case.pending_module[0x1C:0x20], "little")
        callback_offset = int.from_bytes(
            case.pending_module[0x20:0x24], "little"
        )
        runtime[0x1C:0x20] = MODULE_BASE.to_bytes(4, "little")
        runtime[0x20:0x24] = (MODULE_BASE + event_offset).to_bytes(4, "little")
        pending_callback = 0 if callback_offset == 0 else MODULE_BASE + callback_offset
        runtime[0x24:0x28] = pending_callback.to_bytes(4, "little")
    runtime[0x30:0x34] = callback_inflight.to_bytes(4, "little")
    runtime[0x34:0x38] = callback_blocked.to_bytes(4, "little")
    runtime[0x38:0x3C] = active_generation.to_bytes(4, "little")
    runtime[0x3C:0x40] = pending_generation.to_bytes(4, "little")
    runtime[0x4C:0x50] = registered_count.to_bytes(4, "little")
    for index, can_id in enumerate(registered_ids):
        offset = 0xB0 + index * 2
        runtime[offset : offset + 2] = can_id.to_bytes(2, "little")
    runtime[0xD4:0xD8] = registration_locked.to_bytes(4, "little")
    runtime[0xD8:0xDC] = registration_started.to_bytes(4, "little")
    handles_offset = STAGE1_HANDLES - CONTROL_BASE
    for index, handle in enumerate(handles):
        offset = handles_offset + index * 4
        runtime[offset : offset + 4] = handle.to_bytes(4, "little")
    remote.write_memory(CONTROL_BASE, bytes(runtime))


def execute_stage1_initial_cases(
    remote: GdbRemote, stage1: bytes
) -> list[dict[str, Any]]:
    cases = build_stage1_initial_cases()
    if tuple(case.scenario_id for case in cases) != STAGE1_INITIAL_TRANSPORT_SCENARIOS:
        raise QemuExecutionError("initial stage-1 scenario inventory differs from Ghidra")

    results: list[dict[str, Any]] = []
    for case in cases:
        remote.write_memory(STAGE1_ENTRY, stage1)
        seed_stage1_runtime(remote, stage1, case)
        remote.write_memory(MODULE_BASE, bytes(STAGE1_ALLOCATION_SIZE))
        if case.pending_module is not None:
            remote.write_memory(MODULE_BASE, case.pending_module)
        remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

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
        hooks = AbiHooks(
            files,
            service_results=service_results,
            read_results=(
                {"/x/MFDM": list(case.read_results)}
                if case.read_results
                else None
            ),
            allow_read_beyond_request=(
                {"/x/MFDM"} if case.allow_read_beyond_request else None
            ),
        )
        seed_registers(
            remote,
            pc=STAGE1_ENTRY,
            arguments={4: case.event, 5: CONTROL_BASE},
        )

        observer_breakpoint = False
        if case.observer_publishes:
            remote.insert_breakpoint(STAGE1_INITIALIZE_OBSERVER)
            observer_breakpoint = True
        for _ in range(10000):
            stop = remote.continue_execution()
            registers = remote.read_registers()
            pc = registers[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                break
            if pc == STAGE1_INITIALIZE_OBSERVER and observer_breakpoint:
                remote.write_memory(
                    CONTROL_BASE + 4,
                    STAGE1_ABI_VERSION.to_bytes(4, "little"),
                )
                remote.remove_breakpoint(pc)
                observer_breakpoint = False
                continue
            hooks.dispatch(remote, registers)
        else:
            raise QemuExecutionError(f"{case.scenario_id}: hook limit exceeded")
        if observer_breakpoint:
            remote.remove_breakpoint(STAGE1_INITIALIZE_OBSERVER)

        hooks.require_scripts_consumed(case.scenario_id)
        require_registers_preserved(
            registers, special=True, scenario=case.scenario_id
        )
        call_sequence = [call["service"] for call in hooks.calls]
        if call_sequence != list(case.expected_calls):
            raise QemuExecutionError(
                f"{case.scenario_id}: call sequence {call_sequence!r} does not match "
                f"{case.expected_calls!r}"
            )

        control_words = decode_u32_words(remote.read_memory(CONTROL_BASE, 0x50))
        if case.scenario_id == "initialize-winner-and-invalid-event":
            if control_words[1] != STAGE1_ABI_VERSION:
                raise QemuExecutionError(
                    f"{case.scenario_id}: ABI was not published"
                )
            runtime = remote.read_memory(
                CONTROL_BASE + 0x10,
                STAGE1_RUNTIME_END - CONTROL_BASE - 0x10,
            )
            expected_runtime = bytearray(len(runtime))
            template_offset = STAGE1_SERVICE_TEMPLATE - STAGE1_ENTRY
            expected_runtime[0x40:0xA0] = stage1[
                template_offset : template_offset + 0x60
            ]
            if runtime != expected_runtime:
                raise QemuExecutionError(
                    f"{case.scenario_id}: runtime clear or service copy differs"
                )
        elif case.scenario_id == "initialize-observer-busy":
            if control_words[1] != 0x80 or registers[0] != 0xFFFFFFFF:
                raise QemuExecutionError(
                    f"{case.scenario_id}: observer did not fail busy"
                )
        elif case.scenario_id == "initialize-observer-completed":
            if control_words[1] != STAGE1_ABI_VERSION:
                raise QemuExecutionError(
                    f"{case.scenario_id}: observer did not see publication"
                )
        elif case.scenario_id == "usb-pending-busy":
            if control_words[7] != MODULE_BASE:
                raise QemuExecutionError(
                    f"{case.scenario_id}: pending module changed"
                )
        elif control_words[7] != 0:
            raise QemuExecutionError(
                f"{case.scenario_id}: unexpected pending base {control_words[7]:#x}"
            )

        free_calls = [
            call for call in hooks.calls if call["service"] == "free"
        ]
        if case.expected_free:
            if len(free_calls) != 1 or free_calls[0]["address"] != hex32(MODULE_BASE):
                raise QemuExecutionError(
                    f"{case.scenario_id}: candidate allocation was not freed once"
                )
        elif free_calls:
            raise QemuExecutionError(f"{case.scenario_id}: unexpected free call")

        lower_guard = remote.read_memory(STACK_TOP - 0x100, 0xA0)
        upper_guard = remote.read_memory(STACK_TOP, 0x80)
        if lower_guard != bytes([0xA5]) * 0xA0 or upper_guard != bytes([0xA5]) * 0x80:
            raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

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
        results.append(
            scenario_result(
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
        )
    return results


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
    transport_calls = (
        "usb_eligible",
        "malloc",
        "open",
        "read",
        "read",
        "close",
        "usb_eligible",
    )
    results: list[dict[str, Any]] = []
    for case in cases:
        remote.write_memory(STAGE1_ENTRY, stage1)
        seed_stage1_runtime(
            remote,
            stage1,
            seed_case,
            registered_count=case.registered_count,
            registered_ids=case.registered_ids,
            registration_locked=case.registration_locked,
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
                raise QemuExecutionError(
                    f"{case.scenario_id}: hook limit exceeded"
                )
        finally:
            if candidate_entry is not None:
                remote.remove_breakpoint(candidate_entry)

        hooks.require_scripts_consumed(case.scenario_id)
        require_registers_preserved(
            registers, special=True, scenario=case.scenario_id
        )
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
        observed_lock = int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0xD4, 4), "little"
        )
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

        free_calls = [
            call for call in hooks.calls if call["service"] == "free"
        ]
        if (
            len(free_calls) != 1
            or free_calls[0]["address"] != hex32(MODULE_BASE)
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: candidate allocation was not freed once"
            )

        lower_guard = remote.read_memory(STACK_TOP - 0x100, 0xA0)
        upper_guard = remote.read_memory(STACK_TOP, 0x80)
        if (
            lower_guard != bytes([0xA5]) * 0xA0
            or upper_guard != bytes([0xA5]) * 0x80
        ):
            raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

        results.append(
            scenario_result(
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
                    "registered_ids": [
                        f"0x{can_id:03x}" for can_id in observed_ids
                    ],
                },
            )
        )
    return results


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
    results: list[dict[str, Any]] = []
    for case in cases:
        remote.write_memory(STAGE1_ENTRY, stage1)
        seed_stage1_runtime(
            remote,
            stage1,
            seed_case,
            registered_count=case.registered_count,
            registered_ids=case.registered_ids,
            registration_locked=case.registration_locked,
        )
        remote.write_memory(MODULE_BASE, bytes(STAGE1_ALLOCATION_SIZE))
        remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

        read_results = case.read_results or (len(case.module.image), 0)
        service_results: dict[str, int | list[int]] = {
            "usb_eligible": [0, 0],
        }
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
        seed_registers(
            remote,
            pc=STAGE1_ENTRY,
            arguments={4: 1, 5: CONTROL_BASE},
        )
        stop, registers, mutations = run_with_temporary_hooks(
            remote, hooks, case.scenario_id
        )
        if mutations:
            raise QemuExecutionError(
                f"{case.scenario_id}: unexpected scheduled mutation"
            )
        hooks.require_scripts_consumed(case.scenario_id)
        require_registers_preserved(
            registers, special=True, scenario=case.scenario_id
        )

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
        pending = {
            "base": control_words[7],
            "event": control_words[8],
            "callback": control_words[9],
            "generation": control_words[15],
        }
        if case.expected_publish:
            expected_pending = {
                "base": case.module.base,
                "event": case.module.event_entry,
                "callback": case.module.callback_entry,
                "generation": 1,
            }
        else:
            expected_pending = {
                "base": 0,
                "event": 0,
                "callback": 0,
                "generation": 0,
            }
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

        free_calls = [
            call for call in hooks.calls if call["service"] == "free"
        ]
        expected_free_addresses = [hex32(MODULE_BASE)] if case.expected_free else []
        if [call["address"] for call in free_calls] != expected_free_addresses:
            raise QemuExecutionError(
                f"{case.scenario_id}: free calls differ from contract"
            )
        cache_calls = [
            call for call in hooks.calls if call["service"] == "cache_sync"
        ]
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
            raise QemuExecutionError(
                f"{case.scenario_id}: loaded candidate bytes changed"
            )

        lower_guard = remote.read_memory(STACK_TOP - 0x100, 0xA0)
        upper_guard = remote.read_memory(STACK_TOP, 0x80)
        if (
            lower_guard != bytes([0xA5]) * 0xA0
            or upper_guard != bytes([0xA5]) * 0x80
        ):
            raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

        results.append(
            scenario_result(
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
                registration={
                    "count": registration_count,
                    "locked": registration_lock,
                    "ids": [f"0x{can_id:03x}" for can_id in registration_ids],
                },
            )
        )
    return results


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
    results: list[dict[str, Any]] = []
    for case in cases:
        remote.write_memory(STAGE1_ENTRY, stage1)
        seed_stage1_runtime(
            remote,
            stage1,
            seed_case,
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
        )
        modules = [
            module for module in (case.pending, case.active) if module is not None
        ]
        for module in modules:
            remote.write_memory(module.base, bytes(STAGE1_ALLOCATION_SIZE))
            remote.write_memory(module.base, module.image)
        remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

        service_results: dict[str, int | list[int]] = {
            name: result for name, result in case.dynamic_results
        }
        if case.can_register_results:
            service_results["can_register"] = list(case.can_register_results)
        if case.can_start_results:
            service_results["can_start"] = list(case.can_start_results)
        dynamic_event_entries = {
            module.event_entry: (module.name, module.base) for module in modules
        }
        dynamic_callback_entries = {
            module.callback_entry: (module.name, module.base)
            for module in modules
            if module.callback_entry
        }
        hooks = AbiHooks(
            {},
            service_results=service_results,
            dynamic_event_entries=dynamic_event_entries,
            dynamic_callback_entries=dynamic_callback_entries,
        )
        seed_registers(
            remote,
            pc=STAGE1_ENTRY,
            arguments={4: 0, 5: CONTROL_BASE},
        )
        stop, registers, mutations = run_with_temporary_hooks(
            remote, hooks, case.scenario_id
        )
        if mutations:
            raise QemuExecutionError(
                f"{case.scenario_id}: unexpected scheduled mutation"
            )
        hooks.require_scripts_consumed(case.scenario_id)
        require_registers_preserved(
            registers, special=True, scenario=case.scenario_id
        )

        call_sequence = [call["service"] for call in hooks.calls]
        if call_sequence != list(case.expected_calls):
            raise QemuExecutionError(
                f"{case.scenario_id}: call sequence {call_sequence!r} does not "
                f"match {case.expected_calls!r}"
            )
        expected_dynamic = [
            name for name in case.expected_calls if ":" in name
        ]
        if hooks.dynamic_events != expected_dynamic:
            raise QemuExecutionError(
                f"{case.scenario_id}: dynamic events {hooks.dynamic_events!r} "
                f"do not match {expected_dynamic!r}"
            )

        observed_words = {
            offset: int.from_bytes(
                remote.read_memory(CONTROL_BASE + offset, 4), "little"
            )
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
            int.from_bytes(
                remote.read_memory(STAGE1_HANDLES + index * 4, 4), "little"
            )
            for index in range(len(case.expected_handles))
        )
        if observed_handles != case.expected_handles:
            raise QemuExecutionError(
                f"{case.scenario_id}: handles {observed_handles!r} do not match "
                f"{case.expected_handles!r}"
            )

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
        start_calls = [
            call for call in hooks.calls if call["service"] == "can_start"
        ]
        start_handles = tuple(call["handle"] for call in start_calls)
        if start_handles != case.expected_start_handles:
            raise QemuExecutionError(
                f"{case.scenario_id}: start handles {start_handles!r} do not "
                f"match {case.expected_start_handles!r}"
            )

        free_calls = [
            call for call in hooks.calls if call["service"] == "free"
        ]
        free_addresses = tuple(int(call["address"], 16) for call in free_calls)
        if free_addresses != case.expected_free_addresses:
            raise QemuExecutionError(
                f"{case.scenario_id}: free addresses {free_addresses!r} do not "
                f"match {case.expected_free_addresses!r}"
            )

        lower_guard = remote.read_memory(STACK_TOP - 0x100, 0xA0)
        upper_guard = remote.read_memory(STACK_TOP, 0x80)
        if (
            lower_guard != bytes([0xA5]) * 0xA0
            or upper_guard != bytes([0xA5]) * 0x80
        ):
            raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

        results.append(
            scenario_result(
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
                    f"+0x{offset:02x}": hex32(value)
                    for offset, value in observed_words.items()
                },
                registered_ids=[
                    f"0x{can_id:03x}" for can_id in registered_ids
                ],
                handles=[hex32(handle) for handle in observed_handles],
                registration_requests=[
                    call["request_words"] for call in registration_calls
                ],
                free_addresses=[hex32(address) for address in free_addresses],
            )
        )
    return results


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
    results: list[dict[str, Any]] = []
    for case in cases:
        remote.write_memory(STAGE1_ENTRY, stage1)
        seed_stage1_runtime(
            remote,
            stage1,
            seed_case,
            registered_count=case.registered_count,
            registered_ids=case.registered_ids,
            handles=case.handles,
            callback_blocked=case.callback_blocked,
            active_dynamic=case.active,
        )
        if case.active is not None:
            remote.write_memory(
                case.active.base, bytes(STAGE1_ALLOCATION_SIZE)
            )
            remote.write_memory(case.active.base, case.active.image)
        remote.write_memory(STAGE1_SNAPSHOT, bytes(16))
        remote.write_memory(STACK_TOP - 0x100, bytes([0xA5]) * 0x180)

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
        hooks = AbiHooks(
            {},
            can_payload=bytes([0x5A]) * 16,
            service_results=service_results,
            dynamic_event_entries=dynamic_event_entries,
            dynamic_callback_entries=dynamic_callback_entries,
            write_can_payload_on_zero=case.expected_drain,
        )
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
                0,
            )
            if case.mutation_pc == STAGE1_CALLBACK_SECOND_BLOCK_LOAD:
                mutation_plan[case.mutation_pc] = (
                    CONTROL_BASE + case.mutation_offset,
                    1,
                )
        stop, registers, mutations = run_with_temporary_hooks(
            remote,
            hooks,
            case.scenario_id,
            memory_mutations=mutation_plan,
        )
        expected_mutations = (
            [] if case.mutation_pc is None else [case.mutation_pc]
        )
        if mutations != expected_mutations:
            raise QemuExecutionError(
                f"{case.scenario_id}: applied mutations {mutations!r} do not "
                f"match {expected_mutations!r}"
            )
        hooks.require_scripts_consumed(case.scenario_id)
        require_registers_preserved(
            registers, special=True, scenario=case.scenario_id
        )

        call_sequence = [call["service"] for call in hooks.calls]
        if call_sequence != list(case.expected_calls):
            raise QemuExecutionError(
                f"{case.scenario_id}: call sequence {call_sequence!r} does not "
                f"match {case.expected_calls!r}"
            )
        expected_dynamic = [
            name for name in case.expected_calls if ":" in name
        ]
        if hooks.dynamic_events != expected_dynamic:
            raise QemuExecutionError(
                f"{case.scenario_id}: dynamic callbacks differ from contract"
            )

        observed_words = {
            offset: int.from_bytes(
                remote.read_memory(CONTROL_BASE + offset, 4), "little"
            )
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
            for index in range(len(case.registered_ids))
        )
        observed_handles = tuple(
            int.from_bytes(
                remote.read_memory(STAGE1_HANDLES + index * 4, 4), "little"
            )
            for index in range(len(case.handles))
        )
        if registered_ids != case.registered_ids or observed_handles != case.handles:
            raise QemuExecutionError(
                f"{case.scenario_id}: registered ID or handle state changed"
            )

        can_reads = [
            call for call in hooks.calls if call["service"] == "can_read"
        ]
        can_clears = [
            call for call in hooks.calls if call["service"] == "can_clear"
        ]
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
                raise QemuExecutionError(
                    f"{case.scenario_id}: CAN drain arguments differ"
                )
            if remote.read_memory(STAGE1_SNAPSHOT, 16) != bytes([0x5A]) * 16:
                raise QemuExecutionError(
                    f"{case.scenario_id}: CAN snapshot was not copied"
                )
        elif can_reads or can_clears:
            raise QemuExecutionError(
                f"{case.scenario_id}: unexpected CAN drain"
            )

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

        lower_guard = remote.read_memory(STACK_TOP - 0x100, 0xA0)
        upper_guard = remote.read_memory(STACK_TOP, 0x80)
        if (
            lower_guard != bytes([0xA5]) * 0xA0
            or upper_guard != bytes([0xA5]) * 0x80
        ):
            raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

        results.append(
            scenario_result(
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
                    f"+0x{offset:02x}": hex32(value)
                    for offset, value in observed_words.items()
                },
                registered_ids=[
                    f"0x{can_id:03x}" for can_id in registered_ids
                ],
                handles=[hex32(handle) for handle in observed_handles],
                snapshot=(
                    remote.read_memory(STAGE1_SNAPSHOT, 16).hex()
                    if case.expected_drain
                    else None
                ),
            )
        )
    return results


def seed_mfm1_state(
    remote: GdbRemote,
    address: int,
    case: Mfm1Case,
    descriptor_address: int,
    *,
    candidate_address: int,
    include_pending: bool,
) -> None:
    pending_size = (
        len(case.replacement_descriptor)
        if include_pending
        and case.pending_address
        and case.replacement_descriptor is not None
        else 0
    )
    pending_frames = (
        int.from_bytes(case.replacement_descriptor[0x0C:0x0E], "little")
        if pending_size and case.replacement_descriptor is not None
        else 0
    )
    pending_descriptors = (
        int.from_bytes(case.replacement_descriptor[0x0E:0x10], "little")
        if pending_size and case.replacement_descriptor is not None
        else 0
    )
    frame_count = (
        case.direct_active_frame_count
        if case.direct_active_frame_count is not None
        else int.from_bytes(case.descriptor[0x0C:0x0E], "little")
    )
    descriptor_count = (
        case.direct_active_descriptor_count
        if case.direct_active_descriptor_count is not None
        else int.from_bytes(case.descriptor[0x0E:0x10], "little")
    )
    state_words = (
        MFM1_STATE_MAGIC if case.direct_state_magic else 0,
        descriptor_address,
        len(case.descriptor),
        frame_count,
        descriptor_count,
        0,
        1 if case.activated else 0,
        1 if case.initialized else 0,
        case.pending_address if include_pending else 0,
        pending_size,
        pending_frames,
        pending_descriptors,
        case.staging_address if include_pending else 0,
        case.descriptor_generation if include_pending else 0,
        candidate_address,
    )
    remote.write_memory(
        address,
        b"".join(u32(value).to_bytes(4, "little") for value in state_words),
    )


def seed_mfm1_case(
    remote: GdbRemote,
    stage1: bytes,
    module: bytes,
    case: Mfm1Case,
) -> None:
    remote.write_memory(MODULE_BASE, bytes(0x10000))
    remote.write_memory(OLD_MODULE_BASE, bytes(0x10000))
    remote.write_memory(
        MODULE_BASE,
        build_mfm1_direct_image(module, case.module_can_ids),
    )
    if case.candidate_module is not None:
        remote.write_memory(OLD_MODULE_BASE, case.candidate_module)
    remote.write_memory(
        CONTROL_BASE,
        bytes(STAGE1_RUNTIME_END - CONTROL_BASE),
    )
    template_offset = STAGE1_SERVICE_TEMPLATE - STAGE1_ENTRY
    service_table = stage1[template_offset : template_offset + 0x60]
    if len(service_table) != 0x60:
        raise QemuExecutionError("exact stage-1 service template is truncated")
    remote.write_memory(STAGE1_SERVICE_TABLE, service_table)
    remote.write_memory(MFM1_HMI, bytes(23 * 12))
    remote.write_memory(STACK_TOP - 0x300, bytes((0xA5,)) * 0x600)

    remote.write_memory(
        CONTROL_BASE + 0x38,
        u32(case.active_generation).to_bytes(4, "little"),
    )
    active_base = OLD_MODULE_BASE if case.direct_candidate_prepare else MODULE_BASE
    active_event = (
        active_base + MFM1_EVENT_OFFSET
        if case.direct_candidate_prepare
        else MFM1_EVENT_ENTRY
    )
    if case.direct_candidate_prepare:
        remote.write_memory(
            OLD_MODULE_BASE,
            build_mfm1_direct_image(module, case.module_can_ids),
        )
    if case.active_module:
        remote.write_memory(
            CONTROL_BASE + 0x10,
            active_base.to_bytes(4, "little"),
        )
    if case.active_event_matches:
        remote.write_memory(
            CONTROL_BASE + 0x14,
            active_event.to_bytes(4, "little"),
        )
    if case.stage1_pending:
        remote.write_memory(
            CONTROL_BASE + 0x1C,
            OLD_MODULE_BASE.to_bytes(4, "little"),
        )
    remote.write_memory(
        CONTROL_BASE + 0x30,
        u32(case.callback_inflight).to_bytes(4, "little"),
    )
    remote.write_memory(
        CONTROL_BASE + 0x34,
        (1 if case.callback_blocked else 0).to_bytes(4, "little"),
    )
    for index, handle in enumerate(case.handles):
        remote.write_memory(
            MFM1_HANDLES + index * 4,
            u32(handle).to_bytes(4, "little"),
        )
    if case.prepared:
        if not case.descriptor:
            raise QemuExecutionError(f"{case.scenario_id}: prepared descriptor is empty")
        remote.write_memory(case.descriptor_address, case.descriptor)
        if case.replacement_descriptor is not None:
            remote.write_memory(
                case.replacement_address,
                case.replacement_descriptor,
            )
        seed_mfm1_state(
            remote,
            MFM1_STATE,
            case,
            case.descriptor_address,
            candidate_address=case.console_candidate,
            include_pending=True,
        )
    if case.direct_candidate_prepare:
        remote.write_memory(case.descriptor_address, case.descriptor)
        seed_mfm1_state(
            remote,
            OLD_MODULE_BASE + MFM1_EVENT_OFFSET + MODULE_STATE_IN_CODE,
            case,
            case.descriptor_address,
            candidate_address=case.console_candidate,
            include_pending=False,
        )
    if case.seed_mailbox:
        slot = case.mailbox_generation & 1
        address = MFM1_MAILBOXES + slot * 16
        payload = case.mailbox_payload[:8].ljust(8, b"\x00")
        remote.write_memory(address, payload)
        remote.write_memory(
            address + 8,
            u32(case.mailbox_tick).to_bytes(4, "little"),
        )
        remote.write_memory(
            address + 12,
            u32(case.mailbox_dlc & 0xFF).to_bytes(4, "little"),
        )
        remote.write_memory(
            MFM1_MAILBOXES + 0x20,
            u32(case.mailbox_generation).to_bytes(4, "little"),
        )
        remote.write_memory(
            MFM1_MAILBOXES + 0x24,
            u32(case.mailbox_consumed).to_bytes(4, "little"),
        )
    if case.seed_hmi:
        for target in (3, 11):
            address = MFM1_HMI + (target - 1) * 12
            remote.write_memory(
                address,
                (2).to_bytes(4, "little")
                + (0x12345678).to_bytes(4, "little")
                + bytes(4),
            )
    remote.write_memory(
        MFM1_SHADOW + 8,
        u32(case.shadow_flags).to_bytes(4, "little"),
    )
    if case.entry != MFM1_CALLBACK_ENTRY:
        remote.write_memory(
            STACK_TOP,
            u32(case.event_arg5).to_bytes(4, "little")
            + u32(case.event_arg6).to_bytes(4, "little"),
        )


def execute_mfm1_cases(
    remote: GdbRemote,
    stage1: bytes,
    module: bytes,
) -> list[dict[str, Any]]:
    cases = build_mfm1_cases(module[MFM1_EVENT_OFFSET:])
    results: list[dict[str, Any]] = []
    code_state_offset = MFM1_STATE - MODULE_BASE

    for case in cases:
        seed_mfm1_case(remote, stage1, module, case)
        service_results: dict[str, int | list[int]] = {
            "raw_tick": case.tick,
            "can_read": case.can_read_result,
        }
        if case.eligibility_results:
            service_results["usb_eligible"] = list(case.eligibility_results)
        if case.open_result != 7:
            service_results["open"] = case.open_result
        if case.close_result != 0:
            service_results["close"] = case.close_result
        service_results["malloc"] = case.malloc_result
        service_results["cache_sync"] = case.cache_sync_result

        dynamic_event_entries: dict[int, tuple[str, int]] = {}
        dynamic_event_callbacks: dict[int, Any] = {}
        if case.candidate_module is not None:
            candidate_event_offset = int.from_bytes(
                case.candidate_module[0x1C:0x20], "little"
            )
            candidate_entry = OLD_MODULE_BASE + candidate_event_offset
            dynamic_event_entries[candidate_entry] = (
                "candidate",
                OLD_MODULE_BASE,
            )
            service_results["candidate:9"] = case.candidate_prepare_result

            def candidate_prepare_callback(
                callback_remote: GdbRemote,
                registers: list[int],
                result: int,
                *,
                callback_case: Mfm1Case = case,
                callback_event_offset: int = candidate_event_offset,
            ) -> None:
                if registers[4] != 9:
                    raise QemuExecutionError(
                        f"{callback_case.scenario_id}: candidate event is "
                        f"{registers[4]}, expected 9"
                    )
                stack_arguments = decode_u32_words(
                    callback_remote.read_memory(registers[15], 8)
                )
                expected_stack = [
                    callback_case.descriptor_address,
                    len(callback_case.descriptor),
                ]
                if stack_arguments != expected_stack:
                    raise QemuExecutionError(
                        f"{callback_case.scenario_id}: candidate stack arguments "
                        f"{stack_arguments!r} differ from {expected_stack!r}"
                    )
                if result == 0:
                    seed_mfm1_state(
                        callback_remote,
                        OLD_MODULE_BASE
                        + callback_event_offset
                        + MODULE_STATE_IN_CODE,
                        callback_case,
                        callback_case.descriptor_address,
                        candidate_address=0,
                        include_pending=False,
                    )
                if callback_case.mutate_active_after_candidate_prepare:
                    callback_remote.write_memory(
                        CONTROL_BASE + 0x10, bytes(4)
                    )
                if callback_case.mutate_active_event_after_candidate_prepare:
                    callback_remote.write_memory(
                        CONTROL_BASE + 0x14, bytes(4)
                    )
                if callback_case.mutate_stage1_pending_after_candidate_prepare:
                    callback_remote.write_memory(
                        CONTROL_BASE + 0x1C,
                        OLD_MODULE_BASE.to_bytes(4, "little"),
                    )
                if callback_case.mutate_descriptor_pending_after_candidate_prepare:
                    callback_remote.write_memory(
                        MFM1_STATE + 0x20,
                        MFM1_DESCRIPTOR_SLOT_1.to_bytes(4, "little"),
                    )
                if callback_case.mutate_candidate_owner_after_candidate_prepare:
                    callback_remote.write_memory(MFM1_STATE + 0x38, bytes(4))
                if callback_case.mutate_callback_blocked_after_candidate_prepare:
                    callback_remote.write_memory(
                        CONTROL_BASE + 0x34,
                        (1).to_bytes(4, "little"),
                    )

            dynamic_event_callbacks[candidate_entry] = candidate_prepare_callback
        read_results = (
            {MFM1_DESCRIPTOR_PATH: list(case.read_results)}
            if case.read_results
            else None
        )
        hooks = AbiHooks(
            {MFM1_DESCRIPTOR_PATH: case.file_data},
            can_payload=case.can_payload,
            service_results=service_results,
            read_results=read_results,
            allow_read_beyond_request=(
                {MFM1_DESCRIPTOR_PATH} if case.allow_read_beyond_request else None
            ),
            read_chunk_limits={MFM1_DESCRIPTOR_PATH: 128},
            can_copy_limit=8,
            dynamic_event_entries=dynamic_event_entries,
            dynamic_event_callbacks=dynamic_event_callbacks,
        )

        if case.entry == MFM1_CALLBACK_ENTRY:
            arguments = {
                1: STAGE1_SERVICE_TABLE,
                2: CONTROL_BASE,
                4: case.callback_generation,
                5: case.callback_can_id,
                6: case.callback_event,
                7: case.callback_arg7,
            }
            seed_registers(
                remote,
                pc=case.entry,
                arguments=arguments,
                r0=MODULE_BASE,
                special_seeds=MFM1_SPECIAL_SEEDS,
            )
        else:
            seed_registers(
                remote,
                pc=case.entry,
                arguments={
                    4: case.event,
                    5: MODULE_BASE,
                    6: case.event_service,
                    7: case.event_control,
                },
                special_seeds=MFM1_SPECIAL_SEEDS,
            )

        memory_mutations: dict[int, tuple[int, int]] = {}
        register_mutations: dict[int, tuple[int, int]] = {}
        if case.mutate_mailbox_during_copy:
            memory_mutations[MFM1_MAILBOX_SECOND_GENERATION_LOAD] = (
                MFM1_MAILBOXES + 0x20,
                2,
            )
        if case.force_initialize_failure:
            register_mutations[MFM1_INITIALIZE_RESULT_TEST] = (0, 1)
        if case.force_disable_routes_failure:
            register_mutations[MFM1_DISABLE_ROUTES_RESULT_TEST] = (0, 1)
        if case.force_validation_maximum:
            register_mutations[MFM1_VALIDATE_MAXIMUM_COMPARE] = (9, 709)
        if case.force_console_validation_minimum:
            register_mutations[MFM1_CONSOLE_VALIDATE_MINIMUM_COMPARE] = (9, 0x41)
        if case.force_console_validation_maximum:
            register_mutations[MFM1_CONSOLE_VALIDATE_MAXIMUM_COMPARE] = (9, 0x10000)
        if case.force_console_validation_layout:
            register_mutations[MFM1_CONSOLE_VALIDATE_LAYOUT_COMPARE] = (1, 0)

        if (
            memory_mutations
            or register_mutations
            or dynamic_event_entries
        ):
            stop, registers, mutations = run_with_temporary_hooks(
                remote,
                hooks,
                case.scenario_id,
                memory_mutations=memory_mutations,
                register_mutations=register_mutations,
            )
        else:
            stop, registers = run_with_hooks(remote, hooks, case.scenario_id)
            mutations = []

        require_registers_preserved(
            registers,
            special=True,
            scenario=case.scenario_id,
            special_seeds=MFM1_SPECIAL_SEEDS,
        )
        if case.expected_return is not None and registers[0] != u32(
            case.expected_return
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: return {registers[0]:#x} does not match "
                f"{u32(case.expected_return):#x}"
            )

        state_words = decode_u32_words(
            remote.read_memory(MFM1_STATE, MODULE_STATE_SIZE)
        )
        for offset, expected in case.expected_state:
            actual = state_words[offset // 4]
            if actual != u32(expected):
                raise QemuExecutionError(
                    f"{case.scenario_id}: state +{offset:#x} is {actual:#x}, "
                    f"expected {u32(expected):#x}"
                )
        for offset, expected in case.expected_control:
            actual = int.from_bytes(
                remote.read_memory(CONTROL_BASE + offset, 4), "little"
            )
            if actual != u32(expected):
                raise QemuExecutionError(
                    f"{case.scenario_id}: control +{offset:#x} is {actual:#x}, "
                    f"expected {u32(expected):#x}"
                )
        if case.expected_prepare_success is not None:
            expected_magic = MFM1_STATE_MAGIC if case.expected_prepare_success else 0
            if state_words[0] != expected_magic:
                raise QemuExecutionError(
                    f"{case.scenario_id}: prepared magic {state_words[0]:#x} "
                    f"does not match {expected_magic:#x}"
                )

        hmi_observations: dict[str, str] = {}
        for target, offset, expected in case.expected_hmi:
            address = MFM1_HMI + (target - 1) * 12 + offset
            actual = int.from_bytes(remote.read_memory(address, 4), "little")
            if actual != u32(expected):
                raise QemuExecutionError(
                    f"{case.scenario_id}: HMI target {target} +{offset:#x} is "
                    f"{actual:#x}, expected {u32(expected):#x}"
                )
            hmi_observations[f"target_{target}_offset_{offset:#x}"] = hex32(actual)

        call_sequence = [call["service"] for call in hooks.calls]
        if case.expected_calls is not None and call_sequence != list(
            case.expected_calls
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: call sequence {call_sequence!r} does not "
                f"match {case.expected_calls!r}"
            )
        crc_calls = sum(call == "crc32" for call in call_sequence)
        if case.expected_crc_calls is not None and crc_calls != case.expected_crc_calls:
            raise QemuExecutionError(
                f"{case.scenario_id}: CRC call count {crc_calls} does not match "
                f"{case.expected_crc_calls}"
            )
        free_addresses = tuple(
            int(call["address"], 16)
            for call in hooks.calls
            if call["service"] == "free"
        )
        if (
            case.expected_free_addresses is not None
            and free_addresses != case.expected_free_addresses
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: freed addresses {free_addresses!r} do not "
                f"match {case.expected_free_addresses!r}"
            )
        malloc_calls = sum(call == "malloc" for call in call_sequence)
        if (
            case.expected_malloc_calls is not None
            and malloc_calls != case.expected_malloc_calls
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: malloc call count {malloc_calls} does not "
                f"match {case.expected_malloc_calls}"
            )
        cache_calls = sum(call == "cache_sync" for call in call_sequence)
        if (
            case.expected_cache_calls is not None
            and cache_calls != case.expected_cache_calls
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: cache call count {cache_calls} does not "
                f"match {case.expected_cache_calls}"
            )
        candidate_prepare_calls = hooks.dynamic_events.count("candidate:9")
        if (
            case.expected_candidate_prepare_calls is not None
            and candidate_prepare_calls != case.expected_candidate_prepare_calls
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: candidate prepare count "
                f"{candidate_prepare_calls} does not match "
                f"{case.expected_candidate_prepare_calls}"
            )

        mailbox: dict[str, Any] | None = None
        if case.expected_mailbox_generation is not None:
            generation = int.from_bytes(
                remote.read_memory(MFM1_MAILBOXES + 0x20, 4), "little"
            )
            if generation != case.expected_mailbox_generation:
                raise QemuExecutionError(
                    f"{case.scenario_id}: mailbox generation {generation} does not "
                    f"match {case.expected_mailbox_generation}"
                )
            mailbox = {"generation": generation}
            if case.expected_mailbox_slot is not None:
                slot = case.expected_mailbox_slot
                slot_data = remote.read_memory(MFM1_MAILBOXES + slot * 16, 16)
                dlc = int.from_bytes(slot_data[12:16], "little") & 0xFF
                expected_dlc = case.can_read_result
                if dlc != expected_dlc:
                    raise QemuExecutionError(
                        f"{case.scenario_id}: mailbox DLC {dlc} does not match "
                        f"{expected_dlc}"
                    )
                if slot_data[:dlc] != case.can_payload[:dlc]:
                    raise QemuExecutionError(
                        f"{case.scenario_id}: mailbox payload differs"
                    )
                tick = int.from_bytes(slot_data[8:12], "little")
                if tick != u32(case.tick):
                    raise QemuExecutionError(
                        f"{case.scenario_id}: mailbox tick {tick:#x} does not "
                        f"match {u32(case.tick):#x}"
                    )
                mailbox.update(
                    {
                        "slot": slot,
                        "payload": slot_data[:dlc].hex(),
                        "dlc": dlc,
                        "tick": hex32(tick),
                    }
                )

        executed_module = remote.read_memory(MODULE_BASE, len(module))
        if (
            executed_module[MFM1_EVENT_OFFSET:code_state_offset]
            != module[MFM1_EVENT_OFFSET:code_state_offset]
            or executed_module[code_state_offset + MODULE_STATE_SIZE :]
            != module[code_state_offset + MODULE_STATE_SIZE :]
        ):
            raise QemuExecutionError(
                f"{case.scenario_id}: exact MFM1 code or immutable data changed"
            )
        lower_guard = remote.read_memory(STACK_TOP - 0x300, 0x200)
        upper_guard = remote.read_memory(STACK_TOP, 0x300)
        expected_upper_guard = bytearray(bytes((0xA5,)) * 0x300)
        if case.entry != MFM1_CALLBACK_ENTRY:
            write_u32(expected_upper_guard, 0, case.event_arg5)
            write_u32(expected_upper_guard, 4, case.event_arg6)
        if (
            lower_guard != bytes((0xA5,)) * 0x200
            or upper_guard != bytes(expected_upper_guard)
        ):
            raise QemuExecutionError(f"{case.scenario_id}: stack guard changed")

        details: dict[str, Any] = {
            "ghidra_scenario": case.scenario_id,
            "group": (
                "event"
                if case.scenario_id in MFM1_EVENT_SCENARIOS
                else "prepare_transport"
                if case.scenario_id in MFM1_PREPARE_TRANSPORT_SCENARIOS
                else "prepare_validation"
                if case.scenario_id in MFM1_PREPARE_VALIDATION_SCENARIOS
                else "callback"
                if case.scenario_id in MFM1_CALLBACK_SCENARIOS
                else "worker"
            ),
            "call_sequence": call_sequence,
            "crc_call_count": crc_calls,
            "state_words": [hex32(value) for value in state_words],
            "module_can_ids": [f"0x{can_id:03x}" for can_id in case.module_can_ids],
            "mutations": [hex32(address) for address in mutations],
            "dynamic_events": hooks.dynamic_events,
            "freed_addresses": [hex32(address) for address in free_addresses],
        }
        if case.file_data:
            details["descriptor_fixture"] = {
                "size_bytes": len(case.file_data),
                "sha256": sha256_bytes(case.file_data),
            }
        if hmi_observations:
            details["hmi"] = hmi_observations
        if mailbox is not None:
            details["mailbox"] = mailbox
        results.append(
            scenario_result(
                f"mfm1:{case.scenario_id}",
                stop,
                registers,
                [
                    case.contract,
                    "the exact 5120-byte position-independent MFM1 code executes in QEMU",
                    "APP service hooks preserve their reviewed ABI and clobber caller-saved registers",
                    "callee-saved and special registers, SP, PR, and stack guards are preserved",
                ],
                **details,
            )
        )
    return results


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


def execute(
    qemu: str,
    stage0_path: Path,
    stage0_listing_path: Path,
    stage1_path: Path,
    stage1_listing_path: Path,
    module_path: Path,
    module_listing_path: Path,
    mfdp_path: Path,
) -> dict[str, Any]:
    stage0 = require_artifact(
        stage0_path, EXPECTED_STAGE0_SIZE, EXPECTED_STAGE0_SHA256, "stage 0"
    )
    stage1 = require_artifact(
        stage1_path, EXPECTED_STAGE1_SIZE, EXPECTED_STAGE1_SHA256, "stage 1"
    )
    module = require_artifact(
        module_path, EXPECTED_MODULE_SIZE, EXPECTED_MODULE_SHA256, "MFM1 module"
    )
    module_code = module[MFM1_EVENT_OFFSET:]
    if (
        len(module_code) != EXPECTED_MODULE_CODE_SIZE
        or sha256_bytes(module_code) != EXPECTED_MODULE_CODE_SHA256
    ):
        raise QemuExecutionError("exact MFM1 code identity differs from Ghidra input")
    mfdp = require_artifact(
        mfdp_path, EXPECTED_MFDP_SIZE, EXPECTED_MFDP_SHA256, "MFDP descriptor"
    )

    coverage_trace = InstructionCoverageTrace(
        [
            require_listing_target(
                stage0_listing_path,
                name="stage0",
                code=stage0,
                base_address=STAGE0_BASE,
                nominal_base_address=STAGE0_BASE,
                expected_size=EXPECTED_STAGE0_LISTING_SIZE,
                expected_lines=EXPECTED_STAGE0_LISTING_LINES,
                expected_sha256=EXPECTED_STAGE0_LISTING_SHA256,
                expected_instructions=158,
                expected_branches=17,
            ),
            require_listing_target(
                stage1_listing_path,
                name="stage1",
                code=stage1,
                base_address=STAGE1_ENTRY,
                nominal_base_address=STAGE1_ENTRY,
                expected_size=EXPECTED_STAGE1_LISTING_SIZE,
                expected_lines=EXPECTED_STAGE1_LISTING_LINES,
                expected_sha256=EXPECTED_STAGE1_LISTING_SHA256,
                expected_instructions=601,
                expected_branches=79,
            ),
            require_listing_target(
                module_listing_path,
                name="mfm1",
                code=module_code,
                base_address=MFM1_EVENT_ENTRY,
                nominal_base_address=MODULE_BASE,
                expected_size=EXPECTED_MODULE_LISTING_SIZE,
                expected_lines=EXPECTED_MODULE_LISTING_LINES,
                expected_sha256=EXPECTED_MODULE_LISTING_SHA256,
                expected_instructions=2056,
                expected_branches=258,
            ),
        ]
    )

    event_offset = int.from_bytes(module[0x1C:0x20], "little")
    callback_offset = int.from_bytes(module[0x20:0x24], "little")
    if event_offset != 0x44 or callback_offset != 0x1F8:
        raise QemuExecutionError(
            f"unexpected MFM1 entries {event_offset:#x} and {callback_offset:#x}"
        )

    scenarios: list[dict[str, Any]] = []
    process = QemuProcess(qemu)
    qemu_version = process.version()
    with process as (remote, supported):
        remote.set_coverage_trace(coverage_trace)
        remote.insert_breakpoint(RETURN_SENTINEL)
        install_hooks(remote)

        remote.write_memory(CORE_SMOKE_ADDRESS, RETURN_42_STUB)
        seed_registers(remote, pc=CORE_SMOKE_ADDRESS)
        stop, registers = run_to_sentinel(remote, "core_smoke")
        if registers[0] != 42:
            raise QemuExecutionError(
                f"core_smoke: expected r0 42, got {registers[0]:#x}"
            )
        scenarios.append(
            scenario_result(
                "core_smoke",
                stop,
                registers,
                [
                    "little-endian mov immediate executed",
                    "rts used PR and executed its delay-slot nop",
                ],
                code_bytes=RETURN_42_STUB.hex(),
            )
        )

        stub_mfd1 = build_mfd1(RETURN_ZERO_STUB)
        remote.set_coverage_scope("stage0")
        scenarios.extend(execute_stage0_cases(remote, stage0, stub_mfd1))
        remote.set_coverage_scope(None)

        remote.set_coverage_scope("stage1")
        scenarios.extend(execute_stage1_initial_cases(remote, stage1))
        scenarios.extend(execute_stage1_validation_cases(remote, stage1))
        scenarios.extend(execute_stage1_usb_commit_cases(remote, stage1))
        scenarios.extend(execute_stage1_worker_cases(remote, stage1))
        scenarios.extend(execute_stage1_callback_cases(remote, stage1))
        remote.set_coverage_scope(None)
        remote.set_coverage_scope("mfm1")
        scenarios.extend(execute_mfm1_cases(remote, stage1, module))
        remote.set_coverage_scope(None)
        coverage_trace.verify_complete()
        initialize_stage1_for_integration(remote, stage1)

        remote.write_memory(MODULE_BASE, bytes(0x10000))
        prepare_hooks = AbiHooks(
            {
                "/x/MFDM": module,
                "/x/V36MFD/mfd-parameters.app.bin": mfdp,
            }
        )
        seed_registers(
            remote,
            pc=STAGE1_ENTRY,
            arguments={4: 1, 5: CONTROL_BASE},
        )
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
            expected_prepared_mfdp[timeout_offset : timeout_offset + 4] = (
                50
            ).to_bytes(4, "little")
        if remote.read_memory(descriptor_slot, len(mfdp)) != expected_prepared_mfdp:
            raise QemuExecutionError(
                "stage1_prepare_exact_module: prepared MFDP bytes changed"
            )
        prepare_call_sequence = [call["service"] for call in prepare_hooks.calls]
        if prepare_call_sequence.count("open") != 2:
            raise QemuExecutionError(
                "stage1_prepare_exact_module: expected MFM1 and MFDP opens"
            )
        scenarios.append(
            scenario_result(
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
        )

        hmi_base = 0x0A1709E0
        remote.write_memory(hmi_base, bytes(33 * 12))
        activation_hooks = AbiHooks({})
        seed_registers(
            remote,
            pc=STAGE1_ENTRY,
            arguments={4: 0, 5: CONTROL_BASE},
        )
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
            "first_handle": int.from_bytes(
                remote.read_memory(0x0ECCDF14, 4), "little"
            ),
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
        active_state = decode_u32_words(
            remote.read_memory(module_state, MODULE_STATE_SIZE)
        )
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
        scenarios.append(
            scenario_result(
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
        )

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
        seed_registers(
            remote,
            pc=STAGE1_ENTRY,
            arguments={4: 0, 5: CONTROL_BASE},
        )
        stop, registers = run_with_hooks(
            remote, frame_hooks, "parameter_frame_worker"
        )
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
        inflight = int.from_bytes(
            remote.read_memory(CONTROL_BASE + 0x30, 4), "little"
        )
        if inflight != 0:
            raise QemuExecutionError(
                f"parameter_frame_pipeline: callback lease remained {inflight}"
            )
        frame_call_sequence = [call["service"] for call in frame_hooks.calls]
        if "can_read" not in frame_call_sequence or "can_clear" not in frame_call_sequence:
            raise QemuExecutionError(
                f"parameter_frame_pipeline: incomplete CAN calls {frame_call_sequence!r}"
            )
        scenarios.append(
            scenario_result(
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
        )

        remote.write_memory(MODULE_BASE, module)
        module_arguments = {
            4: 4,
            5: MODULE_BASE,
            6: CONTROL_BASE + 0x50,
            7: CONTROL_BASE,
        }
        seed_registers(remote, pc=MODULE_BASE + event_offset, arguments=module_arguments)
        stop, registers = run_to_sentinel(remote, "module_unknown_event")
        if registers[0] != 0xFFFFFFFF:
            raise QemuExecutionError(
                f"module_unknown_event: expected -1, got {registers[0]:#x}"
            )
        require_registers_preserved(registers, special=True, scenario="module_unknown_event")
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
        remote.write_memory(
            module_state,
            (0x5044464D).to_bytes(4, "little") + bytes(56),
        )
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
        state_words = decode_u32_words(
            remote.read_memory(module_state, MODULE_STATE_SIZE)
        )
        if (
            registers[0] != 0
            or state_words[6:8] != [1, 0]
            or state_words[8:] != [0] * 7
        ):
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

    tool_path = Path(__file__)
    return {
        "schema_version": 8,
        "status": "PASS",
        "scope": (
            "independent QEMU SH-4 execution of all 19 stage-0 Ghidra scenarios, "
            f"all 68 stage-1 Ghidra scenarios, all {len(MFM1_QEMU_SCENARIOS)} "
            "MFM1 Ghidra scenarios, "
            "complete exact instruction-address and conditional-outcome coverage "
            "for all three artifacts, and selected integrated exact-artifact "
            "paths including one end-to-end CAN frame pipeline; not deployable"
        ),
        "engine": {
            "name": "qemu-system-sh4",
            "version": qemu_version,
            "machine": "none",
            "cpu": "sh7751r",
            "memory": "512M flat RAM at 0x00000000..0x1fffffff",
            "gdb_register_packet_bytes": 236,
            "gdb_supported": supported,
        },
        "runner": {
            "path": "tools/qemu_sh4_execution.py",
            "sha256": sha256_path(tool_path),
        },
        "inputs": {
            "stage0": {
                "path": str(stage0_path),
                "size_bytes": len(stage0),
                "sha256": sha256_bytes(stage0),
                "load_address": hex32(STAGE0_BASE),
            },
            "stage1": {
                "path": str(stage1_path),
                "size_bytes": len(stage1),
                "sha256": sha256_bytes(stage1),
                "load_address": hex32(STAGE1_ENTRY),
            },
            "module": {
                "path": str(module_path),
                "size_bytes": len(module),
                "sha256": sha256_bytes(module),
                "load_address": hex32(MODULE_BASE),
                "event_entry": hex32(MODULE_BASE + event_offset),
                "callback_entry": hex32(MODULE_BASE + callback_offset),
                "code_size_bytes": len(module_code),
                "code_sha256": sha256_bytes(module_code),
                "direct_scenario_header": (
                    "the Ghidra-equivalent synthetic MFM1 header varies only "
                    "the immutable one- or two-ID fixture set; all code bytes "
                    "are exact"
                ),
            },
            "mfdp": {
                "path": str(mfdp_path),
                "size_bytes": len(mfdp),
                "sha256": sha256_bytes(mfdp),
            },
        },
        "scenarios": scenarios,
        "coverage": {
            "scenario_count": len(scenarios),
            "complete_instruction_coverage": True,
            "complete_conditional_outcome_coverage": True,
            "end_to_end_parameter_pipeline": True,
            "instruction_trace": coverage_trace.report(),
            "stage0_ghidra_scenario_parity": {
                "complete": True,
                "expected": len(STAGE0_GHIDRA_SCENARIOS),
                "executed": len(STAGE0_GHIDRA_SCENARIOS),
                "scenario_ids": list(STAGE0_GHIDRA_SCENARIOS),
            },
            "stage1_ghidra_scenario_parity": {
                "complete": True,
                "expected": 68,
                "executed": len(STAGE1_QEMU_SCENARIOS),
                "remaining": 68 - len(STAGE1_QEMU_SCENARIOS),
                "scenario_ids": list(STAGE1_QEMU_SCENARIOS),
            },
            "mfm1_ghidra_scenario_parity": {
                "complete": True,
                "expected": len(MFM1_QEMU_SCENARIOS),
                "executed": len(MFM1_QEMU_SCENARIOS),
                "remaining": 0,
                "scenario_ids": list(MFM1_QEMU_SCENARIOS),
            },
            "relationship_to_ghidra": (
                "QEMU single-step execution is independent of Ghidra's SuperH "
                "p-code semantics. Reviewed assembler listings define the exact "
                "instruction universes and are byte-checked against each input."
            ),
        },
        "implementation_boundary": {
            "established": [
                "QEMU SH7751R executes little-endian SH-4 instructions and delay slots",
                "all 19 exact stage-0 Ghidra success and failure scenario contracts execute independently",
                "stage-0 stock results, callee-saved registers, stack guards, control state, and ABI traces agree",
                "all 68 exact stage-1 Ghidra scenario contracts execute independently",
                "stage-1 TAS observer, pending, media, allocation, file, bound, close, and post-read rejection paths agree",
                "all 27 stage-1 MFM1 structural rejection contracts agree through the exact CRC boundary",
                "stage-1 cache, prepare, pending publication, and locked-set commit paths agree",
                "stage-1 CAN registration, retained-handle retry, activation, replacement, and retirement paths agree",
                "stage-1 callback lookup, drain, dynamic dispatch, lease release, and three scheduled race paths agree",
                f"all {len(MFM1_QEMU_SCENARIOS)} exact-code MFM1 Ghidra scenario contracts execute independently",
                "MFM1 event lifecycle and bounded partial MFDP transport paths agree",
                "all 76 active-MFM1 allocation, candidate validation, prepare-from-memory, ownership-race, cancellation, and replacement-transfer scenarios agree",
                "all 67 MFM1 MFDP header, CRC, target, CAN, frame, descriptor, policy, and numeric-validation scenarios agree",
                "all 11 MFM1 callback filter, drain, payload, tick, DLC, generation, and alternate-slot scenarios agree",
                "all 27 MFM1 worker initialization, snapshot, decode, numeric-bound, invalid-policy, timeout, and wrap scenarios agree",
                "all 20 MFM1 console query and adopt identity, slot, size, validation, and publication scenarios agree",
                "all 3 MFM1 pending-descriptor worker handoff scenarios agree",
                "QEMU visits all 2812 reviewed exact instruction addresses across stage 0, stage 1, and MFM1",
                "QEMU independently observes taken and not-taken outcomes for all 354 conditional branches",
                "the exact MFM1 event and callback entries execute from allocated RAM",
                "stage 0 loads and publishes an MFD1 payload through partial reads",
                "stage 1 loads, validates, prepares, registers, and activates exact MFM1 and MFDP inputs",
                "one exact callback-to-worker CAN frame produces two expected scalar HMI values",
                "selected return, state, ABI, and register-preservation contracts agree with Ghidra",
            ],
            "unresolved": [
                "unchanged APP callees and the real 08IT scheduler, interrupt, and CAN contexts",
                "target cache synchronization and executable-memory attributes",
                "target aligned-word atomicity, publication ordering, and callback serialization",
                "live stack, heap, CAN capacity, timing, USB, and vehicle behavior",
                "duplicate-media boot, rejection, rollback, and recovery",
            ],
            "deployable": False,
            "source_app_modified": False,
            "physical_media_modified": False,
        },
    }


def write_report(path: Path, report: dict[str, Any]) -> None:
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", type=Path, required=True)
    parser.add_argument("--stage0-listing", type=Path, required=True)
    parser.add_argument("--stage1", type=Path, required=True)
    parser.add_argument("--stage1-listing", type=Path, required=True)
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--module-listing", type=Path, required=True)
    parser.add_argument("--mfdp", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-sh4")
    parser.add_argument("--quiet", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    report = execute(
        args.qemu,
        args.stage0,
        args.stage0_listing,
        args.stage1,
        args.stage1_listing,
        args.module,
        args.module_listing,
        args.mfdp,
    )
    write_report(args.report, report)
    if not args.quiet:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

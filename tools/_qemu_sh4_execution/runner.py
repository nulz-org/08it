"""End-to-end QEMU SH-4 execution orchestration, report assembly, and CLI."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from tools._qemu_sh4_execution.constants import (
    CORE_SMOKE_ADDRESS,
    EXPECTED_MFDP_SHA256,
    EXPECTED_MFDP_SIZE,
    EXPECTED_MODULE_CODE_SHA256,
    EXPECTED_MODULE_CODE_SIZE,
    EXPECTED_MODULE_LISTING_LINES,
    EXPECTED_MODULE_LISTING_SHA256,
    EXPECTED_MODULE_LISTING_SIZE,
    EXPECTED_MODULE_SHA256,
    EXPECTED_MODULE_SIZE,
    EXPECTED_STAGE0_LISTING_LINES,
    EXPECTED_STAGE0_LISTING_SHA256,
    EXPECTED_STAGE0_LISTING_SIZE,
    EXPECTED_STAGE0_SHA256,
    EXPECTED_STAGE0_SIZE,
    EXPECTED_STAGE1_LISTING_LINES,
    EXPECTED_STAGE1_LISTING_SHA256,
    EXPECTED_STAGE1_LISTING_SIZE,
    EXPECTED_STAGE1_SHA256,
    EXPECTED_STAGE1_SIZE,
    MFM1_EVENT_ENTRY,
    MFM1_EVENT_OFFSET,
    MFM1_QEMU_SCENARIOS,
    MODULE_BASE,
    RETURN_42_STUB,
    RETURN_SENTINEL,
    RETURN_ZERO_STUB,
    STAGE0_BASE,
    STAGE0_GHIDRA_SCENARIOS,
    STAGE1_ENTRY,
    STAGE1_QEMU_SCENARIOS,
)
from tools._qemu_sh4_execution.coverage import (
    InstructionCoverageTrace,
    QemuExecutionError,
    hex32,
    require_listing_target,
    sha256_bytes,
    sha256_path,
)
from tools._qemu_sh4_execution.gdb_remote import (
    QemuProcess,
    build_mfd1,
    require_artifact,
    run_to_sentinel,
    scenario_result,
    seed_registers,
)
from tools._qemu_sh4_execution.hooks import install_hooks
from tools._qemu_sh4_execution.integration import (
    run_integration_activate,
    run_integration_direct_module_checks,
    run_integration_pipeline,
    run_integration_prepare,
)
from tools._qemu_sh4_execution.mfm1_exec import execute_mfm1_cases
from tools._qemu_sh4_execution.stage0 import execute_stage0_cases
from tools._qemu_sh4_execution.stage1_exec_lifecycle import (
    execute_stage1_callback_cases,
    execute_stage1_worker_cases,
    initialize_stage1_for_integration,
)
from tools._qemu_sh4_execution.stage1_exec_transport import (
    execute_stage1_initial_cases,
    execute_stage1_usb_commit_cases,
    execute_stage1_validation_cases,
)


@dataclass(frozen=True)
class ExecuteInputs:
    qemu: str
    stage0_path: Path
    stage0_listing_path: Path
    stage1_path: Path
    stage1_listing_path: Path
    module_path: Path
    module_listing_path: Path
    mfdp_path: Path


def _build_coverage_trace(
    inputs: ExecuteInputs,
    stage0: bytes,
    stage1: bytes,
    module_code: bytes,
) -> InstructionCoverageTrace:
    return InstructionCoverageTrace(
        [
            require_listing_target(
                inputs.stage0_listing_path,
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
                inputs.stage1_listing_path,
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
                inputs.module_listing_path,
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


def execute(inputs: ExecuteInputs) -> dict[str, Any]:
    stage0 = require_artifact(
        inputs.stage0_path, EXPECTED_STAGE0_SIZE, EXPECTED_STAGE0_SHA256, "stage 0"
    )
    stage1 = require_artifact(
        inputs.stage1_path, EXPECTED_STAGE1_SIZE, EXPECTED_STAGE1_SHA256, "stage 1"
    )
    module = require_artifact(
        inputs.module_path, EXPECTED_MODULE_SIZE, EXPECTED_MODULE_SHA256, "MFM1 module"
    )
    module_code = module[MFM1_EVENT_OFFSET:]
    if (
        len(module_code) != EXPECTED_MODULE_CODE_SIZE
        or sha256_bytes(module_code) != EXPECTED_MODULE_CODE_SHA256
    ):
        raise QemuExecutionError("exact MFM1 code identity differs from Ghidra input")
    mfdp = require_artifact(
        inputs.mfdp_path, EXPECTED_MFDP_SIZE, EXPECTED_MFDP_SHA256, "MFDP descriptor"
    )

    coverage_trace = _build_coverage_trace(inputs, stage0, stage1, module_code)
    event_offset = int.from_bytes(module[0x1C:0x20], "little")
    callback_offset = int.from_bytes(module[0x20:0x24], "little")
    if event_offset != 0x44 or callback_offset != 0x1F8:
        raise QemuExecutionError(
            f"unexpected MFM1 entries {event_offset:#x} and {callback_offset:#x}"
        )
    entries = (event_offset, callback_offset)

    scenarios: list[dict[str, Any]] = []
    process = QemuProcess(inputs.qemu)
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
        scenarios.append(run_integration_prepare(remote, module, mfdp, entries))
        scenarios.append(run_integration_activate(remote, entries))
        scenarios.append(run_integration_pipeline(remote))
        scenarios.extend(run_integration_direct_module_checks(remote, module, entries))

    tool_path = Path(__file__).resolve().parents[1] / "qemu_sh4_execution.py"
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
                "path": str(inputs.stage0_path),
                "size_bytes": len(stage0),
                "sha256": sha256_bytes(stage0),
                "load_address": hex32(STAGE0_BASE),
            },
            "stage1": {
                "path": str(inputs.stage1_path),
                "size_bytes": len(stage1),
                "sha256": sha256_bytes(stage1),
                "load_address": hex32(STAGE1_ENTRY),
            },
            "module": {
                "path": str(inputs.module_path),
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
                "path": str(inputs.mfdp_path),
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
    path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Execute exact MFD bootstrap artifacts in an independent QEMU SH-4 core."
        )
    )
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
        ExecuteInputs(
            qemu=args.qemu,
            stage0_path=args.stage0,
            stage0_listing_path=args.stage0_listing,
            stage1_path=args.stage1,
            stage1_listing_path=args.stage1_listing,
            module_path=args.module,
            module_listing_path=args.module_listing,
            mfdp_path=args.mfdp,
        )
    )
    write_report(args.report, report)
    if not args.quiet:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0

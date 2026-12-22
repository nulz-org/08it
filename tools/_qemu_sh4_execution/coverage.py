"""SH-4 instruction listing verification and exact-PC/branch coverage trace."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import TYPE_CHECKING, Any

from tools._qemu_sh4_execution.constants import LISTING_LINE

if TYPE_CHECKING:
    from pathlib import Path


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


def _parse_listing_instructions(
    name: str,
    lines: list[str],
    code: bytes,
    base_address: int,
    relocation: int,
) -> set[int]:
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
    return instructions


def require_listing_target(  # noqa: PLR0913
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

    instructions = _parse_listing_instructions(
        name, lines, code, base_address, base_address - nominal_base_address
    )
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

    def __init__(self, targets: list[CoverageTarget]) -> None:
        self.targets = {target.name: target for target in targets}
        if len(self.targets) != len(targets):
            raise QemuExecutionError("coverage target names are not unique")
        self.active_name: str | None = None
        self.visited: dict[str, set[int]] = {name: set() for name in self.targets}
        self.branch_outcomes: dict[str, dict[int, set[bool]]] = {
            name: {} for name in self.targets
        }
        self.instruction_steps: dict[str, int] = dict.fromkeys(self.targets, 0)
        self.pending_delayed_branch: tuple[str, int, int, int] | None = None

    def activate(self, name: str | None) -> None:
        if self.pending_delayed_branch is not None:
            raise QemuExecutionError(
                "coverage scope changed while a delayed branch was pending"
            )
        if name is not None and name not in self.targets:
            raise QemuExecutionError(f"unknown coverage target {name!r}")
        self.active_name = name

    def _resolve_pending_delayed_branch(
        self, name: str, address: int, next_address: int
    ) -> None:
        pending = self.pending_delayed_branch
        if pending is None:
            return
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

    def record_step(self, address: int, next_address: int) -> None:
        name = self.active_name
        if name is None:
            return
        target = self.targets[name]
        self._resolve_pending_delayed_branch(name, address, next_address)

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
            self.pending_delayed_branch = (name, address, branch_target, fallthrough)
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
                            conditional_branch_target(address, target.opcode(address))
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

"""Traced SH-4 QEMU call runner and memory helpers for CP08 verification."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING

from tools._app_carplay_streamer.constants import (
    LOAD_BASE,
    SCRATCH_RAW_MSG,
    hex32,
)
from tools.qemu_sh4_execution import (
    PROTECTED_GENERAL,
    REGISTER_PC,
    REGISTER_PR,
    REGISTER_SR,
    RETURN_SENTINEL,
    STACK_TOP,
    GdbRemote,
)

if TYPE_CHECKING:
    from tools._app_carplay_streamer.hooks import CarplayQemuHooks


def read_u32(gdb: GdbRemote, addr: int) -> int:
    return int(struct.unpack("<I", gdb.read_memory(addr, 4))[0])


def write_u32(gdb: GdbRemote, addr: int, val: int) -> None:
    gdb.write_memory(addr, struct.pack("<I", val & 0xFFFFFFFF))


def write_raw_sw_msg(
    gdb: GdbRemote,
    event: int,
    code: int,
    w10: int,
    extra: tuple[int, int] = (0, 0),
) -> None:
    w14, w18 = extra
    buf = bytearray(0x24)
    struct.pack_into("<H", buf, 0x0A, event)
    struct.pack_into("<I", buf, 0x0C, code)
    struct.pack_into("<I", buf, 0x10, w10)
    struct.pack_into("<i", buf, 0x14, w14)
    struct.pack_into("<I", buf, 0x18, w18)
    gdb.write_memory(SCRATCH_RAW_MSG, bytes(buf))


def pop_tx_ring_packets(gdb: GdbRemote, ctx_addr: int) -> list[bytes]:
    head = read_u32(gdb, ctx_addr + 0x38)
    tail = read_u32(gdb, ctx_addr + 0x3C)
    out: list[bytes] = []
    while tail != head:
        slot = ctx_addr + 0x100 + tail * 32
        raw_hdr = gdb.read_memory(slot, 16)
        _, _, _, _, plen = struct.unpack("<IHHII", raw_hdr)
        out.append(gdb.read_memory(slot, 16 + plen))
        tail = (tail + 1) & 15
    write_u32(gdb, ctx_addr + 0x3C, tail)
    return out


@dataclass
class TracedRunner:
    gdb: GdbRemote
    hooks: CarplayQemuHooks
    blob: bytes
    insn_pcs: set[int]
    branches: dict[int, tuple[int, int]]
    visited_pcs: set[int]
    branch_outcomes: dict[int, set[str]]
    max_steps: int = 12000

    def _verify_return_invariants(self, entry: int, sp: int, regs: list[int]) -> None:
        for reg_idx, seed in PROTECTED_GENERAL.items():
            if regs[reg_idx] != seed:
                raise RuntimeError(
                    f"callee-saved r{reg_idx} clobbered at entry {hex32(entry)}: "
                    f"got {hex32(regs[reg_idx])} expected {hex32(seed)}"
                )
        if regs[15] != sp:
            raise RuntimeError(
                f"stack pointer mismatch at entry {hex32(entry)}: "
                f"{hex32(regs[15])} != {hex32(sp)}"
            )
        if regs[REGISTER_PR] != RETURN_SENTINEL:
            raise RuntimeError(f"PR clobbered at entry {hex32(entry)}")
        if self.hooks.task_lock_depth != 0:
            raise RuntimeError(f"taskLock leaked at entry {hex32(entry)}")
        if self.hooks.sem_held:
            raise RuntimeError(
                f"semaphore leaked at entry {hex32(entry)}: {self.hooks.sem_held}"
            )

    def _record_pc_and_delay_slot(self, pc: int) -> None:
        if pc not in self.insn_pcs:
            return
        self.visited_pcs.add(pc)
        word = struct.unpack_from("<H", self.blob, pc - LOAD_BASE)[0]
        hi4 = (word >> 12) & 0xF
        if (
            word == 0x000B
            or hi4 in (0xA, 0xB)
            or (word & 0xF0FF) in (0x400B, 0x402B, 0x0003, 0x0023)
        ) and (pc + 2) in self.insn_pcs:
            self.visited_pcs.add(pc + 2)

    def call(
        self,
        entry_off: int,
        *args: int,
    ) -> int:
        r4, r5, r6, r7 = (*args, 0, 0, 0, 0)[:4]
        entry = LOAD_BASE + entry_off
        sp = STACK_TOP - 0x80
        self.gdb.write_register(REGISTER_SR, 0x700000F0)
        self.gdb.write_register(REGISTER_PC, entry)
        self.gdb.write_register(REGISTER_PR, RETURN_SENTINEL)
        self.gdb.write_register(15, sp)
        self.gdb.write_register(4, r4 & 0xFFFFFFFF)
        self.gdb.write_register(5, r5 & 0xFFFFFFFF)
        self.gdb.write_register(6, r6 & 0xFFFFFFFF)
        self.gdb.write_register(7, r7 & 0xFFFFFFFF)
        for reg_idx, seed in PROTECTED_GENERAL.items():
            self.gdb.write_register(reg_idx, seed)

        hook_set = set(self.hooks.hook_addresses())
        for _ in range(self.max_steps):
            regs = self.gdb.read_registers()
            pc = regs[REGISTER_PC]
            if pc == RETURN_SENTINEL:
                self._verify_return_invariants(entry, sp, regs)
                return regs[0]
            if pc in hook_set:
                if not self.hooks.dispatch(self.gdb, regs):
                    raise RuntimeError(f"unhandled hook at {hex32(pc)}")
                continue
            self._record_pc_and_delay_slot(pc)
            self.gdb.single_step_execution()
            if pc in self.branches:
                next_pc = self.gdb.read_registers()[REGISTER_PC]
                taken, fallthrough = self.branches[pc]
                if next_pc == taken:
                    self.branch_outcomes[pc].add("taken")
                elif next_pc == fallthrough:
                    self.branch_outcomes[pc].add("not_taken")
                else:
                    raise RuntimeError(
                        f"unexpected branch target {hex32(next_pc)} from {hex32(pc)}"
                    )
        raise RuntimeError(
            f"QEMU call at {hex32(entry)} exceeded {self.max_steps} steps"
        )

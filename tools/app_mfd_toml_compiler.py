"""Host loader and QEMU SH-4 verification harness for app-mfd-toml-compiler."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import struct
import sys
from typing import TYPE_CHECKING, Any
import zlib

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.mfd_abi import ABI
from tools.mfd_config import UI_STRING_TABLE_VA
from tools.qemu_sh4_execution import (
    REGISTER_PC,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    AbiHooks,
    QemuProcess,
    install_hooks,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
    u32,
)

if TYPE_CHECKING:
    from tools.qemu_sh4_execution import GdbRemote

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TOML_COMPILER_BIN = Path(
    "work/ghidra-exports/toml-compiler/app-mfd-toml-compiler.bin"
)

TOML_COMPILER_VA = int(ABI["slots"]["toml_compiler"]["start_va"])
TOML_COMPILER_CAVE_END = TOML_COMPILER_VA + int(ABI["slots"]["toml_compiler"]["size"])
TOML_COMPILER_ENTRY_VA = TOML_COMPILER_VA + 0x08
TOML_COMPILER_MAGIC = b"TOML"
TOML_COMPILER_VERSION = 1
TOML_COMPILER_SIZE = 9888
EXPECTED_TOML_COMPILER_SHA256 = (
    "2f4f9ca3c615dd7cb4c5d8691f029f054a0a225fb30a08ccd8225862d52d2dbe"
)

_CRC32_HOOK_VA = 0x081355C0
_TOML_IN_VA = 0x0F000000
_BASE_CFG_VA = 0x0F010000
_OUT_CFG_VA = 0x0F020000
_SCRATCH_VA = 0x0F030000
_STACK_VA = 0x0F03FF00


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_toml_compiler_blob(path: Path = DEFAULT_TOML_COMPILER_BIN) -> bytes:
    """Read and sanity-check the assembled SH-4 TOML compiler image."""
    full_path = path if path.is_absolute() else ROOT / path
    blob = full_path.read_bytes()
    if len(blob) != TOML_COMPILER_SIZE:
        raise ValueError(
            f"Expected {TOML_COMPILER_SIZE}-byte TOML compiler blob, got {len(blob)}"
        )
    if blob[:4] != TOML_COMPILER_MAGIC:
        raise ValueError(f"Bad TOML compiler magic: {blob[:4]!r}")
    ver = struct.unpack_from("<I", blob, 4)[0]
    if ver != TOML_COMPILER_VERSION:
        raise ValueError(f"Unsupported TOML compiler version: {ver}")
    if TOML_COMPILER_VA + len(blob) > TOML_COMPILER_CAVE_END:
        raise ValueError(
            f"TOML compiler overflows slot [{TOML_COMPILER_VA:#x}..{TOML_COMPILER_CAVE_END:#x})"
        )
    return blob


class _TomlCompilerHooks(AbiHooks):
    """Minimal QEMU hook providing stock APP.BIN CRC-32 (0x081355C0)."""

    def __init__(self) -> None:
        super().__init__({})

    def dispatch(self, remote: GdbRemote, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc == _CRC32_HOOK_VA:
            seed = registers[4]
            ptr = registers[5]
            length = registers[6]
            data = remote.read_memory(ptr, length)
            crc = zlib.crc32(data, seed) & 0xFFFFFFFF
            self.finish_dispatch(
                remote,
                registers,
                crc,
                {"name": "crc32", "seed": seed, "ptr": ptr, "len": length},
            )
            return
        super().dispatch(remote, registers)


def run_toml_compiler_in_qemu(
    cases: list[dict[str, Any]],
    *,
    compiler_blob: bytes | None = None,
    qemu_executable: str | None = None,
) -> list[tuple[int, bytes]]:
    """Execute one or more TOML compile calls inside a single QEMU SH-4 session."""
    qemu_bin = qemu_executable or shutil.which("qemu-system-sh4") or "qemu-system-sh4"
    blob = compiler_blob if compiler_blob is not None else load_toml_compiler_blob()
    results: list[tuple[int, bytes]] = []

    with QemuProcess(qemu_bin) as (remote, _supported):
        install_hooks(remote)
        remote.insert_breakpoint(RETURN_SENTINEL)
        remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(_CRC32_HOOK_VA)
        remote.write_memory(_CRC32_HOOK_VA, b"\x09\x00\x09\x00")
        remote.write_memory(TOML_COMPILER_VA, blob)

        hooks = _TomlCompilerHooks()
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])

        sid_lo, sid_hi = 0x4589, 0x48A6
        sid_table_base = UI_STRING_TABLE_VA + sid_lo * 4
        sid_table_bytes = (sid_hi - sid_lo + 1) * 4

        for idx, case in enumerate(cases):
            toml_raw = (
                case["toml"].encode("utf-8")
                if isinstance(case["toml"], str)
                else bytes(case["toml"])
            )
            base_mfdc = bytes(case.get("base_mfdc", case.get("base_v36c", b"")))
            occupied = set(case.get("occupied_sids", ()))

            sid_buf = bytearray(sid_table_bytes)
            for sid in occupied:
                if sid_lo <= sid <= sid_hi:
                    struct.pack_into("<I", sid_buf, (sid - sid_lo) * 4, 0x09F00000)
            remote.write_memory(sid_table_base, bytes(sid_buf))

            remote.write_memory(_TOML_IN_VA, toml_raw + b"\x00")
            remote.write_memory(_BASE_CFG_VA, base_mfdc)
            remote.write_memory(_OUT_CFG_VA, b"\x00" * 0x4000)
            remote.write_memory(_SCRATCH_VA, b"\xa5" * 0x2000)

            raw_args = case.get("raw_args", {})
            r4 = raw_args.get("r4", _TOML_IN_VA)
            r5 = raw_args.get("r5", case.get("toml_len_override", len(toml_raw)))
            r6 = raw_args.get("r6", _BASE_CFG_VA)
            r7 = raw_args.get("r7", _OUT_CFG_VA)
            scratch_va = raw_args.get("scratch", _SCRATCH_VA)
            crc_fn_va = raw_args.get("crc_fn", _CRC32_HOOK_VA)

            seed_registers(
                remote,
                pc=TOML_COMPILER_ENTRY_VA,
                arguments={4: r4, 5: r5, 6: r6, 7: r7},
            )
            # Stack arguments @(0, sp) = scratch_8k, @(4, sp) = crc32_fn
            sp = remote.read_registers()[15]
            remote.write_memory(sp, struct.pack("<II", scratch_va, crc_fn_va))

            _stop, after = run_with_hooks(remote, hooks, f"toml_case_{idx}")
            require_registers_preserved(
                after, special=False, scenario=f"toml_case_{idx}"
            )

            rc_u32 = u32(after[0])
            rc_s32 = rc_u32 - 0x100000000 if rc_u32 & 0x80000000 else rc_u32
            out_blob = remote.read_memory(_OUT_CFG_VA, rc_s32) if rc_s32 > 0 else b""
            results.append((rc_s32, out_blob))

    return results

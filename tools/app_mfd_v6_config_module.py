#!/usr/bin/env python3
"""Build and QEMU-verify the MFM1-v6 unified custom MFD runtime module."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path
from typing import Any

from tools.app_mfd_stage1 import DEFAULT_STAGE1_MFD1, build_dynamic_module
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    MODULE_BASE,
    REGISTER_PC,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    STAGE1_BUFFER,
    STAGE1_CALLBACK,
    STAGE1_ENTRY,
    AbiHooks,
    QemuProcess,
    install_hooks,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
    u32,
)
from tools.mfd_config import (
    ACTIVE_RESOURCES_BASE_VA,
    ACTIVE_SCALES_BASE_VA,
    DESC_FLAG_COMPUTED,
    DESC_FLAG_NO_PUBLISH,
    FLAG_STRIP_FUEL_ECO,
    UI_STRING_TABLE_VA,
    compile_mfd_config_toml,
    evaluate_descriptor_fixed_point,
    q16_to_f32_bits,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_V6_ASM = Path("patches/app-mfd-v6-config-module.s")
DEFAULT_V6_CODE_BIN = Path(
    "work/ghidra-exports/v6-config-module/app-mfd-v6-config-module.bin"
)
DEFAULT_CUSTOM_TOML = Path("configs/custom-mfd.toml")

from tools.mfd_abi import ABI

V6_CODE_MAX_SIZE = int(ABI["slots"]["mfdm_embedded"]["size"]) - 136  # 65,400 B (fits 64 KiB MFM1 container)
V6_CODE_SIZE = 18360  # Current assembled MFDM code size; build_v6_mfdm accepts any 4-byte-aligned size <= V6_CODE_MAX_SIZE
EXPECTED_V6_CODE_SHA256 = (
    "21ba7a10ee3a8520ca911f90f78f36bdd6567cd7feb5875324774dac1a89c544"
)
V6_EVENT_ENTRY_IN_CODE = 0x0000
V6_CALLBACK_ENTRY_IN_CODE = 0x0180
V6_CONFIG_USB_PATH = "/x/MFD/config.bin"
V6_USB_TOML_PATH = "/x/MFD/config.toml"
V6_USB_BIN_PATH = "/x/MFD/config.bin"
V6_HDD_CFG_PATH = "/dev4/USER/MFD/MTR/MFDCFG.bin"
V6_HDD_LAY_PATH = "/dev4/USER/MFD/MTR/MFDLAY.dat"
V6_TOML_OVERRIDE_VA = 0x0ECCDAE8

V6_DIAL_FMT_VA = 0x0ECCDB20
V6_HEAP_BUF_SZ_VA = 0x0ECCDB1C
V6_EXT_INPUT_PTR_VA = 0x0ECCDB18
V6_S2_FLAG_VA = 0x0ECCDB14
V6_RT_BASE_VA = 0x0ECCD630
V6_UNDO_CNT_VA = 0x0ECCDB0C
V6_OWNER_BASE_VA = 0x0ECCDB10
INPUT_VALUE_TABLE_VA = 0x0A1709E0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_v6_mfdm(
    can_ids: tuple[int, ...],
    code_path: Path = DEFAULT_V6_CODE_BIN,
) -> bytes:
    """Wrap assembled PIC SH-4 MFDM-v6 code in an immutable MFM1 container."""
    code = code_path.read_bytes()
    if len(code) == 0 or len(code) % 4 != 0 or len(code) > V6_CODE_MAX_SIZE:
        raise ValueError(
            f"MFDM code size {len(code)} must be 4-byte aligned and in (0, {V6_CODE_MAX_SIZE}]"
        )
    build_id = 0x56360000 | int.from_bytes(hashlib.sha256(code).digest()[:2], "little")
    return build_dynamic_module(
        code,
        can_ids,
        event_entry_in_code=V6_EVENT_ENTRY_IN_CODE,
        callback_entry_in_code=V6_CALLBACK_ENTRY_IN_CODE,
        build_id=build_id,
        min_can_slots=17,
    )


def _read_u32(remote: Any, va: int) -> int:
    return struct.unpack("<I", remote.read_memory(va, 4))[0]


class _V6AbiHooks(AbiHooks):
    """AbiHooks subclass supporting arbitrary OSM_Malloc heap sizes, mutable tick, and HDD writes."""

    def __init__(self, files: dict[str, bytes], *, tick: int = 1000) -> None:
        super().__init__(files, service_results={"raw_tick": tick})
        self._heap_cursor = 0x0F100000
        self._module_alloc_idx = 0
        self.freed_addresses: list[int] = []
        self._write_fds: dict[int, tuple[str, bytearray]] = {}
        self._next_write_fd = 0x40

    def set_tick(self, tick: int) -> None:
        self.service_results["raw_tick"] = tick

    def dispatch(self, remote: Any, registers: list[int]) -> None:
        pc = registers[REGISTER_PC]
        if pc == 0x08209608:  # OSM_Malloc
            size = registers[4]
            if size == 0x10000:
                addr = MODULE_BASE + (self._module_alloc_idx % 2) * 0x10000
                self._module_alloc_idx += 1
            else:
                addr = self._heap_cursor
                self._heap_cursor = (self._heap_cursor + size + 0x1F) & ~0x1F
            self.finish_dispatch(
                remote,
                registers,
                u32(addr),
                {"service": "malloc", "size": size, "address": hex(addr)},
            )
            return
        if pc == 0x082096BC:  # OSM_Free
            self.freed_addresses.append(registers[4])
            self.finish_dispatch(
                remote,
                registers,
                0,
                {"service": "free", "address": hex(registers[4])},
            )
            return
        if pc == 0x0933F560 and (registers[5] & 0x200):  # open(..., O_CREAT|O_TRUNC)
            raw = remote.read_memory(registers[4], 64)
            path = raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            fd = self._next_write_fd
            self._next_write_fd += 1
            buf = bytearray()
            self._write_fds[fd] = (path, buf)
            self.files[path] = b""
            self.finish_dispatch(
                remote,
                registers,
                fd,
                {"service": "open_write", "path": path, "fd": fd},
            )
            return
        if pc == 0x09354F80:  # mkdir
            self.finish_dispatch(remote, registers, 0, {"service": "mkdir"})
            return
        if pc == 0x0933FAA0:  # write(fd, buf, len)
            fd = registers[4]
            ptr = registers[5]
            length = registers[6]
            if fd in self._write_fds:
                path, buf = self._write_fds[fd]
                chunk = remote.read_memory(ptr, length)
                buf.extend(chunk)
                self.files[path] = bytes(buf)
                rc = length
            else:
                rc = 0xFFFFFFFF
            self.finish_dispatch(
                remote,
                registers,
                rc,
                {"service": "write", "fd": fd, "len": length},
            )
            return
        if pc == 0x0933F940 and registers[4] in self._write_fds:  # close(write_fd)
            fd = registers[4]
            path, buf = self._write_fds.pop(fd)
            self.files[path] = bytes(buf)
            self.finish_dispatch(
                remote,
                registers,
                0,
                {"service": "close_write", "path": path, "fd": fd},
            )
            return
        super().dispatch(remote, registers)


def verify_v6_module_qemu(
    *,
    code_path: Path = DEFAULT_V6_CODE_BIN,
    toml_path: Path = DEFAULT_CUSTOM_TOML,
    mfd1_path: Path = DEFAULT_STAGE1_MFD1,
    hot_reload_toml_text: str | None = None,
    qemu_executable: str | None = None,
) -> dict[str, Any]:
    """Execute MFDM-v6 end-to-end inside live qemu-system-sh4 (sh7751r)."""
    qemu_bin = qemu_executable or shutil.which("qemu-system-sh4") or "qemu-system-sh4"
    compiled = compile_mfd_config_toml(toml_path)
    mfdm = build_v6_mfdm(compiled.can_ids, code_path=code_path)
    mfd1 = mfd1_path.read_bytes()
    svc_va = CONTROL_BASE + 0x50

    with QemuProcess(qemu_bin) as (remote, _supported):
        install_hooks(remote)
        remote.insert_breakpoint(0x09354F80)
        remote.write_memory(0x09354F80, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(0x0933FAA0)
        remote.write_memory(0x0933FAA0, b"\x09\x00\x09\x00")
        remote.insert_breakpoint(RETURN_SENTINEL)
        remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")

        # Initialize fixed RAM, stage-1, Input Value table, and custom UI string table window
        remote.write_memory(CONTROL_BASE, bytes(0x1000))
        remote.write_memory(STAGE1_BUFFER, mfd1)
        remote.write_memory(INPUT_VALUE_TABLE_VA, bytes(33 * 12))
        remote.write_memory(UI_STRING_TABLE_VA + 0x4580 * 4, bytes(0x700 * 4))
        # Seed a simulated live stock APP.BIN string at 0x45C5 (real hole in [0x4589..0x4755])
        remote.write_memory(UI_STRING_TABLE_VA + 0x45C5 * 4, struct.pack("<I", 0x09812340))
        # Seed stock SMALL_PICKER (18 entries @ 0x0A1718B4) including Fuel Eco (11,13,14)
        # so FLAG_STRIP_FUEL_ECO filtering is verified directly in QEMU!
        stock_sm_cids = (2, 3, 4, 6, 5, 7, 8, 11, 13, 14, 10, 9, 22, 21, 18, 19, 15, 24)
        for idx, cid in enumerate(stock_sm_cids):
            remote.write_memory(
                0x0A1718B4 + idx * 20,
                struct.pack("<5I", cid, 0x09990D70, 0x1FA2 + idx, 0, 0),
            )
        # Seed stock sentinel words in ACTIVE_RESOURCES & SMALL_PICKER for undo-journal verification
        oil_title_va = ACTIVE_RESOURCES_BASE_VA + 1 * 0x30 + 9 * 4
        oil_picker_va = 0x0A1718B4 + 1 * 20 + 8
        boost_title_va = ACTIVE_RESOURCES_BASE_VA + 7 * 0x30 + 9 * 4
        remote.write_memory(oil_title_va, struct.pack("<I", 0x00002012))
        remote.write_memory(oil_picker_va, struct.pack("<I", 0x00001FA3))
        remote.write_memory(boost_title_va, struct.pack("<I", 0x00002018))
        # Seed Phase B APP.BIN globals: HMI_restoreMeterInfo ready, cur_scene=11 (Page G),
        # stock L0/L1/L2 callbacks (0x09990D3C..44), Scene F/G lock (0x091E3250=0x3100 cmp/eq),
        # and stock editable table (0x0A171B32, 11 rows x 16 B).
        remote.write_memory(0x0A170CE8, struct.pack("<I", 1))
        remote.write_memory(0x0A171788, struct.pack("<I", 11))
        remote.write_memory(0x09990D3C, struct.pack("<III", 0x091EF698, 0x091EF830, 0x091EFCC0))
        remote.write_memory(0x09EFD9DC, struct.pack("<I", 0x091E72A8))
        remote.write_memory(0x09EFD9F4, struct.pack("<I", 0x091E7560))
        remote.write_memory(0x09EFDA18, struct.pack("<I", 0x091E7648))
        remote.write_memory(0x09EFDA30, struct.pack("<I", 0x091E7648))
        remote.write_memory(0x09EFDA48, struct.pack("<I", 0x091E7684))
        remote.write_memory(0x09EFC82C, struct.pack("<I", 0x091E22C4))
        remote.write_memory(0x09EFC838, struct.pack("<I", 0x091E22C4))
        remote.write_memory(0x09EFC844, struct.pack("<I", 0x091E22C4))
        remote.write_memory(0x098A4E68, struct.pack("<I", 0x08A89824))
        remote.write_memory(0x098A4F28, struct.pack("<I", 0x08A89C0C))
        remote.write_memory(0x091E3BF8, struct.pack("<I", 0x091E6F98))
        remote.write_memory(0x091E3C20, struct.pack("<I", 0x091E7E88))
        remote.write_memory(0x091E3C28, struct.pack("<I", 0x08A9A59C))
        remote.write_memory(0x0A170CE4, struct.pack("<H", 33))
        remote.write_memory(0x0CBFEBA4, struct.pack("<I", 0))
        remote.write_memory(0x091E3250, struct.pack("<H", 0x3100))
        remote.write_memory(0x091E36C8, struct.pack("<H", 0x880A))
        remote.write_memory(0x091E3732, struct.pack("<H", 0x880B))
        remote.write_memory(0x091E3848, struct.pack("<H", 0x880B))
        remote.write_memory(0x091E42BE, struct.pack("<H", 0x880A))
        remote.write_memory(0x091E42D0, struct.pack("<H", 0x880B))
        ed_scene_order = (1, 2, 5, 6, 7, 8, 9, 10, 11, 3, 4)
        for row_i, sc_id in enumerate(ed_scene_order):
            remote.write_memory(0x0A171B32 + row_i * 16, struct.pack("<8H", sc_id, 0, 0, 0, 0, 0, 0, 0))

        # Keep a single persistent _V6AbiHooks allocator across the whole QEMU session
        base_hooks = _V6AbiHooks(
            {"/x/MFDM": mfdm, V6_CONFIG_USB_PATH: compiled.binary},
            tick=1000,
        )

        # Set SR.RB=1 before the first seed_registers() call so r0..r7 land in active bank
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])

        # 1. Stage-1 init (populates MFS1 service table at 0x0ECCD560)
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_stage1_init")
        require_registers_preserved(regs, special=False, scenario="v6_stage1_init")

        # 2. Stage-1 USB loader loads /x/MFDM -> calls MFDM-v6 event 0 (PREPARE) reading MFDC
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 1, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_stage1_usb_load")
        require_registers_preserved(regs, special=False, scenario="v6_stage1_usb_load")

        # 3. Stage-1 worker tick -> registers all 11 CAN IDs and calls MFDM-v6 event 1 (ACTIVATE)
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_stage1_activate")
        require_registers_preserved(regs, special=False, scenario="v6_stage1_activate")

        reg_count = _read_u32(remote, CONTROL_BASE + 0x4C)
        if reg_count != len(compiled.can_ids):
            raise AssertionError(
                f"Expected {len(compiled.can_ids)} CAN IDs registered, got {reg_count} "
                f"(last_error={_read_u32(remote, V6_RT_BASE_VA + 0x1C)})"
            )
        active_base = _read_u32(remote, CONTROL_BASE + 0x10)
        active_event = _read_u32(remote, CONTROL_BASE + 0x14)
        reload_count = _read_u32(remote, V6_RT_BASE_VA + 0x0C)
        if reload_count != 1:
            raise AssertionError(f"Expected reload_count=1 after activate, got {reload_count}")

        # Verify dial_fmt[64] copied to 0x0ECCDB20
        live_dial_fmt = remote.read_memory(V6_DIAL_FMT_VA, 64)
        if live_dial_fmt != compiled.dial_fmt:
            raise AssertionError("dial_fmt[64] mismatch in fixed RAM")
        if compiled.ext_slots:
            if _read_u32(remote, V6_S2_FLAG_VA) != 1:
                raise AssertionError("Stage 2 active flag not set after ACTIVATE")
            ext_scales_ptr = _read_u32(remote, 0x091F3CC0)
            ext_res_ptr = _read_u32(remote, 0x091F1A14)
            ext_bigp_ptr = _read_u32(remote, 0x091E74EC)
            if not (ext_scales_ptr >= 0x0F000000 and ext_res_ptr >= 0x0F000000 and ext_bigp_ptr >= 0x0F000000):
                raise AssertionError("Stage 2 extended table pointers not wired in APP.BIN RAM")
            # Verify first ext_slot scale & resource copied cleanly
            es0 = compiled.ext_slots[0]
            got_sc_id = struct.unpack("<f", remote.read_memory(ext_scales_ptr + es0.content_id * 36, 4))[0]
            got_res_id = _read_u32(remote, ext_res_ptr + 10 * 48)
            if got_sc_id != float(es0.content_id) or got_res_id != es0.content_id:
                raise AssertionError(
                    f"Stage 2 slot 0 mismatch: scale_id={got_sc_id}, res_id={got_res_id}, want {es0.content_id}"
                )
            # Verify Fuel Economy (11, 13, 14, 23) stripped from both Pickers when FLAG_STRIP_FUEL_ECO set
            if compiled.flags & FLAG_STRIP_FUEL_ECO:
                ext_smp_ptr = _read_u32(remote, 0x091E74FC)
                exp_big_cnt = 15 + sum(1 for es in compiled.ext_slots if es.slot_flags & 1) + 1
                exp_sm_cnt = 15 + sum(1 for es in compiled.ext_slots if es.slot_flags & 2) + 1
                got_big_cnt = struct.unpack("<H", remote.read_memory(0x091E7352, 2))[0] & 0xFF
                got_sm_cnt = struct.unpack("<H", remote.read_memory(0x091E73B4, 2))[0] & 0xFF
                if got_big_cnt != exp_big_cnt or got_sm_cnt != exp_sm_cnt:
                    raise AssertionError(
                        f"Fuel Eco strip picker count mismatch: big={got_big_cnt} (want {exp_big_cnt}), "
                        f"sm={got_sm_cnt} (want {exp_sm_cnt})"
                    )
                for tbl_name, tbl_ptr, cnt in (("big", ext_bigp_ptr, exp_big_cnt), ("small", ext_smp_ptr, exp_sm_cnt)):
                    cids = [
                        _read_u32(remote, tbl_ptr + i * 20) for i in range(cnt)
                    ]
                    bad_eco = [c for c in cids if c in (11, 13, 14, 23)]
                    if bad_eco:
                        raise AssertionError(f"Fuel Eco IDs leaked into {tbl_name} picker: {bad_eco}")

        # Verify Phase B hooks (L0/L1/L2 + 2-step Picker), 11-page editable unlock, Scene F/G lock, and page_defs apply
        pb_l0 = _read_u32(remote, 0x09990D3C)
        pb_l1 = _read_u32(remote, 0x09990D40)
        pb_l2 = _read_u32(remote, 0x09990D44)
        pb_pi = _read_u32(remote, 0x09EFD9DC)
        pb_ps = _read_u32(remote, 0x09EFD9F4)
        pb_pb1 = _read_u32(remote, 0x09EFDA18)
        pb_pb2 = _read_u32(remote, 0x09EFDA30)
        pb_pb3 = _read_u32(remote, 0x09EFDA48)
        pb_pf1 = _read_u32(remote, 0x09EFC82C)
        pb_pf2 = _read_u32(remote, 0x09EFC838)
        pb_pf3 = _read_u32(remote, 0x09EFC844)
        pb_kok = _read_u32(remote, 0x098A4E68)
        pb_kbk = _read_u32(remote, 0x098A4F28)
        pf_div = _read_u32(remote, 0x091E3BF8)
        pf_tmr = _read_u32(remote, 0x091E3C20)
        pf_rdr = _read_u32(remote, 0x091E3C28)
        for name, va in (
            ("L0", pb_l0), ("L1", pb_l1), ("L2", pb_l2),
            ("PKR_INIT", pb_pi), ("PKR_SEL", pb_ps),
            ("PKR_BK1", pb_pb1), ("PKR_BK2", pb_pb2), ("PKR_BK3", pb_pb3),
            ("PF_BTN1", pb_pf1), ("PF_BTN2", pb_pf2), ("PF_BTN3", pb_pf3),
            ("KBD_OK", pb_kok), ("KBD_BACK", pb_kbk),
            ("PERF_DIV", pf_div), ("PERF_TMR", pf_tmr), ("PERF_RDR", pf_rdr),
        ):
            if not (active_base <= va < active_base + len(mfdm)):
                raise AssertionError(
                    f"Phase B {name} hook {va:#x} not wired inside MFDM [{active_base:#x}, {active_base + len(mfdm):#x})"
                )
        base_ms_act = struct.unpack("<H", remote.read_memory(0x0A170CE4, 2))[0]
        if base_ms_act != 20:
            raise AssertionError(f"Track 2 base_period_ms expected 20, got {base_ms_act}")
        # Execute v6_perf_div_hook directly in QEMU across all branches
        for test_cid, exp_div in ((2, 1), (20, 5), (24, 10), (28, 0), (35, 1)):
            seed_registers(remote, pc=pf_div, arguments={4: test_cid})
            _stop, p_regs = run_with_hooks(remote, base_hooks, f"v6_perf_div_{test_cid}")
            require_registers_preserved(p_regs, special=False, scenario=f"v6_perf_div_{test_cid}")
            if p_regs[0] != exp_div:
                raise AssertionError(
                    f"v6_perf_div_hook({test_cid}) returned {p_regs[0]}, expected {exp_div}"
                )
        for clrt_va in (0x091E3250, 0x091E36C8, 0x091E3732, 0x091E3848, 0x091E42BE, 0x091E42D0):
            op = struct.unpack("<H", remote.read_memory(clrt_va, 2))[0]
            if op != 0x0008:
                raise AssertionError(f"Phase B Scene F/G unlock mismatch at {clrt_va:#x}: {op:#x} != 0x0008")
        # Verify Page G (scene 11, index 10) pal0 = AFR AVG with VIEW_GRAPH (4)
        exp_g_cid = compiled.page_defs[10].cids[0]
        heap_buf_va = _read_u32(remote, V6_RT_BASE_VA + 0x10)
        page_g_pal0 = _read_u32(remote, 0x0C821DFC + 10 * 28)
        page_g_v0 = remote.read_memory(heap_buf_va + 0x5D00 + 10 * 7, 1)[0]
        if page_g_pal0 != exp_g_cid or page_g_v0 != 4:
            raise AssertionError(
                f"Page G pal0/view mismatch: cid={page_g_pal0} (want {exp_g_cid}), view={page_g_v0} (want 4)"
            )
        # Verify all 11 scenes unlocked in 0x0A171B32 according to their pal0 layout
        for row_i, sc_id in enumerate(ed_scene_order):
            row_vals = struct.unpack("<8H", remote.read_memory(0x0A171B32 + row_i * 16, 16))
            pal0_sc = _read_u32(remote, 0x0C821DFC + (sc_id - 1) * 28)
            exp_ed = (1, 0, 0, 1, 0, 0, 1) if pal0_sc != 0 else (0, 1, 1, 1, 1, 1, 1)
            if row_vals[1:] != exp_ed:
                raise AssertionError(
                    f"Editable row scene {sc_id} mismatch: {row_vals[1:]} != {exp_ed}"
                )

        # Verify every custom UI string binding in 0x09fe6a60
        for sid, expected_bytes in compiled.string_map.items():
            str_ptr = _read_u32(remote, UI_STRING_TABLE_VA + sid * 4)
            if str_ptr == 0:
                raise AssertionError(f"Custom string_id {sid:#x} was not bound in 0x09fe6a60")
            actual_bytes = remote.read_memory(str_ptr, len(expected_bytes) + 1)
            expected_nul = expected_bytes + b"\x00"
            if actual_bytes != expected_nul:
                raise AssertionError(
                    f"String mismatch at {sid:#x}: {actual_bytes!r} != {expected_nul!r}"
                )

        # Verify whitelisted RAM patches (AFR B1 scale, title, unit)
        patch_map = dict(compiled.ram_patches)
        for check_va in (
            ACTIVE_SCALES_BASE_VA + 5 * 0x24 + 4,
            ACTIVE_SCALES_BASE_VA + 5 * 0x24 + 8,
            ACTIVE_RESOURCES_BASE_VA + 8 * 0x30 + 9 * 4,
            ACTIVE_RESOURCES_BASE_VA + 8 * 0x30 + 10 * 4,
        ):
            got = _read_u32(remote, check_va)
            if got != patch_map[check_va]:
                raise AssertionError(
                    f"RAM patch mismatch at {check_va:#x}: got {got:#x}, want {patch_map[check_va]:#x}"
                )

        # 4. Feed live CAN frames through stage1_can_callback -> v6_callback_entry
        # Includes Nissan Speed (0x280 = 40.00 km/h), Gear (0x174=0x22 + 0x421=0x88 -> M2),
        # Lat G (0x2A0 B1..2 = 0x8064 -> -0.400 G), Brake (0x2B4), and full JK08A v3!
        frames = [
            (0x174, bytes([0xFF, 0xE7, 0x1C, 0x22, 0x0B, 0x80, 0x00, 0x00])),  # TCM gear 2
            (0x280, bytes([0x01, 0x36, 0x80, 0x00, 0x0F, 0xA0, 0x52, 0x40])),  # Speed 40.00 km/h (4000)
            (0x2A0, bytes([0xFF, 0x80, 0x64, 0x80, 0x00, 0xFE])),              # Lat G = -100 * 0.004 = -0.400 G
            (0x2B4, struct.pack(">H6B", 2500, 0, 0, 0, 0, 0, 0)),              # Brake 50%
            (0x421, bytes([0x88, 0x00])),                                       # Selector M2 (manual)
            (0x551, bytes([0x80, 0, 0, 0, 0, 0, 0, 0])),                       # Coolant 88 C
            (0x6F0, bytes([0, 0, 0, 0x80, 0, 0x18, 0, 0])),                    # Load 100%, Timing +24
            (0x6F1, struct.pack(">HHBBBB", 15000, 0, 128, 0, 2, 0)),           # MAF 150 g/s, Thr 50%, Knock 2
            (0x6F2, struct.pack(">HHBBBB", 1200, 1300, 0, 0, 0, 0)),           # Inj PW B1=12.0, B2=13.0 -> avg 12.5 ms
            (0x6F3, struct.pack(">HHHBb", 7000, 7500, 0, 0, 2)),               # AFR B1=14.0, B2=15.0 -> avg 14.5, delta -1.0, Map 3
            (0x6F5, bytes([128, 168, 168, 0, 0, 128, 128, 128])),              # CVTC IN B1 20.0 deg
            (0x6F6, struct.pack(">HHhh", 0, 0, 26624, 25088)),                 # STFT B1 +4.0%, B2 -2.0% -> avg +1.0%
            (0x6F7, struct.pack(">BBBBhh", 75, 142, 178, 0, 26112, 25088)),    # IAT 25, Oil 92, Batt 14.2V, LTFT +2/-2 -> avg 0.0%
        ]
        base_hooks.set_tick(1050)
        for cid, payload in frames:
            base_hooks.can_payload = payload
            seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: cid, 6: 0x0100, 7: 0})
            _stop, regs = run_with_hooks(remote, base_hooks, f"v6_cb_{cid:03x}")
            require_registers_preserved(regs, special=False, scenario=f"v6_cb_{cid:03x}")

        # 5. Worker tick 1 (tick=1050) -> arms dv_dt (prev_speed=40.00) & decodes all direct + computed slots!
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_worker_decode")
        require_registers_preserved(regs, special=False, scenario="v6_worker_decode")

        # 5b. Feed speed +3.53 km/h after +100 ms (tick=1060, 40.00 -> 43.53 km/h = +1.00 G)
        #     and Lat G = -0.750 G (0x80BB -> -187 * 0.004 = -0.748 G -> hypot ~= 1.249 G)!
        #     Also check dv_dt hold at tick=1054 (+40 ms < 100 ms) first!
        base_hooks.set_tick(1054)
        base_hooks.can_payload = bytes([0x01, 0x36, 0x80, 0x00, 0x10, 0xFF, 0x52, 0x40])  # 43.51 km/h
        seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x280, 6: 0x0100, 7: 0})
        run_with_hooks(remote, base_hooks, "v6_cb_280_hold")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_worker_dvdt_hold")

        base_hooks.set_tick(1060)
        for cid, payload in (
            (0x280, bytes([0x01, 0x36, 0x80, 0x00, 0x11, 0x01, 0x52, 0x40])),  # 43.53 km/h (+353 centi-km/h in 0.1s = +1.000 G)
            (0x2A0, bytes([0xFF, 0x80, 0xBB, 0x80, 0x00, 0xFE])),              # -187 * 0.004 = -0.748 G
        ):
            base_hooks.can_payload = payload
            seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: cid, 6: 0x0100, 7: 0})
            run_with_hooks(remote, base_hooks, f"v6_cb_{cid:03x}_t2")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_worker_decode_t2")
        require_registers_preserved(regs, special=False, scenario="v6_worker_decode_t2")

        # Verify zero overlap between MFDM-v6 fixed RAM (ends at 0x0ECCDB60) and stage-1 mailboxes!
        mb_base = _read_u32(remote, svc_va + 0x4C)
        if V6_DIAL_FMT_VA + 64 > mb_base:
            raise AssertionError(
                f"MFDM-v6 fixed RAM (end {V6_DIAL_FMT_VA + 64:#x}) overlaps stage-1 mailboxes ({mb_base:#x})"
            )
        ext_in_base = _read_u32(remote, V6_EXT_INPUT_PTR_VA)
        if ext_in_base < 0x0F000000:
            raise AssertionError(f"Heap-backed s2_ext_input_ptr not initialized: {ext_in_base:#x}")

        # Verify Phase B 100 ms dynamic 20s graph sampler pushed 2 normalized f32 samples
        # for AFR AVG (14.5 in [10.0..18.0] -> (45/80) * 0.495 ~= 0.2784f) at heap_buf + 0x4E40!
        dg_hdr = struct.unpack("<4If", remote.read_memory(heap_buf_va + 0x4E40, 20))
        exp_norm = ((145 - 100) / (180 - 100)) * 0.495
        if dg_hdr[0] != 11 or dg_hdr[1] != exp_g_cid or dg_hdr[2] < 2 or abs(dg_hdr[4] - exp_norm) > 0.005:
            raise AssertionError(
                f"Phase B dyn_graph sampler mismatch on Scene G: {dg_hdr} "
                f"(want scene=11, cid={exp_g_cid}, count>=2, s0~={exp_norm:.4f})"
            )

        frame_map = dict(frames)
        frame_map[0x280] = bytes([0x01, 0x36, 0x80, 0x00, 0x11, 0x01, 0x52, 0x40])
        frame_map[0x2A0] = bytes([0xFF, 0x80, 0xBB, 0x80, 0x00, 0xFE])
        slot_results: dict[int, int] = {}
        for desc in compiled.descriptors:
            if desc.flags & DESC_FLAG_NO_PUBLISH:
                continue
            internal_id = desc.target_ext_id - 1
            if internal_id >= 34:
                slot_va = ext_in_base + (internal_id - 34) * 12
            else:
                slot_va = INPUT_VALUE_TABLE_VA + internal_id * 12
            mode = _read_u32(remote, slot_va)
            val0 = _read_u32(remote, slot_va + 4)
            val1 = _read_u32(remote, slot_va + 8)
            if mode != 2:
                raise AssertionError(f"ext {desc.target_ext_id}: expected mode=2, got {mode}")
            if desc.flags & DESC_FLAG_COMPUTED:
                if desc.slot_kind == 3:
                    slot_results[desc.target_ext_id] = _read_u32(remote, val0)
                elif desc.slot_kind == 1:
                    slot_results[desc.target_ext_id] = ((val0 & 0xFFFF) << 16) | (val1 & 0xFFFF)
                else:
                    slot_results[desc.target_ext_id] = struct.unpack("<i", struct.pack("<I", val0))[0]
                continue
            ok, expected = evaluate_descriptor_fixed_point(desc, frame_map[desc.can_id])
            assert ok
            if desc.slot_kind == 3:
                f32_bits = _read_u32(remote, val0)
                if f32_bits != expected:
                    raise AssertionError(
                        f"ext {desc.target_ext_id} graph f32 bits mismatch: "
                        f"got {f32_bits:#010x}, want {expected:#010x}"
                    )
                slot_results[desc.target_ext_id] = f32_bits
            elif desc.slot_kind == 1:
                packed = ((val0 & 0xFFFF) << 16) | (val1 & 0xFFFF)
                if packed != expected:
                    raise AssertionError(
                        f"ext {desc.target_ext_id} packed_pair mismatch: got {packed:#x}, want {expected:#x}"
                    )
                slot_results[desc.target_ext_id] = packed
            else:
                signed_v0 = struct.unpack("<i", struct.pack("<I", val0))[0]
                if signed_v0 != expected:
                    raise AssertionError(
                        f"ext {desc.target_ext_id}: got {signed_v0}, want {expected}"
                    )
                slot_results[desc.target_ext_id] = signed_v0

        # Verify exact Phase A Speed, Gear, G-sensors (Lat/Long/Abs), and computed dual-bank dials!
        if slot_results[9] != 4353:
            raise AssertionError(f"Speed ext 9 mismatch: got {slot_results[9]}, want 4353 (43.53 km/h)")
        if slot_results[21] != 0x00800000:  # M2 = (2 << 22)
            raise AssertionError(f"Gear ext 21 (M2) mismatch: got {slot_results[21]:#010x}, want 0x00800000")
        long_g_f = struct.unpack("<f", struct.pack("<I", slot_results[17]))[0]
        lat_g_f = struct.unpack("<f", struct.pack("<I", slot_results[19]))[0]
        abs_g_f = struct.unpack("<f", struct.pack("<I", slot_results[16]))[0]
        if not (0.98 <= long_g_f <= 1.02):
            raise AssertionError(f"Long G (dv_dt +3.53 km/h / 0.1s) out of range: {long_g_f}")
        if not (-0.76 <= lat_g_f <= -0.73):
            raise AssertionError(f"Lat G (0x2A0=0x80BB) out of range: {lat_g_f}")
        if not (1.22 <= abs_g_f <= 1.28):  # sqrt(1.00^2 + 0.748^2) = 1.249 G
            raise AssertionError(f"Abs G (hypot) out of range: {abs_g_f}")
        for ext_id, want_v, label in (
            (45, 142, "battery_v 14.2V"),
            (46, 145, "afr_avg 14.5"),
            (47, -10, "afr_delta -1.0"),
            (48, 10, "stft_avg +1.0%"),
            (49, 0, "ltft_avg 0.0%"),
            (50, 125, "inj_pw_avg 12.5ms"),
        ):
            if slot_results[ext_id] != want_v:
                raise AssertionError(f"{label} (ext {ext_id}): got {slot_results[ext_id]}, want {want_v}")

        # Verify Gear transitions via fallback_or:
        # - D3 (0x174=0x33, 0x421=0x20 -> 0x10C00000)
        # - M2_no_glitch (0x174 lagging at 0x11 while 0x421=0x88 -> 0x00800000 M2, NOT M3!)
        # - P/R/N directly from 0x421
        for g_label, b174, b421, want_word in (
            ("D3", 0x33, 0x20, 0x10C00000),
            ("M2_no_glitch", 0x11, 0x88, 0x00800000),
            ("P", 0xAA, 0x08, 0x01C00000),
            ("R", 0x99, 0x10, 0x02000000),
            ("N", 0xAA, 0x18, 0x02400000),
        ):
            base_hooks.can_payload = bytes([0xFF, 0xE7, 0x1C, b174, 0x0B, 0x80, 0x00, 0x00])
            seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x174, 6: 0x0100, 7: 0})
            run_with_hooks(remote, base_hooks, f"v6_cb_174_{g_label}")
            base_hooks.can_payload = bytes([b421, 0x00])
            seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x421, 6: 0x0100, 7: 0})
            run_with_hooks(remote, base_hooks, f"v6_cb_421_{g_label}")
            seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
            run_with_hooks(remote, base_hooks, f"v6_wrk_gear_{g_label}")
            gv0 = _read_u32(remote, INPUT_VALUE_TABLE_VA + (21 - 1) * 12 + 4)
            gv1 = _read_u32(remote, INPUT_VALUE_TABLE_VA + (21 - 1) * 12 + 8)
            gword = ((gv0 & 0xFFFF) << 16) | (gv1 & 0xFFFF)
            if gword != want_word:
                raise AssertionError(f"Gear {g_label}: got {gword:#010x}, want {want_word:#010x}")

        # 6. Push negative timing (-5 deg) AND Lat G decimation check (tick=1060 already updated in-place,
        #    ring19 was first shifted at tick=1050, period=17 ticks=170 ms -> at tick=1060 ring19[1] is still 0;
        #    at tick=1070 (+200 ms >= 170 ms) ring19 shifts previous ring[0] -> ring[1]!).
        base_hooks.set_tick(1062)
        neg_6f0 = bytes([0, 0, 0, 0x40, 0, 0xFB, 0, 0])
        base_hooks.can_payload = neg_6f0
        seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x6F0, 6: 0x0100, 7: 0})
        run_with_hooks(remote, base_hooks, "v6_cb_6f0_neg_fast")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_worker_neg_fast")

        neg_timing_val = struct.unpack(
            "<i", struct.pack("<I", _read_u32(remote, INPUT_VALUE_TABLE_VA + (8 - 1) * 12 + 4))
        )[0]
        if neg_timing_val != -5:
            raise AssertionError(f"Signed timing mismatch: got {neg_timing_val}, want -5")
        ring19_ptr = _read_u32(remote, INPUT_VALUE_TABLE_VA + (19 - 1) * 12 + 4)
        desc_19 = next(d for d in compiled.descriptors if d.target_ext_id == 19)
        _, exp_lat1_f32 = evaluate_descriptor_fixed_point(desc_19, frame_map[0x2A0])
        if _read_u32(remote, ring19_ptr) != exp_lat1_f32:
            raise AssertionError("Graph ring[0] did not update in-place within decimation window")
        if _read_u32(remote, ring19_ptr + 4) != 0:
            raise AssertionError("Graph ring shifted prematurely before 170 ms period elapsed!")

        # At tick=1070 (+200 ms >= 170 ms): ring shifts previous ring[0] (exp_lat1_f32) -> ring[1]!
        base_hooks.set_tick(1070)
        lat2_2a0 = bytes([0xFF, 0x7F, 0x9C, 0x80, 0x00, 0xFE])  # +100 * 0.004 = +0.400 G
        base_hooks.can_payload = lat2_2a0
        seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x2A0, 6: 0x0100, 7: 0})
        run_with_hooks(remote, base_hooks, "v6_cb_2a0_shift")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_worker_shift")
        _, exp_lat2_f32 = evaluate_descriptor_fixed_point(desc_19, lat2_2a0)
        ring19_0 = _read_u32(remote, ring19_ptr)
        ring19_1 = _read_u32(remote, ring19_ptr + 4)
        if ring19_1 != exp_lat1_f32 or ring19_0 != exp_lat2_f32:
            raise AssertionError(
                f"Graph decimated shift mismatch: ring[0]={ring19_0:#x} (want {exp_lat2_f32:#x}), "
                f"ring[1]={ring19_1:#x} (want {exp_lat1_f32:#x})"
            )

        # 7. Persistent invalid CAN frames (0x551 byte0=0xFF -> 215 C > valid_max 200 C):
        #    within timeout_ms (tick=1100, +500 ms) INVALID_HOLD keeps last valid value (88 C);
        #    once timeout_ms expires (tick=1350, +3000 ms), even ongoing invalid frames MUST disable route!
        base_hooks.set_tick(1100)
        base_hooks.can_payload = bytes([0xFF, 0, 0, 0, 0, 0, 0, 0])
        seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x551, 6: 0x0100, 7: 0})
        run_with_hooks(remote, base_hooks, "v6_cb_551_invalid_hold")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_worker_invalid_hold")
        if _read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12) != 2 or _read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12 + 4) != 88:
            raise AssertionError("Transient invalid frame did not hold last valid coolant value within timeout")

        base_hooks.set_tick(1350)
        base_hooks.can_payload = bytes([0xFF, 0, 0, 0, 0, 0, 0, 0])
        seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x551, 6: 0x0100, 7: 0})
        run_with_hooks(remote, base_hooks, "v6_cb_551_invalid_timeout")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_worker_timeout")
        if _read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12) != 0:
            raise AssertionError("Persistent invalid frames bypassed timeout and kept coolant route active!")

        # 7b. Verify pb_ext_api + 0x0C (v6_pb_boot_load_layouts PIC entry) across all 4 outcomes (0/1/2/3)
        #     AND verify v6_pb_worker_tick skips HDD load when MFD_UI is registered (ext_save_cb != 0)!
        heap_buf = _read_u32(remote, V6_RT_BASE_VA + 0x10)
        boot_load_fn = _read_u32(remote, heap_buf + 0x5240 + 0x0C)
        if not (active_base < boot_load_fn < active_base + 0x10000):
            raise AssertionError(f"pb_ext_api.mfdm_boot_load_fn invalid: {boot_load_fn:#010x}")
        # Already loaded (hdd_loaded == 1) -> returns 3
        seed_registers(remote, pc=boot_load_fn, arguments={4: 0})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_already")
        if regs[0] != 3:
            raise AssertionError(f"v6_pb_boot_load_layouts(already): got {regs[0]}, want 3")
        # Reset hdd_loaded=0 & pdefs_seeded=0, set ext_save_cb != 0 -> worker MUST NOT load HDD!
        remote.write_memory(heap_buf + 0x5D80, b"\x00\x00\x00\x00")
        remote.write_memory(0x0A170CE8, struct.pack("<I", 1))
        remote.write_memory(heap_buf + 0x4560 + 0x24, struct.pack("<I", 0x0A0AF000))
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_worker_skip_hdd_when_ui_present")
        if remote.read_memory(heap_buf + 0x5D80, 1)[0] != 0:
            raise AssertionError("v6_pb_worker_tick loaded HDD despite MFD_UI ext_save_cb != 0!")
        remote.write_memory(heap_buf + 0x4560 + 0x24, struct.pack("<I", 0))
        # No MFDLAY files + 0x0A170CE8=0 + dev4_confirmed=0 -> rc=0 (PROVISIONAL, hdd_loaded stays 0, pdefs_seeded=1)
        remote.write_memory(0x0A170CE8, struct.pack("<I", 0))
        seed_registers(remote, pc=boot_load_fn, arguments={4: 0})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_provisional")
        if regs[0] != 0 or remote.read_memory(heap_buf + 0x5D80, 2) != b"\x00\x01":
            raise AssertionError(f"provisional mismatch: rc={regs[0]}, flags={remote.read_memory(heap_buf + 0x5D80, 2)!r}")
        # No MFDLAY files + dev4_confirmed=1 -> rc=2 (CONFIRMED_DEFAULTS, hdd_loaded=1), MUST NOT clobber live RAM!
        remote.write_memory(0x0C821DFC, struct.pack("<I", 33))
        seed_registers(remote, pc=boot_load_fn, arguments={4: 1})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_confirmed_def")
        if regs[0] != 2 or remote.read_memory(heap_buf + 0x5D80, 1)[0] != 1 or _read_u32(remote, 0x0C821DFC) != 33:
            raise AssertionError(
                f"confirmed_def mismatch: rc={regs[0]}, hdd_loaded={remote.read_memory(heap_buf + 0x5D80, 1)[0]}, pal0={_read_u32(remote, 0x0C821DFC)}"
            )
        # Valid MFDLAY.A (v3 A/B, 644 B) + 0x0A170CE8=0 + dev4_confirmed=0 -> rc=1 (LOADED_FROM_HDD, hdd_loaded=1!)
        remote.write_memory(heap_buf + 0x5D80, b"\x00\x00\x00\x00")
        pals = [0] * 77
        pals[0] = 17
        payload = struct.pack("<77I", *pals) + bytes(77) + bytes(3) + bytes(220) + bytes(20)  # 628 B
        body = struct.pack("<I", 5) + payload  # seq=5 + 628 B = 632 B
        lay_a = struct.pack("<III", 0x4C44464D, 3, zlib.crc32(body) & 0xFFFFFFFF) + body
        assert len(lay_a) == 644
        base_hooks.files["/dev4/USER/MFD/MTR/MFDLAY.A"] = lay_a
        seed_registers(remote, pc=boot_load_fn, arguments={4: 0})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_from_hdd")
        if regs[0] != 1 or remote.read_memory(heap_buf + 0x5D80, 1)[0] != 1 or _read_u32(remote, 0x0C821DFC) != 17:
            raise AssertionError(
                f"from_hdd mismatch: rc={regs[0]}, hdd_loaded={remote.read_memory(heap_buf + 0x5D80, 1)[0]}, pal0={_read_u32(remote, 0x0C821DFC)}"
            )
        base_hooks.files.pop("/dev4/USER/MFD/MTR/MFDLAY.A", None)
        remote.write_memory(0x0A170CE8, struct.pack("<I", 1))

        # 8. Security boundaries on event 4 (USB_HOT_RELOAD):
        # (a) Corrupt CRC-32 -> r0 = -1, last_error = 4
        bad_crc = bytearray(compiled.binary)
        bad_crc[-1] ^= 0xFF
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_crc)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_crc")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 4:
            raise AssertionError(
                f"Bad CRC not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (b) Out-of-whitelist RAM patch VA (0x08002000) -> r0 = -1, last_error = 7
        bad_ram = bytearray(compiled.binary)
        ram_off = struct.unpack_from("<I", bad_ram, 0x28)[0]
        struct.pack_into("<I", bad_ram, ram_off, 0x08002000)
        struct.pack_into("<I", bad_ram, 0x0C, zlib.crc32(bad_ram[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_ram)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_ram")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 7:
            raise AssertionError(
                f"Bad RAM whitelist not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (c) Unsubscribed CAN ID on an active descriptor (preserving sorted order) -> r0 = -1, last_error = 6
        bad_can = bytearray(compiled.binary)
        can_off = struct.unpack_from("<I", bad_can, 0x1C)[0]
        first_can_desc_idx = next(
            i for i, d in enumerate(compiled.descriptors) if not (d.flags & DESC_FLAG_COMPUTED)
        )
        first_can_id_idx = compiled.descriptors[first_can_desc_idx].can_id_idx
        unsub_id = compiled.can_ids[first_can_id_idx] + 1
        assert unsub_id not in compiled.can_ids and (
            first_can_id_idx + 1 == len(compiled.can_ids)
            or unsub_id < compiled.can_ids[first_can_id_idx + 1]
        )
        struct.pack_into("<H", bad_can, can_off + first_can_id_idx * 2, unsub_id)
        struct.pack_into("<I", bad_can, 0x0C, zlib.crc32(bad_can[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_can)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_can")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 6:
            raise AssertionError(
                f"Unsubscribed CAN ID not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (d) Unaligned section offset -> r0 = -1, last_error = 5
        bad_align = bytearray(compiled.binary)
        descs_off = struct.unpack_from("<I", bad_align, 0x20)[0]
        struct.pack_into("<I", bad_align, 0x20, descs_off + 1)
        struct.pack_into("<I", bad_align, 0x0C, zlib.crc32(bad_align[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_align)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_align")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 5:
            raise AssertionError(
                f"Unaligned section not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (e) Out-of-bounds target_ext_id = 0 in descriptor -> r0 = -1, last_error = 6
        bad_ext = bytearray(compiled.binary)
        bad_ext[descs_off + 6] = 0
        struct.pack_into("<I", bad_ext, 0x0C, zlib.crc32(bad_ext[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_ext)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_ext0")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 6:
            raise AssertionError(
                f"target_ext_id=0 not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (f) Missing NUL terminator at end of str_pool -> r0 = -1, last_error = 5
        bad_nul = bytearray(compiled.binary)
        bad_nul[-1] = ord("X")
        struct.pack_into("<I", bad_nul, 0x0C, zlib.crc32(bad_nul[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_nul)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_nul")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 5:
            raise AssertionError(
                f"Unterminated str_pool not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (g) u32 wraparound attack in ram_runs: word_cnt = 0x40000001 -> r0 = -1, last_error = 7
        bad_wrap_ram = bytearray(compiled.binary)
        # Find first multi-word run (bit 0 of start_va == 0)
        ram_off_w = struct.unpack_from("<I", bad_wrap_ram, 0x28)[0]
        sp_off_w = struct.unpack_from("<I", bad_wrap_ram, 0x34)[0]
        p_cur = ram_off_w
        while p_cur < sp_off_w:
            hdr_va = struct.unpack_from("<I", bad_wrap_ram, p_cur)[0]
            if hdr_va & 1:
                p_cur += 8
            else:
                struct.pack_into("<I", bad_wrap_ram, p_cur + 4, 0x40000001)
                break
        struct.pack_into("<I", bad_wrap_ram, 0x0C, zlib.crc32(bad_wrap_ram[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_wrap_ram)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_ram_wrap")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 7:
            raise AssertionError(
                f"RAM word_cnt wraparound not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (h) u32 wraparound attack in section offset: can_ids_off = 0xFFFFFFFC -> r0 = -1, last_error = 5
        bad_sec_wrap = bytearray(compiled.binary)
        struct.pack_into("<I", bad_sec_wrap, 0x1C, 0xFFFFFFFC)
        struct.pack_into("<I", bad_sec_wrap, 0x0C, zlib.crc32(bad_sec_wrap[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_sec_wrap)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_sec_wrap")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 5:
            raise AssertionError(
                f"Section offset wraparound not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (i) Attempt to overwrite live stock APP.BIN string at 0x45C5 -> r0 = -1, last_error = 5
        bad_live_sid = bytearray(compiled.binary)
        sb_off = struct.unpack_from("<I", bad_live_sid, 0x24)[0]
        struct.pack_into("<H", bad_live_sid, sb_off, 0x45C5)
        struct.pack_into("<I", bad_live_sid, 0x0C, zlib.crc32(bad_live_sid[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_live_sid)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_live_sid")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 5:
            raise AssertionError(
                f"Live stock SID overwrite not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )
        if _read_u32(remote, UI_STRING_TABLE_VA + 0x45C5 * 4) != 0x09812340:
            raise AssertionError("Live stock SID 0x45C5 was corrupted!")

        # (j) Out-of-pool SID 0x48A7 (> 0x48A6) -> r0 = -1, last_error = 5
        bad_hi_sid = bytearray(compiled.binary)
        struct.pack_into("<H", bad_hi_sid, sb_off, 0x48A7)
        struct.pack_into("<I", bad_hi_sid, 0x0C, zlib.crc32(bad_hi_sid[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_hi_sid)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_hi_sid")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 5:
            raise AssertionError(
                f"Out-of-pool SID 0x48A7 not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (k) Unsigned 32-bit descriptor (bit_length=32, signed=0) -> r0 = -1, last_error = 6
        bad_u32 = bytearray(compiled.binary)
        bad_u32[descs_off + 2] = 0   # start_byte = 0
        bad_u32[descs_off + 3] = 0   # start_bit = 0
        bad_u32[descs_off + 4] = 32  # bit_length = 32
        bad_u32[descs_off + 5] &= ~1 # unsigned (DESC_FLAG_SIGNED = 0)
        struct.pack_into("<I", bad_u32, 0x0C, zlib.crc32(bad_u32[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_u32)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_u32_reject")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 6:
            raise AssertionError(
                f"Unsigned 32-bit descriptor not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (l) Computed descriptor forward/self reference (src_a >= desc_idx) -> r0 = -1, last_error = 6
        first_comp_idx = next(
            i for i, d in enumerate(compiled.descriptors) if (d.flags & DESC_FLAG_COMPUTED)
        )
        bad_dag = bytearray(compiled.binary)
        bad_dag[descs_off + first_comp_idx * 40 + 2] = first_comp_idx  # self-cycle!
        struct.pack_into("<I", bad_dag, 0x0C, zlib.crc32(bad_dag[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_dag)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_dag")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 6:
            raise AssertionError(
                f"Computed cycle not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # (m) Out-of-bounds LUT offset in str_pool -> r0 = -1, last_error = 6
        bad_lut = bytearray(compiled.binary)
        bad_lut[descs_off + 5] |= 0x20  # DESC_FLAG_LOOKUP_MAP
        struct.pack_into("<I", bad_lut, descs_off + 0x24, 0x0010FFFF)  # off=0xFFFF, len=16
        struct.pack_into("<I", bad_lut, 0x0C, zlib.crc32(bad_lut[0x10:]) & 0xFFFFFFFF)
        base_hooks.files[V6_CONFIG_USB_PATH] = bytes(bad_lut)
        seed_registers(
            remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_bad_lut")
        if regs[0] != 0xFFFFFFFF or _read_u32(remote, V6_RT_BASE_VA + 0x1C) != 6:
            raise AssertionError(
                f"Out-of-bounds LUT not rejected: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
            )

        # 9. Live USB hot-reload with a smaller CAN-subset config!
        hot_reloaded = False
        if hot_reload_toml_text is not None:
            with tempfile.TemporaryDirectory() as td:
                tp = Path(td) / "hot.toml"
                tp.write_text(hot_reload_toml_text, encoding="utf-8")
                hot_cfg = compile_mfd_config_toml(tp)
            base_hooks.files[V6_CONFIG_USB_PATH] = hot_cfg.binary
            seed_registers(
                remote, pc=active_event, arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
            )
            _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_stage")
            if regs[0] != 0:
                raise AssertionError(
                    f"Valid USB hot-reload failed: r0={regs[0]:#x}, err={_read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
                )
            # Next worker tick swaps atomically!
            base_hooks.set_tick(1400)
            seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
            run_with_hooks(remote, base_hooks, "v6_hot_swap")
            if _read_u32(remote, V6_RT_BASE_VA + 0x0C) != 2:
                raise AssertionError("Expected reload_count=2 after hot-reload")
            # Verify RAM undo journal cleanly restored untouched eng_oil_temp slots back to stock!
            if _read_u32(remote, oil_title_va) != 0x00002012:
                raise AssertionError(
                    f"Undo journal failed to restore untouched oil_title_va: {_read_u32(remote, oil_title_va):#x}"
                )
            if _read_u32(remote, oil_picker_va) != 0x00001FA3:
                raise AssertionError(
                    f"Undo journal failed to restore untouched oil_picker_va: {_read_u32(remote, oil_picker_va):#x}"
                )
            # Verify graph rings were zeroed on hot-swap (no 20s stale graph tail!)
            if _read_u32(remote, ring19_ptr) != 0 or _read_u32(remote, ring19_ptr + 4) != 0:
                raise AssertionError("Graph ring buffer was not cleared on hot-reload!")
            old_only = set(compiled.string_map) - set(hot_cfg.string_map)
            for sid in old_only:
                if _read_u32(remote, UI_STRING_TABLE_VA + sid * 4) != 0:
                    raise AssertionError(f"Stale string_id {sid:#x} was not cleared on hot-reload")
            # Feed 0x6F1 MAF frame (250.5 g/s -> raw 25050) -> ext 8 live!
            base_hooks.can_payload = struct.pack(">HHBBBB", 25050, 0, 0, 0, 0, 0)
            seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x6F1, 6: 0x0100, 7: 0})
            run_with_hooks(remote, base_hooks, "v6_hot_cb_6f1")
            seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
            run_with_hooks(remote, base_hooks, "v6_hot_worker_6f1")
            maf_val = _read_u32(remote, INPUT_VALUE_TABLE_VA + (8 - 1) * 12 + 4)
            if maf_val != 251:
                raise AssertionError(f"Hot-reloaded MAF ext 8 mismatch: got {maf_val}, want 251")
            hot_reloaded = True

        # 9b. Live legacy Stage-1 -> Stage-2/Phase-A MFDM-v6 hot-upgrade via stage-1 (/x/MFDM):
        #     Simulate an undersized legacy Stage-1 heap_buf by clearing heap_buf_sz (0x0ECCDB1C = 0).
        #     Verify new.ACTIVATE allocates a fresh 0x4500-byte heap_buf, migrates undo_table, frees
        #     the legacy buffer after v6_apply_cfg, and owner_module_base blocks old.DEACTIVATE!
        base_hooks.files["/x/MFDM"] = mfdm
        base_hooks.files[V6_CONFIG_USB_PATH] = compiled.binary
        old_base_before = _read_u32(remote, CONTROL_BASE + 0x10)
        old_rings_before = _read_u32(remote, V6_RT_BASE_VA + 0x10)
        remote.write_memory(V6_HEAP_BUF_SZ_VA, struct.pack("<I", 0))
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 1, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_upgrade_usb_load")
        require_registers_preserved(regs, special=False, scenario="v6_upgrade_usb_load")

        base_hooks.set_tick(1600)
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_upgrade_swap")
        require_registers_preserved(regs, special=False, scenario="v6_upgrade_swap")

        new_base_after = _read_u32(remote, CONTROL_BASE + 0x10)
        new_event_after = _read_u32(remote, CONTROL_BASE + 0x14)
        new_rings_after = _read_u32(remote, V6_RT_BASE_VA + 0x10)
        if new_base_after == 0 or new_base_after == old_base_before:
            raise AssertionError(f"MFDM-v6 hot-upgrade did not swap base: old={old_base_before:#x}, new={new_base_after:#x}")
        if new_rings_after == 0 or new_rings_after == old_rings_before:
            raise AssertionError(f"Legacy heap_buf upgrade did not reallocate: old={old_rings_before:#x}, new={new_rings_after:#x}")
        if old_rings_before not in base_hooks.freed_addresses:
            raise AssertionError("Legacy heap_buf upgrade leaked old_rings buffer!")
        if _read_u32(remote, V6_HEAP_BUF_SZ_VA) != 0x6400:
            raise AssertionError(f"heap_buf_sz after upgrade != 0x6400: {_read_u32(remote, V6_HEAP_BUF_SZ_VA):#x}")
        if _read_u32(remote, V6_EXT_INPUT_PTR_VA) != new_rings_after + 0x4200:
            raise AssertionError("s2_ext_input_ptr not updated to new heap_buf + 0x4200 after upgrade!")
        if _read_u32(remote, V6_OWNER_BASE_VA) != new_base_after:
            raise AssertionError("owner_module_base does not match upgraded MFDM-v6!")
        if _read_u32(remote, V6_RT_BASE_VA + 0x00) == 0 or _read_u32(remote, V6_RT_BASE_VA + 0x10) == 0 or _read_u32(remote, V6_RT_BASE_VA + 0x18) != 1:
            raise AssertionError("old.DEACTIVATE destroyed new MFDM-v6 live state during hot-upgrade!")
        # Verify upgraded MFDM-v6 decodes CAN frames live
        base_hooks.can_payload = bytes([0x82, 0, 0, 0, 0, 0, 0, 0])  # Coolant 90 C
        seed_registers(remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x551, 6: 0x0100, 7: 0})
        run_with_hooks(remote, base_hooks, "v6_upgrade_cb_551")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, "v6_upgrade_worker_551")
        if _read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12) != 2 or _read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12 + 4) != 90:
            raise AssertionError("Upgraded MFDM-v6 failed to decode live 0x551 coolant frame!")
        active_base = new_base_after
        active_event = new_event_after

        # 10. Clean DEACTIVATE (event 3): restores stock RAM, clears SIDs & dial_fmt, zero leaks!
        active_cfg_before = _read_u32(remote, V6_RT_BASE_VA + 0x00)
        rings_before = _read_u32(remote, V6_RT_BASE_VA + 0x10)
        seed_registers(
            remote, pc=active_event, arguments={4: 3, 5: active_base, 6: svc_va, 7: CONTROL_BASE}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, "v6_deactivate")
        require_registers_preserved(regs, special=False, scenario="v6_deactivate")
        if regs[0] != 0:
            raise AssertionError(f"DEACTIVATE failed: r0={regs[0]:#x}")
        if _read_u32(remote, V6_RT_BASE_VA + 0x00) != 0:
            raise AssertionError("active_cfg_ptr not cleared on DEACTIVATE")
        if _read_u32(remote, V6_RT_BASE_VA + 0x10) != 0:
            raise AssertionError("gforce_rings_base not cleared on DEACTIVATE")
        if _read_u32(remote, V6_RT_BASE_VA + 0x14) != 0:
            raise AssertionError("bound_sid_count not cleared on DEACTIVATE")
        if _read_u32(remote, V6_UNDO_CNT_VA) != 0:
            raise AssertionError("undo_count not cleared on DEACTIVATE")
        if _read_u32(remote, boost_title_va) != 0x00002018:
            raise AssertionError("DEACTIVATE did not restore stock boost_title_va")
        if remote.read_memory(V6_DIAL_FMT_VA, 64) != bytes(64):
            raise AssertionError("DEACTIVATE did not clear dial_fmt[64]")
        if _read_u32(remote, V6_EXT_INPUT_PTR_VA) != 0:
            raise AssertionError("DEACTIVATE did not clear Stage 2 s2_ext_input_ptr (0x0ECCDB18)")
        if _read_u32(remote, V6_HEAP_BUF_SZ_VA) != 0:
            raise AssertionError("DEACTIVATE did not clear heap_buf_sz (0x0ECCDB1C)")
        if _read_u32(remote, V6_S2_FLAG_VA) != 0:
            raise AssertionError("DEACTIVATE did not clear Stage 2 active flag")
        if _read_u32(remote, 0x091F3CC0) != ACTIVE_SCALES_BASE_VA:
            raise AssertionError("DEACTIVATE did not restore ACTIVE_SCALES literal 0x091F3CC0")
        if _read_u32(remote, 0x091E74EC) != 0x0A1718B4:
            raise AssertionError("DEACTIVATE did not restore Picker literal 0x091E74EC")
        if (
            _read_u32(remote, 0x09990D3C) != 0x091EF698
            or _read_u32(remote, 0x09990D40) != 0x091EF830
            or _read_u32(remote, 0x09990D44) != 0x091EFCC0
        ):
            raise AssertionError("DEACTIVATE did not restore stock L0/L1/L2 callbacks (0x09990D3C..44)")
        if (
            _read_u32(remote, 0x09EFD9DC) != 0x091E72A8
            or _read_u32(remote, 0x09EFD9F4) != 0x091E7560
            or _read_u32(remote, 0x09EFDA18) != 0x091E7648
            or _read_u32(remote, 0x09EFDA30) != 0x091E7648
            or _read_u32(remote, 0x09EFDA48) != 0x091E7684
        ):
            raise AssertionError("DEACTIVATE did not restore stock 2-step Picker callbacks (0x09EFD9DC..A48)")
        if (
            _read_u32(remote, 0x09EFC82C) != 0x091E22C4
            or _read_u32(remote, 0x09EFC838) != 0x091E22C4
            or _read_u32(remote, 0x09EFC844) != 0x091E22C4
        ):
            raise AssertionError("DEACTIVATE did not restore Page F Settings button callbacks (0x09EFC82C..44)")
        if (
            _read_u32(remote, 0x098A4E68) != 0x08A89824
            or _read_u32(remote, 0x098A4F28) != 0x08A89C0C
        ):
            raise AssertionError("DEACTIVATE did not restore stock 08IT keyboard callbacks (0x098A4E68/F28)")
        if (
            _read_u32(remote, 0x09EFD214) != 0x091E314C
            or _read_u32(remote, 0x091E7CF8) != 0x091E7754
        ):
            raise AssertionError("DEACTIVATE did not restore 0x09EFD214 or 0x091E7CF8")
        if (
            _read_u32(remote, 0x091E3BF8) != 0x091E6F98
            or _read_u32(remote, 0x091E3C20) != 0x091E7E88
            or _read_u32(remote, 0x091E3C28) != 0x08A9A59C
            or struct.unpack("<H", remote.read_memory(0x0A170CE4, 2))[0] != 33
        ):
            raise AssertionError("DEACTIVATE did not restore Track 2 perf hooks or base_period_ms=33")
        if (
            struct.unpack("<H", remote.read_memory(0x091E3250, 2))[0] != 0x3100
            or struct.unpack("<H", remote.read_memory(0x091E36C8, 2))[0] != 0x880A
            or struct.unpack("<H", remote.read_memory(0x091E3732, 2))[0] != 0x880B
            or struct.unpack("<H", remote.read_memory(0x091E3848, 2))[0] != 0x880B
            or struct.unpack("<H", remote.read_memory(0x091E42BE, 2))[0] != 0x880A
            or struct.unpack("<H", remote.read_memory(0x091E42D0, 2))[0] != 0x880B
        ):
            raise AssertionError("DEACTIVATE did not restore stock Scene F/G locks")
        if active_cfg_before not in base_hooks.freed_addresses:
            raise AssertionError("DEACTIVATE leaked active_cfg_ptr!")
        if rings_before not in base_hooks.freed_addresses:
            raise AssertionError("DEACTIVATE leaked gforce_rings+undo buffer!")
        if _read_u32(remote, UI_STRING_TABLE_VA + 0x45C5 * 4) != 0x09812340:
            raise AssertionError("DEACTIVATE disturbed live stock SID 0x45C5!")

    return {
        "mfdm_size_bytes": len(mfdm),
        "mfdm_sha256": sha256_bytes(mfdm),
        "mfdc_size_bytes": len(compiled.binary),
        "mfdc_sha256": sha256_bytes(compiled.binary),
        "registered_can_ids": len(compiled.can_ids),
        "slot_results": slot_results,
        "hot_reloaded": hot_reloaded,
    }


def assemble_v6_mfdm(
    asm_path: Path = DEFAULT_V6_ASM,
    out_path: Path = DEFAULT_V6_CODE_BIN,
) -> dict[str, Any]:
    asm_full = asm_path if asm_path.is_absolute() else ROOT / asm_path
    out_full = out_path if out_path.is_absolute() else ROOT / out_path
    out_full.parent.mkdir(parents=True, exist_ok=True)
    raw_path = out_full.with_suffix(".raw.bin")
    lst_path = out_full.with_suffix(".lst")
    raw_path.unlink(missing_ok=True)
    lst_path.unlink(missing_ok=True)
    cmd = [
        str(ROOT / "tools" / "ghidra" / "headless-analyze.sh"),
        str(ROOT / "work" / "ghidra-projects"),
        "v36mfd-app",
        "-process",
        "APP.BIN",
        "-noanalysis",
        "-readOnly",
        "-scriptPath",
        str(ROOT / "tools" / "ghidra"),
        "-postScript",
        "AssembleSh4.java",
        str(asm_full),
        str(raw_path),
        f"0x{MODULE_BASE:08x}",
        f"0x{MODULE_BASE + V6_CODE_MAX_SIZE:08x}",
        "0000",
        str(lst_path),
    ]
    res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if res.returncode != 0 or not raw_path.exists():
        raise RuntimeError(
            f"AssembleSh4 failed (rc={res.returncode}):\n{res.stdout[-2000:]}\n{res.stderr[-2000:]}"
        )
    raw = raw_path.read_bytes()
    code_end = len(raw)
    while code_end > 64 and raw[code_end - 4 : code_end] == b"\x00\x00\x00\x00":
        code_end -= 4
    code_end = (code_end + 3) & ~3
    code = raw[:code_end]
    if len(code) > V6_CODE_MAX_SIZE:
        raise ValueError(f"MFDM code ({len(code)} B) exceeds {V6_CODE_MAX_SIZE} B")
    out_full.write_bytes(code)
    return {
        "out_path": str(out_full),
        "code_bytes": len(code),
        "headroom_bytes": V6_CODE_MAX_SIZE - len(code),
        "sha256": sha256_bytes(code),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assemble", action="store_true", help="Assemble MFDM SH-4 code")
    args = parser.parse_args(argv)
    if args.assemble:
        import json
        print(json.dumps(assemble_v6_mfdm(), indent=2))
        return 0
    parser.error("--assemble is required")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

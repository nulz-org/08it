"""QEMU SH-4 Scenarios 4e, 5, 6 and top-level verify_persistent_bundle_in_qemu."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING, Any
import zlib

from tools._app_mfd_persistent_bundle.constants import (
    AUTOLOAD_MFDC_VA_LIT_VA,
    EJECT_BZERO_VA,
    EJECT_OSM_SEND_VA,
    EMBEDDED_CODE_VA,
    FILTER_DOTFILE_VA,
    MFD_ROOT_INIT_GATE_BRANCH_VA,
    MFD_ROOT_INIT_GATE_ENTRY_VA,
    MFD_ROOT_INIT_GATE_EXIT_VA,
    MFD_ROOT_INIT_GATE_PATCHED,
    MFD_TASK_GATE_BRANCH_VA,
    MFD_TASK_GATE_ENTRY_VA,
    MFD_TASK_GATE_EXIT_VA,
    MFD_TASK_GATE_PATCHED,
    PLD_OPEN_NONEMPTY_VA,
    PLD_READ_CHUNKED_EXACT_VA,
    REBOOT_CB_PTR_VA,
    SRAM_BOOT_MAGIC_LIT_VA,
    STOCK_HDDCHECK_STS_VA,
    STOCK_PLD_OPEN_VA,
    STOCK_PLD_READ_VA,
    STOCK_SYS_LOAD_READ_VA,
    SYS_PWR_TASK_PTR_VA,
    USB_DEV_VALIDATOR_PATCHED,
    USB_DEV_VALIDATOR_VA,
    USB_EJECT_REBOOT_WRAPPER_VA,
    USB_HDDCHECK_REMOVE_WRAPPER_VA,
)
from tools._app_mfd_persistent_bundle.hooks import ExtraStub, PersistentV6Hooks
from tools._app_mfd_persistent_bundle.qemu_boot import (
    run_scenario_cold_boot,
    run_scenario_dial_fmt,
    run_scenario_stage2_hooks,
    run_scenario_steady_state_can,
    run_scenario_vcan_init,
)
from tools._app_mfd_persistent_bundle.qemu_harness import (
    QemuBundleContext,
    extract_qemu_bundle_context,
    install_bundle_breakpoints,
    reset_ram,
)
from tools._app_mfd_persistent_bundle.qemu_hotreload import run_scenario_usb_and_lifo
from tools.app_image import hex32
from tools.app_mfd_monitor import MFD_MON_CODE_MAX_SIZE, MFD_MON_STATE_VA, MFD_MON_VA
from tools.app_mfd_ui import MFD_UI_STATE_VA
from tools.app_mfd_v6_config_module import DEFAULT_CUSTOM_TOML
from tools.mfd_config import compile_mfd_config_toml
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    MODULE_BASE,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    STACK_TOP,
    STAGE0_INIT_ENTRY,
    STAGE0_WORKER_ENTRY,
    QemuProcess,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)

if TYPE_CHECKING:
    from pathlib import Path

    from tools.qemu_sh4_execution import GdbRemote


def _read_u32(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<I", remote.read_memory(va, 4))[0])


def _read_i32(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<i", remote.read_memory(va, 4))[0])


def _read_u16(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<H", remote.read_memory(va, 2))[0])


def _build_sync_cold_boot_files() -> tuple[dict[str, bytes], bytes]:
    lay_pals = [0] * 77
    lay_pals[0] = 17
    lay_body = (
        struct.pack("<I77I", 5, *lay_pals)
        + bytes(77)
        + bytes(3)
        + bytes(220)
        + bytes(20)
    )
    mfdlay_a = (
        struct.pack("<III", 0x4C44464D, 3, zlib.crc32(lay_body) & 0xFFFFFFFF) + lay_body
    )
    bnk1_pals = [0] * 77
    bnk1_pals[0] = 42
    bnk1_tail = bytearray(24)
    bnk1_tail[8] = 1  # active_bank = 1 (Bank 2)
    bnk1_tail[9] = 3  # bank_count = 3
    bnk1_slot = (
        struct.pack("<77I", *bnk1_pals)
        + bytes(77)
        + bytes(11)
        + bytes(220)
        + bytes(bnk1_tail)
    )
    bnk2_slot = bytes(640)
    bnk_body = struct.pack("<I", 10) + bnk1_slot + bnk2_slot
    mfdbnk_a = (
        struct.pack("<III", 0x4244464D, 2, zlib.crc32(bnk_body) & 0xFFFFFFFF) + bnk_body
    )
    mon_tbls = bytearray(24)
    mon_tbls[0] = 7
    mon_head = struct.pack("<IIIIIII", 0x4E4F4D4D, 1, 4, 0, 0, 1, 2)
    mon_raw = mon_head[:28] + bytes(mon_tbls) + bytes(8)
    mfdmon_a = mon_raw + struct.pack("<I", zlib.crc32(mon_raw) & 0xFFFFFFFF)
    assert len(mfdlay_a) == 644
    assert len(mfdbnk_a) == 1296
    assert len(mfdmon_a) == 64

    stale_mtr = bytearray(0x7C)
    struct.pack_into("<II", stale_mtr, 0x00, 3, 21)
    struct.pack_into("<II", stale_mtr, 0x74, 1, 1)
    cb_files = {
        "/dev4/USER/MFD/MTR/MFDLAY.A": mfdlay_a,
        "/dev4/USER/MFD/MTR/MFDBNK.A": mfdbnk_a,
        "/dev4/USER/MFD/MTR/MFDMON.A": mfdmon_a,
    }
    return cb_files, bytes(stale_mtr)


@dataclass
class _SyncBootHarness:
    hooks: PersistentV6Hooks
    log: list[tuple[str, tuple[int, ...]]]
    planes: dict[int, int]
    next_scr: list[int]


def _verify_frame0_open_and_mtrinfo(
    remote: GdbRemote, h: _SyncBootHarness, heap_4e: int
) -> None:
    remote.write_memory(0x0C823100 + 0xEC, struct.pack("<I", 0x091F8FAC))
    mopen_4e = _read_u32(remote, 0x09EFD1D8)
    rmi_4e = _read_u32(remote, 0x091E8138)
    mra_4e = _read_u32(remote, 0x09EFD544)
    h.log.clear()
    seed_registers(remote, pc=mopen_4e, arguments={4: 0x0C823000, 5: 4, 6: 0, 7: 0})
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_main_open")
    require_registers_preserved(r4e, special=False, scenario="cb4e_main_open")

    ftr_4e = _read_u32(remote, 0x0C823100 + 0xEC)
    assert MFD_MON_VA <= ftr_4e < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE, (
        f"mon_main_open_hook failed to hook footer_w before frame 0: {hex32(ftr_4e)}"
    )
    assert _read_u32(remote, 0x0A171784) == 1
    assert remote.read_memory(heap_4e + 0x5D80, 1)[0] == 1
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x18) == 1
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x10) == 1
    assert _read_u32(remote, 0x0C821DFC) == 42
    assert _read_u32(remote, 0x0A009D00) == 17
    assert _read_u32(remote, MFD_MON_STATE_VA + 0x08) == 1
    assert struct.unpack("<3I", remote.read_memory(MFD_MON_STATE_VA + 0x10, 12)) == (
        0,
        1,
        2,
    )
    assert remote.read_memory(MFD_MON_STATE_VA + 0x50, 1)[0] == 7
    assert ("stk_open", (0x0C823000, 4)) in h.log
    assert ("set_mfd_active", ()) in h.log
    assert ("xgl_disp_layer", (4, 0)) in h.log
    assert h.planes[4] == 0
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x38) == 1
    assert not any(k == "goto" for k, _ in h.log)

    # METER_READ_ANS -> ui_restore_mtrinfo_hook + ui_meter_read_ans_hook -> ZERO goto flash!
    h.log.clear()
    seed_registers(remote, pc=rmi_4e, arguments={4: 0, 5: 0, 6: 0, 7: 0})
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_restore_mtrinfo")
    require_registers_preserved(r4e, special=False, scenario="cb4e_restore_mtrinfo")
    assert ("set_nismo", (1,)) in h.log
    assert ("set_lapsw", (1,)) in h.log
    assert _read_u32(remote, 0x0C821DFC) == 42
    h.log.clear()
    seed_registers(remote, pc=mra_4e, arguments={4: 0x0C823000, 5: 0, 6: 0, 7: 0})
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_meter_read_ans")
    require_registers_preserved(r4e, special=False, scenario="cb4e_meter_read_ans")
    assert not any(k == "goto" for k, _ in h.log), f"Unexpected flash goto: {h.log}"
    exp_period = _read_u16(remote, 0x0A170CE4)
    assert exp_period == 20, f"expected 50Hz base_period_ms=20, got {exp_period}"
    assert ("start_timer", (0x00010028, exp_period)) in h.log
    assert ("hint_banner", (1,)) in h.log
    assert len([1 for k, _ in h.log if k == "en_widget"]) == 3


def _verify_close_and_post_swap(remote: GdbRemote, h: _SyncBootHarness) -> None:
    mclose_4e = _read_u32(remote, 0x09EFD1F0)
    pswap_4e = _read_u32(remote, 0x08AE4B48)
    h.next_scr[0] = 0x01A02711
    h.log.clear()
    seed_registers(remote, pc=mclose_4e, arguments={4: 0x0C823000, 5: 8, 6: 0, 7: 0})
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_main_close_internal")
    require_registers_preserved(r4e, special=False, scenario="cb4e_main_close_internal")
    assert h.planes[4] == 0
    assert not any(k == "xgl_disp_layer" for k, _ in h.log)
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x38) == 1

    h.next_scr[0] = 0x01A01025
    h.log.clear()
    seed_registers(remote, pc=mclose_4e, arguments={4: 0x0C823000, 5: 8, 6: 0, 7: 0})
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_main_close_exit")
    require_registers_preserved(r4e, special=False, scenario="cb4e_main_close_exit")
    assert h.planes[4] == 0
    assert not any(k == "xgl_disp_layer" for k, _ in h.log)
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x38) == 0x5

    remote.write_memory(0x0BDA0870, struct.pack("<I", 0x01A01025))
    remote.write_memory(0x09FE6870, struct.pack("<I", 0))
    remote.write_memory(0x09FE6850, struct.pack("<I", 4))
    h.log.clear()
    seed_registers(remote, pc=pswap_4e)
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_post_swap_mid_effect")
    require_registers_preserved(
        r4e, special=False, scenario="cb4e_post_swap_mid_effect"
    )
    assert h.planes[4] == 0
    assert not any(k == "xgl_disp_layer" for k, _ in h.log)
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x38) == 0x5

    remote.write_memory(0x09FE6850, struct.pack("<I", 0xFFFFFFFF))
    h.log.clear()
    seed_registers(remote, pc=pswap_4e)
    _stop, r4e = run_with_hooks(remote, h.hooks, "cb4e_post_swap_restore")
    require_registers_preserved(r4e, special=False, scenario="cb4e_post_swap_restore")
    assert ("stk_post_swap", ()) in h.log
    assert ("xgl_disp_layer", (4, 1)) in h.log
    assert h.planes[4] == 1
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x38) == 0


def _verify_e2e_can_mfdm_mon_parity(
    remote: GdbRemote, cb_hooks: PersistentV6Hooks, heap_4e: int
) -> None:
    remote.write_memory(MFD_MON_STATE_VA + 0x10, struct.pack("<I", 1))
    mb_base_4e = _read_u32(remote, 0x0ECCD560 + 0x4C)
    can_ids_4e = struct.unpack("<16H", remote.read_memory(0x0ECCD560 + 0x60, 32))
    id_to_mb_4e = {cid: idx for idx, cid in enumerate(can_ids_4e)}
    e2e_frames = {
        0x174: bytes([0, 0, 0, 4, 0, 0, 0, 0]),
        0x280: struct.pack(">IH2B", 0, 8450, 0, 0),
        0x421: bytes([4 << 3, 0, 0, 0, 0, 0, 0, 0]),
        0x6F3: struct.pack(">HHHBB", 8050, 7350, 16384, 0, 2),
        0x6F7: struct.pack(">BBBBHH", 88, 179, 143, 0, 25600, 25600),
    }
    for cid_can, payload in e2e_frames.items():
        mb_va = mb_base_4e + id_to_mb_4e[cid_can] * 40
        gen = (_read_u32(remote, mb_va + 0x20) + 1) & 0xFFFFFFFF
        slot_va = mb_va + (gen & 1) * 16
        remote.write_memory(slot_va, payload + struct.pack("<II", 2222, 8))
        remote.write_memory(mb_va + 0x20, struct.pack("<I", gen))

    seed_registers(remote, pc=STAGE0_WORKER_ENTRY)
    _stop, r4e = run_with_hooks(remote, cb_hooks, "cb4e_e2e_mfdm_mon_tick")
    require_registers_preserved(r4e, special=False, scenario="cb4e_e2e_mfdm_mon_tick")
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 8 * 4) == 85
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x080 + 8 * 4) == 85
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 20 * 4) == ((0x40 | 4) << 22)
    assert remote.read_memory(MFD_MON_STATE_VA + 0x3C0 + 20, 1)[0] == 0
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 3 * 4) == 129
    assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 3, 1)[0] == 1
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 44 * 4) == 114
    assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 44, 1)[0] == 2
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 45 * 4) == 154
    assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 45, 1)[0] == 0
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 46 * 4) == 14
    assert remote.read_memory(MFD_MON_STATE_VA + 0x400 + 46, 1)[0] == 1
    assert _read_i32(remote, MFD_MON_STATE_VA + 0x280 + 50 * 4) == 3
    assert remote.read_memory(MFD_MON_STATE_VA + 0x3C0 + 50, 1)[0] == 0
    for ti in range(4):
        assert _read_u32(remote, heap_4e + 0x4200 + (26 + ti) * 12) == 2
    assert _read_u32(remote, heap_4e + 0x4200 + 30 * 12) == 0


def run_scenario_sync_cold_boot_e2e(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    """Case 4e: Full 5-Module Unified Sync Cold Boot (0x0A170CE8 == 0) + E2E parity."""
    reset_ram(remote, ctx)
    remote.write_memory(0x0A170CE8, struct.pack("<I", 0))
    remote.write_memory(0x09990EF4, struct.pack("<I", 0x01A02711))
    remote.write_memory(
        0x09990EF8, struct.pack("<3I", 0x01A02712, 0x01A02713, 0x01A02714)
    )
    remote.write_memory(0x0C823000, struct.pack("<I", 0x01A02711))

    cb_files, stale_mtr = _build_sync_cold_boot_files()
    remote.write_memory(0x0C829FD0, stale_mtr)

    cb_log: list[tuple[str, tuple[int, ...]]] = []
    cb_planes: dict[int, int] = {4: 1, 5: 0}
    cb_next_scr: list[int] = [0x01A02711]

    def _cb_xgl_disp(_q: GdbRemote, r: list[int]) -> int:
        cb_planes[r[4]] = r[5]
        cb_log.append(("xgl_disp_layer", (r[4], r[5])))
        return 0

    def _cb_get_next_scr(q: GdbRemote, r: list[int]) -> int:
        q.write_memory(r[4], struct.pack("<3I", cb_next_scr[0], 0xCAFEBABE, 0xDEADBEEF))
        return 1

    def _cb_set_mfd_active(q: GdbRemote, _r: list[int]) -> int:
        q.write_memory(0x09FE5CEC, struct.pack("<I", 1))
        cb_log.append(("set_mfd_active", ()))
        return 0

    cb_stubs: dict[int, ExtraStub] = {
        0x091E2E04: lambda _q, r: (cb_log.append(("stk_open", (r[4], r[5]))), 0)[1],
        0x08A9C370: lambda _q, _r: (cb_log.append(("stk_post_swap", ())), 0)[1],
        0x08A66694: _cb_set_mfd_active,
        0x080B6808: lambda _q, r: cb_planes.get(r[4], 0),
        0x08022308: _cb_xgl_disp,
        0x08AAAB08: _cb_get_next_scr,
        0x091E9170: lambda _q, r: (cb_log.append(("set_nismo", (r[4],))), 0)[1],
        0x091E9134: lambda _q, r: (cb_log.append(("set_lapsw", (r[4],))), 0)[1],
        0x08AAAA18: lambda _q, _r: 0x0C823000,
        0x08A9A618: lambda _q, _r: 0x0C823100,
        0x08A993AC: lambda _q, r: (cb_log.append(("en_widget", (r[4], r[5]))), 0)[1],
        0x091E7E88: lambda _q, r: (cb_log.append(("start_timer", (r[4], r[5]))), 0)[1],
        0x091ED6C0: lambda _q, _r: 0,
        0x091E67C4: lambda _q, r: (cb_log.append(("hint_banner", (r[4],))), 0)[1],
        0x08A9A520: lambda _q, r: (cb_log.append(("inval", (r[4],))), 0)[1],
        0x08AAADA0: lambda _q, r: (cb_log.append(("goto", (r[4], r[5]))), 0)[1],
    }
    for sva in cb_stubs:
        remote.write_memory(sva, b"\x0b\x00\x09\x00")
        remote.insert_breakpoint(sva)

    try:
        cb_hooks = PersistentV6Hooks(cb_files, tick=2222, extra_stubs=cb_stubs)
        seed_registers(remote, pc=STAGE0_INIT_ENTRY)
        run_with_hooks(remote, cb_hooks, "cb4e_init")
        seed_registers(remote, pc=EMBEDDED_CODE_VA)
        run_with_hooks(remote, cb_hooks, "cb4e_autoload")
        heap_4e = _read_u32(remote, 0x0ECCD640)
        assert remote.read_memory(heap_4e + 0x5D80, 1)[0] == 0
        assert _read_u32(remote, MFD_UI_STATE_VA + 0x18) == 0
        assert _read_u32(remote, MFD_MON_STATE_VA + 0x08) == 0

        harness = _SyncBootHarness(cb_hooks, cb_log, cb_planes, cb_next_scr)
        _verify_frame0_open_and_mtrinfo(remote, harness, heap_4e)
        _verify_close_and_post_swap(remote, harness)
        _verify_e2e_can_mfdm_mon_parity(remote, cb_hooks, heap_4e)
    finally:
        for sva in cb_stubs:
            remote.remove_breakpoint(sva)


def run_scenario_error_branches(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    """Scenario 5: Guard & Error branches."""
    reset_ram(remote, ctx)
    g_hooks = PersistentV6Hooks({})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    run_with_hooks(remote, g_hooks, "guard_bad_magic")
    assert not [c for c in g_hooks.calls if c["service"] == "malloc"]

    reset_ram(remote, ctx)
    seed_registers(remote, pc=STAGE0_INIT_ENTRY)
    run_with_hooks(remote, PersistentV6Hooks({}), "err_mfd1_cache_init")
    err1 = PersistentV6Hooks({}, service_results={"cache_sync": [-1]})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, regs = run_with_hooks(remote, err1, "err_mfd1_cache_fail")
    require_registers_preserved(regs, special=False, scenario="err_mfd1_cache_fail")
    assert _read_u32(remote, CONTROL_BASE + 0x08) == 2
    assert _read_u32(remote, CONTROL_BASE + 0x0C) == 0
    retry_hooks = PersistentV6Hooks({})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    run_with_hooks(remote, retry_hooks, "err_no_retry")
    assert not [c for c in retry_hooks.calls if c["service"] == "cache_sync"]

    reset_ram(remote, ctx)
    seed_registers(remote, pc=STAGE0_INIT_ENTRY)
    run_with_hooks(remote, PersistentV6Hooks({}), "err_malloc_init")
    err2 = PersistentV6Hooks({}, service_results={"malloc": [0]})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, regs = run_with_hooks(remote, err2, "err_malloc_fail")
    require_registers_preserved(regs, special=False, scenario="err_malloc_fail")
    assert _read_u32(remote, CONTROL_BASE + 0x0C) == 0

    reset_ram(remote, ctx)
    seed_registers(remote, pc=STAGE0_INIT_ENTRY)
    run_with_hooks(remote, PersistentV6Hooks({}), "err_mfdm_cache_init")
    err3 = PersistentV6Hooks({}, service_results={"cache_sync": [0, -1]})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, regs = run_with_hooks(remote, err3, "err_mfdm_cache_fail")
    require_registers_preserved(regs, special=False, scenario="err_mfdm_cache_fail")
    frees3 = [c for c in err3.calls if c["service"] == "free"]
    assert len(frees3) == 1
    assert frees3[0]["address"] == hex32(MODULE_BASE)
    assert _read_u32(remote, CONTROL_BASE + 0x0C) == 0

    reset_ram(remote, ctx)
    mfdc_va_live = _read_u32(remote, AUTOLOAD_MFDC_VA_LIT_VA)
    remote.write_memory(mfdc_va_live, b"BAD!")
    seed_registers(remote, pc=STAGE0_INIT_ENTRY)
    run_with_hooks(remote, PersistentV6Hooks({}), "err_prepare_init")
    err4 = PersistentV6Hooks({})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, regs = run_with_hooks(remote, err4, "err_prepare_fail")
    require_registers_preserved(regs, special=False, scenario="err_prepare_fail")
    frees4 = [c for c in err4.calls if c["service"] == "free"]
    assert any(c["address"] == hex32(MODULE_BASE) for c in frees4)
    assert _read_u32(remote, CONTROL_BASE + 0x0C) == 0


def _verify_usb_eject_reboot(remote: GdbRemote) -> None:
    assert _read_u32(remote, SRAM_BOOT_MAGIC_LIT_VA) == 0xB5FFFF84
    scratch_sram_boot = 0x0C900660
    scratch_cb = 0x0C900668
    scratch_send = 0x0C900680
    remote.write_memory(SRAM_BOOT_MAGIC_LIT_VA, struct.pack("<I", scratch_sram_boot))
    remote.write_memory(SYS_PWR_TASK_PTR_VA, struct.pack("<I", 0xCAFE1234))
    stub_cb_va = 0x0C900700
    stub_cb = bytes.fromhex("02d11260017002210b000900") + struct.pack("<I", scratch_cb)
    remote.write_memory(stub_cb_va, stub_cb)
    remote.write_memory(REBOOT_CB_PTR_VA, struct.pack("<I", stub_cb_va))
    remote.write_memory(EJECT_BZERO_VA, bytes.fromhex("00e0002401741045fb8b0b000900"))
    stub_osm_send = bytes.fromhex(
        "07d11260017002214111621154850d600311535224110b0000e0090009000900"
    ) + struct.pack("<I", scratch_send)
    remote.write_memory(EJECT_OSM_SEND_VA, stub_osm_send)
    remote.write_memory(STOCK_HDDCHECK_STS_VA, bytes.fromhex("0b00ffe0"))

    for label, entry_va, expect_ret, sys_st, sys_obj, expect_send in (
        ("eject_normal_usb", USB_EJECT_REBOOT_WRAPPER_VA, 42, 1, 5, 0),
        ("eject_mid_loading_usb", USB_EJECT_REBOOT_WRAPPER_VA, 42, 12, 5, 0),
        ("eject_comp_dvd", USB_EJECT_REBOOT_WRAPPER_VA, 42, 14, 6, 0),
        ("eject_comp_usb_state14", USB_EJECT_REBOOT_WRAPPER_VA, 42, 14, 5, 1),
        ("eject_comp_usb_state15", USB_EJECT_REBOOT_WRAPPER_VA, 42, 15, 5, 1),
        (
            "hddcheck_remove_state14",
            USB_HDDCHECK_REMOVE_WRAPPER_VA,
            0xFFFFFFFF,
            14,
            5,
            1,
        ),
    ):
        remote.write_memory(scratch_sram_boot, bytes(4))
        remote.write_memory(scratch_cb, bytes(4))
        remote.write_memory(scratch_send, bytes(20))
        remote.write_memory(0x0A6825E4, struct.pack("<I", sys_st))
        remote.write_memory(0x0A6825EC, struct.pack("<I", sys_obj))
        seed_registers(remote, pc=entry_va, arguments={4: 3})
        _stop, eregs = run_with_hooks(remote, PersistentV6Hooks({}), label)
        require_registers_preserved(eregs, special=False, scenario=label)
        assert eregs[0] == expect_ret
        s_cnt, s_task, s_tmo, s_msg_type, s_msg_tid = struct.unpack(
            "<5I", remote.read_memory(scratch_send, 20)
        )
        assert s_cnt == expect_send
        if expect_send:
            assert _read_u32(remote, scratch_sram_boot) == 0x544F4F42
            assert _read_u32(remote, scratch_cb) == 1
            assert (s_task, s_tmo, s_msg_type, s_msg_tid) == (
                0xCAFE1234,
                5000,
                0x64,
                0xCAFE1234,
            )
            assert _read_u32(remote, 0x0A6825EC) == 0
            seed_registers(remote, pc=USB_EJECT_REBOOT_WRAPPER_VA, arguments={4: 3})
            run_with_hooks(remote, PersistentV6Hooks({}), f"{label}_second_noop")
            assert _read_u32(remote, scratch_send) == 1


def run_scenario_usb_pld_primitives(
    remote: GdbRemote, ctx: QemuBundleContext
) -> dict[str, int]:
    """Scenario 6: Permanent USB PLD dotfile filter, devNo 5/7, chunked read, open, eject reboot."""
    remote.write_memory(STOCK_SYS_LOAD_READ_VA, bytes.fromhex("0b005ae0"))
    path_buf = 0x0C900200
    dotfile_results: dict[str, int] = {}
    for path_str, expected_ret in (
        ("/ZZPROG/X2J/APP/._APP0001", 0),
        ("/ZZPROG/X2J/APP/.DS_Store", 0),
        ("/ZZPROG/X2J/APP/APP0001", 0x5A),
    ):
        remote.write_memory(path_buf, path_str.encode("ascii") + b"\x00")
        seed_registers(
            remote,
            pc=FILTER_DOTFILE_VA,
            arguments={4: 5, 5: path_buf, 6: 0x1C0, 7: 0x100},
        )
        _stop, fregs = run_with_hooks(
            remote, PersistentV6Hooks({}), f"dotfile_{path_str}"
        )
        require_registers_preserved(
            fregs, special=False, scenario=f"dotfile_{path_str}"
        )
        assert fregs[0] == expected_ret
        dotfile_results[path_str] = fregs[0]

    dv_off = ctx.amap.address_to_offset(USB_DEV_VALIDATOR_VA)
    remote.write_memory(
        USB_DEV_VALIDATOR_VA,
        ctx.persistent_app[dv_off : dv_off + len(USB_DEV_VALIDATOR_PATCHED)],
    )
    for dev_no, expected_ret in ((0, 0xFFFFFFFF), (5, 0), (6, 0xFFFFFFFF), (7, 0)):
        seed_registers(remote, pc=USB_DEV_VALIDATOR_VA, arguments={4: dev_no})
        _stop, vregs = run_with_hooks(
            remote, PersistentV6Hooks({}), f"perm_dev_{dev_no}"
        )
        require_registers_preserved(vregs, special=False, scenario=f"perm_dev_{dev_no}")
        assert vregs[0] == expected_ret

    read_state, read_script, read_log = 0x0C900400, 0x0C900420, 0x0C900500
    stub_pld_read = bytes.fromhex(
        "09d1126223630843084312500c3342235113621373132360084011533c300260017222210b000900"
    ) + struct.pack("<I", read_state)
    remote.write_memory(STOCK_PLD_READ_VA, stub_pld_read)

    def _run_perm_read(
        label: str, want: int, script_rets: list[int]
    ) -> tuple[int, list[tuple[int, int, int, int]]]:
        remote.write_memory(read_state, struct.pack("<3I", 0, read_script, read_log))
        remote.write_memory(
            read_script, b"".join(struct.pack("<i", v) for v in script_rets)
        )
        remote.write_memory(read_log, bytes(len(script_rets) * 16 + 16))
        seed_registers(
            remote,
            pc=PLD_READ_CHUNKED_EXACT_VA,
            arguments={4: 5, 5: 0x05010001, 6: 0x0D000000, 7: want},
        )
        _stop, rregs = run_with_hooks(remote, PersistentV6Hooks({}), label)
        require_registers_preserved(rregs, special=False, scenario=label)
        cnt = _read_u32(remote, read_state)
        raw_log = remote.read_memory(read_log, cnt * 16)
        return rregs[0], [
            struct.unpack_from("<4I", raw_log, i * 16) for i in range(cnt)
        ]

    r_ok, c_ok = _run_perm_read(
        "perm_read_short", 0x25000, [0x8000, 0x8000, 0x10000, 0x5000]
    )
    assert r_ok == 0x25000
    assert [c[3] for c in c_ok] == [0x10000, 0x10000, 0x10000, 0x5000]
    r_eof, _ = _run_perm_read("perm_read_eof", 0x200000, [0x4000, 0])
    assert r_eof == 0x4000
    r_err, _ = _run_perm_read("perm_read_err", 0x200000, [-1])
    assert r_err == 0xFFFFFFFF

    remote.write_memory(STOCK_PLD_OPEN_VA, bytes.fromhex("0b0042e0"))
    for label, p_va, p_bytes, expected_open in (
        ("perm_open_null", 0, None, 0xFFFFFFFF),
        ("perm_open_empty", path_buf, b"\x00", 0xFFFFFFFF),
        ("perm_open_valid", path_buf, b"/ZZPROG/X2J/APP/APP0001\x00", 0x42),
    ):
        if p_bytes is not None:
            remote.write_memory(p_va, p_bytes)
        seed_registers(remote, pc=PLD_OPEN_NONEMPTY_VA, arguments={4: 5, 5: p_va, 6: 1})
        _stop, oregs = run_with_hooks(remote, PersistentV6Hooks({}), label)
        require_registers_preserved(oregs, special=False, scenario=label)
        assert oregs[0] == expected_open

    _verify_usb_eject_reboot(remote)
    return dotfile_results


@dataclass
class _MfdGateHarness:
    hooks: PersistentV6Hooks
    events: list[tuple[str, tuple[int, ...]]]
    next_handle: list[int]
    bypassed: bool


def _run_mfd_gate_case(
    remote: GdbRemote,
    h: _MfdGateHarness,
    *,
    label: str,
    vehicle_type: int,
) -> dict[str, Any]:
    cfg_r14 = 0x0C900E00
    remote.write_memory(cfg_r14, struct.pack("<4I", vehicle_type, 0, 0, 0))
    remote.write_memory(0x0CBFED44, struct.pack("<I", 0))
    remote.write_memory(0x0CBFEB08, struct.pack("<I", 0))
    h.next_handle[0] = 0x11110001
    h.events.clear()
    seed_registers(remote, pc=MFD_TASK_GATE_ENTRY_VA)
    remote.write_register(14, cfg_r14)
    _stop, tregs = run_with_hooks(remote, h.hooks, f"mfd_task_gate_{label}")
    assert tregs[14] == cfg_r14
    assert tregs[15] == STACK_TOP
    expect_mfd = h.bypassed or vehicle_type == 0x5245
    created = [args for kind, args in h.events if kind == "create_task"]
    if expect_mfd:
        assert created == [
            (0x093A6B74, 0x33, 0, 0x2710, 0x09200C1C, 0x40),
            (0x093A6B80, 0x40, 0, 0x1F40, 0x09216510, 0x40),
        ], f"Unexpected MFD task creations for {label}: {created}"
        assert _read_u32(remote, 0x0CBFED44) == 0x11110001
        assert _read_u32(remote, 0x0CBFEB08) == 0x11110002
    else:
        assert created == []
        assert _read_u32(remote, 0x0CBFED44) == 0
        assert _read_u32(remote, 0x0CBFEB08) == 0

    h.events.clear()
    seed_registers(remote, pc=MFD_ROOT_INIT_GATE_ENTRY_VA)
    remote.write_register(14, cfg_r14)
    _stop, rregs = run_with_hooks(remote, h.hooks, f"mfd_root_gate_{label}")
    assert rregs[14] == cfg_r14
    assert rregs[15] == STACK_TOP
    kinds = [kind for kind, _ in h.events]
    assert ("hdlmfd_root_init" in kinds) is expect_mfd
    assert "mid_init" in kinds
    assert ("ems_root_init" in kinds) is (vehicle_type != 0x5245)
    return {
        "vehicle_type": f"0x{vehicle_type:04x}",
        "mfd_tasks_created": len(created),
        "hdlmfd_root_init_called": "hdlmfd_root_init" in kinds,
        "ems_root_init_called": "ems_root_init" in kinds,
    }


def run_scenario_mfd_vehicle_type_gates(
    remote: GdbRemote, ctx: QemuBundleContext
) -> dict[str, Any]:
    """Scenario 7: Live QEMU verification of secondary_app_entry 0x5245 MFD gates."""
    task_slice_start, task_slice_end = MFD_TASK_GATE_ENTRY_VA, 0x08212C80
    root_slice_start, root_slice_end = MFD_ROOT_INIT_GATE_ENTRY_VA, 0x082130F0
    task_off = ctx.amap.address_to_offset(task_slice_start)
    root_off = ctx.amap.address_to_offset(root_slice_start)
    remote.write_memory(
        task_slice_start,
        ctx.persistent_app[task_off : task_off + (task_slice_end - task_slice_start)],
    )
    remote.write_memory(
        root_slice_start,
        ctx.persistent_app[root_off : root_off + (root_slice_end - root_slice_start)],
    )
    for exit_va in (MFD_TASK_GATE_EXIT_VA, MFD_ROOT_INIT_GATE_EXIT_VA):
        pad = b"\x09\x00" if (exit_va % 4) != 0 else b""
        trampoline = (
            pad + bytes.fromhex("01d02b4009000900") + struct.pack("<I", RETURN_SENTINEL)
        )
        remote.write_memory(exit_va, trampoline)

    task_branch_off = ctx.amap.address_to_offset(MFD_TASK_GATE_BRANCH_VA)
    root_branch_off = ctx.amap.address_to_offset(MFD_ROOT_INIT_GATE_BRANCH_VA)
    task_bypassed = (
        ctx.persistent_app[task_branch_off : task_branch_off + 2]
        == MFD_TASK_GATE_PATCHED
    )
    root_bypassed = (
        ctx.persistent_app[root_branch_off : root_branch_off + 2]
        == MFD_ROOT_INIT_GATE_PATCHED
    )
    assert task_bypassed == root_bypassed

    events: list[tuple[str, tuple[int, ...]]] = []
    next_handle = [0x11110001]

    def _stub_create_task(q: GdbRemote, r: list[int]) -> int:
        sp = r[15]
        entry_va = _read_u32(q, sp)
        final_arg = _read_u32(q, sp + 24)
        events.append(("create_task", (r[4], r[5], r[6], r[7], entry_va, final_arg)))
        handle = next_handle[0]
        next_handle[0] += 1
        return handle

    gate_stubs: dict[int, ExtraStub] = {
        0x082D47B0: lambda _q, _r: (events.append(("wdt", ())), 0)[1],
        0x082099DC: _stub_create_task,
        0x09200ECC: lambda _q, _r: (events.append(("hdlmfd_root_init", ())), 0)[1],
        0x09269818: lambda _q, _r: (events.append(("mid_init", ())), 0)[1],
        0x0928953C: lambda _q, _r: (events.append(("ems_root_init", ())), 0)[1],
    }
    for sva in gate_stubs:
        remote.write_memory(sva, b"\x0b\x00\x09\x00")
        remote.insert_breakpoint(sva)

    results: dict[str, Any] = {"bypass_enabled": task_bypassed, "cases": {}}
    try:
        harness = _MfdGateHarness(
            hooks=PersistentV6Hooks({}, extra_stubs=gate_stubs),
            events=events,
            next_handle=next_handle,
            bypassed=task_bypassed,
        )
        for label, vehicle_type in (("non_gtr_0x5341", 0x5341), ("gtr_0x5245", 0x5245)):
            results["cases"][label] = _run_mfd_gate_case(
                remote,
                harness,
                label=label,
                vehicle_type=vehicle_type,
            )
    finally:
        for sva in gate_stubs:
            remote.remove_breakpoint(sva)
    return results


def verify_persistent_bundle_in_qemu(
    persistent_app: bytes,
    *,
    config_toml_path: Path = DEFAULT_CUSTOM_TOML,
    qemu_executable: str = "qemu-system-sh4",
) -> dict[str, Any]:
    """Execute the Stage 1 persistent APP.BIN chain in live QEMU SH-4."""
    compiled = compile_mfd_config_toml(config_toml_path)
    ctx = extract_qemu_bundle_context(persistent_app, compiled)

    with QemuProcess(qemu_executable) as (remote, _supported):
        remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
        install_bundle_breakpoints(remote)

        cold = run_scenario_cold_boot(remote, ctx)
        hmi_slots, graph_values = run_scenario_steady_state_can(remote, ctx)
        dial_fmt_results = run_scenario_dial_fmt(remote, ctx)
        run_scenario_stage2_hooks(remote, ctx)
        run_scenario_vcan_init(remote, ctx)
        run_scenario_usb_and_lifo(remote, ctx, cold, config_toml_path)
        run_scenario_sync_cold_boot_e2e(remote, ctx)
        run_scenario_error_branches(remote, ctx)
        dotfile_results = run_scenario_usb_pld_primitives(remote, ctx)
        mfd_gate_results = run_scenario_mfd_vehicle_type_gates(remote, ctx)

    return {
        "cold_boot_no_usb": {
            "active_base": hex32(cold.active_base),
            "active_event": hex32(cold.active_event),
            "active_callback": hex32(cold.active_cb),
            "active_generation": cold.active_gen,
            "registered_can_ids": [f"0x{x:03x}" for x in cold.reg_ids],
            "usb_file_open_calls": 0,
            "ram_cursor_cleared": True,
            "custom_strings_bound": len(compiled.str_binds),
            "ram_patches_applied": len(compiled.ram_patches),
        },
        "hmi_slots_decoded": {
            str(k): {"route_state": v[0], "value": v[1]} for k, v in hmi_slots.items()
        },
        "graph_slots_decoded": {str(k): v for k, v in graph_values.items()},
        "dial_digital_fmt_hook": dial_fmt_results,
        "mfd_vehicle_type_gates": mfd_gate_results,
        "usb_mfdc_hot_reload_verified": True,
        "usb_pld_auto_trigger_verified": True,
        "usb_pld_dotfile_filter": dotfile_results,
        "error_branches_verified": [
            "guard_bad_magic",
            "err_mfd1_cache_fail_single_shot",
            "err_malloc_fail",
            "err_mfdm_cache_fail_frees_buf",
            "err_prepare_fail_frees_buf",
        ],
    }

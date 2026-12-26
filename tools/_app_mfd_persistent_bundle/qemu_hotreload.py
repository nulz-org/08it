"""QEMU SH-4 Scenario 4: USB hot-reload, C3 Bank preservation, 3-layer touch/sw, and LIFO deactivate."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

from tools._app_mfd_persistent_bundle.constants import (
    EMBEDDED_CODE_VA,
    ROOT,
    USB_PLD_AUTO_WRAPPER_VA,
)
from tools._app_mfd_persistent_bundle.hooks import ExtraStub, PersistentV6Hooks
from tools.app_carplay_streamer import (
    CARPLAY_STATE_VA,
    CARPLAY_VA,
)
from tools.app_carplay_streamer import (
    ENTRY_SW_HOOK as CARPLAY_ENTRY_SW_HOOK,
)
from tools.app_carplay_streamer import (
    ENTRY_TOUCH_HOOK as CARPLAY_ENTRY_TOUCH_HOOK,
)
from tools.app_image import hex32
from tools.app_mfd_ecu_control import (
    ECU_CTRL_CODE_MAX_SIZE,
    ECU_CTRL_STATE_VA,
    ECU_CTRL_VA,
)
from tools.app_mfd_monitor import (
    MFD_MON_CODE_MAX_SIZE,
    MFD_MON_STATE_VA,
    MFD_MON_VA,
)
from tools.app_mfd_phase_c import (
    PHASE_C_CODE_MAX_SIZE,
    PHASE_C_STATE_VA,
    PHASE_C_VA,
)
from tools.app_mfd_ui import (
    MFD_UI_CODE_MAX_SIZE,
    MFD_UI_STATE_VA,
    MFD_UI_VA,
)
from tools.app_mfd_v6_config_module import V6_CONFIG_USB_PATH, V6_RT_BASE_VA
from tools.mfd_config import UI_STRING_TABLE_VA, compile_mfd_config_toml
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)

if TYPE_CHECKING:
    from pathlib import Path

    from tools._app_mfd_persistent_bundle.qemu_boot import ColdBootState
    from tools._app_mfd_persistent_bundle.qemu_harness import QemuBundleContext
    from tools.qemu_sh4_execution import GdbRemote

_SCRATCH_SO = 0x0C900600
_SCRATCH_TR = 0x0C900610
_BANK1_SENTINEL = (45, 0, 0, 50, 0, 0, 44)
_BANK2_SENTINEL = (2, 0, 0, 8, 0, 0, 12)


def _read_u32(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<I", remote.read_memory(va, 4))[0])


def _read_u16(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<H", remote.read_memory(va, 2))[0])


def _setup_usb_pld_stubs(remote: GdbRemote) -> None:
    stub_so = bytes.fromhex("02d101e0022141110b0000e0") + struct.pack("<I", _SCRATCH_SO)
    stub_tr = bytes.fromhex("03d101e002214111521163110b0000e0") + struct.pack(
        "<I", _SCRATCH_TR
    )
    remote.write_memory(0x082D1D94, stub_so)
    remote.write_memory(0x082D1F74, stub_tr)
    remote.write_memory(0x082E2472, struct.pack("<H", 0xE903))
    remote.write_memory(0x0A6825E4, struct.pack("<I", 1))
    iom_tbl = bytearray(10 * 100)
    for idx, dev_no in enumerate((1, 2, 3, 4, 6, 7)):
        struct.pack_into("<I", iom_tbl, idx * 100, dev_no)
        for w in range(1, 25):
            struct.pack_into("<I", iom_tbl, idx * 100 + w * 4, (dev_no << 24) | (w * 4))
    remote.write_memory(0x0D2F6D78, bytes(iom_tbl))


def _run_usb_empty_and_guard(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    # Case 4a: regular USB stick (no APP0001, no MFDC) -> no PLD trigger, reload_count stays 1
    remote.write_memory(_SCRATCH_SO, bytes(0x20))
    seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
    _stop, u0regs = run_with_hooks(remote, PersistentV6Hooks({}), "auto_pld_empty_usb")
    require_registers_preserved(u0regs, special=False, scenario="auto_pld_empty_usb")
    assert _read_u32(remote, _SCRATCH_SO) == 0
    assert _read_u32(remote, V6_RT_BASE_VA + 0x0C) == 1

    # Case 4a2: USB hot-reload guard when pending_base != 0
    remote.write_memory(CONTROL_BASE + 0x1C, struct.pack("<I", 0x0F200000))
    seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
    run_with_hooks(
        remote,
        PersistentV6Hooks({V6_CONFIG_USB_PATH: ctx.compiled.binary}),
        "auto_mfdc_blocked_by_pending_mfdm",
    )
    assert _read_u32(remote, V6_RT_BASE_VA + 0x04) == 0
    remote.write_memory(CONTROL_BASE + 0x1C, struct.pack("<I", 0))


def _verify_warm_hot_reload_state(
    remote: GdbRemote,
    heap_va_pre: int,
    def_ptr: int,
    string_map: dict[int, bytes],
) -> None:
    found_hot_title = False
    for sid, expected_bytes in string_map.items():
        if expected_bytes == b"HOT-RELOAD":
            ptr = _read_u32(remote, UI_STRING_TABLE_VA + sid * 4)
            assert remote.read_memory(ptr, len(expected_bytes) + 1) == b"HOT-RELOAD\x00"
            found_hot_title = True
    assert found_hot_title, "HOT-RELOAD custom string not bound after USB hot-swap"

    dt_ptrs = struct.unpack("<11I", remote.read_memory(heap_va_pre + 0x5EE0, 44))
    for p_idx, dt_p in enumerate(dt_ptrs):
        assert dt_p != 0, f"NULL default_title_ptrs[{p_idx}]"
        assert not (def_ptr <= dt_p < def_ptr + 0x4000), (
            f"UAF in default_title_ptrs[{p_idx}]={hex32(dt_p)} inside old_cfg {hex32(def_ptr)}!"
        )
    p1_title_sid = _read_u16(remote, heap_va_pre + 0x45A0 + 17 * 2)
    p1_title_ptr = _read_u32(remote, UI_STRING_TABLE_VA + p1_title_sid * 4)
    assert remote.read_memory(p1_title_ptr, 11) == b"BANK 2 - 1\x00", (
        f"Bank 2 Page 1 title lost after warm=1: {remote.read_memory(p1_title_ptr, 16)!r}"
    )
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x10) == 1, (
        "C3: active_bank clobbered by warm hot-reload!"
    )
    assert _read_u32(remote, heap_va_pre + 0x4560 + 0x30) == 1, (
        "C3: ext_active_bank clobbered!"
    )
    assert (
        struct.unpack("<7I", remote.read_memory(0x0C821DFC, 28)) == _BANK2_SENTINEL
    ), "C3: Bank 2 live RAM overwritten by warm hot-reload!"
    assert remote.read_memory(heap_va_pre + 0x5D70, 1)[0] == 0, (
        "C3: Bank 2 1+2 layout_kind clobbered by warm hot-reload!"
    )
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x04) == 1
    assert _read_u32(remote, PHASE_C_STATE_VA + 0x00) == 1
    assert _read_u32(remote, ECU_CTRL_STATE_VA + 0x04) == 1
    assert _read_u32(remote, MFD_MON_STATE_VA + 0x04) == 1
    assert MFD_UI_VA <= _read_u32(remote, 0x09A815BC) < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
    assert (
        PHASE_C_VA <= _read_u32(remote, 0x09F0CCD8) < PHASE_C_VA + PHASE_C_CODE_MAX_SIZE
    )
    assert _read_u32(remote, 0x08338C30) == CARPLAY_VA + CARPLAY_ENTRY_TOUCH_HOOK
    assert _read_u32(remote, 0x0914C664) == CARPLAY_VA + CARPLAY_ENTRY_SW_HOOK
    assert (
        ECU_CTRL_VA
        <= _read_u32(remote, CARPLAY_STATE_VA + 0x68)
        < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
    )
    assert (
        ECU_CTRL_VA
        <= _read_u32(remote, CARPLAY_STATE_VA + 0x6C)
        < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
    )
    assert (
        MFD_MON_VA <= _read_u32(remote, 0x09990D44) < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE
    )


def _run_warm_hot_reload_and_deferred_free(
    remote: GdbRemote, config_toml_path: Path
) -> None:
    alt_toml = (
        config_toml_path.read_text(encoding="utf-8")
        .replace(
            'catalog = "signals-catalog.toml"',
            f'catalog = "{(config_toml_path.parent / "signals-catalog.toml").resolve()}"',
        )
        .replace('title = "OIL TEMP"', 'title = "HOT-RELOAD"')
    )
    tmp_alt_path = ROOT / "work" / ".tmp-stage1-hotreload.toml"
    tmp_alt_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp_alt_path.write_text(alt_toml, encoding="utf-8")
        alt_compiled = compile_mfd_config_toml(tmp_alt_path)
    finally:
        tmp_alt_path.unlink(missing_ok=True)

    remote.write_memory(_SCRATCH_SO, bytes(0x20))
    seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
    _stop, uhregs = run_with_hooks(
        remote,
        PersistentV6Hooks(
            {V6_CONFIG_USB_PATH: alt_compiled.binary}, heap_start=0x0F110000
        ),
        "auto_mfdc_usb_hot_reload",
    )
    require_registers_preserved(
        uhregs, special=False, scenario="auto_mfdc_usb_hot_reload"
    )
    assert _read_u32(remote, _SCRATCH_SO) == 0
    assert _read_u32(remote, V6_RT_BASE_VA + 0x04) != 0, (
        "USB hot-reload did not stage pending_hot_cfg!"
    )

    heap_va_pre = _read_u32(remote, 0x0ECCD640)
    remote.write_memory(0x0A009D00, struct.pack("<7I", *_BANK1_SENTINEL))
    remote.write_memory(0x0A009F80, struct.pack("<7I", *_BANK2_SENTINEL))
    remote.write_memory(0x0C821DFC, struct.pack("<7I", *_BANK2_SENTINEL))
    remote.write_memory(heap_va_pre + 0x5D70, bytes([0]))
    remote.write_memory(MFD_UI_STATE_VA + 0x10, struct.pack("<II", 1, 1))
    remote.write_memory(heap_va_pre + 0x4560 + 0x30, struct.pack("<I", 1))

    cp_fb0_before_warm = _read_u32(remote, CARPLAY_STATE_VA + 0x10)
    cp_tid_before_warm = _read_u32(remote, CARPLAY_STATE_VA + 0x58)
    sw_hooks = PersistentV6Hooks({}, tick=1040)
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, swregs = run_with_hooks(remote, sw_hooks, "worker_hot_swap")
    require_registers_preserved(swregs, special=False, scenario="worker_hot_swap")

    assert not [
        c
        for c in sw_hooks.calls
        if c["service"] in ("usbClassDrvUninstall", "usbClassDrvInstall", "taskSpawn")
    ], "CARPLAY must NOT tear down USB/CP08_RX during warm=1 hot-reload!"
    assert _read_u32(remote, CARPLAY_STATE_VA + 0x10) == cp_fb0_before_warm
    assert _read_u32(remote, CARPLAY_STATE_VA + 0x58) == cp_tid_before_warm
    reload_count = _read_u32(remote, V6_RT_BASE_VA + 0x0C)
    assert reload_count == 2, f"expected reload_count == 2, got {reload_count}"
    assert not [c for c in sw_hooks.calls if c["service"] == "free"], (
        "old_cfg freed without grace period!"
    )
    def_ptr = _read_u32(remote, 0x0ECCDAF0)
    assert def_ptr != 0, "deferred_free_ptr was not scheduled!"

    _verify_warm_hot_reload_state(remote, heap_va_pre, def_ptr, alt_compiled.string_map)

    # After 1s grace period (tick 1040 + 100 = 1140), worker releases old_cfg cleanly
    def_hooks = PersistentV6Hooks({}, tick=1145)
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    run_with_hooks(remote, def_hooks, "worker_deferred_free")
    assert _read_u32(remote, 0x0ECCDAF0) == 0
    def_frees = [c for c in def_hooks.calls if c["service"] == "free"]
    assert len(def_frees) == 1
    assert def_frees[0]["address"] == hex32(def_ptr)


def _run_usb_pld_auto_with_app(remote: GdbRemote) -> None:
    remote.write_memory(_SCRATCH_SO, bytes(0x20))
    seed_registers(remote, pc=USB_PLD_AUTO_WRAPPER_VA, arguments={4: 3})
    _stop, u1regs = run_with_hooks(
        remote,
        PersistentV6Hooks({"/x/ZZPROG/X2J/APP/APP0001": b"FAKE_APP"}),
        "auto_pld_with_app",
    )
    require_registers_preserved(u1regs, special=False, scenario="auto_pld_with_app")
    assert struct.unpack("<2I", remote.read_memory(_SCRATCH_SO, 8)) == (1, 5)
    assert struct.unpack("<4I", remote.read_memory(_SCRATCH_TR, 16)) == (1, 0, 2, 3)
    slot6 = struct.unpack("<25I", remote.read_memory(0x0D2F6D78 + 600, 100))
    assert slot6[0] == 5
    assert slot6[1] == ((7 << 24) | 4)


def _run_3layer_touch_sw_chain(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    remote.write_memory(MFD_UI_STATE_VA + 0x08, struct.pack("<II", 1, 0))
    remote.write_memory(0x0C823000, struct.pack("<I", 0x01A02711))
    remote.insert_breakpoint(0x08AAAA18)
    remote.write_memory(0x08AAAA18, b"\x09\x00\x09\x00")
    cp_chain_stubs: dict[int, ExtraStub] = {0x08AAAA18: lambda _q, _r: 0x0C823000}

    # Hidden: touch chains CARPLAY -> ECU_CTRL -> MFD_UI compact header bank button
    ch_hooks = PersistentV6Hooks({}, tick=1146, extra_stubs=cp_chain_stubs)
    seed_registers(
        remote,
        pc=CARPLAY_VA + CARPLAY_ENTRY_TOUCH_HOOK,
        arguments={4: 0, 5: 590, 6: 450},
    )
    _stop, t0regs = run_with_hooks(remote, ch_hooks, "chain_touch_carplay_hidden")
    require_registers_preserved(
        t0regs, special=False, scenario="chain_touch_carplay_hidden"
    )
    assert t0regs[0] == 0
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x0C) == 3, (
        "Touch did not chain CARPLAY -> ECU_CTRL -> MFD_UI when CarPlay hidden!"
    )

    # Hidden: volume encoder chains all the way to stock 0x0914C684
    raw_sw_vol = 0x0C621000
    vol_buf = bytearray(0x24)
    struct.pack_into("<H", vol_buf, 0x0A, 0x4A39)
    struct.pack_into("<I", vol_buf, 0x0C, 0x01040001)
    struct.pack_into("<i", vol_buf, 0x14, 1)
    struct.pack_into("<I", vol_buf, 0x18, 1)
    remote.write_memory(raw_sw_vol, bytes(vol_buf))
    ch_sw0 = PersistentV6Hooks({}, tick=1147, extra_stubs=cp_chain_stubs)
    seed_registers(
        remote,
        pc=CARPLAY_VA + CARPLAY_ENTRY_SW_HOOK,
        arguments={4: raw_sw_vol, 5: raw_sw_vol + 0x40},
    )
    _stop, s0regs = run_with_hooks(remote, ch_sw0, "chain_sw_vol_carplay_hidden")
    assert s0regs[0] == 0x22220002

    # Enable CarPlay -> touch consumed by CarPlay, NOT MFD_UI!
    remote.write_memory(MFD_UI_STATE_VA + 0x0C, struct.pack("<I", 0))
    remote.write_memory(CARPLAY_STATE_VA + 0x40, struct.pack("<I", 1))
    ch_vis = PersistentV6Hooks({}, tick=1148, extra_stubs=cp_chain_stubs)
    seed_registers(remote, pc=ctx.carplay_hdr["ctrl_va"], arguments={4: 2, 5: 1, 6: 0})
    _stop, vregs = run_with_hooks(remote, ch_vis, "carplay_ctrl_show")
    assert vregs[0] == 0
    vis_pcs = {c["pc"] for c in ch_vis.calls if c["service"] == "du_dsp_op"}
    assert {
        "0x080b6808",
        "0x080b72c0",
        "0x080b72e0",
        "0x080b735c",
        "0x080223ac",
        "0x08022308",
    } <= vis_pcs
    tx_head_before = _read_u32(remote, CARPLAY_STATE_VA + 0x38)
    ch_t1 = PersistentV6Hooks({}, tick=1149, extra_stubs=cp_chain_stubs)
    seed_registers(
        remote,
        pc=CARPLAY_VA + CARPLAY_ENTRY_TOUCH_HOOK,
        arguments={4: 0, 5: 590, 6: 450},
    )
    _stop, t1regs = run_with_hooks(remote, ch_t1, "chain_touch_carplay_visible")
    assert t1regs[0] == 0
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x0C) == 0, (
        "Touch leaked into MFD_UI while CarPlay overlay was visible!"
    )
    assert _read_u32(remote, CARPLAY_STATE_VA + 0x38) == ((tx_head_before + 1) & 15)

    # Volume encoder STILL chains through CARPLAY -> ECU_CTRL -> MFD_UI -> stock while visible!
    ch_sw1 = PersistentV6Hooks({}, tick=1149, extra_stubs=cp_chain_stubs)
    seed_registers(
        remote,
        pc=CARPLAY_VA + CARPLAY_ENTRY_SW_HOOK,
        arguments={4: raw_sw_vol, 5: raw_sw_vol + 0x40},
    )
    _stop, s1regs = run_with_hooks(remote, ch_sw1, "chain_sw_vol_carplay_visible")
    assert s1regs[0] == 0x22220002

    # Hide CarPlay & disconnect USB before strict 6-module LIFO DEACTIVATE
    ch_hide = PersistentV6Hooks({}, tick=1149, extra_stubs=cp_chain_stubs)
    seed_registers(remote, pc=ctx.carplay_hdr["ctrl_va"], arguments={4: 2, 5: 0, 6: 0})
    run_with_hooks(remote, ch_hide, "carplay_ctrl_hide")
    remote.write_memory(CARPLAY_STATE_VA + 0x40, struct.pack("<I", 0))
    remote.write_memory(MFD_UI_STATE_VA + 0x08, struct.pack("<I", 0))


def _run_6module_lifo_deactivate(remote: GdbRemote, cold: ColdBootState) -> None:
    deact_hooks = PersistentV6Hooks({}, tick=1150)
    seed_registers(
        remote,
        pc=cold.active_event,
        arguments={4: 3, 5: cold.active_base, 6: CONTROL_BASE + 0x50},
    )
    _stop, dregs_lf = run_with_hooks(remote, deact_hooks, "lifo_6module_deactivate")
    require_registers_preserved(
        dregs_lf, special=False, scenario="lifo_6module_deactivate"
    )
    assert [c for c in deact_hooks.calls if c["service"] == "usbClassDrvUninstall"], (
        "CARPLAY did not uninstall USB driver!"
    )
    assert len([c for c in deact_hooks.calls if c["service"] == "free"]) >= 3, (
        "CARPLAY did not free fb0/fb1/rx_buf!"
    )
    assert _read_u32(remote, CARPLAY_VA + 0x68) == 0, (
        "CARPLAY ctx_ptr_slot not cleared!"
    )
    assert _read_u32(remote, MFD_MON_STATE_VA + 0x04) == 0, "MFD_MON still installed!"
    assert _read_u32(remote, ECU_CTRL_STATE_VA + 0x04) == 0, "ECU_CTRL still installed!"
    assert _read_u32(remote, PHASE_C_STATE_VA + 0x00) == 0, "MFD_LOG still installed!"
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x04) == 0, "MFD_UI still installed!"
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x10) == 0, (
        "active_bank not restored to 0!"
    )
    assert (
        struct.unpack("<7I", remote.read_memory(0x0C821DFC, 28)) == _BANK1_SENTINEL
    ), "Bank 1 live RAM not restored on DEACTIVATE!"
    for va, orig_val in cold.stock_lifo_hooks.items():
        got_val = _read_u32(remote, va)
        assert got_val == orig_val, (
            f"LIFO DEACTIVATE hook leak at {hex32(va)}: got {hex32(got_val)}, expected stock {hex32(orig_val)}"
        )
    assert _read_u16(remote, 0x091F59E4) == 0x751F, "0x091F59E4 not restored!"
    assert _read_u16(remote, 0x091F59F6) == 0xE124, "0x091F59F6 not restored!"
    assert _read_u16(remote, 0x091F5A26) == 0x008C, "0x091F5A26 not restored!"
    assert _read_u16(remote, 0x0A170CE4) == 33, "base_period_ms not restored to 33!"


def run_scenario_usb_and_lifo(
    remote: GdbRemote,
    ctx: QemuBundleContext,
    cold: ColdBootState,
    config_toml_path: Path,
) -> None:
    """Run Scenario 4 (4a, 4a2, 4b + C3 warm reload, 4c, 4c2, 4d LIFO deactivate)."""
    _setup_usb_pld_stubs(remote)
    _run_usb_empty_and_guard(remote, ctx)
    _run_warm_hot_reload_and_deferred_free(remote, config_toml_path)
    _run_usb_pld_auto_with_app(remote)
    _run_3layer_touch_sw_chain(remote, ctx)
    _run_6module_lifo_deactivate(remote, cold)

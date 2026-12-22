"""QEMU SH-4 Scenarios 1-3c: cold boot, CAN RX, dial_fmt, Stage 2 hooks, and VcanInit."""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import TYPE_CHECKING

from tools._app_mfd_persistent_bundle.constants import (
    DIAL_DIGITAL_FMT_HOOK_VA,
    DIAL_L0_GUARD_HOOK_VA,
    DIAL_PCT_D_STR_VA,
    DIAL_STARS_STR_VA,
    EMBEDDED_CODE_VA,
    EMBEDDED_MFDM_SIZE,
    RETRIEVE_METRIC_HOOK_VA,
    STAGE2_EXT_INPUT_PTR_VA,
    STOCK_DIAL_L0_DRAW_VA,
    VCAN_INIT_REG_HELPER_VA,
    VCAN_INIT_VA,
)
from tools._app_mfd_persistent_bundle.hooks import PersistentV6Hooks
from tools._app_mfd_persistent_bundle.qemu_harness import (
    LIFO_HOOK_VAS,
    QemuBundleContext,
    reset_ram,
)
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
from tools.app_mfd_v6_config_module import V6_DIAL_FMT_VA
from tools.mfd_config import (
    DIAL_FMT_DEC1,
    DIAL_FMT_DEC2,
    DIAL_FMT_INT,
    DIAL_FMT_MAP,
    DIAL_FMT_NONE,
    DIAL_FMT_SIGNED_INT,
    DIAL_FMT_STOCK_DEFAULT,
    FLAG_STRIP_FUEL_ECO,
    UI_STRING_TABLE_VA,
    evaluate_descriptor_fixed_point,
)
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    MODULE_BASE,
    PROTECTED_GENERAL,
    STACK_TOP,
    STAGE0_INIT_ENTRY,
    STAGE1_CALLBACK,
    STAGE1_ENTRY,
    QemuExecutionError,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)

if TYPE_CHECKING:
    from tools.qemu_sh4_execution import GdbRemote


@dataclass(frozen=True)
class ColdBootState:
    active_base: int
    active_event: int
    active_cb: int
    active_gen: int
    reg_ids: list[int]
    stock_lifo_hooks: dict[int, int]


def _read_u32(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<I", remote.read_memory(va, 4))[0])


def _read_u16(remote: GdbRemote, va: int) -> int:
    return int(struct.unpack("<H", remote.read_memory(va, 2))[0])


def _verify_cold_boot_file_probes(cold_hooks: PersistentV6Hooks) -> None:
    usb_opens = [
        c
        for c in cold_hooks.calls
        if c["service"] == "open" and str(c.get("path", "")).startswith("/x/")
    ]
    if usb_opens:
        raise QemuExecutionError(f"cold_boot unexpectedly called USB open: {usb_opens}")
    hdd_cfg_opens = [
        c
        for c in cold_hooks.calls
        if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDCFG.bin"
    ]
    if len(hdd_cfg_opens) != 1:
        raise QemuExecutionError(
            f"cold_boot did not probe HDD MFDCFG.bin once: {hdd_cfg_opens}"
        )
    hdd_lay_a = [
        c
        for c in cold_hooks.calls
        if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDLAY.A"
    ]
    hdd_lay_b = [
        c
        for c in cold_hooks.calls
        if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDLAY.B"
    ]
    hdd_lay_opens = [
        c
        for c in cold_hooks.calls
        if c["service"] == "open" and c.get("path") == "/dev4/USER/MFD/MTR/MFDLAY.dat"
    ]
    if len(hdd_lay_a) != 1 or len(hdd_lay_b) != 1 or len(hdd_lay_opens) != 1:
        raise QemuExecutionError(
            f"cold_boot did not probe atomic A/B MFDLAY.A/.B + MFDLAY.dat fallback: "
            f"a={hdd_lay_a}, b={hdd_lay_b}, dat={hdd_lay_opens}"
        )


def _verify_mfd_ui_and_plugin_states(
    remote: GdbRemote, cold_hooks: PersistentV6Hooks, active_base: int
) -> None:
    assert _read_u32(remote, MFD_UI_STATE_VA + 0x04) == 1, "MFD_UI did not auto-install"
    assert _read_u32(remote, PHASE_C_STATE_VA + 0x00) == 1, (
        "MFD_LOG did not auto-install"
    )
    assert _read_u32(remote, ECU_CTRL_STATE_VA + 0x04) == 1, (
        "ECU_CTRL did not auto-install"
    )
    assert _read_u32(remote, MFD_MON_STATE_VA + 0x04) == 1, (
        "MFD_MON did not auto-install"
    )
    assert _read_u32(remote, CARPLAY_STATE_VA + 0x00) == 0x38305043, (
        "CARPLAY did not auto-install"
    )
    assert _read_u32(remote, CARPLAY_STATE_VA + 0x58) == 0x70001234, (
        "CARPLAY CP08_RX not spawned"
    )
    cp_usb_inst = [c for c in cold_hooks.calls if c["service"] == "usbClassDrvInstall"]
    assert len(cp_usb_inst) == 1
    assert (cp_usb_inst[0]["vid"], cp_usb_inst[0]["pid"]) == (0x1209, 0x0817)

    # Verify MFD_UI hooks: Header Bar, Settings->Other (8, HELP 0x098F1318 untouched!), Picker Sel/Back -> MFDM
    assert _read_u32(remote, 0x098F1318) == 0x08B034F0, (
        "Settings HELP 0x098F1318 MUST stay untouched!"
    )
    for ui_hva in (
        0x09A815BC,
        0x09EFD1F0,
        0x08AE4B48,
        0x09EFD544,
        0x091E8138,
        0x098F1294,
        0x098F12A0,
        0x098F12AC,
        0x098F12B8,
        0x098F12C4,
        0x098F12E8,
        0x098F1300,
        0x098F1330,
        0x09EFD9F4,
        0x09EFDA18,
        0x09EFDA30,
        0x09EFDA48,
    ):
        uhv = _read_u32(remote, ui_hva)
        assert MFD_UI_VA <= uhv < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
            f"MFD_UI hook {hex32(ui_hva)} -> {hex32(uhv)} outside MFD_UI"
        )
    # 2-layer Screen OPEN chain: 0x09EFD1D8 -> MFD_MON -> MFD_UI -> stock 0x091E2E04
    mo_hv = _read_u32(remote, 0x09EFD1D8)
    assert MFD_MON_VA <= mo_hv < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE, (
        f"Screen OPEN 0x09EFD1D8 -> {hex32(mo_hv)} not in MFD_MON"
    )
    mo_ui_chain = _read_u32(remote, MFD_MON_STATE_VA + 0x74)
    assert MFD_UI_VA <= mo_ui_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
        f"MFD_MON saved_open_hook -> {hex32(mo_ui_chain)} not in MFD_UI"
    )
    for ui_sav_idx in (4, 5, 6, 7):
        chained = _read_u32(remote, MFD_UI_STATE_VA + 0x60 + ui_sav_idx * 4)
        assert active_base <= chained < active_base + EMBEDDED_MFDM_SIZE, (
            f"MFD_UI saved_hooks[{ui_sav_idx}] -> {hex32(chained)} outside MFDM"
        )


def _verify_hook_chains_and_3bank(remote: GdbRemote, active_base: int) -> None:
    # 4-layer L0/L1/L2 chain: MFD_MON -> ECU_CTRL -> MFDM
    for hook_va, sav_idx in ((0x09990D3C, 0), (0x09990D40, 1), (0x09990D44, 2)):
        hv = _read_u32(remote, hook_va)
        assert MFD_MON_VA <= hv < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE, (
            f"L-hook {hex32(hook_va)} -> {hex32(hv)} not in MFD_MON"
        )
        mon_chain = _read_u32(remote, MFD_MON_STATE_VA + 0x40 + sav_idx * 4)
        assert ECU_CTRL_VA <= mon_chain < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE, (
            f"MFD_MON saved_hooks[{sav_idx}] -> {hex32(mon_chain)} not in ECU_CTRL"
        )
        chained = _read_u32(remote, ECU_CTRL_STATE_VA + 0x170 + sav_idx * 4)
        assert active_base <= chained < active_base + EMBEDDED_MFDM_SIZE

    # 4-layer main_msg chain: 0x09EFD424 -> MFD_MON -> ECU_CTRL -> MFD_UI -> stock
    mm_hv = _read_u32(remote, 0x09EFD424)
    assert MFD_MON_VA <= mm_hv < MFD_MON_VA + MFD_MON_CODE_MAX_SIZE
    mm_mon_chain = _read_u32(remote, MFD_MON_STATE_VA + 0x40 + 3 * 4)
    assert ECU_CTRL_VA <= mm_mon_chain < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
    mm_ec_chain = _read_u32(remote, ECU_CTRL_STATE_VA + 0x170 + 4 * 4)
    assert MFD_UI_VA <= mm_ec_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE

    # ECU_CTRL close hook -> MFD_UI, and 3-layer touch/sw chain: CARPLAY -> ECU_CTRL -> MFD_UI -> stock
    ec_close_hv = _read_u32(remote, 0x09EFD1FC)
    assert ECU_CTRL_VA <= ec_close_hv < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
    ec_close_chain = _read_u32(remote, ECU_CTRL_STATE_VA + 0x170 + 5 * 4)
    assert MFD_UI_VA <= ec_close_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
    for hook_va, cp_exp_off, cp_orig_off, ec_sav_idx, ui_sav_idx, stock_va in (
        (0x08338C30, CARPLAY_ENTRY_TOUCH_HOOK, 0x68, 6, 8, 0x08338134),
        (0x0914C664, CARPLAY_ENTRY_SW_HOOK, 0x6C, 7, 9, 0x0914C684),
    ):
        hv = _read_u32(remote, hook_va)
        assert hv == CARPLAY_VA + cp_exp_off, (
            f"Hook {hex32(hook_va)} -> {hex32(hv)}, expected CARPLAY {hex32(CARPLAY_VA + cp_exp_off)}"
        )
        cp_chain = _read_u32(remote, CARPLAY_STATE_VA + cp_orig_off)
        assert ECU_CTRL_VA <= cp_chain < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE, (
            f"CARPLAY orig hook ({hex32(hook_va)}) -> {hex32(cp_chain)} not chained to ECU_CTRL!"
        )
        ec_chain = _read_u32(remote, ECU_CTRL_STATE_VA + 0x170 + ec_sav_idx * 4)
        assert MFD_UI_VA <= ec_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
            f"ECU_CTRL saved_hooks[{ec_sav_idx}] ({hex32(hook_va)}) -> {hex32(ec_chain)} not chained to MFD_UI!"
        )
        ui_chain = _read_u32(remote, MFD_UI_STATE_VA + 0x60 + ui_sav_idx * 4)
        assert ui_chain == stock_va, (
            f"MFD_UI saved_hooks[{ui_sav_idx}] ({hex32(hook_va)}) -> {hex32(ui_chain)} != stock {hex32(stock_va)}"
        )

    # sopen 3-layer chain: 0x09EFD214 -> ECU_CTRL -> MFD_UI -> MFDM -> stock
    sopen_hv = _read_u32(remote, 0x09EFD214)
    sopen_ec_chain = _read_u32(remote, ECU_CTRL_STATE_VA + 0x170 + 3 * 4)
    sopen_ui_chain = _read_u32(remote, MFD_UI_STATE_VA + 0x60 + 1 * 4)
    assert ECU_CTRL_VA <= sopen_hv < ECU_CTRL_VA + ECU_CTRL_CODE_MAX_SIZE
    assert MFD_UI_VA <= sopen_ec_chain < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE
    assert active_base <= sopen_ui_chain < active_base + EMBEDDED_MFDM_SIZE

    # pb_state extension callbacks & 3-Bank cold-init state
    heap_va_live = _read_u32(remote, 0x0ECCD640)
    ext_sv, ext_po, ext_pf, ext_ab = struct.unpack(
        "<4I", remote.read_memory(heap_va_live + 0x4560 + 0x24, 16)
    )
    assert MFD_UI_VA <= ext_sv < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
        f"ext_save_cb {hex32(ext_sv)} outside MFD_UI"
    )
    assert MFD_UI_VA <= ext_po < MFD_UI_VA + MFD_UI_CODE_MAX_SIZE, (
        f"ext_pkr_open_cb {hex32(ext_po)} outside MFD_UI"
    )
    assert active_base <= ext_pf < active_base + EMBEDDED_MFDM_SIZE, (
        f"ext_pkr_params_fn {hex32(ext_pf)} outside MFDM"
    )
    assert ext_ab == 0, f"ext_active_bank {ext_ab} != 0"

    act_bank, b0_seeded, boot_done, bank_cnt = struct.unpack(
        "<4I", remote.read_memory(MFD_UI_STATE_VA + 0x10, 16)
    )
    assert (act_bank, b0_seeded, boot_done, bank_cnt) == (0, 0, 0, 3), (
        f"3-Bank cold-init state mismatch: {(act_bank, b0_seeded, boot_done, bank_cnt)}"
    )
    assert struct.unpack("<7I", remote.read_memory(0x0A009F80, 28)) == (
        0,
        1,
        1,
        1,
        1,
        1,
        1,
    )
    assert struct.unpack("<7I", remote.read_memory(0x0A00A200, 28)) == (
        0,
        1,
        1,
        1,
        1,
        1,
        1,
    )
    for clrt_va in (
        0x091E3250,
        0x091E36C8,
        0x091E3732,
        0x091E3848,
        0x091E42BE,
        0x091E42D0,
    ):
        assert _read_u16(remote, clrt_va) == 0x0008

    # MFD_LOG hooks & msg_id 0x11D2 intact
    assert _read_u32(remote, 0x09F0CCD4) == 0x000011D2, (
        "HDLMFD_File msg_id 0x11D2 corrupted"
    )
    for pc_hva in (0x091EFBA8, 0x091F00A0, 0x09F0CCD8, 0x091F00A8):
        pc_hv = _read_u32(remote, pc_hva)
        assert PHASE_C_VA <= pc_hv < PHASE_C_VA + PHASE_C_CODE_MAX_SIZE, (
            f"MFD_LOG hook {hex32(pc_hva)} -> {hex32(pc_hv)} not installed"
        )
    assert _read_u16(remote, 0x091F59E4) == 0x750A
    assert _read_u16(remote, 0x091F59F6) == 0xE122
    assert _read_u16(remote, 0x091F5A26) == 0x00F0


def _verify_cold_boot_ext_slots(
    remote: GdbRemote,
    ctx: QemuBundleContext,
    cold_hooks: PersistentV6Hooks,
    active_base: int,
) -> None:
    compiled = ctx.compiled
    ext_scales_ptr = _read_u32(remote, 0x091F3CC0)
    ext_res_ptr = _read_u32(remote, 0x091F1A14)
    ext_bigp_ptr = _read_u32(remote, 0x091E74EC)
    ext_smp_ptr = _read_u32(remote, 0x091E74FC)
    ext_sh_ptr = _read_u32(remote, 0x091E751C)
    assert ext_scales_ptr >= 0x0F000000
    assert ext_res_ptr >= 0x0F000000
    assert ext_bigp_ptr >= 0x0F000000
    assert ext_smp_ptr >= 0x0F000000
    assert ext_sh_ptr >= 0x0F000000
    base_pkr_cnt = 15 if (compiled.flags & FLAG_STRIP_FUEL_ECO) else 18
    exp_big_cnt = (
        base_pkr_cnt + sum(1 for es in compiled.ext_slots if es.slot_flags & 1) + 1
    )
    exp_sm_cnt = (
        base_pkr_cnt + sum(1 for es in compiled.ext_slots if es.slot_flags & 2) + 1
    )
    got_big_op = _read_u16(remote, 0x091E7352)
    got_sm_op = _read_u16(remote, 0x091E73B4)
    assert got_big_op == (0xE800 | exp_big_cnt), (
        f"big picker op {got_big_op:#06x} != {0xE800 | exp_big_cnt:#06x}"
    )
    assert got_sm_op == (0xE800 | exp_sm_cnt), (
        f"small picker op {got_sm_op:#06x} != {0xE800 | exp_sm_cnt:#06x}"
    )
    got_res_lim = _read_u16(remote, 0x091F3598)
    assert got_res_lim == (0xE100 | (9 + len(compiled.ext_slots)))
    for direct_va in (
        0x09EFD9DC,
        0x098A4E68,
        0x091E7CF8,
        0x09EFC82C,
        0x09EFC838,
        0x09EFC844,
    ):
        dhv = _read_u32(remote, direct_va)
        assert active_base <= dhv < active_base + EMBEDDED_MFDM_SIZE, (
            f"Direct MFDM hook {hex32(direct_va)} -> {hex32(dhv)} outside MFDM"
        )
    _verify_mfd_ui_and_plugin_states(remote, cold_hooks, active_base)
    _verify_hook_chains_and_3bank(remote, active_base)


def run_scenario_cold_boot(remote: GdbRemote, ctx: QemuBundleContext) -> ColdBootState:
    """Scenario 1: Cold boot (NO USB) -> descriptor_init + 1st worker tick."""
    reset_ram(remote, ctx)
    stock_lifo_hooks = {va: _read_u32(remote, va) for va in LIFO_HOOK_VAS}
    init_hooks = PersistentV6Hooks({})
    seed_registers(remote, pc=STAGE0_INIT_ENTRY)
    _stop, regs = run_with_hooks(remote, init_hooks, "cold_boot_init")
    require_registers_preserved(regs, special=False, scenario="cold_boot_init")

    cold_hooks = PersistentV6Hooks({})
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, regs = run_with_hooks(remote, cold_hooks, "cold_boot_first_worker_tick")
    require_registers_preserved(
        regs, special=False, scenario="cold_boot_first_worker_tick"
    )
    _verify_cold_boot_file_probes(cold_hooks)

    ctrl_words = struct.unpack("<18I", remote.read_memory(CONTROL_BASE, 72))
    active_base, active_event, active_cb, pending_base = (
        ctrl_words[4],
        ctrl_words[5],
        ctrl_words[6],
        ctrl_words[7],
    )
    active_gen, ram_cursor_after = ctrl_words[14], ctrl_words[17]
    registered_count = _read_u32(remote, CONTROL_BASE + 0x4C)
    reg_ids = list(
        struct.unpack(
            f"<{registered_count}H",
            remote.read_memory(CONTROL_BASE + 0xB0, registered_count * 2),
        )
    )
    compiled = ctx.compiled

    assert ctrl_words[0] == 0x3144464D, f"magic mismatch: {hex32(ctrl_words[0])}"
    assert ctrl_words[1] == 0x00010000, f"abi mismatch: {hex32(ctrl_words[1])}"
    assert ctrl_words[2] == 2, f"ready guard mismatch: {ctrl_words[2]}"
    assert ctrl_words[3] == STAGE1_ENTRY, (
        f"stage1_entry mismatch: {hex32(ctrl_words[3])}"
    )
    assert active_base == MODULE_BASE, f"active_base mismatch: {hex32(active_base)}"
    assert active_event > active_base
    assert active_cb > active_base
    assert pending_base == 0, f"pending_base not cleared: {hex32(pending_base)}"
    assert active_gen == 1, f"active_gen mismatch: {active_gen}"
    assert ram_cursor_after == 0, f"ram_cursor not cleared: {ram_cursor_after}"
    assert reg_ids == list(compiled.can_ids), (
        f"registered IDs {reg_ids} != {list(compiled.can_ids)}"
    )
    assert remote.read_memory(V6_DIAL_FMT_VA, 64) == compiled.dial_fmt, (
        "cold boot dial_fmt[64] mismatch"
    )

    if compiled.ext_slots:
        _verify_cold_boot_ext_slots(remote, ctx, cold_hooks, active_base)

    for sid, expected_bytes in compiled.string_map.items():
        ptr = _read_u32(remote, UI_STRING_TABLE_VA + sid * 4)
        assert ptr != 0, f"SID 0x{sid:04x} unbound after cold boot"
        actual = remote.read_memory(ptr, len(expected_bytes))
        assert actual == expected_bytes, (
            f"SID 0x{sid:04x}: {actual!r} != {expected_bytes!r}"
        )
    for patch_va, patch_val in compiled.ram_patches:
        got_w = _read_u32(remote, patch_va)
        assert got_w == patch_val, (
            f"RAM patch {hex32(patch_va)}: {hex32(got_w)} != {hex32(patch_val)}"
        )

    return ColdBootState(
        active_base=active_base,
        active_event=active_event,
        active_cb=active_cb,
        active_gen=active_gen,
        reg_ids=reg_ids,
        stock_lifo_hooks=stock_lifo_hooks,
    )


def run_scenario_steady_state_can(
    remote: GdbRemote, ctx: QemuBundleContext
) -> tuple[dict[int, tuple[int, int, int]], dict[int, float]]:
    """Scenario 2: Steady-state CAN RX decoding (stock + Nissan Speed/Gear/G + computed)."""
    can_frames = [
        (0x0174, bytes([0xFF, 0xE7, 0x1C, 0x33, 0x0B, 0x80, 0x00, 0x00])),  # TCM gear 3
        (
            0x0280,
            bytes([0x01, 0x36, 0x80, 0x00, 0x1E, 0xE8, 0x52, 0x40]),
        ),  # Speed 79.12 km/h (7912)
        (0x02A0, bytes([0xFF, 0x80, 0x64, 0x80, 0x00, 0xFE])),  # Lat G -0.400 G
        (0x02B4, bytes([0x09, 0xC4, 0, 0, 0, 0, 0, 0])),  # Brake 50 %
        (0x0421, bytes([0x20, 0x00])),  # Selector D (Auto) -> D3
        (0x0551, bytes([0x81, 0, 0, 0, 0, 0, 0, 0])),  # Coolant 89 C
        (
            0x06F0,
            bytes([0x01, 0x00, 0x00, 0x80, 0x56, 0x18, 0x00, 0x00]),
        ),  # Load 100%, Timing +24 deg
        (
            0x06F3,
            bytes([0x1C, 0xB6, 0x1C, 0xB6, 0x40, 0x00, 0x00, 0x02]),
        ),  # AFR 14.7/14.7, Map 3
        (
            0x06F7,
            bytes([0x4B, 0x8E, 0xAB, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ),  # IAT 25 C, Oil 92 C, Batt 13.7 V
    ]
    for cid, payload in can_frames:
        cb_hooks = PersistentV6Hooks({}, can_payload=payload)
        seed_registers(
            remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: cid, 6: 0x100, 7: 0}
        )
        _stop, regs = run_with_hooks(remote, cb_hooks, f"can_rx_{cid:03x}")
        require_registers_preserved(regs, special=False, scenario=f"can_rx_{cid:03x}")

    tick2_hooks = PersistentV6Hooks({}, tick=1020)
    seed_registers(remote, pc=EMBEDDED_CODE_VA)
    _stop, regs = run_with_hooks(remote, tick2_hooks, "steady_state_worker_tick")
    require_registers_preserved(
        regs, special=False, scenario="steady_state_worker_tick"
    )
    assert not [
        c for c in tick2_hooks.calls if c["service"] in ("malloc", "cache_sync")
    ]

    hmi_slots: dict[int, tuple[int, int, int]] = {}
    expected_hmi = {
        3: 89,  # Coolant 89 C
        4: 92,  # Oil temp 92 C
        5: 100,  # Engine load 100 %
        6: 147,  # AFR B1 14.7 (dec1 x10)
        7: 25,  # IAT 25 C
        8: 24,  # Timing +24 deg (signed_int)
        11: 25,  # Active Map 3 -> 25 on [0..50] bar
        23: 50,  # Brake 50 %
    }
    for slot_id, exp_val in expected_hmi.items():
        w0, w1, w2 = struct.unpack(
            "<3I", remote.read_memory(ctx.hmi_base + (slot_id - 1) * 12, 12)
        )
        hmi_slots[slot_id] = (w0, w1, w2)
        assert (w0, w1) == (2, exp_val), (
            f"HMI slot {slot_id} mismatch: got ({w0}, {w1}, {w2}), expected (2, {exp_val})"
        )

    sp_m, sp_v0, sp_v1 = struct.unpack(
        "<3I", remote.read_memory(ctx.hmi_base + (9 - 1) * 12, 12)
    )
    assert sp_m == 2
    assert ((sp_v0 << 16) | sp_v1) == 7912
    gr_m, gr_v0, gr_v1 = struct.unpack(
        "<3I", remote.read_memory(ctx.hmi_base + (21 - 1) * 12, 12)
    )
    assert gr_m == 2
    assert ((gr_v0 << 16) | gr_v1) == 0x10C00000

    frame_by_cid = dict(can_frames)
    desc_by_ext = {
        d.target_ext_id: d for d in ctx.compiled.descriptors if d.target_ext_id != 0
    }
    graph_values: dict[int, float] = {}
    for g_ext in (19,):
        gw0, gw1, gw2 = struct.unpack(
            "<3I", remote.read_memory(ctx.hmi_base + (g_ext - 1) * 12, 12)
        )
        assert (gw0, gw2) == (2, 0), (
            f"Graph slot ext {g_ext} header invalid: ({gw0}, {hex32(gw1)}, {gw2})"
        )
        assert gw1 != 0, (
            f"Graph slot ext {g_ext} header invalid: ({gw0}, {hex32(gw1)}, {gw2})"
        )
        desc_g = desc_by_ext[g_ext]
        ok_g, exp_bits = evaluate_descriptor_fixed_point(
            desc_g, frame_by_cid[desc_g.can_id]
        )
        assert ok_g, f"Reference evaluator rejected graph ext {g_ext}"
        got_bits = _read_u32(remote, gw1)
        assert got_bits == exp_bits, (
            f"Graph slot ext {g_ext} IEEE-754 bits mismatch: "
            f"got {hex32(got_bits)}, expected {hex32(exp_bits)}"
        )
        graph_values[g_ext] = round(
            struct.unpack("<f", struct.pack("<I", got_bits))[0], 4
        )
    return hmi_slots, graph_values


def run_scenario_dial_fmt(remote: GdbRemote, ctx: QemuBundleContext) -> dict[str, str]:
    """Scenario 3: Live QEMU verification of dial_digital_fmt_hook."""
    fake_r14 = 0x0C900800
    out_str_buf = 0x0C900A00
    dial_fmt_results: dict[str, str] = {}

    def _test_dial_fmt(
        label: str,
        internal_id: int,
        fmt_code: int,
        val_s32: int,
        caller_fmt_va: int = DIAL_PCT_D_STR_VA,
    ) -> str:
        remote.write_memory(V6_DIAL_FMT_VA + internal_id, bytes([fmt_code]))
        remote.write_memory(fake_r14 + 0x010C, struct.pack("<h", internal_id))
        remote.write_memory(fake_r14 + 0x00D0, struct.pack("<i", val_s32))
        remote.write_memory(out_str_buf, b"\xaa" * 32)
        seed_registers(
            remote,
            pc=DIAL_DIGITAL_FMT_HOOK_VA,
            arguments={
                4: out_str_buf,
                5: 30,
                6: caller_fmt_va,
                7: val_s32 & 0xFFFFFFFF,
            },
        )
        remote.write_register(14, fake_r14)
        _stop, dregs = run_with_hooks(
            remote, PersistentV6Hooks({}), f"dial_fmt_{label}"
        )
        assert dregs[14] == fake_r14, f"dial_fmt_{label}: clobbered r14"
        dregs_chk = list(dregs)
        dregs_chk[14] = PROTECTED_GENERAL[14]
        require_registers_preserved(
            dregs_chk, special=False, scenario=f"dial_fmt_{label}"
        )
        rendered = (
            remote.read_memory(out_str_buf, 32).split(b"\x00", 1)[0].decode("ascii")
        )
        dial_fmt_results[label] = rendered
        return rendered

    cases = (
        ("stock_default_id2", 2, DIAL_FMT_STOCK_DEFAULT, 89, DIAL_PCT_D_STR_VA, "89"),
        ("stock_default_id11", 11, DIAL_FMT_STOCK_DEFAULT, 42, DIAL_PCT_D_STR_VA, "42"),
        (
            "stock_default_id5_hidden",
            5,
            DIAL_FMT_STOCK_DEFAULT,
            147,
            DIAL_PCT_D_STR_VA,
            "",
        ),
        ("int_89", 2, DIAL_FMT_INT, 89, DIAL_PCT_D_STR_VA, "89"),
        ("dec1_pos", 5, DIAL_FMT_DEC1, 147, DIAL_PCT_D_STR_VA, "14.7"),
        ("dec1_neg", 5, DIAL_FMT_DEC1, -5, DIAL_PCT_D_STR_VA, "-0.5"),
        ("dec1_zero", 5, DIAL_FMT_DEC1, 0, DIAL_PCT_D_STR_VA, "0.0"),
        (
            "dec1_int32_min",
            5,
            DIAL_FMT_DEC1,
            -0x80000000,
            DIAL_PCT_D_STR_VA,
            "-99999.9",
        ),
        (
            "dec1_clamped_pos",
            5,
            DIAL_FMT_DEC1,
            50_000_000,
            DIAL_PCT_D_STR_VA,
            "99999.9",
        ),
        ("dec2_pos", 5, DIAL_FMT_DEC2, 1470, DIAL_PCT_D_STR_VA, "14.70"),
        ("dec2_neg", 5, DIAL_FMT_DEC2, -7, DIAL_PCT_D_STR_VA, "-0.07"),
        (
            "dec2_int32_min",
            5,
            DIAL_FMT_DEC2,
            -0x80000000,
            DIAL_PCT_D_STR_VA,
            "-9999.99",
        ),
        ("signed_pos", 7, DIAL_FMT_SIGNED_INT, 24, DIAL_PCT_D_STR_VA, "+24"),
        ("signed_zero", 7, DIAL_FMT_SIGNED_INT, 0, DIAL_PCT_D_STR_VA, "0"),
        ("signed_neg", 7, DIAL_FMT_SIGNED_INT, -5, DIAL_PCT_D_STR_VA, "-5"),
        ("map_3", 4, DIAL_FMT_MAP, 3, DIAL_PCT_D_STR_VA, "M3"),
        ("none_hidden", 4, DIAL_FMT_NONE, 100, DIAL_PCT_D_STR_VA, ""),
        ("stars_passthrough", 5, DIAL_FMT_DEC1, 0, DIAL_STARS_STR_VA, "***"),
        ("stars_hidden_on_none", 5, DIAL_FMT_NONE, 0, DIAL_STARS_STR_VA, ""),
        ("stage2_id34_dec1", 34, DIAL_FMT_DEC1, 147, DIAL_PCT_D_STR_VA, "14.7"),
        ("stage2_id63_signed", 63, DIAL_FMT_SIGNED_INT, 24, DIAL_PCT_D_STR_VA, "+24"),
    )
    for label, internal_id, fmt_code, val_s32, caller_fmt_va, expected in cases:
        assert (
            _test_dial_fmt(label, internal_id, fmt_code, val_s32, caller_fmt_va)
            == expected
        )

    remote.write_memory(V6_DIAL_FMT_VA, ctx.compiled.dial_fmt)
    return dial_fmt_results


def run_scenario_stage2_hooks(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    """Scenario 3b: Live QEMU verification of Stage 2 retrieve_metric_hook & dial_l0_guard_hook."""
    if not ctx.compiled.ext_slots:
        return
    ext_in_base = _read_u32(remote, STAGE2_EXT_INPUT_PTR_VA)
    assert ext_in_base >= 0x0F000000, f"s2_ext_input_ptr invalid: {hex32(ext_in_base)}"
    for cid_chk, exp_val in ((34, 147), (44, 137), (45, 147)):
        s2_w0, s2_w1, s2_w2 = struct.unpack(
            "<3I", remote.read_memory(ext_in_base + (cid_chk - 34) * 12, 12)
        )
        assert (s2_w0, s2_w1) == (2, exp_val), (
            f"Stage 2 slot {cid_chk} mismatch: got ({s2_w0}, {s2_w1}, {s2_w2}), expected (2, {exp_val})"
        )

    rmh_out = 0x0C900B00
    remote.write_memory(rmh_out, struct.pack("<I", 0xDEADBEEF))
    seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 34, 5: rmh_out})
    _stop, rregs = run_with_hooks(remote, PersistentV6Hooks({}), "retrieve_hook_id34")
    require_registers_preserved(rregs, special=False, scenario="retrieve_hook_id34")
    assert rregs[0] == 0
    assert struct.unpack("<i", remote.read_memory(rmh_out, 4))[0] == 147

    seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 60, 5: rmh_out})
    _stop, rregs_t1 = run_with_hooks(
        remote, PersistentV6Hooks({}), "retrieve_hook_id60_table1"
    )
    require_registers_preserved(
        rregs_t1, special=False, scenario="retrieve_hook_id60_table1"
    )
    assert rregs_t1[0] == 0

    seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 55, 5: rmh_out})
    _stop, rregs_inv = run_with_hooks(
        remote, PersistentV6Hooks({}), "retrieve_hook_id55_invalid"
    )
    require_registers_preserved(
        rregs_inv, special=False, scenario="retrieve_hook_id55_invalid"
    )
    assert rregs_inv[0] == 1

    remote.write_memory(STAGE2_EXT_INPUT_PTR_VA, struct.pack("<I", 0))
    seed_registers(remote, pc=RETRIEVE_METRIC_HOOK_VA, arguments={4: 34, 5: rmh_out})
    _stop, rregs_null = run_with_hooks(
        remote, PersistentV6Hooks({}), "retrieve_hook_null_ptr"
    )
    require_registers_preserved(
        rregs_null, special=False, scenario="retrieve_hook_null_ptr"
    )
    assert rregs_null[0] == 1
    remote.write_memory(STAGE2_EXT_INPUT_PTR_VA, struct.pack("<I", ext_in_base))

    saved_l0 = remote.read_memory(STOCK_DIAL_L0_DRAW_VA, 4)
    remote.write_memory(STOCK_DIAL_L0_DRAW_VA, b"\x0b\x00\x34\xe0")
    for test_id, exp_r0 in ((31, 0x1F), (32, 0x20), (34, 0x34)):
        seed_registers(remote, pc=DIAL_L0_GUARD_HOOK_VA)
        remote.write_memory(STACK_TOP + 4, struct.pack("<I", test_id))
        _stop, lregs = run_with_hooks(
            remote, PersistentV6Hooks({}), f"l0_guard_id{test_id}"
        )
        require_registers_preserved(
            lregs, special=False, scenario=f"l0_guard_id{test_id}"
        )
        assert lregs[0] == exp_r0, (
            f"l0_guard({test_id}): r0={lregs[0]:#x} != {exp_r0:#x}"
        )
    remote.write_memory(STOCK_DIAL_L0_DRAW_VA, saved_l0)


def run_scenario_vcan_init(remote: GdbRemote, ctx: QemuBundleContext) -> None:
    """Scenario 3c: Live QEMU verification of patched HDLMFD_VcanInit (0x09208148)."""
    vcan_off = ctx.amap.address_to_offset(VCAN_INIT_VA)
    remote.write_memory(VCAN_INIT_VA, ctx.persistent_app[vcan_off : vcan_off + 0x1AC])
    pre_init_va = struct.unpack_from(
        "<I", ctx.persistent_app, ctx.amap.address_to_offset(0x092082B4)
    )[0]
    remote.write_memory(pre_init_va, b"\x0b\x00\x00\xe0")
    vcan_log_va = 0x0C900C00
    remote.write_memory(vcan_log_va, bytes(0x40))
    vcan_stub = bytes.fromhex("04d112620172222108422c3142210b0000e00900") + struct.pack(
        "<I", vcan_log_va
    )
    remote.write_memory(VCAN_INIT_REG_HELPER_VA, vcan_stub)
    seed_registers(remote, pc=VCAN_INIT_VA)
    _stop, vregs = run_with_hooks(
        remote, PersistentV6Hooks({}), "hdlmfd_vcan_init_skip_dead_r35"
    )
    require_registers_preserved(
        vregs, special=False, scenario="hdlmfd_vcan_init_skip_dead_r35"
    )
    assert vregs[0] == 0, f"HDLMFD_VcanInit returned error {vregs[0]:#x}"
    vcan_cnt = _read_u32(remote, vcan_log_va)
    vcan_ids = list(
        struct.unpack(
            f"<{vcan_cnt}I", remote.read_memory(vcan_log_va + 4, vcan_cnt * 4)
        )
    )
    assert vcan_ids == [0x180, 0x280, 0x355, 0x551, 0x002, 0x354, 0x5C5], (
        f"Unexpected HDLMFD_VcanInit registered CAN IDs: {[hex(x) for x in vcan_ids]}"
    )

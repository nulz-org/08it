"""QEMU memory seeding, Stage-1/Phase-B boot checks, and CAN/boot-load verification."""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING
import zlib

from tools._app_mfd_v6_config_module.constants import (
    INPUT_VALUE_TABLE_VA,
    V6_DIAL_FMT_VA,
    V6_EXT_INPUT_PTR_VA,
    V6_RT_BASE_VA,
    V6_S2_FLAG_VA,
)
from tools._app_mfd_v6_config_module.hooks import _V6AbiHooks, read_u32
from tools.mfd_config import (
    ACTIVE_RESOURCES_BASE_VA,
    ACTIVE_SCALES_BASE_VA,
    DESC_FLAG_COMPUTED,
    DESC_FLAG_NO_PUBLISH,
    FLAG_STRIP_FUEL_ECO,
    UI_STRING_TABLE_VA,
    evaluate_descriptor_fixed_point,
)
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    REGISTER_SR,
    RETURN_SENTINEL,
    SPECIAL_SEEDS,
    STAGE1_BUFFER,
    STAGE1_CALLBACK,
    STAGE1_ENTRY,
    GdbRemote,
    install_hooks,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)

if TYPE_CHECKING:
    from tools.mfd_config import CompiledMfdConfig

ED_SCENE_ORDER = (1, 2, 5, 6, 7, 8, 9, 10, 11, 3, 4)


def seed_v6_qemu_memory(remote: GdbRemote, mfd1: bytes) -> tuple[int, int, int]:
    install_hooks(remote)
    remote.insert_breakpoint(0x09354F80)
    remote.write_memory(0x09354F80, b"\x09\x00\x09\x00")
    remote.insert_breakpoint(0x0933FAA0)
    remote.write_memory(0x0933FAA0, b"\x09\x00\x09\x00")
    remote.insert_breakpoint(RETURN_SENTINEL)
    remote.write_memory(RETURN_SENTINEL, b"\x09\x00\x09\x00")

    remote.write_memory(CONTROL_BASE, bytes(0x1000))
    remote.write_memory(STAGE1_BUFFER, mfd1)
    remote.write_memory(INPUT_VALUE_TABLE_VA, bytes(33 * 12))
    remote.write_memory(UI_STRING_TABLE_VA + 0x4580 * 4, bytes(0x700 * 4))
    remote.write_memory(UI_STRING_TABLE_VA + 0x45C5 * 4, struct.pack("<I", 0x09812340))

    stock_sm_cids = (2, 3, 4, 6, 5, 7, 8, 11, 13, 14, 10, 9, 22, 21, 18, 19, 15, 24)
    for idx, cid in enumerate(stock_sm_cids):
        remote.write_memory(
            0x0A1718B4 + idx * 20,
            struct.pack("<5I", cid, 0x09990D70, 0x1FA2 + idx, 0, 0),
        )
    oil_title_va = ACTIVE_RESOURCES_BASE_VA + 1 * 0x30 + 9 * 4
    oil_picker_va = 0x0A1718B4 + 1 * 20 + 8
    boost_title_va = ACTIVE_RESOURCES_BASE_VA + 7 * 0x30 + 9 * 4
    remote.write_memory(oil_title_va, struct.pack("<I", 0x00002012))
    remote.write_memory(oil_picker_va, struct.pack("<I", 0x00001FA3))
    remote.write_memory(boost_title_va, struct.pack("<I", 0x00002018))

    for va, val in (
        (0x0A170CE8, 1),
        (0x0A171788, 11),
        (0x09EFD9DC, 0x091E72A8),
        (0x09EFD9F4, 0x091E7560),
        (0x09EFDA18, 0x091E7648),
        (0x09EFDA30, 0x091E7648),
        (0x09EFDA48, 0x091E7684),
        (0x09EFC82C, 0x091E22C4),
        (0x09EFC838, 0x091E22C4),
        (0x09EFC844, 0x091E22C4),
        (0x098A4E68, 0x08A89824),
        (0x098A4F28, 0x08A89C0C),
        (0x091E3BF8, 0x091E6F98),
        (0x091E3C20, 0x091E7E88),
        (0x091E3C28, 0x08A9A59C),
        (0x0CBFEBA4, 0),
    ):
        remote.write_memory(va, struct.pack("<I", val))
    remote.write_memory(
        0x09990D3C, struct.pack("<III", 0x091EF698, 0x091EF830, 0x091EFCC0)
    )
    for va, op in (
        (0x0A170CE4, 33),
        (0x091E3250, 0x3100),
        (0x091E36C8, 0x880A),
        (0x091E3732, 0x880B),
        (0x091E3848, 0x880B),
        (0x091E42BE, 0x880A),
        (0x091E42D0, 0x880B),
    ):
        remote.write_memory(va, struct.pack("<H", op))
    for row_i, sc_id in enumerate(ED_SCENE_ORDER):
        remote.write_memory(
            0x0A171B32 + row_i * 16, struct.pack("<8H", sc_id, 0, 0, 0, 0, 0, 0, 0)
        )
    remote.write_register(REGISTER_SR, SPECIAL_SEEDS[REGISTER_SR])
    return oil_title_va, oil_picker_va, boost_title_va


def _verify_stage2_tables(remote: GdbRemote, compiled: CompiledMfdConfig) -> None:
    if not compiled.ext_slots:
        return
    if read_u32(remote, V6_S2_FLAG_VA) != 1:
        raise AssertionError("Stage 2 active flag not set after ACTIVATE")
    ext_scales_ptr = read_u32(remote, 0x091F3CC0)
    ext_res_ptr = read_u32(remote, 0x091F1A14)
    ext_bigp_ptr = read_u32(remote, 0x091E74EC)
    if not (
        ext_scales_ptr >= 0x0F000000
        and ext_res_ptr >= 0x0F000000
        and ext_bigp_ptr >= 0x0F000000
    ):
        raise AssertionError("Stage 2 extended table pointers not wired in APP.BIN RAM")
    es0 = compiled.ext_slots[0]
    got_sc_id = struct.unpack(
        "<f", remote.read_memory(ext_scales_ptr + es0.content_id * 36, 4)
    )[0]
    got_res_id = read_u32(remote, ext_res_ptr + 10 * 48)
    if got_sc_id != float(es0.content_id) or got_res_id != es0.content_id:
        raise AssertionError(
            f"Stage 2 slot 0 mismatch: scale_id={got_sc_id}, res_id={got_res_id}, want {es0.content_id}"
        )
    if not (compiled.flags & FLAG_STRIP_FUEL_ECO):
        return
    ext_smp_ptr = read_u32(remote, 0x091E74FC)
    exp_big_cnt = 15 + sum(1 for es in compiled.ext_slots if es.slot_flags & 1) + 1
    exp_sm_cnt = 15 + sum(1 for es in compiled.ext_slots if es.slot_flags & 2) + 1
    got_big_cnt = struct.unpack("<H", remote.read_memory(0x091E7352, 2))[0] & 0xFF
    got_sm_cnt = struct.unpack("<H", remote.read_memory(0x091E73B4, 2))[0] & 0xFF
    if got_big_cnt != exp_big_cnt or got_sm_cnt != exp_sm_cnt:
        raise AssertionError(
            f"Fuel Eco strip picker count mismatch: big={got_big_cnt} (want {exp_big_cnt}), "
            f"sm={got_sm_cnt} (want {exp_sm_cnt})"
        )
    for tbl_name, tbl_ptr, cnt in (
        ("big", ext_bigp_ptr, exp_big_cnt),
        ("small", ext_smp_ptr, exp_sm_cnt),
    ):
        cids = [read_u32(remote, tbl_ptr + i * 20) for i in range(cnt)]
        bad_eco = [c for c in cids if c in (11, 13, 14, 23)]
        if bad_eco:
            raise AssertionError(
                f"Fuel Eco IDs leaked into {tbl_name} picker: {bad_eco}"
            )


def _verify_phase_b_editable_and_locks(
    remote: GdbRemote, compiled: CompiledMfdConfig
) -> tuple[int, int]:
    for clrt_va in (
        0x091E3250,
        0x091E36C8,
        0x091E3732,
        0x091E3848,
        0x091E42BE,
        0x091E42D0,
    ):
        op = struct.unpack("<H", remote.read_memory(clrt_va, 2))[0]
        if op != 0x0008:
            raise AssertionError(
                f"Phase B Scene F/G unlock mismatch at {clrt_va:#x}: {op:#x} != 0x0008"
            )
    exp_g_cid = compiled.page_defs[10].cids[0]
    heap_buf_va = read_u32(remote, V6_RT_BASE_VA + 0x10)
    page_g_pal0 = read_u32(remote, 0x0C821DFC + 10 * 28)
    page_g_v0 = remote.read_memory(heap_buf_va + 0x5D00 + 10 * 7, 1)[0]
    if page_g_pal0 != exp_g_cid or page_g_v0 != 4:
        raise AssertionError(
            f"Page G pal0/view mismatch: cid={page_g_pal0} (want {exp_g_cid}), view={page_g_v0} (want 4)"
        )
    for row_i, sc_id in enumerate(ED_SCENE_ORDER):
        row_vals = struct.unpack("<8H", remote.read_memory(0x0A171B32 + row_i * 16, 16))
        pal0_sc = read_u32(remote, 0x0C821DFC + (sc_id - 1) * 28)
        exp_ed = (1, 0, 0, 1, 0, 0, 1) if pal0_sc != 0 else (0, 1, 1, 1, 1, 1, 1)
        if row_vals[1:] != exp_ed:
            raise AssertionError(
                f"Editable row scene {sc_id} mismatch: {row_vals[1:]} != {exp_ed}"
            )
    return exp_g_cid, heap_buf_va


def _verify_phase_b_hooks_and_pages(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    active_base: int,
    mfdm_len: int,
) -> tuple[int, int]:
    hook_slots = (
        ("L0", 0x09990D3C),
        ("L1", 0x09990D40),
        ("L2", 0x09990D44),
        ("PKR_INIT", 0x09EFD9DC),
        ("PKR_SEL", 0x09EFD9F4),
        ("PKR_BK1", 0x09EFDA18),
        ("PKR_BK2", 0x09EFDA30),
        ("PKR_BK3", 0x09EFDA48),
        ("PF_BTN1", 0x09EFC82C),
        ("PF_BTN2", 0x09EFC838),
        ("PF_BTN3", 0x09EFC844),
        ("KBD_OK", 0x098A4E68),
        ("KBD_BACK", 0x098A4F28),
        ("PERF_DIV", 0x091E3BF8),
        ("PERF_TMR", 0x091E3C20),
        ("PERF_RDR", 0x091E3C28),
    )
    for name, slot_va in hook_slots:
        va = read_u32(remote, slot_va)
        if not (active_base <= va < active_base + mfdm_len):
            raise AssertionError(
                f"Phase B {name} hook {va:#x} not wired inside MFDM [{active_base:#x}, {active_base + mfdm_len:#x})"
            )
    pf_div = read_u32(remote, 0x091E3BF8)
    base_ms_act = struct.unpack("<H", remote.read_memory(0x0A170CE4, 2))[0]
    if base_ms_act != 20:
        raise AssertionError(f"Track 2 base_period_ms expected 20, got {base_ms_act}")
    for test_cid, exp_div in ((2, 1), (20, 5), (24, 10), (28, 0), (35, 1)):
        seed_registers(remote, pc=pf_div, arguments={4: test_cid})
        _stop, p_regs = run_with_hooks(remote, base_hooks, f"v6_perf_div_{test_cid}")
        require_registers_preserved(
            p_regs, special=False, scenario=f"v6_perf_div_{test_cid}"
        )
        if p_regs[0] != exp_div:
            raise AssertionError(
                f"v6_perf_div_hook({test_cid}) returned {p_regs[0]}, expected {exp_div}"
            )
    return _verify_phase_b_editable_and_locks(remote, compiled)


def verify_stage1_boot_and_phase_b(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    mfdm_len: int,
) -> tuple[int, int, int, int]:
    for scenario, ev in (
        ("v6_stage1_init", 0),
        ("v6_stage1_usb_load", 1),
        ("v6_stage1_activate", 0),
    ):
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: ev, 5: CONTROL_BASE})
        _stop, regs = run_with_hooks(remote, base_hooks, scenario)
        require_registers_preserved(regs, special=False, scenario=scenario)

    reg_count = read_u32(remote, CONTROL_BASE + 0x4C)
    if reg_count != len(compiled.can_ids):
        raise AssertionError(
            f"Expected {len(compiled.can_ids)} CAN IDs registered, got {reg_count} "
            f"(last_error={read_u32(remote, V6_RT_BASE_VA + 0x1C)})"
        )
    active_base = read_u32(remote, CONTROL_BASE + 0x10)
    active_event = read_u32(remote, CONTROL_BASE + 0x14)
    reload_count = read_u32(remote, V6_RT_BASE_VA + 0x0C)
    if reload_count != 1:
        raise AssertionError(
            f"Expected reload_count=1 after activate, got {reload_count}"
        )
    if remote.read_memory(V6_DIAL_FMT_VA, 64) != compiled.dial_fmt:
        raise AssertionError("dial_fmt[64] mismatch in fixed RAM")

    _verify_stage2_tables(remote, compiled)
    exp_g_cid, heap_buf_va = _verify_phase_b_hooks_and_pages(
        remote, base_hooks, compiled, active_base, mfdm_len
    )

    for sid, expected_bytes in compiled.string_map.items():
        str_ptr = read_u32(remote, UI_STRING_TABLE_VA + sid * 4)
        if str_ptr == 0:
            raise AssertionError(
                f"Custom string_id {sid:#x} was not bound in 0x09fe6a60"
            )
        actual_bytes = remote.read_memory(str_ptr, len(expected_bytes) + 1)
        expected_nul = expected_bytes + b"\x00"
        if actual_bytes != expected_nul:
            raise AssertionError(
                f"String mismatch at {sid:#x}: {actual_bytes!r} != {expected_nul!r}"
            )
    patch_map = dict(compiled.ram_patches)
    for check_va in (
        ACTIVE_SCALES_BASE_VA + 5 * 0x24 + 4,
        ACTIVE_SCALES_BASE_VA + 5 * 0x24 + 8,
        ACTIVE_RESOURCES_BASE_VA + 8 * 0x30 + 9 * 4,
        ACTIVE_RESOURCES_BASE_VA + 8 * 0x30 + 10 * 4,
    ):
        got = read_u32(remote, check_va)
        if got != patch_map[check_va]:
            raise AssertionError(
                f"RAM patch mismatch at {check_va:#x}: got {got:#x}, want {patch_map[check_va]:#x}"
            )
    return active_base, active_event, exp_g_cid, heap_buf_va


def _decode_live_slot_value(
    remote: GdbRemote, slot_kind: int, val0: int, val1: int
) -> int:
    if slot_kind == 3:
        return read_u32(remote, val0)
    if slot_kind == 1:
        return ((val0 & 0xFFFF) << 16) | (val1 & 0xFFFF)
    return int(struct.unpack("<i", struct.pack("<I", val0))[0])


def _verify_slot_results(
    remote: GdbRemote,
    compiled: CompiledMfdConfig,
    frame_map: dict[int, bytes],
    ext_in_base: int,
) -> dict[int, int]:
    slot_results: dict[int, int] = {}
    for desc in compiled.descriptors:
        if desc.flags & DESC_FLAG_NO_PUBLISH:
            continue
        internal_id = desc.target_ext_id - 1
        slot_va = (
            ext_in_base + (internal_id - 34) * 12
            if internal_id >= 34
            else INPUT_VALUE_TABLE_VA + internal_id * 12
        )
        mode = read_u32(remote, slot_va)
        val0 = read_u32(remote, slot_va + 4)
        val1 = read_u32(remote, slot_va + 8)
        if mode != 2:
            raise AssertionError(
                f"ext {desc.target_ext_id}: expected mode=2, got {mode}"
            )
        actual = _decode_live_slot_value(remote, desc.slot_kind, val0, val1)
        if not (desc.flags & DESC_FLAG_COMPUTED):
            ok, expected = evaluate_descriptor_fixed_point(desc, frame_map[desc.can_id])
            assert ok
            if actual != expected:
                raise AssertionError(
                    f"ext {desc.target_ext_id} (kind={desc.slot_kind}) mismatch: "
                    f"got {actual:#x}, want {expected:#x}"
                )
        slot_results[desc.target_ext_id] = actual
    return slot_results


def _verify_invalid_hold_and_timeout(
    remote: GdbRemote, base_hooks: _V6AbiHooks
) -> None:
    base_hooks.set_tick(1100)
    base_hooks.can_payload = bytes([0xFF, 0, 0, 0, 0, 0, 0, 0])
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x551, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_cb_551_invalid_hold")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_worker_invalid_hold")
    if (
        read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12) != 2
        or read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12 + 4) != 88
    ):
        raise AssertionError(
            "Transient invalid frame did not hold last valid coolant value within timeout"
        )

    base_hooks.set_tick(1350)
    base_hooks.can_payload = bytes([0xFF, 0, 0, 0, 0, 0, 0, 0])
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x551, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_cb_551_invalid_timeout")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_worker_timeout")
    if read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12) != 0:
        raise AssertionError(
            "Persistent invalid frames bypassed timeout and kept coolant route active!"
        )


def _verify_gear_decimation_and_timeout(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    frame_map: dict[int, bytes],
) -> int:
    for g_label, b174, b421, want_word in (
        ("D3", 0x33, 0x20, 0x10C00000),
        ("M2_no_glitch", 0x11, 0x88, 0x00800000),
        ("P", 0xAA, 0x08, 0x01C00000),
        ("R", 0x99, 0x10, 0x02000000),
        ("N", 0xAA, 0x18, 0x02400000),
    ):
        base_hooks.can_payload = bytes([0xFF, 0xE7, 0x1C, b174, 0x0B, 0x80, 0x00, 0x00])
        seed_registers(
            remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x174, 6: 0x0100, 7: 0}
        )
        run_with_hooks(remote, base_hooks, f"v6_cb_174_{g_label}")
        base_hooks.can_payload = bytes([b421, 0x00])
        seed_registers(
            remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x421, 6: 0x0100, 7: 0}
        )
        run_with_hooks(remote, base_hooks, f"v6_cb_421_{g_label}")
        seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
        run_with_hooks(remote, base_hooks, f"v6_wrk_gear_{g_label}")
        gv0 = read_u32(remote, INPUT_VALUE_TABLE_VA + (21 - 1) * 12 + 4)
        gv1 = read_u32(remote, INPUT_VALUE_TABLE_VA + (21 - 1) * 12 + 8)
        gword = ((gv0 & 0xFFFF) << 16) | (gv1 & 0xFFFF)
        if gword != want_word:
            raise AssertionError(
                f"Gear {g_label}: got {gword:#010x}, want {want_word:#010x}"
            )

    base_hooks.set_tick(1062)
    base_hooks.can_payload = bytes([0, 0, 0, 0x40, 0, 0xFB, 0, 0])
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x6F0, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_cb_6f0_neg_fast")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_worker_neg_fast")
    neg_timing_val = struct.unpack(
        "<i",
        struct.pack("<I", read_u32(remote, INPUT_VALUE_TABLE_VA + (8 - 1) * 12 + 4)),
    )[0]
    if neg_timing_val != -5:
        raise AssertionError(f"Signed timing mismatch: got {neg_timing_val}, want -5")

    ring19_ptr = read_u32(remote, INPUT_VALUE_TABLE_VA + (19 - 1) * 12 + 4)
    desc_19 = next(d for d in compiled.descriptors if d.target_ext_id == 19)
    _, exp_lat1_f32 = evaluate_descriptor_fixed_point(desc_19, frame_map[0x2A0])
    if read_u32(remote, ring19_ptr) != exp_lat1_f32:
        raise AssertionError(
            "Graph ring[0] did not update in-place within decimation window"
        )
    if read_u32(remote, ring19_ptr + 4) != 0:
        raise AssertionError(
            "Graph ring shifted prematurely before 170 ms period elapsed!"
        )

    base_hooks.set_tick(1070)
    lat2_2a0 = bytes([0xFF, 0x7F, 0x9C, 0x80, 0x00, 0xFE])
    base_hooks.can_payload = lat2_2a0
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x2A0, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_cb_2a0_shift")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_worker_shift")
    _, exp_lat2_f32 = evaluate_descriptor_fixed_point(desc_19, lat2_2a0)
    ring19_0 = read_u32(remote, ring19_ptr)
    ring19_1 = read_u32(remote, ring19_ptr + 4)
    if ring19_1 != exp_lat1_f32 or ring19_0 != exp_lat2_f32:
        raise AssertionError(
            f"Graph decimated shift mismatch: ring[0]={ring19_0:#x} (want {exp_lat2_f32:#x}), "
            f"ring[1]={ring19_1:#x} (want {exp_lat1_f32:#x})"
        )
    _verify_invalid_hold_and_timeout(remote, base_hooks)
    return ring19_ptr


def _verify_boot_load_layouts(
    remote: GdbRemote, base_hooks: _V6AbiHooks, active_base: int
) -> None:
    heap_buf = read_u32(remote, V6_RT_BASE_VA + 0x10)
    boot_load_fn = read_u32(remote, heap_buf + 0x5240 + 0x0C)
    if not (active_base < boot_load_fn < active_base + 0x10000):
        raise AssertionError(
            f"pb_ext_api.mfdm_boot_load_fn invalid: {boot_load_fn:#010x}"
        )
    seed_registers(remote, pc=boot_load_fn, arguments={4: 0})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_already")
    if regs[0] != 3:
        raise AssertionError(f"v6_pb_boot_load_layouts(already): got {regs[0]}, want 3")
    remote.write_memory(heap_buf + 0x5D80, b"\x00\x00\x00\x00")
    remote.write_memory(0x0A170CE8, struct.pack("<I", 1))
    remote.write_memory(heap_buf + 0x4560 + 0x24, struct.pack("<I", 0x0A0AF000))
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_worker_skip_hdd_when_ui_present")
    if remote.read_memory(heap_buf + 0x5D80, 1)[0] != 0:
        raise AssertionError(
            "v6_pb_worker_tick loaded HDD despite MFD_UI ext_save_cb != 0!"
        )
    remote.write_memory(heap_buf + 0x4560 + 0x24, struct.pack("<I", 0))
    remote.write_memory(0x0A170CE8, struct.pack("<I", 0))
    seed_registers(remote, pc=boot_load_fn, arguments={4: 0})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_provisional")
    if regs[0] != 0 or remote.read_memory(heap_buf + 0x5D80, 2) != b"\x00\x01":
        raise AssertionError(
            f"provisional mismatch: rc={regs[0]}, flags={remote.read_memory(heap_buf + 0x5D80, 2)!r}"
        )
    remote.write_memory(0x0C821DFC, struct.pack("<I", 33))
    seed_registers(remote, pc=boot_load_fn, arguments={4: 1})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_confirmed_def")
    if (
        regs[0] != 2
        or remote.read_memory(heap_buf + 0x5D80, 1)[0] != 1
        or read_u32(remote, 0x0C821DFC) != 33
    ):
        raise AssertionError(
            f"confirmed_def mismatch: rc={regs[0]}, hdd_loaded={remote.read_memory(heap_buf + 0x5D80, 1)[0]}, pal0={read_u32(remote, 0x0C821DFC)}"
        )
    remote.write_memory(heap_buf + 0x5D80, b"\x00\x00\x00\x00")
    pals = [0] * 77
    pals[0] = 17
    payload = struct.pack("<77I", *pals) + bytes(77) + bytes(3) + bytes(220) + bytes(20)
    body = struct.pack("<I", 5) + payload
    lay_a = struct.pack("<III", 0x4C44464D, 3, zlib.crc32(body) & 0xFFFFFFFF) + body
    assert len(lay_a) == 644
    base_hooks.files["/dev4/USER/MFD/MTR/MFDLAY.A"] = lay_a
    seed_registers(remote, pc=boot_load_fn, arguments={4: 0})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_boot_load_from_hdd")
    if (
        regs[0] != 1
        or remote.read_memory(heap_buf + 0x5D80, 1)[0] != 1
        or read_u32(remote, 0x0C821DFC) != 17
    ):
        raise AssertionError(
            f"from_hdd mismatch: rc={regs[0]}, hdd_loaded={remote.read_memory(heap_buf + 0x5D80, 1)[0]}, pal0={read_u32(remote, 0x0C821DFC)}"
        )
    base_hooks.files.pop("/dev4/USER/MFD/MTR/MFDLAY.A", None)
    remote.write_memory(0x0A170CE8, struct.pack("<I", 1))


def _assert_decoded_slot_values(slot_results: dict[int, int]) -> None:
    if slot_results[9] != 4353:
        raise AssertionError(
            f"Speed ext 9 mismatch: got {slot_results[9]}, want 4353 (43.53 km/h)"
        )
    if slot_results[21] != 0x00800000:
        raise AssertionError(
            f"Gear ext 21 (M2) mismatch: got {slot_results[21]:#010x}, want 0x00800000"
        )
    long_g_f = struct.unpack("<f", struct.pack("<I", slot_results[17]))[0]
    lat_g_f = struct.unpack("<f", struct.pack("<I", slot_results[19]))[0]
    abs_g_f = struct.unpack("<f", struct.pack("<I", slot_results[16]))[0]
    if not (0.98 <= long_g_f <= 1.02):
        raise AssertionError(
            f"Long G (dv_dt +3.53 km/h / 0.1s) out of range: {long_g_f}"
        )
    if not (-0.76 <= lat_g_f <= -0.73):
        raise AssertionError(f"Lat G (0x2A0=0x80BB) out of range: {lat_g_f}")
    if not (1.22 <= abs_g_f <= 1.28):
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
            raise AssertionError(
                f"{label} (ext {ext_id}): got {slot_results[ext_id]}, want {want_v}"
            )


def verify_can_decode_and_boot_load(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    boot_state: tuple[int, int, int, int],
) -> tuple[dict[int, int], int]:
    active_base, _active_event, exp_g_cid, heap_buf_va = boot_state
    svc_va = CONTROL_BASE + 0x50
    frames = [
        (0x174, bytes([0xFF, 0xE7, 0x1C, 0x22, 0x0B, 0x80, 0x00, 0x00])),
        (0x280, bytes([0x01, 0x36, 0x80, 0x00, 0x0F, 0xA0, 0x52, 0x40])),
        (0x2A0, bytes([0xFF, 0x80, 0x64, 0x80, 0x00, 0xFE])),
        (0x2B4, struct.pack(">H6B", 2500, 0, 0, 0, 0, 0, 0)),
        (0x421, bytes([0x88, 0x00])),
        (0x551, bytes([0x80, 0, 0, 0, 0, 0, 0, 0])),
        (0x6F0, bytes([0, 0, 0, 0x80, 0, 0x18, 0, 0])),
        (0x6F1, struct.pack(">HHBBBB", 15000, 0, 128, 0, 2, 0)),
        (0x6F2, struct.pack(">HHBBBB", 1200, 1300, 0, 0, 0, 0)),
        (0x6F3, struct.pack(">HHHBb", 7000, 7500, 0, 0, 2)),
        (0x6F5, bytes([128, 168, 168, 0, 0, 128, 128, 128])),
        (0x6F6, struct.pack(">HHhh", 0, 0, 26624, 25088)),
        (0x6F7, struct.pack(">BBBBhh", 75, 142, 178, 0, 26112, 25088)),
    ]
    base_hooks.set_tick(1050)
    for cid, payload in frames:
        base_hooks.can_payload = payload
        seed_registers(
            remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: cid, 6: 0x0100, 7: 0}
        )
        _stop, regs = run_with_hooks(remote, base_hooks, f"v6_cb_{cid:03x}")
        require_registers_preserved(regs, special=False, scenario=f"v6_cb_{cid:03x}")

    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_worker_decode")
    require_registers_preserved(regs, special=False, scenario="v6_worker_decode")

    base_hooks.set_tick(1054)
    base_hooks.can_payload = bytes([0x01, 0x36, 0x80, 0x00, 0x10, 0xFF, 0x52, 0x40])
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x280, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_cb_280_hold")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_worker_dvdt_hold")

    base_hooks.set_tick(1060)
    for cid, payload in (
        (0x280, bytes([0x01, 0x36, 0x80, 0x00, 0x11, 0x01, 0x52, 0x40])),
        (0x2A0, bytes([0xFF, 0x80, 0xBB, 0x80, 0x00, 0xFE])),
    ):
        base_hooks.can_payload = payload
        seed_registers(
            remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: cid, 6: 0x0100, 7: 0}
        )
        run_with_hooks(remote, base_hooks, f"v6_cb_{cid:03x}_t2")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_worker_decode_t2")
    require_registers_preserved(regs, special=False, scenario="v6_worker_decode_t2")

    mb_base = read_u32(remote, svc_va + 0x4C)
    if mb_base < V6_DIAL_FMT_VA + 64:
        raise AssertionError(
            f"MFDM-v6 fixed RAM (end {V6_DIAL_FMT_VA + 64:#x}) overlaps stage-1 mailboxes ({mb_base:#x})"
        )
    ext_in_base = read_u32(remote, V6_EXT_INPUT_PTR_VA)
    if ext_in_base < 0x0F000000:
        raise AssertionError(
            f"Heap-backed s2_ext_input_ptr not initialized: {ext_in_base:#x}"
        )

    dg_hdr = struct.unpack("<4If", remote.read_memory(heap_buf_va + 0x4E40, 20))
    exp_norm = ((145 - 100) / (180 - 100)) * 0.495
    if (
        dg_hdr[0] != 11
        or dg_hdr[1] != exp_g_cid
        or dg_hdr[2] < 2
        or abs(dg_hdr[4] - exp_norm) > 0.005
    ):
        raise AssertionError(
            f"Phase B dyn_graph sampler mismatch on Scene G: {dg_hdr} "
            f"(want scene=11, cid={exp_g_cid}, count>=2, s0~={exp_norm:.4f})"
        )

    frame_map = dict(frames)
    frame_map[0x280] = bytes([0x01, 0x36, 0x80, 0x00, 0x11, 0x01, 0x52, 0x40])
    frame_map[0x2A0] = bytes([0xFF, 0x80, 0xBB, 0x80, 0x00, 0xFE])
    slot_results = _verify_slot_results(remote, compiled, frame_map, ext_in_base)
    _assert_decoded_slot_values(slot_results)

    ring19_ptr = _verify_gear_decimation_and_timeout(
        remote, base_hooks, compiled, frame_map
    )
    _verify_boot_load_layouts(remote, base_hooks, active_base)
    return slot_results, ring19_ptr

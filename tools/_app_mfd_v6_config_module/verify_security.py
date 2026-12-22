"""QEMU security boundary, USB hot-reload, hot-upgrade, and DEACTIVATE verification."""

from __future__ import annotations

from pathlib import Path
import shutil
import struct
import tempfile
import zlib

from tools._app_mfd_v6_config_module.constants import (
    DEFAULT_CUSTOM_TOML,
    DEFAULT_STAGE1_MFD1,
    DEFAULT_V6_CODE_BIN,
    INPUT_VALUE_TABLE_VA,
    V6_CONFIG_USB_PATH,
    V6_DIAL_FMT_VA,
    V6_EXT_INPUT_PTR_VA,
    V6_HEAP_BUF_SZ_VA,
    V6_OWNER_BASE_VA,
    V6_RT_BASE_VA,
    V6_S2_FLAG_VA,
    V6_UNDO_CNT_VA,
    build_v6_mfdm,
    sha256_bytes,
)
from tools._app_mfd_v6_config_module.hooks import _V6AbiHooks, read_u32
from tools._app_mfd_v6_config_module.verify_boot import (
    seed_v6_qemu_memory,
    verify_can_decode_and_boot_load,
    verify_stage1_boot_and_phase_b,
)
from tools.mfd_config import (
    ACTIVE_SCALES_BASE_VA,
    DESC_FLAG_COMPUTED,
    UI_STRING_TABLE_VA,
    CompiledMfdConfig,
    compile_mfd_config_toml,
)
from tools.qemu_sh4_execution import (
    CONTROL_BASE,
    STAGE1_CALLBACK,
    STAGE1_ENTRY,
    GdbRemote,
    QemuProcess,
    require_registers_preserved,
    run_with_hooks,
    seed_registers,
)


def _rehash_mfdc(buf: bytearray) -> bytes:
    struct.pack_into("<I", buf, 0x0C, zlib.crc32(buf[0x10:]) & 0xFFFFFFFF)
    return bytes(buf)


def _assert_hot_reject(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    active: tuple[int, int],
    payload: bytes,
    check: tuple[str, int, str],
) -> None:
    active_base, active_event = active
    scenario, want_err, msg = check
    svc_va = CONTROL_BASE + 0x50
    base_hooks.files[V6_CONFIG_USB_PATH] = payload
    seed_registers(
        remote,
        pc=active_event,
        arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
    )
    _stop, regs = run_with_hooks(remote, base_hooks, scenario)
    got_err = read_u32(remote, V6_RT_BASE_VA + 0x1C)
    if regs[0] != 0xFFFFFFFF or got_err != want_err:
        raise AssertionError(f"{msg}: r0={regs[0]:#x}, err={got_err}")


def _verify_security_boundaries_part2(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    active: tuple[int, int],
    descs_off: int,
) -> None:
    # (h) u32 wraparound in section offset
    bad_sec_wrap = bytearray(compiled.binary)
    struct.pack_into("<I", bad_sec_wrap, 0x1C, 0xFFFFFFFC)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_sec_wrap),
        ("v6_hot_sec_wrap", 5, "Section offset wraparound not rejected"),
    )

    # (i) Attempt to overwrite live stock APP.BIN string at 0x45C5
    bad_live_sid = bytearray(compiled.binary)
    sb_off = struct.unpack_from("<I", bad_live_sid, 0x24)[0]
    struct.pack_into("<H", bad_live_sid, sb_off, 0x45C5)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_live_sid),
        ("v6_hot_live_sid", 5, "Live stock SID overwrite not rejected"),
    )
    if read_u32(remote, UI_STRING_TABLE_VA + 0x45C5 * 4) != 0x09812340:
        raise AssertionError("Live stock SID 0x45C5 was corrupted!")

    # (j) Out-of-pool SID 0x48A7
    bad_hi_sid = bytearray(compiled.binary)
    struct.pack_into("<H", bad_hi_sid, sb_off, 0x48A7)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_hi_sid),
        ("v6_hot_hi_sid", 5, "Out-of-pool SID 0x48A7 not rejected"),
    )

    # (k) Unsigned 32-bit descriptor
    bad_u32 = bytearray(compiled.binary)
    bad_u32[descs_off + 2] = 0
    bad_u32[descs_off + 3] = 0
    bad_u32[descs_off + 4] = 32
    bad_u32[descs_off + 5] &= ~1
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_u32),
        ("v6_hot_u32_reject", 6, "Unsigned 32-bit descriptor not rejected"),
    )

    # (l) Computed descriptor self-cycle
    first_comp_idx = next(
        i for i, d in enumerate(compiled.descriptors) if (d.flags & DESC_FLAG_COMPUTED)
    )
    bad_dag = bytearray(compiled.binary)
    bad_dag[descs_off + first_comp_idx * 40 + 2] = first_comp_idx
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_dag),
        ("v6_hot_bad_dag", 6, "Computed cycle not rejected"),
    )

    # (m) Out-of-bounds LUT offset
    bad_lut = bytearray(compiled.binary)
    bad_lut[descs_off + 5] |= 0x20
    struct.pack_into("<I", bad_lut, descs_off + 0x24, 0x0010FFFF)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_lut),
        ("v6_hot_bad_lut", 6, "Out-of-bounds LUT not rejected"),
    )


def _verify_security_boundaries(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    active: tuple[int, int],
) -> None:
    # (a) Corrupt CRC-32
    bad_crc = bytearray(compiled.binary)
    bad_crc[-1] ^= 0xFF
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        bytes(bad_crc),
        ("v6_hot_bad_crc", 4, "Bad CRC not rejected"),
    )

    # (b) Out-of-whitelist RAM patch VA
    bad_ram = bytearray(compiled.binary)
    ram_off = struct.unpack_from("<I", bad_ram, 0x28)[0]
    struct.pack_into("<I", bad_ram, ram_off, 0x08002000)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_ram),
        ("v6_hot_bad_ram", 7, "Bad RAM whitelist not rejected"),
    )

    # (c) Unsubscribed CAN ID on an active descriptor
    bad_can = bytearray(compiled.binary)
    can_off = struct.unpack_from("<I", bad_can, 0x1C)[0]
    first_can_desc_idx = next(
        i
        for i, d in enumerate(compiled.descriptors)
        if not (d.flags & DESC_FLAG_COMPUTED)
    )
    first_can_id_idx = compiled.descriptors[first_can_desc_idx].can_id_idx
    unsub_id = compiled.can_ids[first_can_id_idx] + 1
    assert unsub_id not in compiled.can_ids
    assert (
        first_can_id_idx + 1 == len(compiled.can_ids)
        or unsub_id < compiled.can_ids[first_can_id_idx + 1]
    )
    struct.pack_into("<H", bad_can, can_off + first_can_id_idx * 2, unsub_id)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_can),
        ("v6_hot_bad_can", 6, "Unsubscribed CAN ID not rejected"),
    )

    # (d) Unaligned section offset
    bad_align = bytearray(compiled.binary)
    descs_off = struct.unpack_from("<I", bad_align, 0x20)[0]
    struct.pack_into("<I", bad_align, 0x20, descs_off + 1)
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_align),
        ("v6_hot_bad_align", 5, "Unaligned section not rejected"),
    )

    # (e) Out-of-bounds target_ext_id = 0
    bad_ext = bytearray(compiled.binary)
    bad_ext[descs_off + 6] = 0
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_ext),
        ("v6_hot_bad_ext0", 6, "target_ext_id=0 not rejected"),
    )

    # (f) Missing NUL terminator at end of str_pool
    bad_nul = bytearray(compiled.binary)
    bad_nul[-1] = ord("X")
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_nul),
        ("v6_hot_bad_nul", 5, "Unterminated str_pool not rejected"),
    )

    # (g) u32 wraparound in ram_runs
    bad_wrap_ram = bytearray(compiled.binary)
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
    _assert_hot_reject(
        remote,
        base_hooks,
        active,
        _rehash_mfdc(bad_wrap_ram),
        ("v6_hot_ram_wrap", 7, "RAM word_cnt wraparound not rejected"),
    )
    _verify_security_boundaries_part2(remote, base_hooks, compiled, active, descs_off)


def _verify_hot_reload(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    hot_reload_toml_text: str,
    context: tuple[int, int, int, int, int],
) -> None:
    active_base, active_event, oil_title_va, oil_picker_va, ring19_ptr = context
    svc_va = CONTROL_BASE + 0x50
    with tempfile.TemporaryDirectory() as td:
        tp = Path(td) / "hot.toml"
        tp.write_text(hot_reload_toml_text, encoding="utf-8")
        hot_cfg = compile_mfd_config_toml(tp)
    base_hooks.files[V6_CONFIG_USB_PATH] = hot_cfg.binary
    seed_registers(
        remote,
        pc=active_event,
        arguments={4: 4, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
    )
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_hot_stage")
    if regs[0] != 0:
        raise AssertionError(
            f"Valid USB hot-reload failed: r0={regs[0]:#x}, err={read_u32(remote, V6_RT_BASE_VA + 0x1C)}"
        )
    base_hooks.set_tick(1400)
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_hot_swap")
    if read_u32(remote, V6_RT_BASE_VA + 0x0C) != 2:
        raise AssertionError("Expected reload_count=2 after hot-reload")
    if read_u32(remote, oil_title_va) != 0x00002012:
        raise AssertionError(
            f"Undo journal failed to restore untouched oil_title_va: {read_u32(remote, oil_title_va):#x}"
        )
    if read_u32(remote, oil_picker_va) != 0x00001FA3:
        raise AssertionError(
            f"Undo journal failed to restore untouched oil_picker_va: {read_u32(remote, oil_picker_va):#x}"
        )
    if read_u32(remote, ring19_ptr) != 0 or read_u32(remote, ring19_ptr + 4) != 0:
        raise AssertionError("Graph ring buffer was not cleared on hot-reload!")
    for sid in set(compiled.string_map) - set(hot_cfg.string_map):
        if read_u32(remote, UI_STRING_TABLE_VA + sid * 4) != 0:
            raise AssertionError(
                f"Stale string_id {sid:#x} was not cleared on hot-reload"
            )
    base_hooks.can_payload = struct.pack(">HHBBBB", 25050, 0, 0, 0, 0, 0)
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x6F1, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_hot_cb_6f1")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_hot_worker_6f1")
    maf_val = read_u32(remote, INPUT_VALUE_TABLE_VA + (8 - 1) * 12 + 4)
    if maf_val != 251:
        raise AssertionError(
            f"Hot-reloaded MAF ext 8 mismatch: got {maf_val}, want 251"
        )


def _verify_hot_upgrade(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    compiled: CompiledMfdConfig,
    mfdm: bytes,
) -> tuple[int, int]:
    base_hooks.files["/x/MFDM"] = mfdm
    base_hooks.files[V6_CONFIG_USB_PATH] = compiled.binary
    old_base_before = read_u32(remote, CONTROL_BASE + 0x10)
    old_rings_before = read_u32(remote, V6_RT_BASE_VA + 0x10)
    remote.write_memory(V6_HEAP_BUF_SZ_VA, struct.pack("<I", 0))
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 1, 5: CONTROL_BASE})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_upgrade_usb_load")
    require_registers_preserved(regs, special=False, scenario="v6_upgrade_usb_load")

    base_hooks.set_tick(1600)
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_upgrade_swap")
    require_registers_preserved(regs, special=False, scenario="v6_upgrade_swap")

    new_base_after = read_u32(remote, CONTROL_BASE + 0x10)
    new_event_after = read_u32(remote, CONTROL_BASE + 0x14)
    new_rings_after = read_u32(remote, V6_RT_BASE_VA + 0x10)
    if new_base_after in (0, old_base_before):
        raise AssertionError(
            f"MFDM-v6 hot-upgrade did not swap base: old={old_base_before:#x}, new={new_base_after:#x}"
        )
    if new_rings_after in (0, old_rings_before):
        raise AssertionError(
            f"Legacy heap_buf upgrade did not reallocate: old={old_rings_before:#x}, new={new_rings_after:#x}"
        )
    if old_rings_before not in base_hooks.freed_addresses:
        raise AssertionError("Legacy heap_buf upgrade leaked old_rings buffer!")
    if read_u32(remote, V6_HEAP_BUF_SZ_VA) != 0x6400:
        raise AssertionError(
            f"heap_buf_sz after upgrade != 0x6400: {read_u32(remote, V6_HEAP_BUF_SZ_VA):#x}"
        )
    if read_u32(remote, V6_EXT_INPUT_PTR_VA) != new_rings_after + 0x4200:
        raise AssertionError(
            "s2_ext_input_ptr not updated to new heap_buf + 0x4200 after upgrade!"
        )
    if read_u32(remote, V6_OWNER_BASE_VA) != new_base_after:
        raise AssertionError("owner_module_base does not match upgraded MFDM-v6!")
    if (
        read_u32(remote, V6_RT_BASE_VA + 0x00) == 0
        or read_u32(remote, V6_RT_BASE_VA + 0x10) == 0
        or read_u32(remote, V6_RT_BASE_VA + 0x18) != 1
    ):
        raise AssertionError(
            "old.DEACTIVATE destroyed new MFDM-v6 live state during hot-upgrade!"
        )
    base_hooks.can_payload = bytes([0x82, 0, 0, 0, 0, 0, 0, 0])
    seed_registers(
        remote, pc=STAGE1_CALLBACK, arguments={4: 1, 5: 0x551, 6: 0x0100, 7: 0}
    )
    run_with_hooks(remote, base_hooks, "v6_upgrade_cb_551")
    seed_registers(remote, pc=STAGE1_ENTRY, arguments={4: 0, 5: CONTROL_BASE})
    run_with_hooks(remote, base_hooks, "v6_upgrade_worker_551")
    if (
        read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12) != 2
        or read_u32(remote, INPUT_VALUE_TABLE_VA + (3 - 1) * 12 + 4) != 90
    ):
        raise AssertionError(
            "Upgraded MFDM-v6 failed to decode live 0x551 coolant frame!"
        )
    return new_base_after, new_event_after


def _verify_deactivate(
    remote: GdbRemote,
    base_hooks: _V6AbiHooks,
    active: tuple[int, int],
    boost_title_va: int,
) -> None:
    active_base, active_event = active
    svc_va = CONTROL_BASE + 0x50
    active_cfg_before = read_u32(remote, V6_RT_BASE_VA + 0x00)
    rings_before = read_u32(remote, V6_RT_BASE_VA + 0x10)
    seed_registers(
        remote,
        pc=active_event,
        arguments={4: 3, 5: active_base, 6: svc_va, 7: CONTROL_BASE},
    )
    _stop, regs = run_with_hooks(remote, base_hooks, "v6_deactivate")
    require_registers_preserved(regs, special=False, scenario="v6_deactivate")
    if regs[0] != 0:
        raise AssertionError(f"DEACTIVATE failed: r0={regs[0]:#x}")

    for va, want, label in (
        (V6_RT_BASE_VA + 0x00, 0, "active_cfg_ptr not cleared on DEACTIVATE"),
        (V6_RT_BASE_VA + 0x10, 0, "gforce_rings_base not cleared on DEACTIVATE"),
        (V6_RT_BASE_VA + 0x14, 0, "bound_sid_count not cleared on DEACTIVATE"),
        (V6_UNDO_CNT_VA, 0, "undo_count not cleared on DEACTIVATE"),
        (boost_title_va, 0x00002018, "DEACTIVATE did not restore stock boost_title_va"),
        (V6_EXT_INPUT_PTR_VA, 0, "DEACTIVATE did not clear Stage 2 s2_ext_input_ptr"),
        (V6_HEAP_BUF_SZ_VA, 0, "DEACTIVATE did not clear heap_buf_sz"),
        (V6_S2_FLAG_VA, 0, "DEACTIVATE did not clear Stage 2 active flag"),
        (
            0x091F3CC0,
            ACTIVE_SCALES_BASE_VA,
            "DEACTIVATE did not restore ACTIVE_SCALES literal",
        ),
        (
            0x091E74EC,
            0x0A1718B4,
            "DEACTIVATE did not restore Picker literal 0x091E74EC",
        ),
        (0x09990D3C, 0x091EF698, "DEACTIVATE did not restore stock L0 callback"),
        (0x09990D40, 0x091EF830, "DEACTIVATE did not restore stock L1 callback"),
        (0x09990D44, 0x091EFCC0, "DEACTIVATE did not restore stock L2 callback"),
        (0x09EFD9DC, 0x091E72A8, "DEACTIVATE did not restore Picker INIT callback"),
        (0x09EFD9F4, 0x091E7560, "DEACTIVATE did not restore Picker SEL callback"),
        (0x09EFDA18, 0x091E7648, "DEACTIVATE did not restore Picker BK1 callback"),
        (0x09EFDA30, 0x091E7648, "DEACTIVATE did not restore Picker BK2 callback"),
        (0x09EFDA48, 0x091E7684, "DEACTIVATE did not restore Picker BK3 callback"),
        (0x09EFC82C, 0x091E22C4, "DEACTIVATE did not restore Page F BTN1 callback"),
        (0x09EFC838, 0x091E22C4, "DEACTIVATE did not restore Page F BTN2 callback"),
        (0x09EFC844, 0x091E22C4, "DEACTIVATE did not restore Page F BTN3 callback"),
        (0x098A4E68, 0x08A89824, "DEACTIVATE did not restore keyboard OK callback"),
        (0x098A4F28, 0x08A89C0C, "DEACTIVATE did not restore keyboard BACK callback"),
        (0x09EFD214, 0x091E314C, "DEACTIVATE did not restore 0x09EFD214"),
        (0x091E7CF8, 0x091E7754, "DEACTIVATE did not restore 0x091E7CF8"),
        (0x091E3BF8, 0x091E6F98, "DEACTIVATE did not restore PERF_DIV hook"),
        (0x091E3C20, 0x091E7E88, "DEACTIVATE did not restore PERF_TMR hook"),
        (0x091E3C28, 0x08A9A59C, "DEACTIVATE did not restore PERF_RDR hook"),
        (
            UI_STRING_TABLE_VA + 0x45C5 * 4,
            0x09812340,
            "DEACTIVATE disturbed live stock SID 0x45C5!",
        ),
    ):
        if read_u32(remote, va) != want:
            raise AssertionError(label)

    if remote.read_memory(V6_DIAL_FMT_VA, 64) != bytes(64):
        raise AssertionError("DEACTIVATE did not clear dial_fmt[64]")
    for va, want_h, label in (
        (0x0A170CE4, 33, "DEACTIVATE did not restore base_period_ms=33"),
        (
            0x091E3250,
            0x3100,
            "DEACTIVATE did not restore stock Scene F/G lock 0x091E3250",
        ),
        (
            0x091E36C8,
            0x880A,
            "DEACTIVATE did not restore stock Scene F/G lock 0x091E36C8",
        ),
        (
            0x091E3732,
            0x880B,
            "DEACTIVATE did not restore stock Scene F/G lock 0x091E3732",
        ),
        (
            0x091E3848,
            0x880B,
            "DEACTIVATE did not restore stock Scene F/G lock 0x091E3848",
        ),
        (
            0x091E42BE,
            0x880A,
            "DEACTIVATE did not restore stock Scene F/G lock 0x091E42BE",
        ),
        (
            0x091E42D0,
            0x880B,
            "DEACTIVATE did not restore stock Scene F/G lock 0x091E42D0",
        ),
    ):
        if struct.unpack("<H", remote.read_memory(va, 2))[0] != want_h:
            raise AssertionError(label)
    if active_cfg_before not in base_hooks.freed_addresses:
        raise AssertionError("DEACTIVATE leaked active_cfg_ptr!")
    if rings_before not in base_hooks.freed_addresses:
        raise AssertionError("DEACTIVATE leaked gforce_rings+undo buffer!")


def verify_v6_module_qemu(
    *,
    code_path: Path = DEFAULT_V6_CODE_BIN,
    toml_path: Path = DEFAULT_CUSTOM_TOML,
    mfd1_path: Path = DEFAULT_STAGE1_MFD1,
    hot_reload_toml_text: str | None = None,
    qemu_executable: str | None = None,
) -> dict[str, object]:
    """Execute MFDM-v6 end-to-end inside live qemu-system-sh4 (sh7751r)."""
    qemu_bin = qemu_executable or shutil.which("qemu-system-sh4") or "qemu-system-sh4"
    compiled = compile_mfd_config_toml(toml_path)
    mfdm = build_v6_mfdm(compiled.can_ids, code_path=code_path)
    mfd1 = mfd1_path.read_bytes()

    with QemuProcess(qemu_bin) as (remote, _supported):
        oil_title_va, oil_picker_va, boost_title_va = seed_v6_qemu_memory(remote, mfd1)
        base_hooks = _V6AbiHooks(
            {"/x/MFDM": mfdm, V6_CONFIG_USB_PATH: compiled.binary},
            tick=1000,
        )
        boot_state = verify_stage1_boot_and_phase_b(
            remote, base_hooks, compiled, len(mfdm)
        )
        active_base, active_event = boot_state[0], boot_state[1]
        slot_results, ring19_ptr = verify_can_decode_and_boot_load(
            remote, base_hooks, compiled, boot_state
        )
        _verify_security_boundaries(
            remote, base_hooks, compiled, (active_base, active_event)
        )
        hot_reloaded = False
        if hot_reload_toml_text is not None:
            _verify_hot_reload(
                remote,
                base_hooks,
                compiled,
                hot_reload_toml_text,
                (active_base, active_event, oil_title_va, oil_picker_va, ring19_ptr),
            )
            hot_reloaded = True
        active_base, active_event = _verify_hot_upgrade(
            remote, base_hooks, compiled, mfdm
        )
        _verify_deactivate(
            remote, base_hooks, (active_base, active_event), boost_title_va
        )

    return {
        "mfdm_size_bytes": len(mfdm),
        "mfdm_sha256": sha256_bytes(mfdm),
        "mfdc_size_bytes": len(compiled.binary),
        "mfdc_sha256": sha256_bytes(compiled.binary),
        "registered_can_ids": len(compiled.can_ids),
        "slot_results": slot_results,
        "hot_reloaded": hot_reloaded,
    }
